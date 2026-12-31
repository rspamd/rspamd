/*
 * Copyright 2025 Vsevolod Stakhov
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *    http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */


#include "config.h"
#include "task.h"
#include "mime_parser.h"
#include "mime_headers.h"
#include "message.h"
#include "multipattern.h"
#include "contrib/libottery/ottery.h"
#include "contrib/uthash/utlist.h"
#include "lua/lua_common.h"
#include "lua/lua_classnames.h"
#include "smime.h"
#include "rspamd_simdutf.h"
#include "libserver/worker_activity.h"

struct rspamd_mime_parser_config {
	struct rspamd_multipattern *mp_boundary;
	unsigned char hkey[rspamd_cryptobox_SIPKEYBYTES]; /* Key for hashing */
	unsigned int key_usages;
	int lua_magic_detect_cbref;
	lua_State *L;
};

struct rspamd_mime_parser_config *
rspamd_mime_parser_init_shared(struct rspamd_config *cfg)
{
	if (cfg->mime_parser_cfg == NULL) {
		cfg->mime_parser_cfg = g_malloc0(sizeof(*cfg->mime_parser_cfg));
		cfg->mime_parser_cfg->mp_boundary = rspamd_multipattern_create(RSPAMD_MULTIPATTERN_DEFAULT);
		g_assert(cfg->mime_parser_cfg->mp_boundary != NULL);
		rspamd_multipattern_add_pattern(cfg->mime_parser_cfg->mp_boundary, "\r--", 0);
		rspamd_multipattern_add_pattern(cfg->mime_parser_cfg->mp_boundary, "\n--", 0);

		GError *err = NULL;
		if (!rspamd_multipattern_compile(cfg->mime_parser_cfg->mp_boundary, RSPAMD_MULTIPATTERN_COMPILE_NO_FS, &err)) {
			msg_err("fatal error: cannot compile multipattern for mime parser boundaries: %e", err);
			g_error_free(err);
			g_abort();
		}
		ottery_rand_bytes(cfg->mime_parser_cfg->hkey, sizeof(cfg->mime_parser_cfg->hkey));
		cfg->mime_parser_cfg->key_usages = 0;
		cfg->mime_parser_cfg->lua_magic_detect_cbref = -1;
		cfg->mime_parser_cfg->L = (lua_State *) cfg->lua_state;

		if (cfg->mime_parser_cfg->L && cfg->mime_parser_cfg->lua_magic_detect_cbref == -1) {
			int old_top = lua_gettop(cfg->mime_parser_cfg->L);
			if (rspamd_lua_require_function(cfg->mime_parser_cfg->L, "lua_magic", "detect_mime_part")) {
				cfg->mime_parser_cfg->lua_magic_detect_cbref = luaL_ref(cfg->mime_parser_cfg->L, LUA_REGISTRYINDEX);
			}
			else {
				msg_err("fatal error: cannot load lua_magic.detect_mime_part (see previous errors)");
				lua_settop(cfg->mime_parser_cfg->L, old_top);
				g_abort();
			}
			lua_settop(cfg->mime_parser_cfg->L, old_top);
		}
		else if (!cfg->mime_parser_cfg->L) {
			msg_err("fatal error: lua state is not initialised for mime parser");
			g_abort();
		}
	}

	return cfg->mime_parser_cfg;
}

void rspamd_mime_parser_free_shared(struct rspamd_mime_parser_config *cfg)
{
	if (cfg == NULL) {
		return;
	}

	/* Unref Lua callback if registered */
	if (cfg->L && cfg->lua_magic_detect_cbref != -1) {
		int old_top = lua_gettop(cfg->L);
		luaL_unref(cfg->L, LUA_REGISTRYINDEX, cfg->lua_magic_detect_cbref);
		cfg->lua_magic_detect_cbref = -1;
		lua_settop(cfg->L, old_top);
	}

	/* Destroy multipattern */
	if (cfg->mp_boundary) {
		rspamd_multipattern_destroy(cfg->mp_boundary);
		cfg->mp_boundary = NULL;
	}

	g_free(cfg);
}

int rspamd_mime_parser_get_lua_magic_cbref(const struct rspamd_mime_parser_config *cfg)
{
	if (cfg) {
		return cfg->lua_magic_detect_cbref;
	}
	return -1;
}

static const unsigned int max_nested = 64;
static const unsigned int max_key_usages = 10000;
static const unsigned int max_mime_parts = 10000;
static const unsigned int max_boundary_candidates = 100000;
/* Parts parsed once more as other readers delimit them, per message */
static const unsigned int max_extra_views = 16;

#define msg_debug_mime(...) rspamd_conditional_debug_fast(NULL, task->from_addr,                                \
														  rspamd_mime_log_id, "mime", task->task_pool->tag.uid, \
														  RSPAMD_LOG_FUNC,                                      \
														  __VA_ARGS__)

INIT_LOG_MODULE_PUBLIC(mime)

#define RSPAMD_MIME_BOUNDARY_FLAG_CLOSED (1 << 0)
/* The line ended with "--" when found; it stays set when CLOSED is cleared */
#define RSPAMD_MIME_BOUNDARY_FLAG_FOUND_CLOSED (1 << 1)
/* A delimiter of some multipart: what follows it has been parsed as a part */
#define RSPAMD_MIME_BOUNDARY_FLAG_USED (1 << 2)
#define RSPAMD_BOUNDARY_IS_CLOSED(b) ((b)->flags & RSPAMD_MIME_BOUNDARY_FLAG_CLOSED)

struct rspamd_mime_boundary {
	goffset boundary;
	goffset start;
	uint64_t hash;
	uint64_t closed_hash;
	uint64_t found_hash; /* the hash as it was found, see rspamd_multipart_boundaries_filter */
	int flags;
};

/*
 * Boundary candidates ordered by hash and then by position, so a part can find
 * its boundary after its own end without scanning the rest of the message
 */
struct rspamd_mime_boundary_ref {
	uint64_t hash;
	unsigned int idx; /* in the boundaries array */
};

struct rspamd_mime_boundary_index {
	struct rspamd_mime_boundary_ref *refs;
	/* refs[i] is not checked again if next[i] != i, see the find function */
	unsigned int *next;
	unsigned int nrefs;
	unsigned int nboundaries; /* the array length it was built for */
};

struct rspamd_mime_range {
	goffset begin;
	goffset end;
};

struct rspamd_mime_parser_runtime {
	GArray *boundaries;                        /* Boundaries found in the whole message */
	struct rspamd_mime_boundary_index *bindex; /* built on demand */
	/*
	 * Bodies of parts parsed by runtimes of their own (embedded messages,
	 * S/MIME content), as offsets from start: see the leftovers pass
	 */
	GArray *nested_bodies;
	struct rspamd_mime_parser_runtime *root;
	/* The runtime whose buffer contains this one, if there is such */
	struct rspamd_mime_parser_runtime *parent;
	const char *start;
	const char *pos;
	const char *end;
	/* The range that boundaries have been collected from, NULL if none */
	const char *scanned_begin;
	const char *scanned_end;
	struct rspamd_task *task;
	unsigned int nesting;
	unsigned int boundary_candidates;
	unsigned int extra_views; /* counted in the root, as candidates are */
	gboolean extra_limit_reached;
	gboolean boundary_limit_reached;
	gboolean nesting_limit_reached;
	gboolean has_lf; /* set in the root, see rspamd_mime_check_bare_cr */
};

static enum rspamd_mime_parse_error
rspamd_mime_parse_multipart_part(struct rspamd_task *task,
								 struct rspamd_mime_part *part,
								 struct rspamd_mime_parser_runtime *st,
								 GError **err);

static enum rspamd_mime_parse_error
rspamd_mime_parse_message(struct rspamd_task *task,
						  struct rspamd_mime_part *part,
						  struct rspamd_mime_parser_runtime *st,
						  GError **err);

static enum rspamd_mime_parse_error
rspamd_mime_parse_normal_part(struct rspamd_task *task,
							  struct rspamd_mime_part *part,
							  struct rspamd_mime_parser_runtime *st,
							  struct rspamd_content_type *ct,
							  GError **err);

static enum rspamd_mime_parse_error
rspamd_mime_process_multipart_node(struct rspamd_task *task,
								   struct rspamd_mime_parser_runtime *st,
								   struct rspamd_mime_part *multipart,
								   const char *start, const char *end,
								   gboolean is_finished,
								   GError **err);

static enum rspamd_mime_parse_error
rspamd_mime_parse_detached(struct rspamd_task *task,
						   struct rspamd_mime_parser_runtime *st,
						   const char *begin, gsize len,
						   GError **err);


#define RSPAMD_MIME_QUARK (rspamd_mime_parser_quark())

static GQuark
rspamd_mime_parser_quark(void)
{
	return g_quark_from_static_string("mime-parser");
}

static gboolean
rspamd_mime_parser_check_part_limit(struct rspamd_task *task, GError **err)
{
	if (MESSAGE_FIELD(task, parts)->len >= max_mime_parts) {
		g_set_error(err, RSPAMD_MIME_QUARK, E2BIG,
					"MIME parts limit is reached: %u", max_mime_parts);
		return FALSE;
	}

	return TRUE;
}

/*
 * Parts deeper than the limit are not parsed, but their siblings still are:
 * one deep branch must not hide the rest of the message
 */
static gboolean
rspamd_mime_parser_too_deep(struct rspamd_task *task,
							struct rspamd_mime_parser_runtime *st)
{
	if (st->nesting <= max_nested) {
		return FALSE;
	}

	if (!st->root->nesting_limit_reached) {
		msg_warn_task("MIME nesting limit of %ud is reached; "
					  "do not parse the parts below it",
					  max_nested);
		st->root->nesting_limit_reached = TRUE;
		task->flags |= RSPAMD_TASK_FLAG_BROKEN_HEADERS;
	}

	return TRUE;
}

/*
 * A part whose content has been parsed by a runtime of its own (an embedded
 * message, S/MIME content) had its orphan boundaries looked for there, so the
 * leftovers pass of st skips its body: otherwise each level of embedded
 * messages parses the next one twice. Called once that runtime is done.
 *
 * That holds only if the other runtime saw the same lines: not for a base64
 * or uuencoded body (valid ones have no boundaries in the raw text, so st
 * loses nothing by looking), and not once boundary candidates have run out.
 */
static void
rspamd_mime_parser_add_nested_body(struct rspamd_mime_parser_runtime *st,
								   const struct rspamd_mime_part *part)
{
	const char *begin = part->raw_data.begin;
	struct rspamd_mime_range r;

	if (part->cte == RSPAMD_CTE_B64 || part->cte == RSPAMD_CTE_UUE ||
		st->root->boundary_limit_reached) {
		return;
	}

	if (begin == NULL || begin < st->start || begin > st->end ||
		part->raw_data.len > (gsize) (st->end - begin)) {
		return;
	}

	if (st->nested_bodies == NULL) {
		st->nested_bodies = g_array_new(FALSE, FALSE, sizeof(struct rspamd_mime_range));
	}

	r.begin = begin - st->start;
	r.end = r.begin + part->raw_data.len;
	g_array_append_val(st->nested_bodies, r);
}

static int
rspamd_mime_range_cmp(const void *a, const void *b)
{
	const struct rspamd_mime_range *ra = a, *rb = b;

	if (ra->begin != rb->begin) {
		return ra->begin < rb->begin ? -1 : 1;
	}

	return 0;
}

/*
 * Parser-created parts get their headers table with a reference owned by the
 * task pool, so a part that is rejected before it gets here does not leak it.
 * The message parts array owns the extra reference taken here.
 */
static void
rspamd_mime_parser_register_part(struct rspamd_task *task,
								 struct rspamd_mime_part *part)
{
	part->part_number = MESSAGE_FIELD(task, parts)->len;
	part->urls = g_ptr_array_new();

	if (part->raw_headers) {
		rspamd_message_headers_ref(part->raw_headers);
	}

	g_ptr_array_add(MESSAGE_FIELD(task, parts), part);
}

static struct rspamd_mime_headers_table *
rspamd_mime_parser_new_headers(struct rspamd_task *task)
{
	struct rspamd_mime_headers_table *hdrs = rspamd_message_headers_new();

	rspamd_mempool_add_destructor(task->task_pool,
								  (rspamd_mempool_destruct_t) rspamd_message_headers_unref,
								  hdrs);

	return hdrs;
}

const char *
rspamd_cte_to_string(enum rspamd_cte ct)
{
	const char *ret = "unknown";

	switch (ct) {
	case RSPAMD_CTE_7BIT:
		ret = "7bit";
		break;
	case RSPAMD_CTE_8BIT:
		ret = "8bit";
		break;
	case RSPAMD_CTE_QP:
		ret = "quoted-printable";
		break;
	case RSPAMD_CTE_B64:
		ret = "base64";
		break;
	case RSPAMD_CTE_UUE:
		ret = "X-uuencode";
		break;
	default:
		break;
	}

	return ret;
}

enum rspamd_cte
rspamd_cte_from_string(const char *str)
{
	enum rspamd_cte ret = RSPAMD_CTE_UNKNOWN;

	g_assert(str != NULL);

	if (strcmp(str, "7bit") == 0) {
		ret = RSPAMD_CTE_7BIT;
	}
	else if (strcmp(str, "8bit") == 0) {
		ret = RSPAMD_CTE_8BIT;
	}
	else if (strcmp(str, "quoted-printable") == 0) {
		ret = RSPAMD_CTE_QP;
	}
	else if (strcmp(str, "base64") == 0) {
		ret = RSPAMD_CTE_B64;
	}
	else if (strcmp(str, "X-uuencode") == 0) {
		ret = RSPAMD_CTE_UUE;
	}
	else if (strcmp(str, "uuencode") == 0) {
		ret = RSPAMD_CTE_UUE;
	}
	else if (strcmp(str, "X-uue") == 0) {
		ret = RSPAMD_CTE_UUE;
	}

	return ret;
}

static void
rspamd_mime_parser_init_lib(void)
{
	struct rspamd_mime_parser_config *mime_parser_cfg;

	mime_parser_cfg = g_malloc0(sizeof(*mime_parser_cfg));
	mime_parser_cfg->mp_boundary = rspamd_multipattern_create(RSPAMD_MULTIPATTERN_DEFAULT);
	g_assert(mime_parser_cfg->mp_boundary != NULL);
	rspamd_multipattern_add_pattern(mime_parser_cfg->mp_boundary, "\r--", 0);
	rspamd_multipattern_add_pattern(mime_parser_cfg->mp_boundary, "\n--", 0);

	GError *err = NULL;
	if (!rspamd_multipattern_compile(mime_parser_cfg->mp_boundary, RSPAMD_MULTIPATTERN_COMPILE_NO_FS, &err)) {
		msg_err("fatal error: cannot compile multipattern for mime parser boundaries: %e", err);
		g_error_free(err);
		g_abort();
	}
	ottery_rand_bytes(mime_parser_cfg->hkey, sizeof(mime_parser_cfg->hkey));
	mime_parser_cfg->key_usages = 0;
	mime_parser_cfg->L = NULL;
	mime_parser_cfg->lua_magic_detect_cbref = -1;
}

static enum rspamd_cte
rspamd_mime_parse_cte(const char *in, gsize len)
{
	uint64_t h;
	enum rspamd_cte ret = RSPAMD_CTE_UNKNOWN;

	const char *params = memchr(in, ';', len);

	if (params != NULL) {
		/* The mechanism has no parameters, but readers cut them off */
		len = params - in;
	}

	in = rspamd_string_len_strip(in, &len, " \t;,.+-#!`~'");

	if (len == 3 && memcmp(in, "uue", 3) == 0) {
		return RSPAMD_CTE_UUE;
	}

	h = rspamd_cryptobox_fast_hash_specific(RSPAMD_CRYPTOBOX_XXHASH64,
											in, len, 0xdeadbabe);

	switch (h) {
	case 0xCEDAA7056B4753F7ULL: /* 7bit */
		ret = RSPAMD_CTE_7BIT;
		break;
	case 0x42E0745448B39FC1ULL: /* 8bit */
	case 0x6B169E6B155BADC0ULL: /* binary */
		ret = RSPAMD_CTE_8BIT;
		break;
	case 0x6D69A5BB02A633B0ULL: /* quoted-printable */
		ret = RSPAMD_CTE_QP;
		break;
	case 0x96305588A76DC9A9ULL: /* base64 */
	case 0x171029DE1B0423A9ULL: /* base-64 */
		ret = RSPAMD_CTE_B64;
		break;
	case 0x420b54dc00d13cecULL: /* uuencode */
	case 0x8df6700b8f6c4cf9ULL: /* x-uuencode */
	case 0x41f725ec544356d3ULL: /* x-uue */
		ret = RSPAMD_CTE_UUE;
		break;
	}

	return ret;
}

/*
 * Copies a Content-Transfer-Encoding value to `buf' without its RFC 5322
 * comments (they can be nested), returns the length of the copy. This is not
 * done in place and not after a truncation, as leading comments must not hide
 * the mechanism, however long or many they are: `(c)(c)(c) base64'. So what
 * stands before the first token takes no room in the copy at all. A comment
 * separates tokens, as a space does, and any run of them between two tokens
 * is a single space: `ba(c)se64' is not base64.
 */
static gsize
rspamd_mime_cte_strip_comments(const char *in, char *buf, gsize buflen)
{
	unsigned int depth = 0;
	gsize olen = 0;
	gboolean separated = FALSE;

	for (const char *p = in; *p != '\0'; p++) {
		if (depth > 0) {
			if (*p == '\\' && p[1] != '\0') {
				/* Quoted pair inside a comment */
				p++;
			}
			else if (*p == '(') {
				depth++;
			}
			else if (*p == ')') {
				depth--;
			}
		}
		else if (*p == '(') {
			depth = 1;
			separated = TRUE;
		}
		else if (g_ascii_isspace(*p)) {
			separated = TRUE;
		}
		else {
			/* A separator is written only when a token follows another one */
			if (olen + (separated && olen > 0 ? 2 : 1) >= buflen) {
				break;
			}

			if (separated && olen > 0) {
				buf[olen++] = ' ';
			}

			separated = FALSE;
			buf[olen++] = *p;
		}
	}

	buf[olen] = '\0';

	return olen;
}

static enum rspamd_cte
rspamd_mime_part_get_cte_heuristic(struct rspamd_task *task,
								   struct rspamd_mime_part *part)
{
	const unsigned int check_len = 128;
	unsigned int real_len, nspaces = 0, neqsign = 0, n8bit = 0, nqpencoded = 0,
						   padeqsign = 0, nupper = 0, nlower = 0;
	gboolean b64_chars = TRUE;
	const unsigned char *p, *end;
	enum rspamd_cte ret = RSPAMD_CTE_UNKNOWN;

	real_len = MIN(check_len, part->raw_data.len);
	p = (const unsigned char *) part->raw_data.begin;
	end = p + part->raw_data.len;

	while (p < end && g_ascii_isspace(*p)) {
		p++;
	}

	if (end - p > sizeof("begin-base64 ")) {
		const unsigned char *uue_start;

		if (memcmp(p, "begin ", sizeof("begin ") - 1) == 0) {
			uue_start = p + sizeof("begin ") - 1;

			while (uue_start < end && g_ascii_isspace(*uue_start)) {
				uue_start++;
			}

			if (uue_start < end && g_ascii_isdigit(*uue_start)) {
				return RSPAMD_CTE_UUE;
			}
		}
		else if (memcmp(p, "begin-base64 ", sizeof("begin-base64 ") - 1) == 0) {
			uue_start = p + sizeof("begin-base64 ") - 1;

			while (uue_start < end && g_ascii_isspace(*uue_start)) {
				uue_start++;
			}

			if (uue_start < end && g_ascii_isdigit(*uue_start)) {
				return RSPAMD_CTE_UUE;
			}
		}
	}

	/* Skip trailing spaces */
	while (end > p && g_ascii_isspace(*(end - 1))) {
		end--;
	}

	if (end > p + 2) {
		if (*(end - 1) == '=') {
			padeqsign++;
			end--;
		}

		if (*(end - 1) == '=') {
			padeqsign++;
			end--;
		}
	}

	/* Adjust end to analyse only first characters */
	if (end - p > real_len) {
		end = p + real_len;
	}

	while (p < end) {
		if (*p == ' ') {
			nspaces++;
		}
		else if (*p == '=') {
			b64_chars = FALSE; /* Eqsign must not be inside base64 */
			neqsign++;
			p++;

			if (p + 2 < end && g_ascii_isxdigit(*p) && g_ascii_isxdigit(*(p + 1))) {
				p++;
				nqpencoded++;
			}

			continue;
		}
		else if (*p >= 0x80) {
			n8bit++;
			b64_chars = FALSE;
		}
		else if (!(g_ascii_isalnum(*p) || *p == '/' || *p == '+')) {
			b64_chars = FALSE;
		}
		else if (g_ascii_isupper(*p)) {
			nupper++;
		}
		else if (g_ascii_islower(*p)) {
			nlower++;
		}

		p++;
	}

	if (b64_chars && neqsign <= 2 && nspaces == 0) {
		/* Need more thinking */

		if (part->raw_data.len > 80) {
			if (padeqsign > 0) {
				ret = RSPAMD_CTE_B64;
			}
			else {
				/* We have a large piece of data with no spaces and base64
				 * symbols only, no padding is detected as well...
				 *
				 * There is a small chance that our first 128 characters
				 * are either some garbage or it is a base64 with no padding
				 * (e.g. when it is not needed)
				 */
				if (nupper > 1 && nlower > 1) {
					/*
					 * We have both uppercase and lowercase letters, so it can be
					 * base64
					 */
					ret = RSPAMD_CTE_B64;
				}
				else {
					ret = RSPAMD_CTE_7BIT;
				}
			}
		}
		else {
			if (((end - (const unsigned char *) part->raw_data.begin) + padeqsign) % 4 == 0) {
				if (padeqsign == 0) {
					/*
					 * It can be either base64 or plain text, hard to say
					 * Let's assume that if we have > 1 uppercase it is
					 * likely base64
					 */
					if (nupper > 1 && nlower > 1) {
						ret = RSPAMD_CTE_B64;
					}
					else {
						ret = RSPAMD_CTE_7BIT;
					}
				}
				else {
					ret = RSPAMD_CTE_B64;
				}
			}
			else {
				/* No way */
				if (padeqsign == 1 || padeqsign == 2) {
					ret = RSPAMD_CTE_B64;
				}
				else {
					ret = RSPAMD_CTE_7BIT;
				}
			}
		}
	}
	else if (n8bit == 0) {
		if (neqsign > 2 && nqpencoded > 2) {
			ret = RSPAMD_CTE_QP;
		}
		else {
			ret = RSPAMD_CTE_7BIT;
		}
	}
	else {
		ret = RSPAMD_CTE_8BIT;
	}

	msg_debug_mime("detected cte: %s", rspamd_cte_to_string(ret));

	return ret;
}

/*
 * Whether data has the form of base64: lines of base64 characters only, with
 * no space inside a line, as words of text have
 */
static gboolean
rspamd_mime_data_looks_base64(const char *begin, gsize len)
{
	const unsigned char *p = (const unsigned char *) begin, *end = p + len;
	gboolean line_data = FALSE, line_gap = FALSE;
	gsize nchars = 0;

	for (; p < end; p++) {
		unsigned char c = *p;

		if (c == '\r' || c == '\n') {
			line_data = FALSE;
			line_gap = FALSE;
		}
		else if (c == ' ' || c == '\t') {
			line_gap = line_data;
		}
		else if (g_ascii_isalnum(c) || c == '+' || c == '/' || c == '=') {
			if (line_gap) {
				return FALSE;
			}

			line_data = TRUE;
			nchars++;
		}
		else {
			return FALSE;
		}
	}

	return nchars > 0;
}

/*
 * Whether a part without Content-Transfer-Encoding takes the one of its
 * parent
 */
static gboolean
rspamd_mime_part_takes_parent_cte(const struct rspamd_mime_part *part)
{
	const struct rspamd_mime_part *parent = part->parent_part;

	if (parent == NULL || parent->cte == RSPAMD_CTE_UNKNOWN ||
		(parent->flags & RSPAMD_MIME_PART_MISSING_CTE)) {
		return FALSE;
	}

	if (parent->cte == RSPAMD_CTE_7BIT || parent->cte == RSPAMD_CTE_8BIT) {
		/* These leave the data as it is */
		return TRUE;
	}

	if (parent->part_type != RSPAMD_MIME_PART_MULTIPART) {
		/*
		 * An embedded message is read from the data of its part once
		 * decoded: decoding it again turns it into garbage
		 */
		return FALSE;
	}

	if (part->part_type == RSPAMD_MIME_PART_MULTIPART) {
		/* Its own data is never decoded: it only passes the CTE on */
		return TRUE;
	}

	/*
	 * The children of a multipart are slices of its raw data. RFC 2045 6.4
	 * allows only 7bit, 8bit and binary on a multipart, and mail clients
	 * show its children as they are: decoding them can hide what they show
	 * (base64 turns text into garbage, quoted-printable "=2D=2D" can open
	 * an HTML comment). Broken mailers may still encode the children with
	 * the base64 of the multipart: only data that is all base64 is decoded
	 * then, as a client would show nothing readable of it anyway (base64
	 * followed by a footer is left as it is)
	 */
	if (parent->cte == RSPAMD_CTE_B64) {
		return rspamd_mime_data_looks_base64(part->raw_data.begin, part->raw_data.len);
	}

	return FALSE;
}

static void
rspamd_mime_part_get_cte(struct rspamd_task *task, struct rspamd_mime_part *part,
						 struct rspamd_mime_headers_table *hdrs,
						 gboolean apply_heuristic)
{
	struct rspamd_mime_header *hdr, *cur;
	enum rspamd_cte cte = RSPAMD_CTE_UNKNOWN;
	gboolean parent_propagated = FALSE;

	hdr = rspamd_message_get_header_from_hash(hdrs,
											  "Content-Transfer-Encoding", FALSE);

	if (hdr == NULL) {
		if (rspamd_mime_part_takes_parent_cte(part)) {
			part->cte = part->parent_part->cte;
			parent_propagated = TRUE;

			goto check_cte;
		}

		if (apply_heuristic) {
			part->cte = rspamd_mime_part_get_cte_heuristic(task, part);
			msg_info_task("detected missing CTE for part as: %s",
						  rspamd_cte_to_string(part->cte));
		}

		part->flags |= RSPAMD_MIME_PART_MISSING_CTE;
	}
	else {
		DL_FOREACH(hdr, cur)
		{
			gsize hlen;
			char lc_buf[128];

			hlen = rspamd_mime_cte_strip_comments(cur->value, lc_buf, sizeof(lc_buf));
			rspamd_str_lc(lc_buf, hlen);
			cte = rspamd_mime_parse_cte(lc_buf, hlen);

			if (cte == RSPAMD_CTE_UNKNOWN && cur->decoded != NULL &&
				strstr(cur->value, "=?") != NULL) {
				/* Some readers decode an encoded word here as well */
				hlen = rspamd_mime_cte_strip_comments(cur->decoded, lc_buf, sizeof(lc_buf));
				rspamd_str_lc(lc_buf, hlen);
				cte = rspamd_mime_parse_cte(lc_buf, hlen);
			}

			if (cte != RSPAMD_CTE_UNKNOWN) {
				part->cte = cte;
				break;
			}
		}

	check_cte:
		if (apply_heuristic) {
			if (part->cte == RSPAMD_CTE_UNKNOWN) {
				part->cte = rspamd_mime_part_get_cte_heuristic(task, part);

				msg_info_task("corrected bad CTE for part to: %s",
							  rspamd_cte_to_string(part->cte));
			}
			else if (part->cte == RSPAMD_CTE_B64 ||
					 part->cte == RSPAMD_CTE_QP) {
				/* Additionally check sanity */
				cte = rspamd_mime_part_get_cte_heuristic(task, part);

				if (cte == RSPAMD_CTE_8BIT) {
					msg_info_task(
						"incorrect cte specified for part: %s, %s detected",
						rspamd_cte_to_string(part->cte),
						rspamd_cte_to_string(cte));
					part->cte = cte;
					part->flags |= RSPAMD_MIME_PART_BAD_CTE;
				}
				else if (cte != part->cte && parent_propagated) {
					part->cte = cte;
					msg_info_task("detected missing CTE for part as: %s",
								  rspamd_cte_to_string(part->cte));
				}
			}
			else {
				msg_debug_mime("processed cte: %s",
							   rspamd_cte_to_string(cte));
			}
		}
		else {
			msg_debug_mime("processed cte: %s", rspamd_cte_to_string(cte));
		}
	}
}

static void
rspamd_mime_part_get_cd(struct rspamd_task *task, struct rspamd_mime_part *part)
{
	struct rspamd_mime_header *hdr, *cur;
	struct rspamd_content_disposition *cd = NULL;
	rspamd_ftok_t srch;
	struct rspamd_content_type_param *found;

	hdr = rspamd_message_get_header_from_hash(part->raw_headers,
											  "Content-Disposition", FALSE);


	if (hdr == NULL) {
		cd = rspamd_mempool_alloc0(task->task_pool, sizeof(*cd));
		cd->type = RSPAMD_CT_INLINE;

		/* We can also have content disposition definitions in Content-Type */
		if (part->ct && part->ct->attrs) {
			RSPAMD_FTOK_ASSIGN(&srch, "name");
			found = g_hash_table_lookup(part->ct->attrs, &srch);

			if (!found) {
				RSPAMD_FTOK_ASSIGN(&srch, "filename");
				found = g_hash_table_lookup(part->ct->attrs, &srch);
			}

			if (found) {
				cd->type = RSPAMD_CT_ATTACHMENT;
				memcpy(&cd->filename, &found->value, sizeof(cd->filename));
			}
		}
	}
	else {
		DL_FOREACH(hdr, cur)
		{
			gsize hlen;
			cd = NULL;

			if (cur->value) {
				hlen = strlen(cur->value);
				cd = rspamd_content_disposition_parse(cur->value, hlen,
													  task->task_pool);
			}

			if (cd) {
				/*
				 * We still need to check filename: also when it is no value
				 * readers take (pieces without a first one...), for which they
				 * show the name of Content-Type
				 */
				struct rspamd_content_type_param *cd_fname = NULL;

				if (cd->attrs) {
					RSPAMD_FTOK_ASSIGN(&srch, "filename");
					cd_fname = g_hash_table_lookup(cd->attrs, &srch);
				}

				if (cd->filename.len == 0 ||
					(cd_fname && (cd_fname->flags & RSPAMD_CONTENT_PARAM_NO_VALUE))) {
					if (part->ct && part->ct->attrs) {
						RSPAMD_FTOK_ASSIGN(&srch, "name");
						found = g_hash_table_lookup(part->ct->attrs, &srch);

						if (!found) {
							RSPAMD_FTOK_ASSIGN(&srch, "filename");
							found = g_hash_table_lookup(part->ct->attrs, &srch);
						}

						if (found && (cd->filename.len == 0 ||
									  !(found->flags & RSPAMD_CONTENT_PARAM_NO_VALUE))) {
							cd->type = RSPAMD_CT_ATTACHMENT;
							memcpy(&cd->filename, &found->value,
								   sizeof(cd->filename));
						}
					}
				}

				msg_debug_mime("processed content disposition: %s, file: \"%T\"",
							   cd->lc_data, &cd->filename);
				break;
			}
			else if (part->ct) {
				/*
				 * Even in case of malformed Content-Disposition, we can still
				 * fall back to Content-Type
				 */
				cd = rspamd_mempool_alloc0(task->task_pool, sizeof(*cd));
				cd->type = RSPAMD_CT_INLINE;

				/* We can also have content disposition definitions in Content-Type */
				if (part->ct->attrs) {
					RSPAMD_FTOK_ASSIGN(&srch, "name");
					found = g_hash_table_lookup(part->ct->attrs, &srch);

					if (!found) {
						RSPAMD_FTOK_ASSIGN(&srch, "filename");
						found = g_hash_table_lookup(part->ct->attrs, &srch);
					}

					if (found) {
						cd->type = RSPAMD_CT_ATTACHMENT;
						memcpy(&cd->filename, &found->value, sizeof(cd->filename));
					}
				}
			}
		}
	}

	part->cd = cd;
}

void rspamd_mime_parser_calc_digest(struct rspamd_mime_part *part)
{
	/* Blake2b applied to string 'rspamd' */
	static const unsigned char hash_key[] = {
		0xef,
		0x43,
		0xae,
		0x80,
		0xcc,
		0x8d,
		0xc3,
		0x4c,
		0x6f,
		0x1b,
		0xd6,
		0x18,
		0x1b,
		0xae,
		0x87,
		0x74,
		0x0c,
		0xca,
		0xf7,
		0x8e,
		0x5f,
		0x2e,
		0x54,
		0x32,
		0xf6,
		0x79,
		0xb9,
		0x27,
		0x26,
		0x96,
		0x20,
		0x92,
		0x70,
		0x07,
		0x85,
		0xeb,
		0x83,
		0xf7,
		0x89,
		0xe0,
		0xd7,
		0x32,
		0x2a,
		0xd2,
		0x1a,
		0x64,
		0x41,
		0xef,
		0x49,
		0xff,
		0xc3,
		0x8c,
		0x54,
		0xf9,
		0x67,
		0x74,
		0x30,
		0x1e,
		0x70,
		0x2e,
		0xb7,
		0x12,
		0x09,
		0xfe,
	};

	if (part->parsed_data.len > 0) {
		rspamd_cryptobox_hash(part->digest,
							  part->parsed_data.begin, part->parsed_data.len,
							  hash_key, sizeof(hash_key));
	}
}

static enum rspamd_mime_parse_error
rspamd_mime_parse_normal_part_impl(struct rspamd_task *task,
								   struct rspamd_mime_part *part,
								   struct rspamd_mime_parser_runtime *st,
								   struct rspamd_content_type *ct,
								   GError **err)
{
	rspamd_fstring_t *parsed;
	gssize r;

	g_assert(part != NULL);
	if (!rspamd_mime_parser_check_part_limit(task, err)) {
		return RSPAMD_MIME_PARSE_LIMIT;
	}

	rspamd_mime_part_get_cte(task, part, part->raw_headers, FALSE);
	rspamd_mime_part_get_cd(task, part);

	switch (part->cte) {
	case RSPAMD_CTE_7BIT:
	case RSPAMD_CTE_8BIT:
	case RSPAMD_CTE_UNKNOWN:
		if (part->ct && (part->ct->flags & RSPAMD_CONTENT_TYPE_TEXT)) {
			/* Need to copy text as we have couple of in-place change functions */
			parsed = rspamd_fstring_sized_new(part->raw_data.len);
			parsed->len = part->raw_data.len;
			memcpy(parsed->str, part->raw_data.begin, parsed->len);
			part->parsed_data.begin = parsed->str;
			part->parsed_data.len = parsed->len;
			rspamd_mempool_notify_alloc(task->task_pool, parsed->len);
			rspamd_mempool_add_destructor(task->task_pool,
										  (rspamd_mempool_destruct_t) rspamd_fstring_free, parsed);
		}
		else {
			part->parsed_data.begin = part->raw_data.begin;
			part->parsed_data.len = part->raw_data.len;
		}
		break;
	case RSPAMD_CTE_QP:
		parsed = rspamd_fstring_sized_new(part->raw_data.len);
		r = rspamd_decode_qp_buf(part->raw_data.begin, part->raw_data.len,
								 parsed->str, parsed->allocated);
		if (r != -1) {
			parsed->len = r;
			part->parsed_data.begin = parsed->str;
			part->parsed_data.len = parsed->len;
			rspamd_mempool_notify_alloc(task->task_pool, parsed->len);
			rspamd_mempool_add_destructor(task->task_pool,
										  (rspamd_mempool_destruct_t) rspamd_fstring_free, parsed);
		}
		else {
			msg_info_task("invalid quoted-printable encoded part, assume 8bit");
			if (part->ct) {
				part->ct->flags |= RSPAMD_CONTENT_TYPE_BROKEN;
			}
			part->cte = RSPAMD_CTE_8BIT;
			memcpy(parsed->str, part->raw_data.begin, part->raw_data.len);
			parsed->len = part->raw_data.len;
			part->parsed_data.begin = parsed->str;
			part->parsed_data.len = parsed->len;
			rspamd_mempool_notify_alloc(task->task_pool, parsed->len);
			rspamd_mempool_add_destructor(task->task_pool,
										  (rspamd_mempool_destruct_t) rspamd_fstring_free, parsed);
		}
		break;
	case RSPAMD_CTE_B64:
		parsed = rspamd_fstring_sized_new(part->raw_data.len / 4 * 3 + 12);
		rspamd_cryptobox_base64_decode(part->raw_data.begin,
									   part->raw_data.len,
									   parsed->str, &parsed->len);
		part->parsed_data.begin = parsed->str;
		part->parsed_data.len = parsed->len;
		rspamd_mempool_notify_alloc(task->task_pool, parsed->len);
		rspamd_mempool_add_destructor(task->task_pool,
									  (rspamd_mempool_destruct_t) rspamd_fstring_free, parsed);
		break;
	case RSPAMD_CTE_UUE:
		/* Room for the raw data too: data that does not decode is kept whole */
		parsed = rspamd_fstring_sized_new(MAX(part->raw_data.len,
											  part->raw_data.len / 4 * 3 + 12));
		r = rspamd_decode_uue_buf(part->raw_data.begin, part->raw_data.len,
								  parsed->str, parsed->allocated);
		rspamd_mempool_add_destructor(task->task_pool,
									  (rspamd_mempool_destruct_t) rspamd_fstring_free, parsed);
		if (r != -1) {
			parsed->len = r;
		}
		else {
			msg_info_task("invalid uuencoding in encoded part, assume 8bit");
			if (part->ct) {
				part->ct->flags |= RSPAMD_CONTENT_TYPE_BROKEN;
			}
			part->cte = RSPAMD_CTE_8BIT;
			parsed->len = part->raw_data.len;
			memcpy(parsed->str, part->raw_data.begin, parsed->len);
		}
		rspamd_mempool_notify_alloc(task->task_pool, parsed->len);
		part->parsed_data.begin = parsed->str;
		part->parsed_data.len = parsed->len;
		break;
	default:
		g_assert_not_reached();
	}

	rspamd_mime_parser_register_part(task, part);
	msg_debug_mime("parsed data part %T/%T of length %z (%z orig), %s cte",
				   &part->ct->type, &part->ct->subtype, part->parsed_data.len,
				   part->raw_data.len, rspamd_cte_to_string(part->cte));
	rspamd_mime_parser_calc_digest(part);

	if (ct && (ct->flags & RSPAMD_CONTENT_TYPE_SMIME)) {
		/* A copy: the parser keeps pointers to it */
		gsize content_len = 0;
		char *content = rspamd_smime_signed_content(task->task_pool,
													part->parsed_data.begin,
													part->parsed_data.len,
													&content_len);

		if (content) {
			enum rspamd_mime_parse_error ret;

			msg_debug_mime("found an additional part inside of "
						   "smime structure of type %T/%T; length=%z",
						   &ct->type, &ct->subtype, content_len);

			/*
			 * S/MIME re-enters the parser here without going through
			 * the multipart/message nesting checks, so account for it
			 * explicitly to bound recursion on deeply nested S/MIME.
			 */
			if (rspamd_mime_parser_too_deep(task, st)) {
				return RSPAMD_MIME_PARSE_OK;
			}

			/*
			 * Not a nested body for the leftovers of st: the
			 * detached runtime has no leftovers pass of its own
			 */
			st->nesting++;
			ret = rspamd_mime_parse_detached(task, st, content, content_len, err);
			st->nesting--;

			return ret;
		}
	}

	return RSPAMD_MIME_PARSE_OK;
}

/* The part is registered inside, so it gets the next index of the parts array */
static enum rspamd_mime_parse_error
rspamd_mime_parse_normal_part(struct rspamd_task *task,
							  struct rspamd_mime_part *part,
							  struct rspamd_mime_parser_runtime *st,
							  struct rspamd_content_type *ct,
							  GError **err)
{
	struct rspamd_worker_activity_scope act_scope;
	enum rspamd_mime_parse_error ret;

	RSPAMD_TASK_STEP_ENTER(&act_scope, task, MESSAGE_FIELD(task, parts)->len, "mime_part_decode");
	ret = rspamd_mime_parse_normal_part_impl(task, part, st, ct, err);
	rspamd_worker_activity_leave(&act_scope);

	return ret;
}

static void
rspamd_mime_headers_process_step(struct rspamd_task *task,
								 struct rspamd_mime_headers_table *target,
								 struct rspamd_mime_header **order_ptr,
								 const char *in, gsize len,
								 gboolean check_newlines)
{
	struct rspamd_worker_activity_scope act_scope;

	RSPAMD_TASK_STEP_ENTER(&act_scope, task, -1, "mime_headers");
	rspamd_mime_headers_process(task, target, order_ptr, in, len, check_newlines);
	rspamd_worker_activity_leave(&act_scope);
}

/*
 * Readers do not agree on a CR that is not followed by LF: it is a line break,
 * a piece of the next one (\r\r\n) or a usual character. In headers that decides
 * what they are and where they end, so whatever is chosen here, other readers
 * can show what has not been scanned: such a message is flagged. If there is no
 * LF in the whole message, then CR is its line break and nothing is ambiguous.
 */
static void
rspamd_mime_check_bare_cr(struct rspamd_task *task,
						  struct rspamd_mime_parser_runtime *st,
						  const char *p, const char *hdrs_end, const char *end)
{
	if (!st->root->has_lf) {
		return;
	}

	while (p < hdrs_end && (p = memchr(p, '\r', hdrs_end - p)) != NULL) {
		if (p + 1 == end || p[1] != '\n') {
			msg_debug_mime("bare CR in headers at offset %uz",
						   (gsize) (p - st->start));
			task->flags |= RSPAMD_TASK_FLAG_BROKEN_MIME;
			break;
		}

		p += 2;
	}
}

static goffset
rspamd_mime_find_eoh(struct rspamd_task *task,
					 struct rspamd_mime_parser_runtime *st,
					 GString *str, goffset *body_start)
{
	goffset hdr_pos = rspamd_string_find_eoh(str, body_start);

	/* The empty line is checked too; if there is none, all lines are headers */
	rspamd_mime_check_bare_cr(task, st, str->str,
							  str->str + (hdr_pos == -1 ? (goffset) str->len : *body_start),
							  str->str + str->len);

	return hdr_pos;
}

/*
 * Whether the decoded data of a part is binary: more than 1/32 of its first
 * `limit` bytes are control characters that text does not use. 8bit bytes do
 * not count, so text in any charset passes, valid or not
 */
static gboolean
rspamd_mime_part_data_is_binary(const struct rspamd_mime_part *part, gsize limit)
{
	const unsigned char *p = (const unsigned char *) part->parsed_data.begin;
	gsize len = MIN(part->parsed_data.len, limit), nctrl = 0;

	for (gsize i = 0; i < len; i++) {
		unsigned char c = p[i];

		/* Tab, line breaks, and ESC/SO/SI that ISO-2022 charsets use */
		if ((c < 0x20 && c != '\t' && c != '\n' && c != '\v' && c != '\f' &&
			 c != '\r' && c != 0x0e && c != 0x0f && c != 0x1b) ||
			c == 0x7f) {
			nctrl++;
		}
	}

	return nctrl * 32 > len;
}

/*
 * Whether a part is a file whose name has the extension `ext`: a part with
 * "Content-Disposition: attachment" (a name= parameter alone does not keep a
 * text part from being shown inline), or a part without Content-Type, where
 * the name is all a mail client has
 */
static gboolean
rspamd_mime_part_attached_as(const struct rspamd_mime_part *part, const char *ext)
{
	const rspamd_ftok_t *fn;
	gsize ext_len;

	if (ext == NULL || part->cd == NULL) {
		return FALSE;
	}

	if (!(part->ct && (part->ct->flags & RSPAMD_CONTENT_TYPE_MISSING)) &&
		(part->cd->type != RSPAMD_CT_ATTACHMENT ||
		 rspamd_message_get_header_from_hash(part->raw_headers,
											 "Content-Disposition", FALSE) == NULL)) {
		return FALSE;
	}

	fn = &part->cd->filename;
	ext_len = strlen(ext);
	/* Trailing dots and spaces, which Windows drops from file names */
	gsize fn_len = fn->len;

	while (fn_len > 0 && (fn->begin[fn_len - 1] == '.' || fn->begin[fn_len - 1] == ' ')) {
		fn_len--;
	}

	if (ext_len == 0 || fn_len <= ext_len) {
		return FALSE;
	}

	return fn->begin[fn_len - ext_len - 1] == '.' &&
		   g_ascii_strncasecmp(fn->begin + fn_len - ext_len, ext, ext_len) == 0;
}

/*
 * Whether clients show a part in the message, not as a file attached with
 * "Content-Disposition: attachment" (an image that the HTML shows by its
 * Content-ID is known only once the HTML is read)
 */
static gboolean
rspamd_mime_part_shown_inline(const struct rspamd_mime_part *part)
{
	return !(part->cd && part->cd->type == RSPAMD_CT_ATTACHMENT &&
			 rspamd_message_get_header_from_hash(part->raw_headers, "Content-Disposition", FALSE));
}

/* Run lua_magic.detect_mime_part for a decoded normal part and maybe promote to message */
static enum rspamd_mime_parse_error
rspamd_mime_maybe_detect_type(struct rspamd_task *task,
							  struct rspamd_mime_part *npart,
							  struct rspamd_mime_parser_runtime *st,
							  GError **err)
{
	lua_State *L = NULL;
	int old_top = -1, err_idx;
	gboolean promote_to_message = FALSE;


	if (task->cfg) {
		L = task->cfg->lua_state;
	}

	if (L && task->cfg->mime_parser_cfg &&
		rspamd_mime_parser_get_lua_magic_cbref(task->cfg->mime_parser_cfg) != -1) {
		msg_debug_mime("will call lua_magic.detect_mime_part for part #%ud", npart->part_number);
		old_top = lua_gettop(L);
		lua_pushcfunction(L, &rspamd_lua_traceback);
		err_idx = lua_gettop(L);
		lua_rawgeti(L, LUA_REGISTRYINDEX,
					rspamd_mime_parser_get_lua_magic_cbref(task->cfg->mime_parser_cfg));

		struct rspamd_mime_part **pmime;
		struct rspamd_task **ptask;

		pmime = lua_newuserdata(L, sizeof(struct rspamd_mime_part *));
		rspamd_lua_setclass(L, rspamd_mimepart_classname, -1);
		*pmime = npart;
		ptask = lua_newuserdata(L, sizeof(struct rspamd_task *));
		rspamd_lua_setclass(L, rspamd_task_classname, -1);
		*ptask = task;

		struct rspamd_worker_activity_scope act_scope;

		RSPAMD_TASK_STEP_ENTER(&act_scope, task, npart->part_number, "lua_magic_pass1");
		int magic_rc = lua_pcall(L, 2, 2, err_idx);
		rspamd_worker_activity_leave(&act_scope);

		if (magic_rc != 0) {
			msg_err_task("cannot detect type (lua_magic): %s", lua_tostring(L, -1));
		}
		else {
			msg_debug_mime("called lua_magic.detect_mime_part for part #%ud", npart->part_number);
			/* Stack: [traceback][ext][table] */
			if (lua_istable(L, -1)) {
				/* detected_ext */
				if (lua_isstring(L, -2)) {
					npart->detected_ext = rspamd_mempool_strdup(task->task_pool,
																lua_tostring(L, -2));
				}

				/* detected_ct */
				lua_pushstring(L, "ct");
				lua_gettable(L, -2);

				if (lua_isstring(L, -1)) {
					const char *mb = lua_tostring(L, -1);

					if (mb) {
						rspamd_ftok_t srch;

						srch.begin = mb;
						srch.len = strlen(mb);
						npart->detected_ct = rspamd_content_type_parse(srch.begin,
																	   srch.len,
																	   task->task_pool);
					}
				}

				lua_pop(L, 1);

				/* detected_type and promotion */
				lua_pushstring(L, "type");
				lua_gettable(L, -2);

				if (lua_isstring(L, -1)) {
					const char *t = lua_tostring(L, -1);
					if (t) {
						npart->detected_type = rspamd_mempool_strdup(task->task_pool, t);
						if (strcmp(t, "message") == 0) {
							promote_to_message = TRUE;
						}
					}
				}

				lua_pop(L, 1);

				/* no_text flag */
				lua_pushstring(L, "no_text");
				lua_gettable(L, -2);

				if (lua_isboolean(L, -1)) {
					if (!!lua_toboolean(L, -1)) {
						npart->flags |= RSPAMD_MIME_PART_NO_TEXT_EXTRACTION;
					}
				}

				lua_pop(L, 1);

				/* ext fallback for promotion */
				if (!promote_to_message && lua_isstring(L, -2)) {
					const char *ext = lua_tostring(L, -2);
					if (ext && g_ascii_strcasecmp(ext, "eml") == 0) {
						promote_to_message = TRUE;
					}
				}
			}
		}

		lua_settop(L, old_top);
	}
	else {
		int cbref = -1;
		if (task->cfg && task->cfg->mime_parser_cfg) {
			cbref = rspamd_mime_parser_get_lua_magic_cbref(task->cfg->mime_parser_cfg);
		}
		msg_debug_mime("skip lua_magic for part #%ud: L=%p, cbref=%d",
					   npart->part_number, (void *) L, cbref);
	}

	/* A format that lua_magic recognised, other than text */
	gboolean known_format = npart->detected_type &&
							strcmp(npart->detected_type, "text") != 0;

	if (npart->ct && (npart->ct->flags & RSPAMD_CONTENT_TYPE_MISSING) &&
		(npart->ct->flags & RSPAMD_CONTENT_TYPE_TEXT) &&
		!promote_to_message && !known_format &&
		(npart->cte == RSPAMD_CTE_8BIT || npart->cte == RSPAMD_CTE_UNKNOWN) &&
		rspamd_str_has_8bit(npart->raw_data.begin, npart->raw_data.len) &&
		rspamd_fast_utf8_validate(npart->raw_data.begin, npart->raw_data.len) != 0) {
		/*
		 * Text without a charset: only ASCII and UTF-8 can be read as they
		 * are, anything else is broken. It is still processed as text, with
		 * a guessed charset, as one bad byte must not hide the text from the
		 * checks. A file of a known format (x.pdf) has no charset to miss.
		 */
		npart->ct->flags |= RSPAMD_CONTENT_TYPE_BROKEN;
	}

	if (npart->ct && (npart->ct->flags & RSPAMD_CONTENT_TYPE_TEXT) &&
		!promote_to_message &&
		(known_format || (npart->flags & RSPAMD_MIME_PART_NO_TEXT_EXTRACTION))) {
		rspamd_ftok_t plain_tok, html_tok;

		RSPAMD_FTOK_ASSIGN(&plain_tok, "plain");
		RSPAMD_FTOK_ASSIGN(&html_tok, "html");

		/*
		 * Readable text/plain or text/html, declared or by default, is shown
		 * as text by mail clients. A signature that lua_magic finds in it
		 * ("GIF89a", "%PDF-1.4" in the first KB, "<?xml", "BEGIN:VCALENDAR")
		 * must not make it an image, a document or data without text: that
		 * would hide its text and URLs. The content modules still read such a
		 * part, without taking it over, and what lua_magic found is kept for
		 * the other checks. Binary data (a real image or PDF sent as text,
		 * checked over 64 KB, as images often start with readable metadata)
		 * and an attachment named as what was found (x.pdf holding a PDF)
		 * are files of that type, as before. Formats that are text (XML, SVG,
		 * CSV, iCalendar, vCard) have no binary form: control bytes added to
		 * them do not make them a file. A binary part still read as a file
		 * is shown as text by clients, so the URLs in it are read.
		 */
		if ((rspamd_ftok_casecmp(&npart->ct->subtype, &plain_tok) == 0 ||
			 rspamd_ftok_casecmp(&npart->ct->subtype, &html_tok) == 0) &&
			!rspamd_mime_part_attached_as(npart, npart->detected_ext)) {
			gboolean text_format = (npart->detected_type &&
									strcmp(npart->detected_type, "text") == 0) ||
								   (npart->detected_ext &&
									g_ascii_strcasecmp(npart->detected_ext, "svg") == 0);

			if (text_format || !rspamd_mime_part_data_is_binary(npart, 65536)) {
				msg_debug_mime("part #%ud is text, not %s",
							   npart->part_number,
							   npart->detected_ext ? npart->detected_ext : "(unknown)");
				npart->detected_type = rspamd_mempool_strdup(task->task_pool, "text");
				npart->flags &= ~RSPAMD_MIME_PART_NO_TEXT_EXTRACTION;
				npart->flags |= RSPAMD_MIME_PART_TEXT_CONTENT;
			}
			else if (rspamd_mime_part_shown_inline(npart)) {
				npart->flags |= RSPAMD_MIME_PART_SHOWN_AS_TEXT;
			}
		}
	}

	/* Fallback: if nothing detected but declared CT is text, set detected_type to text */
	if (npart->detected_type == NULL && npart->ct &&
		(npart->ct->flags & RSPAMD_CONTENT_TYPE_TEXT)) {
		npart->detected_type = rspamd_mempool_strdup(task->task_pool, "text");
	}

	if (promote_to_message) {
		enum rspamd_mime_parse_error ret;

		msg_debug_mime("treat part as embedded message (lua_magic)");
		npart->part_type = RSPAMD_MIME_PART_MESSAGE;
		st->nesting++;
		ret = rspamd_mime_parse_message(task, npart, st, err);
		st->nesting--;

		return ret;
	}

	return RSPAMD_MIME_PARSE_OK;
}

struct rspamd_mime_multipart_cbdata {
	struct rspamd_task *task;
	struct rspamd_mime_part *multipart;
	struct rspamd_mime_parser_runtime *st;
	const char *part_start;
	rspamd_ftok_t *cur_boundary;
	uint64_t bhash;
	/* The declared boundary as it is written, NULL if it is guessed */
	const char *exact_boundary;
	gsize exact_blen;
	/* The current part as a strict reader delimits it, see the strict view */
	const char *strict_start;
	gboolean strict_differs;
	/* Readers that match the start of a line only have seen a close delimiter */
	gboolean prefix_closed;
	GError **err;
};

static enum rspamd_mime_parse_error
rspamd_mime_process_multipart_node(struct rspamd_task *task,
								   struct rspamd_mime_parser_runtime *st,
								   struct rspamd_mime_part *multipart,
								   const char *start, const char *end,
								   gboolean is_finished,
								   GError **err)
{
	struct rspamd_content_type *ct, *sel = NULL;
	struct rspamd_mime_header *hdr = NULL, *cur;
	struct rspamd_mime_part *npart;
	GString str;
	goffset hdr_pos, body_pos;
	/* The empty line that ends no headers is not a part of the body */
	gsize empty_hdrs_len = 0;
	enum rspamd_mime_parse_error ret = RSPAMD_MIME_PARSE_FATAL;

	if (start == NULL || end == NULL || start >= end) {
		return RSPAMD_MIME_PARSE_NO_PART;
	}

	str.str = (char *) start;
	str.len = end - start;

	if (*start == '\n' || *start == '\r') {
		/*
		 * We have a part that starts from newline which means that
		 * there are completely no headers in this part,
		 * hence we assume it as a text part
		 */
		hdr_pos = 0;
		body_pos = 0;
		empty_hdrs_len = (*start == '\r' && start + 1 < end && start[1] == '\n') ? 2 : 1;

		if (!is_finished) {
			/* Ignore garbage */
			const char *p = start;
			gboolean seen_something = FALSE;

			while (p < end) {
				if (g_ascii_isalnum(*p)) {
					seen_something = TRUE;
					break;
				}
				p++;
			}

			if (!seen_something) {
				return RSPAMD_MIME_PARSE_NO_PART;
			}
		}
	}
	else if (is_finished) {
		hdr_pos = rspamd_mime_find_eoh(task, st, &str, &body_pos);
	}
	else {
		hdr_pos = rspamd_string_find_eoh(&str, &body_pos);
	}

	/* A leftover is likely a text after a line that looks like a delimiter */
	if (is_finished) {
		/* The end of the delimiter line, and the empty line if it ends no headers */
		rspamd_mime_check_bare_cr(task, st, start > st->start ? start - 1 : start,
								  start + empty_hdrs_len, end);
	}

	npart = rspamd_mempool_alloc0(task->task_pool,
								  sizeof(struct rspamd_mime_part));
	npart->parent_part = multipart;
	npart->raw_headers = rspamd_mime_parser_new_headers(task);
	npart->headers_order = NULL;

	if (multipart) {
		if (multipart->specific.mp->children == NULL) {
			multipart->specific.mp->children = g_ptr_array_sized_new(2);
		}

		g_ptr_array_add(multipart->specific.mp->children, npart);
	}

	if (hdr_pos > 0 && hdr_pos < str.len) {
		npart->raw_headers_str = str.str;
		npart->raw_headers_len = hdr_pos;
		npart->raw_data.begin = start + body_pos;
		npart->raw_data.len = (end - start) - body_pos;

		if (npart->raw_headers_len > 0) {
			rspamd_mime_headers_process_step(task, npart->raw_headers,
											 &npart->headers_order,
											 npart->raw_headers_str,
											 npart->raw_headers_len,
											 FALSE);

			/* Preserve the natural order */
			if (npart->headers_order) {
				LL_REVERSE2(npart->headers_order, ord_next);
			}
		}

		hdr = rspamd_message_get_header_from_hash(npart->raw_headers,
												  "Content-Type", FALSE);
	}
	else {
		npart->raw_headers_str = 0;
		npart->raw_headers_len = 0;
		npart->raw_data.begin = start + empty_hdrs_len;
		npart->raw_data.len = (end - start) - empty_hdrs_len;
	}


	if (hdr != NULL) {
		DL_FOREACH(hdr, cur)
		{
			if (!cur->value) {
				continue;
			}

			ct = rspamd_content_type_parse(cur->value, strlen(cur->value),
										   task->task_pool);

			/* Here we prefer multipart content-type or any content-type */
			if (ct) {
				if (sel == NULL) {
					sel = ct;
				}
				else if (ct->flags & RSPAMD_CONTENT_TYPE_MULTIPART) {
					sel = ct;
				}
			}
		}
	}

	if (sel == NULL) {
		rspamd_ftok_t digest_tok;

		RSPAMD_FTOK_ASSIGN(&digest_tok, "digest");
		sel = rspamd_mempool_alloc0(task->task_pool, sizeof(*sel));

		if (multipart && multipart->ct &&
			rspamd_ftok_casecmp(&multipart->ct->subtype, &digest_tok) == 0) {
			/* RFC 2046 5.1.5: the default in a digest is an embedded message */
			RSPAMD_FTOK_ASSIGN(&sel->type, "message");
			RSPAMD_FTOK_ASSIGN(&sel->subtype, "rfc822");
			sel->flags = RSPAMD_CONTENT_TYPE_MESSAGE;
		}
		else {
			/*
			 * RFC 2046 5.1: the default is text/plain, as for a message
			 * without Content-Type, and it is text the same way: a few
			 * bytes that do not look like text must not hide it
			 */
			RSPAMD_FTOK_ASSIGN(&sel->type, "text");
			RSPAMD_FTOK_ASSIGN(&sel->subtype, "plain");
			sel->flags = RSPAMD_CONTENT_TYPE_TEXT | RSPAMD_CONTENT_TYPE_MISSING;
		}
	}

	npart->ct = sel;

	/*
	 * Nesting is the depth of the current container: it must be restored once
	 * the child is done, or every sibling container adds to it
	 */
	if (sel->flags & RSPAMD_CONTENT_TYPE_MULTIPART) {
		npart->part_type = RSPAMD_MIME_PART_MULTIPART;
		npart->specific.mp = rspamd_mempool_alloc0(task->task_pool,
												   sizeof(struct rspamd_mime_multipart));
		memcpy(&npart->specific.mp->boundary, &sel->orig_boundary,
			   sizeof(rspamd_ftok_t));
		st->nesting++;
		ret = rspamd_mime_parse_multipart_part(task, npart, st, err);
		st->nesting--;
	}
	else if (sel->flags & RSPAMD_CONTENT_TYPE_MESSAGE) {
		npart->part_type = RSPAMD_MIME_PART_MESSAGE;
		st->nesting++;

		if ((ret = rspamd_mime_parse_normal_part(task, npart, st, sel, err)) == RSPAMD_MIME_PARSE_OK) {
			ret = rspamd_mime_parse_message(task, npart, st, err);
		}

		st->nesting--;
	}
	else {
		/* First, decode the part normally */
		ret = rspamd_mime_parse_normal_part(task, npart, st, sel, err);

		if (ret == RSPAMD_MIME_PARSE_OK) {
			gboolean binary_start = (sel->flags & RSPAMD_CONTENT_TYPE_MISSING) &&
									rspamd_mime_part_data_is_binary(npart, 4096);

			if (binary_start) {
				/*
				 * The text/plain default of a child does not hold for data
				 * that starts as binary (an attachment without Content-Type).
				 * Only the start counts: junk after the text a client shows
				 * first must not hide that text. A whole message without
				 * Content-Type is always read as text, as before
				 */
				sel->flags &= ~RSPAMD_CONTENT_TYPE_TEXT;
			}

			/* Always try to detect type after normal parse */
			ret = rspamd_mime_maybe_detect_type(task, npart, st, err);

			if (binary_start && ret == RSPAMD_MIME_PARSE_OK &&
				npart->part_type != RSPAMD_MIME_PART_MESSAGE &&
				!rspamd_mime_part_attached_as(npart, npart->detected_ext) &&
				rspamd_mime_part_shown_inline(npart)) {
				/* Clients still show it as text, so its links are read */
				npart->flags |= RSPAMD_MIME_PART_SHOWN_AS_TEXT;
			}
		}
	}

	return ret;
}

static enum rspamd_mime_parse_error
rspamd_mime_parse_multipart_cb(struct rspamd_task *task,
							   struct rspamd_mime_part *multipart,
							   struct rspamd_mime_parser_runtime *st,
							   struct rspamd_mime_multipart_cbdata *cb,
							   struct rspamd_mime_boundary *b)
{
	const char *pos = st->start + b->boundary;
	enum rspamd_mime_parse_error ret;

	task = cb->task;

	/* Now check boundary */
	if (!cb->part_start) {
		if (b->start < 0) {
			/*
			 * Closed before any part has started: nothing to parse. The
			 * leftovers pass looks at the whole buffer then (no boundary
			 * starts at offset 0), without pointing before it
			 */
			st->pos = st->start;

			return RSPAMD_MIME_PARSE_OK;
		}

		cb->part_start = st->start + b->start;
		st->pos = cb->part_start;
	}
	else {
		/*
		 * We have seen the start of the boundary,
		 * but it might be unsuitable (e.g. in broken headers)
		 */
		if (cb->part_start < pos && cb->cur_boundary) {
			const char *part_end = pos;

			if (b->start >= 0) {
				/*
				 * RFC 2046, 5.1.1: the CRLF preceding the boundary delimiter
				 * belongs to the delimiter, not to the encapsulated part
				 */
				if (part_end > cb->part_start && *(part_end - 1) == '\n') {
					part_end--;
				}
				if (part_end > cb->part_start && *(part_end - 1) == '\r') {
					part_end--;
				}
			}

			ret = rspamd_mime_process_multipart_node(task, cb->st,
													 cb->multipart, cb->part_start, part_end, TRUE, cb->err);

			/*
			 * An empty part (two delimiters separated by a line break only)
			 * has nothing to parse, but the parts after it must still be parsed
			 */
			if (ret != RSPAMD_MIME_PARSE_OK && ret != RSPAMD_MIME_PARSE_NO_PART) {
				return ret;
			}

			if (b->start > 0) {
				/* Go towards the next part */
				cb->part_start = st->start + b->start;
				cb->st->pos = cb->part_start;
			}
		}
		else {
			/* We have an empty boundary, do nothing */
		}
	}

	return RSPAMD_MIME_PARSE_OK;
}

/*
 * Readers do not agree on what a delimiter line is. This parser, like some
 * mail clients, takes a bare CR as the line break before it and compares the
 * boundary without case; others follow RFC 2046 to the letter (CRLF or LF,
 * then the boundary byte for byte) and see no delimiter there.
 */
static gboolean
rspamd_mime_boundary_is_strict(struct rspamd_mime_parser_runtime *st,
							   struct rspamd_mime_multipart_cbdata *cb,
							   const struct rspamd_mime_boundary *b)
{
	const char *p = st->start + b->boundary;

	if (cb->exact_boundary == NULL) {
		/* Nothing is declared, so there is nothing to be strict about */
		return TRUE;
	}

	if (b->boundary > 0 && *(p - 1) != '\n') {
		return FALSE;
	}

	/* The hash has matched, so the line is that long; do not rely on it */
	if (b->boundary < 0 || (gsize) (st->end - p) < cb->exact_blen + 2) {
		return FALSE;
	}

	return memcmp(p + 2, cb->exact_boundary, cb->exact_blen) == 0;
}

/*
 * Marks a candidate as a delimiter that some multipart has used. A runtime of
 * an embedded message has copies of the candidates of the runtime that
 * contains its buffer: the same lines are marked there as well.
 */
static void
rspamd_mime_boundary_mark_used(struct rspamd_mime_parser_runtime *st,
							   struct rspamd_mime_boundary *b)
{
	goffset off = b->boundary;

	b->flags |= RSPAMD_MIME_BOUNDARY_FLAG_USED;

	while (st->parent != NULL && st->parent->boundaries != NULL) {
		struct rspamd_mime_parser_runtime *parent = st->parent;
		unsigned int left = 0, right = parent->boundaries->len;

		off += st->start - parent->start;

		while (left < right) {
			unsigned int mid = left + (right - left) / 2;

			if (g_array_index(parent->boundaries, struct rspamd_mime_boundary, mid).boundary < off) {
				left = mid + 1;
			}
			else {
				right = mid;
			}
		}

		if (left < parent->boundaries->len) {
			struct rspamd_mime_boundary *pb = &g_array_index(parent->boundaries,
															 struct rspamd_mime_boundary, left);

			if (pb->boundary == off) {
				pb->flags |= RSPAMD_MIME_BOUNDARY_FLAG_USED;
			}
		}

		st = parent;
	}
}

/*
 * Parses [start, end) as one more child of the multipart: the reading of some
 * mail clients, which differs from the one that has been parsed. The number
 * of such readings is limited for a message, as each one parses its content
 * once more.
 */
static enum rspamd_mime_parse_error
rspamd_mime_multipart_extra_view(struct rspamd_task *task,
								 struct rspamd_mime_parser_runtime *st,
								 struct rspamd_mime_multipart_cbdata *cb,
								 const char *start, const char *end)
{
	enum rspamd_mime_parse_error ret;
	struct rspamd_mime_parser_runtime *root = st->root;
	const char *saved_pos;

	if (end <= start) {
		return RSPAMD_MIME_PARSE_OK;
	}

	if (root->extra_views >= max_extra_views) {
		if (!root->extra_limit_reached) {
			msg_warn_task("limit of %ud MIME parts with ambiguous delimiters "
						  "is reached; the remaining ones are read in one way",
						  max_extra_views);
			root->extra_limit_reached = TRUE;
			task->flags |= RSPAMD_TASK_FLAG_BROKEN_HEADERS;
		}

		return RSPAMD_MIME_PARSE_OK;
	}

	root->extra_views++;
	msg_debug_mime("parse %uz bytes once more, as other readers delimit them",
				   (gsize) (end - start));

	/* The parts parsed before have set the position; a nested multipart moves it */
	saved_pos = st->pos;
	ret = rspamd_mime_process_multipart_node(task, st, cb->multipart,
											 start, end, TRUE, cb->err);
	st->pos = saved_pos;

	if (ret == RSPAMD_MIME_PARSE_NO_PART) {
		ret = RSPAMD_MIME_PARSE_OK;
	}

	return ret;
}

/* The line break before a delimiter is a part of the delimiter */
static const char *
rspamd_mime_trim_delimiter_eol(const char *start, const char *end)
{
	if (end > start && *(end - 1) == '\n') {
		end--;
	}
	if (end > start && *(end - 1) == '\r') {
		end--;
	}

	return end;
}

/*
 * A part with a delimiter that only lenient readers accept has been split at
 * it. Strict readers show (and decode) it whole, so it is parsed whole as
 * well, or what they give to a user is never scanned as it is.
 */
static enum rspamd_mime_parse_error
rspamd_mime_multipart_strict_view(struct rspamd_task *task,
								  struct rspamd_mime_parser_runtime *st,
								  struct rspamd_mime_multipart_cbdata *cb,
								  const char *end, gboolean trim_eol)
{
	const char *start = cb->strict_start;
	gboolean differs = cb->strict_differs;

	cb->strict_start = NULL;
	cb->strict_differs = FALSE;

	if (start == NULL || !differs) {
		return RSPAMD_MIME_PARSE_OK;
	}

	if (trim_eol) {
		end = rspamd_mime_trim_delimiter_eol(start, end);
	}

	return rspamd_mime_multipart_extra_view(task, st, cb, start, end);
}

/*
 * RFC 2046, 5.1.1: a delimiter line only has to begin with the boundary, and
 * some readers (IMAP servers that give the structure of a message to mail
 * clients among them) take `--boundaryANYTHING' as a delimiter. Others, as
 * this parser, want the whole line to match. The candidates [from, to) lie
 * between two delimiters that all readers accept, in the part
 * [seg_start, seg_end), or in the preamble if seg_start is NULL. The pieces
 * that the ones beginning with the boundary cut it into are parsed as well.
 * A line that is a delimiter of a nested multipart does not count: what
 * follows it has been parsed as a part, and such boundaries are legitimate.
 * `--boundary--ANYTHING' ends the multipart for these readers: they show
 * nothing of what follows it.
 */
static enum rspamd_mime_parse_error
rspamd_mime_multipart_prefix_view(struct rspamd_task *task,
								  struct rspamd_mime_parser_runtime *st,
								  struct rspamd_mime_multipart_cbdata *cb,
								  unsigned int from, unsigned int to,
								  const char *seg_start, const char *seg_end,
								  gboolean trim_eol)
{
	enum rspamd_mime_parse_error ret;
	const char *piece_start = seg_start;
	gboolean found = FALSE;

	if (cb->exact_boundary == NULL || cb->prefix_closed) {
		return RSPAMD_MIME_PARSE_OK;
	}

	for (unsigned int k = from; k < to && k < st->boundaries->len; k++) {
		/* Parsing a piece may not add candidates, but does not have to keep them */
		const struct rspamd_mime_boundary *cur = &g_array_index(st->boundaries,
																struct rspamd_mime_boundary, k);
		const char *p = st->start + cur->boundary;

		if (p >= seg_end) {
			break;
		}

		if ((cur->flags & RSPAMD_MIME_BOUNDARY_FLAG_USED) ||
			(gsize) (seg_end - p) < cb->exact_blen + 2 ||
			(seg_start != NULL && p < seg_start) ||
			memcmp(p + 2, cb->exact_boundary, cb->exact_blen) != 0) {
			continue;
		}

		if (piece_start != NULL && piece_start < p) {
			ret = rspamd_mime_multipart_extra_view(task, st, cb, piece_start,
												   rspamd_mime_trim_delimiter_eol(piece_start, p));

			if (ret != RSPAMD_MIME_PARSE_OK) {
				return ret;
			}
		}

		found = TRUE;
		p += cb->exact_blen + 2;

		if (seg_end - p >= 2 && p[0] == '-' && p[1] == '-') {
			cb->prefix_closed = TRUE;

			return RSPAMD_MIME_PARSE_OK;
		}

		/* The next piece starts after this line, whatever else is on it */
		while (p < seg_end && *p != '\r' && *p != '\n') {
			p++;
		}
		if (p < seg_end && *p == '\r') {
			p++;
		}
		if (p < seg_end && *p == '\n') {
			p++;
		}

		piece_start = p;
	}

	if (!found || piece_start >= seg_end) {
		return RSPAMD_MIME_PARSE_OK;
	}

	if (trim_eol) {
		seg_end = rspamd_mime_trim_delimiter_eol(piece_start, seg_end);
	}

	return rspamd_mime_multipart_extra_view(task, st, cb, piece_start, seg_end);
}

static int
rspamd_mime_boundary_ref_cmp(const void *a, const void *b)
{
	const struct rspamd_mime_boundary_ref *ra = a, *rb = b;

	if (ra->hash != rb->hash) {
		return ra->hash < rb->hash ? -1 : 1;
	}

	if (ra->idx != rb->idx) {
		return ra->idx < rb->idx ? -1 : 1;
	}

	return 0;
}

static void
rspamd_mime_boundary_index_free(struct rspamd_mime_boundary_index *bi)
{
	if (bi) {
		g_free(bi->refs);
		g_free(bi->next);
		g_free(bi);
	}
}

static struct rspamd_mime_boundary_index *
rspamd_mime_boundary_index_new(GArray *boundaries)
{
	struct rspamd_mime_boundary_index *bi = g_malloc(sizeof(*bi));
	unsigned int i, n = 0;

	/* A candidate matches both its hash and its closed hash */
	bi->refs = g_malloc_n(boundaries->len * 2 + 1, sizeof(*bi->refs));

	for (i = 0; i < boundaries->len; i++) {
		const struct rspamd_mime_boundary *b = &g_array_index(boundaries,
															  struct rspamd_mime_boundary, i);

		bi->refs[n].hash = b->hash;
		bi->refs[n].idx = i;
		n++;

		if (b->closed_hash != 0 && b->closed_hash != b->hash) {
			bi->refs[n].hash = b->closed_hash;
			bi->refs[n].idx = i;
			n++;
		}
	}

	qsort(bi->refs, n, sizeof(*bi->refs), rspamd_mime_boundary_ref_cmp);
	bi->next = g_malloc_n(n + 1, sizeof(*bi->next));

	for (i = 0; i <= n; i++) {
		bi->next[i] = i;
	}

	bi->nrefs = n;
	bi->nboundaries = boundaries->len;

	return bi;
}

/* The first ref at or after k that is still worth checking */
static unsigned int
rspamd_mime_boundary_index_next(struct rspamd_mime_boundary_index *bi,
								unsigned int k)
{
	unsigned int root = k, t;

	while (bi->next[root] != root) {
		root = bi->next[root];
	}

	/* Point every ref on the way to the result, so the walk is not repeated */
	while (bi->next[k] != root) {
		t = bi->next[k];
		bi->next[k] = root;
		k = t;
	}

	return root;
}

/*
 * Returns the first candidate at or after `from` that matches `hash` either as
 * its hash or as its closed hash (like the linear scan does), or the number of
 * candidates if there is none
 */
static unsigned int
rspamd_mime_boundary_index_find(struct rspamd_mime_parser_runtime *st,
								uint64_t hash, unsigned int from)
{
	struct rspamd_mime_boundary_index *bi = st->bindex;
	unsigned int left = 0, right, k;

	if (bi == NULL || bi->nboundaries != st->boundaries->len) {
		rspamd_mime_boundary_index_free(bi);
		bi = rspamd_mime_boundary_index_new(st->boundaries);
		st->bindex = bi;
	}

	right = bi->nrefs;

	while (left < right) {
		unsigned int mid = left + (right - left) / 2;
		const struct rspamd_mime_boundary_ref *r = &bi->refs[mid];

		if (r->hash < hash || (r->hash == hash && r->idx < from)) {
			left = mid + 1;
		}
		else {
			right = mid;
		}
	}

	for (k = rspamd_mime_boundary_index_next(bi, left);
		 k < bi->nrefs && bi->refs[k].hash == hash;
		 k = rspamd_mime_boundary_index_next(bi, k + 1)) {
		const struct rspamd_mime_boundary *b = &g_array_index(st->boundaries,
															  struct rspamd_mime_boundary, bi->refs[k].idx);

		if (b->hash == hash || b->closed_hash == hash) {
			return bi->refs[k].idx;
		}

		/*
		 * Another part has un-closed this candidate since (its hash is now its
		 * closed hash), so it never matches this hash again
		 */
		bi->next[k] = k + 1;
	}

	return st->boundaries->len;
}

static enum rspamd_mime_parse_error
rspamd_multipart_boundaries_filter(struct rspamd_task *task,
								   struct rspamd_mime_part *multipart,
								   struct rspamd_mime_parser_runtime *st,
								   struct rspamd_mime_multipart_cbdata *cb)
{
	struct rspamd_mime_boundary *cur;
	goffset last_offset;
	unsigned int i, sel, left, right, scan_idx;
	enum rspamd_mime_parse_error ret;
	bool enforce_closing = false;
	goffset part_offset;
	/* The part between two delimiters that match as whole lines */
	const char *prefix_start = NULL;

	part_offset = multipart->raw_data.begin - st->start;
	last_offset = part_offset +
				  multipart->raw_data.len;

	/* Boundaries are ordered by offset: skip all candidates before this part. */
	left = 0;
	right = st->boundaries->len;
	while (left < right) {
		unsigned int mid = left + (right - left) / 2;
		cur = &g_array_index(st->boundaries, struct rspamd_mime_boundary, mid);

		if (cur->start < part_offset) {
			left = mid + 1;
		}
		else {
			right = mid;
		}
	}

	sel = st->boundaries->len;
	scan_idx = left;
	/* Find the first boundary suitable for this part. */
	for (i = left; i < st->boundaries->len; i++) {
		cur = &g_array_index(st->boundaries, struct rspamd_mime_boundary, i);

		if (cur->start >= part_offset) {
			if (cb->cur_boundary) {
				if (cur->boundary > last_offset) {
					/*
					 * The declared boundary is not inside this part. A match
					 * further on still helps to recover a broken structure
					 * (see the closed hash case below); look it up by hash, as
					 * scanning the rest of the message for every such part
					 * is quadratic
					 */
					i = rspamd_mime_boundary_index_find(st, cb->bhash, i);

					if (i == st->boundaries->len) {
						break;
					}

					cur = &g_array_index(st->boundaries, struct rspamd_mime_boundary, i);
				}

				/* Check boundary */
				msg_debug_mime("compare %L and %L (and %L)",
							   cb->bhash, cur->hash, cur->closed_hash);

				if (cb->bhash == cur->hash) {
					sel = i;
					break;
				}
				else if (cb->bhash == cur->closed_hash) {
					/* Not a closing element in fact */
					cur->flags &= ~(RSPAMD_MIME_BOUNDARY_FLAG_CLOSED);
					cur->hash = cur->closed_hash;
					sel = i;
					break;
				}
			}
			else {
				/* Set current boundary */
				cb->cur_boundary = rspamd_mempool_alloc(task->task_pool,
														sizeof(rspamd_ftok_t));
				cb->cur_boundary->begin = st->start + cur->boundary;
				cb->cur_boundary->len = 0;
				cb->bhash = cur->hash;
				sel = i;
				break;
			}
		}
	}

	/* Now we can go forward with boundaries that are same to what we have */
	for (i = sel; i < st->boundaries->len; i++) {
		cur = &g_array_index(st->boundaries, struct rspamd_mime_boundary, i);

		if (cur->boundary > last_offset) {
			/*
			 * We have reached the end of the part, so we have to close it implicitly
			 * like MUA do
			 */
			task->flags |= RSPAMD_TASK_FLAG_BROKEN_HEADERS;
			enforce_closing = true;
			break;
		}

		if (cur->hash == cb->bhash || cur->closed_hash == cb->bhash) {
			if ((ret = rspamd_mime_parse_multipart_cb(task, multipart, st,
													  cb, cur)) != RSPAMD_MIME_PARSE_OK) {
				return ret;
			}

			if (cur->closed_hash == cb->bhash) {
				/* We have again fake closed hash */
				cur->flags &= ~(RSPAMD_MIME_BOUNDARY_FLAG_CLOSED);
				cur->hash = cur->closed_hash;
			}

			if (rspamd_mime_boundary_is_strict(st, cb, cur)) {
				/* Every reader ends a part here */
				if ((ret = rspamd_mime_multipart_strict_view(task, st, cb,
															 st->start + cur->boundary, TRUE)) != RSPAMD_MIME_PARSE_OK) {
					return ret;
				}

				if (!RSPAMD_BOUNDARY_IS_CLOSED(cur)) {
					cb->strict_start = st->start + cur->start;
				}
			}
			else if (cb->strict_start) {
				cb->strict_differs = TRUE;
			}

			/* Now the lines between this delimiter and the previous one */
			rspamd_mime_boundary_mark_used(st, cur);

			if ((ret = rspamd_mime_multipart_prefix_view(task, st, cb, scan_idx, i,
														 prefix_start, st->start + cur->boundary, TRUE)) != RSPAMD_MIME_PARSE_OK) {
				return ret;
			}

			scan_idx = i + 1;
			prefix_start = RSPAMD_BOUNDARY_IS_CLOSED(cur) ? NULL : st->start + cur->start;

			if (RSPAMD_BOUNDARY_IS_CLOSED(cur)) {
				/* We also might check the next boundary... */
				if (i < st->boundaries->len - 1) {
					cur = &g_array_index(st->boundaries,
										 struct rspamd_mime_boundary, i + 1);

					if (cur->hash == cb->bhash) {
						continue;
					}
					else if (cur->closed_hash == cb->bhash) {
						/* We have again fake closed hash */
						cur->flags &= ~(RSPAMD_MIME_BOUNDARY_FLAG_CLOSED);
						cur->hash = cur->closed_hash;
						continue;
					}
				}

				break;
			}
		}
	}

	if (enforce_closing || (i == st->boundaries->len && cb->cur_boundary)) {
		/* Process the last part */
		struct rspamd_mime_boundary fb;

		fb.boundary = last_offset;
		fb.start = -1;

		if ((ret = rspamd_mime_parse_multipart_cb(task, multipart, st,
												  cb, &fb)) != RSPAMD_MIME_PARSE_OK) {
			return ret;
		}

		if ((ret = rspamd_mime_multipart_strict_view(task, st, cb,
													 st->start + last_offset, FALSE)) != RSPAMD_MIME_PARSE_OK) {
			return ret;
		}

		if ((ret = rspamd_mime_multipart_prefix_view(task, st, cb, scan_idx, i,
													 prefix_start, st->start + last_offset, FALSE)) != RSPAMD_MIME_PARSE_OK) {
			return ret;
		}
	}

	return RSPAMD_MIME_PARSE_OK;
}

static enum rspamd_mime_parse_error
rspamd_mime_parse_multipart_part(struct rspamd_task *task,
								 struct rspamd_mime_part *part,
								 struct rspamd_mime_parser_runtime *st,
								 GError **err)
{
	struct rspamd_mime_multipart_cbdata cbdata;
	enum rspamd_mime_parse_error ret;

	if (!rspamd_mime_parser_check_part_limit(task, err)) {
		return RSPAMD_MIME_PARSE_LIMIT;
	}

	rspamd_mime_parser_register_part(task, part);

	if (rspamd_mime_parser_too_deep(task, st)) {
		/* Keep it as an empty multipart */
		return RSPAMD_MIME_PARSE_OK;
	}

	st->nesting++;
	rspamd_mime_part_get_cte(task, part, part->raw_headers, FALSE);

	st->pos = part->raw_data.begin;
	cbdata.multipart = part;
	cbdata.task = task;
	cbdata.st = st;
	cbdata.part_start = NULL;
	cbdata.err = err;
	cbdata.exact_boundary = NULL;
	cbdata.exact_blen = 0;
	cbdata.strict_start = NULL;
	cbdata.strict_differs = FALSE;
	cbdata.prefix_closed = FALSE;

	if (part->ct->boundary.len > 0) {
		gsize blen = part->ct->boundary.len;

		/* We know our boundary */
		cbdata.cur_boundary = &part->ct->boundary;

		/* Delimiter lines are hashed without trailing spaces, see preprocess */
		while (blen > 1 && (cbdata.cur_boundary->begin[blen - 1] == ' ' ||
							cbdata.cur_boundary->begin[blen - 1] == '\t')) {
			blen--;
		}

		/* The same bytes before they are lowercased */
		if (part->ct->orig_boundary.len >= blen) {
			cbdata.exact_boundary = part->ct->orig_boundary.begin;
			cbdata.exact_blen = blen;
		}

		rspamd_cryptobox_siphash((unsigned char *) &cbdata.bhash,
								 cbdata.cur_boundary->begin, blen,
								 task->cfg->mime_parser_cfg->hkey);
		msg_debug_mime("hash: %T -> %L", cbdata.cur_boundary, cbdata.bhash);
	}
	else {
		/* Guess boundary */
		cbdata.cur_boundary = NULL;
		cbdata.bhash = 0;
	}

	ret = rspamd_multipart_boundaries_filter(task, part, st, &cbdata);
	st->nesting--;

	return ret;
}

/* Process boundary like structures in a message */
static int
rspamd_mime_preprocess_cb(struct rspamd_multipattern *mp,
						  unsigned int strnum,
						  int match_start,
						  int match_pos,
						  const char *text,
						  gsize len,
						  void *context)
{
	const char *end = text + len, *p = text + match_pos, *bend;
	gsize blen;
	gboolean closing = FALSE;
	struct rspamd_mime_boundary b;
	struct rspamd_mime_parser_runtime *st = context;
	struct rspamd_task *task;

	task = st->task;

	if (G_LIKELY(p < end)) {
		blen = 0;

		while (p < end) {
			if (*p == '\r' || *p == '\n') {
				break;
			}

			blen++;
			p++;
		}

		/*
		 * Transport padding may follow a delimiter (RFC 2046, 5.1.1): it is
		 * not a part of the boundary, which cannot end with a space
		 */
		p = text + match_pos;

		while (blen > 0 && (p[blen - 1] == ' ' || p[blen - 1] == '\t')) {
			blen--;
		}

		if (blen > 0) {
			/* We have found something like boundary */
			bend = p + blen - 1;

			if (*bend == '-') {
				/* We need to verify last -- */
				if (bend > p + 1 && *(bend - 1) == '-') {
					closing = TRUE;
					bend--;
					blen -= 2;
				}
				else {
					/* Not a closing boundary somehow, e.g. if a boundary=='-' */
					bend++;
				}
			}
			else {
				bend++;
			}

			while (bend < end) {
				if (*bend == '\r') {
					bend++;

					/* \r\n */
					if (bend < end && *bend == '\n') {
						bend++;
					}
				}
				else if (*bend == '\n') {
					/* \n */
					bend++;
				}
				else if (g_ascii_isspace(*bend)) {
					/* Spaces in the same line, skip them */
					bend++;
					continue;
				}

				break;
			}

			b.boundary = p - st->start - 2;
			b.start = bend - st->start;

			/* Small optimisation as boundaries are usually short strings */
			char *lc_copy, lc_copy_buf[128];

			if (blen + 2 < sizeof(lc_copy_buf)) {
				lc_copy = lc_copy_buf;
			}
			else {
				lc_copy = g_malloc(blen + 2);
			}

			if (closing) {
				memcpy(lc_copy, p, blen + 2);
				rspamd_str_lc(lc_copy, blen + 2);
			}
			else {
				memcpy(lc_copy, p, blen);
				rspamd_str_lc(lc_copy, blen);
			}

			rspamd_cryptobox_siphash((unsigned char *) &b.hash, lc_copy, blen,
									 task->cfg->mime_parser_cfg->hkey);
			msg_debug_mime("normal hash: %*s -> %L, %d boffset, %d data offset",
						   (int) blen, lc_copy, b.hash, (int) b.boundary, (int) b.start);

			if (closing) {
				b.flags = RSPAMD_MIME_BOUNDARY_FLAG_CLOSED |
						  RSPAMD_MIME_BOUNDARY_FLAG_FOUND_CLOSED;
				rspamd_cryptobox_siphash((unsigned char *) &b.closed_hash, lc_copy,
										 blen + 2,
										 task->cfg->mime_parser_cfg->hkey);
				msg_debug_mime("closing hash: %*s -> %L, %d boffset, %d data offset",
							   (int) blen + 2, lc_copy,
							   b.closed_hash,
							   (int) b.boundary, (int) b.start);
			}
			else {
				b.flags = 0;
				b.closed_hash = 0;
			}

			b.found_hash = b.hash;

			/* Check if a string has been allocated on the heap */
			if (blen + 2 >= sizeof(lc_copy_buf)) {
				g_free(lc_copy);
			}
			struct rspamd_mime_parser_runtime *root = st->root;

			if (root->boundary_candidates >= max_boundary_candidates) {
				if (!root->boundary_limit_reached) {
					msg_warn_task("MIME boundary candidate limit of %ud is reached; "
								  "ignoring the remaining candidates",
								  max_boundary_candidates);
					root->boundary_limit_reached = TRUE;
					task->flags |= RSPAMD_TASK_FLAG_BROKEN_HEADERS;
				}

				return 1;
			}

			root->boundary_candidates++;
			g_array_append_val(st->boundaries, b);
		}
	}

	return 0;
}

static goffset
rspamd_mime_parser_headers_heuristic(GString *input, goffset *body_start)
{
	const gsize default_max_len = 76;
	gsize max_len = MIN(input->len, default_max_len);
	const char *p, *end;
	enum {
		st_before_colon = 0,
		st_spaces_before_colon,
		st_colon,
		st_spaces_after_colon,
		st_value,
		st_error
	} state = st_before_colon;

	p = input->str;
	end = p + max_len;

	while (p < end) {
		switch (state) {
		case st_before_colon:
			if (G_UNLIKELY(*p == ':')) {
				state = st_colon;
			}
			else if (*p == ' ' || *p == '\t') {
				state = st_spaces_before_colon;
			}
			else if (G_UNLIKELY(!g_ascii_isgraph(*p))) {
				state = st_error;
			}

			p++;
			break;
		case st_spaces_before_colon:
			/* Only an uninterrupted SP/HTAB run immediately before ':'. */
			if (*p == ':') {
				state = st_colon;
			}
			else if (*p != ' ' && *p != '\t') {
				state = st_error;
			}
			p++;
			break;
		case st_colon:
			if (g_ascii_isspace(*p)) {
				state = st_spaces_after_colon;
			}
			else {
				state = st_value;
			}
			p++;
			break;
		case st_spaces_after_colon:
			if (!g_ascii_isspace(*p)) {
				state = st_value;
			}
			p++;
			break;
		case st_value:
			/* We accept any value */
			goto end;
			break;
		case st_error:
			return (-1);
			break;
		}
	}

end:
	if (state == st_value) {
		if (body_start) {
			*body_start = input->len;
		}

		return input->len;
	}

	return (-1);
}

static void
rspamd_mime_preprocess_range(struct rspamd_task *task,
							 struct rspamd_mime_parser_runtime *st,
							 const char *start, gsize len)
{
	st->scanned_begin = start;
	st->scanned_end = start + len;

	if (start == st->start && len > 2 && start[0] == '-' && start[1] == '-') {
		/*
		 * The patterns include the line break before the dashes, and there
		 * is none at the start of the buffer (e.g. of an embedded message)
		 */
		rspamd_mime_preprocess_cb(NULL, 0, 0, 2, start, len, st);
	}

	rspamd_multipattern_lookup(task->cfg->mime_parser_cfg->mp_boundary,
							   start, len,
							   rspamd_mime_preprocess_cb, st, NULL);
}

/*
 * Fills the candidates of st, whose buffer is a part of the buffer of its
 * parent, from the ones the parent has found in the range [begin, begin + len),
 * so the same lines are neither scanned nor counted against the limit twice.
 * Returns FALSE (with nothing added) if the result would differ from scanning
 * the range, then the caller scans it.
 */
static gboolean
rspamd_mime_reuse_candidates(struct rspamd_mime_parser_runtime *st,
							 const char *begin, gsize len)
{
	struct rspamd_mime_parser_runtime *parent = st->parent;
	const char *end = begin + len;
	goffset begin_off, end_off, shift;
	unsigned int left, right, i;
	gboolean special, found_special = FALSE;

	if (parent == NULL || parent->scanned_end == NULL ||
		st->start < parent->start || st->end > parent->end ||
		begin < parent->scanned_begin || end > parent->scanned_end) {
		return FALSE;
	}

	/*
	 * A line that goes on after the end of this buffer is cut here, but not in
	 * the parent: its hash and its data offset would differ
	 */
	if (end < parent->scanned_end && *end != '\r' && *end != '\n') {
		return FALSE;
	}

	begin_off = begin - parent->start;
	end_off = end - parent->start;
	shift = st->start - parent->start;
	/* A line at the very start of the buffer needs no line break before it */
	special = (begin == st->start && len > 2 && begin[0] == '-' && begin[1] == '-');

	left = 0;
	right = parent->boundaries->len;
	while (left < right) {
		unsigned int mid = left + (right - left) / 2;
		const struct rspamd_mime_boundary *cur = &g_array_index(parent->boundaries,
																struct rspamd_mime_boundary, mid);

		if (cur->boundary < begin_off) {
			left = mid + 1;
		}
		else {
			right = mid;
		}
	}

	for (i = left; i < parent->boundaries->len; i++) {
		const struct rspamd_mime_boundary *cur = &g_array_index(parent->boundaries,
																struct rspamd_mime_boundary, i);
		struct rspamd_mime_boundary b;

		/* The line must have something after the dashes in this range */
		if (cur->boundary + 2 >= end_off) {
			break;
		}

		if (cur->boundary == begin_off) {
			/* Only the start of the buffer can be a candidate without a line break */
			if (!special) {
				continue;
			}

			found_special = TRUE;
		}

		/* Undo what the boundaries filter has done to the parent's candidate */
		b.hash = cur->found_hash;
		b.found_hash = cur->found_hash;
		b.closed_hash = cur->closed_hash;
		b.flags = (cur->flags & RSPAMD_MIME_BOUNDARY_FLAG_FOUND_CLOSED) ? (RSPAMD_MIME_BOUNDARY_FLAG_CLOSED |
																		   RSPAMD_MIME_BOUNDARY_FLAG_FOUND_CLOSED)
																		: 0;
		b.boundary = cur->boundary - shift;
		/* The scan does not look for the line break after the end of its buffer */
		b.start = MIN(cur->start, end_off) - shift;
		g_array_append_val(st->boundaries, b);
	}

	if (special && !found_special) {
		/* The parent does not see this line, as nothing is before it there */
		g_array_set_size(st->boundaries, 0);

		return FALSE;
	}

	st->scanned_begin = begin;
	st->scanned_end = end;

	return TRUE;
}

static void
rspamd_mime_preprocess_message(struct rspamd_task *task,
							   struct rspamd_mime_part *top,
							   struct rspamd_mime_parser_runtime *st)
{
	if (top->raw_data.begin >= st->pos) {
		/*
		 * Look back one byte so a boundary glued to the very start of the
		 * body is still detected, but never read before the buffer start.
		 */
		const char *lookup_start = top->raw_data.begin;
		gsize lookup_len = top->raw_data.len;

		if (lookup_start > st->start) {
			lookup_start--;
			lookup_len++;
		}

		if (!rspamd_mime_reuse_candidates(st, lookup_start, lookup_len)) {
			rspamd_mime_preprocess_range(task, st, lookup_start, lookup_len);
		}
	}
	else {
		rspamd_mime_preprocess_range(task, st, st->pos, st->end - st->pos);
	}
}

static void
rspamd_mime_parse_stack_free(struct rspamd_mime_parser_runtime *st)
{
	if (st) {
		rspamd_mime_boundary_index_free(st->bindex);
		g_array_free(st->boundaries, TRUE);

		if (st->nested_bodies) {
			g_array_free(st->nested_bodies, TRUE);
		}

		g_free(st);
	}
}

/*
 * Parses an entity that is not in the buffer of st, e.g. the content of an
 * S/MIME part: its boundaries must be looked for in its own buffer
 */
static enum rspamd_mime_parse_error
rspamd_mime_parse_detached(struct rspamd_task *task,
						   struct rspamd_mime_parser_runtime *st,
						   const char *begin, gsize len,
						   GError **err)
{
	struct rspamd_mime_parser_runtime *nst;
	enum rspamd_mime_parse_error ret;

	nst = g_malloc0(sizeof(*nst));
	nst->boundaries = g_array_sized_new(FALSE, FALSE,
										sizeof(struct rspamd_mime_boundary), 8);
	nst->start = begin;
	nst->end = begin + len;
	nst->pos = begin;
	nst->task = st->task;
	nst->nesting = st->nesting;
	nst->root = st->root;

	rspamd_mime_preprocess_range(task, nst, begin, len);
	ret = rspamd_mime_process_multipart_node(task, nst, NULL,
											 begin, begin + len, TRUE, err);
	rspamd_mime_parse_stack_free(nst);

	return ret;
}

static enum rspamd_mime_parse_error
rspamd_mime_parse_message(struct rspamd_task *task,
						  struct rspamd_mime_part *part,
						  struct rspamd_mime_parser_runtime *st,
						  GError **err)
{
	struct rspamd_content_type *ct, *sel = NULL;
	struct rspamd_mime_header *hdr = NULL, *cur;
	const char *pbegin, *p;
	gsize plen, len;
	struct rspamd_mime_part *npart;
	goffset hdr_pos, body_pos;
	unsigned int i;
	enum rspamd_mime_parse_error ret = RSPAMD_MIME_PARSE_OK;
	GString str;
	struct rspamd_mime_parser_runtime *nst = st;
	gboolean preprocessed = FALSE;

	if (rspamd_mime_parser_too_deep(task, st)) {
		/* The embedded message is not parsed */
		return RSPAMD_MIME_PARSE_OK;
	}

	/* Allocate real part */
	npart = rspamd_mempool_alloc0(task->task_pool,
								  sizeof(struct rspamd_mime_part));

	if (part == NULL) {
		/* Top level message */
		p = task->msg.begin;
		len = task->msg.len;

		str.str = (char *) p;
		str.len = len;

		hdr_pos = rspamd_mime_find_eoh(task, st, &str, &body_pos);

		if (hdr_pos > 0 && hdr_pos < str.len) {
			MESSAGE_FIELD(task, raw_headers_content).begin = str.str;
			MESSAGE_FIELD(task, raw_headers_content).len = hdr_pos;
			MESSAGE_FIELD(task, raw_headers_content).body_start = str.str + body_pos;

			if (MESSAGE_FIELD(task, raw_headers_content).len > 0) {
				rspamd_mime_headers_process_step(task,
												 MESSAGE_FIELD(task, raw_headers),
												 &MESSAGE_FIELD(task, headers_order),
												 MESSAGE_FIELD(task, raw_headers_content).begin,
												 MESSAGE_FIELD(task, raw_headers_content).len,
												 TRUE);
				/* Owned by the message, registering the part takes a ref */
				npart->raw_headers = MESSAGE_FIELD(task, raw_headers);

				/* Preserve the natural order */
				if (MESSAGE_FIELD(task, headers_order)) {
					LL_REVERSE2(MESSAGE_FIELD(task, headers_order), ord_next);
				}
			}

			hdr = rspamd_message_get_header_from_hash(
				MESSAGE_FIELD(task, raw_headers),
				"Content-Type", FALSE);
		}
		else {
			/* First apply heuristic, maybe we have just headers */
			hdr_pos = rspamd_mime_parser_headers_heuristic(&str, &body_pos);

			if (hdr_pos > 0 && hdr_pos <= str.len) {
				MESSAGE_FIELD(task, raw_headers_content).begin = str.str;
				MESSAGE_FIELD(task, raw_headers_content).len = hdr_pos;
				MESSAGE_FIELD(task, raw_headers_content).body_start = str.str +
																	  body_pos;

				if (MESSAGE_FIELD(task, raw_headers_content).len > 0) {
					rspamd_mime_headers_process_step(task,
													 MESSAGE_FIELD(task, raw_headers),
													 &MESSAGE_FIELD(task, headers_order),
													 MESSAGE_FIELD(task, raw_headers_content).begin,
													 MESSAGE_FIELD(task, raw_headers_content).len,
													 TRUE);
					/* Owned by the message, registering the part takes a ref */
					npart->raw_headers = MESSAGE_FIELD(task, raw_headers);

					/* Preserve the natural order */
					if (MESSAGE_FIELD(task, headers_order)) {
						LL_REVERSE2(MESSAGE_FIELD(task, headers_order), ord_next);
					}
				}

				hdr = rspamd_message_get_header_from_hash(
					MESSAGE_FIELD(task, raw_headers),
					"Content-Type", FALSE);
				task->flags |= RSPAMD_TASK_FLAG_BROKEN_HEADERS;
			}
			else {
				body_pos = 0;
			}
		}

		pbegin = st->start + body_pos;
		plen = st->end - pbegin;
		npart->headers_order = NULL;
	}
	else {
		/*
		 * Here are dragons:
		 * We allocate new parser context as we need to shift pointers
		 */
		nst = g_malloc0(sizeof(*st));
		nst->boundaries = g_array_sized_new(FALSE, FALSE,
											sizeof(struct rspamd_mime_boundary), 8);
		nst->start = part->parsed_data.begin;
		nst->end = nst->start + part->parsed_data.len;
		nst->pos = nst->start;
		nst->task = st->task;
		nst->nesting = st->nesting;
		nst->root = st->root;
		nst->parent = st;

		str.str = (char *) part->parsed_data.begin;
		str.len = part->parsed_data.len;

		hdr_pos = rspamd_mime_find_eoh(task, nst, &str, &body_pos);
		npart->raw_headers = rspamd_mime_parser_new_headers(task);
		npart->headers_order = NULL;

		if (hdr_pos > 0 && hdr_pos < str.len) {
			npart->raw_headers_str = str.str;
			npart->raw_headers_len = hdr_pos;
			npart->raw_data.begin = str.str + body_pos;

			if (npart->raw_headers_len > 0) {
				rspamd_mime_headers_process_step(task,
												 npart->raw_headers,
												 &npart->headers_order,
												 npart->raw_headers_str,
												 npart->raw_headers_len,
												 FALSE);

				/* Preserve the natural order */
				if (npart->headers_order) {
					LL_REVERSE2(npart->headers_order, ord_next);
				}
			}

			hdr = rspamd_message_get_header_from_hash(npart->raw_headers,
													  "Content-Type", FALSE);
		}
		else {
			body_pos = 0;
		}

		pbegin = part->parsed_data.begin + body_pos;
		plen = part->parsed_data.len - body_pos;
	}

	npart->raw_data.begin = pbegin;
	npart->raw_data.len = plen;
	npart->parent_part = part;

	if (hdr == NULL) {
		sel = NULL;
	}
	else {
		DL_FOREACH(hdr, cur)
		{
			if (!cur->value) {
				continue;
			}

			ct = rspamd_content_type_parse(cur->value, strlen(cur->value),
										   task->task_pool);

			/* Here we prefer multipart content-type or any content-type */
			if (ct) {
				if (sel == NULL) {
					sel = ct;
				}
				else if (ct->flags & RSPAMD_CONTENT_TYPE_MULTIPART) {
					sel = ct;
				}
			}
		}
	}

	if (sel == NULL) {
		/* For messages we automatically assume plaintext */
		msg_info_task("cannot find content-type for a message, assume text/plain");
		sel = rspamd_mempool_alloc0(task->task_pool, sizeof(*sel));
		sel->flags = RSPAMD_CONTENT_TYPE_TEXT | RSPAMD_CONTENT_TYPE_MISSING;
		RSPAMD_FTOK_ASSIGN(&sel->type, "text");
		RSPAMD_FTOK_ASSIGN(&sel->subtype, "plain");
	}

	npart->ct = sel;

	if ((part == NULL || nst != st) &&
		(sel->flags & (RSPAMD_CONTENT_TYPE_MULTIPART | RSPAMD_CONTENT_TYPE_MESSAGE))) {
		/* Not a trivial message, need to preprocess */
		rspamd_mime_preprocess_message(task, npart, nst);
		preprocessed = TRUE;
	}

	if (sel->flags & RSPAMD_CONTENT_TYPE_MULTIPART) {
		npart->part_type = RSPAMD_MIME_PART_MULTIPART;
		npart->specific.mp = rspamd_mempool_alloc0(task->task_pool,
												   sizeof(struct rspamd_mime_multipart));
		memcpy(&npart->specific.mp->boundary, &sel->orig_boundary,
			   sizeof(rspamd_ftok_t));
		nst->nesting++;
		ret = rspamd_mime_parse_multipart_part(task, npart, nst, err);
		nst->nesting--;
	}
	else if (sel->flags & RSPAMD_CONTENT_TYPE_MESSAGE) {
		/*
		 * We descend into an embedded message through nst, so the nesting
		 * limit must be accounted against nst (the runtime that is carried
		 * into the recursion), not st. Without this a chain of message/rfc822
		 * parts recurses unbounded because max_nested is never reached, which
		 * exhausts the worker stack.
		 */
		nst->nesting++;

		if ((ret = rspamd_mime_parse_normal_part(task, npart, nst, sel, err)) == RSPAMD_MIME_PARSE_OK) {
			npart->part_type = RSPAMD_MIME_PART_MESSAGE;
			ret = rspamd_mime_parse_message(task, npart, nst, err);
		}

		nst->nesting--;
	}
	else {
		ret = rspamd_mime_parse_normal_part(task, npart, nst, sel, err);
		if (ret == RSPAMD_MIME_PARSE_OK) {
			/* Always try to detect type after normal parse */
			ret = rspamd_mime_maybe_detect_type(task, npart, nst, err);
		}
	}

	if (ret != RSPAMD_MIME_PARSE_OK) {
		if (nst != st) {
			rspamd_mime_parse_stack_free(nst);
		}
		return ret;
	}

	/* Process leftovers for boundaries */
	if (nst->boundaries) {
		struct rspamd_mime_boundary *boundary, *start_boundary = NULL,
											   *end_boundary = NULL;
		goffset cur_offset = nst->pos - nst->start,
				end_offset = st->end - st->start;
		unsigned int sel_idx = 0, body_idx = 0, nbodies = 0;

		if (nst->nested_bodies) {
			/* Leftovers come in order, so one pass over sorted bodies is enough */
			g_array_sort(nst->nested_bodies, rspamd_mime_range_cmp);
			nbodies = nst->nested_bodies->len;
		}

		for (;;) {
			start_boundary = NULL;

			for (i = sel_idx; i < nst->boundaries->len; i++) {
				boundary = &g_array_index(nst->boundaries,
										  struct rspamd_mime_boundary, i);

				if (boundary->start > cur_offset &&
					boundary->boundary < end_offset &&
					!RSPAMD_BOUNDARY_IS_CLOSED(boundary)) {
					start_boundary = boundary;
					sel_idx = i;
					break;
				}
			}

			if (start_boundary) {
				const char *start, *end;

				if (nst->boundaries->len > sel_idx + 1) {
					end_boundary = &g_array_index(nst->boundaries,
												  struct rspamd_mime_boundary, sel_idx + 1);
					end = nst->start + end_boundary->boundary;
				}
				else {
					end = nst->end;
				}

				sel_idx++;

				start = nst->start + start_boundary->start;

				while (body_idx < nbodies &&
					   g_array_index(nst->nested_bodies, struct rspamd_mime_range, body_idx).end <=
						   start_boundary->start) {
					body_idx++;
				}

				if (body_idx < nbodies &&
					g_array_index(nst->nested_bodies, struct rspamd_mime_range, body_idx).begin <
						end - nst->start) {
					/* Another runtime has looked for leftovers in this content */
					continue;
				}

				if (end > start &&
					(ret = rspamd_mime_process_multipart_node(task, nst,
															  NULL, start, end, FALSE, err)) != RSPAMD_MIME_PARSE_OK) {
					if (ret == RSPAMD_MIME_PARSE_NO_PART) {
						/* Garbage between two boundaries, look further */
						continue;
					}

					if (nst != st) {
						rspamd_mime_parse_stack_free(nst);
					}

					return ret;
				}
			}
			else {
				break;
			}
		}
	}

	if (nst != st) {
		/*
		 * nst has looked for orphan boundaries in this message if it has
		 * collected candidates, or if a part in it (e.g. one promoted to a
		 * message) has done so. A text body is left to st as before: a
		 * signature line ("-- ") must not start a part of its own.
		 */
		if (preprocessed || (nst->nested_bodies && nst->nested_bodies->len > 0)) {
			rspamd_mime_parser_add_nested_body(st, part);
		}

		rspamd_mime_parse_stack_free(nst);
	}

	return ret;
}

enum rspamd_mime_parse_error
rspamd_mime_parse_task(struct rspamd_task *task, GError **err)
{
	struct rspamd_mime_parser_runtime *st;
	enum rspamd_mime_parse_error ret = RSPAMD_MIME_PARSE_OK;

	if (task->cfg->max_message > 0 && task->msg.len > task->cfg->max_message) {
		g_set_error(err, RSPAMD_MIME_QUARK, E2BIG,
					"Message size exceeds configured maximum: %" G_GSIZE_FORMAT
					" > %" G_GSIZE_FORMAT,
					task->msg.len, task->cfg->max_message);
		return RSPAMD_MIME_PARSE_LIMIT;
	}

	rspamd_mime_parser_init_shared(task->cfg);

	if (++task->cfg->mime_parser_cfg->key_usages > max_key_usages) {
		/* Regenerate siphash key */
		ottery_rand_bytes(task->cfg->mime_parser_cfg->hkey, sizeof(task->cfg->mime_parser_cfg->hkey));
		task->cfg->mime_parser_cfg->key_usages = 0;
	}

	st = g_malloc0(sizeof(*st));
	st->pos = MESSAGE_FIELD(task, raw_headers_content).body_start;
	st->end = task->msg.begin + task->msg.len;
	st->boundaries = g_array_sized_new(FALSE, FALSE,
									   sizeof(struct rspamd_mime_boundary), 8);
	st->task = task;
	st->root = st;

	if (st->pos == NULL) {
		st->pos = task->msg.begin;
	}

	st->start = task->msg.begin;
	st->has_lf = memchr(task->msg.begin, '\n', task->msg.len) != NULL;
	ret = rspamd_mime_parse_message(task, NULL, st, err);
	rspamd_mime_parse_stack_free(st);

	return ret;
}
