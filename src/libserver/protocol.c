/*
 * Copyright 2024 Vsevolod Stakhov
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
#include "rspamd.h"
#include "message.h"
#include "utlist.h"
#include "libserver/http/http_private.h"
#include "worker_private.h"
#include "libserver/cfg_file_private.h"
#include "libmime/scan_result_private.h"
#include "lua/lua_common.h"
#include "unix-std.h"
#include "protocol_internal.h"
#include "libserver/mempool_vars_internal.h"
#include "libserver/worker_util.h"
#include "rspamd_simdutf.h"
#include "task.h"
#include "lua/lua_classnames.h"
#include "multipart_form.h"
#include "multipart_response.h"
#include "http_content_negotiation.h"
#include "libmime/content_type.h"
#include <math.h>

#include "libutil/compression.h"

INIT_LOG_MODULE(protocol)

#define msg_err_protocol(...) rspamd_default_log_function(G_LOG_LEVEL_CRITICAL,                 \
														  "protocol", task->task_pool->tag.uid, \
														  G_STRFUNC,                            \
														  __VA_ARGS__)
#define msg_warn_protocol(...) rspamd_default_log_function(G_LOG_LEVEL_WARNING,                  \
														   "protocol", task->task_pool->tag.uid, \
														   G_STRFUNC,                            \
														   __VA_ARGS__)
#define msg_info_protocol(...) rspamd_default_log_function(G_LOG_LEVEL_INFO,                     \
														   "protocol", task->task_pool->tag.uid, \
														   G_STRFUNC,                            \
														   __VA_ARGS__)
#define msg_debug_protocol(...) rspamd_conditional_debug_fast(NULL, NULL,                                                   \
															  rspamd_protocol_log_id, "protocol", task->task_pool->tag.uid, \
															  G_STRFUNC,                                                    \
															  __VA_ARGS__)

static GQuark
rspamd_protocol_quark(void)
{
	return g_quark_from_static_string("protocol-error");
}

/*
 * Budgets for UCL/JSON that arrived from the network.
 *
 * A tree element costs roughly 128 bytes (the object itself plus hash
 * bookkeeping), while the densest legitimate JSON that can describe one is two
 * bytes - "1," inside an array. Parsing therefore amplifies by up to ~64x, so
 * the proportional budget sits above that and never rejects real input; it
 * only stops a small request from claiming a large tree. The absolute cap is
 * what matters for big bodies: without it, max_message worth of "[1,1,1,...]"
 * turns into gigabytes of objects.
 *
 * Depth is kept far tighter than libucl's own default because every recursive
 * walk over the result - emitting it, copying it, handing it to Lua - is
 * proportional to it, and nothing legitimate comes close.
 */
#define RSPAMD_UNTRUSTED_UCL_MAX_DEPTH 64
#define RSPAMD_UNTRUSTED_UCL_MAX_NODES 1000000
#define RSPAMD_UNTRUSTED_UCL_MAX_KEY 1024
#define RSPAMD_UNTRUSTED_UCL_MAX_STRING (16 * 1024 * 1024)
#define RSPAMD_UNTRUSTED_UCL_ALLOC_FACTOR 96
#define RSPAMD_UNTRUSTED_UCL_ALLOC_FLOOR (256 * 1024)
#define RSPAMD_UNTRUSTED_UCL_MAX_ALLOC (64 * 1024 * 1024)

struct ucl_parser *
rspamd_ucl_parser_new_untrusted(gsize inlen)
{
	struct ucl_parser *parser = ucl_parser_new(UCL_PARSER_SAFE_FLAGS);
	struct ucl_parser_limits limits;
	uint64_t proportional;

	if (parser == NULL) {
		return NULL;
	}

	proportional = (uint64_t) inlen * RSPAMD_UNTRUSTED_UCL_ALLOC_FACTOR +
				   RSPAMD_UNTRUSTED_UCL_ALLOC_FLOOR;

	memset(&limits, 0, sizeof(limits));
	limits.max_depth = RSPAMD_UNTRUSTED_UCL_MAX_DEPTH;
	limits.max_nodes = RSPAMD_UNTRUSTED_UCL_MAX_NODES;
	limits.max_key_length = RSPAMD_UNTRUSTED_UCL_MAX_KEY;
	limits.max_string_length = RSPAMD_UNTRUSTED_UCL_MAX_STRING;
	limits.max_alloc = MIN(proportional, RSPAMD_UNTRUSTED_UCL_MAX_ALLOC);

	ucl_parser_set_limits(parser, &limits);

	return parser;
}

/*
 * Remove <> from the fixed string and copy it to the pool, NULL for an empty
 * string (the value comes from the client)
 */
static char *
rspamd_protocol_escape_braces(struct rspamd_task *task, rspamd_ftok_t *in)
{
	unsigned int nchars = 0;
	const char *p;
	rspamd_ftok_t tok;
	gboolean has_obrace = FALSE;

	g_assert(in != NULL);

	if (in->len == 0) {
		return NULL;
	}

	p = in->begin;

	while (nchars < in->len && (g_ascii_isspace(*p) || *p == '<')) {
		if (*p == '<') {
			has_obrace = TRUE;
		}

		p++;
		nchars++;
	}

	tok.begin = p;

	p = in->begin + in->len - 1;
	tok.len = in->len - nchars;

	while (g_ascii_isspace(*p) && tok.len > 0) {
		p--;
		tok.len--;
	}

	if (has_obrace && *p == '>') {
		tok.len--;
	}

	return rspamd_mempool_ftokdup(task->task_pool, &tok);
}

#define COMPARE_CMD(str, cmd, len) (sizeof(cmd) - 1 == (len) && rspamd_lc_cmp((str), (cmd), (len)) == 0)
/* Methods of the check commands, also the Allow field of a 405 reply */
#define RSPAMD_PROTOCOL_CHECK_METHODS "GET, POST"

static gboolean rspamd_protocol_is_privileged_header(const rspamd_ftok_t *hn_tok);

gboolean
rspamd_protocol_query_to_headers(struct rspamd_task *task,
								 struct rspamd_http_message *msg,
								 const char *const *skip)
{
	GHashTable *query_args;
	GHashTableIter it;
	rspamd_ftok_t *key, *value;
	gpointer k, v;

	query_args = rspamd_http_message_parse_query(msg);

	if (query_args == NULL) {
		return TRUE;
	}

	/* Insert the query params as HTTP headers */
	g_hash_table_iter_init(&it, query_args);

	while (g_hash_table_iter_next(&it, &k, &v)) {
		char *key_cpy;
		gboolean skipped = FALSE;

		key = k;
		value = v;

		if (memchr(key->begin, '\0', key->len) != NULL) {
			/* The header name would be cut at the NUL byte */
			msg_debug_protocol("skip query key with a NUL byte");
			continue;
		}

		if (rspamd_protocol_is_privileged_header(key)) {
			/*
			 * A query argument is all that a forged or redirected GET can
			 * carry, so the privileged message source controls are only
			 * ever taken from real request headers, whatever the transport
			 */
			msg_info_protocol("deny privileged message source query "
							  "argument %T from %s: file/shm inputs must be "
							  "passed as request headers",
							  key,
							  rspamd_inet_address_to_string_pretty(task->client_addr));
			g_set_error(&task->err, rspamd_protocol_quark(), 400,
						"file and shm message sources are not allowed "
						"as query arguments");
			/* This is a client error, so report it as a genuine 400 */
			task->protocol_flags |= RSPAMD_TASK_PROTOCOL_FLAG_VERBATIM_ERR_CODE;
			g_hash_table_unref(query_args);

			return FALSE;
		}

		for (const char *const *cur = skip; cur != NULL && *cur != NULL; cur++) {
			if (strlen(*cur) == key->len &&
				rspamd_lc_cmp(*cur, key->begin, key->len) == 0) {
				skipped = TRUE;
				break;
			}
		}

		if (skipped) {
			continue;
		}

		key_cpy = rspamd_mempool_ftokdup(task->task_pool, key);

		rspamd_http_message_add_header_len(msg, key_cpy,
										   value->begin, value->len);
		msg_debug_protocol("added header \"%T\" -> \"%T\" from HTTP query",
						   key, value);
	}

	g_hash_table_unref(query_args);

	return TRUE;
}

static gboolean
rspamd_protocol_handle_url(struct rspamd_task *task,
						   struct rspamd_http_message *msg)
{
	struct http_parser_url u;
	const char *p;
	gsize pathlen;

	if (msg->url == NULL || msg->url->len == 0) {
		g_set_error(&task->err, rspamd_protocol_quark(), 400, "missing command");
		return FALSE;
	}

	if (http_parser_parse_url(msg->url->str, msg->url->len, 0, &u) != 0) {
		g_set_error(&task->err, rspamd_protocol_quark(), 400, "bad request URL");

		return FALSE;
	}

	if (!(u.field_set & (1 << UF_PATH))) {
		g_set_error(&task->err, rspamd_protocol_quark(), 400,
					"bad request URL: missing path");

		return FALSE;
	}

	p = msg->url->str + u.field_data[UF_PATH].off;
	pathlen = u.field_data[UF_PATH].len;

	if (*p == '/') {
		p++;
		pathlen--;
	}

	switch (*p) {
	case 'c':
	case 'C':
		/* check */
		if (COMPARE_CMD(p, MSG_CMD_CHECK_V3, pathlen)) {
			task->cmd = CMD_CHECK_V3;
			task->protocol_flags |= RSPAMD_TASK_PROTOCOL_FLAG_MULTIPART_V3;
			msg_debug_protocol("got checkv3 command");
		}
		else if (COMPARE_CMD(p, MSG_CMD_CHECK_V2, pathlen)) {
			task->cmd = CMD_CHECK_V2;
			msg_debug_protocol("got checkv2 command");
		}
		else if (COMPARE_CMD(p, MSG_CMD_CHECK, pathlen)) {
			task->cmd = CMD_CHECK;
			msg_debug_protocol("got check command");
		}
		else {
			goto err;
		}
		break;
	case 's':
	case 'S':
		/* symbols, skip */
		if (COMPARE_CMD(p, MSG_CMD_SYMBOLS, pathlen)) {
			task->cmd = CMD_CHECK;
			msg_debug_protocol("got symbols -> old check command");
		}
		else if (COMPARE_CMD(p, MSG_CMD_SCAN, pathlen)) {
			task->cmd = CMD_CHECK;
			msg_debug_protocol("got scan -> old check command");
		}
		else if (COMPARE_CMD(p, MSG_CMD_SKIP, pathlen)) {
			msg_debug_protocol("got skip command");
			task->cmd = CMD_SKIP;
		}
		else {
			goto err;
		}
		break;
	case 'p':
	case 'P':
		/* ping, process */
		if (COMPARE_CMD(p, MSG_CMD_PING, pathlen)) {
			msg_debug_protocol("got ping command");
			task->cmd = CMD_PING;
			task->flags |= RSPAMD_TASK_FLAG_SKIP;
			task->processed_stages |= RSPAMD_TASK_STAGE_DONE; /* Skip all */
		}
		else if (COMPARE_CMD(p, MSG_CMD_PROCESS, pathlen)) {
			msg_debug_protocol("got process -> old check command");
			task->cmd = CMD_CHECK;
		}
		else {
			goto err;
		}
		break;
	case 'r':
	case 'R':
		/* report, report_ifspam */
		if (COMPARE_CMD(p, MSG_CMD_REPORT, pathlen)) {
			msg_debug_protocol("got report -> old check command");
			task->cmd = CMD_CHECK;
		}
		else if (COMPARE_CMD(p, MSG_CMD_REPORT_IFSPAM, pathlen)) {
			msg_debug_protocol("got reportifspam -> old check command");
			task->cmd = CMD_CHECK;
		}
		else {
			goto err;
		}
		break;
	case 'M':
	case 'm':
		/* metrics, process */
		if (COMPARE_CMD(p, MSG_CMD_METRICS, pathlen)) {
			msg_debug_protocol("got metrics command");
			task->cmd = CMD_METRICS;
			task->flags |= RSPAMD_TASK_FLAG_SKIP;
			task->processed_stages |= RSPAMD_TASK_STAGE_DONE; /* Skip all */
		}
		else {
			goto err;
		}
		break;
	default:
		goto err;
	}

	/*
	 * A request with no method has not come from the wire: the proxy builds
	 * one from a milter session and scans it itself, so it is not refused
	 */
	if ((task->cmd == CMD_CHECK || task->cmd == CMD_CHECK_V2 ||
		 task->cmd == CMD_CHECK_V3) &&
		msg->method != HTTP_GET && msg->method != HTTP_POST &&
		msg->method != HTTP_INVALID) {
		g_set_error(&task->err, rspamd_protocol_quark(), 405,
					"method %s is not allowed", http_method_str(msg->method));
		task->protocol_flags |= RSPAMD_TASK_PROTOCOL_FLAG_VERBATIM_ERR_CODE;

		return FALSE;
	}

	if (u.field_set & (1u << UF_QUERY)) {
		return rspamd_protocol_query_to_headers(task, msg, NULL);
	}

	return TRUE;

err:
	g_set_error(&task->err, rspamd_protocol_quark(), 400, "invalid command");

	return FALSE;
}

/*
 * Remembers the request position of a recipient that does not parse, so that
 * its ESMTP arguments are dropped with it
 */
static void
rspamd_protocol_add_bad_rcpt(GArray **bad_rcpts, gulong rcpt_pos)
{
	if (*bad_rcpts == NULL) {
		*bad_rcpts = g_array_new(FALSE, FALSE, sizeof(gulong));
	}

	g_array_append_val(*bad_rcpts, rcpt_pos);
}

static void
rspamd_protocol_process_recipients(struct rspamd_task *task,
								   const rspamd_ftok_t *hdr,
								   gulong *rcpt_pos,
								   GArray **bad_rcpts)
{
	enum {
		skip_spaces,
		quoted_string,
		normal_string,
	} state = skip_spaces;
	const char *p, *end, *start_addr;
	struct rspamd_email_address *addr;

	p = hdr->begin;
	end = hdr->begin + hdr->len;
	start_addr = NULL;

	while (p < end) {
		switch (state) {
		case skip_spaces:
			if (g_ascii_isspace(*p)) {
				p++;
			}
			else if (*p == '"') {
				start_addr = p;
				p++;
				state = quoted_string;
			}
			else {
				state = normal_string;
				start_addr = p;
			}
			break;
		case quoted_string:
			if (*p == '"') {
				state = normal_string;
				p++;
			}
			else if (*p == '\\') {
				/* Quoted pair */
				p += 2;
			}
			else {
				p++;
			}
			break;
		case normal_string:
			if (*p == '"') {
				state = quoted_string;
				p++;
			}
			else if (*p == ',' && start_addr != NULL && p > start_addr) {
				/* We have finished address, check what we have */
				addr = rspamd_email_address_from_smtp(start_addr,
													  p - start_addr);

				if (addr) {
					if (task->rcpt_envelope == NULL) {
						task->rcpt_envelope = g_ptr_array_sized_new(
							2);
					}

					g_ptr_array_add(task->rcpt_envelope, addr);
				}
				else {
					msg_err_protocol("bad rcpt address: '%*s'",
									 (int) (p - start_addr), start_addr);
					task->flags |= RSPAMD_TASK_FLAG_BROKEN_HEADERS;
					rspamd_protocol_add_bad_rcpt(bad_rcpts, *rcpt_pos);
				}
				(*rcpt_pos)++;
				start_addr = NULL;
				p++;
				state = skip_spaces;
			}
			else {
				p++;
			}
			break;
		}
	}

	/* Check remainder */
	if (start_addr && p > start_addr) {
		switch (state) {
		case normal_string:
			addr = rspamd_email_address_from_smtp(start_addr, end - start_addr);

			if (addr) {
				if (task->rcpt_envelope == NULL) {
					task->rcpt_envelope = g_ptr_array_sized_new(
						2);
				}

				g_ptr_array_add(task->rcpt_envelope, addr);
			}
			else {
				msg_err_protocol("bad rcpt address: '%*s'",
								 (int) (end - start_addr), start_addr);
				task->flags |= RSPAMD_TASK_FLAG_BROKEN_HEADERS;
				rspamd_protocol_add_bad_rcpt(bad_rcpts, *rcpt_pos);
			}
			(*rcpt_pos)++;
			break;
		case skip_spaces:
			/* Do nothing */
			break;
		case quoted_string:
		default:
			msg_err_protocol("bad state when parsing rcpt address: '%*s'",
							 (int) (end - start_addr), start_addr);
			task->flags |= RSPAMD_TASK_FLAG_BROKEN_HEADERS;
			rspamd_protocol_add_bad_rcpt(bad_rcpts, *rcpt_pos);
			(*rcpt_pos)++;
		}
	}
}

#define COMPARE_FLAG_LIT(lit) (len == sizeof(lit) - 1 && memcmp((lit), str, len) == 0)
#define CHECK_PROTOCOL_FLAG(lit, fl)                         \
	do {                                                     \
		if (!known && COMPARE_FLAG_LIT(lit)) {               \
			task->protocol_flags |= (fl);                    \
			known = TRUE;                                    \
			msg_debug_protocol("add protocol flag %s", lit); \
		}                                                    \
	} while (0)
#define CHECK_TASK_FLAG(lit, fl)                         \
	do {                                                 \
		if (!known && COMPARE_FLAG_LIT(lit)) {           \
			task->flags |= (fl);                         \
			known = TRUE;                                \
			msg_debug_protocol("add task flag %s", lit); \
		}                                                \
	} while (0)

static void
rspamd_protocol_handle_flag(struct rspamd_task *task, const char *str,
							gsize len)
{
	gboolean known = FALSE;

	CHECK_TASK_FLAG("pass_all", RSPAMD_TASK_FLAG_PASS_ALL);
	CHECK_TASK_FLAG("no_log", RSPAMD_TASK_FLAG_NO_LOG);
	CHECK_TASK_FLAG("skip", RSPAMD_TASK_FLAG_SKIP);
	CHECK_TASK_FLAG("skip_process", RSPAMD_TASK_FLAG_SKIP_PROCESS);
	CHECK_TASK_FLAG("no_stat", RSPAMD_TASK_FLAG_NO_STAT);
	CHECK_TASK_FLAG("ssl", RSPAMD_TASK_FLAG_SSL);
	CHECK_TASK_FLAG("profile", RSPAMD_TASK_FLAG_PROFILE);

	if (!known && COMPARE_FLAG_LIT("ignore_hang_blacklist")) {
		task->hang_bypass = TRUE;
		known = TRUE;
		msg_debug_protocol("add flag ignore_hang_blacklist");
	}

	CHECK_PROTOCOL_FLAG("milter", RSPAMD_TASK_PROTOCOL_FLAG_MILTER);
	CHECK_PROTOCOL_FLAG("zstd", RSPAMD_TASK_PROTOCOL_FLAG_COMPRESSED);
	CHECK_PROTOCOL_FLAG("ext_urls", RSPAMD_TASK_PROTOCOL_FLAG_EXT_URLS);
	CHECK_PROTOCOL_FLAG("body_block", RSPAMD_TASK_PROTOCOL_FLAG_BODY_BLOCK);
	CHECK_PROTOCOL_FLAG("groups", RSPAMD_TASK_PROTOCOL_FLAG_GROUPS);

	if (!known) {
		msg_warn_protocol("unknown flag: %*s", (int) len, str);
	}
}

#undef COMPARE_FLAG
#undef CHECK_PROTOCOL_FLAG

static void
rspamd_protocol_process_flags(struct rspamd_task *task, const rspamd_ftok_t *hdr)
{
	enum {
		skip_spaces,
		read_flag,
	} state = skip_spaces;
	const char *p, *end, *start;

	p = hdr->begin;
	end = hdr->begin + hdr->len;
	start = NULL;

	while (p < end) {
		switch (state) {
		case skip_spaces:
			if (g_ascii_isspace(*p)) {
				p++;
			}
			else {
				state = read_flag;
				start = p;
			}
			break;
		case read_flag:
			if (*p == ',') {
				if (p > start) {
					rspamd_protocol_handle_flag(task, start, p - start);
				}
				start = NULL;
				state = skip_spaces;
				p++;
			}
			else {
				p++;
			}
			break;
		}
	}

	/* Check remainder */
	if (start && end > start && state == read_flag) {
		rspamd_protocol_handle_flag(task, start, end - start);
	}
}

/*
 * Shared helpers for populating task fields from both v2 (HTTP headers) and
 * v3 (UCL metadata) request formats.
 */

/*
 * The setters below can run once per repeated header or query argument: the
 * last value wins, and the value it replaces is released.
 */
static void
rspamd_protocol_set_from_envelope(struct rspamd_task *task,
								  const char *from_str, gsize from_len)
{
	if (from_len == 0) {
		from_str = "<>";
		from_len = 2;
	}

	if (task->from_envelope) {
		rspamd_email_address_free(task->from_envelope);
	}

	task->from_envelope = rspamd_email_address_from_smtp(from_str, from_len);

	if (!task->from_envelope) {
		msg_err_protocol("bad from value: '%*s'", (int) from_len, from_str);
		task->flags |= RSPAMD_TASK_FLAG_BROKEN_HEADERS;
	}
}

static void
rspamd_protocol_set_ip(struct rspamd_task *task,
					   const char *ip_str, gsize ip_len,
					   gboolean *has_ip)
{
	rspamd_inet_addr_t *addr = NULL;

	/*
	 * The target is written on success only, a bad value keeps the old one.
	 * A unix socket path (milter and proxy pass these for local clients) is
	 * taken as is: the value comes from the client, so it must not trigger
	 * the owner and group lookups of a listen socket definition
	 */
	if (!rspamd_parse_inet_address(&addr,
								   ip_str, ip_len,
								   RSPAMD_INET_ADDRESS_PARSE_REMOTE)) {
		msg_err_protocol("bad ip value: '%*s'", (int) ip_len, ip_str);
	}
	else {
		msg_debug_protocol("read IP value: %*s", (int) ip_len, ip_str);

		if (task->from_addr) {
			rspamd_inet_address_free(task->from_addr);
		}

		task->from_addr = addr;
		*has_ip = TRUE;
	}
}

static void
rspamd_protocol_set_settings_id(struct rspamd_task *task,
								const char *id_str, gsize id_len)
{
	/* The task owns a reference to its settings element */
	if (task->settings_elt) {
		REF_RELEASE(task->settings_elt);
	}

	task->settings_elt = rspamd_config_find_settings_name_ref(
		task->cfg, id_str, id_len);

	if (!task->settings_elt) {
		msg_warn_protocol("unknown settings id: '%*s'", (int) id_len, id_str);
	}
}

static void
rspamd_protocol_set_log_tag(struct rspamd_task *task,
							const char *tag, gsize tag_len)
{
	if (rspamd_fast_utf8_validate(tag, tag_len) == 0) {
		int len = MIN(tag_len, sizeof(task->task_pool->tag.uid) - 1);
		memcpy(task->task_pool->tag.uid, tag, len);
		task->task_pool->tag.uid[len] = '\0';
		/* Keep UUID random portion in sync with the new log tag */
		rspamd_uuid_v7_patch_uid(task->task_uuid, tag, tag_len);
	}
}

/* Only protocol-created containers belong to task_pool. The task setters
 * can also install borrowed milter/proxy containers, so task_free must not
 * unconditionally unref the pointers stored in the task. */
static void
rspamd_protocol_esmtp_args_unref(gpointer data)
{
	if (data != NULL) {
		g_hash_table_unref(data);
	}
}

static GPtrArray *
rspamd_protocol_rcpt_esmtp_args_new(struct rspamd_task *task)
{
	GPtrArray *args = g_ptr_array_new_with_free_func(
		rspamd_protocol_esmtp_args_unref);

	rspamd_mempool_add_destructor(task->task_pool,
		(rspamd_mempool_destruct_t) g_ptr_array_unref, args);

	return args;
}

/*
 * Splits an ESMTP argument into KEY and VALUE; a keyword without a value (e.g.
 * SMTPUTF8, which milter passes without '=') gets an empty one
 */
static gboolean
rspamd_protocol_split_esmtp_arg(const char *arg, gsize len,
								rspamd_ftok_t *key, rspamd_ftok_t *val)
{
	const char *eq = memchr(arg, '=', len);

	key->begin = arg;

	if (eq == NULL) {
		key->len = len;
		val->begin = "";
		val->len = 0;
	}
	else {
		key->len = eq - arg;
		val->begin = eq + 1;
		val->len = len - key->len - 1;
	}

	return key->len > 0;
}

static void
rspamd_protocol_add_mail_esmtp_arg(struct rspamd_task *task,
								   const char *key, gsize key_len,
								   const char *val, gsize val_len)
{
	if (!task->mail_esmtp_args) {
		task->mail_esmtp_args = g_hash_table_new_full(
			rspamd_ftok_icase_hash,
			rspamd_ftok_icase_equal,
			rspamd_fstring_mapped_ftok_free,
			rspamd_fstring_mapped_ftok_free);
		rspamd_mempool_add_destructor(task->task_pool,
			rspamd_protocol_esmtp_args_unref, task->mail_esmtp_args);
	}

	rspamd_fstring_t *fkey = rspamd_fstring_new_init(key, key_len);
	rspamd_fstring_t *fval = rspamd_fstring_new_init(val, val_len);
	rspamd_ftok_t *key_tok = rspamd_ftok_map(fkey);
	rspamd_ftok_t *val_tok = rspamd_ftok_map(fval);

	g_hash_table_replace(task->mail_esmtp_args, key_tok, val_tok);
}

/*
 * Recipient indexes come from the client and size the per-recipient array, so
 * they are bounded by `max_recipients`, or by this when the config sets none.
 */
#define RSPAMD_PROTOCOL_MAX_RCPT_ESMTP_ARGS 1024

static gulong
rspamd_protocol_rcpt_esmtp_args_limit(struct rspamd_task *task)
{
	if (task->cfg && task->cfg->max_recipients > 0) {
		return task->cfg->max_recipients;
	}

	return RSPAMD_PROTOCOL_MAX_RCPT_ESMTP_ARGS;
}

/* Creates the slot for `rcpt_idx` (NULL if new), FALSE if out of range */
static gboolean
rspamd_protocol_rcpt_esmtp_args_reserve(struct rspamd_task *task,
										gulong rcpt_idx)
{
	if (rcpt_idx >= rspamd_protocol_rcpt_esmtp_args_limit(task)) {
		return FALSE;
	}

	if (!task->rcpt_esmtp_args) {
		task->rcpt_esmtp_args = rspamd_protocol_rcpt_esmtp_args_new(task);
	}

	if (task->rcpt_esmtp_args->len <= rcpt_idx) {
		g_ptr_array_set_size(task->rcpt_esmtp_args, rcpt_idx + 1);
	}

	return TRUE;
}

static gboolean
rspamd_protocol_add_rcpt_esmtp_arg(struct rspamd_task *task,
								   gulong rcpt_idx,
								   const char *key, gsize key_len,
								   const char *val, gsize val_len)
{
	if (!rspamd_protocol_rcpt_esmtp_args_reserve(task, rcpt_idx)) {
		return FALSE;
	}

	GHashTable *rcpt_args = g_ptr_array_index(task->rcpt_esmtp_args, rcpt_idx);
	if (!rcpt_args) {
		rcpt_args = g_hash_table_new_full(
			rspamd_ftok_icase_hash,
			rspamd_ftok_icase_equal,
			rspamd_fstring_mapped_ftok_free,
			rspamd_fstring_mapped_ftok_free);
		g_ptr_array_index(task->rcpt_esmtp_args, rcpt_idx) = rcpt_args;
	}

	rspamd_fstring_t *fkey = rspamd_fstring_new_init(key, key_len);
	rspamd_fstring_t *fval = rspamd_fstring_new_init(val, val_len);
	rspamd_ftok_t *key_tok = rspamd_ftok_map(fkey);
	rspamd_ftok_t *val_tok = rspamd_ftok_map(fval);

	g_hash_table_replace(rcpt_args, key_tok, val_tok);

	return TRUE;
}

/*
 * Recipient indexes of ESMTP arguments are request positions, but a recipient
 * that does not parse is not added to rcpt_envelope: drop its arguments and
 * move the next ones down, so that they stay aligned as in milter. Arguments
 * and recipients can come in any order, so this runs once all are parsed.
 * Positions in `bad_rcpts` are ascending; the array is freed here.
 */
static void
rspamd_protocol_reindex_rcpt_esmtp_args(GPtrArray *args, GArray *bad_rcpts)
{
	unsigned int i, nbad = 0, dst = 0;

	if (bad_rcpts == NULL) {
		return;
	}

	if (args != NULL) {
		for (i = 0; i < args->len; i++) {
			gpointer rcpt_args = g_ptr_array_index(args, i);

			if (nbad < bad_rcpts->len &&
				g_array_index(bad_rcpts, gulong, nbad) == i) {
				nbad++;
				rspamd_protocol_esmtp_args_unref(rcpt_args);
			}
			else {
				g_ptr_array_index(args, dst++) = rcpt_args;
			}
		}

		/* Clear the moved slots, so that shrinking does not unref them */
		for (i = dst; i < args->len; i++) {
			g_ptr_array_index(args, i) = NULL;
		}

		g_ptr_array_set_size(args, dst);
	}

	g_array_free(bad_rcpts, TRUE);
}

/*
 * TRUE if `hn_tok` names one of the privileged message source controls
 * (File/Path/Shm/Shm-Offset/Shm-Length), which make rspamd read the message
 * from a local object named by the client.
 *
 * `Filename` is intentionally not matched here: it is descriptive metadata and
 * it never selects a message source.
 */
static gboolean
rspamd_protocol_is_privileged_header(const rspamd_ftok_t *hn_tok)
{
	static const rspamd_ftok_t privileged_headers[] = {
		{sizeof(FILE_HEADER) - 1, FILE_HEADER},
		{sizeof(PATH_HEADER) - 1, PATH_HEADER},
		{sizeof(SHM_HEADER) - 1, SHM_HEADER},
		{sizeof(SHM_OFFSET_HEADER) - 1, SHM_OFFSET_HEADER},
		{sizeof(SHM_LENGTH_HEADER) - 1, SHM_LENGTH_HEADER},
	};
	unsigned int i;

	for (i = 0; i < G_N_ELEMENTS(privileged_headers); i++) {
		if (rspamd_ftok_casecmp(hn_tok, &privileged_headers[i]) == 0) {
			return TRUE;
		}
	}

	return FALSE;
}

/*
 * Vet a request header before it is recorded in task->request_headers.
 *
 * Returns TRUE when the header may be stored. Returns FALSE, with task->err set
 * to a 400 protocol error, when it is a privileged message source control and
 * this connection is not allowed to use one: such a header is never stored, so
 * nothing downstream can act on it.
 */
static gboolean
rspamd_protocol_check_privileged_header(struct rspamd_task *task,
										const rspamd_ftok_t *hn_tok)
{
	if (!rspamd_protocol_is_privileged_header(hn_tok) ||
		rspamd_task_allow_file_shm_input(task)) {
		return TRUE;
	}

	msg_info_protocol("deny privileged message source header %T from %s: this "
					  "connection is not permitted to use file/shm inputs; set "
					  "`allow_file_and_shm_inputs = true` for this worker if all "
					  "of its clients are trusted",
					  hn_tok,
					  rspamd_inet_address_to_string_pretty(task->client_addr));
	g_set_error(&task->err, rspamd_protocol_quark(), 400,
				"file and shm message sources are not allowed on this connection");
	/* This is a client error, so report it as a genuine 400 */
	task->protocol_flags |= RSPAMD_TASK_PROTOCOL_FLAG_VERBATIM_ERR_CODE;

	return FALSE;
}

/*
 * The trust gate of the scan identity (see scan_identity.h).
 *
 * What a client says about who it is and what it wants is honoured only from
 * a source that is trusted for it: the login, the client certificate, the IP
 * of the SMTP client, Deliver-To, everything that chooses settings and the
 * identity assertions. An input that is not honoured is dropped right here:
 * it sets no task field and it is not recorded as a request header (or left
 * in the /checkv3 metadata), so that neither task:get_request_header() nor a
 * selector can read around the gate.
 *
 * The carriers that are guarded, with the bit of each:
 * - `user`: the `User` and `TLS-Cert-Subject` headers, metadata `user`;
 * - `ip`: the `IP` header, metadata `ip`;
 * - `deliver_to`: the `Deliver-To` header, metadata `deliver_to`;
 * - `settings`: the `Settings-ID`, `Settings-ID-Override`, `Settings`,
 *   `Maxscore` and `Softscore` headers, metadata `settings_id` and `settings`;
 * - `identity`: every `Identity-*` header, metadata `identity`.
 * A query argument is a header by the time it gets here, and an entry of the
 * metadata `headers` object is judged by its name as a header is.
 */

static void
rspamd_protocol_log_dropped(struct rspamd_task *task, unsigned int bit,
							enum rspamd_identity_carrier carrier,
							const char *name, gsize name_len)
{
	const char *what = (carrier == RSPAMD_IDENTITY_CARRIER_METADATA) ? "metadata key" : "request header";
	const char *bit_name = rspamd_identity_trust_to_string((enum rspamd_identity_trust) bit);
	const char *conn = rspamd_identity_connector_name(task->identity_peer.connector);
	const char *who = "the source";
	unsigned int held = 0;

	if (bit_name == NULL) {
		bit_name = "?";
	}

	if ((task->identity_peer.flags & RSPAMD_IDENTITY_PEER_HOP) &&
		!(task->identity_peer.hop_trust & bit)) {
		/* Not the client: the connector of the proxy lacks the bit here */
		who = "the proxy in front";
	}

	msg_debug_protocol("drop %s %*s: %s is not trusted for %s",
					   what, (int) name_len, name, who, bit_name);

	/* Any client can make us drop things, so this line is rare */
	if (rspamd_identity_drop_log_allowed(bit, task->task_timestamp, &held)) {
		msg_info_protocol("dropped %s %*s from %s (connector %s): %s is "
						  "not trusted for `%s'; %ud more inputs of this kind "
						  "were dropped since the last such message",
						  what, (int) name_len, name,
						  task->client_addr ? rspamd_inet_address_to_string_pretty(task->client_addr) : "unknown",
						  conn ? conn : "none", who, bit_name, held);
	}
}

/*
 * The gate for one input. FALSE: the input is not honoured and must be
 * dropped. An identity assertion that is honoured is recorded here.
 */
static gboolean
rspamd_protocol_gate_input(struct rspamd_task *task,
						   enum rspamd_identity_input input,
						   enum rspamd_identity_carrier carrier,
						   const char *name, gsize name_len,
						   const char *value, gsize value_len)
{
	unsigned int bit = rspamd_identity_input_bit(input);
	const char *why;

	if (input == RSPAMD_IDENTITY_INPUT_NONE) {
		return TRUE;
	}

	if (input == RSPAMD_IDENTITY_INPUT_CONNECTOR) {
		/*
		 * The hop header is taken by rspamd_protocol_bind_identity() or it
		 * means nothing: it is never an input and never a request header
		 */
		msg_debug_protocol("drop the hop header %*s", (int) name_len, name);

		return FALSE;
	}

	if (!rspamd_task_identity_honours(task, (enum rspamd_identity_trust) bit, carrier)) {
		rspamd_protocol_log_dropped(task, bit, carrier, name, name_len);

		return FALSE;
	}

	switch (input) {
	case RSPAMD_IDENTITY_INPUT_TENANT:
	case RSPAMD_IDENTITY_INPUT_ACCOUNT:
	case RSPAMD_IDENTITY_INPUT_LANE:
		why = rspamd_task_assert_identity(task, input, value, value_len);

		if (why != NULL) {
			msg_info_protocol("identity assertion %*s cannot be used: %s",
							  (int) name_len, name, why);
		}
		break;
	case RSPAMD_IDENTITY_INPUT_CERT_SUBJECT:
		rspamd_task_set_cert_subject(task, value, value_len);
		break;
	default:
		break;
	}

	return TRUE;
}

/* The gate for a request header (a query argument is one by now) */
static gboolean
rspamd_protocol_gate_http_header(struct rspamd_task *task,
								 const struct rspamd_http_header *h)
{
	return rspamd_protocol_gate_input(task,
									  rspamd_identity_classify_input(h->name.begin, h->name.len),
									  RSPAMD_IDENTITY_CARRIER_HEADER,
									  h->name.begin, h->name.len,
									  h->value.begin, h->value.len);
}

/* The last value of a request header, which is the one the header loop keeps */
static const rspamd_ftok_t *
rspamd_protocol_last_header(struct rspamd_http_message *msg, const char *name)
{
	rspamd_ftok_t srch;
	khiter_t k;

	srch.begin = name;
	srch.len = strlen(name);
	k = kh_get(rspamd_http_headers_hash, msg->headers, &srch);

	if (k == kh_end(msg->headers)) {
		return NULL;
	}

	/* The head of a utlist list points back to its tail */
	return &kh_value(msg->headers, k)->prev->value;
}

/*
 * Chooses the connector of the request and takes the hop header that a proxy
 * in front may have written. This goes before any header is looked at: every
 * gated input is judged by what is decided here.
 * @param tag value of MTA-Tag or NULL
 * @param mta_name value of MTA-Name or NULL
 */
static void
rspamd_protocol_bind_identity(struct rspamd_task *task,
							  struct rspamd_http_message *msg,
							  const char *tag, gsize tag_len,
							  const char *mta_name, gsize mta_name_len)
{
	struct rspamd_identity_peer *peer = &task->identity_peer;
	struct rspamd_http_header *chain, *cur;
	const rspamd_ftok_t *stamp = NULL;
	gboolean conflict = FALSE;
	rspamd_ftok_t srch;
	khiter_t k;
	unsigned int held = 0;

	if (!(peer->flags & RSPAMD_IDENTITY_PEER_BOUND)) {
		rspamd_identity_peer_bind(peer, tag, tag_len, mta_name, mta_name_len);
	}

	if (!(peer->flags & RSPAMD_IDENTITY_PEER_SET) ||
		(peer->flags & (RSPAMD_IDENTITY_PEER_GATED | RSPAMD_IDENTITY_PEER_HOP))) {
		/*
		 * No network client, or the proxy of this very process has chosen
		 * and gated already: a hop header in the request is a forged one
		 */
		return;
	}

	RSPAMD_FTOK_ASSIGN(&srch, RSPAMD_IDENTITY_CONNECTOR_HEADER);
	k = kh_get(rspamd_http_headers_hash, msg->headers, &srch);

	if (k == kh_end(msg->headers)) {
		return;
	}

	chain = kh_value(msg->headers, k);

	DL_FOREACH(chain, cur)
	{
		if (stamp == NULL) {
			stamp = &cur->value;
		}
		else if (rspamd_ftok_cmp(stamp, &cur->value) != 0) {
			conflict = TRUE;
		}
	}

	switch (rspamd_identity_peer_apply_hop(task->cfg, peer,
										   conflict ? NULL : stamp->begin,
										   conflict ? 0 : stamp->len)) {
	case RSPAMD_IDENTITY_HOP_IGNORED:
		msg_debug_protocol("ignore the hop header %T: the peer is not trusted "
						   "for identity",
						   stamp);

		/* Every proxy writes the header, so this is worth a line only where
		 * connectors are configured and the proxy is not among them */
		if (rspamd_identity_has_connectors(task->cfg) &&
			rspamd_identity_drop_log_allowed(0, task->task_timestamp, &held)) {
			msg_info_protocol("ignored %s: %T from %s: the peer is no connector "
							  "with the `identity' trust bit, the request is "
							  "judged as its own; %ud more such headers were "
							  "ignored since the last such message",
							  RSPAMD_IDENTITY_CONNECTOR_HEADER, stamp,
							  task->client_addr ? rspamd_inet_address_to_string_pretty(task->client_addr) : "unknown",
							  held);
		}
		break;
	case RSPAMD_IDENTITY_HOP_KNOWN:
	case RSPAMD_IDENTITY_HOP_NO_CONNECTOR:
		msg_debug_protocol("the hop in front has matched its client to the "
						   "connector %T",
						   stamp);
		break;
	case RSPAMD_IDENTITY_HOP_UNKNOWN:
		msg_debug_protocol("the hop in front names the connector %T, which is "
						   "not configured here",
						   stamp);

		/* A difference between two configurations: every request has it */
		if (rspamd_identity_drop_log_allowed(0, task->task_timestamp, &held)) {
			msg_warn_protocol("the hop in front names the connector %T, which "
							  "is not configured here: its client gets no "
							  "connector and no trust; %ud more such headers "
							  "were seen since the last such message",
							  stamp, held);
		}
		break;
	case RSPAMD_IDENTITY_HOP_CONFLICT:
		msg_warn_protocol("the request has several different %s headers: "
						  "nothing of it is trusted",
						  RSPAMD_IDENTITY_CONNECTOR_HEADER);
		break;
	}
}

#define IF_HEADER(name)          \
	srch.begin = (name);         \
	srch.len = sizeof(name) - 1; \
	if (rspamd_ftok_casecmp(hn_tok, &srch) == 0)

gboolean
rspamd_protocol_handle_headers(struct rspamd_task *task,
							   struct rspamd_http_message *msg)
{
	rspamd_ftok_t *hn_tok, *hv_tok, srch;
	const rspamd_ftok_t *mta_tag_tok, *mta_name_tok;
	gboolean has_ip = FALSE, seen_settings_header = FALSE;
	struct rspamd_http_header *header, *h;
	char *ntok;
	/* Arguments set before (e.g. by milter) are not indexed by this request */
	GPtrArray *preset_rcpt_args = task->rcpt_esmtp_args;
	GArray *bad_rcpts = NULL;
	gulong rcpt_pos = 0;

	/* The connector first: the headers below are judged by its trust bits */
	mta_tag_tok = rspamd_protocol_last_header(msg, MTA_TAG_HEADER);
	mta_name_tok = rspamd_protocol_last_header(msg, MTA_NAME_HEADER);
	rspamd_protocol_bind_identity(task, msg,
								  mta_tag_tok ? mta_tag_tok->begin : NULL,
								  mta_tag_tok ? mta_tag_tok->len : 0,
								  mta_name_tok ? mta_name_tok->begin : NULL,
								  mta_name_tok ? mta_name_tok->len : 0);

	kh_foreach_value (msg->headers, header, {
		DL_FOREACH (header, h) {
			/* What the source is not trusted for is as good as not sent */
			if (!rspamd_protocol_gate_http_header (task, h)) {
				continue;
}

			ntok = rspamd_mempool_ftokdup (task->task_pool, &h->name);
			hn_tok = rspamd_mempool_alloc (task->task_pool, sizeof (*hn_tok));
			hn_tok->begin = ntok;
			hn_tok->len = h->name.len;


			ntok = rspamd_mempool_ftokdup (task->task_pool, &h->value);
			hv_tok = rspamd_mempool_alloc (task->task_pool, sizeof (*hv_tok));
			hv_tok->begin = ntok;
			hv_tok->len = h->value.len;

			switch (*hn_tok->begin) {
		case 'd':
		case 'D':
			IF_HEADER(DELIVER_TO_HEADER)
			{
				/* An empty value keeps the previous one */
				if (hv_tok->len > 0) {
					task->deliver_to = rspamd_protocol_escape_braces(task, hv_tok);
					msg_debug_protocol("read deliver-to header, value: %s",
									   task->deliver_to);
				}
			}
			else
			{
				msg_debug_protocol("wrong header: %T", hn_tok);
			}
			break;
		case 'h':
		case 'H':
			IF_HEADER(HELO_HEADER)
			{
				task->helo = rspamd_mempool_ftokdup(task->task_pool, hv_tok);
				msg_debug_protocol("read helo header, value: %s", task->helo);
			}
			IF_HEADER(HOSTNAME_HEADER)
			{
				task->hostname = rspamd_mempool_ftokdup(task->task_pool,
														hv_tok);
				msg_debug_protocol("read hostname header, value: %s", task->hostname);
			}
			break;
		case 'f':
		case 'F':
			IF_HEADER(FROM_HEADER)
			{
				msg_debug_protocol("read from header, value: %T", hv_tok);
				rspamd_protocol_set_from_envelope(task, hv_tok->begin, hv_tok->len);
			}
			IF_HEADER(FILENAME_HEADER)
			{
				task->msg.fpath = rspamd_mempool_ftokdup(task->task_pool,
														 hv_tok);
				msg_debug_protocol("read filename header, value: %s", task->msg.fpath);
			}
			IF_HEADER(FLAGS_HEADER)
			{
				msg_debug_protocol("read flags header, value: %T", hv_tok);
				rspamd_protocol_process_flags(task, hv_tok);
			}
			break;
		case 'q':
		case 'Q':
			IF_HEADER(QUEUE_ID_HEADER)
			{
				task->queue_id = rspamd_mempool_ftokdup(task->task_pool,
														hv_tok);
				msg_debug_protocol("read queue_id header, value: %s", task->queue_id);
			}
			else
			{
				msg_debug_protocol("wrong header: %T", hn_tok);
			}
			break;
		case 'r':
		case 'R':
			IF_HEADER(RCPT_HEADER)
			{
				rspamd_protocol_process_recipients(task, hv_tok,
												   &rcpt_pos, &bad_rcpts);
				msg_debug_protocol("read rcpt header, value: %T", hv_tok);
			}
			IF_HEADER(RAW_DATA_HEADER)
			{
				srch.begin = "yes";
				srch.len = 3;

				msg_debug_protocol("read raw data header, value: %T", hv_tok);

				if (rspamd_ftok_casecmp(hv_tok, &srch) == 0) {
					task->flags &= ~RSPAMD_TASK_FLAG_MIME;
					msg_debug_protocol("disable mime parsing");
				}
			}
			break;
		case 'i':
		case 'I':
			IF_HEADER(IP_ADDR_HEADER)
			{
				rspamd_protocol_set_ip(task, hv_tok->begin, hv_tok->len, &has_ip);
			}
			else
			{
				msg_debug_protocol("wrong header: %T", hn_tok);
			}
			break;
		case 'p':
		case 'P':
			IF_HEADER(PASS_HEADER)
			{
				srch.begin = "all";
				srch.len = 3;

				msg_debug_protocol("read pass header, value: %T", hv_tok);

				if (rspamd_ftok_casecmp(hv_tok, &srch) == 0) {
					task->flags |= RSPAMD_TASK_FLAG_PASS_ALL;
					msg_debug_protocol("pass all filters");
				}
			}
			IF_HEADER(PROFILE_HEADER)
			{
				msg_debug_protocol("read profile header, value: %T", hv_tok);
				task->flags |= RSPAMD_TASK_FLAG_PROFILE;
			}
			break;
		case 's':
		case 'S':
			IF_HEADER(SETTINGS_ID_HEADER)
			{
				msg_debug_protocol("read settings-id header, value: %T", hv_tok);
				rspamd_protocol_set_settings_id(task, hv_tok->begin, hv_tok->len);

				if (task->settings_elt == NULL) {
					GString *known_ids = g_string_new(NULL);
					struct rspamd_config_settings_elt *cur;

					DL_FOREACH(task->cfg->setting_ids, cur)
					{
						rspamd_printf_gstring(known_ids, "%s(%ud);",
											  cur->name, cur->id);
					}

					msg_warn_protocol("settings id %T(%d) not found; known_ids: %v",
									  hv_tok,
									  rspamd_config_name_to_id(hv_tok->begin, hv_tok->len),
									  known_ids);

					g_string_free(known_ids, TRUE);
				}
				else {
					msg_debug_protocol("applied settings id %T -> %ud", hv_tok,
									   task->settings_elt->id);
				}
			}
			IF_HEADER(SETTINGS_HEADER)
			{
				msg_debug_protocol("read settings header, value: %T", hv_tok);
				seen_settings_header = TRUE;
			}
			break;
		case 'u':
		case 'U':
			IF_HEADER(USER_HEADER)
			{
				/*
								 * We must ignore User header in case of spamc, as SA has
								 * different meaning of this header
								 */
				msg_debug_protocol("read user header, value: %T", hv_tok);
				if (!RSPAMD_TASK_IS_SPAMC(task)) {
					task->auth_user = rspamd_mempool_ftokdup(task->task_pool,
															 hv_tok);
				}
				else {
					msg_info_protocol("ignore user header: legacy SA protocol");
				}
			}
			IF_HEADER(URLS_HEADER)
			{
				msg_debug_protocol("read urls header, value: %T", hv_tok);

				srch.begin = "extended";
				srch.len = 8;

				if (rspamd_ftok_casecmp(hv_tok, &srch) == 0) {
					task->protocol_flags |= RSPAMD_TASK_PROTOCOL_FLAG_EXT_URLS;
					msg_debug_protocol("extended urls information");
				}

				/* TODO: add more formats there */
			}
			IF_HEADER(USER_AGENT_HEADER)
			{
				msg_debug_protocol("read user-agent header, value: %T", hv_tok);

				/*
				 * The value is recorded as a plain request header (below) and
				 * nothing else is derived from it on purpose.
				 *
				 * In particular RSPAMD_TASK_PROTOCOL_FLAG_LOCAL_CLIENT is
				 * transport derived: it is set by the accepting worker from the
				 * actual socket and peer identity and it MUST NEVER be inferred
				 * from `User-Agent` or from any other client controlled value,
				 * otherwise any remote client can claim to be a local rspamc.
				 */
			}
			break;
		case 'l':
		case 'L':
			IF_HEADER(NO_LOG_HEADER)
			{
				msg_debug_protocol("read log header, value: %T", hv_tok);
				srch.begin = "no";
				srch.len = 2;

				if (rspamd_ftok_casecmp(hv_tok, &srch) == 0) {
					task->flags |= RSPAMD_TASK_FLAG_NO_LOG;
				}
			}
			IF_HEADER(LOG_TAG_HEADER)
			{
				msg_debug_protocol("read log-tag header, value: %T", hv_tok);
				rspamd_protocol_set_log_tag(task, hv_tok->begin, hv_tok->len);
			}
			break;
		case 'm':
		case 'M':
			IF_HEADER(MTA_TAG_HEADER)
			{
				char *mta_tag;
				mta_tag = rspamd_mempool_ftokdup(task->task_pool, hv_tok);
				rspamd_mempool_set_variable(task->task_pool,
											RSPAMD_MEMPOOL_MTA_TAG,
											mta_tag, NULL);
				msg_debug_protocol("read MTA-Tag header, value: %s", mta_tag);
			}
			IF_HEADER(MTA_NAME_HEADER)
			{
				char *mta_name;
				mta_name = rspamd_mempool_ftokdup(task->task_pool, hv_tok);
				rspamd_mempool_set_variable(task->task_pool,
											RSPAMD_MEMPOOL_MTA_NAME,
											mta_name, NULL);
				msg_debug_protocol("read MTA-Name header, value: %s", mta_name);
			}
			IF_HEADER(MILTER_HEADER)
			{
				task->protocol_flags |= RSPAMD_TASK_PROTOCOL_FLAG_MILTER;
				msg_debug_protocol("read Milter header, value: %T", hv_tok);
			}
			break;
		case 't':
		case 'T':
			IF_HEADER(TLS_CIPHER_HEADER)
			{
				task->flags |= RSPAMD_TASK_FLAG_SSL;
				msg_debug_protocol("read TLS cipher header, value: %T", hv_tok);
			}
			break;
		case 'x':
		case 'X':
			IF_HEADER("X-Rspamd-Mail-Esmtp-Args")
			{
				/* No commas: this is a macro argument */
				rspamd_ftok_t arg_key;
				rspamd_ftok_t arg_val;

				/* Parse KEY=VALUE or KEY format */
				if (rspamd_protocol_split_esmtp_arg(hv_tok->begin, hv_tok->len,
													&arg_key, &arg_val)) {
					rspamd_protocol_add_mail_esmtp_arg(task,
													   arg_key.begin, arg_key.len,
													   arg_val.begin, arg_val.len);
					msg_debug_protocol("parsed mail ESMTP arg from header");
				}
			}
			IF_HEADER("X-Rspamd-Rcpt-Esmtp-Args")
			{
				/* Parse IDX:KEY=VALUE format */
				const char *p = hv_tok->begin;
				const char *end = hv_tok->begin + hv_tok->len;
				const char *colon = memchr(p, ':', hv_tok->len);

				if (colon && colon > p) {
					gulong rcpt_idx;

					/* Digits only: no sign, spaces or overflow */
					if (!rspamd_strtoul(p, colon - p, &rcpt_idx)) {
						msg_warn_protocol("bad recipient index in rcpt ESMTP arg: '%T'",
										  hv_tok);
					}
					else {
						rspamd_ftok_t arg_key;
						rspamd_ftok_t arg_val;

						/* Parse KEY=VALUE or KEY */
						p = colon + 1;

						if (rspamd_protocol_split_esmtp_arg(p, end - p,
															&arg_key, &arg_val)) {
							if (rspamd_protocol_add_rcpt_esmtp_arg(task, rcpt_idx,
																   arg_key.begin, arg_key.len,
																   arg_val.begin, arg_val.len)) {
								msg_debug_protocol("parsed rcpt ESMTP arg for idx %ul", rcpt_idx);
							}
							else {
								msg_warn_protocol("recipient index %ul in rcpt ESMTP arg is "
												  "out of range, limit is %ul",
												  rcpt_idx,
												  rspamd_protocol_rcpt_esmtp_args_limit(task));
							}
						}
					}
				}
			}
			break;
		default:
			msg_debug_protocol("generic header: %T", hn_tok);
			break;
				}

				/*
				 * Defence in depth: File/Path/Shm/Shm-Offset/Shm-Length have no
				 * case arm of their own, so this unconditional store is the only
				 * way they reach rspamd_task_load_message
				 */
				if (!rspamd_protocol_check_privileged_header (task, hn_tok)) {
		if (bad_rcpts) {
			g_array_free(bad_rcpts, TRUE);
		}

		return FALSE;
				}

				rspamd_task_add_request_header (task, hn_tok, hv_tok);
}
}); /* End of kh_foreach_value */

rspamd_protocol_reindex_rcpt_esmtp_args(
	preset_rcpt_args == NULL ? task->rcpt_esmtp_args : NULL, bad_rcpts);

if (seen_settings_header && task->settings_elt) {
	msg_info_task("both settings id %s and settings header are present, "
				  "settings will be merged",
				  task->settings_elt->name);
}

if (!has_ip) {
	task->flags |= RSPAMD_TASK_FLAG_NO_IP;
}

return TRUE;
}

gboolean
rspamd_protocol_handle_request(struct rspamd_task *task,
							   struct rspamd_http_message *msg)
{
	gboolean ret = TRUE;

	if (msg->method == HTTP_SYMBOLS) {
		msg_debug_protocol("got legacy SYMBOLS method, enable rspamc protocol workaround");
		task->cmd = CMD_CHECK_RSPAMC;
	}
	else if (msg->method == HTTP_CHECK) {
		msg_debug_protocol("got legacy CHECK method, enable rspamc protocol workaround");
		task->cmd = CMD_CHECK_RSPAMC;
	}
	else {
		ret = rspamd_protocol_handle_url(task, msg);
	}

	if (msg->flags & RSPAMD_HTTP_FLAG_SPAMC) {
		msg_debug_protocol("got legacy SA input, enable spamc protocol workaround");
		task->cmd = CMD_CHECK_SPAMC;
	}

	return ret;
}

/* Structure for writing tree data */
struct tree_cb_data {
	ucl_object_t *top;
	khash_t(rspamd_url_host_hash) * seen;
	struct rspamd_task *task;
};

static ucl_object_t *
rspamd_protocol_extended_url(struct rspamd_task *task,
							 struct rspamd_url *url,
							 const char *encoded, gsize enclen)
{
	ucl_object_t *obj, *elt;

	obj = ucl_object_typed_new(UCL_OBJECT);

	elt = ucl_object_fromstring_common(encoded, enclen, 0);
	ucl_object_insert_key(obj, elt, "url", 0, false);

	if (url->tldlen > 0) {
		elt = ucl_object_fromstring_common(rspamd_url_tld_unsafe(url),
										   url->tldlen, 0);
		ucl_object_insert_key(obj, elt, "tld", 0, false);
	}
	if (url->hostlen > 0) {
		elt = ucl_object_fromstring_common(rspamd_url_host_unsafe(url),
										   url->hostlen, 0);
		ucl_object_insert_key(obj, elt, "host", 0, false);
	}

	ucl_object_t *flags = ucl_object_typed_new(UCL_ARRAY);

	for (unsigned int i = 0; i < RSPAMD_URL_MAX_FLAG_SHIFT; i++) {
		if (url->flags & (1u << i)) {
			ucl_object_t *fl = ucl_object_fromstring(rspamd_url_flag_to_string(1u << i));
			ucl_array_append(flags, fl);
		}
	}

	ucl_object_insert_key(obj, flags, "flags", 0, false);

	if (url->ext && url->ext->linked_url) {
		encoded = rspamd_url_encode(url->ext->linked_url, &enclen, task->task_pool);
		elt = rspamd_protocol_extended_url(task, url->ext->linked_url, encoded,
										   enclen);
		ucl_object_insert_key(obj, elt, "linked_url", 0, false);
	}

	return obj;
}

/*
 * Callback for writing urls
 */
static void
urls_protocol_cb(struct rspamd_url *url, struct tree_cb_data *cb)
{
	ucl_object_t *obj;
	struct rspamd_task *task = cb->task;
	const char *user_field = "unknown", *encoded = NULL;
	gboolean has_user = FALSE;
	unsigned int len = 0;
	gsize enclen = 0;

	if (!(task->protocol_flags & RSPAMD_TASK_PROTOCOL_FLAG_EXT_URLS)) {
		if (url->hostlen > 0) {
			if (rspamd_url_host_set_has(cb->seen, url)) {
				return;
			}

			goffset err_offset;

			if ((err_offset = rspamd_fast_utf8_validate(rspamd_url_host_unsafe(url),
														url->hostlen)) == 0) {
				obj = ucl_object_fromstring_common(rspamd_url_host_unsafe(url),
												   url->hostlen, 0);
			}
			else {
				obj = ucl_object_fromstring_common(rspamd_url_host_unsafe(url),
												   err_offset - 1, 0);
			}
		}
		else {
			return;
		}

		rspamd_url_host_set_add(cb->seen, url);
	}
	else {
		encoded = rspamd_url_encode(url, &enclen, task->task_pool);
		obj = rspamd_protocol_extended_url(task, url, encoded, enclen);
	}

	ucl_array_append(cb->top, obj);

	if (cb->task->cfg->log_urls) {
		if (task->auth_user) {
			user_field = task->auth_user;
			len = strlen(task->auth_user);
			has_user = TRUE;
		}
		else if (task->from_envelope) {
			user_field = task->from_envelope->addr;
			len = task->from_envelope->addr_len;
		}

		if (!encoded) {
			encoded = rspamd_url_encode(url, &enclen, task->task_pool);
		}

		msg_notice_task_encrypted("<%s> %s: %*s; ip: %s; URL: %*s",
								  MESSAGE_FIELD_CHECK(task, message_id),
								  has_user ? "user" : "from",
								  len, user_field,
								  rspamd_inet_address_to_string(task->from_addr),
								  (int) enclen, encoded);
	}
}

static ucl_object_t *
rspamd_urls_tree_ucl(khash_t(rspamd_url_hash) * set,
					 struct rspamd_task *task)
{
	struct tree_cb_data cb;
	ucl_object_t *obj;
	struct rspamd_url *u;

	obj = ucl_object_typed_new(UCL_ARRAY);
	cb.top = obj;
	cb.task = task;
	cb.seen = kh_init(rspamd_url_host_hash);

	kh_foreach_key(set, u, {
		if (!(u->protocol & PROTOCOL_MAILTO)) {
			urls_protocol_cb(u, &cb);
		}
	});

	kh_destroy(rspamd_url_host_hash, cb.seen);

	return obj;
}

static void
emails_protocol_cb(struct rspamd_url *url, struct tree_cb_data *cb)
{
	ucl_object_t *obj;

	if (url->userlen > 0 && url->hostlen > 0) {
		obj = ucl_object_fromlstring(rspamd_url_user_unsafe(url),
									 url->userlen + url->hostlen + 1);
		ucl_array_append(cb->top, obj);
	}
}

static ucl_object_t *
rspamd_emails_tree_ucl(khash_t(rspamd_url_hash) * set,
					   struct rspamd_task *task)
{
	struct tree_cb_data cb;
	ucl_object_t *obj;
	struct rspamd_url *u;

	obj = ucl_object_typed_new(UCL_ARRAY);
	cb.top = obj;
	cb.task = task;

	kh_foreach_key(set, u, {
		if ((u->protocol & PROTOCOL_MAILTO)) {
			emails_protocol_cb(u, &cb);
		}
	});


	return obj;
}


/* Write new subject */
static const char *
rspamd_protocol_rewrite_subject(struct rspamd_task *task)
{
	GString *subj_buf;
	char *res;
	const char *s, *c, *p;
	gsize slen = 0;

	c = rspamd_mempool_get_variable(task->task_pool, "metric_subject");

	if (c == NULL) {
		c = task->cfg->subject;
	}

	if (c == NULL) {
		c = SPAM_SUBJECT;
	}

	p = c;
	s = MESSAGE_FIELD_CHECK(task, subject);

	if (s) {
		slen = strlen(s);
	}

	subj_buf = g_string_sized_new(strlen(c) + slen);

	while (*p) {
		if (*p == '%') {
			switch (p[1]) {
			case 's':
				g_string_append_len(subj_buf, c, p - c);

				if (s) {
					g_string_append_len(subj_buf, s, slen);
				}
				c = p + 2;
				p += 2;
				break;
			case 'd':
				g_string_append_len(subj_buf, c, p - c);
				rspamd_printf_gstring(subj_buf, "%.2f", task->result->score);
				c = p + 2;
				p += 2;
				break;
			case '%':
				g_string_append_len(subj_buf, c, p - c);
				g_string_append_c(subj_buf, '%');
				c = p + 2;
				p += 2;
				break;
			default:
				p++; /* Just % something unknown */
				break;
			}
		}
		else {
			p++;
		}
	}

	if (p > c) {
		g_string_append_len(subj_buf, c, p - c);
	}

	res = rspamd_mime_header_encode(subj_buf->str, subj_buf->len, false);

	rspamd_mempool_add_destructor(task->task_pool,
								  (rspamd_mempool_destruct_t) g_free,
								  res);
	g_string_free(subj_buf, TRUE);

	return res;
}

static ucl_object_t *
rspamd_metric_symbol_ucl(struct rspamd_task *task, struct rspamd_symbol_result *sym)
{
	ucl_object_t *obj = NULL, *ar;
	const char *description = NULL;
	struct rspamd_symbol_option *opt;

	if (sym->sym != NULL) {
		description = sym->sym->description;
	}

	obj = ucl_object_typed_new(UCL_OBJECT);
	ucl_object_insert_key(obj, ucl_object_fromstring(sym->name), "name", 0, false);
	ucl_object_insert_key(obj, ucl_object_fromdouble(sym->score), "score", 0, false);

	if (task->cmd == CMD_CHECK_V2 || task->cmd == CMD_CHECK_V3) {
		if (sym->sym) {
			ucl_object_insert_key(obj, ucl_object_fromdouble(sym->sym->score), "metric_score", 0, false);
		}
		else {
			ucl_object_insert_key(obj, ucl_object_fromdouble(0.0),
								  "metric_score", 0, false);
		}
	}

	if (description) {
		ucl_object_insert_key(obj, ucl_object_fromstring(description),
							  "description", 0, false);
	}

	if (sym->options != NULL) {
		ar = ucl_object_typed_new(UCL_ARRAY);

		DL_FOREACH(sym->opts_head, opt)
		{
			ucl_array_append(ar, ucl_object_fromstring_common(opt->option,
															  opt->optlen, 0));
		}

		ucl_object_insert_key(obj, ar, "options", 0, false);
	}

	return obj;
}

static ucl_object_t *
rspamd_metric_group_ucl(struct rspamd_task *task,
						struct rspamd_symbols_group *gr, double score)
{
	ucl_object_t *obj = NULL;

	obj = ucl_object_typed_new(UCL_OBJECT);
	ucl_object_insert_key(obj, ucl_object_fromdouble(score),
						  "score", 0, false);

	if (gr->description) {
		ucl_object_insert_key(obj, ucl_object_fromstring(gr->description),
							  "description", 0, false);
	}

	return obj;
}

static ucl_object_t *
rspamd_scan_result_ucl(struct rspamd_task *task,
					   struct rspamd_scan_result *mres, ucl_object_t *top)
{
	struct rspamd_symbol_result *sym;
	gboolean is_spam;
	struct rspamd_action *action;
	ucl_object_t *obj = NULL, *sobj;
	const char *subject;
	struct rspamd_passthrough_result *pr = NULL;

	action = rspamd_check_action_metric(task, &pr, NULL);
	is_spam = !(action->flags & RSPAMD_ACTION_HAM);

	if (task->cmd == CMD_CHECK) {
		obj = ucl_object_typed_new(UCL_OBJECT);
		ucl_object_insert_key(obj,
							  ucl_object_frombool(is_spam),
							  "is_spam", 0, false);
	}
	else {
		obj = top;
	}

	if (pr) {
		if (pr->message && !(pr->flags & RSPAMD_PASSTHROUGH_NO_SMTP_MESSAGE)) {
			/* Add smtp message if it does not exist: see #3269 for details */
			if (ucl_object_lookup(task->messages, "smtp_message") == NULL) {
				ucl_object_insert_key(task->messages,
									  ucl_object_fromstring_common(pr->message, 0, UCL_STRING_RAW),
									  "smtp_message", 0,
									  false);
			}
		}

		ucl_object_insert_key(obj,
							  ucl_object_fromstring(pr->module),
							  "passthrough_module", 0, false);
	}

	ucl_object_insert_key(obj,
						  ucl_object_frombool(RSPAMD_TASK_IS_SKIPPED(task)),
						  "is_skipped", 0, false);

	if (!isnan(mres->score)) {
		ucl_object_insert_key(obj, ucl_object_fromdouble(mres->score),
							  "score", 0, false);
	}
	else {
		ucl_object_insert_key(obj,
							  ucl_object_fromdouble(0.0), "score", 0, false);
	}

	ucl_object_insert_key(obj,
						  ucl_object_fromdouble(rspamd_task_get_required_score(task, mres)),
						  "required_score", 0, false);
	ucl_object_insert_key(obj,
						  ucl_object_fromstring(action->name),
						  "action", 0, false);

	if (action->action_type == METRIC_ACTION_REWRITE_SUBJECT) {
		subject = rspamd_protocol_rewrite_subject(task);

		if (subject) {
			ucl_object_insert_key(obj, ucl_object_fromstring(subject),
								  "subject", 0, false);
		}
	}
	if (action->flags & RSPAMD_ACTION_MILTER) {
		/* Treat milter action specially */
		if (action->action_type == METRIC_ACTION_DISCARD) {
			ucl_object_insert_key(obj, ucl_object_fromstring("discard"),
								  "reject", 0, false);
		}
		else if (action->action_type == METRIC_ACTION_QUARANTINE) {
			ucl_object_insert_key(obj, ucl_object_fromstring("quarantine"),
								  "reject", 0, false);
		}
	}

	/* Now handle symbols */
	if (task->cmd != CMD_CHECK) {
		/* Insert actions thresholds */
		ucl_object_t *actions_obj = ucl_object_typed_new(UCL_OBJECT);

		for (int i = task->result->nactions - 1; i >= 0; i--) {
			struct rspamd_action_config *action_lim = &task->result->actions_config[i];

			if (!isnan(action_lim->cur_limit) &&
				!(action_lim->action->flags & (RSPAMD_ACTION_NO_THRESHOLD | RSPAMD_ACTION_HAM))) {
				ucl_object_insert_key(actions_obj, ucl_object_fromdouble(action_lim->cur_limit),
									  action_lim->action->name, 0, true);
			}
		}

		ucl_object_insert_key(obj, actions_obj, "thresholds", 0, false);

		/* For checkv2 we insert symbols as a separate object */
		obj = ucl_object_typed_new(UCL_OBJECT);
	}

	kh_foreach_value(mres->symbols, sym, {
		if (!(sym->flags & RSPAMD_SYMBOL_RESULT_IGNORED)) {
			sobj = rspamd_metric_symbol_ucl(task, sym);
			ucl_object_insert_key(obj, sobj, sym->name, 0, false);
		}
	});

	if (task->cmd != CMD_CHECK) {
		/* For checkv2 we insert symbols as a separate object */
		ucl_object_insert_key(top, obj, "symbols", 0, false);
	}
	else {
		/* For legacy check we just insert it as "default" all together */
		ucl_object_insert_key(top, obj, DEFAULT_METRIC, 0, false);
	}

	/* Handle groups if needed */
	if (task->protocol_flags & RSPAMD_TASK_PROTOCOL_FLAG_GROUPS) {
		struct rspamd_symbols_group *gr;
		double gr_score;

		obj = ucl_object_typed_new(UCL_OBJECT);
		ucl_object_reserve(obj, kh_size(mres->sym_groups));

		kh_foreach(mres->sym_groups, gr, gr_score, {
			if (task->cfg->public_groups_only &&
				!(gr->flags & RSPAMD_SYMBOL_GROUP_PUBLIC)) {
				continue;
			}
			sobj = rspamd_metric_group_ucl(task, gr, gr_score);
			ucl_object_insert_key(obj, sobj, gr->name, 0, false);
		});

		ucl_object_insert_key(top, obj, "groups", 0, false);
	}

	return obj;
}

/*
 * Output a single milter add_header as "X-Milter-Add: Header: value\r\n".
 * Position bracket [N] is included only when order > 0 (insert at position).
 * Order <= 0 means append — no bracket needed.
 */
static void
rspamd_ucl_output_milter_add_one(rspamd_fstring_t **out,
								 const char *hdr_name,
								 const ucl_object_t *hdr_obj)
{
	const ucl_object_t *hdr_value, *hdr_order;

	hdr_value = ucl_object_lookup(hdr_obj, "value");
	if (hdr_value == NULL || ucl_object_type(hdr_value) != UCL_STRING) {
		return;
	}

	const char *value = ucl_object_tostring(hdr_value);
	int order = -1;

	hdr_order = ucl_object_lookup(hdr_obj, "order");
	if (hdr_order) {
		order = ucl_object_toint(hdr_order);
	}

	if (order > 0) {
		rspamd_printf_fstring(out, "X-Milter-Add: %s[%d]: %s\r\n",
							  hdr_name, order, value);
	}
	else {
		rspamd_printf_fstring(out, "X-Milter-Add: %s: %s\r\n",
							  hdr_name, value);
	}
}

/*
 * Output milter header operations for legacy protocol clients.
 *
 * Format:
 *   X-Milter-Add: Header-Name: value          (append)
 *   X-Milter-Add: Header-Name[N]: value       (insert at position N)
 *   X-Milter-Del: Header-Name                 (remove all instances)
 *   X-Milter-Del: Header-Name[N]              (remove Nth instance)
 *
 * Works for both compat mode (single object per header name)
 * and non-compat mode (array of objects per header name).
 */
static void
rspamd_ucl_output_milter_headers(const ucl_object_t *top,
								 rspamd_fstring_t **out)
{
	const ucl_object_t *milter, *add_headers, *remove_headers;
	const ucl_object_t *hdr, *hdr_elt;
	ucl_object_iter_t iter = NULL, hdr_iter;

	milter = ucl_object_lookup(top, "milter");
	if (milter == NULL) {
		milter = ucl_object_lookup(top, "rmilter");
	}
	if (milter == NULL) {
		return;
	}

	/* Output add_headers */
	add_headers = ucl_object_lookup(milter, "add_headers");
	if (add_headers != NULL) {
		while ((hdr = ucl_object_iterate(add_headers, &iter, true)) != NULL) {
			const char *hdr_name = ucl_object_key(hdr);

			if (hdr->type == UCL_OBJECT) {
				rspamd_ucl_output_milter_add_one(out, hdr_name, hdr);
			}
			else if (hdr->type == UCL_ARRAY) {
				hdr_iter = NULL;
				while ((hdr_elt = ucl_object_iterate(hdr, &hdr_iter, true)) != NULL) {
					if (hdr_elt->type == UCL_OBJECT) {
						rspamd_ucl_output_milter_add_one(out, hdr_name, hdr_elt);
					}
				}
			}
		}
	}

	/* Output remove_headers */
	remove_headers = ucl_object_lookup(milter, "remove_headers");
	if (remove_headers != NULL) {
		iter = NULL;
		while ((hdr = ucl_object_iterate(remove_headers, &iter, true)) != NULL) {
			const char *hdr_name = ucl_object_key(hdr);

			if (hdr->type == UCL_INT) {
				int64_t instance = ucl_object_toint(hdr);
				if (instance == 0) {
					rspamd_printf_fstring(out, "X-Milter-Del: %s\r\n", hdr_name);
				}
				else {
					rspamd_printf_fstring(out, "X-Milter-Del: %s[%L]\r\n",
										  hdr_name, instance);
				}
			}
			else if (hdr->type == UCL_ARRAY) {
				hdr_iter = NULL;
				while ((hdr_elt = ucl_object_iterate(hdr, &hdr_iter, true)) != NULL) {
					if (hdr_elt->type == UCL_INT) {
						int64_t instance = ucl_object_toint(hdr_elt);
						if (instance == 0) {
							rspamd_printf_fstring(out, "X-Milter-Del: %s\r\n", hdr_name);
						}
						else {
							rspamd_printf_fstring(out, "X-Milter-Del: %s[%L]\r\n",
												  hdr_name, instance);
						}
					}
				}
			}
		}
	}
}

void rspamd_ucl_torspamc_output(const ucl_object_t *top,
								rspamd_fstring_t **out)
{
	const ucl_object_t *symbols, *score,
		*required_score, *is_spam, *elt, *cur;
	ucl_object_iter_t iter = NULL;

	score = ucl_object_lookup(top, "score");
	required_score = ucl_object_lookup(top, "required_score");
	is_spam = ucl_object_lookup(top, "is_spam");
	rspamd_printf_fstring(out,
						  "Metric: default; %s; %.2f / %.2f / 0.0\r\n",
						  ucl_object_toboolean(is_spam) ? "True" : "False",
						  ucl_object_todouble(score),
						  ucl_object_todouble(required_score));
	elt = ucl_object_lookup(top, "action");
	if (elt != NULL) {
		rspamd_printf_fstring(out, "Action: %s\r\n",
							  ucl_object_tostring(elt));
	}

	elt = ucl_object_lookup(top, "subject");
	if (elt != NULL) {
		rspamd_printf_fstring(out, "Subject: %s\r\n",
							  ucl_object_tostring(elt));
	}

	symbols = ucl_object_lookup(top, "symbols");

	if (symbols != NULL) {
		iter = NULL;
		while ((elt = ucl_object_iterate(symbols, &iter, true)) != NULL) {
			if (elt->type == UCL_OBJECT) {
				const ucl_object_t *sym_score;
				sym_score = ucl_object_lookup(elt, "score");
				rspamd_printf_fstring(out, "Symbol: %s(%.2f)\r\n",
									  ucl_object_key(elt),
									  ucl_object_todouble(sym_score));
			}
		}

		/* Extended symbol info: X-Symbol: name(score); description [opt1, opt2] */
		iter = NULL;
		while ((elt = ucl_object_iterate(symbols, &iter, true)) != NULL) {
			if (elt->type == UCL_OBJECT) {
				const ucl_object_t *sym_score, *sym_desc, *sym_opts, *opt_elt;
				ucl_object_iter_t opt_iter;

				sym_score = ucl_object_lookup(elt, "score");
				sym_desc = ucl_object_lookup(elt, "description");
				sym_opts = ucl_object_lookup(elt, "options");

				rspamd_printf_fstring(out, "X-Symbol: %s(%.2f)",
									  ucl_object_key(elt),
									  ucl_object_todouble(sym_score));

				if (sym_desc && ucl_object_type(sym_desc) == UCL_STRING) {
					rspamd_printf_fstring(out, "; %s",
										  ucl_object_tostring(sym_desc));
				}

				if (sym_opts && ucl_object_type(sym_opts) == UCL_ARRAY) {
					rspamd_printf_fstring(out, " [");
					opt_iter = NULL;
					bool first = true;
					while ((opt_elt = ucl_object_iterate(sym_opts, &opt_iter, true)) != NULL) {
						if (ucl_object_type(opt_elt) == UCL_STRING) {
							rspamd_printf_fstring(out, "%s%s",
												  first ? "" : ", ",
												  ucl_object_tostring(opt_elt));
							first = false;
						}
					}
					rspamd_printf_fstring(out, "]");
				}

				rspamd_printf_fstring(out, "\r\n");
			}
		}
	}

	elt = ucl_object_lookup(top, "messages");
	if (elt != NULL) {
		iter = NULL;
		while ((cur = ucl_object_iterate(elt, &iter, true)) != NULL) {
			if (cur->type == UCL_STRING) {
				rspamd_printf_fstring(out, "Message: %s\r\n",
									  ucl_object_tostring(cur));
			}
		}
	}

	elt = ucl_object_lookup(top, "message-id");
	if (elt != NULL) {
		rspamd_printf_fstring(out, "Message-ID: %s\r\n",
							  ucl_object_tostring(elt));
	}

	/* Output milter add_headers so legacy clients can access them */
	rspamd_ucl_output_milter_headers(top, out);
}

void rspamd_ucl_tospamc_output(const ucl_object_t *top,
							   rspamd_fstring_t **out)
{
	const ucl_object_t *symbols, *score,
		*required_score, *is_spam, *elt;
	ucl_object_iter_t iter = NULL;
	rspamd_fstring_t *f;

	score = ucl_object_lookup(top, "score");
	required_score = ucl_object_lookup(top, "required_score");
	is_spam = ucl_object_lookup(top, "is_spam");
	rspamd_printf_fstring(out,
						  "Spam: %s ; %.2f / %.2f\r\n\r\n",
						  ucl_object_toboolean(is_spam) ? "True" : "False",
						  ucl_object_todouble(score),
						  ucl_object_todouble(required_score));

	symbols = ucl_object_lookup(top, "symbols");

	if (symbols != NULL) {
		while ((elt = ucl_object_iterate(symbols, &iter, true)) != NULL) {
			if (elt->type == UCL_OBJECT) {
				rspamd_printf_fstring(out, "%s,",
									  ucl_object_key(elt));
			}
		}
		/* Ugly hack, but the whole spamc is ugly */
		f = *out;
		if (f->str[f->len - 1] == ',') {
			f->len--;

			*out = rspamd_fstring_append(*out, CRLF, 2);
		}
	}

	/* Output milter add_headers so legacy clients can access them */
	rspamd_ucl_output_milter_headers(top, out);
}

static void
rspamd_protocol_profile_cb(struct rspamd_task *task,
						   const struct rspamd_symcache_profile_entry *entry,
						   gpointer ud)
{
	ucl_object_t *prof = (ucl_object_t *) ud;

	if (entry->flags & RSPAMD_SYMCACHE_PROFILE_UNFINISHED) {
		return;
	}

	ucl_object_insert_key(prof, ucl_object_fromdouble(entry->time_ms),
						  entry->symbol, 0, true);
}

static void
rspamd_protocol_output_profiling(struct rspamd_task *task,
								 ucl_object_t *top)
{
	ucl_object_t *prof;

	prof = ucl_object_typed_new(UCL_OBJECT);
	rspamd_symcache_profile_foreach(task, TRUE, rspamd_protocol_profile_cb, prof);
	ucl_object_insert_key(top, prof, "profile", 0, false);
}

ucl_object_t *
rspamd_protocol_write_ucl(struct rspamd_task *task,
						  enum rspamd_protocol_flags flags)
{
	ucl_object_t *top = NULL;
	GString *dkim_sig;
	GList *dkim_sigs;
	const ucl_object_t *milter_reply;

	rspamd_task_set_finish_time(task);
	top = ucl_object_typed_new(UCL_OBJECT);

	rspamd_mempool_add_destructor(task->task_pool,
								  (rspamd_mempool_destruct_t) ucl_object_unref, top);

	if (flags & RSPAMD_PROTOCOL_METRICS) {
		rspamd_scan_result_ucl(task, task->result, top);
	}

	if (flags & RSPAMD_PROTOCOL_MESSAGES) {
		if (G_UNLIKELY(task->cfg->compat_messages)) {
			const ucl_object_t *cur;
			ucl_object_t *msg_object;
			ucl_object_iter_t iter = NULL;

			msg_object = ucl_object_typed_new(UCL_ARRAY);

			while ((cur = ucl_object_iterate(task->messages, &iter, true)) != NULL) {
				if (cur->type == UCL_STRING) {
					ucl_array_append(msg_object, ucl_object_ref(cur));
				}
			}

			ucl_object_insert_key(top, msg_object, "messages", 0, false);
		}
		else {
			ucl_object_insert_key(top, ucl_object_ref(task->messages),
								  "messages", 0, false);
		}
	}

	if (flags & RSPAMD_PROTOCOL_URLS && task->message) {
		if (kh_size(MESSAGE_FIELD(task, urls)) > 0) {
			ucl_object_insert_key(top,
								  rspamd_urls_tree_ucl(MESSAGE_FIELD(task, urls), task),
								  "urls", 0, false);
			ucl_object_insert_key(top,
								  rspamd_emails_tree_ucl(MESSAGE_FIELD(task, urls), task),
								  "emails", 0, false);
		}
	}

	if (flags & RSPAMD_PROTOCOL_EXTRA) {
		if (G_UNLIKELY(RSPAMD_TASK_IS_PROFILING(task))) {
			rspamd_protocol_output_profiling(task, top);
		}
	}

	if (flags & RSPAMD_PROTOCOL_BASIC) {
		ucl_object_insert_key(top,
							  ucl_object_fromstring(MESSAGE_FIELD_CHECK(task, message_id)),
							  "message-id", 0, false);
		ucl_object_insert_key(top,
							  ucl_object_fromdouble(task->time_real_finish - task->task_timestamp),
							  "time_real", 0, false);
	}

	if (flags & RSPAMD_PROTOCOL_DKIM) {
		dkim_sigs = rspamd_mempool_get_variable(task->task_pool,
												RSPAMD_MEMPOOL_DKIM_SIGNATURE);

		if (dkim_sigs) {
			if (dkim_sigs->next) {
				/* Multiple DKIM signatures */
				ucl_object_t *ar = ucl_object_typed_new(UCL_ARRAY);

				for (; dkim_sigs != NULL; dkim_sigs = dkim_sigs->next) {
					GString *folded_header;
					dkim_sig = (GString *) dkim_sigs->data;

					if (task->protocol_flags & RSPAMD_TASK_PROTOCOL_FLAG_MILTER ||
						!task->message) {

						folded_header = rspamd_header_value_fold(
							"DKIM-Signature", strlen("DKIM-Signature"),
							dkim_sig->str, dkim_sig->len,
							80, RSPAMD_TASK_NEWLINES_LF, NULL);
					}
					else {
						folded_header = rspamd_header_value_fold(
							"DKIM-Signature", strlen("DKIM-Signature"),
							dkim_sig->str, dkim_sig->len,
							80,
							MESSAGE_FIELD(task, nlines_type),
							NULL);
					}

					ucl_array_append(ar,
									 ucl_object_fromstring_common(folded_header->str,
																  folded_header->len, UCL_STRING_RAW));
					g_string_free(folded_header, TRUE);
				}

				ucl_object_insert_key(top,
									  ar,
									  "dkim-signature", 0,
									  false);
			}
			else {
				/* Single DKIM signature */
				GString *folded_header;
				dkim_sig = (GString *) dkim_sigs->data;

				if (task->protocol_flags & RSPAMD_TASK_PROTOCOL_FLAG_MILTER) {
					folded_header = rspamd_header_value_fold(
						"DKIM-Signature", strlen("DKIM-Signature"),
						dkim_sig->str, dkim_sig->len,
						80, RSPAMD_TASK_NEWLINES_LF, NULL);
				}
				else {
					folded_header = rspamd_header_value_fold(
						"DKIM-Signature", strlen("DKIM-Signature"),
						dkim_sig->str, dkim_sig->len,
						80, MESSAGE_FIELD(task, nlines_type),
						NULL);
				}

				ucl_object_insert_key(top,
									  ucl_object_fromstring_common(folded_header->str,
																   folded_header->len, UCL_STRING_RAW),
									  "dkim-signature", 0, false);
				g_string_free(folded_header, TRUE);
			}
		}
	}

	if (flags & RSPAMD_PROTOCOL_RMILTER) {
		milter_reply = rspamd_mempool_get_variable(task->task_pool,
												   RSPAMD_MEMPOOL_MILTER_REPLY);

		if (milter_reply) {
			if (task->cmd != CMD_CHECK) {
				ucl_object_insert_key(top, ucl_object_ref(milter_reply),
									  "milter", 0, false);
			}
			else {
				ucl_object_insert_key(top, ucl_object_ref(milter_reply),
									  "rmilter", 0, false);
			}
		}
	}

	return top;
}

/*
 * Helper: update rolling history and write task log.
 * Shared between v2 and v3 reply handlers.
 */
static void
rspamd_protocol_update_history_and_log(struct rspamd_task *task)
{
	if (!(task->flags & RSPAMD_TASK_FLAG_NO_LOG)) {
		if (task->worker->srv->history) {
			rspamd_roll_history_update(task->worker->srv->history, task);
		}
	}
	else {
		msg_debug_protocol("skip history update due to no log flag");
	}

	rspamd_task_write_log(task);
}

/*
 * Helper: update action stats, messages_scanned counter, and avg processing time.
 * Shared between v2 and v3 reply handlers.
 */
static void
rspamd_protocol_update_stats(struct rspamd_task *task)
{
	if (!(task->flags & RSPAMD_TASK_FLAG_NO_STAT)) {
		struct rspamd_scan_result *metric_res = task->result;

		if (metric_res != NULL) {
			struct rspamd_action *action = rspamd_check_action_metric(task, NULL, NULL);

			if (action->action_type == METRIC_ACTION_SOFT_REJECT &&
				(task->flags & RSPAMD_TASK_FLAG_GREYLISTED)) {
#ifndef HAVE_ATOMIC_BUILTINS
				task->worker->srv->stat->actions_stat[METRIC_ACTION_GREYLIST]++;
#else
				__atomic_add_fetch(&task->worker->srv->stat->actions_stat[METRIC_ACTION_GREYLIST],
								   1, __ATOMIC_RELEASE);
#endif
			}
			else if (action->action_type < METRIC_ACTION_MAX) {
#ifndef HAVE_ATOMIC_BUILTINS
				task->worker->srv->stat->actions_stat[action->action_type]++;
#else
				__atomic_add_fetch(&task->worker->srv->stat->actions_stat[action->action_type],
								   1, __ATOMIC_RELEASE);
#endif
			}
		}

#ifndef HAVE_ATOMIC_BUILTINS
		task->worker->srv->stat->messages_scanned++;
#else
		__atomic_add_fetch(&task->worker->srv->stat->messages_scanned,
						   1, __ATOMIC_RELEASE);
#endif

		/* Set average processing time */
		uint32_t slot;
		float processing_time = task->time_real_finish - task->task_timestamp;

#ifndef HAVE_ATOMIC_BUILTINS
		slot = task->worker->srv->stat->avg_time.cur_slot++;
#else
		slot = __atomic_fetch_add(&task->worker->srv->stat->avg_time.cur_slot,
								  1, __ATOMIC_RELEASE);
#endif
		slot = slot % MAX_AVG_TIME_SLOTS;
		task->worker->srv->stat->avg_time.avg_time[slot] = processing_time;
	}
}

/*
 * Helper: compute the rewritten message body start and length.
 * For milter protocol, skip past the raw headers to return only the body.
 * Shared between v2 and v3 reply handlers.
 */
static void
rspamd_protocol_get_rewritten_body(struct rspamd_task *task,
								   const char **body_start,
								   gsize *body_len)
{
	*body_start = task->msg.begin;
	*body_len = task->msg.len;

	if (task->protocol_flags & RSPAMD_TASK_PROTOCOL_FLAG_MILTER) {
		goffset hdr_off = MESSAGE_FIELD(task, raw_headers_content).len;

		if (hdr_off < (goffset) *body_len) {
			*body_start += hdr_off;
			*body_len -= hdr_off;

			/* Skip the \r\n separator between headers and body */
			if (**body_start == '\r' && *body_len > 0) {
				(*body_start)++;
				(*body_len)--;
			}

			if (**body_start == '\n' && *body_len > 0) {
				(*body_start)++;
				(*body_len)--;
			}
		}
	}
}

/*
 * Who the scan was for, told to the clients that may hear it: see
 * rspamd_task_identity_reply. The block goes into the reply of a request
 * only, in whatever form it is written (JSON, msgpack, the result part of a
 * /checkv3 reply), and never into rspamd_protocol_write_ucl: what the
 * plugins read from there is the same for every client.
 */
static void
rspamd_protocol_reply_add_identity(struct rspamd_task *task, ucl_object_t *top)
{
	ucl_object_t *identity = rspamd_task_identity_reply(task);

	if (identity != NULL) {
		ucl_object_insert_key(top, identity, "identity", 0, false);
	}
}

void rspamd_protocol_http_reply(struct rspamd_http_message *msg,
								struct rspamd_task *task, ucl_object_t **pobj, int how)
{
	const struct rspamd_re_cache_stat *restat;
	ucl_object_t *top = NULL;
	rspamd_fstring_t *reply;
	int flags = RSPAMD_PROTOCOL_DEFAULT;

	/* Removed in 2.0 */
#if 0
	GHashTableIter hiter;
	gpointer h, v;
	/* Write custom headers */
	g_hash_table_iter_init (&hiter, task->reply_headers);
	while (g_hash_table_iter_next (&hiter, &h, &v)) {
		rspamd_ftok_t *hn = h, *hv = v;

		rspamd_http_message_add_header (msg, hn->begin, hv->begin);
	}
#endif

	flags |= RSPAMD_PROTOCOL_URLS;

	top = rspamd_protocol_write_ucl(task, flags);
	rspamd_protocol_reply_add_identity(task, top);

	if (pobj) {
		*pobj = top;
	}

	rspamd_protocol_update_history_and_log(task);

	if (task->cfg->log_flags & RSPAMD_LOG_FLAG_RE_CACHE) {
		restat = rspamd_re_cache_get_stat(task->re_rt);
		g_assert(restat != NULL);
		msg_notice_task(
			"regexp statistics: %ud pcre regexps scanned, %ud regexps matched,"
			" %ud regexps total, %ud regexps cached,"
			" %HL scanned using pcre, %HL scanned total",
			restat->regexp_checked,
			restat->regexp_matched,
			restat->regexp_total,
			restat->regexp_fast_cached,
			restat->bytes_scanned_pcre,
			restat->bytes_scanned);
	}

	reply = rspamd_fstring_sized_new(1000);

	if (msg->method < HTTP_SYMBOLS && !RSPAMD_TASK_IS_SPAMC(task)) {
		msg_debug_protocol("writing json reply");
		rspamd_ucl_emit_fstring(top, how, &reply);
	}
	else {
		if (RSPAMD_TASK_IS_SPAMC(task)) {
			msg_debug_protocol("writing spamc legacy reply to client");
			rspamd_ucl_tospamc_output(top, &reply);
		}
		else {
			msg_debug_protocol("writing rspamc legacy reply to client");
			rspamd_ucl_torspamc_output(top, &reply);
		}
	}

	if (task->protocol_flags & RSPAMD_TASK_PROTOCOL_FLAG_BODY_BLOCK) {
		/* Check if we need to insert a body block */
		if (task->flags & RSPAMD_TASK_FLAG_MESSAGE_REWRITE) {
			GString *hdr_offset = g_string_sized_new(30);

			rspamd_printf_gstring(hdr_offset, "%z", RSPAMD_FSTRING_LEN(reply));
			rspamd_http_message_add_header(msg, MESSAGE_OFFSET_HEADER,
										   hdr_offset->str);
			msg_debug_protocol("write body block at position %s",
							   hdr_offset->str);
			g_string_free(hdr_offset, TRUE);

			const char *body_start;
			gsize body_len;

			rspamd_protocol_get_rewritten_body(task, &body_start, &body_len);
			msg_debug_protocol("body block size %d (milter=%s)",
							   (int) body_len,
							   (task->protocol_flags & RSPAMD_TASK_PROTOCOL_FLAG_MILTER) ? "yes" : "no");
			reply = rspamd_fstring_append(reply, body_start, body_len);
		}
	}

	/* Check if we should compress the response */
	gboolean should_compress = FALSE;

	/* Rule 1: If request had compression, preserve it (existing behavior) */
	if (task->protocol_flags & RSPAMD_TASK_PROTOCOL_FLAG_COMPRESSED) {
		should_compress = TRUE;
	}

	/* Rule 2: If client supports zstd compression, honor it (takes precedence) */
	const rspamd_ftok_t *accept_encoding = rspamd_task_get_request_header(task, "Accept-Encoding");
	if (accept_encoding && rspamd_substring_search_caseless(accept_encoding->begin, accept_encoding->len, "zstd", 4) != -1) {
		should_compress = TRUE;
	}

	if (should_compress && rspamd_libs_reset_compression(task->cfg->libs_ctx)) {
		/* We can compress output */
		ZSTD_inBuffer zin;
		ZSTD_outBuffer zout;
		ZSTD_CStream *zstream;
		rspamd_fstring_t *compressed_reply;
		gsize r;

		zstream = task->cfg->libs_ctx->out_zstream;
		compressed_reply = rspamd_fstring_sized_new(ZSTD_compressBound(reply->len));
		zin.pos = 0;
		zin.src = reply->str;
		zin.size = reply->len;
		zout.pos = 0;
		zout.dst = compressed_reply->str;
		zout.size = compressed_reply->allocated;

		while (zin.pos < zin.size) {
			r = ZSTD_compressStream(zstream, &zout, &zin);

			if (ZSTD_isError(r)) {
				msg_err_protocol("cannot compress: %s", ZSTD_getErrorName(r));
				rspamd_fstring_free(compressed_reply);
				rspamd_http_message_set_body_from_fstring_steal(msg, reply);

				goto end;
			}
		}

		ZSTD_flushStream(zstream, &zout);
		r = ZSTD_endStream(zstream, &zout);

		if (ZSTD_isError(r)) {
			msg_err_protocol("cannot finalize compress: %s", ZSTD_getErrorName(r));
			rspamd_fstring_free(compressed_reply);
			rspamd_http_message_set_body_from_fstring_steal(msg, reply);

			goto end;
		}

		msg_info_protocol("writing compressed results: %z bytes before "
						  "%z bytes after",
						  zin.pos, zout.pos);
		compressed_reply->len = zout.pos;
		rspamd_fstring_free(reply);
		rspamd_http_message_set_body_from_fstring_steal(msg, compressed_reply);
		rspamd_http_message_add_header(msg, COMPRESSION_HEADER, "zstd");
		rspamd_http_message_add_header(msg, CONTENT_ENCODING_HEADER, "zstd");

		if (task->cfg->libs_ctx->out_dict &&
			task->cfg->libs_ctx->out_dict->id != 0) {
			char dict_str[32];

			rspamd_snprintf(dict_str, sizeof(dict_str), "%ud",
							task->cfg->libs_ctx->out_dict->id);
			rspamd_http_message_add_header(msg, "Dictionary", dict_str);
		}
	}
	else {
		rspamd_http_message_set_body_from_fstring_steal(msg, reply);
	}

end:
	rspamd_protocol_update_stats(task);
}

void rspamd_protocol_write_log_pipe(struct rspamd_task *task)
{
	struct rspamd_worker_log_pipe *lp;
	struct rspamd_protocol_log_message_sum *ls;
	lua_State *L = task->cfg->lua_state;
	struct rspamd_scan_result *mres;
	struct rspamd_symbol_result *sym;
	int id, i;
	uint32_t n = 0, nextra = 0;
	gsize sz;
	GArray *extra;
	struct rspamd_protocol_log_symbol_result er;
	struct rspamd_task **ptask;

	/* Get extra results from lua plugins */
	extra = g_array_new(FALSE, FALSE, sizeof(er));

	lua_getglobal(L, "rspamd_plugins");
	if (lua_istable(L, -1)) {
		lua_pushnil(L);

		while (lua_next(L, -2)) {
			if (lua_istable(L, -1)) {
				lua_pushvalue(L, -2);
				/* stack:
				 * -1: copy of key
				 * -2: value (module table)
				 * -3: key (module name)
				 * -4: global
				 */
				lua_pushstring(L, "log_callback");
				lua_gettable(L, -3);
				/* stack:
				 * -1: func
				 * -2: copy of key
				 * -3: value (module table)
				 * -3: key (module name)
				 * -4: global
				 */
				if (lua_isfunction(L, -1)) {
					ptask = lua_newuserdata(L, sizeof(*ptask));
					*ptask = task;
					rspamd_lua_setclass(L, rspamd_task_classname, -1);
					/* stack:
					 * -1: task
					 * -2: func
					 * -3: key copy
					 * -4: value (module table)
					 * -5: key (module name)
					 * -6: global
					 */
					msg_debug_protocol("calling for %s", lua_tostring(L, -3));
					if (lua_pcall(L, 1, 1, 0) != 0) {
						msg_info_protocol("call to log callback %s failed: %s",
										  lua_tostring(L, -2), lua_tostring(L, -1));
						lua_pop(L, 1);
						/* stack:
						 * -1: key copy
						 * -2: value
						 * -3: key
						 */
					}
					else {
						/* stack:
						 * -1: result
						 * -2: key copy
						 * -3: value
						 * -4: key
						 */
						if (lua_istable(L, -1)) {
							/* Another iteration */
							lua_pushnil(L);

							while (lua_next(L, -2)) {
								/* stack:
								 * -1: value
								 * -2: key
								 * -3: result table (pcall)
								 * -4: key copy (parent)
								 * -5: value (parent)
								 * -6: key (parent)
								 */
								if (lua_istable(L, -1)) {
									er.id = 0;
									er.score = 0.0;

									lua_rawgeti(L, -1, 1);
									if (lua_isnumber(L, -1)) {
										er.id = lua_tonumber(L, -1);
									}
									lua_rawgeti(L, -2, 2);
									if (lua_isnumber(L, -1)) {
										er.score = lua_tonumber(L, -1);
									}
									/* stack:
									 * -1: value[2]
									 * -2: value[1]
									 * -3: values
									 * -4: key
									 * -5: result table (pcall)
									 * -6: key copy (parent)
									 * -7: value (parent)
									 * -8: key (parent)
									 */
									lua_pop(L, 2); /* Values */
									g_array_append_val(extra, er);
								}

								lua_pop(L, 1); /* Value for lua_next */
							}

							lua_pop(L, 1); /* Table result of pcall */
						}
						else {
							msg_info_protocol("call to log callback %s returned "
											  "wrong type: %s",
											  lua_tostring(L, -2),
											  lua_typename(L, lua_type(L, -1)));
							lua_pop(L, 1); /* Returned error */
						}
					}
				}
				else {
					lua_pop(L, 1);
					/* stack:
					 * -1: key copy
					 * -2: value
					 * -3: key
					 */
				}

				lua_pop(L, 2); /* Top table + key copy */
			}
			else {
				lua_pop(L, 1); /* Non-table value, keep key for lua_next */
			}
		}

		lua_pop(L, 1); /* rspamd_plugins global */
	}
	else {
		lua_pop(L, 1);
	}

	nextra = extra->len;

	LL_FOREACH(task->cfg->log_pipes, lp)
	{
		if (lp->fd != -1) {
			switch (lp->type) {
			case RSPAMD_LOG_PIPE_SYMBOLS:
				mres = task->result;

				if (mres) {
					n = kh_size(mres->symbols);
					sz = sizeof(*ls) +
						 sizeof(struct rspamd_protocol_log_symbol_result) *
							 (n + nextra);
					ls = g_malloc0(sz);

					/* Handle settings id */

					if (task->settings_elt) {
						ls->settings_id = task->settings_elt->id;
					}
					else {
						ls->settings_id = 0;
					}

					ls->score = mres->score;
					ls->required_score = rspamd_task_get_required_score(task,
																		mres);
					ls->nresults = n;
					ls->nextra = nextra;

					i = 0;

					kh_foreach_value(mres->symbols, sym, {
						id = rspamd_symcache_find_symbol(task->cfg->cache,
														 sym->name);

						if (id >= 0) {
							ls->results[i].id = id;
							ls->results[i].score = sym->score;
						}
						else {
							ls->results[i].id = -1;
							ls->results[i].score = 0.0;
						}

						i++;
					});

					memcpy(&ls->results[n], extra->data, nextra * sizeof(er));
				}
				else {
					sz = sizeof(*ls);
					ls = g_malloc0(sz);
					ls->nresults = 0;
				}

				/* We don't really care about return value here */
				if (write(lp->fd, ls, sz) == -1) {
					msg_info_protocol("cannot write to log pipe: %s",
									  strerror(errno));
				}

				g_free(ls);
				break;
			default:
				msg_err_protocol("unknown log format %d", lp->type);
				break;
			}
		}
	}

	g_array_free(extra, TRUE);
}

/*
 * Inject a single metadata "headers" entry into the task request headers.
 * The ftok structs point directly into the metadata UCL object (owned by
 * task->meta for the whole task lifetime), so no copy of the bytes is needed.
 * Lengths come from the UCL accessors, so embedded NULs (msgpack) are kept.
 */
static void
rspamd_protocol_metadata_add_header(struct rspamd_task *task,
									const char *key, gsize klen,
									const ucl_object_t *val_obj)
{
	gsize vlen;
	const char *val = ucl_object_tolstring(val_obj, &vlen);
	rspamd_ftok_t *name_tok, *val_tok;

	if (val == NULL) {
		return;
	}

	name_tok = rspamd_mempool_alloc(task->task_pool, sizeof(*name_tok));
	val_tok = rspamd_mempool_alloc(task->task_pool, sizeof(*val_tok));
	name_tok->begin = key;
	name_tok->len = klen;
	val_tok->begin = val;
	val_tok->len = vlen;

	rspamd_task_add_request_header(task, name_tok, val_tok);
}

/*
 * Records one HTTP level header of a /checkv3 request as a request header
 */
static void
rspamd_protocol_v3_add_http_header(struct rspamd_task *task,
								   const struct rspamd_http_header *h)
{
	char *ntok;
	rspamd_ftok_t *hn_tok, *hv_tok;

	ntok = rspamd_mempool_ftokdup(task->task_pool, &h->name);
	hn_tok = rspamd_mempool_alloc(task->task_pool, sizeof(*hn_tok));
	hn_tok->begin = ntok;
	hn_tok->len = h->name.len;

	ntok = rspamd_mempool_ftokdup(task->task_pool, &h->value);
	hv_tok = rspamd_mempool_alloc(task->task_pool, sizeof(*hv_tok));
	hv_tok->begin = ntok;
	hv_tok->len = h->value.len;

	rspamd_task_add_request_header(task, hn_tok, hv_tok);
}

/*
 * The trust gate of a /checkv3 request, run once its metadata is parsed and
 * before anything of it is applied:
 * - the connector is chosen (by `mta.tag` and `mta.name` of the metadata)
 *   and the hop header of a proxy in front is taken;
 * - the gated HTTP level headers, which were held back until now, are
 *   recorded if their source is trusted for them;
 * - the gated metadata keys that the source is not trusted for are removed
 *   from the metadata, so that neither the code below nor task:get_metadata()
 *   sees them. The metadata is the client's own text even when the request
 *   came through a proxy, which cannot rewrite the body: it is always judged
 *   by the bits of the client's connector.
 */
static void
rspamd_protocol_v3_gate(struct rspamd_task *task,
						struct rspamd_http_message *msg,
						ucl_object_t *metadata)
{
	static const struct {
		const char *key;
		enum rspamd_identity_input input;
	} gated_keys[] = {
		{"user", RSPAMD_IDENTITY_INPUT_USER},
		{"ip", RSPAMD_IDENTITY_INPUT_IP},
		{"deliver_to", RSPAMD_IDENTITY_INPUT_DELIVER_TO},
		{"settings_id", RSPAMD_IDENTITY_INPUT_SETTINGS_ID},
		{"settings", RSPAMD_IDENTITY_INPUT_SETTINGS},
		/* The whole object is guarded by the identity bit */
		{"identity", RSPAMD_IDENTITY_INPUT_RESERVED},
	};
	const ucl_object_t *elt, *cur;
	const char *tag = NULL, *mta_name = NULL;
	gboolean is_object = (metadata != NULL && ucl_object_type(metadata) == UCL_OBJECT);

	if (is_object) {
		elt = ucl_object_lookup_path(metadata, "mta.tag");

		if (elt && ucl_object_type(elt) == UCL_STRING) {
			tag = ucl_object_tostring(elt);
		}

		elt = ucl_object_lookup_path(metadata, "mta.name");

		if (elt && ucl_object_type(elt) == UCL_STRING) {
			mta_name = ucl_object_tostring(elt);
		}
	}

	rspamd_protocol_bind_identity(task, msg,
								  tag, tag ? strlen(tag) : 0,
								  mta_name, mta_name ? strlen(mta_name) : 0);

	for (khiter_t kit = kh_begin(msg->headers); kit != kh_end(msg->headers); ++kit) {
		struct rspamd_http_header *header, *h;
		enum rspamd_identity_input input;

		if (!kh_exist(msg->headers, kit)) {
			continue;
		}

		header = kh_val(msg->headers, kit);
		input = rspamd_identity_classify_input(header->name.begin, header->name.len);

		if (input == RSPAMD_IDENTITY_INPUT_NONE) {
			/* Recorded before the body was parsed */
			continue;
		}

		DL_FOREACH(header, h)
		{
			if (rspamd_protocol_gate_http_header(task, h)) {
				rspamd_protocol_v3_add_http_header(task, h);
			}
		}
	}

	if (!is_object) {
		return;
	}

	for (unsigned int i = 0; i < G_N_ELEMENTS(gated_keys); i++) {
		unsigned int bit = rspamd_identity_input_bit(gated_keys[i].input);

		if (ucl_object_lookup(metadata, gated_keys[i].key) != NULL &&
			!rspamd_task_identity_honours(task, (enum rspamd_identity_trust) bit,
										  RSPAMD_IDENTITY_CARRIER_METADATA)) {
			rspamd_protocol_log_dropped(task, bit, RSPAMD_IDENTITY_CARRIER_METADATA,
										gated_keys[i].key, strlen(gated_keys[i].key));
			ucl_object_delete_key(metadata, gated_keys[i].key);
		}
	}

	/* The entries of `headers` become request headers: by their names */
	elt = ucl_object_lookup(metadata, "headers");

	if (elt && ucl_object_type(elt) == UCL_OBJECT) {
		ucl_object_iter_t it = NULL;
		GPtrArray *dropped = NULL;

		while ((cur = ucl_object_iterate(elt, &it, true)) != NULL) {
			gsize klen;
			const char *key = ucl_object_keyl(cur, &klen);
			enum rspamd_identity_input input;
			gboolean keep = TRUE;

			if (key == NULL || klen == 0) {
				continue;
			}

			input = rspamd_identity_classify_input(key, klen);

			if (input == RSPAMD_IDENTITY_INPUT_NONE) {
				continue;
			}

			if (ucl_object_type(cur) == UCL_STRING) {
				gsize vlen;
				const char *val = ucl_object_tolstring(cur, &vlen);

				keep = rspamd_protocol_gate_input(task, input,
												  RSPAMD_IDENTITY_CARRIER_METADATA,
												  key, klen, val, vlen);
			}
			else if (ucl_object_type(cur) == UCL_ARRAY) {
				ucl_object_iter_t ait = NULL;
				const ucl_object_t *aval;

				while (keep && (aval = ucl_object_iterate(cur, &ait, true)) != NULL) {
					if (ucl_object_type(aval) == UCL_STRING) {
						gsize vlen;
						const char *val = ucl_object_tolstring(aval, &vlen);

						keep = rspamd_protocol_gate_input(task, input,
														  RSPAMD_IDENTITY_CARRIER_METADATA,
														  key, klen, val, vlen);
					}
				}
			}
			else {
				/* Nothing that could become a header, but a gated name */
				unsigned int bit = rspamd_identity_input_bit(input);

				keep = input != RSPAMD_IDENTITY_INPUT_CONNECTOR &&
					   rspamd_task_identity_honours(task, (enum rspamd_identity_trust) bit,
													RSPAMD_IDENTITY_CARRIER_METADATA);
			}

			if (!keep) {
				if (dropped == NULL) {
					dropped = g_ptr_array_new();
				}

				g_ptr_array_add(dropped, (gpointer) cur);
			}
		}

		if (dropped != NULL) {
			/* Not while the object is walked */
			for (unsigned int i = 0; i < dropped->len; i++) {
				gsize klen;
				const char *key = ucl_object_keyl(g_ptr_array_index(dropped, i), &klen);

				ucl_object_delete_keyl((ucl_object_t *) elt, key, klen);
			}

			g_ptr_array_free(dropped, TRUE);
		}
	}
}

/*
 * Handle metadata from a parsed UCL object for v3 protocol.
 * Maps structured metadata fields to task fields.
 */
static gboolean
rspamd_protocol_handle_metadata(struct rspamd_task *task,
								const ucl_object_t *metadata)
{
	const ucl_object_t *elt, *cur;
	gboolean has_ip = FALSE;
	GPtrArray *preset_rcpt_args = task->rcpt_esmtp_args;
	GArray *bad_rcpts = NULL;

	if (!metadata || ucl_object_type(metadata) != UCL_OBJECT) {
		g_set_error(&task->err, rspamd_protocol_quark(), 400,
					"metadata is not a valid object");
		return FALSE;
	}

	/* from */
	elt = ucl_object_lookup(metadata, "from");
	if (elt && ucl_object_type(elt) == UCL_STRING) {
		const char *from_str = ucl_object_tostring(elt);
		rspamd_protocol_set_from_envelope(task, from_str, strlen(from_str));
	}

	/* rcpt (array) */
	elt = ucl_object_lookup(metadata, "rcpt");
	if (elt) {
		if (ucl_object_type(elt) == UCL_ARRAY) {
			ucl_object_iter_t it = NULL;
			gulong rcpt_pos = 0;

			while ((cur = ucl_object_iterate(elt, &it, true)) != NULL) {
				if (ucl_object_type(cur) == UCL_STRING) {
					const char *rcpt_str = ucl_object_tostring(cur);
					struct rspamd_email_address *addr =
						rspamd_email_address_from_smtp(rcpt_str, strlen(rcpt_str));

					if (addr) {
						if (!task->rcpt_envelope) {
							task->rcpt_envelope = g_ptr_array_sized_new(2);
						}
						g_ptr_array_add(task->rcpt_envelope, addr);
					}
					else {
						msg_err_protocol("bad rcpt in metadata: '%s'", rcpt_str);
						task->flags |= RSPAMD_TASK_FLAG_BROKEN_HEADERS;
						rspamd_protocol_add_bad_rcpt(&bad_rcpts, rcpt_pos);
					}
				}
				else {
					rspamd_protocol_add_bad_rcpt(&bad_rcpts, rcpt_pos);
				}

				rcpt_pos++;
			}
		}
		else if (ucl_object_type(elt) == UCL_STRING) {
			/* Single recipient as string */
			const char *rcpt_str = ucl_object_tostring(elt);
			struct rspamd_email_address *addr =
				rspamd_email_address_from_smtp(rcpt_str, strlen(rcpt_str));

			if (addr) {
				if (!task->rcpt_envelope) {
					task->rcpt_envelope = g_ptr_array_sized_new(2);
				}
				g_ptr_array_add(task->rcpt_envelope, addr);
			}
			else {
				msg_err_protocol("bad rcpt in metadata: '%s'", rcpt_str);
				task->flags |= RSPAMD_TASK_FLAG_BROKEN_HEADERS;
				rspamd_protocol_add_bad_rcpt(&bad_rcpts, 0);
			}
		}
	}

	/* ip */
	elt = ucl_object_lookup(metadata, "ip");
	if (elt && ucl_object_type(elt) == UCL_STRING) {
		const char *ip_str = ucl_object_tostring(elt);
		rspamd_protocol_set_ip(task, ip_str, strlen(ip_str), &has_ip);
	}

	if (!has_ip) {
		task->flags |= RSPAMD_TASK_FLAG_NO_IP;
	}

	/* helo */
	elt = ucl_object_lookup(metadata, "helo");
	if (elt && ucl_object_type(elt) == UCL_STRING) {
		task->helo = rspamd_mempool_strdup(task->task_pool, ucl_object_tostring(elt));
	}

	/* hostname */
	elt = ucl_object_lookup(metadata, "hostname");
	if (elt && ucl_object_type(elt) == UCL_STRING) {
		task->hostname = rspamd_mempool_strdup(task->task_pool, ucl_object_tostring(elt));
	}

	/* queue_id */
	elt = ucl_object_lookup(metadata, "queue_id");
	if (elt && ucl_object_type(elt) == UCL_STRING) {
		task->queue_id = rspamd_mempool_strdup(task->task_pool, ucl_object_tostring(elt));
	}

	/* user */
	elt = ucl_object_lookup(metadata, "user");
	if (elt && ucl_object_type(elt) == UCL_STRING) {
		task->auth_user = rspamd_mempool_strdup(task->task_pool, ucl_object_tostring(elt));
	}

	/* deliver_to */
	elt = ucl_object_lookup(metadata, "deliver_to");
	if (elt && ucl_object_type(elt) == UCL_STRING) {
		size_t deliver_len;
		const char *deliver_str = ucl_object_tolstring(elt, &deliver_len);

		if (deliver_len > 0) {
			rspamd_ftok_t deliver_tok = {.begin = deliver_str, .len = deliver_len};
			/* Match v2 Deliver-To header semantics: strip <...> braces */
			task->deliver_to = rspamd_protocol_escape_braces(task, &deliver_tok);
		}
	}

	/* settings_id */
	elt = ucl_object_lookup(metadata, "settings_id");
	if (elt && ucl_object_type(elt) == UCL_STRING) {
		const char *sid = ucl_object_tostring(elt);
		rspamd_protocol_set_settings_id(task, sid, strlen(sid));
	}

	/* settings (inline UCL object) */
	elt = ucl_object_lookup(metadata, "settings");
	if (elt && ucl_object_type(elt) == UCL_OBJECT) {
		if (task->settings_elt) {
			msg_info_protocol("both settings_id and inline settings present, "
							  "inline settings will take precedence");
		}

		/*
		 * Serialize the inline UCL settings to JSON and synthesize a 'settings'
		 * request header so the existing settings.lua check_query_settings
		 * pipeline picks them up and runs the apply path uniformly with the v2
		 * Settings HTTP header. Without this, action thresholds, symbols
		 * enable/disable lists, subject rewriting, etc. would never take
		 * effect on /checkv3.
		 */
		size_t json_len = 0;
		unsigned char *json = ucl_object_emit_len(elt, UCL_EMIT_JSON_COMPACT,
												  &json_len);

		if (json && json_len > 0) {
			char *val_dup = rspamd_mempool_alloc(task->task_pool, json_len);
			memcpy(val_dup, json, json_len);

			rspamd_ftok_t *name_tok = rspamd_mempool_alloc(task->task_pool,
														   sizeof(*name_tok));
			rspamd_ftok_t *val_tok = rspamd_mempool_alloc(task->task_pool,
														  sizeof(*val_tok));

			RSPAMD_FTOK_ASSIGN(name_tok, SETTINGS_HEADER);
			val_tok->begin = val_dup;
			val_tok->len = json_len;

			rspamd_task_add_request_header(task, name_tok, val_tok);
		}

		if (json) {
			free(json);
		}
	}

	/*
	 * identity (object: tenant, account, lane): what the client asserts about
	 * the scan. The gate has left it there only for a source that is trusted
	 * for it. A key that is repeated is a chain of values: every one of them
	 * is taken, so that two different values are seen as a conflict.
	 */
	elt = ucl_object_lookup(metadata, "identity");

	for (; elt != NULL; elt = elt->next) {
		static const struct {
			const char *key;
			enum rspamd_identity_input input;
		} identity_fields[] = {
			{"tenant", RSPAMD_IDENTITY_INPUT_TENANT},
			{"account", RSPAMD_IDENTITY_INPUT_ACCOUNT},
			{"lane", RSPAMD_IDENTITY_INPUT_LANE},
		};

		if (ucl_object_type(elt) != UCL_OBJECT) {
			msg_info_protocol("metadata identity is not an object, "
							  "the identity is ambiguous");
			rspamd_task_assert_identity_failed(task, "a metadata identity that is not an object");
			continue;
		}

		for (unsigned int i = 0; i < G_N_ELEMENTS(identity_fields); i++) {
			cur = ucl_object_lookup(elt, identity_fields[i].key);

			for (; cur != NULL; cur = cur->next) {
				if (ucl_object_type(cur) == UCL_STRING) {
					gsize vlen;
					const char *val = ucl_object_tolstring(cur, &vlen);
					const char *why;

					why = rspamd_task_assert_identity(task, identity_fields[i].input, val, vlen);

					if (why != NULL) {
						msg_info_protocol("metadata identity.%s cannot be used: %s",
										  identity_fields[i].key, why);
					}
				}
				else if (ucl_object_type(cur) != UCL_NULL) {
					msg_info_protocol("metadata identity.%s is not a string, "
									  "the identity is ambiguous",
									  identity_fields[i].key);
					rspamd_task_assert_identity_failed(task, "a metadata identity field that is not a string");
				}
			}
		}
	}

	/* tls.cipher - sets SSL flag */
	elt = ucl_object_lookup_path(metadata, "tls.cipher");
	if (elt && ucl_object_type(elt) == UCL_STRING) {
		task->flags |= RSPAMD_TASK_FLAG_SSL;
	}

	/* mta.tag */
	elt = ucl_object_lookup_path(metadata, "mta.tag");
	if (elt && ucl_object_type(elt) == UCL_STRING) {
		char *mta_tag = rspamd_mempool_strdup(task->task_pool, ucl_object_tostring(elt));
		rspamd_mempool_set_variable(task->task_pool, RSPAMD_MEMPOOL_MTA_TAG, mta_tag, NULL);
	}

	/* mta.name */
	elt = ucl_object_lookup_path(metadata, "mta.name");
	if (elt && ucl_object_type(elt) == UCL_STRING) {
		char *mta_name = rspamd_mempool_strdup(task->task_pool, ucl_object_tostring(elt));
		rspamd_mempool_set_variable(task->task_pool, RSPAMD_MEMPOOL_MTA_NAME, mta_name, NULL);
	}

	/* flags (array of strings) */
	elt = ucl_object_lookup(metadata, "flags");
	if (elt && ucl_object_type(elt) == UCL_ARRAY) {
		ucl_object_iter_t it = NULL;

		while ((cur = ucl_object_iterate(elt, &it, true)) != NULL) {
			if (ucl_object_type(cur) == UCL_STRING) {
				const char *flag_str = ucl_object_tostring(cur);
				rspamd_protocol_handle_flag(task, flag_str, strlen(flag_str));
			}
		}
	}

	/* raw - disable MIME parsing */
	elt = ucl_object_lookup(metadata, "raw");
	if (elt && ucl_object_type(elt) == UCL_BOOLEAN) {
		if (ucl_object_toboolean(elt)) {
			task->flags &= ~RSPAMD_TASK_FLAG_MIME;
		}
	}

	/* log_tag */
	elt = ucl_object_lookup(metadata, "log_tag");
	if (elt && ucl_object_type(elt) == UCL_STRING) {
		const char *tag = ucl_object_tostring(elt);
		rspamd_protocol_set_log_tag(task, tag, strlen(tag));
	}

	/* mail_esmtp_args (object: key -> value) */
	elt = ucl_object_lookup(metadata, "mail_esmtp_args");
	if (elt && ucl_object_type(elt) == UCL_OBJECT) {
		ucl_object_iter_t it = NULL;
		while ((cur = ucl_object_iterate(elt, &it, true)) != NULL) {
			if (ucl_object_type(cur) == UCL_STRING) {
				const char *key = ucl_object_key(cur);
				const char *val = ucl_object_tostring(cur);
				rspamd_protocol_add_mail_esmtp_arg(task,
												   key, strlen(key), val, strlen(val));
			}
		}
	}

	/* rcpt_esmtp_args (array of objects) */
	elt = ucl_object_lookup(metadata, "rcpt_esmtp_args");
	if (elt && ucl_object_type(elt) == UCL_ARRAY) {
		ucl_object_iter_t arr_it = NULL;
		gulong rcpt_idx = 0;
		const gulong max_rcpts = rspamd_protocol_rcpt_esmtp_args_limit(task);

		while ((cur = ucl_object_iterate(elt, &arr_it, true)) != NULL) {
			/* Same bound as v2, so the index is always in range below */
			if (rcpt_idx >= max_rcpts) {
				msg_warn_protocol("rcpt_esmtp_args has more than %ul entries, "
								  "ignore the rest",
								  max_rcpts);
				break;
			}

			if (ucl_object_type(cur) == UCL_OBJECT) {
				ucl_object_iter_t obj_it = NULL;
				const ucl_object_t *kv;

				while ((kv = ucl_object_iterate(cur, &obj_it, true)) != NULL) {
					if (ucl_object_type(kv) == UCL_STRING) {
						const char *key = ucl_object_key(kv);
						const char *val = ucl_object_tostring(kv);
						rspamd_protocol_add_rcpt_esmtp_arg(task, rcpt_idx,
														   key, strlen(key), val, strlen(val));
					}
				}
			}
			else {
				/* Non-object entry: ensure array slot exists as NULL */
				rspamd_protocol_rcpt_esmtp_args_reserve(task, rcpt_idx);
			}
			rcpt_idx++;
		}
	}

	rspamd_protocol_reindex_rcpt_esmtp_args(
		preset_rcpt_args == NULL ? task->rcpt_esmtp_args : NULL, bad_rcpts);

	/*
	 * headers (object: header-name -> string value, or array of strings when a
	 * name is repeated)
	 *
	 * Custom fields carried in the metadata body part are exposed as task
	 * request headers, so they are retrievable via task:get_request_header()
	 * exactly like v2 HTTP request headers - but without the HTTP header size
	 * limit, since the metadata travels in the multipart body.
	 *
	 * NB: task->request_headers is also the control channel that
	 * rspamd_task_load_message consults for message-loading directives
	 * (shm/file/path/dictionary/Content-Encoding...). Those reserved names are
	 * skipped here so client-supplied metadata can never collide with them.
	 */
	elt = ucl_object_lookup(metadata, "headers");
	if (elt && ucl_object_type(elt) == UCL_OBJECT) {
		static const char *reserved_hdrs[] = {
			"shm", "shm-offset", "shm-length", "file", "path",
			"dictionary", "compression", "content-encoding"};
		ucl_object_iter_t it = NULL;

		while ((cur = ucl_object_iterate(elt, &it, true)) != NULL) {
			gsize klen;
			const char *key = ucl_object_keyl(cur, &klen);
			gboolean reserved = FALSE;
			unsigned int i;

			if (key == NULL || klen == 0) {
				continue;
			}

			for (i = 0; i < G_N_ELEMENTS(reserved_hdrs); i++) {
				if (strlen(reserved_hdrs[i]) == klen &&
					rspamd_lc_cmp(key, reserved_hdrs[i], klen) == 0) {
					reserved = TRUE;
					break;
				}
			}

			if (reserved) {
				msg_info_protocol("ignore reserved metadata header '%*s'",
								  (int) klen, key);
				continue;
			}

			if (ucl_object_type(cur) == UCL_STRING) {
				rspamd_protocol_metadata_add_header(task, key, klen, cur);
			}
			else if (ucl_object_type(cur) == UCL_ARRAY) {
				/*
				 * A repeated header name is collapsed by the UCL parser into an
				 * array under that key; expand each string value into its own
				 * request header (request headers are multi-valued).
				 */
				ucl_object_iter_t ait = NULL;
				const ucl_object_t *aval;

				while ((aval = ucl_object_iterate(cur, &ait, true)) != NULL) {
					if (ucl_object_type(aval) == UCL_STRING) {
						rspamd_protocol_metadata_add_header(task, key, klen, aval);
					}
				}
			}
		}
	}

	return TRUE;
}

/*
 * /checkv3 takes the scan facts from its metadata and only records the HTTP
 * headers. Settings-ID and IP are applied from the headers as well, as these
 * two are what the proxy sets for every request it passes on. A header does
 * not replace a value that the metadata gives, unless it is a Settings-ID
 * marked with Settings-ID-Override:
 *
 * - IP: the metadata `ip`, else the IP header. The proxy keeps an IP header
 *   that its client sent and otherwise puts the address of the connection,
 *   which is the MTA, not the SMTP client that the metadata names;
 * - Settings-ID: a header marked with Settings-ID-Override, else the metadata
 *   `settings_id`, else the header. A proxy marks the Settings-ID that its
 *   upstream configures (on v2 that one replaces the client's header in the
 *   same way) and passes on the mark of a Settings-ID that it does not set.
 *
 * Of a repeated header the first value counts, as for get_request_header():
 * the proxy puts its own value before anything a query string appends.
 *
 * Both headers pass the trust gate first: an IP header needs a source that
 * is trusted for `ip`, a Settings-ID header and its Settings-ID-Override
 * mark need one that is trusted for `settings`. The metadata keys were gated
 * before, so a key that was dropped does not hide a header that is honoured.
 */
static void
rspamd_protocol_v3_apply_http_headers(struct rspamd_task *task,
									  struct rspamd_http_message *msg,
									  const ucl_object_t *metadata)
{
	const rspamd_ftok_t *hv, *override_hv;
	const ucl_object_t *meta_elt;

	hv = rspamd_http_message_find_header(msg, IP_ADDR_HEADER);

	if (hv != NULL && hv->len > 0 &&
		rspamd_task_identity_honours(task, RSPAMD_IDENTITY_TRUST_IP,
									 RSPAMD_IDENTITY_CARRIER_HEADER)) {
		meta_elt = ucl_object_lookup(metadata, "ip");

		if (meta_elt == NULL || ucl_object_type(meta_elt) != UCL_STRING) {
			gboolean has_ip = FALSE;

			rspamd_protocol_set_ip(task, hv->begin, hv->len, &has_ip);

			if (has_ip) {
				task->flags &= ~RSPAMD_TASK_FLAG_NO_IP;
			}
		}
		else {
			msg_debug_protocol("ignore IP header %T: the metadata has an ip",
							   hv);
		}
	}

	hv = rspamd_http_message_find_header(msg, SETTINGS_ID_HEADER);

	/* Settings-ID-Override is guarded by the same bit as the Settings-ID */
	if (hv != NULL && hv->len > 0 &&
		rspamd_task_identity_honours(task, RSPAMD_IDENTITY_TRUST_SETTINGS,
									 RSPAMD_IDENTITY_CARRIER_HEADER)) {
		gboolean forced = FALSE;

		meta_elt = ucl_object_lookup(metadata, "settings_id");

		if (meta_elt != NULL && ucl_object_type(meta_elt) != UCL_STRING) {
			meta_elt = NULL;
		}

		override_hv = rspamd_http_message_find_header(msg,
													  SETTINGS_ID_OVERRIDE_HEADER);

		if (override_hv != NULL &&
			rspamd_ftok_cstr_equal(override_hv, "yes", TRUE)) {
			forced = TRUE;
		}

		if (meta_elt == NULL || forced) {
			if (meta_elt != NULL) {
				msg_info_protocol("settings id %T set by the proxy replaces "
								  "the metadata settings_id %s",
								  hv, ucl_object_tostring(meta_elt));
			}

			rspamd_protocol_set_settings_id(task, hv->begin, hv->len);
		}
		else {
			msg_debug_protocol("ignore Settings-ID header %T: the metadata has "
							   "a settings_id",
							   hv);
		}
	}
}

/*
 * Handle v3 multipart/form-data request.
 */
gboolean
rspamd_protocol_handle_v3_request(struct rspamd_task *task,
								  struct rspamd_http_message *msg,
								  const char *chunk, gsize len)
{
	const char *boundary = NULL;
	gsize boundary_len = 0;
	const char *body_data = chunk;
	gsize body_len = len;

	/*
	 * Register every HTTP request header as a task request header so Lua
	 * code can retrieve arbitrary client-supplied headers via
	 * task:get_request_header(), matching v2 semantics.  This must also
	 * happen before response serialization, since the v3 reply path reads
	 * Accept / Accept-Encoding through the same API.
	 *
	 * Skip Shm / Shm-Offset / Shm-Length: at the HTTP level these carry the
	 * proxy-to-upstream body transfer, but as task request headers they
	 * would collide with the metadata-synthesized "shm" zero-copy message
	 * pointer and make rspamd_task_load_message pick the wrong source.
	 *
	 * The headers that the trust gate guards are held back: the connector
	 * that judges them is chosen with the metadata, which is not parsed
	 * yet. rspamd_protocol_v3_gate() records the ones that are honoured; a
	 * request that fails before that has none of them.
	 */
	for (khiter_t kit = kh_begin(msg->headers); kit != kh_end(msg->headers); ++kit) {
		if (!kh_exist(msg->headers, kit)) {
			continue;
		}

		struct rspamd_http_header *header = kh_val(msg->headers, kit);
		struct rspamd_http_header *h;

		DL_FOREACH(header, h)
		{
			if ((h->name.len == 3 &&
				 rspamd_lc_cmp(h->name.begin, "shm", 3) == 0) ||
				(h->name.len == 10 &&
				 (rspamd_lc_cmp(h->name.begin, "shm-offset", 10) == 0 ||
				  rspamd_lc_cmp(h->name.begin, "shm-length", 10) == 0))) {
				continue;
			}

			if (rspamd_identity_classify_input(h->name.begin, h->name.len) !=
				RSPAMD_IDENTITY_INPUT_NONE) {
				continue;
			}

			rspamd_protocol_v3_add_http_header(task, h);
		}
	}

	/*
	 * When the proxy forwards to a local upstream, it uses shared memory
	 * (GET + Shm/Shm-Offset/Shm-Length headers) instead of sending the
	 * body inline.  In that case chunk/len are empty, so we must read
	 * the body from the shared memory segment referenced by the headers.
	 */
	if (body_len == 0 || body_data == NULL) {
		const rspamd_ftok_t *shm_tok = rspamd_http_message_find_header(msg, "Shm");

		if (shm_tok) {
			const rspamd_ftok_t *off_tok, *len_tok;
			struct rspamd_shmem_segment *seg;
			GError *shm_err = NULL;

			/*
			 * The named shared memory object is chosen by the client, so this
			 * transfer mode is only available on transports that the accepting
			 * worker has marked as privileged. Checked before the name is even
			 * looked at, so no shm_open/fstat/mmap happens otherwise.
			 */
			if (!rspamd_task_allow_file_shm_input(task)) {
				msg_info_protocol("deny v3 shm request body from %s: this "
								  "connection is not permitted to use file/shm "
								  "inputs; set `allow_file_and_shm_inputs = true` "
								  "for this worker if all of its clients are trusted",
								  rspamd_inet_address_to_string_pretty(task->client_addr));
				g_set_error(&task->err, rspamd_protocol_quark(), 400,
							"file and shm message sources are not allowed "
							"on this connection");
				/* This is a client error, so report it as a genuine 400 */
				task->protocol_flags |= RSPAMD_TASK_PROTOCOL_FLAG_VERBATIM_ERR_CODE;

				return FALSE;
			}

			off_tok = rspamd_http_message_find_header(msg, "Shm-Offset");
			len_tok = rspamd_http_message_find_header(msg, "Shm-Length");

			seg = rspamd_shmem_segment_map(task->task_pool, shm_tok,
										   off_tok, len_tok,
										   task->cfg ? task->cfg->max_message : 0,
										   &shm_err);

			if (seg == NULL) {
				g_set_error(&task->err, rspamd_protocol_quark(), 400,
							"%s",
							shm_err ? shm_err->message : "cannot map shm segment");
				g_clear_error(&shm_err);

				return FALSE;
			}

			body_data = seg->data;
			body_len = seg->data_len;

			msg_info_task("v3 request: loaded body from shm %s "
						  "(%uz size, %uz offset)",
						  seg->name, seg->data_len, seg->offset);
		}
		else if (msg->body_buf.len > 0) {
			/* Fallback: use the HTTP message body buffer directly */
			body_data = msg->body_buf.begin;
			body_len = msg->body_buf.len;
		}
	}

	/* Extract boundary from HTTP Content-Type header */
	const rspamd_ftok_t *ct_hdr = rspamd_http_message_find_header(msg, "Content-Type");

	if (!ct_hdr) {
		g_set_error(&task->err, rspamd_protocol_quark(), 400,
					"missing Content-Type header for v3 request");
		return FALSE;
	}

	struct rspamd_content_type *ct = rspamd_content_type_parse(
		ct_hdr->begin, ct_hdr->len, task->task_pool);

	if (!ct || ct->orig_boundary.len == 0) {
		g_set_error(&task->err, rspamd_protocol_quark(), 400,
					"cannot extract boundary from Content-Type");
		return FALSE;
	}

	/*
	 * Use the original (case preserving) boundary: RFC 2046 boundaries are
	 * case sensitive; ct->boundary is lowercased for MIME clients quirks
	 */
	boundary = ct->orig_boundary.begin;
	boundary_len = ct->orig_boundary.len;

	/* Parse multipart body */
	struct rspamd_multipart_form_c *form = rspamd_multipart_form_parse(
		body_data, body_len, boundary, boundary_len);

	if (!form) {
		g_set_error(&task->err, rspamd_protocol_quark(), 400,
					"cannot parse multipart/form-data body");
		return FALSE;
	}

	/* Register destructor for the form */
	rspamd_mempool_add_destructor(task->task_pool,
								  (rspamd_mempool_destruct_t) rspamd_multipart_form_free,
								  form);

	/* Enforce single message per request: expect at most 2 parts (metadata + message) */
	gsize nparts = rspamd_multipart_form_nparts(form);
	if (nparts > 2) {
		g_set_error(&task->err, rspamd_protocol_quark(), 400,
					"v3 request must contain at most 2 parts (metadata + message), got %lu",
					(unsigned long) nparts);
		return FALSE;
	}

	/* Find metadata part */
	const struct rspamd_multipart_entry_c *metadata_part =
		rspamd_multipart_form_find(form, "metadata", sizeof("metadata") - 1);

	if (!metadata_part || metadata_part->data_len == 0) {
		g_set_error(&task->err, rspamd_protocol_quark(), 400,
					"missing 'metadata' part in v3 request");
		return FALSE;
	}

	/* Parse metadata as UCL (detect JSON vs msgpack from Content-Type) */
	struct ucl_parser *parser;

	if (metadata_part->content_type &&
		metadata_part->content_type_len > 0 &&
		rspamd_substring_search_caseless(metadata_part->content_type,
										 metadata_part->content_type_len,
										 "msgpack",
										 sizeof("msgpack") - 1) != -1) {
		/* Remember the input serialization so the reply can mirror it */
		task->protocol_flags |= RSPAMD_TASK_PROTOCOL_FLAG_V3_MSGPACK;
		parser = rspamd_ucl_parser_new_untrusted(metadata_part->data_len);
		ucl_parser_add_chunk_full(parser, (const unsigned char *) metadata_part->data,
								  metadata_part->data_len,
								  ucl_parser_get_default_priority(parser),
								  UCL_DUPLICATE_APPEND,
								  UCL_PARSE_MSGPACK);
	}
	else {
		/* Strict mode: disable UCL macros/includes, treat as plain JSON */
		parser = rspamd_ucl_parser_new_untrusted(metadata_part->data_len);
		ucl_parser_add_chunk(parser, (const unsigned char *) metadata_part->data,
							 metadata_part->data_len);
	}

	if (ucl_parser_get_error(parser) != NULL) {
		g_set_error(&task->err, rspamd_protocol_quark(), 400,
					"cannot parse metadata: %s", ucl_parser_get_error(parser));
		ucl_parser_free(parser);
		return FALSE;
	}

	ucl_object_t *metadata_obj = ucl_parser_get_object(parser);
	ucl_parser_free(parser);

	if (!metadata_obj) {
		g_set_error(&task->err, rspamd_protocol_quark(), 400,
					"empty metadata object");
		return FALSE;
	}

	/*
	 * The task takes ownership of the metadata object; it is unref'd in
	 * rspamd_task_free. Keeping it alive for the whole task lifetime also
	 * exposes it to Lua via task:get_metadata()/get_metadata_field().
	 */
	task->meta = metadata_obj;

	/* What the source is not trusted for goes before anything is applied */
	rspamd_protocol_v3_gate(task, msg, metadata_obj);

	/* Apply metadata to task */
	if (!rspamd_protocol_handle_metadata(task, metadata_obj)) {
		return FALSE;
	}

	rspamd_protocol_v3_apply_http_headers(task, msg, metadata_obj);

	/* Check for file/shm in metadata (zero-copy paths) */
	const ucl_object_t *file_elt = ucl_object_lookup(metadata_obj, "file");
	const ucl_object_t *shm_elt = ucl_object_lookup(metadata_obj, "shm");

	/*
	 * These are the metadata equivalents of the File/Shm request headers: they
	 * make rspamd read the message from a local object named by the client, so
	 * they are only honoured on privileged transports. rspamd_task_load_message
	 * checks this again, but rejecting here guarantees that nothing is even
	 * inspected (no fpath is recorded, no header is synthesized) and gives the
	 * client a message that points at the actual metadata keys.
	 */
	if (!rspamd_task_allow_file_shm_input(task) &&
		(file_elt != NULL || shm_elt != NULL ||
		 ucl_object_lookup(metadata_obj, "shm_offset") != NULL ||
		 ucl_object_lookup(metadata_obj, "shm_length") != NULL)) {
		msg_info_protocol("deny v3 metadata file/shm message source from %s: this "
						  "connection is not permitted to use file/shm inputs; set "
						  "`allow_file_and_shm_inputs = true` for this worker if all "
						  "of its clients are trusted",
						  rspamd_inet_address_to_string_pretty(task->client_addr));
		g_set_error(&task->err, rspamd_protocol_quark(), 400,
					"'file' and 'shm' metadata message sources are not allowed "
					"on this connection");
		/* This is a client error, so report it as a genuine 400 */
		task->protocol_flags |= RSPAMD_TASK_PROTOCOL_FLAG_VERBATIM_ERR_CODE;

		return FALSE;
	}

	if (file_elt && ucl_object_type(file_elt) == UCL_STRING) {
		/* Set file path and let rspamd_task_load_message handle it via task header */
		gsize fplen;
		const char *fpath = ucl_object_tolstring(file_elt, &fplen);

		if (fpath == NULL || fplen == 0) {
			g_set_error(&task->err, rspamd_protocol_quark(), 400,
						"empty 'file' in metadata");
			return FALSE;
		}

		task->msg.fpath = rspamd_mempool_strdup(task->task_pool, fpath);

		/* Synthesize a request header so rspamd_task_load_message's file path works */
		rspamd_protocol_metadata_add_header(task, "file", sizeof("file") - 1,
											file_elt);

		/* Now load the message from file */
		return rspamd_task_load_message(task, NULL, NULL, 0);
	}
	else if (shm_elt && ucl_object_type(shm_elt) == UCL_STRING) {
		/* Synthesize shm headers */
		gsize shmlen;

		if (ucl_object_tolstring(shm_elt, &shmlen) == NULL || shmlen == 0) {
			g_set_error(&task->err, rspamd_protocol_quark(), 400,
						"empty 'shm' in metadata");
			return FALSE;
		}

		rspamd_protocol_metadata_add_header(task, "shm", sizeof("shm") - 1,
											shm_elt);

		/*
		 * Offset and length are validated by rspamd_shmem_segment_map, but a
		 * negative value would be printed as a huge unsigned one there, so
		 * reject those already here where the actual type is known
		 */
		static const struct {
			const char *meta_name;
			const char *hdr_name;
			gsize hdr_len;
		} shm_num_fields[] = {
			{"shm_offset", "shm-offset", sizeof("shm-offset") - 1},
			{"shm_length", "shm-length", sizeof("shm-length") - 1},
		};

		for (unsigned int i = 0; i < G_N_ELEMENTS(shm_num_fields); i++) {
			const ucl_object_t *num_elt = ucl_object_lookup(metadata_obj,
															shm_num_fields[i].meta_name);
			int64_t num;
			char *buf;
			rspamd_ftok_t *name_tok, *val_tok;

			if (num_elt == NULL) {
				continue;
			}

			num = ucl_object_toint(num_elt);

			if (num < 0) {
				g_set_error(&task->err, rspamd_protocol_quark(), 400,
							"negative '%s' in metadata: %lld",
							shm_num_fields[i].meta_name, (long long) num);
				return FALSE;
			}

			buf = rspamd_mempool_alloc(task->task_pool, sizeof("18446744073709551615"));
			name_tok = rspamd_mempool_alloc(task->task_pool, sizeof(*name_tok));
			val_tok = rspamd_mempool_alloc(task->task_pool, sizeof(*val_tok));

			val_tok->begin = buf;
			val_tok->len = rspamd_snprintf(buf, sizeof("18446744073709551615"),
										   "%L", num);
			name_tok->begin = shm_num_fields[i].hdr_name;
			name_tok->len = shm_num_fields[i].hdr_len;

			rspamd_task_add_request_header(task, name_tok, val_tok);
		}

		return rspamd_task_load_message(task, NULL, NULL, 0);
	}
	else {
		/* Use inline message part */
		const struct rspamd_multipart_entry_c *msg_part =
			rspamd_multipart_form_find(form, "message", sizeof("message") - 1);

		if (!msg_part || msg_part->data_len == 0) {
			g_set_error(&task->err, rspamd_protocol_quark(), 400,
						"missing 'message' part in v3 request");
			return FALSE;
		}

		/* Check for per-part zstd compression */
		if (msg_part->content_encoding && msg_part->content_encoding_len > 0 &&
			rspamd_substring_search_caseless(msg_part->content_encoding,
											 msg_part->content_encoding_len,
											 "zstd", 4) != -1) {
			/* Decompress message */
			GError *derr = NULL;
			rspamd_fstring_t *decompressed;

			if (!rspamd_libs_reset_decompression(task->cfg->libs_ctx)) {
				g_set_error(&task->err, rspamd_protocol_quark(), 500,
							"cannot init decompressor");
				return FALSE;
			}

			decompressed = rspamd_zstd_decompress_bounded(task->cfg->libs_ctx->in_zstream,
														  msg_part->data, msg_part->data_len,
														  task->cfg->max_message, &derr);

			if (decompressed == NULL) {
				int http_code = 400;

				if (derr != NULL && derr->code == RSPAMD_DECOMPRESS_ERROR_TOO_LARGE) {
					http_code = 413;
				}

				g_set_error(&task->err, rspamd_protocol_quark(), http_code,
							"message decompression error: %s",
							derr ? derr->message : "unknown error");
				g_clear_error(&derr);
				return FALSE;
			}

			rspamd_mempool_add_destructor(task->task_pool,
										  (rspamd_mempool_destruct_t) rspamd_fstring_free,
										  decompressed);
			task->msg.begin = decompressed->str;
			task->msg.len = decompressed->len;
			task->protocol_flags |= RSPAMD_TASK_PROTOCOL_FLAG_COMPRESSED;

			msg_info_protocol("v3: loaded message from zstd compressed part; "
							  "compressed: %ul; uncompressed: %ul",
							  (gulong) msg_part->data_len, (gulong) decompressed->len);
		}
		else {
			/* Zero-copy: point directly into the multipart buffer */
			task->msg.begin = msg_part->data;
			task->msg.len = msg_part->data_len;
		}

		if (task->msg.len == 0) {
			task->flags |= RSPAMD_TASK_FLAG_EMPTY;
		}

		return TRUE;
	}
}

/*
 * Build a 406 Not Acceptable reply listing the representations /checkv3 can
 * produce. Used when the client's Accept matches none of them.
 */
static const char *
rspamd_protocol_v3_not_acceptable(struct rspamd_http_message *msg,
								  struct rspamd_task *task)
{
	static const char body[] =
		"{\"error\":\"Not Acceptable\",\"supported\":["
		"\"application/json\",\"application/msgpack\","
		"\"message/rfc822\",\"multipart/form-data\"]}";

	msg->code = 406;
	if (msg->status) {
		rspamd_fstring_free(msg->status);
	}
	msg->status = rspamd_fstring_new_init("Not Acceptable", sizeof("Not Acceptable") - 1);
	rspamd_http_message_set_body(msg, body, sizeof(body) - 1);

	msg_info_task("v3 reply: no acceptable representation for requested Accept");

	return "application/json";
}

/*
 * Build a v3 HTTP reply, negotiating the format from Accept and the
 * compression from Accept-Encoding. Returns the Content-Type for
 * rspamd_http_connection_write_message (task-pool string or static literal).
 */
const char *
rspamd_protocol_http_reply_v3(struct rspamd_http_message *msg,
							  struct rspamd_task *task)
{
	/* Format depends on Accept, compression on Accept-Encoding */
	rspamd_http_message_add_header(msg, "Vary", "Accept, Accept-Encoding");

	/* Preference order; FORM is first so absent/wildcard Accept defaults to it */
	static const enum rspamd_http_content_type desired[] = {
		RSPAMD_HTTP_CTYPE_MULTIPART_FORM,
		RSPAMD_HTTP_CTYPE_MESSAGE_RFC822,
		RSPAMD_HTTP_CTYPE_JSON,
		RSPAMD_HTTP_CTYPE_MSGPACK,
		RSPAMD_HTTP_CTYPE_UNKNOWN,
	};

	const rspamd_ftok_t *accept_hdr = rspamd_task_get_request_header(task, "Accept");
	enum rspamd_http_content_type rep = RSPAMD_HTTP_CTYPE_MULTIPART_FORM;

	if (accept_hdr && accept_hdr->len > 0) {
		double quality = 0.0;
		enum rspamd_http_content_type matched =
			rspamd_http_parse_accept_header(accept_hdr, desired, &quality);

		if (matched == RSPAMD_HTTP_CTYPE_UNKNOWN || quality <= 0.0) {
			return rspamd_protocol_v3_not_acceptable(msg, task);
		}

		rep = matched;
	}

	/* Single-body v2 reply: regular writer does serialization/history/stats */
	if (rep == RSPAMD_HTTP_CTYPE_JSON || rep == RSPAMD_HTTP_CTYPE_MSGPACK) {
		int out_type = (rep == RSPAMD_HTTP_CTYPE_MSGPACK) ? UCL_EMIT_MSGPACK
														  : UCL_EMIT_JSON_COMPACT;
		rspamd_protocol_http_reply(msg, task, NULL, out_type);

		return (rep == RSPAMD_HTTP_CTYPE_MSGPACK) ? "application/msgpack"
												  : "application/json";
	}

	/* Multipart representations: form-data (default) or mixed (message/rfc822) */
	int flags = RSPAMD_PROTOCOL_DEFAULT | RSPAMD_PROTOCOL_URLS;
	ucl_object_t *top = rspamd_protocol_write_ucl(task, flags);
	rspamd_protocol_reply_add_identity(task, top);

	rspamd_protocol_update_history_and_log(task);

	/* Inner result serialization mirrors the input metadata serialization */
	int out_type = UCL_EMIT_JSON_COMPACT;
	const char *result_ctype = "application/json";

	if (task->protocol_flags & RSPAMD_TASK_PROTOCOL_FLAG_V3_MSGPACK) {
		out_type = UCL_EMIT_MSGPACK;
		result_ctype = "application/msgpack";
	}

	/* Serialize result UCL */
	rspamd_fstring_t *result_data = rspamd_fstring_sized_new(1000);
	rspamd_ucl_emit_fstring(top, out_type, &result_data);

	/* Compression: honor Accept-Encoding: zstd, otherwise identity */
	gboolean want_compress = FALSE;
	const rspamd_ftok_t *ae_hdr = rspamd_task_get_request_header(task, "Accept-Encoding");
	if ((rspamd_http_parse_accept_encoding(ae_hdr) & RSPAMD_HTTP_COMPRESS_ZSTD) != 0) {
		want_compress = TRUE;
	}

	/* Build multipart response */
	struct rspamd_multipart_response_c *resp = rspamd_multipart_response_new();

	rspamd_multipart_response_set_envelope(
		resp,
		rep == RSPAMD_HTTP_CTYPE_MESSAGE_RFC822 ? RSPAMD_MULTIPART_ENVELOPE_MIXED
												: RSPAMD_MULTIPART_ENVELOPE_FORM_DATA);

	rspamd_multipart_response_add_part(resp, "result", result_ctype,
									   result_data->str, result_data->len,
									   want_compress);

	/* If message was rewritten, add body part */
	if (task->flags & RSPAMD_TASK_FLAG_MESSAGE_REWRITE) {
		const char *body_start;
		gsize body_len;

		rspamd_protocol_get_rewritten_body(task, &body_start, &body_len);
		rspamd_multipart_response_add_part(resp, "body", "application/octet-stream",
										   body_start, body_len, want_compress);
	}

	/* Get compression stream if needed */
	void *zstream = NULL;
	if (want_compress && rspamd_libs_reset_compression(task->cfg->libs_ctx)) {
		zstream = task->cfg->libs_ctx->out_zstream;
	}

	rspamd_multipart_response_prepare_iov(resp, zstream);

	gsize niov, total_len;
	const struct iovec *body_segments =
		rspamd_multipart_response_body_iov(resp, &niov, &total_len);

	/* Copy iov array — message takes ownership of the copy */
	struct iovec *iov_copy = g_new(struct iovec, niov);
	memcpy(iov_copy, body_segments, sizeof(struct iovec) * niov);
	rspamd_http_message_set_body_iov(msg, iov_copy, niov, total_len);

	const char *resp_ctype = rspamd_multipart_response_content_type(resp);
	/* Copy Content-Type to task pool so it survives after response is freed */
	const char *pool_ctype = rspamd_mempool_strdup(task->task_pool, resp_ctype);

	/* Keep data alive until after HTTP write:
	 * - resp owns boundary/header strings and compressed buffers
	 * - result_data fstring owns the UCL result data
	 * Both freed when task_pool is destroyed (after write completes) */
	rspamd_mempool_add_destructor(task->task_pool,
								  (rspamd_mempool_destruct_t) rspamd_multipart_response_free, resp);
	rspamd_mempool_add_destructor(task->task_pool,
								  (rspamd_mempool_destruct_t) rspamd_fstring_free, result_data);

	rspamd_protocol_update_stats(task);

	return pool_ctype;
}

void rspamd_protocol_write_reply(struct rspamd_task *task, ev_tstamp timeout, struct rspamd_main *srv)
{
	struct rspamd_http_message *msg;
	const char *ctype = "application/json";
	rspamd_fstring_t *reply;
	ev_tstamp now = ev_time();

	msg = rspamd_http_new_message(HTTP_RESPONSE);

	if (rspamd_http_connection_is_encrypted(task->http_conn)) {
		msg_info_protocol("<%s> writing encrypted reply",
						  MESSAGE_FIELD_CHECK(task, message_id));
	}

	const rspamd_ftok_t *accept_hdr;
	int out_type = UCL_EMIT_JSON_COMPACT;
	accept_hdr = rspamd_task_get_request_header(task, "Accept");

	if (accept_hdr && rspamd_substring_search(accept_hdr->begin, accept_hdr->len,
											  "application/msgpack", sizeof("application/msgpack") - 1) != -1) {
		ctype = "application/msgpack";
		out_type = UCL_EMIT_MSGPACK;
	}

	/* Compatibility */
	if (task->cmd == CMD_CHECK_RSPAMC) {
		msg->method = HTTP_SYMBOLS;
	}
	else if (task->cmd == CMD_CHECK_SPAMC) {
		msg->method = HTTP_SYMBOLS;
		msg->flags |= RSPAMD_HTTP_FLAG_SPAMC;
	}

	if (task->err != NULL) {
		msg_debug_protocol("writing error reply to client");
		ucl_object_t *top = NULL;

		top = ucl_object_typed_new(UCL_OBJECT);

		/*
		 * Historically every protocol error was folded into the 5xx range, and
		 * clients (and tests) rely on that for the pre-existing error paths.
		 * Sites that deliberately want to report a genuine client error set
		 * RSPAMD_TASK_PROTOCOL_FLAG_VERBATIM_ERR_CODE and their code is used
		 * as is; everything else keeps the legacy mapping.
		 */
		if ((task->protocol_flags & RSPAMD_TASK_PROTOCOL_FLAG_VERBATIM_ERR_CODE) &&
			task->err->code >= 100 && task->err->code < 600) {
			msg->code = task->err->code;
		}
		else {
			msg->code = 500 + task->err->code % 100;
		}

		if (msg->code == 405) {
			rspamd_http_message_add_header(msg, "Allow", RSPAMD_PROTOCOL_CHECK_METHODS);
		}

		msg->status = rspamd_fstring_new_init(task->err->message,
											  strlen(task->err->message));
		ucl_object_insert_key(top, ucl_object_fromstring(task->err->message),
							  "error", 0, false);
		ucl_object_insert_key(top,
							  ucl_object_fromstring(g_quark_to_string(task->err->domain)),
							  "error_domain", 0, false);
		reply = rspamd_fstring_sized_new(256);
		rspamd_ucl_emit_fstring(top, out_type, &reply);
		ucl_object_unref(top);

		/* We also need to validate utf8 */
		if (out_type != UCL_EMIT_MSGPACK && rspamd_fast_utf8_validate(reply->str, reply->len) != 0) {
			gsize valid_len;
			char *validated;

			/* We copy reply several times here, but it should be a rare case */
			validated = rspamd_str_make_utf_valid(reply->str, reply->len,
												  &valid_len, task->task_pool);
			rspamd_http_message_set_body(msg, validated, valid_len);
			rspamd_fstring_free(reply);
		}
		else {
			rspamd_http_message_set_body_from_fstring_steal(msg, reply);
		}
	}
	else {
		rspamd_fstring_t *output;
		struct rspamd_stat stat_copy;
		msg->status = rspamd_fstring_new_init("OK", 2);

		switch (task->cmd) {
		case CMD_CHECK:
		case CMD_CHECK_RSPAMC:
		case CMD_CHECK_SPAMC:
		case CMD_SKIP:
		case CMD_CHECK_V2:
			rspamd_protocol_http_reply(msg, task, NULL, out_type);
			rspamd_protocol_write_log_pipe(task);
			break;
		case CMD_CHECK_V3:
			ctype = rspamd_protocol_http_reply_v3(msg, task);
			rspamd_protocol_write_log_pipe(task);
			break;
		case CMD_PING:
			msg_debug_protocol("writing pong to client");
			rspamd_http_message_set_body(msg, "pong" CRLF, 6);
			ctype = "text/plain";
			break;
		case CMD_METRICS:
			msg_debug_protocol("writing metrics to client");

			memcpy(&stat_copy, srv->stat, sizeof(stat_copy));
			output = rspamd_metrics_to_prometheus_string(
				rspamd_worker_metrics_object(srv->cfg, &stat_copy, now - srv->start_time));
			rspamd_printf_fstring(&output, "# EOF\n");
			rspamd_http_message_set_body_from_fstring_steal(msg, output);
			ctype = "application/openmetrics-text; version=1.0.0; charset=utf-8";
			break;
		default:
			msg_err_protocol("BROKEN");
			break;
		}
	}

	ev_now_update(task->event_loop);
	msg->date = now;

	rspamd_http_connection_reset(task->http_conn);
	rspamd_http_connection_write_message(task->http_conn, msg, NULL,
										 ctype, task, timeout);

	task->processed_stages |= RSPAMD_TASK_STAGE_REPLIED;
}
