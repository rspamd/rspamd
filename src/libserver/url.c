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
#include "url.h"
#include "libserver/mempool_vars_internal.h"
#include "util.h"
#include "rspamd.h"
#include "message.h"
#include "multipattern.h"
#include "tld_lookup.h"
#include "contrib/uthash/utlist.h"
#include "contrib/http-parser/http_parser.h"
#include "lua/lua_common.h"
#include <unicode/utf8.h>
#include <unicode/utf16.h>
#include <unicode/uchar.h>
#include <unicode/uidna.h>
#include <unicode/ucnv.h>

/*
 * Following a query-embedded URL re-enters the URL multipattern scan; the
 * deepest chain holds RSPAMD_URL_QUERY_MAX_NESTING scratch contexts plus the
 * enclosing scan and the leaf TLD lookup. Keep that on the fast static-scratch
 * path of the multipattern matcher (a deeper run still works via the graceful
 * fallback in rspamd_multipattern_lookup, just without a cached scratch).
 */
G_STATIC_ASSERT(RSPAMD_URL_QUERY_MAX_NESTING + 2 <= RSPAMD_MULTIPATTERN_MAX_REENTRANCY);

/* Lua URL filter consultation return values */
enum rspamd_url_lua_filter_result {
	RSPAMD_URL_LUA_FILTER_ACCEPT = 0,     /* Continue parsing normally */
	RSPAMD_URL_LUA_FILTER_SUSPICIOUS = 1, /* Continue but mark as obscured */
	RSPAMD_URL_LUA_FILTER_REJECT = 2      /* Abort parsing */
};

typedef struct url_match_s {
	const char *m_begin;
	gsize m_len;
	const char *pattern;
	const char *prefix;
	const char *newline_pos;
	const char *prev_newline_pos;
	/* Where the next candidate may end, once this one is accepted */
	const char *fin;
	gboolean add_prefix;
	char st;
} url_match_t;

#define URL_MATCHER_FLAG_NOHTML (1u << 0u)
#define URL_MATCHER_FLAG_TLD_MATCH (1u << 1u)
#define URL_MATCHER_FLAG_REGEXP (1u << 3u)

struct url_callback_data;

static const struct {
	enum rspamd_url_protocol proto;
	const char *name;
	gsize len;
} rspamd_url_protocols[] = {
	{.proto = PROTOCOL_FILE,
	 .name = "file",
	 .len = 4},
	{.proto = PROTOCOL_FTP,
	 .name = "ftp",
	 .len = 3},
	{.proto = PROTOCOL_HTTP,
	 .name = "http",
	 .len = 4},
	{.proto = PROTOCOL_HTTPS,
	 .name = "https",
	 .len = 5},
	{.proto = PROTOCOL_MAILTO,
	 .name = "mailto",
	 .len = 6},
	{.proto = PROTOCOL_TELEPHONE,
	 .name = "tel",
	 .len = 3},
	{.proto = PROTOCOL_TELEPHONE,
	 .name = "callto",
	 .len = 6},
	{.proto = PROTOCOL_UNKNOWN,
	 .name = NULL,
	 .len = 0}};
struct url_matcher {
	const char *pattern;
	const char *prefix;

	gboolean (*start)(struct url_callback_data *cb,
					  const char *pos,
					  url_match_t *match);

	gboolean (*end)(struct url_callback_data *cb,
					const char *pos,
					url_match_t *match);

	int flags;
};

static gboolean url_file_start(struct url_callback_data *cb,
							   const char *pos,
							   url_match_t *match);

static gboolean url_file_end(struct url_callback_data *cb,
							 const char *pos,
							 url_match_t *match);

static gboolean url_web_start(struct url_callback_data *cb,
							  const char *pos,
							  url_match_t *match);

static gboolean url_web_end(struct url_callback_data *cb,
							const char *pos,
							url_match_t *match);

static gboolean url_tld_start(struct url_callback_data *cb,
							  const char *pos,
							  url_match_t *match);

static gboolean url_tld_end(struct url_callback_data *cb,
							const char *pos,
							url_match_t *match);

static gboolean url_email_start(struct url_callback_data *cb,
								const char *pos,
								url_match_t *match);

static gboolean url_email_end(struct url_callback_data *cb,
							  const char *pos,
							  url_match_t *match);

static gboolean url_tel_start(struct url_callback_data *cb,
							  const char *pos,
							  url_match_t *match);

static gboolean url_tel_end(struct url_callback_data *cb,
							const char *pos,
							url_match_t *match);

struct url_matcher static_matchers[] = {
	/* Common prefixes */
	{"file://", "", url_file_start, url_file_end,
	 0},
	{"file:\\\\", "", url_file_start, url_file_end,
	 0},
	{"ftp:", "", url_web_start, url_web_end,
	 0},
	{"sftp://", "", url_web_start, url_web_end,
	 0},
	{"http:", "", url_web_start, url_web_end,
	 0},
	{"https:", "", url_web_start, url_web_end,
	 0},
	{"news://", "", url_web_start, url_web_end,
	 0},
	{"nntp://", "", url_web_start, url_web_end,
	 0},
	{"telnet://", "", url_web_start, url_web_end,
	 0},
	{"tel:", "", url_tel_start, url_tel_end,
	 0},
	{"webcal://", "", url_web_start, url_web_end,
	 0},
	{"mailto:", "", url_email_start, url_email_end,
	 0},
	{"callto:", "", url_tel_start, url_tel_end,
	 0},
	{"h323:", "", url_web_start, url_web_end,
	 0},
	{"sip:", "", url_web_start, url_web_end,
	 0},
	{"www.", "http://", url_web_start, url_web_end,
	 0},
	{"ftp.", "ftp://", url_web_start, url_web_end,
	 0},
	/* Likely emails */
	{
		/*
		 * mailto: is non-hierarchical (RFC 6068); inject the bare scheme
		 * without // so a bare-text email canonicalises to the same string
		 * as an explicitly parsed mailto: URL and the two deduplicate.
		 */
		"@", "mailto:", url_email_start, url_email_end,
		0}};

struct rspamd_url_flag_name {
	const char *name;
	int flag;
	int hash;
} url_flag_names[] = {
	{"phished", RSPAMD_URL_FLAG_PHISHED, -1},
	{"numeric", RSPAMD_URL_FLAG_NUMERIC, -1},
	{"obscured", RSPAMD_URL_FLAG_OBSCURED, -1},
	{"redirected", RSPAMD_URL_FLAG_REDIRECTED, -1},
	{"html_displayed", RSPAMD_URL_FLAG_HTML_DISPLAYED, -1},
	{"text", RSPAMD_URL_FLAG_FROM_TEXT, -1},
	{"subject", RSPAMD_URL_FLAG_SUBJECT, -1},
	{"host_encoded", RSPAMD_URL_FLAG_HOSTENCODED, -1},
	{"schema_encoded", RSPAMD_URL_FLAG_SCHEMAENCODED, -1},
	{"path_encoded", RSPAMD_URL_FLAG_PATHENCODED, -1},
	{"query_encoded", RSPAMD_URL_FLAG_QUERYENCODED, -1},
	{"missing_slashes", RSPAMD_URL_FLAG_MISSINGSLASHES, -1},
	{"idn", RSPAMD_URL_FLAG_IDN, -1},
	{"has_port", RSPAMD_URL_FLAG_HAS_PORT, -1},
	{"has_user", RSPAMD_URL_FLAG_HAS_USER, -1},
	{"schemaless", RSPAMD_URL_FLAG_SCHEMALESS, -1},
	{"unnormalised", RSPAMD_URL_FLAG_UNNORMALISED, -1},
	{"zw_spaces", RSPAMD_URL_FLAG_ZW_SPACES, -1},
	{"url_displayed", RSPAMD_URL_FLAG_DISPLAY_URL, -1},
	{"image", RSPAMD_URL_FLAG_IMAGE, -1},
	{"query", RSPAMD_URL_FLAG_QUERY, -1},
	{"content", RSPAMD_URL_FLAG_CONTENT, -1},
	{"no_tld", RSPAMD_URL_FLAG_NO_TLD, -1},
	{"truncated", RSPAMD_URL_FLAG_TRUNCATED, -1},
	{"redirect_target", RSPAMD_URL_FLAG_REDIRECT_TARGET, -1},
	{"invisible", RSPAMD_URL_FLAG_INVISIBLE, -1},
	{"special", RSPAMD_URL_FLAG_SPECIAL, -1},
	{"charset_hidden", RSPAMD_URL_FLAG_CHARSET_HIDDEN, -1},
};


static inline khint_t rspamd_url_hash(struct rspamd_url *u);

static inline khint_t rspamd_url_host_hash(struct rspamd_url *u);
static inline bool rspamd_urls_cmp(struct rspamd_url *a, struct rspamd_url *b);
static inline bool rspamd_urls_host_cmp(struct rspamd_url *a, struct rspamd_url *b);

/* Hash table implementation */
__KHASH_IMPL(rspamd_url_hash, kh_inline, struct rspamd_url *, char, false,
			 rspamd_url_hash, rspamd_urls_cmp);
__KHASH_IMPL(rspamd_url_host_hash, kh_inline, struct rspamd_url *, char, false,
			 rspamd_url_host_hash, rspamd_urls_host_cmp);

/*
 * What the lookahead for the userinfo of an url has learnt about a text:
 * [begin, end) holds no `@` and nothing that ends an authority. Candidates
 * that start in the same token (`sip:sip:sip:...`) share it, so the token is
 * scanned once and not once for each of them
 */
struct rspamd_url_lookahead {
	const char *begin;
	const char *end;
	/* The scan stopped at a character at `end`, not at the end of its input */
	gboolean end_is_stop;
	/* The same for the scan after a backslash at `bs_at` */
	const char *bs_at;
	const char *bs_end;
	gboolean bs_end_is_stop;
	gboolean bs_obscured;
	/*
	 * The last `@` of an authority: the scan went on from `at_from` (right after
	 * the first `@`) up to `at_end` and `at_last` is the last `@` it saw
	 */
	const char *at_from;
	const char *at_last;
	const char *at_end;
	gboolean at_end_is_stop;
	/*
	 * The end of a user name: there is no `:` in [user_from, user_end), and
	 * user_end is the first `:` or the last `@` of the authority, user_at
	 */
	const char *user_from;
	const char *user_end;
	const char *user_at;
	/*
	 * What follows the last `@` of an authority does not depend on what is
	 * before it: an input that ends at `host_last` was read from `host_from` up
	 * to `host_end` with the result `host_ret`
	 */
	const char *host_from;
	const char *host_last;
	const char *host_end;
	int host_ret;
	/* There is nothing in [path_from, path_end) that ends a path, a query or a fragment */
	const char *path_from;
	const char *path_end;
	gboolean path_end_is_stop;
};

struct url_callback_data {
	const char *begin;
	char *url_str;
	rspamd_mempool_t *pool;
	void *lua_state; /* Lua state for consultation (may be NULL) */
	int len;
	enum rspamd_url_find_type how;
	gboolean prefix_added;
	unsigned int newline_idx;
	GArray *matchers;
	GPtrArray *newlines;
	const char *start;
	const char *fin;
	/* The furthest end of a candidate that the parser has rejected */
	const char *rejected_end;
	/* Bytes of rejected candidates that were looked at again */
	gsize rescan_spent;
	/* Candidates are read in this pool when many of them were rejected */
	rspamd_mempool_t *candidates_pool;
	unsigned int nrejected;
	const char *end;
	const char *last_at;
	struct rspamd_url_lookahead lookahead;
	url_insert_function func;
	void *funcd;
};

struct url_match_scanner {
	GArray *matchers_strict;
	GArray *matchers_tld;
	struct rspamd_multipattern *search_trie_strict;
	struct rspamd_tld_lookup *tld_lookup;
	bool has_tld_file;
};

struct url_match_scanner *url_scanner = NULL;

enum {
	IS_LWSP = (1 << 0),
	IS_DOMAIN = (1 << 1),
	IS_URLSAFE = (1 << 2),
	IS_MAILSAFE = (1 << 3),
	IS_DOMAIN_END = (1 << 4)
};

static const unsigned int url_scanner_table[256] = {
	0, 0, 0, 0, 0, 0, 0, 0, 0, IS_LWSP, IS_LWSP, IS_LWSP, IS_LWSP, IS_LWSP, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, IS_LWSP /*   */,
	IS_MAILSAFE /* ! */, IS_URLSAFE | IS_DOMAIN_END | IS_MAILSAFE /* " */,
	IS_MAILSAFE /* # */, IS_MAILSAFE /* $ */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* % */, 0 /* & */, IS_MAILSAFE /* ' */,
	0 /* ( */, 0 /* ) */, IS_MAILSAFE /* * */,
	IS_MAILSAFE /* + */, IS_MAILSAFE /* , */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* - */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* . */, IS_DOMAIN_END | IS_MAILSAFE /* / */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* 0 */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* 1 */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* 2 */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* 3 */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* 4 */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* 5 */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* 6 */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* 7 */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* 8 */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* 9 */, IS_DOMAIN_END /* : */,
	0 /* ; */, IS_URLSAFE | IS_DOMAIN_END /* < */, 0 /* = */,
	IS_URLSAFE | IS_DOMAIN_END /* > */, IS_DOMAIN_END /* ? */, 0 /* @ */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* A */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* B */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* C */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* D */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* E */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* F */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* G */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* H */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* I */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* J */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* K */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* L */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* M */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* N */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* O */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* P */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* Q */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* R */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* S */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* T */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* U */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* V */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* W */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* X */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* Y */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* Z */, 0 /* [ */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* \ */, 0 /* ] */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* ^ */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* _ */,
	IS_URLSAFE | IS_DOMAIN_END /* ` */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* a */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* b */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* c */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* d */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* e */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* f */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* g */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* h */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* i */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* j */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* k */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* l */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* m */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* n */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* o */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* p */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* q */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* r */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* s */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* t */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* u */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* v */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* w */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* x */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* y */,
	IS_URLSAFE | IS_DOMAIN | IS_MAILSAFE /* z */,
	IS_URLSAFE | IS_DOMAIN_END | IS_MAILSAFE /* { */,
	IS_URLSAFE | IS_DOMAIN_END | IS_MAILSAFE /* | */,
	IS_URLSAFE | IS_DOMAIN_END | IS_MAILSAFE /* } */,
	IS_URLSAFE | IS_DOMAIN_END | IS_MAILSAFE /* ~ */, 0, IS_URLSAFE | IS_DOMAIN,
	IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN,
	IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN,
	IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN,
	IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN,
	IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN,
	IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN,
	IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN,
	IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN,
	IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN,
	IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN,
	IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN,
	IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN,
	IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN,
	IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN,
	IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN,
	IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN,
	IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN,
	IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN,
	IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN,
	IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN,
	IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN,
	IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN,
	IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN,
	IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN,
	IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN,
	IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN,
	IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN,
	IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN,
	IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN,
	IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN,
	IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN,
	IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN,
	IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN,
	IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN,
	IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN,
	IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN,
	IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN,
	IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN,
	IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN,
	IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN,
	IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN,
	IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN, IS_URLSAFE | IS_DOMAIN,
	IS_URLSAFE | IS_DOMAIN};

#define is_lwsp(x) ((url_scanner_table[(unsigned char) (x)] & IS_LWSP) != 0)
#define is_mailsafe(x) ((url_scanner_table[(unsigned char) (x)] & (IS_MAILSAFE)) != 0)
#define is_domain(x) ((url_scanner_table[(unsigned char) (x)] & IS_DOMAIN) != 0)
#define is_urlsafe(x) ((url_scanner_table[(unsigned char) (x)] & (IS_URLSAFE)) != 0)

const char *
rspamd_url_strerror(int err)
{
	switch (err) {
	case URI_ERRNO_OK:
		return "Parsing went well";
	case URI_ERRNO_EMPTY:
		return "The URI string was empty";
	case URI_ERRNO_INVALID_PROTOCOL:
		return "No protocol was found";
	case URI_ERRNO_BAD_FORMAT:
		return "Bad URL format";
	case URI_ERRNO_BAD_ENCODING:
		return "Invalid symbols encoded";
	case URI_ERRNO_INVALID_PORT:
		return "Port number is bad";
	case URI_ERRNO_TLD_MISSING:
		return "TLD part is not detected";
	case URI_ERRNO_HOST_MISSING:
		return "Host part is missing";
	case URI_ERRNO_TOO_LONG:
		return "URL is too long";
	}

	return NULL;
}

static void
rspamd_url_add_static_matchers(struct url_match_scanner *sc)
{
	int n = G_N_ELEMENTS(static_matchers), i;

	for (i = 0; i < n; i++) {
		if (static_matchers[i].flags & URL_MATCHER_FLAG_REGEXP) {
			rspamd_multipattern_add_pattern(url_scanner->search_trie_strict,
											static_matchers[i].pattern,
											RSPAMD_MULTIPATTERN_ICASE | RSPAMD_MULTIPATTERN_UTF8 |
												RSPAMD_MULTIPATTERN_RE);
		}
		else {
			rspamd_multipattern_add_pattern(url_scanner->search_trie_strict,
											static_matchers[i].pattern,
											RSPAMD_MULTIPATTERN_ICASE | RSPAMD_MULTIPATTERN_UTF8);
		}
	}

	g_array_append_vals(sc->matchers_strict, static_matchers, n);
}

void rspamd_url_deinit(void)
{
	if (url_scanner != NULL) {
		rspamd_multipattern_destroy(url_scanner->search_trie_strict);
		g_array_free(url_scanner->matchers_strict, TRUE);
		g_array_free(url_scanner->matchers_tld, TRUE);
		rspamd_tld_lookup_destroy(url_scanner->tld_lookup);
		g_free(url_scanner);

		url_scanner = NULL;
	}
}

void rspamd_url_init(const char *tld_file)
{
	GError *err = NULL;

	if (url_scanner != NULL) {
		rspamd_url_deinit();
	}

	url_scanner = g_malloc(sizeof(struct url_match_scanner));

	url_scanner->matchers_strict = g_array_sized_new(FALSE, TRUE,
													 sizeof(struct url_matcher), G_N_ELEMENTS(static_matchers));
	url_scanner->search_trie_strict = rspamd_multipattern_create_sized(
		G_N_ELEMENTS(static_matchers),
		RSPAMD_MULTIPATTERN_ICASE | RSPAMD_MULTIPATTERN_UTF8);
	url_scanner->has_tld_file = false;
	url_scanner->tld_lookup = NULL;

	/* Shared matcher template for TLD candidates anchored by the suffix probe */
	url_scanner->matchers_tld = g_array_sized_new(FALSE, TRUE,
												  sizeof(struct url_matcher), 1);
	{
		struct url_matcher tld_matcher = {
			.pattern = "",
			.prefix = "http://",
			.start = url_tld_start,
			.end = url_tld_end,
			.flags = URL_MATCHER_FLAG_NOHTML | URL_MATCHER_FLAG_TLD_MATCH,
		};
		g_array_append_val(url_scanner->matchers_tld, tld_matcher);
	}

	rspamd_url_add_static_matchers(url_scanner);

	if (tld_file != NULL) {
		url_scanner->tld_lookup = rspamd_tld_lookup_new(tld_file);

		if (url_scanner->tld_lookup != NULL) {
			url_scanner->has_tld_file = true;
			msg_info("loaded %ud TLD suffixes from '%s'",
					 rspamd_tld_lookup_nrules(url_scanner->tld_lookup),
					 tld_file);
		}
		else {
			msg_err("failed to load TLD suffixes from '%s', "
					"use %ud internal match suffixes",
					tld_file,
					url_scanner->matchers_strict->len);
		}
	}

	/* The static matcher set is small, so it is compiled in memory and never
	 * uses the file cache or async compilation */
	if (!rspamd_multipattern_compile(url_scanner->search_trie_strict, 0, &err)) {
		msg_err("cannot compile url matcher static patterns, fatal error: %e", err);
		abort();
	}

	/* Generate hashes for flags */
	for (int i = 0; i < G_N_ELEMENTS(url_flag_names); i++) {
		url_flag_names[i].hash =
			rspamd_cryptobox_fast_hash_specific(RSPAMD_CRYPTOBOX_HASHFAST_INDEPENDENT,
												url_flag_names[i].name,
												strlen(url_flag_names[i].name), 0);
	}
	/* Ensure that we have no hashes collisions O(N^2) but this array is small */
	for (int i = 0; i < G_N_ELEMENTS(url_flag_names) - 1; i++) {
		for (int j = i + 1; j < G_N_ELEMENTS(url_flag_names); j++) {
			if (url_flag_names[i].hash == url_flag_names[j].hash) {
				msg_err("collision: both %s and %s map to %d",
						url_flag_names[i].name, url_flag_names[j].name,
						url_flag_names[i].hash);
				abort();
			}
		}
	}
}

#define SET_U(u, field)                             \
	do {                                            \
		if ((u) != NULL) {                          \
			(u)->field_set |= 1 << (field);         \
			(u)->field_data[(field)].len = p - c;   \
			(u)->field_data[(field)].off = c - str; \
		}                                           \
	} while (0)

static bool
is_url_start(char c)
{
	if (c == '(' ||
		c == '{' ||
		c == '[' ||
		c == '<' ||
		c == '\'' ||
		c == '"') {
		return TRUE;
	}

	return FALSE;
}

static bool
is_url_end(char c)
{
	if (c == ')' ||
		c == '}' ||
		c == ']' ||
		c == '>' ||
		c == '\'' ||
		c == '"') {
		return TRUE;
	}

	return FALSE;
}

static bool
is_domain_start(int p)
{
	if (g_ascii_isalnum(p) ||
		p == '[' ||
		p == '%' ||
		p == '_' ||
		(p & 0x80)) {
		return TRUE;
	}

	return FALSE;
}

/*
 * Invisible code points (zero width spaces, word joiner, variation selectors,
 * tags...) that obfuscate a hostname: they are stripped from the host before
 * the IDNA mapping and the url is flagged if they are inside the hostname. Bidi
 * controls are excluded, as they are legitimate URL delimiters in RTL text
 * and IDNA rejects them anyway.
 */
static inline bool
is_invisible_host_char(UChar32 uc)
{
	/* U+1806 is invisible like the soft hyphen */
	return uc == 0x1806 ||
		   (u_hasBinaryProperty(uc, UCHAR_DEFAULT_IGNORABLE_CODE_POINT) &&
			!u_hasBinaryProperty(uc, UCHAR_BIDI_CONTROL));
}

/*
 * A variation selector after a non-ASCII character (emoji presentation,
 * Mongolian or ideographic variants) is a legitimate part of the hostname
 */
static inline bool
is_suspicious_invisible_host_char(UChar32 uc, bool after_non_ascii)
{
	return !after_non_ascii || !u_hasBinaryProperty(uc, UCHAR_VARIATION_SELECTOR);
}

/*
 * Checks whether a hostname goes on after a run of invisible characters:
 * otherwise they are an artefact after the url (e.g. a preheader filler)
 */
static bool
is_host_continuation(const char *p, const char *last)
{
	if (p >= last) {
		return false;
	}

	if (!(*p & 0x80)) {
		/* A final dot is kept as in a plain hostname, but it is not flagged */
		if (g_ascii_isalnum(*p) || *p == '.' || *p == '%' ||
			*p == '/' || *p == '\\' || *p == '?' || *p == '#') {
			return true;
		}

		if (p + 1 >= last) {
			return false;
		}

		if (*p == ':') {
			/* Port */
			return g_ascii_isdigit(p[1]);
		}

		/* Not a dash */
		return (*p == '-' || *p == '_') &&
			   (g_ascii_isalnum(p[1]) || (p[1] & 0x80));
	}

	int32_t i = 0;
	UChar32 uc;

	U8_NEXT((const unsigned char *) p, i, last - p, uc);

	return uc >= 0 && u_isalnum(uc);
}

static const unsigned int max_domain_length = 253;
/* Raw hostname limit, including invisible characters */
static const unsigned int max_domain_bytes = 253 * 4;
static const unsigned int max_dns_label = 63;
static const unsigned int max_email_user = 64;

/* An encoded comma or semicolon, they separate recipients in a link as well */
static inline bool
rspamd_mailto_encoded_separator(const char *p, gsize len)
{
	return len > 2 && p[0] == '%' &&
		   ((p[1] == '2' && (p[2] == 'C' || p[2] == 'c')) ||
			(p[1] == '3' && (p[2] == 'B' || p[2] == 'b')));
}

/*
 * Length of the name (with `=`) if a parameter of a mailto query is a recipient,
 * the name can be percent encoded
 */
static gsize
rspamd_mailto_recipient_param(const char *p, gsize len)
{
	char name[4];
	gsize i = 0, n = 0;

	while (i < len && n < sizeof(name)) {
		char t = p[i++];

		if (t == '=') {
			if ((n == 2 && (memcmp(name, "to", 2) == 0 || memcmp(name, "cc", 2) == 0)) ||
				(n == 3 && memcmp(name, "bcc", 3) == 0)) {
				return i;
			}
			break;
		}

		if (t == '%' && len - i >= 2 && g_ascii_isxdigit(p[i]) && g_ascii_isxdigit(p[i + 1])) {
			t = (char) (g_ascii_xdigit_value(p[i]) * 16 + g_ascii_xdigit_value(p[i + 1]));
			i += 2;
		}

		name[n++] = g_ascii_tolower(t);
	}

	return 0;
}

static int
rspamd_mailto_parse(struct http_parser_url *u,
					const char *str, gsize len,
					char const **end,
					enum rspamd_url_parse_flags parse_flags, unsigned int *flags)
{
	const char *p = str, *c = str, *last = str + len;
	char t;
	int ret = 1;
	gsize param_len;
	bool in_query = false; /* The recipient is a parameter of the query */
	enum {
		parse_mailto,
		parse_slash,
		parse_slash_slash,
		parse_semicolon,
		parse_prefix_question,
		parse_destination,
		parse_equal,
		parse_bad_address,
		parse_skip_param,
		parse_user,
		parse_at,
		parse_domain,
		parse_suffix_question,
		parse_query
	} st = parse_mailto;

	if (u != NULL) {
		memset(u, 0, sizeof(*u));
	}

	while (p < last) {
		t = *p;

		/*
		 * The text scanner looks for an end from every match, so it must not go
		 * far. A whole link is read once: the user and the domain have limits of
		 * their own, and a long query must not hide the address
		 */
		if ((parse_flags & RSPAMD_URL_PARSE_CHECK) &&
			p - str > max_email_user + max_domain_length + 1) {
			goto out;
		}

		switch (st) {
		case parse_mailto:
			if (t == ':') {
				st = parse_semicolon;
				SET_U(u, UF_SCHEMA);
			}
			p++;
			break;
		case parse_semicolon:
			if (t == '/' || t == '\\') {
				st = parse_slash;
				p++;
			}
			else {
				/* mailto: is non-hierarchical (RFC 6068); // is not required */
				st = parse_slash_slash;
			}
			break;
		case parse_slash:
			if (t == '/' || t == '\\') {
				st = parse_slash_slash;
			}
			else {
				goto out;
			}
			p++;
			break;
		case parse_slash_slash:
			if (t == '?') {
				st = parse_prefix_question;
				p++;
			}
			else if (t != '/' && t != '\\') {
				c = p;
				st = parse_user;
			}
			else {
				/* Skip multiple slashes */
				p++;
			}
			break;
		case parse_prefix_question:
			if (parse_flags & RSPAMD_URL_PARSE_HREF) {
				/* Start of a parameter: use the first one that has a recipient */
				param_len = rspamd_mailto_recipient_param(p, last - p);

				if (param_len > 0) {
					p += param_len;
					c = p;
					in_query = true;
					st = parse_user;
				}
				else {
					st = parse_skip_param;
				}
			}
			else if (t == 't') {
				/* In a text other addresses are found by their `@` */
				st = parse_destination;
			}
			else {
				goto out;
			}
			break;
		case parse_destination:
			if (t == '=') {
				st = parse_equal;
			}
			p++;
			break;
		case parse_equal:
			c = p;
			st = parse_user;
			break;
		case parse_bad_address:
			if (!in_query) {
				goto out;
			}
			/* Another parameter of the query can have a valid one */
			if (u != NULL) {
				u->field_set &= ~((1 << UF_USERINFO) | (1 << UF_HOST));
			}
			st = parse_skip_param;
			break;
		case parse_skip_param:
			if (t == '&') {
				st = parse_prefix_question;
			}
			p++;
			break;
		case parse_user:
			if (t == '@' && p - c > 0) {
				SET_U(u, UF_USERINFO);
				st = parse_at;
			}
			else if (t == '@' || !is_mailsafe(t) || p - c > max_email_user) {
				st = parse_bad_address;
				continue;
			}
			p++;
			break;
		case parse_at:
			c = p;
			st = parse_domain;
			break;
		case parse_domain:
			if (in_query && p - c == 0 &&
				(!is_domain(t) || rspamd_mailto_encoded_separator(p, last - p))) {
				st = parse_bad_address;
				continue;
			}
			else if (t == '?' || (t == '&' && in_query)) {
				/* The rest of the query follows */
				SET_U(u, UF_HOST);
				st = parse_suffix_question;
			}
			else if (t == ',' || t == ';' || t == '#' ||
					 ((parse_flags & RSPAMD_URL_PARSE_HREF) && rspamd_mailto_encoded_separator(p, last - p))) {
				/* Another recipient or a fragment, the first address is complete */
				if (p - c > 0) {
					SET_U(u, UF_HOST);
					ret = 0;
				}
				goto out;
			}
			else if ((!is_domain(t) && t != '.' && t != '_') || p - c > max_domain_length) {
				st = parse_bad_address;
				continue;
			}
			p++;
			break;
		case parse_suffix_question:
			c = p;
			st = parse_query;
			break;
		case parse_query:
			if (t == '#') {
				if (p - c != 0) {
					SET_U(u, UF_QUERY);
				}
				c = p + 1;
				ret = 0;

				goto out;
			}
			else if (!(parse_flags & RSPAMD_URL_PARSE_HREF) && is_url_end(t)) {
				ret = 0;
				goto out;
			}
			else if (is_lwsp(t)) {
				if (!(parse_flags & RSPAMD_URL_PARSE_CHECK)) {
					if (g_ascii_isspace(t)) {
						ret = 0;
					}
					goto out;
				}
				else {
					goto out;
				}
			}
			p++;
			break;
		}
	}

	if (st == parse_domain) {
		if (p - c != 0) {
			SET_U(u, UF_HOST);
			ret = 0;
		}
	}
	else if (st == parse_suffix_question && (parse_flags & RSPAMD_URL_PARSE_HREF)) {
		/* The query is empty, the address is complete; in a text it is a question mark */
		ret = 0;
	}
	else if (st == parse_query) {
		if (p - c > 0) {
			SET_U(u, UF_QUERY);
		}

		ret = 0;
	}

out:
	if (end != NULL) {
		*end = p;
	}

	if ((parse_flags & RSPAMD_URL_PARSE_CHECK)) {
		return 0;
	}

	return ret;
}

static int
rspamd_telephone_parse(struct http_parser_url *u,
					   const char *str, gsize len,
					   char const **end,
					   enum rspamd_url_parse_flags parse_flags,
					   unsigned int *flags)
{
	enum {
		parse_protocol,
		parse_semicolon,
		parse_slash,
		parse_slash_slash,
		parse_spaces,
		parse_plus,
		parse_phone_start,
		parse_phone,
	} st = parse_protocol;

	const char *p = str, *c = str, *last = str + len;
	char t;
	int ret = 1, i;
	UChar32 uc;

	if (u != NULL) {
		memset(u, 0, sizeof(*u));
	}

	while (p < last) {
		t = *p;

		if (p - str > max_email_user) {
			goto out;
		}

		switch (st) {
		case parse_protocol:
			if (t == ':') {
				st = parse_semicolon;
				SET_U(u, UF_SCHEMA);
			}
			p++;
			break;
		case parse_semicolon:
			if (t == '/' || t == '\\') {
				st = parse_slash;
				p++;
			}
			else {
				st = parse_slash_slash;
			}
			break;
		case parse_slash:
			if (t == '/' || t == '\\') {
				st = parse_slash_slash;
			}
			else {
				goto out;
			}
			p++;
			break;
		case parse_slash_slash:
			if (g_ascii_isspace(t)) {
				st = parse_spaces;
				p++;
			}
			else if (t == '+') {
				c = p;
				st = parse_plus;
			}
			else if (t == '/') {
				/* Skip multiple slashes */
				p++;
			}
			else {
				st = parse_phone_start;
				c = p;
			}
			break;
		case parse_spaces:
			if (t == '+') {
				c = p;
				st = parse_plus;
			}
			else if (!g_ascii_isspace(t)) {
				st = parse_phone_start;
				c = p;
			}
			else {
				p++;
			}
			break;
		case parse_plus:
			c = p;
			p++;
			st = parse_phone_start;
			break;
		case parse_phone_start:
			if (*p == '%' || *p == '(' || g_ascii_isdigit(*p)) {
				st = parse_phone;
				p++;
			}
			else {
				goto out;
			}
			break;
		case parse_phone:
			i = p - str;
			U8_NEXT(str, i, len, uc);
			p = str + i;

			if (u_isdigit(uc) || uc == '(' || uc == ')' || uc == '[' || uc == ']' || u_isspace(uc) || uc == '%') {
				/* p is already incremented by U8_NEXT! */
			}
			else if (uc <= 0 || is_url_end(uc)) {
				ret = 0;
				goto set;
			}
			break;
		}
	}

set:
	if (st == parse_phone) {
		if (p - c != 0) {
			SET_U(u, UF_HOST);
			ret = 0;
		}
	}

out:
	if (end != NULL) {
		*end = p;
	}

	if ((parse_flags & RSPAMD_URL_PARSE_CHECK)) {
		return 0;
	}

	return ret;
}

/* Forward declaration for Lua consultation */
static enum rspamd_url_lua_filter_result
rspamd_url_lua_consult(const char *url_str,
					   gsize len,
					   unsigned int flags,
					   lua_State *L);

/*
 * Tells whether `scheme` (without the colon) is one of the schemes whose
 * authority follows any number of slashes or backslashes in browsers
 */
static gboolean
rspamd_url_is_slashed_scheme(const char *scheme, gsize len)
{
	return (len == 3 && g_ascii_strncasecmp(scheme, "ftp", 3) == 0) ||
		   (len == 4 && g_ascii_strncasecmp(scheme, "http", 4) == 0) ||
		   (len == 5 && g_ascii_strncasecmp(scheme, "https", 5) == 0);
}

/*
 * Returns the length of the scheme of `http:/host`, `https:\host` and `ftp:/host`:
 * a special scheme with exactly one slash or backslash before the host. Returns
 * 0 for everything else.
 */
static gsize
rspamd_url_single_slash_scheme(const char *str, gsize len)
{
	const char *colon = memchr(str, ':', MIN(len, 6));

	if (colon == NULL || colon - str < 3 ||
		!rspamd_url_is_slashed_scheme(str, colon - str)) {
		return 0;
	}

	gsize sl = colon - str;

	if (len > sl + 2 && (colon[1] == '/' || colon[1] == '\\') &&
		colon[2] != '/' && colon[2] != '\\') {
		return sl;
	}

	return 0;
}

/*
 * Finds the last `@` of an authority, searching from `from` that is right after
 * a `@` of it. Browsers end the userinfo at that one, so an earlier `@` is a
 * part of the userinfo. The search stops where the authority ends: the lookahead
 * for the first `@` ends it at the same places. A text has more terminators
 * than a link, as the url there cannot go past a quote or a list separator.
 * Returns NULL if there is no `@` after `from`.
 */
static const char *
rspamd_url_find_last_at(const char *from, const char *last,
						enum rspamd_url_parse_flags parse_flags,
						struct rspamd_url_lookahead *la)
{
	const char *tp = from, *found = NULL;
	gboolean text = !(parse_flags & (RSPAMD_URL_PARSE_HREF | RSPAMD_URL_PARSE_UPSTREAM));

	/*
	 * [at_from, at_end) has been scanned and its last `@` is at_last: a search
	 * that starts inside of it ends at the same place with the same `@`, if
	 * that one is still after its start. Candidates of one token start at
	 * different places of it, so the start is not required to be the same
	 */
	if (la != NULL && la->at_from != NULL &&
		la->at_from <= from && from <= la->at_end &&
		(last <= la->at_end || la->at_end_is_stop) &&
		(la->at_last == NULL || la->at_last < last)) {
		return (la->at_last != NULL && la->at_last >= from) ? la->at_last : NULL;
	}

	while (tp < last) {
		unsigned char c = *tp;

		if (c == '@') {
			found = tp;
		}
		else if (c == '/' || c == '\\' || c == '#' || c == '?' ||
				 (c < 0x80 && !g_ascii_isgraph(c))) {
			break;
		}
		else if (text && (is_url_end(c) || is_url_start(c) || c == ',' || c == ';')) {
			break;
		}

		tp++;
	}

	if (la != NULL) {
		la->at_from = from;
		la->at_last = found;
		la->at_end = tp;
		la->at_end_is_stop = tp < last;
	}

	return found;
}

/*
 * Tells whether the `@` at `p` is followed by another `@` of the same
 * authority, i.e. whether it still belongs to the userinfo. The last `@` is
 * searched for once, when the first one is met.
 */
static gboolean
rspamd_url_userinfo_goes_on(const char *p, const char *last,
							enum rspamd_url_parse_flags parse_flags,
							struct rspamd_url_lookahead *la,
							const char **last_at, gboolean *known)
{
	if (!*known) {
		*last_at = rspamd_url_find_last_at(p + 1, last, parse_flags, la);
		*known = TRUE;
	}

	return *last_at != NULL && p < *last_at;
}

/*
 * Reads a port as strtoul does (0 if there is no number, G_MAXULONG if it is
 * too large), but the text is not NUL-terminated and it ends at `last`
 */
static gulong
rspamd_url_read_port(const char *p, const char *last)
{
	gulong port = 0;

	while (p < last && g_ascii_isspace(*p)) {
		p++;
	}

	for (; p < last && g_ascii_isdigit(*p); p++) {
		gulong digit = *p - '0';

		if (port > (G_MAXULONG - digit) / 10) {
			return G_MAXULONG;
		}

		port = port * 10 + digit;
	}

	return port;
}

/*
 * Returns the place where the user name of an authority ends, looking from `p`
 * inside of it: the first `:`, or its last `@` if there is none before that
 */
static const char *
rspamd_url_find_user_end(const char *p, const char *last_at,
						 struct rspamd_url_lookahead *la)
{
	if (la->user_from == NULL || la->user_at != last_at ||
		p < la->user_from || p > la->user_end) {
		const char *colon = memchr(p, ':', last_at - p);

		la->user_from = p;
		la->user_end = colon != NULL ? colon : last_at;
		la->user_at = last_at;
	}

	return la->user_end;
}

/*
 * Returns the place where a text ends the path of an url. A query and
 * a fragment end at the same characters
 */
static const char *
rspamd_url_find_path_end(const char *p, const char *last,
						 struct rspamd_url_lookahead *la)
{
	const char *tp = p;

	if (la->path_from != NULL && la->path_from <= p && p <= la->path_end) {
		if (la->path_end_is_stop || last <= la->path_end) {
			return MIN(la->path_end, last);
		}

		/* Nothing to find before path_end, go on from there */
		tp = la->path_end;
	}
	else {
		la->path_from = p;
	}

	while (tp < last && !is_url_end(*tp) && !is_lwsp(*tp)) {
		tp++;
	}

	la->path_end = tp;
	la->path_end_is_stop = tp < last;

	return tp;
}

/*
 * If `la` is given, then only the result and the end of the url are wanted, so
 * the parser does not look again at the bytes that `la` knows. The flags are
 * not complete then.
 */
static int
rspamd_web_parse(struct http_parser_url *u, const char *str, gsize len,
				 char const **end,
				 enum rspamd_url_parse_flags parse_flags,
				 unsigned int *flags,
				 void *lua_state,
				 struct rspamd_url_lookahead *la)
{
	const char *p = str, *c = str, *last = str + len, *slash = NULL,
			   *password_start = NULL, *user_start = NULL, *host_from = NULL;
	char t = 0;
	UChar32 uc;
	glong pt, invisible_len = 0;
	int ret = 1;
	gboolean user_seen = FALSE;
	gboolean user_oversized = FALSE;
	/* The last `@` of the authority, known once the first `@` has been met */
	const char *authority_last_at = NULL;
	gboolean authority_at_known = FALSE;
	enum {
		parse_protocol,
		parse_slash,
		parse_slash_slash,
		parse_semicolon,
		parse_user,
		parse_at,
		parse_multiple_at,
		parse_password_start,
		parse_password,
		parse_domain_start,
		parse_domain,
		parse_ipv6,
		parse_port_password,
		parse_port,
		parse_suffix_slash,
		parse_path,
		parse_query,
		parse_part
	} st = parse_protocol;

	if (u != NULL) {
		memset(u, 0, sizeof(*u));
	}

	while (p < last) {
		t = *p;

		switch (st) {
		case parse_protocol:
			if (t == ':') {
				st = parse_semicolon;
				SET_U(u, UF_SCHEMA);
			}
			else if (!g_ascii_isalnum(t) && t != '+' && t != '-') {
				if ((parse_flags & RSPAMD_URL_PARSE_CHECK) && p > c) {
					/* We might have some domain, but no protocol */
					st = parse_domain_start;
					p = c;
					slash = c;
					break;
				}
				else {
					goto out;
				}
			}
			p++;
			break;
		case parse_semicolon:
			if (t == '/' || t == '\\') {
				st = parse_slash;
				p++;
			}
			else {
				st = parse_slash_slash;
				*(flags) |= RSPAMD_URL_FLAG_MISSINGSLASHES;
			}
			if ((parse_flags & RSPAMD_URL_PARSE_UPSTREAM) && t != '/') {
				goto out;
			}
			break;
		case parse_slash:
			if ((parse_flags & RSPAMD_URL_PARSE_UPSTREAM) && t != '/') {
				goto out;
			}
			if (t == '/' || t == '\\') {
				st = parse_slash_slash;
			}
			else if (!(parse_flags & RSPAMD_URL_PARSE_UPSTREAM) &&
					 rspamd_url_is_slashed_scheme(str, (p - 2) - str)) {
				/*
				 * Browsers take `http:/host` and `http:\host` for
				 * `http://host`, but the other parsers do not
				 */
				*flags |= RSPAMD_URL_FLAG_OBSCURED;
				st = parse_slash_slash;
				break;
			}
			else {
				goto out;
			}
			p++;
			break;
		case parse_slash_slash:

			if (t != '/' && t != '\\') {
				c = p;
				slash = p;
				st = parse_domain_start;

				/*
				 * Unfortunately, due to brain damage of the RFC 3986 authors,
				 * we have to distinguish two possibilities here:
				 * authority = [ userinfo "@" ] host [ ":" port ]
				 * So if we have @ somewhere before hostname then we must process
				 * with the username state. Otherwise, we have to process via
				 * the hostname state. Unfortunately, there is no way to distinguish
				 * them aside of running NFA or two DFA or performing lookahead.
				 * Lookahead approach looks easier to implement.
				 */

				const char *tp = p;
				gboolean la_known = la != NULL && la->begin != NULL &&
									la->begin <= p && p <= la->end;

				if (la_known) {
					/* Nothing to find before la->end, go on from there */
					tp = MIN(la->end, last);
				}

				while (tp < last) {
					if (*tp == '@') {
						user_seen = TRUE;
						st = parse_user;
						break;
					}
					else if (*tp == '/' || *tp == '\\' || *tp == '#' || *tp == '?' ||
							 ((unsigned char) *tp < 0x80 && !g_ascii_isgraph(*tp))) {
						/*
						 * The authority ends at the first slash, and browsers take
						 * a backslash for a slash: the host of http://a.com\@b.com/
						 * is a.com and @b.com/ is the path. Only a parser that
						 * does not do so sees b.com, so such an url is obscured.
						 * The userinfo cannot have a space or a control character
						 * either, so an `@` after it belongs to some other text.
						 * Bytes above 0x7f are opaque to it and do not end it.
						 */
						if (*tp == '\\') {
							const char *bp = tp;
							gboolean obscured = FALSE;

							if (la != NULL && la->bs_at != NULL && la->bs_at <= tp &&
								tp < la->bs_end &&
								(last <= la->bs_end || la->bs_end_is_stop)) {
								/*
								 * Known: a scan that went through this backslash
								 * ends where this one would. An `@` at bs_end
								 * counts if it is in this input
								 */
								obscured = la->bs_obscured && la->bs_end < last;
							}
							else {
								while (++bp < last && g_ascii_isgraph(*bp) &&
									   *bp != '/' && *bp != '#' && *bp != '?') {
									if (*bp == '@') {
										obscured = TRUE;
										break;
									}
								}

								if (la != NULL) {
									la->bs_at = tp;
									la->bs_end = bp;
									la->bs_end_is_stop = bp < last;
									la->bs_obscured = obscured;
								}
							}

							if (obscured) {
								*flags |= RSPAMD_URL_FLAG_OBSCURED;
							}
						}

						st = parse_domain_start;
						break;
					}

					tp++;
				}

				if (la != NULL && !(la_known && last <= la->end)) {
					/* A shorter input than the known range tells nothing new */
					if (!la_known) {
						la->begin = p;
					}

					la->end = tp;
					la->end_is_stop = tp < last;
				}

				if (st == parse_domain_start && *p == '[') {
					st = parse_ipv6;
					p++;
					c = p;
				}
			}
			else {
				/* Skip multiple slashes */
				if (parse_flags & RSPAMD_URL_PARSE_UPSTREAM) {
					goto out;
				}
				p++;
			}
			break;
		case parse_ipv6:
			if (t == ']') {
				if (p - c == 0) {
					goto out;
				}
				SET_U(u, UF_HOST);
				p++;

				if (p == last) {
					/* The host ends the input, e.g. http://[::1] */
					break;
				}

				if (*p == ':') {
					st = parse_port;
					c = p + 1;
				}
				else if (*p == '/' || *p == '\\') {
					st = parse_path;
					c = p + 1;
				}
				else if (*p == '?') {
					st = parse_query;
					c = p + 1;
				}
				else if (*p == '#') {
					st = parse_part;
					c = p + 1;
				}
				else {
					goto out;
				}
			}
			else if (!g_ascii_isxdigit(t) && t != ':' && t != '.') {
				goto out;
			}
			p++;
			break;
		case parse_user:
			if (t == ':') {
				if (p - c == 0) {
					goto out;
				}

				/* Final consultation with the complete user field */
				if (user_oversized &&
					rspamd_url_lua_consult(c, p - c, *flags,
										   (lua_State *) lua_state) ==
						RSPAMD_URL_LUA_FILTER_REJECT) {
					goto out;
				}

				user_start = c;
				st = parse_password_start;
			}
			else if (t == '@' && p - c > 0 &&
					 rspamd_url_userinfo_goes_on(p, last, parse_flags, la,
												 &authority_last_at,
												 &authority_at_known)) {
				/* Not the last `@` of the authority: it is a part of the userinfo */
				*flags |= RSPAMD_URL_FLAG_OBSCURED;

				if (la != NULL) {
					p = rspamd_url_find_user_end(p, authority_last_at, la);
					break;
				}
			}
			else if (t == '@') {
				/* No password */
				if (p - c == 0) {
					/* We have multiple at in fact */
					st = parse_multiple_at;
					user_seen = TRUE;
					*flags |= RSPAMD_URL_FLAG_OBSCURED;

					continue;
				}

				/* Final consultation with the complete user field */
				if (user_oversized &&
					rspamd_url_lua_consult(c, p - c, *flags,
										   (lua_State *) lua_state) ==
						RSPAMD_URL_LUA_FILTER_REJECT) {
					goto out;
				}

				SET_U(u, UF_USERINFO);
				*flags |= RSPAMD_URL_FLAG_HAS_USER;
				st = parse_at;
			}
			else if ((unsigned char) t < 0x80 && !g_ascii_isgraph(t)) {
				goto out;
			}
			else if (!(parse_flags & RSPAMD_URL_PARSE_UPSTREAM) &&
					 !user_oversized && p - c > max_email_user) {
				/*
				 * Oversized user field is itself an obfuscation signal
				 * (e.g. https://legit.com<lots-of-spaces>@evil.com/...),
				 * so mark obscured regardless of what the Lua filter says.
				 *
				 * Consult Lua merely twice: here, when the limit is first
				 * exceeded, and once again when the user field ends. Doing it
				 * for every byte past the limit means re-scanning the whole
				 * prefix each time, which is quadratic in the length of the
				 * user field and costs thousands of C -> Lua transitions for a
				 * rather small input.
				 */
				user_oversized = TRUE;
				*flags |= RSPAMD_URL_FLAG_OBSCURED | RSPAMD_URL_FLAG_HAS_USER;

				/* Consult Lua filter (fixes #5731) */
				enum rspamd_url_lua_filter_result lua_decision =
					rspamd_url_lua_consult(c, p - c, *flags, (lua_State *) lua_state);

				if (lua_decision == RSPAMD_URL_LUA_FILTER_REJECT) {
					/* REJECT: Lua says this is garbage, abort parsing */
					goto out;
				}
				/* ACCEPT or SUSPICIOUS: continue parsing */
			}

			p++;
			break;
		case parse_multiple_at:
			if (t != '@') {
				if (p - c == 0) {
					goto out;
				}

				/* Multiple @ signs detected - consult Lua */
				enum rspamd_url_lua_filter_result lua_decision =
					rspamd_url_lua_consult(c, p - c, *flags, (lua_State *) lua_state);

				if (lua_decision == RSPAMD_URL_LUA_FILTER_REJECT) {
					/* REJECT: Too suspicious, abort */
					goto out;
				}
				/* ACCEPT or SUSPICIOUS: Continue but mark as obscured */

				authority_last_at = rspamd_url_find_last_at(p, last, parse_flags, la);
				authority_at_known = TRUE;

				if (authority_last_at != NULL) {
					/* The userinfo goes on up to the last `@` */
					st = parse_user;
					break;
				}

				/* Off by one */
				p--;
				SET_U(u, UF_USERINFO);
				p++;
				*flags |= RSPAMD_URL_FLAG_HAS_USER;
				st = parse_at;
			}
			else {
				p++;
			}
			break;
		case parse_password_start:
			if (t == '@' &&
				rspamd_url_userinfo_goes_on(p, last, parse_flags, la,
											&authority_last_at, &authority_at_known)) {
				/* The `@` is a part of the password */
				*flags |= RSPAMD_URL_FLAG_OBSCURED;
				c = p;
				password_start = p;
				st = parse_password;
			}
			else if (t == '@') {
				/* Empty password */
				SET_U(u, UF_USERINFO);
				if (u != NULL && u->field_data[UF_USERINFO].len > 0) {
					/* Eat semicolon */
					u->field_data[UF_USERINFO].len--;
				}
				*flags |= RSPAMD_URL_FLAG_HAS_USER;
				st = parse_at;
			}
			else {
				c = p;
				password_start = p;
				st = parse_password;
			}
			p++;
			break;
		case parse_password:
			if (t == '@' &&
				rspamd_url_userinfo_goes_on(p, last, parse_flags, la,
											&authority_last_at, &authority_at_known)) {
				/* Not the last `@` of the authority */
				*flags |= RSPAMD_URL_FLAG_OBSCURED;
			}
			else if (t == '@') {
				/* XXX: password is not stored */
				if (u != NULL) {
					if (u->field_data[UF_USERINFO].len == 0 && password_start && user_start && password_start > user_start + 1) {
						*flags |= RSPAMD_URL_FLAG_HAS_USER;
						u->field_set |= 1u << (UF_USERINFO);
						u->field_data[UF_USERINFO].len =
							password_start - user_start - 1;
						u->field_data[UF_USERINFO].off =
							user_start - str;
					}
				}
				st = parse_at;
			}
			else if ((unsigned char) t < 0x80 && !g_ascii_isgraph(t)) {
				goto out;
			}
			else if (p - c > max_domain_length) {
				goto out;
			}
			p++;
			break;
		case parse_at:
			c = p;

			if (la != NULL && host_from == NULL) {
				if (la->host_from == p && la->host_last == last) {
					/* This host and all that follows it have been read */
					p = la->host_end;
					ret = la->host_ret;
					goto out;
				}

				host_from = p;
			}

			if (t == '@') {
				*flags |= RSPAMD_URL_FLAG_OBSCURED;
				p++;
			}
			else if (t == '[') {
				st = parse_ipv6;
				p++;
				c = p;
			}
			else {
				st = parse_domain_start;
			}
			break;
		case parse_domain_start:
			if (is_domain_start(t)) {
				st = parse_domain;
				invisible_len = 0;
			}
			else {
				goto out;
			}
			break;
		case parse_domain:
			if (p - c - invisible_len > max_domain_length ||
				p - c > max_domain_bytes) {
				/* Too large domain */
				goto out;
			}
			if (t == '/' || t == '\\' || t == ':' || t == '?' || t == '#') {
				if (p - c == 0) {
					goto out;
				}
				if (t == '/' || t == '\\') {
					SET_U(u, UF_HOST);
					st = parse_suffix_slash;
				}
				else if (t == '?') {
					SET_U(u, UF_HOST);
					st = parse_query;
					c = p + 1;
				}
				else if (t == '#') {
					SET_U(u, UF_HOST);
					st = parse_part;
					c = p + 1;
				}
				else if (t == ':' && !user_seen) {
					/*
					 * Here we can have both port and password, hence we need
					 * to apply some heuristic here
					 */
					st = parse_port_password;
				}
				else {
					/*
					 * We can go only for parsing port here
					 */
					SET_U(u, UF_HOST);
					st = parse_port;
					c = p + 1;
				}
				p++;
			}
			else {
				if (is_url_end(t) || is_url_start(t)) {
					goto set;
				}
				else if (*p == '@' && !user_seen) {
					/* We need to fallback and test user */
					p = slash;
					user_seen = TRUE;
					st = parse_user;
				}
				else if (*p != '.' && *p != '-' && *p != '_' && *p != '%') {
					if (*p & 0x80) {
						unsigned int i = 0;

						U8_NEXT(((const unsigned char *) p), i, last - p, uc);

						if (uc < 0) {
							/* Bad utf8 */
							goto out;
						}

						if (!u_isalnum(uc)) {
							/* Bad symbol */
							if (is_invisible_host_char(uc)) {
								/*
								 * Skip the whole run of invisible characters, the url
								 * is flagged when they are stripped from the host
								 */
								const char *run_end = p + i;

								while (run_end < last && run_end - c <= max_domain_bytes) {
									unsigned int ni = 0;
									UChar32 nc;

									U8_NEXT(((const unsigned char *) run_end), ni, last - run_end, nc);

									if (nc < 0 || !is_invisible_host_char(nc)) {
										break;
									}

									run_end += ni;
								}

								if (run_end - c > max_domain_bytes) {
									/* Too large domain */
									p = run_end;
									goto out;
								}

								if ((parse_flags & RSPAMD_URL_PARSE_CHECK) &&
									!is_host_continuation(run_end, last)) {
									/* Invisible characters after the url */
									goto set;
								}

								invisible_len += run_end - p;
								i = run_end - p;
							}
							else {
								if (!u_isgraph(uc)) {
									if (!(parse_flags & RSPAMD_URL_PARSE_CHECK)) {
										goto out;
									}
									else {
										goto set;
									}
								}
							}
						}
						else {
							(*flags) |= RSPAMD_URL_FLAG_IDN;
						}

						p = p + i;
					}
					else if (is_urlsafe(*p)) {
						p++;
					}
					else {
						if (parse_flags & RSPAMD_URL_PARSE_HREF) {
							/* We have to use all shit we are given here */
							p++;
							(*flags) |= RSPAMD_URL_FLAG_OBSCURED;
						}
						else {
							if (!(parse_flags & RSPAMD_URL_PARSE_CHECK)) {
								goto out;
							}
							else {
								goto set;
							}
						}
					}
				}
				else {
					p++;
				}
			}
			break;
		case parse_port_password:
			if (g_ascii_isdigit(t)) {
				const char *tmp = p;

				while (tmp < last) {
					if (!g_ascii_isdigit(*tmp)) {
						if (*tmp == '/' || *tmp == '\\' || *tmp == '#' || *tmp == '?' ||
							is_url_end(*tmp) || g_ascii_isspace(*tmp)) {
							/* Port + something */
							st = parse_port;
							c = slash;
							p--;
							SET_U(u, UF_HOST);
							p++;
							c = p;
							break;
						}
						else {
							/* Not a port, bad character at the end */
							break;
						}
					}
					tmp++;
				}

				if (tmp == last) {
					/* Host + port only */
					st = parse_port;
					c = slash;
					p--;
					SET_U(u, UF_HOST);
					p++;
					c = p;
				}

				if (st != parse_port) {
					/* Fallback to user:password */
					p = slash;
					c = slash;
					user_seen = TRUE;
					st = parse_user;
				}
			}
			else {
				/* Rewind back */
				p = slash;
				c = slash;
				user_seen = TRUE;
				st = parse_user;
			}
			break;
		case parse_port:
			if (t == '/' || t == '\\') {
				pt = rspamd_url_read_port(c, last);
				if (pt == 0 || pt > 65535) {
					goto out;
				}
				if (u != NULL) {
					u->port = pt;
					*flags |= RSPAMD_URL_FLAG_HAS_PORT;
				}
				st = parse_suffix_slash;
			}
			else if (t == '?') {
				pt = rspamd_url_read_port(c, last);
				if (pt == 0 || pt > 65535) {
					goto out;
				}
				if (u != NULL) {
					u->port = pt;
					*flags |= RSPAMD_URL_FLAG_HAS_PORT;
				}

				c = p + 1;
				st = parse_query;
			}
			else if (t == '#') {
				pt = rspamd_url_read_port(c, last);
				if (pt == 0 || pt > 65535) {
					goto out;
				}
				if (u != NULL) {
					u->port = pt;
					*flags |= RSPAMD_URL_FLAG_HAS_PORT;
				}

				c = p + 1;
				st = parse_part;
			}
			else if (is_url_end(t)) {
				goto set;
			}
			else if (!g_ascii_isdigit(t)) {
				if (!(parse_flags & RSPAMD_URL_PARSE_CHECK) ||
					!g_ascii_isspace(t)) {
					goto out;
				}
				else {
					goto set;
				}
			}
			p++;
			break;
		case parse_suffix_slash:
			if (t != '/' && t != '\\') {
				c = p;
				st = parse_path;
			}
			else {
				/* Skip extra slashes */
				p++;
			}
			break;
		case parse_path:
			if (la != NULL) {
				p = rspamd_url_find_path_end(p, last, la);
				goto set;
			}

			if (t == '?') {
				if (p - c != 0) {
					SET_U(u, UF_PATH);
				}
				c = p + 1;
				st = parse_query;
			}
			else if (t == '#') {
				/* No query, just fragment */
				if (p - c != 0) {
					SET_U(u, UF_PATH);
				}
				c = p + 1;
				st = parse_part;
			}
			else if (!(parse_flags & (RSPAMD_URL_PARSE_HREF | RSPAMD_URL_PARSE_UPSTREAM)) && is_url_end(t)) {
				goto set;
			}
			else if (is_lwsp(t)) {
				if (!(parse_flags & RSPAMD_URL_PARSE_CHECK)) {
					if (g_ascii_isspace(t)) {
						goto set;
					}
					goto out;
				}
				else {
					goto set;
				}
			}
			p++;
			break;
		case parse_query:
			if (la != NULL) {
				p = rspamd_url_find_path_end(p, last, la);
				goto set;
			}

			if (t == '#') {
				if (p - c != 0) {
					SET_U(u, UF_QUERY);
				}
				c = p + 1;
				st = parse_part;
			}
			else if (!(parse_flags & (RSPAMD_URL_PARSE_HREF | RSPAMD_URL_PARSE_UPSTREAM)) && is_url_end(t)) {
				goto set;
			}
			else if (is_lwsp(t)) {
				if (!(parse_flags & RSPAMD_URL_PARSE_CHECK)) {
					if (g_ascii_isspace(t)) {
						goto set;
					}
					goto out;
				}
				else {
					goto set;
				}
			}
			p++;
			break;
		case parse_part:
			if (la != NULL) {
				p = rspamd_url_find_path_end(p, last, la);
				goto set;
			}

			if (!(parse_flags & (RSPAMD_URL_PARSE_HREF | RSPAMD_URL_PARSE_UPSTREAM)) && is_url_end(t)) {
				goto set;
			}
			else if (is_lwsp(t)) {
				if (!(parse_flags & RSPAMD_URL_PARSE_CHECK)) {
					if (g_ascii_isspace(t)) {
						goto set;
					}
					goto out;
				}
				else {
					goto set;
				}
			}
			p++;
			break;
		}
	}

set:
	/* Parse remaining */
	switch (st) {
	case parse_domain:
		if (p - c == 0 || !is_domain(*(p - 1)) || !is_domain(*c)) {
			goto out;
		}
		SET_U(u, UF_HOST);
		ret = 0;

		break;
	case parse_port:
		pt = rspamd_url_read_port(c, last);
		if (pt == 0 || pt > 65535) {
			goto out;
		}
		if (u != NULL) {
			u->port = pt;
		}

		ret = 0;
		break;
	case parse_suffix_slash:
		/* Url ends with '/' */
		ret = 0;
		break;
	case parse_path:
		if (p - c > 0) {
			SET_U(u, UF_PATH);
		}
		ret = 0;
		break;
	case parse_query:
		if (p - c > 0) {
			SET_U(u, UF_QUERY);
		}
		ret = 0;
		break;
	case parse_part:
		if (p - c > 0) {
			SET_U(u, UF_FRAGMENT);
		}
		ret = 0;
		break;
	case parse_ipv6:
		if (t != ']') {
			ret = 1;
		}
		else {
			/* e.g. http://[::] */
			ret = 0;
		}
		break;
	default:
		/* Error state */
		ret = 1;
		break;
	}
out:
	if (host_from != NULL) {
		la->host_from = host_from;
		la->host_last = last;
		la->host_end = p;
		la->host_ret = ret;
	}

	if (end != NULL) {
		*end = p;
	}

	return ret;
}

#undef SET_U

static void
rspamd_url_regen_from_inet_addr(struct rspamd_url *uri, const void *addr, int af,
								rspamd_mempool_t *pool)
{
	char *strbuf, *p;
	const char *start_offset, *after_host, *url_end;
	gsize slen = uri->urllen - uri->hostlen;
	goffset r = 0;
	gboolean has_slash = FALSE;

	if (af == AF_INET) {
		slen += INET_ADDRSTRLEN;
	}
	else {
		/* And the brackets */
		slen += INET6_ADDRSTRLEN + 2;
	}

	if (uri->flags & RSPAMD_URL_FLAG_HAS_PORT) {
		slen += sizeof("65535") - 1;
	}

	/*
	 * Learn what follows the authority before the host is replaced: the
	 * closing bracket, the port and the slash of an empty path
	 */
	url_end = uri->string + uri->urllen;
	after_host = rspamd_url_host_unsafe(uri) + uri->hostlen;

	if (after_host < url_end && *after_host == ']') {
		after_host++;
	}
	if (after_host < url_end && *after_host == ':') {
		after_host++;

		while (after_host < url_end && g_ascii_isdigit(*after_host)) {
			after_host++;
		}
	}
	if (after_host < url_end && (*after_host == '/' || *after_host == '\\')) {
		has_slash = TRUE;
	}

	/* Allocate new string to build it from IP */
	strbuf = rspamd_mempool_alloc(pool, slen + 1);
	r += rspamd_snprintf(strbuf + r, slen - r, "%*s",
						 (int) (uri->hostshift),
						 uri->string);

	if (af == AF_INET6 && (r == 0 || strbuf[r - 1] != '[')) {
		/* An address in an url is always in the brackets */
		strbuf[r++] = '[';
	}

	uri->hostshift = r;
	uri->tldshift = r;
	start_offset = strbuf + r;
	inet_ntop(af, addr, strbuf + r, slen - r + 1);
	uri->hostlen = strlen(start_offset);
	r += uri->hostlen;
	uri->tldlen = uri->hostlen;
	uri->flags |= RSPAMD_URL_FLAG_NUMERIC;

	if (af == AF_INET6) {
		strbuf[r++] = ']';
	}

	/* Reconstruct URL */
	if (uri->flags & RSPAMD_URL_FLAG_HAS_PORT && uri->ext) {
		p = strbuf + r;
		start_offset = p + 1;
		r += rspamd_snprintf(strbuf + r, slen - r, ":%ud",
							 (unsigned int) uri->ext->port);
	}
	if (uri->datalen > 0) {
		p = strbuf + r;
		start_offset = p + 1;
		r += rspamd_snprintf(strbuf + r, slen - r, "/%*s",
							 (int) uri->datalen,
							 rspamd_url_data_unsafe(uri));
		uri->datashift = start_offset - strbuf;
	}
	else if (has_slash) {
		r += rspamd_snprintf(strbuf + r, slen - r, "/");
	}

	if (uri->querylen > 0) {
		p = strbuf + r;
		start_offset = p + 1;
		r += rspamd_snprintf(strbuf + r, slen - r, "?%*s",
							 (int) uri->querylen,
							 rspamd_url_query_unsafe(uri));
		uri->queryshift = start_offset - strbuf;
	}
	if (uri->fragmentlen > 0) {
		p = strbuf + r;
		start_offset = p + 1;
		r += rspamd_snprintf(strbuf + r, slen - r, "#%*s",
							 (int) uri->fragmentlen,
							 rspamd_url_fragment_unsafe(uri));
		uri->fragmentshift = start_offset - strbuf;
	}

	uri->string = strbuf;
	uri->urllen = r;
}

/*
 * Reads a host as an IPv4 address the way a browser does (the IPv4 parser
 * of the URL standard): one to four numbers, each of them decimal, octal
 * with a leading zero or hexadecimal with `0x`; the last number fills all
 * the remaining bytes of the address. Unlike a browser, a number with a
 * leading zero and the digits 8 or 9 is read as decimal and not refused.
 * A number of any length is accepted, as leading zeroes are free.
 */
static gboolean
rspamd_url_parse_ip4_number(const char *p, const char *end, struct in_addr *in4)
{
	uint64_t parts[4];
	unsigned int nparts = 0;

	while (p < end) {
		const char *dot = memchr(p, '.', end - p), *c = p;
		const char *part_end = dot ? dot : end;
		unsigned int base = 10;
		uint64_t v = 0;

		if (nparts == G_N_ELEMENTS(parts) || part_end == p) {
			return FALSE;
		}

		if (part_end - c >= 2 && c[0] == '0' && (c[1] == 'x' || c[1] == 'X')) {
			base = 16;
			c += 2;
		}
		else if (part_end - c >= 2 && c[0] == '0') {
			base = 8;

			for (const char *t = c; t < part_end; t++) {
				if (*t == '8' || *t == '9') {
					base = 10;
					break;
				}
			}
		}

		for (; c < part_end; c++) {
			unsigned int d;

			if (g_ascii_isdigit(*c)) {
				d = *c - '0';
			}
			else if (base == 16 && g_ascii_isxdigit(*c)) {
				d = g_ascii_tolower(*c) - 'a' + 10;
			}
			else {
				return FALSE;
			}

			v = v * base + d;

			if (v > G_MAXUINT32) {
				/* No number of an address is that large */
				return FALSE;
			}
		}

		parts[nparts++] = v;
		p = dot ? dot + 1 : end;

		if (dot && p == end) {
			/* Ends with an empty number */
			return FALSE;
		}
	}

	if (nparts == 0) {
		return FALSE;
	}

	uint32_t addr = 0;

	for (unsigned int i = 0; i + 1 < nparts; i++) {
		if (parts[i] > 255) {
			return FALSE;
		}

		addr |= (uint32_t) parts[i] << (8 * (3 - i));
	}

	if (parts[nparts - 1] >= (1ULL << (8 * (5 - nparts)))) {
		return FALSE;
	}

	addr |= (uint32_t) parts[nparts - 1];
	in4->s_addr = htonl(addr);

	return TRUE;
}

static gboolean
rspamd_url_maybe_regenerate_from_ip(struct rspamd_url *uri, rspamd_mempool_t *pool)
{
	const char *p, *end;
	struct in_addr in4;
	struct in6_addr in6;
	gboolean ret = FALSE;

	if (uri->hostlen == 0) {
		return FALSE;
	}

	p = rspamd_url_host_unsafe(uri);
	end = p + uri->hostlen;

	if (*p == '[' && *(end - 1) == ']') {
		p++;
		end--;
	}

	/* Bound check must come first: an all-dots host walks end down to p */
	while (end > p && *(end - 1) == '.') {
		end--;
	}

	if (end - p == 0) {
		return FALSE;
	}

	if (rspamd_url_parse_ip4_number(p, end, &in4)) {
		char canon[INET_ADDRSTRLEN];

		inet_ntop(AF_INET, &in4, canon, sizeof(canon));

		if (strlen(canon) != (gsize) (end - p) || memcmp(canon, p, end - p) != 0) {
			/* Not what the address looks like: octal, hex, short or padded */
			uri->flags |= RSPAMD_URL_FLAG_OBSCURED;
		}

		rspamd_url_regen_from_inet_addr(uri, &in4, AF_INET, pool);
		ret = TRUE;
	}
	else if (end - p <= INET6_ADDRSTRLEN &&
			 rspamd_parse_inet_address_ip6(p, end - p, &in6)) {
		rspamd_url_regen_from_inet_addr(uri, &in6, AF_INET6, pool);
		ret = TRUE;
	}

	return ret;
}

static void
rspamd_url_shift(struct rspamd_url *uri, gsize nlen,
				 enum http_parser_url_fields field)
{
	unsigned int old_shift, shift = 0;
	int remain;

	/* Shift remaining data */
	switch (field) {
	case UF_SCHEMA:
		if (nlen >= uri->protocollen) {
			return;
		}
		else {
			shift = uri->protocollen - nlen;
		}

		old_shift = uri->protocollen;
		uri->protocollen -= shift;
		remain = uri->urllen - uri->protocollen;
		g_assert(remain >= 0);
		memmove(uri->string + uri->protocollen, uri->string + old_shift,
				remain);
		uri->urllen -= shift;
		uri->flags |= RSPAMD_URL_FLAG_SCHEMAENCODED;
		break;
	case UF_HOST:
		if (nlen >= uri->hostlen) {
			return;
		}
		else {
			shift = uri->hostlen - nlen;
		}

		old_shift = uri->hostlen;
		uri->hostlen -= shift;
		remain = (uri->urllen - (uri->hostshift)) - old_shift;
		g_assert(remain >= 0);
		memmove(rspamd_url_host_unsafe(uri) + uri->hostlen,
				rspamd_url_host_unsafe(uri) + old_shift,
				remain);
		uri->urllen -= shift;
		uri->flags |= RSPAMD_URL_FLAG_HOSTENCODED;
		break;
	case UF_PATH:
		if (nlen >= uri->datalen) {
			return;
		}
		else {
			shift = uri->datalen - nlen;
		}

		old_shift = uri->datalen;
		uri->datalen -= shift;
		remain = (uri->urllen - (uri->datashift)) - old_shift;
		g_assert(remain >= 0);
		memmove(rspamd_url_data_unsafe(uri) + uri->datalen,
				rspamd_url_data_unsafe(uri) + old_shift,
				remain);
		uri->urllen -= shift;
		uri->flags |= RSPAMD_URL_FLAG_PATHENCODED;
		break;
	case UF_QUERY:
		if (nlen >= uri->querylen) {
			return;
		}
		else {
			shift = uri->querylen - nlen;
		}

		old_shift = uri->querylen;
		uri->querylen -= shift;
		remain = (uri->urllen - (uri->queryshift)) - old_shift;
		g_assert(remain >= 0);
		memmove(rspamd_url_query_unsafe(uri) + uri->querylen,
				rspamd_url_query_unsafe(uri) + old_shift,
				remain);
		uri->urllen -= shift;
		uri->flags |= RSPAMD_URL_FLAG_QUERYENCODED;
		break;
	case UF_FRAGMENT:
		if (nlen >= uri->fragmentlen) {
			return;
		}
		else {
			shift = uri->fragmentlen - nlen;
		}

		uri->fragmentlen -= shift;
		uri->urllen -= shift;
		break;
	default:
		break;
	}

	/* Now adjust lengths and offsets */
	switch (field) {
	case UF_SCHEMA:
		if (uri->userlen > 0) {
			uri->usershift -= shift;
		}
		if (uri->hostlen > 0) {
			uri->hostshift -= shift;
		}
		/* Go forward */
		/* FALLTHRU */
	case UF_HOST:
		if (uri->datalen > 0) {
			uri->datashift -= shift;
		}
		/* Go forward */
		/* FALLTHRU */
	case UF_PATH:
		if (uri->querylen > 0) {
			uri->queryshift -= shift;
		}
		/* Go forward */
		/* FALLTHRU */
	case UF_QUERY:
		if (uri->fragmentlen > 0) {
			uri->fragmentshift -= shift;
		}
		/* Go forward */
		/* FALLTHRU */
	case UF_FRAGMENT:
	default:
		break;
	}
}

static void
rspamd_telephone_normalise_inplace(struct rspamd_url *uri)
{
	char *t, *h, *end;
	int i = 0, w, orig_len;
	UChar32 uc;

	t = rspamd_url_host_unsafe(uri);
	h = t;
	end = t + uri->hostlen;
	orig_len = uri->hostlen;

	if (*h == '+') {
		h++;
		t++;
	}

	while (h < end) {
		i = 0;
		U8_NEXT(h, i, end - h, uc);

		if (u_isdigit(uc)) {
			w = 0;
			U8_APPEND_UNSAFE(t, w, uc);
			t += w;
		}

		h += i;
	}

	uri->hostlen = t - rspamd_url_host_unsafe(uri);
	uri->urllen -= (orig_len - uri->hostlen);
}

static inline bool
is_idna_label_dot(UChar ch)
{
	switch (ch) {
	case 0x3002:
	case 0xFF0E:
	case 0xFF61:
		return true;
	default:
		return false;
	}
}

/*
 * All credits for this investigation should go to
 * Dr. Hajime Shimada and Mr. Shirakura as they have revealed this case in their
 * research.
 */

/*
 * This function replaces unsafe IDNA dots in host labels. Unfortunately,
 * IDNA extends dot definition from '.' to multiple other characters that
 * should be treated equally.
 * This function replaces such dots and returns `true` if these dots are found.
 * In this case, it should be treated as obfuscation attempt.
 */
static bool
rspamd_url_remove_dots(struct rspamd_url *uri)
{
	const char *hstart = rspamd_url_host_unsafe(uri);
	char *t;
	UChar32 uc;
	int i = 0, hlen;
	bool ret = false;

	if (uri->hostlen == 0) {
		return false;
	}

	hlen = uri->hostlen;
	t = rspamd_url_host_unsafe(uri);

	while (i < hlen) {
		int prev_i = i;
		U8_NEXT(hstart, i, hlen, uc);

		if (is_idna_label_dot(uc)) {
			*t++ = '.';
			ret = true;
		}
		else {
			if (ret) {
				/* We have to shift the remaining stuff */
				while (prev_i < i) {
					*t++ = *(hstart + prev_i);
					prev_i++;
				}
			}
			else {
				t += (i - prev_i);
			}
		}
	}

	if (ret) {
		rspamd_url_shift(uri, t - hstart, UF_HOST);
	}

	return ret;
}

/**
 * Consult Lua filter when C parser encounters suspicious/ambiguous URL patterns
 * This is called DURING parsing when C is unsure how to proceed
 * @param url_str URL string fragment being examined
 * @param len Length of the fragment
 * @param flags Current URL parsing flags
 * @param L Lua state (may be NULL)
 * @return enum rspamd_url_lua_filter_result
 */
static enum rspamd_url_lua_filter_result
rspamd_url_lua_consult(const char *url_str,
					   gsize len,
					   unsigned int flags,
					   lua_State *L)
{
	enum rspamd_url_lua_filter_result result = RSPAMD_URL_LUA_FILTER_ACCEPT;
	int err_idx, ret;

	if (!L) {
		return RSPAMD_URL_LUA_FILTER_ACCEPT; /* No Lua available, accept */
	}

	lua_pushcfunction(L, &rspamd_lua_traceback);
	err_idx = lua_gettop(L);

	/* Try to load lua_url_filter.filter_url_string function */
	if (!rspamd_lua_require_function(L, "lua_url_filter", "filter_url_string")) {
		lua_pop(L, 1);                       /* Remove error handler */
		return RSPAMD_URL_LUA_FILTER_ACCEPT; /* Filter not available, accept */
	}

	/* Push arguments: url_text (as rspamd_text), flags */
	struct rspamd_lua_text *t;
	t = lua_newuserdata(L, sizeof(*t));
	rspamd_lua_setclass(L, rspamd_text_classname, -1);
	t->start = url_str;
	t->len = len;
	t->flags = 0; /* Read-only, don't own memory */

	lua_pushinteger(L, flags);

	/* Call filter_url_string(url_text, flags) */
	if ((ret = lua_pcall(L, 2, 1, err_idx)) != 0) {
		msg_err("cannot call lua_url_filter.filter_url_string: %s",
				lua_isstring(L, -1) ? lua_tostring(L, -1) : "unknown error");
		lua_pop(L, 2);                       /* Error + error handler */
		return RSPAMD_URL_LUA_FILTER_ACCEPT; /* On error, accept */
	}

	/* Get result */
	if (lua_isnumber(L, -1)) {
		int lua_result = lua_tointeger(L, -1);
		/* Validate and convert to enum */
		if (lua_result >= RSPAMD_URL_LUA_FILTER_ACCEPT &&
			lua_result <= RSPAMD_URL_LUA_FILTER_REJECT) {
			result = (enum rspamd_url_lua_filter_result) lua_result;
		}
		/* else: keep default ACCEPT for invalid values */
	}

	lua_pop(L, 2); /* Result + error handler */

	return result;
}

/*
 * Replaces a host, path, query or fragment of the url with new data of any
 * length. The url string is rebuilt if its size changes and the offsets of
 * the parts that follow are moved. Returns FALSE if the result would not fit
 * into the 16 bit lengths and offsets of the url, the url is left untouched
 * then.
 */
static gboolean
rspamd_url_replace_field(rspamd_mempool_t *pool, struct rspamd_url *uri,
						 enum http_parser_url_fields field,
						 const char *data, gsize nlen)
{
	uint16_t *shift, *len;

	switch (field) {
	case UF_HOST:
		shift = &uri->hostshift;
		len = &uri->hostlen;
		break;
	case UF_PATH:
		shift = &uri->datashift;
		len = &uri->datalen;
		break;
	case UF_QUERY:
		shift = &uri->queryshift;
		len = &uri->querylen;
		break;
	case UF_FRAGMENT:
		shift = &uri->fragmentshift;
		len = &uri->fragmentlen;
		break;
	default:
		return FALSE;
	}

	gsize off = *shift, olen = *len;
	gsize new_urllen = (gsize) uri->urllen - olen + nlen;

	if (nlen >= G_MAXUINT16 || new_urllen >= G_MAXUINT16) {
		return FALSE;
	}

	if (nlen != olen) {
		char *nstr = rspamd_mempool_alloc(pool, new_urllen + 1);
		gsize delta_plus = nlen, delta_minus = olen;

		memcpy(nstr, uri->string, off);
		memcpy(nstr + off, data, nlen);
		memcpy(nstr + off + nlen, uri->string + off + olen,
			   uri->urllen - off - olen);
		nstr[new_urllen] = '\0';
		uri->string = nstr;

		/* The parts that follow the field move with its tail */
#define SHIFT_PART(shiftf, lenf)                              \
	if (uri->lenf > 0 && uri->shiftf > off) {                 \
		uri->shiftf = uri->shiftf + delta_plus - delta_minus; \
	}
		SHIFT_PART(usershift, userlen)
		SHIFT_PART(hostshift, hostlen)
		SHIFT_PART(datashift, datalen)
		SHIFT_PART(queryshift, querylen)
		SHIFT_PART(fragmentshift, fragmentlen)
		SHIFT_PART(tldshift, tldlen)
#undef SHIFT_PART

		*len = nlen;
		uri->urllen = new_urllen;

		if (nlen < olen) {
			switch (field) {
			case UF_HOST:
				uri->flags |= RSPAMD_URL_FLAG_HOSTENCODED;
				break;
			case UF_PATH:
				uri->flags |= RSPAMD_URL_FLAG_PATHENCODED;
				break;
			case UF_QUERY:
				uri->flags |= RSPAMD_URL_FLAG_QUERYENCODED;
				break;
			default:
				break;
			}
		}
	}
	else {
		memcpy(uri->string + off, data, nlen);
	}

	return TRUE;
}

/*
 * Checks a part of the url for the zero width spaces that the normalisation
 * drops. It is called before the percent-decoding: an encoded zero width
 * space outside of the host is a part of the data and it hides nothing.
 */
static bool
rspamd_url_part_has_zw_spaces(const char *data, gsize len)
{
	int32_t pos = 0;

	while (pos < (int32_t) len) {
		UChar32 uc;

		if (!((unsigned char) data[pos] & 0x80)) {
			pos++;
			continue;
		}

		U8_NEXT((const uint8_t *) data, pos, (int32_t) len, uc);

		/* The same set as in the normalisation: ZWJ is a part of emojis */
		if (uc == 0x200B || uc == 0x200C || uc == 0xFEFF || uc == 0x00AD) {
			return true;
		}
	}

	return false;
}

/*
 * NFKC-normalises a host, path, query or fragment of the url, whatever the
 * length of the result is. If the result cannot be stored, the part is kept
 * as it is and the url is flagged. Zero width spaces are dropped in any case,
 * but the url is flagged for them only if `flag_zw` is set.
 */
static void
rspamd_url_normalise_field(rspamd_mempool_t *pool, struct rspamd_url *uri,
						   enum http_parser_url_fields field, bool flag_zw)
{
	const char *data;
	gsize len;

	switch (field) {
	case UF_HOST:
		data = rspamd_url_host_unsafe(uri);
		len = uri->hostlen;
		break;
	case UF_PATH:
		data = rspamd_url_data_unsafe(uri);
		len = uri->datalen;
		break;
	case UF_QUERY:
		data = rspamd_url_query_unsafe(uri);
		len = uri->querylen;
		break;
	case UF_FRAGMENT:
		data = rspamd_url_fragment_unsafe(uri);
		len = uri->fragmentlen;
		break;
	default:
		return;
	}

	/* ASCII is normal already */
	gsize i;

	for (i = 0; i < len; i++) {
		if ((unsigned char) data[i] >= 0x80) {
			break;
		}
	}

	if (i == len) {
		return;
	}

	gsize out_len, needed;
	char *out = rspamd_mempool_alloc(pool, len);
	enum rspamd_utf8_normalise_result res;

	res = rspamd_normalise_unicode_to(data, len, out, len, &out_len, &needed);

	if (!(res & RSPAMD_UNICODE_NORM_ERROR) && needed > len) {
		if (needed >= G_MAXUINT16) {
			/* Would not fit into the url */
			uri->flags |= RSPAMD_URL_FLAG_OBSCURED | RSPAMD_URL_FLAG_UNNORMALISED;
			return;
		}

		out = rspamd_mempool_alloc(pool, needed);
		res = rspamd_normalise_unicode_to(data, len, out, needed, &out_len, &needed);
	}

	if (res & RSPAMD_UNICODE_NORM_UNNORMAL) {
		uri->flags |= RSPAMD_URL_FLAG_UNNORMALISED;
	}
	if (flag_zw && (res & RSPAMD_UNICODE_NORM_ZERO_SPACES)) {
		uri->flags |= RSPAMD_URL_FLAG_ZW_SPACES;
	}
	if (res & RSPAMD_UNICODE_NORM_LONG_MARKS) {
		/* The rest of the part is normalised, the marks are not */
		uri->flags |= RSPAMD_URL_FLAG_OBSCURED;
	}
	if (res & RSPAMD_UNICODE_NORM_ERROR) {
		uri->flags |= RSPAMD_URL_FLAG_OBSCURED;
		return;
	}

	if (!rspamd_url_replace_field(pool, uri, field, out, out_len)) {
		uri->flags |= RSPAMD_URL_FLAG_OBSCURED;
	}
}

/*
 * A code point that cannot be in a host (WHATWG forbidden host code points).
 * The host of a percent-encoded url is checked after decoding, as a browser
 * refuses such a host.
 */
static inline bool
is_forbidden_host_char(unsigned char c)
{
	switch (c) {
	case '#':
	case '/':
	case ':':
	case '<':
	case '>':
	case '?':
	case '@':
	case '[':
	case '\\':
	case ']':
	case '^':
	case '|':
	case '%':
		return true;
	default:
		return c <= 0x20 || c == 0x7f;
	}
}

/*
 * Cuts the host at its first forbidden code point: a lenient client resolves
 * only what is before it. Returns FALSE if nothing is left.
 */
static bool
rspamd_url_cut_forbidden_host(struct rspamd_url *uri)
{
	const char *host = rspamd_url_host_unsafe(uri);

	if (uri->protocol == PROTOCOL_TELEPHONE ||
		(uri->hostshift > 0 && uri->string[uri->hostshift - 1] == '[')) {
		/* A phone number or a bracketed IPv6 literal */
		return uri->hostlen > 0;
	}

	for (unsigned int i = 0; i < uri->hostlen; i++) {
		if (is_forbidden_host_char(host[i])) {
			uri->flags |= RSPAMD_URL_FLAG_OBSCURED;

			if (i == 0) {
				return false;
			}

			rspamd_url_shift(uri, i, UF_HOST);
			break;
		}
	}

	return uri->hostlen > 0;
}

/*
 * Maps the host to the form a browser resolves (UTS #46 non-transitional
 * processing, so `ß` and `ς` are kept) and strips the invisible characters.
 * Labels without non-ASCII characters are left as they are, including the
 * punycode ones.
 */
static enum uri_errno
rspamd_url_idna_host(rspamd_mempool_t *pool, struct rspamd_url *uri)
{
	static UIDNA *uts46 = NULL;
	UErrorCode uc_err = U_ZERO_ERROR;

	if (uts46 == NULL) {
		uts46 = uidna_openUTS46(UIDNA_NONTRANSITIONAL_TO_ASCII |
									UIDNA_NONTRANSITIONAL_TO_UNICODE,
								&uc_err);

		g_assert(U_SUCCESS(uc_err));
	}

	const char *host = rspamd_url_host_unsafe(uri);
	gsize hostlen = uri->hostlen;
	char *stripped = rspamd_mempool_alloc(pool, hostlen + 1);
	gsize slen = 0;
	int32_t pos = 0;
	UChar32 prev_uc = 0;
	bool pending_invisible = false, non_ascii = false;

	/*
	 * Strip invisible characters: the mapping drops only some of them and
	 * rejects the rest, losing the whole URL
	 */
	while (pos < (int32_t) hostlen) {
		int32_t cur = pos;
		UChar32 uc;

		U8_NEXT((const uint8_t *) host, pos, (int32_t) hostlen, uc);

		if (uc >= 0x80 && is_invisible_host_char(uc)) {
			if (is_suspicious_invisible_host_char(uc, prev_uc >= 0x80)) {
				pending_invisible = true;
			}
			continue;
		}

		if (pending_invisible && uc != '.') {
			/* Invisible characters inside the hostname, not before its final dot */
			uri->flags |= RSPAMD_URL_FLAG_ZW_SPACES;
			pending_invisible = false;
		}

		prev_uc = uc;

		if (uc < 0 || uc >= 0x80) {
			non_ascii = true;
		}

		memcpy(stripped + slen, host + cur, pos - cur);
		slen += pos - cur;
	}

	if (slen == 0) {
		return URI_ERRNO_HOST_MISSING;
	}

	GString *res = g_string_sized_new(slen * 2 + 16);
	const char *lab = stripped, *send = stripped + slen;

	if (!non_ascii) {
		g_string_append_len(res, stripped, slen);
	}

	while (non_ascii && lab <= send) {
		const char *dot = memchr(lab, '.', send - lab);
		const char *lend = dot ? dot : send;
		bool ascii = true;

		for (const char *q = lab; q < lend; q++) {
			if ((unsigned char) *q >= 0x80) {
				ascii = false;
				break;
			}
		}

		if (ascii) {
			g_string_append_len(res, lab, lend - lab);
		}
		else {
			UIDNAInfo info = UIDNA_INFO_INITIALIZER;
			gsize start = res->len;
			int32_t cap = (lend - lab) * 2 + 16, ret = 0;

			for (int attempt = 0; attempt < 2; attempt++) {
				g_string_set_size(res, start + cap);
				uc_err = U_ZERO_ERROR;
				info = (UIDNAInfo) UIDNA_INFO_INITIALIZER;
				ret = uidna_labelToUnicodeUTF8(uts46, lab, lend - lab,
											   res->str + start, cap, &info, &uc_err);

				if (uc_err == U_BUFFER_OVERFLOW_ERROR) {
					/* ICU tells the size it needs */
					cap = ret + 1;
					continue;
				}

				break;
			}

			if (U_FAILURE(uc_err) || ret < 0 || ret > cap ||
				(info.errors & (UIDNA_ERROR_DISALLOWED | UIDNA_ERROR_PUNYCODE |
								UIDNA_ERROR_INVALID_ACE_LABEL))) {
				/* A browser refuses this label: keep it and flag the url */
				uri->flags |= RSPAMD_URL_FLAG_OBSCURED;
				g_string_truncate(res, start);
				g_string_append_len(res, lab, lend - lab);
			}
			else {
				g_string_set_size(res, start + ret);
			}
		}

		if (res->len >= G_MAXUINT16 || dot == NULL) {
			break;
		}

		g_string_append_c(res, '.');
		lab = dot + 1;
	}

	enum uri_errno rc = URI_ERRNO_OK;

	if (res->len >= G_MAXUINT16 ||
		!rspamd_url_replace_field(pool, uri, UF_HOST, res->str, res->len)) {
		/* The mapped host does not fit, keep the stripped one */
		uri->flags |= RSPAMD_URL_FLAG_OBSCURED;

		if (!rspamd_url_replace_field(pool, uri, UF_HOST, stripped, slen)) {
			rc = URI_ERRNO_BAD_FORMAT;
		}
	}

	g_string_free(res, TRUE);

	return rc;
}

/*
 * Decodes a path or a fragment. In contrast to `rspamd_url_decode`, which is for
 * the arguments of a query, a plus is just a plus, and a `%` that starts no
 * valid escape is left as is, both like in a browser
 */
static gsize
rspamd_url_decode_percent(char *dst, const char *src, gsize size)
{
	const char *end = src + size;
	char *d = dst;

	while (src < end) {
		if (*src == '%' && end - src > 2 &&
			g_ascii_isxdigit(src[1]) && g_ascii_isxdigit(src[2])) {
			*d++ = (char) (g_ascii_xdigit_value(src[1]) * 16 + g_ascii_xdigit_value(src[2]));
			src += 3;
		}
		else {
			*d++ = *src++;
		}
	}

	return d - dst;
}

enum uri_errno
rspamd_url_parse(struct rspamd_url *uri,
				 char *uristring, gsize len,
				 rspamd_mempool_t *pool,
				 enum rspamd_url_parse_flags parse_flags,
				 void *lua_state)
{
	struct http_parser_url u;
	char *p;
	const char *end;
	unsigned int complen, ret, flags = 0;
	gsize unquoted_len = 0;

	memset(uri, 0, sizeof(*uri));
	memset(&u, 0, sizeof(u));
	uri->count = 1;
	/* Undefine order */
	uri->order = -1;
	uri->part_order = -1;

	if (*uristring == '\0') {
		return URI_ERRNO_EMPTY;
	}

	/* Direct parsing can also be used while loading the initial config. */
	if (url_scanner == NULL) {
		rspamd_url_init(NULL);
	}

	if (len >= G_MAXUINT16 / 2) {
		if (parse_flags & RSPAMD_URL_PARSE_UPSTREAM) {
			return URI_ERRNO_BAD_FORMAT;
		}
		flags |= RSPAMD_URL_FLAG_TRUNCATED;
		len = G_MAXUINT16 / 2;
	}

	if (!(parse_flags & RSPAMD_URL_PARSE_UPSTREAM)) {
		gsize scheme_len = rspamd_url_single_slash_scheme(uristring, len);

		if (scheme_len > 0) {
			/* Store `http:/host` as `http://host`, the way browsers read it */
			char *fixed = rspamd_mempool_alloc(pool, len + 2);

			memcpy(fixed, uristring, scheme_len + 1);
			fixed[scheme_len + 1] = '/';
			fixed[scheme_len + 2] = '/';
			memcpy(fixed + scheme_len + 3, uristring + scheme_len + 2,
				   len - scheme_len - 2);
			len++;
			fixed[len] = '\0';
			uristring = fixed;
			flags |= RSPAMD_URL_FLAG_OBSCURED;
		}
	}

	p = uristring;
	uri->protocol = PROTOCOL_UNKNOWN;

	if (len > sizeof("mailto:") - 1) {
		/* For mailto: urls we also need to add slashes to make it a valid URL */
		if (g_ascii_strncasecmp(p, "mailto:", sizeof("mailto:") - 1) == 0) {
			ret = rspamd_mailto_parse(&u, uristring, len, &end, parse_flags,
									  &flags);
		}
		else if (g_ascii_strncasecmp(p, "tel:", sizeof("tel:") - 1) == 0 ||
				 g_ascii_strncasecmp(p, "callto:", sizeof("callto:") - 1) == 0) {
			ret = rspamd_telephone_parse(&u, uristring, len, &end, parse_flags,
										 &flags);
			uri->protocol = PROTOCOL_TELEPHONE;
		}
		else {
			ret = rspamd_web_parse(&u, uristring, len, &end, parse_flags,
								   &flags, lua_state, NULL);
		}
	}
	else {
		ret = rspamd_web_parse(&u, uristring, len, &end, parse_flags, &flags, lua_state, NULL);
	}

	if (ret != 0) {
		return URI_ERRNO_BAD_FORMAT;
	}

	if ((parse_flags & RSPAMD_URL_PARSE_UPSTREAM) &&
		(end != uristring + len || memchr(uristring, '\0', len) != NULL ||
		 (flags & RSPAMD_URL_FLAG_MISSINGSLASHES))) {
		return URI_ERRNO_BAD_FORMAT;
	}

	if (end > uristring && (unsigned int) (end - uristring) != len) {
		len = end - uristring;
	}

	uri->raw = p;
	uri->rawlen = len;

	if (flags & RSPAMD_URL_FLAG_MISSINGSLASHES) {
		len += 2;
		uri->string = rspamd_mempool_alloc(pool, len + 1);
		memcpy(uri->string, p, u.field_data[UF_SCHEMA].len);
		memcpy(uri->string + u.field_data[UF_SCHEMA].len, "://", 3);
		rspamd_strlcpy(uri->string + u.field_data[UF_SCHEMA].len + 3,
					   p + u.field_data[UF_SCHEMA].len + 1,
					   len - 2 - u.field_data[UF_SCHEMA].len);
		/* Compensate slashes added */
		for (int i = UF_SCHEMA + 1; i < UF_MAX; i++) {
			if (u.field_set & (1 << i)) {
				u.field_data[i].off += 2;
			}
		}
	}
	else {
		uri->string = rspamd_mempool_alloc(pool, len + 1);
		rspamd_strlcpy(uri->string, p, len + 1);
	}

	uri->urllen = len;
	uri->flags = flags;

	for (unsigned int i = 0; i < UF_MAX; i++) {
		if (u.field_set & (1 << i)) {
			unsigned int shift = u.field_data[i].off;
			complen = u.field_data[i].len;

			if (complen >= G_MAXUINT16) {
				/* Too large component length */
				return URI_ERRNO_BAD_FORMAT;
			}

			switch (i) {
			case UF_SCHEMA:
				uri->protocollen = u.field_data[i].len;
				break;
			case UF_HOST:
				uri->hostshift = shift;
				uri->hostlen = complen;
				break;
			case UF_PATH:
				uri->datashift = shift;
				uri->datalen = complen;
				break;
			case UF_QUERY:
				uri->queryshift = shift;
				uri->querylen = complen;
				break;
			case UF_FRAGMENT:
				uri->fragmentshift = shift;
				uri->fragmentlen = complen;
				break;
			case UF_USERINFO:
				uri->usershift = shift;
				uri->userlen = complen;
				break;
			default:
				break;
			}
		}
	}

	/* Port is 'special' in case of url_parser as it is not a part of UF_* macro logic */
	if (u.port != 0) {
		if (!uri->ext) {
			uri->ext = rspamd_mempool_alloc0_type(pool, struct rspamd_url_ext);
		}
		uri->flags |= RSPAMD_URL_FLAG_HAS_PORT;
		uri->ext->port = u.port;
	}

	if (!uri->hostlen) {
		return URI_ERRNO_HOST_MISSING;
	}

	/* Now decode url symbols */
	unquoted_len = rspamd_url_decode(uri->string,
									 uri->string,
									 uri->protocollen);
	rspamd_url_shift(uri, unquoted_len, UF_SCHEMA);
	unquoted_len = rspamd_url_decode(rspamd_url_host_unsafe(uri),
									 rspamd_url_host_unsafe(uri), uri->hostlen);

	rspamd_url_shift(uri, unquoted_len, UF_HOST);
	/* A browser decodes the host, so encoded zero width spaces do count */
	rspamd_url_normalise_field(pool, uri, UF_HOST, true);

	/*
	 * URL-decoding the host can collapse it to nothing (e.g. a host that
	 * is just a truncated "%" escape decodes to zero bytes). The hostlen
	 * check above runs before decoding, so re-check here to keep an empty
	 * host out of the downstream host parsing.
	 */
	if (uri->hostlen == 0) {
		return URI_ERRNO_HOST_MISSING;
	}

	if (!rspamd_url_cut_forbidden_host(uri)) {
		return URI_ERRNO_HOST_MISSING;
	}

	/*
	 * Remove extra slashes between host (or port) and what follows them.
	 * URLs like https://example.com//path should be normalized to https://example.com/path
	 * These slashes are not part of any component, so we need to handle them
	 * explicitly here.
	 */
	unsigned int host_end = uri->hostshift + uri->hostlen;
	unsigned int after_slashes = uri->urllen;

	if (uri->datalen > 0) {
		after_slashes = uri->datashift;
	}
	else if (uri->querylen > 0) {
		after_slashes = uri->queryshift - 1;
	}
	else {
		if (uri->fragmentlen > 0) {
			after_slashes = uri->fragmentshift - 1;
		}
		/* An empty query or an empty fragment has no offset */
		while (after_slashes > host_end &&
			   (uri->string[after_slashes - 1] == '?' || uri->string[after_slashes - 1] == '#')) {
			after_slashes--;
		}
	}

	unsigned int slashes = after_slashes;

	while (slashes > host_end &&
		   (uri->string[slashes - 1] == '/' || uri->string[slashes - 1] == '\\')) {
		slashes--;
	}

	if (after_slashes > slashes + 1) {
		/* Keep only one slash and shift everything after it backward */
		unsigned int extra_slashes = after_slashes - slashes - 1;

		memmove(uri->string + slashes + 1,
				uri->string + after_slashes,
				uri->urllen - after_slashes);
		uri->urllen -= extra_slashes;
		uri->string[uri->urllen] = '\0';

		/* Adjust all offsets that come after host */
		if (uri->datalen > 0) {
			uri->datashift -= extra_slashes;
		}
		if (uri->querylen > 0) {
			uri->queryshift -= extra_slashes;
		}
		if (uri->fragmentlen > 0) {
			uri->fragmentshift -= extra_slashes;
		}
	}

	if (rspamd_url_remove_dots(uri)) {
		uri->flags |= RSPAMD_URL_FLAG_OBSCURED;
	}

	if (uri->protocol & (PROTOCOL_HTTP | PROTOCOL_HTTPS | PROTOCOL_MAILTO | PROTOCOL_FTP | PROTOCOL_FILE)) {
		/* Ensure that hostname starts with something sane (exclude numeric urls) */
		const char *host = rspamd_url_host_unsafe(uri);

		if (!(is_domain_start(host[0]) || host[0] == ':')) {
			return URI_ERRNO_BAD_FORMAT;
		}
	}

	/* Map the host to the name a browser resolves */
	enum uri_errno idna_rc = rspamd_url_idna_host(pool, uri);

	if (idna_rc != URI_ERRNO_OK) {
		return idna_rc;
	}

	if (!rspamd_url_cut_forbidden_host(uri)) {
		return URI_ERRNO_HOST_MISSING;
	}

	/*
	 * Process data part. Outside of the host only the raw zero width spaces
	 * are flagged, so they are looked for before the decoding.
	 */
	bool raw_zw;

	if (uri->datalen) {
		raw_zw = rspamd_url_part_has_zw_spaces(rspamd_url_data_unsafe(uri),
											   uri->datalen);
		unquoted_len = rspamd_url_decode_percent(rspamd_url_data_unsafe(uri),
												 rspamd_url_data_unsafe(uri), uri->datalen);

		rspamd_url_shift(uri, unquoted_len, UF_PATH);
		rspamd_url_normalise_field(pool, uri, UF_PATH, raw_zw);
		/* We now normalize path */
		unquoted_len = rspamd_normalize_url_path_inplace(rspamd_url_data_unsafe(uri),
														 uri->datalen);
		rspamd_url_shift(uri, unquoted_len, UF_PATH);
	}

	if (uri->querylen) {
		raw_zw = rspamd_url_part_has_zw_spaces(rspamd_url_query_unsafe(uri),
											   uri->querylen);
		unquoted_len = rspamd_url_decode(rspamd_url_query_unsafe(uri),
										 rspamd_url_query_unsafe(uri),
										 uri->querylen);

		rspamd_url_shift(uri, unquoted_len, UF_QUERY);
		rspamd_url_normalise_field(pool, uri, UF_QUERY, raw_zw);
	}

	if (uri->fragmentlen) {
		raw_zw = rspamd_url_part_has_zw_spaces(rspamd_url_fragment_unsafe(uri),
											   uri->fragmentlen);
		unquoted_len = rspamd_url_decode_percent(rspamd_url_fragment_unsafe(uri),
												 rspamd_url_fragment_unsafe(uri),
												 uri->fragmentlen);

		rspamd_url_shift(uri, unquoted_len, UF_FRAGMENT);
		rspamd_url_normalise_field(pool, uri, UF_FRAGMENT, raw_zw);
	}

	rspamd_str_lc(uri->string, uri->protocollen);
	unquoted_len = rspamd_str_lc_utf8(rspamd_url_host_unsafe(uri), uri->hostlen);
	rspamd_url_shift(uri, unquoted_len, UF_HOST);

	if (uri->protocol == PROTOCOL_UNKNOWN) {
		for (int i = 0; i < G_N_ELEMENTS(rspamd_url_protocols); i++) {
			if (uri->protocollen > 0 && uri->protocollen == rspamd_url_protocols[i].len) {
				if (memcmp(uri->string,
						   rspamd_url_protocols[i].name, uri->protocollen) == 0) {
					uri->protocol = rspamd_url_protocols[i].proto;
					break;
				}
			}
		}
	}

	if (uri->protocol & (PROTOCOL_HTTP | PROTOCOL_HTTPS | PROTOCOL_MAILTO | PROTOCOL_FTP | PROTOCOL_FILE)) {
		/* Find TLD part */
		if (url_scanner->tld_lookup) {
			rspamd_ftok_t tld_tok;

			if (rspamd_tld_lookup_registrable(url_scanner->tld_lookup,
											  rspamd_url_host_unsafe(uri), uri->hostlen,
											  &tld_tok)) {
				if (rspamd_url_host_unsafe(uri)[uri->hostlen - 1] == '.') {
					/* The trailing dot is not part of the host */
					uri->hostlen--;
				}

				uri->tldshift = tld_tok.begin - uri->string;
				uri->tldlen = tld_tok.len;
			}
		}

		if (uri->tldlen == 0) {
			/*
			 * If we have not detected eSLD, but there are no dots in the hostname,
			 * then we should treat the whole hostname as eSLD - a rule of thumb
			 *
			 * We also check that a hostname ends with a permitted character, and all characters are forming
			 * DNS label. We also need to check for a numeric IP within this check.
			 */
			const char *dot_pos = memchr(rspamd_url_host_unsafe(uri), '.', uri->hostlen);
			bool is_whole_hostname_tld = false;

			if (uri->hostlen > 0 && (dot_pos == NULL || dot_pos == rspamd_url_host_unsafe(uri) + uri->hostlen - 1)) {
				bool all_chars_domain = true;

				for (int i = 0; i < uri->hostlen; i++) {
					if (!is_domain(rspamd_url_host_unsafe(uri)[i])) {
						all_chars_domain = false;
						break;
					}
				}

				char last_c = rspamd_url_host_unsafe(uri)[uri->hostlen - 1];

				if (all_chars_domain) {
					/* Also check the last character to be either a dot or alphanumeric character */
					if (last_c != '.' && !g_ascii_isalnum(last_c)) {
						all_chars_domain = false;
					}
				}

				if (all_chars_domain) {
					/* Additionally check for a numeric IP as we can have some number here */
					/* Skip for mailto: as email domains cannot be numeric IPs (see #5823) */
					if (uri->protocol != PROTOCOL_MAILTO) {
						if (!rspamd_url_maybe_regenerate_from_ip(uri, pool) &&
							last_c == '.' && uri->hostlen > 1) {
							/* Skip the last dot */
							uri->tldlen = uri->hostlen - 1;
						}
						else {
							/* An address has no trailing dot any longer */
							uri->tldlen = uri->hostlen;
						}

						uri->tldshift = uri->hostshift;
						is_whole_hostname_tld = true;
					}
				}
			}

			if (!is_whole_hostname_tld) {
				if (uri->protocol != PROTOCOL_MAILTO) {
					if (url_scanner->has_tld_file &&
						!(parse_flags & (RSPAMD_URL_PARSE_HREF | RSPAMD_URL_PARSE_UPSTREAM))) {
						/* Ignore URL's without TLD if it is not a numeric URL */
						if (!rspamd_url_maybe_regenerate_from_ip(uri, pool)) {
							return URI_ERRNO_TLD_MISSING;
						}
					}
					else {
						if (!rspamd_url_maybe_regenerate_from_ip(uri, pool)) {
							/* Assume tld equal to host */
							uri->tldshift = uri->hostshift;
							uri->tldlen = uri->hostlen;
						}
						else if (uri->flags & RSPAMD_URL_FLAG_SCHEMALESS) {
							/* Ignore urls with both no schema and no tld */
							return URI_ERRNO_TLD_MISSING;
						}

						uri->flags |= RSPAMD_URL_FLAG_NO_TLD;
					}
				}
				else {
					if (url_scanner->has_tld_file) {
						/* Ignore IP like domains for mailto, as it is really never supported */
						return URI_ERRNO_TLD_MISSING;
					}
					else {
						uri->flags |= RSPAMD_URL_FLAG_NO_TLD;
					}
				}
			}
		}

		/* Replace stupid '\' with '/' after schema */
		if (uri->protocol & (PROTOCOL_HTTP | PROTOCOL_HTTPS | PROTOCOL_FTP) &&
			uri->protocollen > 0 && uri->urllen > uri->protocollen + 2) {

			char *pos = &uri->string[uri->protocollen],
				 *host_start = rspamd_url_host_unsafe(uri);

			/*
			 * Only the slashes after the schema: a slash in the userinfo
			 * (or the password) would move the host of the normalised url
			 */
			if (pos < host_start && *pos == ':') {
				pos++;
			}

			while (pos < host_start && (*pos == '/' || *pos == '\\')) {
				if (*pos == '\\') {
					*pos = '/';
					uri->flags |= RSPAMD_URL_FLAG_OBSCURED;
				}
				pos++;
			}
		}
	}
	else if (uri->protocol & PROTOCOL_TELEPHONE) {
		/* We need to normalise phone number: remove all spaces and braces */
		rspamd_telephone_normalise_inplace(uri);

		if (rspamd_url_host_unsafe(uri)[0] == '+') {
			uri->tldshift = uri->hostshift + 1;
			uri->tldlen = uri->hostlen - 1;
		}
		else {
			uri->tldshift = uri->hostshift;
			uri->tldlen = uri->hostlen;
		}
	}

	if (uri->protocol == PROTOCOL_UNKNOWN) {
		if (!(parse_flags & RSPAMD_URL_PARSE_HREF)) {
			return URI_ERRNO_INVALID_PROTOCOL;
		}
		else {
			/* Hack, hack, hack */
			uri->protocol = PROTOCOL_UNKNOWN;
		}
	}

	return URI_ERRNO_OK;
}

gboolean
rspamd_url_find_tld(const char *in, gsize inlen, rspamd_ftok_t *out)
{
	g_assert(in != NULL);
	g_assert(out != NULL);
	g_assert(url_scanner != NULL);

	return rspamd_tld_lookup_registrable(url_scanner->tld_lookup, in, inlen, out);
}

struct rspamd_tld_lookup *
rspamd_url_get_tld_lookup(void)
{
	return url_scanner ? url_scanner->tld_lookup : NULL;
}

static const char url_braces[] = {
	'(', ')',
	'{', '}',
	'[', ']',
	'<', '>',
	'|', '|',
	'\'', '\''};


static gboolean
url_file_start(struct url_callback_data *cb,
			   const char *pos,
			   url_match_t *match)
{
	match->m_begin = pos;

	if (pos > cb->begin) {
		match->st = *(pos - 1);
	}
	else {
		match->st = '\0';
	}

	return TRUE;
}

static gboolean
url_file_end(struct url_callback_data *cb,
			 const char *pos,
			 url_match_t *match)
{
	const char *p;
	char stop;
	unsigned int i;

	p = pos + strlen(match->pattern);

	/* The text is not NUL-terminated: a bare scheme at its end is no url */
	if (p >= cb->end) {
		return FALSE;
	}

	stop = *p;
	if (*p == '/') {
		p++;
	}

	for (i = 0; p < cb->end && i < G_N_ELEMENTS(url_braces) / 2; i += 2) {
		if (*p == url_braces[i]) {
			stop = url_braces[i + 1];
			break;
		}
	}

	while (p < cb->end && *p != stop && is_urlsafe(*p)) {
		p++;
	}

	if (p == cb->begin) {
		return FALSE;
	}
	match->m_len = p - match->m_begin;

	return TRUE;
}

/* The start of an url is not looked for farther than this before its TLD */
static const unsigned int max_tld_shift = 253 + sizeof("https://");

static gboolean
url_tld_start(struct url_callback_data *cb,
			  const char *pos,
			  url_match_t *match)
{
	const char *p = pos;
	unsigned int processed = 0;

	/* Try to find the start of the url by finding any non-urlsafe character or whitespace/punctuation */
	while (p >= cb->begin) {
		if (!is_domain(*p) || g_ascii_isspace(*p) || is_url_start(*p) ||
			p == match->prev_newline_pos) {
			if (!is_url_start(*p) && !g_ascii_isspace(*p) &&
				p != match->prev_newline_pos) {
				return FALSE;
			}

			if (p != match->prev_newline_pos) {
				match->st = *p;

				p++;
			}
			else {
				match->st = '\n';
			}

			if (!g_ascii_isalnum(*p)) {
				/* Urls cannot start with strange symbols */
				return FALSE;
			}

			match->m_begin = p;
			return TRUE;
		}
		else if (p == cb->begin && p != pos) {
			match->st = '\0';
			match->m_begin = p;

			return TRUE;
		}
		else if (*p == '.') {
			if (p == cb->begin) {
				/* Urls cannot start with a dot */
				return FALSE;
			}
			if (!g_ascii_isalnum(p[1])) {
				/* Wrong we have an invalid character after dot */
				return FALSE;
			}
		}
		else if (*p == '/') {
			/* Urls cannot contain '/' in their body */
			return FALSE;
		}

		p--;
		processed++;

		if (processed > max_tld_shift) {
			/* Too long */
			return FALSE;
		}
	}

	return FALSE;
}

static gboolean
url_tld_end(struct url_callback_data *cb,
			const char *pos,
			url_match_t *match)
{
	const char *p;
	gboolean ret = FALSE;

	p = pos + match->m_len;

	if (p == cb->end) {
		match->m_len = p - match->m_begin;
		return TRUE;
	}
	else if (*p == '/' || *p == ':' || is_url_end(*p) || is_lwsp(*p) ||
			 (match->st != '<' && p == match->newline_pos)) {
		/* Parse arguments, ports by normal way by url default function */
		p = match->m_begin;
		/* Check common prefix */
		if (g_ascii_strncasecmp(p, "http://", sizeof("http://") - 1) == 0) {
			ret = url_web_end(cb,
							  match->m_begin + sizeof("http://") - 1,
							  match);
		}
		else {
			ret = url_web_end(cb, match->m_begin, match);
		}
	}
	else if (*p == '.') {
		p++;
		if (p < cb->end) {
			if (g_ascii_isspace(*p) || *p == '/' ||
				*p == '?' || *p == ':') {
				ret = url_web_end(cb, match->m_begin, match);
			}
		}
	}

	if (ret) {
		/* Check sanity of match found */
		if (match->m_begin + match->m_len <= pos) {
			return FALSE;
		}
	}

	return ret;
}

/*
 * Tells whether the scheme that starts at `pos` has the slashes after its colon:
 * `http://`, `ftp:\\`, but not `http:` and `http:/`
 */
static gboolean
url_web_scheme_has_slashes(struct url_callback_data *cb, const char *pos,
						   gsize len)
{
	const char *colon = memchr(pos, ':', MIN(len, (gsize) (cb->end - pos)));

	return colon != NULL && colon + 2 < cb->end &&
		   (colon[1] == '/' || colon[1] == '\\') &&
		   (colon[2] == '/' || colon[2] == '\\');
}

static gboolean
url_web_start(struct url_callback_data *cb,
			  const char *pos,
			  url_match_t *match)
{
	/* Check what we have found */
	if (g_ascii_strncasecmp(match->pattern, "www.", 4) == 0) {
		/* The matcher is the bare `www.`, a label must follow it */
		if (cb->end - pos < 5 || !g_ascii_isalnum(pos[4])) {
			return FALSE;
		}

		if (pos > cb->begin &&
			!(is_url_start(*(pos - 1)) ||
			  g_ascii_isspace(*(pos - 1)) ||
			  pos - 1 == match->prev_newline_pos ||
			  (*(pos - 1) & 0x80))) { /* Chinese trick */
			return FALSE;
		}
	}
	else if (pos > cb->begin) {
		unsigned char prev = *(pos - 1);

		if (g_ascii_isalnum(prev) &&
			!url_web_scheme_has_slashes(cb, pos, match->m_len + 2)) {
			/*
			 * Part of another url. A scheme with its slashes starts an url
			 * after any text, as it does in mail clients
			 */
			return FALSE;
		}
	}

	if (*pos == '.') {
		/* Urls cannot start with . */
		return FALSE;
	}

	if (pos > cb->begin) {
		match->st = *(pos - 1);
	}
	else {
		match->st = '\0';
	}

	match->m_begin = pos;

	return TRUE;
}

static gboolean
url_web_end(struct url_callback_data *cb,
			const char *pos,
			url_match_t *match)
{
	const char *last = NULL;
	int len = cb->end - pos;
	unsigned int flags = 0;

	if (match->newline_pos && match->st != '<') {
		/* We should also limit our match end to the newline */
		len = MIN(len, match->newline_pos - pos);
	}

	if (match->st == '"' || match->st == '\'') {
		/* A quoted url ends at the closing quote, as in `href="..."` */
		const char *quote = memchr(pos, match->st, len);

		if (quote != NULL) {
			len = quote - pos;
		}
	}

	if (rspamd_web_parse(NULL, pos, len, &last,
						 RSPAMD_URL_PARSE_CHECK, &flags, NULL, &cb->lookahead) != 0) {
		return FALSE;
	}

	if (last < cb->end && (*last == '>' && last != match->newline_pos)) {
		/* We need to ensure that url also starts with '>' */
		if (match->st != '<') {
			if (last + 1 < cb->end) {
				if (g_ascii_isspace(last[1])) {
					return FALSE;
				}
			}
			else {
				return FALSE;
			}
		}
	}

	match->m_len = (last - pos);
	match->fin = last + 1;

	return TRUE;
}


static gboolean
url_email_start(struct url_callback_data *cb,
				const char *pos,
				url_match_t *match)
{
	if (!match->prefix || match->prefix[0] == '\0') {
		/* We have mailto:// at the beginning */
		match->m_begin = pos;

		if (pos >= cb->begin + 1) {
			match->st = *(pos - 1);
		}
		else {
			match->st = '\0';
		}
	}
	else {
		/* Just '@' */

		/* Check if this match is a part of the previous mailto: email */
		if (cb->last_at != NULL && cb->last_at == pos) {
			cb->last_at = NULL;
			return FALSE;
		}
		else if (pos == cb->begin) {
			/* Just @ at the start of input */
			return FALSE;
		}

		match->st = '\0';
	}

	return TRUE;
}

static gboolean
url_email_end(struct url_callback_data *cb,
			  const char *pos,
			  url_match_t *match)
{
	const char *last = NULL;
	struct http_parser_url u;
	int len = cb->end - pos;
	unsigned int flags = 0;

	if (match->newline_pos && match->st != '<') {
		/* We should also limit our match end to the newline */
		len = MIN(len, match->newline_pos - pos);
	}

	if (!match->prefix || match->prefix[0] == '\0') {
		/* We have mailto:// at the beginning */
		if (rspamd_mailto_parse(&u, pos, len, &last,
								RSPAMD_URL_PARSE_CHECK, &flags) != 0) {
			return FALSE;
		}

		if (!(u.field_set & (1 << UF_USERINFO))) {
			return FALSE;
		}

		cb->last_at = match->m_begin + u.field_data[UF_USERINFO].off +
					  u.field_data[UF_USERINFO].len;

		g_assert(*cb->last_at == '@');
		match->m_len = (last - pos);

		return TRUE;
	}
	else {
		const char *c, *p;
		/*
		 * Here we have just '@', so we need to find both start and end of the
		 * pattern
		 */
		g_assert(*pos == '@');

		if (pos >= cb->end - 2 || pos < cb->begin + 1) {
			/* Boundary violation */
			return FALSE;
		}

		/* Check the next character after `@` */
		if (!g_ascii_isalnum(pos[1]) || !g_ascii_isalnum(*(pos - 1))) {
			return FALSE;
		}


		c = pos - 1;
		while (c > cb->begin) {
			if (!is_mailsafe(*c)) {
				break;
			}
			if (c == match->prev_newline_pos) {
				break;
			}

			c--;
		}
		/* Rewind to the first alphanumeric character */
		while (c < pos && !g_ascii_isalnum(*c)) {
			c++;
		}

		/* Find the end of email */
		p = pos + 1;
		while (p < cb->end && is_domain(*p)) {
			if (p == match->newline_pos) {
				break;
			}

			p++;
		}

		/* Rewind it again to avoid bad emails to be detected */
		while (p > pos && p < cb->end && !g_ascii_isalnum(*p)) {
			p--;
		}

		if (p < cb->end && g_ascii_isalnum(*p) &&
			(match->newline_pos == NULL || p < match->newline_pos)) {
			p++;
		}

		if (p > c) {
			match->m_begin = c;
			match->m_len = p - c;
			return TRUE;
		}
	}

	return FALSE;
}

static gboolean
url_tel_start(struct url_callback_data *cb,
			  const char *pos,
			  url_match_t *match)
{
	match->m_begin = pos;

	if (pos >= cb->begin + 1) {
		unsigned char prev = *(pos - 1);

		if (g_ascii_isalnum(prev)) {
			/* `Hotel:` and `Intel:` are not phones */
			return FALSE;
		}

		match->st = prev;
	}
	else {
		match->st = '\0';
	}

	return TRUE;
}

/*
 * Finds the end of a telephone uri that starts at `pos` and has `len` bytes
 * to look at: the number, that is digits with the visual separators of RFC 3966
 * and single spaces between the groups of digits, and the parameters after `;`.
 * Returns NULL if there is no digit in the number.
 */
static const char *
url_tel_find_end(const char *pos, gsize len)
{
	const char *p = pos, *last = pos + MIN(len, max_email_user + 16);
	const char *good = NULL;
	int depth = 0;
	gboolean digits = FALSE;

	p = memchr(p, ':', last - p);

	if (p == NULL) {
		return NULL;
	}

	p++;

	/* Slashes and spaces between the colon and the number */
	while (p < last && (*p == '/' || *p == '\\' || *p == ' ' || *p == '\t')) {
		p++;
	}

	while (p < last) {
		unsigned char c = *p;

		if (g_ascii_isdigit(c)) {
			digits = TRUE;
			p++;
			good = p;
		}
		else if (c >= 0x80) {
			UChar32 uc;
			int i = p - pos;

			U8_NEXT(pos, i, (int) (last - pos), uc);

			if (uc > 0 && u_isdigit(uc)) {
				digits = TRUE;
				p = pos + i;
				good = p;
			}
			else {
				break;
			}
		}
		else if (c == '(') {
			depth++;
			p++;
		}
		else if (c == ')') {
			if (depth == 0) {
				break;
			}
			depth--;
			p++;
			good = p;
		}
		else if (c == '+' || c == '-' || c == '.') {
			p++;
		}
		else if (c == '%') {
			/* An escaped separator, such as %20 or %2B */
			if (last - p < 3 || !g_ascii_isxdigit(p[1]) || !g_ascii_isxdigit(p[2])) {
				break;
			}
			p += 3;
		}
		else if (c == ' ') {
			/* A single space is a separator if the next group follows */
			if (p + 1 < last && (g_ascii_isdigit(p[1]) || p[1] == '+' || p[1] == '(')) {
				p++;
			}
			else {
				break;
			}
		}
		else {
			break;
		}
	}

	if (!digits) {
		return NULL;
	}

	p = good;

	/* Parameters, such as `;ext=123`, are a part of the uri */
	if (p < last && *p == ';') {
		const char *q = p + 1;

		while (q < last && (g_ascii_isalnum(*q) || *q == '=' || *q == ';' ||
							*q == '+' || *q == '-' || *q == '.' || *q == '_' ||
							*q == '%' || *q == '(' || *q == ')')) {
			q++;
		}

		/* Punctuation after the parameters belongs to the text */
		while (q > p + 1 && !g_ascii_isalnum(q[-1]) && q[-1] != ')') {
			q--;
		}

		if (q > p + 1) {
			p = q;
		}
	}

	return p;
}

static gboolean
url_tel_end(struct url_callback_data *cb,
			const char *pos,
			url_match_t *match)
{
	const char *last = NULL;
	struct http_parser_url u;
	int len = cb->end - pos;
	unsigned int flags = 0;

	if (match->newline_pos && match->st != '<') {
		/* We should also limit our match end to the newline */
		len = MIN(len, match->newline_pos - pos);
	}

	if (len <= 0) {
		return FALSE;
	}

	/* The end of the number is not the end of the line */
	const char *tel_end = url_tel_find_end(pos, len);

	if (tel_end == NULL) {
		return FALSE;
	}

	len = tel_end - pos;

	if (rspamd_telephone_parse(&u, pos, len, &last,
							   RSPAMD_URL_PARSE_CHECK, &flags) != 0) {
		return FALSE;
	}

	if (!(u.field_set & (1 << UF_HOST))) {
		return FALSE;
	}

	match->m_len = (last - pos);

	return TRUE;
}


static gboolean
rspamd_url_trie_is_match(struct url_matcher *matcher, const char *pos,
						 const char *end, const char *newline_pos)
{
	if (matcher->flags & URL_MATCHER_FLAG_TLD_MATCH) {
		/* Immediately check pos for valid chars */
		if (pos < end) {
			if (pos != newline_pos && !g_ascii_isspace(*pos) && *pos != '/' && *pos != '?' &&
				*pos != ':' && !is_url_end(*pos)) {
				if (*pos == '.') {
					/* We allow . at the end of the domain however */
					pos++;
					if (pos < end) {
						if (!g_ascii_isspace(*pos) && *pos != '/' &&
							*pos != '?' && *pos != ':' && !is_url_end(*pos)) {
							return FALSE;
						}
					}
				}
				else {
					return FALSE;
				}
			}
		}
	}

	return TRUE;
}

/*
 * A candidate that the parser has rejected does not hide the candidates that end
 * inside it: `cb->fin` stays where it was. Looking at the bytes of a rejected
 * candidate again must stay cheap, so the bytes of rejected candidates that
 * overlap an earlier rejected one are counted. When they outgrow a few times
 * the size of the text, a rejected candidate hides what ends inside it, as an
 * accepted one does.
 */
static void
rspamd_url_candidate_rejected(struct url_callback_data *cb, const url_match_t *m)
{
	const char *cand_end = m->m_begin + m->m_len;
	gsize limit = 65536 + 4 * (gsize) (cb->end - cb->begin);

	cb->nrejected++;

	if (cb->last_at != NULL && cb->last_at >= m->m_begin && cb->last_at <= cand_end) {
		/* The address of a rejected mailto: is left for the `@` matcher */
		cb->last_at = NULL;
	}

	if (cb->rejected_end != NULL && cb->rejected_end > m->m_begin) {
		cb->rescan_spent += MIN(cb->rejected_end, cand_end) - m->m_begin;
	}

	if (cb->rejected_end == NULL || cand_end > cb->rejected_end) {
		cb->rejected_end = cand_end;
	}

	if (cb->rescan_spent > limit) {
		if (cand_end > cb->fin) {
			cb->fin = cand_end;
		}

		if (m->fin > cb->fin) {
			cb->fin = m->fin;
		}
	}
}

static int
rspamd_url_trie_callback(struct rspamd_multipattern *mp,
						 unsigned int strnum,
						 int match_start,
						 int match_pos,
						 const char *text,
						 gsize len,
						 void *context)
{
	struct url_matcher *matcher;
	url_match_t m;
	const char *pos, *newline_pos = NULL;
	struct url_callback_data *cb = context;

	pos = text + match_pos;

	if (cb->fin > pos) {
		/* Already seen */
		return 0;
	}

	matcher = &g_array_index(cb->matchers, struct url_matcher,
							 strnum);

	if ((matcher->flags & URL_MATCHER_FLAG_NOHTML) && cb->how == RSPAMD_URL_FIND_STRICT) {
		/* Do not try to match non-html like urls in html texts */
		return 0;
	}

	memset(&m, 0, sizeof(m));
	m.m_begin = text + match_start;
	m.m_len = match_pos - match_start;

	if (cb->newlines && cb->newlines->len > 0) {
		newline_pos = g_ptr_array_index(cb->newlines, cb->newline_idx);

		while (pos > newline_pos && cb->newline_idx < cb->newlines->len) {
			cb->newline_idx++;
			newline_pos = g_ptr_array_index(cb->newlines, cb->newline_idx);
		}

		if (pos > newline_pos) {
			newline_pos = NULL;
		}

		if (cb->newline_idx > 0) {
			m.prev_newline_pos = g_ptr_array_index(cb->newlines,
												   cb->newline_idx - 1);
		}
	}

	if (!rspamd_url_trie_is_match(matcher, pos, cb->end, newline_pos)) {
		return 0;
	}

	m.pattern = matcher->pattern;
	m.prefix = matcher->prefix;
	m.add_prefix = FALSE;
	m.newline_pos = newline_pos;
	pos = cb->begin + match_start;

	if (matcher->start(cb, pos, &m) &&
		matcher->end(cb, pos, &m)) {
		if (m.add_prefix || matcher->prefix[0] != '\0') {
			cb->len = m.m_len + strlen(matcher->prefix);
			cb->url_str = rspamd_mempool_alloc(cb->pool, cb->len + 1);
			cb->len = rspamd_snprintf(cb->url_str,
									  cb->len + 1,
									  "%s%*s",
									  m.prefix,
									  (int) m.m_len,
									  m.m_begin);
			cb->prefix_added = TRUE;
		}
		else {
			cb->url_str = rspamd_mempool_alloc(cb->pool, m.m_len + 1);
			rspamd_strlcpy(cb->url_str, m.m_begin, m.m_len + 1);
		}

		cb->start = m.m_begin;

		if (m.m_begin + m.m_len > cb->fin) {
			cb->fin = m.m_begin + m.m_len;
		}

		if (m.fin > cb->fin) {
			cb->fin = m.fin;
		}

		return 1;
	}
	else {
		cb->url_str = NULL;
	}

	/* Continue search */
	return 0;
}

/*
 * Two-pass full text scan: the small static-matcher multipattern provides
 * scheme and known-prefix candidates, whilst TLD candidates are anchored on
 * every '.<known final label>' occurrence found via the suffix lookup.
 * Candidates must reach the processing callback in ascending match-end order,
 * as both the cb->fin dedup and the newline cursor rely on it, so static
 * matches are collected upfront and merged with the streamed TLD anchors.
 */

struct rspamd_url_static_match {
	int start;
	int end;
	unsigned int strnum;
};

struct rspamd_url_static_matches {
	struct rspamd_url_static_match fixed[64];
	GArray *spill;
	unsigned int n;
};

static int
rspamd_url_static_collect_cb(struct rspamd_multipattern *mp,
							 unsigned int strnum,
							 int match_start,
							 int match_pos,
							 const char *text,
							 gsize len,
							 void *context)
{
	struct rspamd_url_static_matches *matches = context;
	struct rspamd_url_static_match m = {match_start, match_pos, strnum};

	if (matches->n < G_N_ELEMENTS(matches->fixed)) {
		matches->fixed[matches->n] = m;
	}
	else {
		if (matches->spill == NULL) {
			matches->spill = g_array_new(FALSE, FALSE,
										 sizeof(struct rspamd_url_static_match));
		}
		g_array_append_val(matches->spill, m);
	}

	matches->n++;

	return 0;
}

static inline const struct rspamd_url_static_match *
rspamd_url_static_match_at(const struct rspamd_url_static_matches *matches,
						   unsigned int i)
{
	if (i < G_N_ELEMENTS(matches->fixed)) {
		return &matches->fixed[i];
	}

	return &g_array_index(matches->spill, struct rspamd_url_static_match,
						  i - G_N_ELEMENTS(matches->fixed));
}

struct rspamd_url_two_pass_state {
	struct url_callback_data *cb;
	rspamd_multipattern_cb_t func;
	const char *in;
	gsize inlen;
	struct rspamd_url_static_matches matches;
	unsigned int scur;
	int ret;
};

/* Emit collected static matches with end offset up to the given bound */
static gboolean
rspamd_url_two_pass_flush_static(struct rspamd_url_two_pass_state *st, int bound)
{
	while (st->scur < st->matches.n) {
		const struct rspamd_url_static_match *m =
			rspamd_url_static_match_at(&st->matches, st->scur);

		if (bound >= 0 && m->end > bound) {
			break;
		}

		st->scur++;
		st->cb->matchers = url_scanner->matchers_strict;
		st->ret = st->func(NULL, m->strnum, m->start, m->end,
						   st->in, st->inlen, st->cb);

		if (st->ret != 0) {
			return FALSE;
		}
	}

	return TRUE;
}

static gboolean
rspamd_url_two_pass_emit_tld(struct rspamd_url_two_pass_state *st,
							 const char *lstart, gsize llen)
{
	if (!rspamd_tld_lookup_is_final_label(url_scanner->tld_lookup, lstart, llen)) {
		return TRUE;
	}

	int match_pos = (lstart + llen) - st->in;

	if (!rspamd_url_two_pass_flush_static(st, match_pos)) {
		return FALSE;
	}

	st->cb->matchers = url_scanner->matchers_tld;
	st->ret = st->func(NULL, 0, (lstart - 1) - st->in, match_pos,
					   st->in, st->inlen, st->cb);

	return st->ret == 0;
}

/*
 * Only the matches in the first `scan_len` bytes are given to the callback, the
 * urls that start there can go on up to the end of the text
 */
static int
rspamd_url_scan_text_full(const char *in, gsize inlen, gsize scan_len,
						  rspamd_multipattern_cb_t func,
						  struct url_callback_data *cb)
{
	struct rspamd_url_two_pass_state st;

	memset(&st, 0, sizeof(st));
	st.cb = cb;
	st.func = func;
	st.in = in;
	st.inlen = inlen;

	/* First pass: collect the (few) static matcher candidates */
	rspamd_multipattern_lookup(url_scanner->search_trie_strict, in, scan_len,
							   rspamd_url_static_collect_cb, &st.matches, NULL);

	/* Second pass: stream TLD anchors, merging static candidates in */
	if (url_scanner->tld_lookup != NULL) {
		const char *p = in, *end = in + inlen, *scan_end = in + scan_len;

		while (p < scan_end && (p = memchr(p, '.', scan_end - p)) != NULL) {
			const char *lstart = p + 1;
			const char *q = lstart;
			gboolean capped = FALSE;

			while (q < end) {
				unsigned char c = *q;

				if (!(g_ascii_isalnum(c) || c == '-' || c >= 0x80)) {
					break;
				}

				if (q > lstart && (c == '-' || c >= 0xC0)) {
					/* A valid label may end here: this byte cannot continue
					 * an alphanumeric TLD */
					if (!rspamd_url_two_pass_emit_tld(&st, lstart, q - lstart)) {
						goto out;
					}
				}

				if (q - lstart >= 63) {
					capped = TRUE;
					break;
				}

				q++;
			}

			if (capped) {
				/* An oversized run cannot end a valid label; skip it */
				while (q < end) {
					unsigned char c = *q;

					if (!(g_ascii_isalnum(c) || c == '-' || c >= 0x80)) {
						break;
					}
					q++;
				}
			}
			else if (q > lstart) {
				if (!rspamd_url_two_pass_emit_tld(&st, lstart, q - lstart)) {
					goto out;
				}
			}

			p = q > lstart ? q : lstart;
		}
	}

	/* Flush the remaining static candidates */
	rspamd_url_two_pass_flush_static(&st, -1);

out:
	if (st.matches.spill != NULL) {
		g_array_free(st.matches.spill, TRUE);
	}

	return st.ret;
}

gboolean
rspamd_url_find(rspamd_mempool_t *pool,
				const char *begin, gsize len,
				char **url_str,
				enum rspamd_url_find_type how,
				goffset *url_pos,
				gboolean *prefix_added)
{
	struct url_callback_data cb;
	int ret;

	memset(&cb, 0, sizeof(cb));
	cb.begin = begin;
	cb.end = begin + len;
	cb.how = how;
	cb.pool = pool;

	if (how == RSPAMD_URL_FIND_ALL) {
		ret = rspamd_url_scan_text_full(begin, len, len, rspamd_url_trie_callback, &cb);
	}
	else {
		cb.matchers = url_scanner->matchers_strict;
		ret = rspamd_multipattern_lookup(url_scanner->search_trie_strict,
										 begin, len,
										 rspamd_url_trie_callback, &cb, NULL);
	}

	if (ret) {
		if (url_str) {
			*url_str = cb.url_str;
		}

		if (url_pos) {
			*url_pos = cb.start - begin;
		}

		if (prefix_added) {
			*prefix_added = cb.prefix_added;
		}

		return TRUE;
	}

	return FALSE;
}

gboolean
rspamd_url_find_at_start(rspamd_mempool_t *pool,
						 const char *begin, gsize len,
						 char **url_str)
{
	struct url_callback_data cb;
	/*
	 * An url that starts at `begin` has its scheme, prefix or TLD near to it,
	 * so a match that ends farther is of some other url
	 */
	const gsize near_len = 2 * max_tld_shift;
	gsize scan_len = MIN(len, near_len);

	if (len > near_len) {
		const char *p = begin + 1, *at = memchr(p, '@', len - 1);

		/* But an address is found by its `@`, with everything before it that can be a user name */
		if (at != NULL && at - begin >= near_len) {
			while (p < at && is_mailsafe(*p)) {
				p++;
			}

			if (p == at) {
				scan_len = at + 1 - begin;
			}
		}
	}

	memset(&cb, 0, sizeof(cb));
	cb.begin = begin;
	cb.end = begin + len;
	cb.how = RSPAMD_URL_FIND_ALL;
	cb.pool = pool;

	if (rspamd_url_scan_text_full(begin, len, scan_len, rspamd_url_trie_callback, &cb) &&
		cb.start == begin) {
		*url_str = cb.url_str;

		return TRUE;
	}

	return FALSE;
}

/*
 * Returns the pool to read the next candidate in. A rejected candidate is not used
 * after that, but what it takes in `cb->pool` stays there. That is fine for a few of
 * them, as they are in a usual text, and the others have a pool of their own.
 */
static rspamd_mempool_t *
rspamd_url_candidate_pool(struct url_callback_data *cb)
{
	static const unsigned int max_rejected = 16;
	static const gsize max_used = 256 * 1024;

	if (cb->nrejected < max_rejected) {
		return cb->pool;
	}

	if (cb->candidates_pool != NULL &&
		rspamd_mempool_get_used_size(cb->candidates_pool) > max_used) {
		rspamd_mempool_delete(cb->candidates_pool);
		cb->candidates_pool = NULL;
	}

	if (cb->candidates_pool == NULL) {
		cb->candidates_pool = rspamd_mempool_new_short_lived("url");
	}

	return cb->candidates_pool;
}

/* Makes an url of a candidate, `cb->url_str` is the text of it */
static int
rspamd_url_parse_candidate(struct url_callback_data *cb,
						   const url_match_t *m,
						   rspamd_mempool_t *pool,
						   struct rspamd_url **purl)
{
	struct rspamd_url *url;

	if (m->add_prefix || m->prefix[0] != '\0') {
		cb->len = m->m_len + strlen(m->prefix);
		cb->url_str = rspamd_mempool_alloc(pool, cb->len + 1);
		cb->len = rspamd_snprintf(cb->url_str,
								  cb->len + 1,
								  "%s%*s",
								  m->prefix,
								  (int) m->m_len,
								  m->m_begin);
		cb->prefix_added = TRUE;
	}
	else {
		cb->url_str = rspamd_mempool_alloc(pool, m->m_len + 1);
		cb->len = rspamd_strlcpy(cb->url_str, m->m_begin, m->m_len + 1);
		cb->prefix_added = FALSE;
	}

	url = rspamd_mempool_alloc0(pool, sizeof(struct rspamd_url));
	g_strstrip(cb->url_str);
	*purl = url;

	return rspamd_url_parse(url, cb->url_str,
							strlen(cb->url_str), pool,
							RSPAMD_URL_PARSE_TEXT, cb->lua_state);
}

static int
rspamd_url_trie_generic_callback_common(struct rspamd_multipattern *mp,
										unsigned int strnum,
										int match_start,
										int match_pos,
										const char *text,
										gsize len,
										void *context,
										gboolean multiple)
{
	struct rspamd_url *url;
	struct url_matcher *matcher;
	url_match_t m;
	const char *pos, *newline_pos = NULL;
	struct url_callback_data *cb = context;
	int rc;
	rspamd_mempool_t *pool;

	pos = text + match_pos;

	if (cb->fin > pos) {
		/* Already seen */
		return 0;
	}

	matcher = &g_array_index(cb->matchers, struct url_matcher,
							 strnum);

	if ((matcher->flags & URL_MATCHER_FLAG_NOHTML) && cb->how == RSPAMD_URL_FIND_STRICT) {
		/* Do not try to match non-html like urls in html texts, continue matching */
		return 0;
	}

	memset(&m, 0, sizeof(m));


	/* Find the next newline after our pos */
	if (cb->newlines && cb->newlines->len > 0) {
		newline_pos = g_ptr_array_index(cb->newlines, cb->newline_idx);

		while (pos > newline_pos && cb->newline_idx < cb->newlines->len - 1) {
			cb->newline_idx++;
			newline_pos = g_ptr_array_index(cb->newlines, cb->newline_idx);
		}

		if (pos > newline_pos) {
			newline_pos = NULL;
		}
		if (cb->newline_idx > 0) {
			m.prev_newline_pos = g_ptr_array_index(cb->newlines,
												   cb->newline_idx - 1);
		}
	}

	if (!rspamd_url_trie_is_match(matcher, pos, text + len, newline_pos)) {
		/* Mismatch, continue */
		return 0;
	}

	pos = cb->begin + match_start;
	m.pattern = matcher->pattern;
	m.prefix = matcher->prefix;
	m.add_prefix = FALSE;
	m.m_begin = text + match_start;
	m.m_len = match_pos - match_start;
	m.newline_pos = newline_pos;

	if (matcher->start(cb, pos, &m) &&
		matcher->end(cb, pos, &m)) {
		cb->start = m.m_begin;
		pool = rspamd_url_candidate_pool(cb);
		rc = rspamd_url_parse_candidate(cb, &m, pool, &url);

		if (rc == URI_ERRNO_OK && url->hostlen > 0 && pool != cb->pool) {
			/* This one is a result */
			pool = cb->pool;
			rc = rspamd_url_parse_candidate(cb, &m, pool, &url);
		}

		if (rc == URI_ERRNO_OK && url->hostlen > 0) {
			/* Only an accepted candidate hides the ones that end inside it */
			if (m.m_begin + m.m_len > cb->fin) {
				cb->fin = m.m_begin + m.m_len;
			}

			if (m.fin > cb->fin) {
				cb->fin = m.fin;
			}

			if (cb->prefix_added) {
				url->flags |= RSPAMD_URL_FLAG_SCHEMALESS;
				cb->prefix_added = FALSE;
			}

			if (cb->func) {
				if (!cb->func(url, cb->start - text, (m.m_begin + m.m_len) - text,
							  cb->funcd)) {
					/* We need to stop here in any case! */
					return -1;
				}
			}
		}
		else {
			if (rc != URI_ERRNO_OK) {
				msg_debug_pool_check("extract of url '%s' failed: %s",
									 cb->url_str,
									 rspamd_url_strerror(rc));
			}

			rspamd_url_candidate_rejected(cb, &m);
		}
	}
	else {
		cb->url_str = NULL;
		/* Continue search if no pattern has been found */
		return 0;
	}

	/* Continue search if required (return 0 means continue) */
	if (rc != URI_ERRNO_OK || url->hostlen == 0) {
		/* A rejected candidate is not a result */
		return 0;
	}

	return !multiple;
}

static int
rspamd_url_trie_generic_callback_multiple(struct rspamd_multipattern *mp,
										  unsigned int strnum,
										  int match_start,
										  int match_pos,
										  const char *text,
										  gsize len,
										  void *context)
{
	return rspamd_url_trie_generic_callback_common(mp, strnum, match_start,
												   match_pos, text, len, context, TRUE);
}

static int
rspamd_url_trie_generic_callback_single(struct rspamd_multipattern *mp,
										unsigned int strnum,
										int match_start,
										int match_pos,
										const char *text,
										gsize len,
										void *context)
{
	return rspamd_url_trie_generic_callback_common(mp, strnum, match_start,
												   match_pos, text, len, context, FALSE);
}

struct rspamd_url_mimepart_cbdata {
	struct rspamd_task *task;
	struct rspamd_mime_text_part *part;
	gsize url_len;
	uint16_t *cur_url_order; /* Global ordering */
	uint16_t cur_part_order; /* Per part ordering */
	uint32_t parent_flags;   /* Flags from outer URL to propagate to query URLs */
};

static inline void
rspamd_mime_part_add_url(struct rspamd_mime_part *part, struct rspamd_url *url)
{
	if (part && part->urls) {
		g_ptr_array_add(part->urls, url);
	}
}

static gboolean
rspamd_url_query_callback(struct rspamd_url *url, gsize start_offset,
						  gsize end_offset, gpointer ud)
{
	struct rspamd_url_mimepart_cbdata *cbd =
		(struct rspamd_url_mimepart_cbdata *) ud;
	struct rspamd_task *task;

	task = cbd->task;

	if (url->protocol == PROTOCOL_MAILTO) {
		if (url->userlen == 0) {
			return FALSE;
		}
	}
	/* Also check max urls */
	if (cbd->task->cfg && cbd->task->cfg->max_urls > 0) {
		if (kh_size(MESSAGE_FIELD(task, urls)) >= cbd->task->cfg->max_urls) {
			/* Once for a message: each of its remaining urls gets here */
			if (rspamd_url_note_limit_reached(task->task_pool)) {
				msg_err_task("message has too many URLs, we cannot process more: "
							 "%d urls extracted ",
							 (unsigned int) kh_size(MESSAGE_FIELD(task, urls)));
			}

			return FALSE;
		}
	}

	url->flags |= RSPAMD_URL_FLAG_QUERY;

	/* Propagate source/classification flags from the parent (outer) URL */
	url->flags |= (cbd->parent_flags & RSPAMD_URL_FLAG_PROPAGATE_MASK);

	rspamd_mime_part_add_url(cbd->part ? cbd->part->mime_part : NULL, url);

	if (rspamd_url_set_add_or_increase(MESSAGE_FIELD(task, urls), url, false,
									   task->cfg ? task->cfg->max_urls : 0)) {

		url->part_order = cbd->cur_part_order++;

		if (cbd->cur_url_order) {
			url->order = (*cbd->cur_url_order)++;
		}
	}

	return TRUE;
}

static gboolean
rspamd_url_text_part_callback(struct rspamd_url *url, gsize start_offset,
							  gsize end_offset, gpointer ud)
{
	struct rspamd_url_mimepart_cbdata *cbd =
		(struct rspamd_url_mimepart_cbdata *) ud;
	struct rspamd_process_exception *ex;
	struct rspamd_task *task;

	task = cbd->task;
	ex = rspamd_mempool_alloc0(task->task_pool, sizeof(struct rspamd_process_exception));

	ex->pos = start_offset;
	ex->len = end_offset - start_offset;
	ex->type = RSPAMD_EXCEPTION_URL;
	ex->ptr = url;

	cbd->url_len += ex->len;

	if (cbd->part->utf_stripped_content &&
		cbd->url_len > cbd->part->utf_stripped_content->len * 10) {
		/* Absurd case, stop here now */
		msg_err_task("part has too many URLs, we cannot process more: %z url len; "
					 "%d stripped content length",
					 cbd->url_len, cbd->part->utf_stripped_content->len);

		return FALSE;
	}

	if (url->protocol == PROTOCOL_MAILTO) {
		if (url->userlen == 0) {
			return FALSE;
		}
	}
	/* Also check max urls */
	if (cbd->task->cfg && cbd->task->cfg->max_urls > 0) {
		if (kh_size(MESSAGE_FIELD(task, urls)) >= cbd->task->cfg->max_urls) {
			/* Once for a message: each of its remaining urls gets here */
			if (rspamd_url_note_limit_reached(task->task_pool)) {
				msg_err_task("message has too many URLs, we cannot process more: "
							 "%d urls extracted ",
							 (unsigned int) kh_size(MESSAGE_FIELD(task, urls)));
			}

			return FALSE;
		}
	}

	/*
	 * For computed/virtual parts (e.g., text extracted from PDF), use CONTENT flag
	 * instead of FROM_TEXT. These URLs may be clickable links in the original document
	 * rather than plain text URLs.
	 */
	if (cbd->part->mime_part->flags & RSPAMD_MIME_PART_COMPUTED) {
		url->flags |= RSPAMD_URL_FLAG_CONTENT;
	}
	else {
		url->flags |= RSPAMD_URL_FLAG_FROM_TEXT;
	}

	rspamd_mime_part_add_url(cbd->part ? cbd->part->mime_part : NULL, url);

	if (rspamd_url_set_add_or_increase(MESSAGE_FIELD(task, urls), url, false,
									   task->cfg ? task->cfg->max_urls : 0)) {
		url->part_order = cbd->cur_part_order++;

		if (cbd->cur_url_order) {
			url->order = (*cbd->cur_url_order)++;
		}
	}

	cbd->part->exceptions = g_list_prepend(
		cbd->part->exceptions,
		ex);

	/* We also search the query for additional url inside */
	if (url->querylen > 0) {
		struct rspamd_url_mimepart_cbdata qcbd = *cbd;
		qcbd.parent_flags = url->flags;
		rspamd_url_find_in_query(task->task_pool, url,
								 RSPAMD_URL_FIND_ALL,
								 rspamd_url_query_callback, &qcbd,
								 task->cfg ? task->cfg->lua_state : NULL);
	}

	return TRUE;
}

void rspamd_url_text_extract(rspamd_mempool_t *pool,
							 struct rspamd_task *task,
							 struct rspamd_mime_text_part *part,
							 uint16_t *cur_url_order,
							 enum rspamd_url_find_type how)
{
	struct rspamd_url_mimepart_cbdata mcbd;

	if (part->utf_stripped_content == NULL || part->utf_stripped_content->len == 0) {
		msg_warn_task("got empty text part");
		return;
	}

	mcbd.task = task;
	mcbd.part = part;
	mcbd.url_len = 0;
	mcbd.cur_url_order = cur_url_order;
	mcbd.cur_part_order = 0;

	rspamd_url_find_multiple(task->task_pool, part->utf_stripped_content->data,
							 part->utf_stripped_content->len, how, part->newlines,
							 rspamd_url_text_part_callback, &mcbd,
							 task->cfg ? task->cfg->lua_state : NULL);
}

void rspamd_url_find_multiple(rspamd_mempool_t *pool,
							  const char *in,
							  gsize inlen,
							  enum rspamd_url_find_type how,
							  GPtrArray *nlines,
							  url_insert_function func,
							  gpointer ud,
							  void *lua_state)
{
	struct url_callback_data cb;

	g_assert(in != NULL);

	if (inlen == 0) {
		inlen = strlen(in);
	}

	memset(&cb, 0, sizeof(cb));
	cb.begin = in;
	cb.end = in + inlen;
	cb.how = how;
	cb.pool = pool;
	cb.lua_state = lua_state;

	cb.funcd = ud;
	cb.func = func;
	cb.newlines = nlines;

	if (how == RSPAMD_URL_FIND_ALL) {
		rspamd_url_scan_text_full(in, inlen, inlen,
								  rspamd_url_trie_generic_callback_multiple, &cb);
	}
	else {
		cb.matchers = url_scanner->matchers_strict;
		rspamd_multipattern_lookup(url_scanner->search_trie_strict,
								   in, inlen,
								   rspamd_url_trie_generic_callback_multiple, &cb, NULL);
	}

	if (cb.candidates_pool != NULL) {
		rspamd_mempool_delete(cb.candidates_pool);
	}
}

static void rspamd_url_find_in_query_depth(rspamd_mempool_t *pool,
										   struct rspamd_url *url,
										   enum rspamd_url_find_type how,
										   url_insert_function func,
										   gpointer ud,
										   void *lua_state,
										   unsigned int depth);

struct rspamd_url_query_count_cbd {
	rspamd_mempool_t *pool;
	enum rspamd_url_find_type how;
	url_insert_function func;
	gpointer ud;
	void *lua_state;
	unsigned int depth;
	unsigned int count;
};

static gboolean
rspamd_url_query_count_cb(struct rspamd_url *url, gsize start_offset,
						  gsize end_offset, gpointer ud)
{
	struct rspamd_url_query_count_cbd *cbd =
		(struct rspamd_url_query_count_cbd *) ud;
	gboolean ret;

	cbd->count++;
	ret = cbd->func(url, start_offset, end_offset, cbd->ud);

	/* Recurse into the extracted URL's own query to unwrap nested (properly
	 * escaped) targets, bounded by the nesting limit. Stop if the insert
	 * callback bailed (e.g. max_urls reached). */
	if (ret && cbd->depth + 1 < RSPAMD_URL_QUERY_MAX_NESTING &&
		url->querylen > 0) {
		rspamd_url_find_in_query_depth(cbd->pool, url, cbd->how, cbd->func,
									   cbd->ud, cbd->lua_state, cbd->depth + 1);
	}

	return ret;
}

void rspamd_url_query_foreach_embedded(rspamd_mempool_t *pool,
									   struct rspamd_url *url,
									   enum rspamd_url_find_type how,
									   url_insert_function func,
									   gpointer ud,
									   void *lua_state)
{
	const char *raw, *query, *end, *p, *c;

	if (url->raw == NULL || url->rawlen == 0) {
		return;
	}

	/*
	 * Use the raw (percent-encoded) query: an embedded URL's own separators are
	 * %26/%3B there, so splitting on literal '&'/';' bounds it to its parameter
	 * instead of greedily reading into the following parameters.
	 */
	raw = url->raw;
	query = memchr(raw, '?', url->rawlen);
	if (query == NULL) {
		return;
	}
	query++; /* skip '?' */
	end = raw + url->rawlen;

	{
		const char *frag = memchr(query, '#', end - query);
		if (frag != NULL) {
			end = frag;
		}
	}

	/*
	 * Worst case the whole query decodes into one buffer; each parameter writes
	 * into its own non-overlapping slot, so rspamd_url_parse can safely keep
	 * raw pointers into it (the buffer lives for the pool's lifetime). Lazy
	 * alloc keeps queries with no embedded URL paying nothing.
	 */
	const gsize query_total = (gsize) (end - query);
	char *scratch = NULL;
	gsize scratch_off = 0;

	p = query;
	c = query;
	while (p <= end) {
		if (p == end || *p == '&' || *p == ';') {
			if (p > c) {
				/*
				 * Parameter [c, p): scan the value after the first '=', but
				 * only when the part before '=' looks like a parameter key.
				 * A bare embedded URL is its own parameter and can contain
				 * '=' itself (e.g. base64 padding in the path), so a prefix
				 * with URL structure characters means there is no key and
				 * the whole parameter must be scanned.
				 */
				const char *eq = memchr(c, '=', p - c);
				const char *vstart = c;

				if (eq != NULL &&
					rspamd_memcspn(c, eq - c, ":/", 2) == (gsize) (eq - c)) {
					vstart = eq + 1;
				}

				gsize vlen = p - vstart;

				if (vlen > 0) {
					if (scratch == NULL) {
						scratch = rspamd_mempool_alloc(pool, query_total + 1);
					}
					char *slot = scratch + scratch_off;
					gsize dlen = rspamd_url_decode(slot, vstart, vlen);
					slot[dlen] = '\0';
					rspamd_url_find_multiple(pool, slot, dlen, how, NULL,
											 func, ud, lua_state);
					scratch_off += dlen + 1;
				}
			}
			c = p + 1;
		}
		p++;
	}
}

static void rspamd_url_find_in_query_depth(rspamd_mempool_t *pool,
										   struct rspamd_url *url,
										   enum rspamd_url_find_type how,
										   url_insert_function func,
										   gpointer ud,
										   void *lua_state,
										   unsigned int depth)
{
	struct rspamd_url_query_count_cbd cbd = {pool, how, func, ud, lua_state,
											 depth, 0};

	rspamd_url_query_foreach_embedded(pool, url, how,
									  rspamd_url_query_count_cb, &cbd, lua_state);

	/* Record how many URLs are embedded in this URL's query. */
	if (cbd.count > 0) {
		if (url->ext == NULL) {
			url->ext = rspamd_mempool_alloc0_type(pool, struct rspamd_url_ext);
		}
		url->ext->query_embedded_urls =
			cbd.count > UINT16_MAX ? UINT16_MAX : (uint16_t) cbd.count;
	}
}

void rspamd_url_find_in_query(rspamd_mempool_t *pool,
							  struct rspamd_url *url,
							  enum rspamd_url_find_type how,
							  url_insert_function func,
							  gpointer ud,
							  void *lua_state)
{
	rspamd_url_find_in_query_depth(pool, url, how, func, ud, lua_state, 0);
}

void rspamd_url_find_single(rspamd_mempool_t *pool,
							const char *in,
							gsize inlen,
							enum rspamd_url_find_type how,
							url_insert_function func,
							gpointer ud)
{
	struct url_callback_data cb;

	g_assert(in != NULL);

	if (inlen == 0) {
		inlen = strlen(in);
	}

	/*
	 * We might have a situation when we need to parse URLs on config file
	 * parsing, but there is no valid url_scanner loaded. Hence, we just load
	 * some defaults and it should be fine...
	 */
	if (url_scanner == NULL) {
		rspamd_url_init(NULL);
	}

	memset(&cb, 0, sizeof(cb));
	cb.begin = in;
	cb.end = in + inlen;
	cb.how = how;
	cb.pool = pool;

	cb.funcd = ud;
	cb.func = func;

	if (how == RSPAMD_URL_FIND_ALL) {
		rspamd_url_scan_text_full(in, inlen, inlen,
								  rspamd_url_trie_generic_callback_single, &cb);
	}
	else {
		cb.matchers = url_scanner->matchers_strict;
		rspamd_multipattern_lookup(url_scanner->search_trie_strict,
								   in, inlen,
								   rspamd_url_trie_generic_callback_single, &cb, NULL);
	}

	if (cb.candidates_pool != NULL) {
		rspamd_mempool_delete(cb.candidates_pool);
	}
}


struct rspamd_url_subject_query_cbd {
	struct rspamd_task *task;
	uint32_t parent_flags;
};

static gboolean
rspamd_url_subject_query_callback(struct rspamd_url *query_url, gsize start_offset,
								  gsize end_offset, gpointer ud)
{
	struct rspamd_url_subject_query_cbd *cbd = ud;
	struct rspamd_task *task = cbd->task;

	if (query_url->hostlen == 0) {
		return TRUE;
	}

	query_url->flags |= RSPAMD_URL_FLAG_QUERY;
	/* Propagate source/classification flags from the parent URL */
	query_url->flags |= (cbd->parent_flags & RSPAMD_URL_FLAG_PROPAGATE_MASK);

	if (query_url->protocol == PROTOCOL_MAILTO && query_url->userlen == 0) {
		return TRUE;
	}

	rspamd_url_set_add_or_increase(MESSAGE_FIELD(task, urls), query_url, false,
								   task->cfg ? task->cfg->max_urls : 0);

	return TRUE;
}

gboolean
rspamd_url_task_subject_callback(struct rspamd_url *url, gsize start_offset,
								 gsize end_offset, gpointer ud)
{
	struct rspamd_task *task = ud;

	/* It is just a displayed URL, we should not check it for certain things */
	url->flags |= RSPAMD_URL_FLAG_HTML_DISPLAYED | RSPAMD_URL_FLAG_SUBJECT;

	if (url->protocol == PROTOCOL_MAILTO) {
		if (url->userlen == 0) {
			return FALSE;
		}
	}

	rspamd_url_set_add_or_increase(MESSAGE_FIELD(task, urls), url, false,
								   task->cfg ? task->cfg->max_urls : 0);

	/* We also search the query for additional url inside */
	if (url->querylen > 0) {
		struct rspamd_url_subject_query_cbd qcbd = {
			.task = task,
			.parent_flags = url->flags,
		};
		rspamd_url_find_in_query(task->task_pool, url,
								 RSPAMD_URL_FIND_ALL,
								 rspamd_url_subject_query_callback, &qcbd,
								 task->cfg ? task->cfg->lua_state : NULL);
	}

	return TRUE;
}

static inline khint_t
rspamd_url_hash(struct rspamd_url *url)
{
	/*
	 * URLs are chosen by the sender: a per-process random seed keeps them
	 * from being prepared to collide in the URL sets
	 */
	if (url->urllen > 0) {
		return (khint_t) rspamd_cryptobox_fast_hash(url->string, url->urllen,
													rspamd_hash_seed_secure());
	}

	return 0;
}

static inline khint_t
rspamd_url_host_hash(struct rspamd_url *url)
{
	if (url->hostlen > 0) {
		return (khint_t) rspamd_cryptobox_fast_hash(rspamd_url_host_unsafe(url),
													url->hostlen,
													rspamd_hash_seed_secure());
	}

	return 0;
}

/* Compare two emails for building emails tree */
static inline bool
rspamd_emails_cmp(struct rspamd_url *u1, struct rspamd_url *u2)
{
	int r;

	if (u1->hostlen != u2->hostlen || u1->hostlen == 0) {
		return FALSE;
	}
	else {
		if ((r = rspamd_lc_cmp(rspamd_url_host_unsafe(u1),
							   rspamd_url_host_unsafe(u2), u1->hostlen)) == 0) {
			if (u1->userlen != u2->userlen || u1->userlen == 0) {
				return FALSE;
			}
			else {
				return (rspamd_lc_cmp(rspamd_url_user_unsafe(u1),
									  rspamd_url_user_unsafe(u2),
									  u1->userlen) == 0);
			}
		}
		else {
			return r == 0;
		}
	}

	return FALSE;
}

static inline bool
rspamd_urls_cmp(struct rspamd_url *u1, struct rspamd_url *u2)
{
	int r = 0;

	if (u1->protocol != u2->protocol || u1->urllen != u2->urllen) {
		return false;
	}
	else {
		if (u1->protocol & PROTOCOL_MAILTO) {
			return rspamd_emails_cmp(u1, u2);
		}

		r = memcmp(u1->string, u2->string, u1->urllen);
	}

	return r == 0;
}

static inline bool
rspamd_urls_host_cmp(struct rspamd_url *u1, struct rspamd_url *u2)
{
	int r = 0;

	if (u1->hostlen != u2->hostlen) {
		return false;
	}
	else {
		r = memcmp(rspamd_url_host_unsafe(u1), rspamd_url_host_unsafe(u2),
				   u1->hostlen);
	}

	return r == 0;
}

gsize rspamd_url_decode(char *dst, const char *src, gsize size)
{
	char *d, ch, c, decoded;
	const char *s;
	enum {
		sw_usual = 0,
		sw_quoted,
		sw_quoted_second
	} state;

	d = dst;
	s = src;

	state = 0;
	decoded = 0;

	while (size--) {

		ch = *s++;

		switch (state) {
		case sw_usual:

			if (ch == '%') {
				state = sw_quoted;
				break;
			}
			else if (ch == '+') {
				*d++ = ' ';
			}
			else {
				*d++ = ch;
			}
			break;

		case sw_quoted:

			if (ch >= '0' && ch <= '9') {
				decoded = (ch - '0');
				state = sw_quoted_second;
				break;
			}

			c = (ch | 0x20);
			if (c >= 'a' && c <= 'f') {
				decoded = (c - 'a' + 10);
				state = sw_quoted_second;
				break;
			}

			/* the invalid quoted character */

			state = sw_usual;

			*d++ = ch;

			break;

		case sw_quoted_second:

			state = sw_usual;

			if (ch >= '0' && ch <= '9') {
				ch = ((decoded << 4) + ch - '0');
				*d++ = ch;

				break;
			}

			c = (u_char) (ch | 0x20);
			if (c >= 'a' && c <= 'f') {
				ch = ((decoded << 4) + c - 'a' + 10);

				*d++ = ch;
				break;
			}

			/* the invalid quoted character */
			break;
		}
	}

	return (d - dst);
}

enum rspamd_url_char_class {
	RSPAMD_URL_UNRESERVED = (1 << 0),
	RSPAMD_URL_SUBDELIM = (1 << 1),
	RSPAMD_URL_PATHSAFE = (1 << 2),
	RSPAMD_URL_QUERYSAFE = (1 << 3),
	RSPAMD_URL_FRAGMENTSAFE = (1 << 4),
	RSPAMD_URL_HOSTSAFE = (1 << 5),
	RSPAMD_URL_USERSAFE = (1 << 6),
};

#define RSPAMD_URL_FLAGS_HOSTSAFE (RSPAMD_URL_UNRESERVED | RSPAMD_URL_HOSTSAFE | RSPAMD_URL_SUBDELIM)
#define RSPAMD_URL_FLAGS_USERSAFE (RSPAMD_URL_UNRESERVED | RSPAMD_URL_USERSAFE | RSPAMD_URL_SUBDELIM)
#define RSPAMD_URL_FLAGS_PATHSAFE (RSPAMD_URL_UNRESERVED | RSPAMD_URL_PATHSAFE | RSPAMD_URL_SUBDELIM)
#define RSPAMD_URL_FLAGS_QUERYSAFE (RSPAMD_URL_UNRESERVED | RSPAMD_URL_QUERYSAFE | RSPAMD_URL_SUBDELIM)
#define RSPAMD_URL_FLAGS_FRAGMENTSAFE (RSPAMD_URL_UNRESERVED | RSPAMD_URL_FRAGMENTSAFE | RSPAMD_URL_SUBDELIM)

static const unsigned char rspamd_url_encoding_classes[256] = {
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0 /*   */, RSPAMD_URL_SUBDELIM /* ! */, 0 /* " */, 0 /* # */,
	RSPAMD_URL_SUBDELIM /* $ */, 0 /* % */, RSPAMD_URL_SUBDELIM /* & */,
	RSPAMD_URL_SUBDELIM /* ' */, RSPAMD_URL_SUBDELIM /* ( */,
	RSPAMD_URL_SUBDELIM /* ) */, RSPAMD_URL_SUBDELIM /* * */,
	RSPAMD_URL_SUBDELIM /* + */, RSPAMD_URL_SUBDELIM /* , */,
	RSPAMD_URL_UNRESERVED /* - */, RSPAMD_URL_UNRESERVED /* . */,
	RSPAMD_URL_PATHSAFE | RSPAMD_URL_QUERYSAFE | RSPAMD_URL_FRAGMENTSAFE /* / */,
	RSPAMD_URL_UNRESERVED /* 0 */, RSPAMD_URL_UNRESERVED /* 1 */,
	RSPAMD_URL_UNRESERVED /* 2 */, RSPAMD_URL_UNRESERVED /* 3 */,
	RSPAMD_URL_UNRESERVED /* 4 */, RSPAMD_URL_UNRESERVED /* 5 */,
	RSPAMD_URL_UNRESERVED /* 6 */, RSPAMD_URL_UNRESERVED /* 7 */,
	RSPAMD_URL_UNRESERVED /* 8 */, RSPAMD_URL_UNRESERVED /* 9 */,
	RSPAMD_URL_USERSAFE | RSPAMD_URL_HOSTSAFE | RSPAMD_URL_PATHSAFE | RSPAMD_URL_QUERYSAFE | RSPAMD_URL_FRAGMENTSAFE /* : */,
	RSPAMD_URL_SUBDELIM /* ; */, 0 /* < */, RSPAMD_URL_SUBDELIM /* = */, 0 /* > */,
	RSPAMD_URL_QUERYSAFE | RSPAMD_URL_FRAGMENTSAFE /* ? */,
	RSPAMD_URL_PATHSAFE | RSPAMD_URL_QUERYSAFE | RSPAMD_URL_FRAGMENTSAFE /* @ */,
	RSPAMD_URL_UNRESERVED /* A */, RSPAMD_URL_UNRESERVED /* B */,
	RSPAMD_URL_UNRESERVED /* C */, RSPAMD_URL_UNRESERVED /* D */,
	RSPAMD_URL_UNRESERVED /* E */, RSPAMD_URL_UNRESERVED /* F */,
	RSPAMD_URL_UNRESERVED /* G */, RSPAMD_URL_UNRESERVED /* H */,
	RSPAMD_URL_UNRESERVED /* I */, RSPAMD_URL_UNRESERVED /* J */,
	RSPAMD_URL_UNRESERVED /* K */, RSPAMD_URL_UNRESERVED /* L */,
	RSPAMD_URL_UNRESERVED /* M */, RSPAMD_URL_UNRESERVED /* N */,
	RSPAMD_URL_UNRESERVED /* O */, RSPAMD_URL_UNRESERVED /* P */,
	RSPAMD_URL_UNRESERVED /* Q */, RSPAMD_URL_UNRESERVED /* R */,
	RSPAMD_URL_UNRESERVED /* S */, RSPAMD_URL_UNRESERVED /* T */,
	RSPAMD_URL_UNRESERVED /* U */, RSPAMD_URL_UNRESERVED /* V */,
	RSPAMD_URL_UNRESERVED /* W */, RSPAMD_URL_UNRESERVED /* X */,
	RSPAMD_URL_UNRESERVED /* Y */, RSPAMD_URL_UNRESERVED /* Z */,
	RSPAMD_URL_HOSTSAFE /* [ */, 0 /* \ */, RSPAMD_URL_HOSTSAFE /* ] */, 0 /* ^ */,
	RSPAMD_URL_UNRESERVED /* _ */, 0 /* ` */, RSPAMD_URL_UNRESERVED /* a */,
	RSPAMD_URL_UNRESERVED /* b */, RSPAMD_URL_UNRESERVED /* c */,
	RSPAMD_URL_UNRESERVED /* d */, RSPAMD_URL_UNRESERVED /* e */,
	RSPAMD_URL_UNRESERVED /* f */, RSPAMD_URL_UNRESERVED /* g */,
	RSPAMD_URL_UNRESERVED /* h */, RSPAMD_URL_UNRESERVED /* i */,
	RSPAMD_URL_UNRESERVED /* j */, RSPAMD_URL_UNRESERVED /* k */,
	RSPAMD_URL_UNRESERVED /* l */, RSPAMD_URL_UNRESERVED /* m */,
	RSPAMD_URL_UNRESERVED /* n */, RSPAMD_URL_UNRESERVED /* o */,
	RSPAMD_URL_UNRESERVED /* p */, RSPAMD_URL_UNRESERVED /* q */,
	RSPAMD_URL_UNRESERVED /* r */, RSPAMD_URL_UNRESERVED /* s */,
	RSPAMD_URL_UNRESERVED /* t */, RSPAMD_URL_UNRESERVED /* u */,
	RSPAMD_URL_UNRESERVED /* v */, RSPAMD_URL_UNRESERVED /* w */,
	RSPAMD_URL_UNRESERVED /* x */, RSPAMD_URL_UNRESERVED /* y */,
	RSPAMD_URL_UNRESERVED /* z */, 0 /* { */, 0 /* | */, 0 /* } */,
	RSPAMD_URL_UNRESERVED /* ~ */, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0};

#define CHECK_URL_COMPONENT(beg, len, flags)                                              \
	do {                                                                                  \
		for (i = 0; i < (len); i++) {                                                     \
			if ((rspamd_url_encoding_classes[(unsigned char) (beg)[i]] & (flags)) == 0) { \
				dlen += 2;                                                                \
			}                                                                             \
		}                                                                                 \
	} while (0)

#define ENCODE_URL_COMPONENT(beg, len, flags)                                             \
	do {                                                                                  \
		for (i = 0; i < (len) && dend > d; i++) {                                         \
			if ((rspamd_url_encoding_classes[(unsigned char) (beg)[i]] & (flags)) == 0) { \
				*d++ = '%';                                                               \
				*d++ = hexdigests[(unsigned char) ((beg)[i] >> 4) & 0xf];                 \
				*d++ = hexdigests[(unsigned char) (beg)[i] & 0xf];                        \
			}                                                                             \
			else {                                                                        \
				*d++ = (beg)[i];                                                          \
			}                                                                             \
		}                                                                                 \
	} while (0)

const char *
rspamd_url_encode(struct rspamd_url *url, gsize *pdlen,
				  rspamd_mempool_t *pool)
{
	unsigned char *dest, *d, *dend;
	static const char hexdigests[] = "0123456789ABCDEF";
	unsigned int i;
	gsize dlen = 0;

	g_assert(pdlen != NULL && url != NULL && pool != NULL);

	CHECK_URL_COMPONENT(rspamd_url_host_unsafe(url), url->hostlen,
						RSPAMD_URL_FLAGS_HOSTSAFE);
	CHECK_URL_COMPONENT(rspamd_url_user_unsafe(url), url->userlen,
						RSPAMD_URL_FLAGS_USERSAFE);
	CHECK_URL_COMPONENT(rspamd_url_data_unsafe(url), url->datalen,
						RSPAMD_URL_FLAGS_PATHSAFE);
	CHECK_URL_COMPONENT(rspamd_url_query_unsafe(url), url->querylen,
						RSPAMD_URL_FLAGS_QUERYSAFE);
	CHECK_URL_COMPONENT(rspamd_url_fragment_unsafe(url), url->fragmentlen,
						RSPAMD_URL_FLAGS_FRAGMENTSAFE);

	if (dlen == 0) {
		*pdlen = url->urllen;

		return url->string;
	}

	/* Need to encode */
	dlen += url->urllen + sizeof("telephone://"); /* Protocol hack */
	dest = rspamd_mempool_alloc(pool, dlen + 1);
	d = dest;
	dend = d + dlen;

	if (url->protocollen > 0) {
		if (!(url->protocol & PROTOCOL_UNKNOWN)) {
			const char *known_proto = rspamd_url_protocol_name(url->protocol);
			d += rspamd_snprintf((char *) d, dend - d,
								 "%s://",
								 known_proto);
		}
		else {
			d += rspamd_snprintf((char *) d, dend - d,
								 "%*s://",
								 (int) url->protocollen, url->string);
		}
	}
	else {
		d += rspamd_snprintf((char *) d, dend - d, "http://");
	}

	if (url->userlen > 0) {
		ENCODE_URL_COMPONENT(rspamd_url_user_unsafe(url), url->userlen,
							 RSPAMD_URL_FLAGS_USERSAFE);
		*d++ = '@';
	}

	/* An address of IPv6 is stored without its brackets */
	const gboolean in_brackets = url->hostlen > 0 && url->hostshift > 0 &&
								 url->string[url->hostshift - 1] == '[';

	if (in_brackets) {
		*d++ = '[';
	}

	ENCODE_URL_COMPONENT(rspamd_url_host_unsafe(url), url->hostlen,
						 RSPAMD_URL_FLAGS_HOSTSAFE);

	if (in_brackets) {
		*d++ = ']';
	}

	if ((url->flags & RSPAMD_URL_FLAG_HAS_PORT) && url->ext) {
		d += rspamd_snprintf((char *) d, dend - d, ":%ud", (unsigned int) url->ext->port);
	}

	if (url->datalen > 0) {
		*d++ = '/';
		ENCODE_URL_COMPONENT(rspamd_url_data_unsafe(url), url->datalen,
							 RSPAMD_URL_FLAGS_PATHSAFE);
	}

	if (url->querylen > 0) {
		*d++ = '?';
		ENCODE_URL_COMPONENT(rspamd_url_query_unsafe(url), url->querylen,
							 RSPAMD_URL_FLAGS_QUERYSAFE);
	}

	if (url->fragmentlen > 0) {
		*d++ = '#';
		ENCODE_URL_COMPONENT(rspamd_url_fragment_unsafe(url), url->fragmentlen,
							 RSPAMD_URL_FLAGS_FRAGMENTSAFE);
	}

	*pdlen = (d - dest);

	return (const char *) dest;
}

gboolean
rspamd_url_is_domain(int c)
{
	return is_domain((unsigned char) c);
}

const char *
rspamd_url_protocol_name(enum rspamd_url_protocol proto)
{
	const char *ret = "unknown";

	switch (proto) {
	case PROTOCOL_HTTP:
		ret = "http";
		break;
	case PROTOCOL_HTTPS:
		ret = "https";
		break;
	case PROTOCOL_FTP:
		ret = "ftp";
		break;
	case PROTOCOL_FILE:
		ret = "file";
		break;
	case PROTOCOL_MAILTO:
		ret = "mailto";
		break;
	case PROTOCOL_TELEPHONE:
		ret = "telephone";
		break;
	default:
		break;
	}

	return ret;
}

enum rspamd_url_protocol
rspamd_url_protocol_from_string(const char *str)
{
	enum rspamd_url_protocol ret = PROTOCOL_UNKNOWN;

	if (strcmp(str, "http") == 0) {
		ret = PROTOCOL_HTTP;
	}
	else if (strcmp(str, "https") == 0) {
		ret = PROTOCOL_HTTPS;
	}
	else if (strcmp(str, "mailto") == 0) {
		ret = PROTOCOL_MAILTO;
	}
	else if (strcmp(str, "ftp") == 0) {
		ret = PROTOCOL_FTP;
	}
	else if (strcmp(str, "file") == 0) {
		ret = PROTOCOL_FILE;
	}
	else if (strcmp(str, "telephone") == 0) {
		ret = PROTOCOL_TELEPHONE;
	}

	return ret;
}


bool rspamd_url_note_limit_reached(rspamd_mempool_t *pool)
{
	if (pool == NULL ||
		rspamd_mempool_get_variable(pool, RSPAMD_MEMPOOL_URLS_LIMIT_REACHED) != NULL) {
		return false;
	}

	rspamd_mempool_set_variable(pool, RSPAMD_MEMPOOL_URLS_LIMIT_REACHED,
								(gpointer) "1", NULL);

	return true;
}

bool rspamd_url_set_add_or_increase(khash_t(rspamd_url_hash) * set,
									struct rspamd_url *u,
									bool enforce_replace,
									unsigned int max_urls)
{
	khiter_t k;
	int r;

	k = kh_get(rspamd_url_hash, set, u);

	if (k != kh_end(set)) {
		/* Existing url */
		struct rspamd_url *ex = kh_key(set, k);
#define SUSPICIOUS_URL_FLAGS (RSPAMD_URL_FLAG_PHISHED | RSPAMD_URL_FLAG_OBSCURED | RSPAMD_URL_FLAG_ZW_SPACES)
		if (!(u->flags & RSPAMD_URL_FLAG_IMAGE)) {
			/* Seen not only as an image source: it is no image url any more */
			ex->flags &= ~RSPAMD_URL_FLAG_IMAGE;
		}

		if (enforce_replace) {
			kh_key(set, k) = u;
			u->count++;
		}
		else {
			if (u->flags & SUSPICIOUS_URL_FLAGS) {
				if (!(ex->flags & SUSPICIOUS_URL_FLAGS)) {
					/* Propagate new url to an old one */
					kh_key(set, k) = u;
					u->count++;
				}
				else {
					ex->count++;
				}
			}
			else {
				ex->count++;
			}
		}

		return false;
	}
	else {
		if (max_urls > 0 && kh_size(set) >= max_urls) {
			/* The set is full, silently reject the new url */
			return false;
		}

		k = kh_put(rspamd_url_hash, set, u, &r);
	}

	return true;
}

const char *
rspamd_url_get_visible_part(const struct rspamd_url *url)
{
	struct rspamd_url_visible_part *visible = url->ext ? url->ext->visible_part : NULL;

	if (visible == NULL) {
		return NULL;
	}

	if (!visible->is_normalised) {
		rspamd_normalise_unicode_inplace(visible->begin, &visible->len);
		/* Normalisation can only shrink the text */
		visible->begin[visible->len] = '\0';
		visible->is_normalised = TRUE;
	}

	return visible->begin;
}

struct rspamd_url *
rspamd_url_set_get(khash_t(rspamd_url_hash) * set, struct rspamd_url *u)
{
	khiter_t k;

	if (set) {
		k = kh_get(rspamd_url_hash, set, u);

		if (k != kh_end(set)) {
			return kh_key(set, k);
		}
	}

	return NULL;
}

struct rspamd_url *
rspamd_url_set_add_or_return(khash_t(rspamd_url_hash) * set,
							 struct rspamd_url *u,
							 unsigned int max_urls)
{
	khiter_t k;
	int r;

	if (set) {
		k = kh_get(rspamd_url_hash, set, u);

		if (k != kh_end(set)) {
			return kh_key(set, k);
		}
		else {
			if (max_urls > 0 && kh_size(set) >= max_urls) {
				/* The set is full, reject the new url */
				return NULL;
			}

			k = kh_put(rspamd_url_hash, set, u, &r);

			return kh_key(set, k);
		}
	}

	return NULL;
}

bool rspamd_url_host_set_add(khash_t(rspamd_url_host_hash) * set,
							 struct rspamd_url *u)
{
	int r;

	if (set) {
		kh_put(rspamd_url_host_hash, set, u, &r);

		if (r == 0) {
			return false;
		}

		return true;
	}

	return false;
}

bool rspamd_url_set_has(khash_t(rspamd_url_hash) * set, struct rspamd_url *u)
{
	khiter_t k;

	if (set) {
		k = kh_get(rspamd_url_hash, set, u);

		if (k == kh_end(set)) {
			return false;
		}

		return true;
	}

	return false;
}

bool rspamd_url_host_set_has(khash_t(rspamd_url_host_hash) * set, struct rspamd_url *u)
{
	khiter_t k;

	if (set) {
		k = kh_get(rspamd_url_host_hash, set, u);

		if (k == kh_end(set)) {
			return false;
		}

		return true;
	}

	return false;
}

bool rspamd_url_flag_from_string(const char *str, int *flag)
{
	int h = rspamd_cryptobox_fast_hash_specific(RSPAMD_CRYPTOBOX_HASHFAST_INDEPENDENT,
												str, strlen(str), 0);

	for (int i = 0; i < G_N_ELEMENTS(url_flag_names); i++) {
		if (url_flag_names[i].hash == h) {
			*flag |= url_flag_names[i].flag;

			return true;
		}
	}

	return false;
}


const char *
rspamd_url_flag_to_string(int flag)
{
	for (int i = 0; i < G_N_ELEMENTS(url_flag_names); i++) {
		if (url_flag_names[i].flag & flag) {
			return url_flag_names[i].name;
		}
	}

	return NULL;
}

inline int
rspamd_url_cmp(const struct rspamd_url *u1, const struct rspamd_url *u2)
{
	int min_len = MIN(u1->urllen, u2->urllen);
	int r;

	if (u1->protocol != u2->protocol) {
		return u1->protocol - u2->protocol;
	}

	if (u1->protocol & PROTOCOL_MAILTO) {
		/* Emails specialisation (hosts must be compared in a case insensitive matter */
		min_len = MIN(u1->hostlen, u2->hostlen);

		if ((r = rspamd_lc_cmp(rspamd_url_host_unsafe(u1),
							   rspamd_url_host_unsafe(u2), min_len)) == 0) {
			if (u1->hostlen == u2->hostlen) {
				if (u1->userlen != u2->userlen || u1->userlen == 0) {
					r = (int) u1->userlen - (int) u2->userlen;
				}
				else {
					r = memcmp(rspamd_url_user_unsafe(u1),
							   rspamd_url_user_unsafe(u2),
							   u1->userlen);
				}
			}
			else {
				r = u1->hostlen - u2->hostlen;
			}
		}
	}
	else {
		if (u1->urllen != u2->urllen) {
			/* Different length, compare common part and then compare length */
			r = memcmp(u1->string, u2->string, min_len);

			if (r == 0) {
				r = u1->urllen - u2->urllen;
			}
		}
		else {
			/* Equal length */
			r = memcmp(u1->string, u2->string, u1->urllen);
		}
	}

	return r;
}

int rspamd_url_cmp_qsort(const void *_u1, const void *_u2)
{
	const struct rspamd_url *u1 = *(struct rspamd_url **) _u1,
							*u2 = *(struct rspamd_url **) _u2;

	return rspamd_url_cmp(u1, u2);
}
