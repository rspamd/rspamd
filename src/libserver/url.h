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

/* URL check functions */
#ifndef URL_H
#define URL_H

#include "config.h"
#include "mem_pool.h"
#include "khash.h"
#include "fstring.h"
#include "libutil/cxx/utf8_util.h"
#include "libutil/multipattern.h" /* for RSPAMD_MULTIPATTERN_MAX_REENTRANCY */

#ifdef __cplusplus
extern "C" {
#endif

struct rspamd_task;
struct rspamd_mime_text_part;

enum rspamd_url_flags {
	RSPAMD_URL_FLAG_PHISHED = 1u << 0u,
	RSPAMD_URL_FLAG_NUMERIC = 1u << 1u,
	RSPAMD_URL_FLAG_OBSCURED = 1u << 2u,
	RSPAMD_URL_FLAG_REDIRECTED = 1u << 3u,
	RSPAMD_URL_FLAG_HTML_DISPLAYED = 1u << 4u,
	RSPAMD_URL_FLAG_FROM_TEXT = 1u << 5u,
	RSPAMD_URL_FLAG_SUBJECT = 1u << 6u,
	RSPAMD_URL_FLAG_HOSTENCODED = 1u << 7u,
	RSPAMD_URL_FLAG_SCHEMAENCODED = 1u << 8u,
	RSPAMD_URL_FLAG_PATHENCODED = 1u << 9u,
	RSPAMD_URL_FLAG_QUERYENCODED = 1u << 10u,
	RSPAMD_URL_FLAG_MISSINGSLASHES = 1u << 11u,
	RSPAMD_URL_FLAG_IDN = 1u << 12u,
	RSPAMD_URL_FLAG_HAS_PORT = 1u << 13u,
	RSPAMD_URL_FLAG_HAS_USER = 1u << 14u,
	RSPAMD_URL_FLAG_SCHEMALESS = 1u << 15u,
	RSPAMD_URL_FLAG_UNNORMALISED = 1u << 16u,
	RSPAMD_URL_FLAG_ZW_SPACES = 1u << 17u,
	RSPAMD_URL_FLAG_DISPLAY_URL = 1u << 18u,
	RSPAMD_URL_FLAG_IMAGE = 1u << 19u,
	RSPAMD_URL_FLAG_QUERY = 1u << 20u,
	RSPAMD_URL_FLAG_CONTENT = 1u << 21u,
	RSPAMD_URL_FLAG_NO_TLD = 1u << 22u,
	RSPAMD_URL_FLAG_TRUNCATED = 1u << 23u,
	RSPAMD_URL_FLAG_REDIRECT_TARGET = 1u << 24u,
	RSPAMD_URL_FLAG_INVISIBLE = 1u << 25u,
	RSPAMD_URL_FLAG_SPECIAL = 1u << 26u,
	/* Found only when a part with a guessed charset is read as clients that do not guess */
	RSPAMD_URL_FLAG_CHARSET_HIDDEN = 1u << 27u,

};
/* The number of flags: shifts are below it */
#define RSPAMD_URL_MAX_FLAG_SHIFT (28u)

/*
 * Flags that should propagate from an outer (parent) URL to an inner URL
 * extracted from its query string. These are source/classification flags
 * that describe where the URL was found, not structural properties of the
 * URL itself.
 */
#define RSPAMD_URL_FLAG_PROPAGATE_MASK                     \
	(RSPAMD_URL_FLAG_FROM_TEXT | RSPAMD_URL_FLAG_CONTENT | \
	 RSPAMD_URL_FLAG_SUBJECT | RSPAMD_URL_FLAG_INVISIBLE)

struct rspamd_url_tag {
	const char *data;
	struct rspamd_url_tag *prev, *next;
};

struct rspamd_url_ext;
/**
 * URL structure
 */
struct rspamd_url {
	char *string;
	char *raw;
	struct rspamd_url_ext *ext;

	uint32_t flags;

	uint8_t protocol;
	uint8_t protocollen;

	uint16_t hostshift;
	uint16_t datashift;
	uint16_t queryshift;
	uint16_t fragmentshift;
	uint16_t tldshift;
	uint16_t usershift;
	uint16_t userlen;

	uint16_t hostlen;
	uint16_t datalen;
	uint16_t querylen;
	uint16_t fragmentlen;
	uint16_t tldlen;
	uint16_t count;
	uint16_t urllen;
	uint16_t rawlen;

	/* Absolute order of the URL in a message */
	uint16_t order;
	/* Order of the URL in a specific part of message */
	uint16_t part_order;
};

/**
 * The text that a link shows. It is normalised when it is asked for: links can be
 * inside of each other, and then each of them shows the same long text
 */
struct rspamd_url_visible_part {
	char *begin; /* Zero terminated, it is somewhere in the buffer */
	gsize len;
	gsize buf_len; /* The buffer after this structure, 0 if it has another owner */
	gboolean is_normalised;
};

/**
 * Rarely used url fields
 */
struct rspamd_url_ext {
	struct rspamd_url_visible_part *visible_part;
	struct rspamd_url *linked_url;

	uint16_t port;
	/* Number of URLs found embedded in this URL's query string */
	uint16_t query_embedded_urls;
};

#define rspamd_url_user(u) ((u)->userlen > 0 ? (u)->string + (u)->usershift : NULL)
#define rspamd_url_user_unsafe(u) ((u)->string + (u)->usershift)

#define rspamd_url_host(u) ((u)->hostlen > 0 ? (u)->string + (u)->hostshift : NULL)
#define rspamd_url_host_unsafe(u) ((u)->string + (u)->hostshift)
#define rspamd_url_tld_unsafe(u) ((u)->string + (u)->tldshift)

#define rspamd_url_data_unsafe(u) ((u)->string + (u)->datashift)
#define rspamd_url_query_unsafe(u) ((u)->string + (u)->queryshift)
#define rspamd_url_fragment_unsafe(u) ((u)->string + (u)->fragmentshift)

enum uri_errno {
	URI_ERRNO_OK = 0,           /* Parsing went well */
	URI_ERRNO_EMPTY,            /* The URI string was empty */
	URI_ERRNO_INVALID_PROTOCOL, /* No protocol was found */
	URI_ERRNO_INVALID_PORT,     /* Port number is bad */
	URI_ERRNO_BAD_ENCODING,     /* Bad characters encoding */
	URI_ERRNO_BAD_FORMAT,
	URI_ERRNO_TLD_MISSING,
	URI_ERRNO_HOST_MISSING,
	URI_ERRNO_TOO_LONG,
};

enum rspamd_url_protocol {
	PROTOCOL_FILE = 1u << 0u,
	PROTOCOL_FTP = 1u << 1u,
	PROTOCOL_HTTP = 1u << 2u,
	PROTOCOL_HTTPS = 1u << 3u,
	PROTOCOL_MAILTO = 1u << 4u,
	PROTOCOL_TELEPHONE = 1u << 5u,
	PROTOCOL_UNKNOWN = 1u << 7u,
};

enum rspamd_url_parse_flags {
	RSPAMD_URL_PARSE_TEXT = 0u,
	RSPAMD_URL_PARSE_HREF = (1u << 0u),
	RSPAMD_URL_PARSE_CHECK = (1u << 1u),
	/* A complete endpoint from configuration, without public-suffix policy. */
	RSPAMD_URL_PARSE_UPSTREAM = (1u << 2u),
};

enum rspamd_url_find_type {
	RSPAMD_URL_FIND_ALL = 0,
	RSPAMD_URL_FIND_STRICT,
};

/**
 * Initialize url library
 * @param cfg
 */
void rspamd_url_init(const char *tld_file);

void rspamd_url_deinit(void);

/*
 * Parse urls inside text
 * @param pool memory pool
 * @param task task object
 * @param part current text part
 * @param is_html turn on html heuristic
 */
void rspamd_url_text_extract(rspamd_mempool_t *pool,
							 struct rspamd_task *task,
							 struct rspamd_mime_text_part *part,
							 uint16_t *cur_order,
							 enum rspamd_url_find_type how);

/*
 * Parse a single url into an uri structure
 * @param pool memory pool
 * @param uristring text form of url
 * @param uri url object, must be pre allocated
 * @param L Lua state for consultation (may be NULL)
 */
enum uri_errno rspamd_url_parse(struct rspamd_url *uri,
								char *uristring,
								gsize len,
								rspamd_mempool_t *pool,
								enum rspamd_url_parse_flags flags,
								void *lua_state);

/*
 * Try to extract url from a text
 * @param pool memory pool
 * @param begin begin of text
 * @param len length of text
 * @param start storage for start position of url found (or NULL)
 * @param end storage for end position of url found (or NULL)
 * @param url_str storage for url string(or NULL)
 * @return TRUE if url is found in specified text
 */
gboolean rspamd_url_find(rspamd_mempool_t *pool,
						 const char *begin, gsize len,
						 char **url_str,
						 enum rspamd_url_find_type how,
						 goffset *url_pos,
						 gboolean *prefix_added);

/*
 * Tells whether the first url of a text starts at its very beginning, and extracts it.
 * The same as rspamd_url_find with RSPAMD_URL_FIND_ALL that gives the position 0, but
 * the text is not searched for other urls
 */
gboolean rspamd_url_find_at_start(rspamd_mempool_t *pool,
								  const char *begin, gsize len,
								  char **url_str);

/*
 * Return text representation of url parsing error
 */
const char *rspamd_url_strerror(int err);


/**
 * Find TLD for a specified host string
 * @param in input host
 * @param inlen length of input
 * @param out output rspamd_ftok_t with tld position
 * @return TRUE if tld has been found
 */
gboolean rspamd_url_find_tld(const char *in, gsize inlen, rspamd_ftok_t *out);

/**
 * Get the public suffix lookup loaded by rspamd_url_init, or NULL if no
 * TLD file has been loaded. The object is owned by the url scanner.
 */
struct rspamd_tld_lookup *rspamd_url_get_tld_lookup(void);

typedef gboolean (*url_insert_function)(struct rspamd_url *url,
										gsize start_offset, gsize end_offset, void *ud);

/**
 * Search for multiple urls in text and call `func` for each url found
 * @param pool
 * @param in
 * @param inlen
 * @param is_html
 * @param func
 * @param ud
 * @param L Lua state for consultation (may be NULL)
 */
void rspamd_url_find_multiple(rspamd_mempool_t *pool,
							  const char *in, gsize inlen,
							  enum rspamd_url_find_type how,
							  GPtrArray *nlines,
							  url_insert_function func,
							  gpointer ud,
							  void *lua_state);

/**
 * Search for a single url in text and call `func` for each url found
 * @param pool
 * @param in
 * @param inlen
 * @param is_html
 * @param func
 * @param ud
 */
void rspamd_url_find_single(rspamd_mempool_t *pool,
							const char *in, gsize inlen,
							enum rspamd_url_find_type how,
							url_insert_function func,
							gpointer ud);

/**
 * How deep to follow URLs nested inside the query of an already query-extracted
 * URL (a properly escaped wrapper carries one target per encoding layer).
 *
 * This is a functional limit on how far redirect/wrapper chains are unwrapped.
 * Each level re-enters the URL multipattern scan while the enclosing scan is
 * still on the stack, so the deepest chain holds this depth plus two scratch
 * contexts (the enclosing text/subject scan, and the per-URL TLD lookup that
 * rspamd_url_parse runs on the freshly extracted leaf). It must therefore stay
 * comfortably below the multipattern scratch budget
 * (RSPAMD_MULTIPATTERN_MAX_REENTRANCY); the static assert in url.c enforces
 * that, and rspamd_multipattern_lookup() degrades gracefully if it is ever
 * exceeded.
 */
#define RSPAMD_URL_QUERY_MAX_NESTING 5

/**
 * Find URLs embedded in the query parameters of `url`. Unlike
 * rspamd_url_find_multiple, this walks the url's raw (still percent-encoded)
 * query, splits it on the parameter separators '&' and ';', and decodes each
 * value before scanning it. This bounds an embedded URL to its own parameter
 * (its internal separators are %26/%3B at that point) instead of greedily
 * swallowing the following parameters. URLs nested inside an extracted URL's
 * own query are followed up to RSPAMD_URL_QUERY_MAX_NESTING levels.
 * @param pool
 * @param url url whose query is scanned
 * @param how
 * @param func callback invoked for each url found
 * @param ud
 * @param lua_state Lua state for consultation (may be NULL)
 */
void rspamd_url_find_in_query(rspamd_mempool_t *pool,
							  struct rspamd_url *url,
							  enum rspamd_url_find_type how,
							  url_insert_function func,
							  gpointer ud,
							  void *lua_state);

/**
 * Invoke `func` for every URL embedded in `url`'s query, scanning a single
 * level only (no nesting). Uses the same raw, per-parameter, decode-each-value
 * bounding as rspamd_url_find_in_query.
 * @param pool
 * @param url url whose query is scanned
 * @param how
 * @param func callback invoked for each url found
 * @param ud
 * @param lua_state Lua state for consultation (may be NULL)
 */
void rspamd_url_query_foreach_embedded(rspamd_mempool_t *pool,
									   struct rspamd_url *url,
									   enum rspamd_url_find_type how,
									   url_insert_function func,
									   gpointer ud,
									   void *lua_state);

/**
 * Generic callback to insert URLs into rspamd_task
 * @param url
 * @param start_offset
 * @param end_offset
 * @param ud
 */
gboolean rspamd_url_task_subject_callback(struct rspamd_url *url,
										  gsize start_offset,
										  gsize end_offset, gpointer ud);

/**
 * Decode URL encoded string in-place and return new length of a string, src and dst are NULL terminated
 * @param dst
 * @param src
 * @param size
 * @return
 */
gsize rspamd_url_decode(char *dst, const char *src, gsize size);

/**
 * Encode url if needed. In this case, memory is allocated from the specific pool.
 * Returns pointer to begin and encoded length in `dlen`
 * @param url
 * @param pool
 * @return
 */
const char *rspamd_url_encode(struct rspamd_url *url, gsize *dlen,
							  rspamd_mempool_t *pool);


/**
 * Returns if a character is domain character
 * @param c
 * @return
 */
gboolean rspamd_url_is_domain(int c);

/**
 * Returns symbolic name for protocol
 * @param proto
 * @return
 */
const char *rspamd_url_protocol_name(enum rspamd_url_protocol proto);


/**
 * Converts string to a numeric protocol
 * @param str
 * @return
 */
enum rspamd_url_protocol rspamd_url_protocol_from_string(const char *str);

/**
 * Converts string to a url flag
 * @param str
 * @param flag
 * @return
 */
bool rspamd_url_flag_from_string(const char *str, int *flag);

/**
 * Converts url flag to a string
 * @param flag
 * @return
 */
const char *rspamd_url_flag_to_string(int flag);

/* Defines sets of urls indexed by url as is */
KHASH_DECLARE(rspamd_url_hash, struct rspamd_url *, char);
KHASH_DECLARE(rspamd_url_host_hash, struct rspamd_url *, char);

/* Convenience functions for url sets */
/**
 * Add an url to set or increase the existing url count
 * @param set
 * @param u
 * @param max_urls maximum number of urls in the set (0 = unlimited); a new
 * url is silently rejected when the set is already full
 * @return true if a new url has been added
 */
/**
 * Notes in the pool of a task that an url has not been taken, as the message
 * has max_urls of them already: rules can read the variable
 * `urls_limit_reached` to know that they do not see all the urls
 * @return true if it is noted for the first time
 */
bool rspamd_url_note_limit_reached(rspamd_mempool_t *pool);

bool rspamd_url_set_add_or_increase(khash_t(rspamd_url_hash) * set,
									struct rspamd_url *u,
									bool enforce_replace,
									unsigned int max_urls);

/**
 * Returns the normalised text that a link shows
 * @param url
 * @return zero terminated string or NULL if there is no such text
 */
const char *rspamd_url_get_visible_part(const struct rspamd_url *url);

/**
 * Same as rspamd_url_set_add_or_increase but returns the existing url if found
 * @param set
 * @param u
 * @param max_urls maximum number of urls in the set (0 = unlimited)
 * @return the url stored in the set, or NULL if the set is missing or full
 */
struct rspamd_url *rspamd_url_set_add_or_return(khash_t(rspamd_url_hash) * set,
												struct rspamd_url *u,
												unsigned int max_urls);
/**
 * Helper for url host set
 * @param set
 * @param u
 * @return
 */
bool rspamd_url_host_set_add(khash_t(rspamd_url_host_hash) * set,
							 struct rspamd_url *u);
/**
 * Returns the url stored in a set, if it is there
 * @param set
 * @param u
 * @return the url kept in the set, or NULL if the set is missing or the url is not in it
 */
struct rspamd_url *rspamd_url_set_get(khash_t(rspamd_url_hash) * set,
									  struct rspamd_url *u);

/**
 * Checks if a url is in set
 * @param set
 * @param u
 * @return
 */
bool rspamd_url_set_has(khash_t(rspamd_url_hash) * set, struct rspamd_url *u);

bool rspamd_url_host_set_has(khash_t(rspamd_url_host_hash) * set, struct rspamd_url *u);

/**
 * Compares two urls (similar to C comparison functions) lexicographically
 * @param u1
 * @param u2
 * @return
 */
int rspamd_url_cmp(const struct rspamd_url *u1, const struct rspamd_url *u2);

/**
 * Same but used for qsort to sort `struct rspamd_url *[]` array
 * @param u1
 * @param u2
 * @return
 */
int rspamd_url_cmp_qsort(const void *u1, const void *u2);

/**
 * Returns a port for some url
 * @param u
 * @return
 */
static RSPAMD_PURE_FUNCTION inline uint16_t rspamd_url_get_port(struct rspamd_url *u)
{
	if ((u->flags & RSPAMD_URL_FLAG_HAS_PORT) && u->ext) {
		return u->ext->port;
	}
	else {
		/* Assume standard port */
		if (u->protocol == PROTOCOL_HTTPS) {
			return 443;
		}
		else {
			return 80;
		}
	}
}

/**
 * Returns a port for some url if it is set
 * @param u
 * @return
 */
static RSPAMD_PURE_FUNCTION inline uint16_t rspamd_url_get_port_if_special(struct rspamd_url *u)
{
	if ((u->flags & RSPAMD_URL_FLAG_HAS_PORT) && u->ext) {
		return u->ext->port;
	}

	return 0;
}

/**
 * Normalises unicode input in place and sets url flags as appropriate. The
 * input is kept as it is if its normal form is longer: it cannot grow in its
 * buffer, and rspamd_url_parse normalises the parts of the url on its own.
 * @param pool
 * @param input
 * @param len_out (must be &var)
 * @param url_flags_out (must be just a var with no dereference)
 */
static inline void
rspamd_url_normalise_keep_length(rspamd_mempool_t *pool, char *input,
								 gsize *len, unsigned int *url_flags)
{
	gsize i, out_len = 0, needed = 0;
	char *out;
	enum rspamd_utf8_normalise_result norm_res;

	for (i = 0; i < *len; i++) {
		if ((unsigned char) input[i] >= 0x80) {
			break;
		}
	}

	if (i == *len) {
		/* ASCII is normal */
		return;
	}

	out = (char *) rspamd_mempool_alloc(pool, *len);
	norm_res = rspamd_normalise_unicode_to(input, *len, out, *len, &out_len, &needed);

	if (norm_res & RSPAMD_UNICODE_NORM_UNNORMAL) {
		*url_flags |= RSPAMD_URL_FLAG_UNNORMALISED;
	}
	if (norm_res & RSPAMD_UNICODE_NORM_ZERO_SPACES) {
		*url_flags |= RSPAMD_URL_FLAG_ZW_SPACES;
	}
	if (norm_res & RSPAMD_UNICODE_NORM_LONG_MARKS) {
		*url_flags |= RSPAMD_URL_FLAG_OBSCURED;
	}
	if (norm_res & RSPAMD_UNICODE_NORM_ERROR) {
		*url_flags |= RSPAMD_URL_FLAG_OBSCURED;
	}
	else if (needed <= *len) {
		memcpy(input, out, out_len);
		*len = out_len;
	}
}

#define rspamd_url_normalise_propagate_flags(pool, input, len_out, url_flags_out) \
	rspamd_url_normalise_keep_length((pool), (input), (len_out), &(url_flags_out))

#ifdef __cplusplus
}
#endif

#endif
