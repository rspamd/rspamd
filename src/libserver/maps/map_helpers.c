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

#include "map_helpers.h"
#include "map_private.h"
#include "libserver/rspamd_control.h"
#include "libserver/worker_util.h"
#include "khash.h"
#include "radix.h"
#include "rspamd.h"
#include "cryptobox.h"
#include "mempool_vars_internal.h"
#include "rspamd_simdutf.h"
#include "contrib/cdb/cdb.h"
#include "unix-std.h"

#ifdef WITH_HYPERSCAN
#include "hs.h"
#include "hyperscan_tools.h"
#include "hs_cache_backend.h"
#endif
#ifndef WITH_PCRE2
#include <pcre.h>
#else
#include <pcre2.h>
#endif


static const uint64_t map_hash_seed = 0xdeadbabeULL;
static const char *const hash_fill = "1";

#ifdef WITH_HYPERSCAN
/*
 * Threshold for "small" regexp maps that are compiled in memory
 * without file/Redis caching. These are shared with workers via fork().
 * Maps above this threshold use async compilation with caching.
 */
#define RSPAMD_REGEXP_MAP_SMALL_THRESHOLD 100
#endif

struct rspamd_map_helper_value {
	gsize hits;
	gconstpointer key;
	char value[]; /* Null terminated */
};

#define rspamd_map_ftok_hash(t) (rspamd_icase_hash((t).begin, (t).len, rspamd_hash_seed()))
#define rspamd_map_ftok_equal(a, b) ((a).len == (b).len && rspamd_lc_cmp((a).begin, (b).begin, (a).len) == 0)

KHASH_INIT(rspamd_map_hash, rspamd_ftok_t,
		   struct rspamd_map_helper_value *, true,
		   rspamd_map_ftok_hash, rspamd_map_ftok_equal);

struct RSPAMD_ALIGNED(64) rspamd_radix_map_helper {
	rspamd_cryptobox_fast_hash_state_t hst;
	rspamd_mempool_t *pool;
	khash_t(rspamd_map_hash) * htb;
	radix_compressed_t *trie;
	struct rspamd_map *map;
};

struct RSPAMD_ALIGNED(64) rspamd_hash_map_helper {
	rspamd_cryptobox_fast_hash_state_t hst;
	rspamd_mempool_t *pool;
	khash_t(rspamd_map_hash) * htb;
	struct rspamd_map *map;
};

struct RSPAMD_ALIGNED(64) rspamd_cdb_map_helper {
	rspamd_cryptobox_fast_hash_state_t hst;
	GQueue cdbs;
	struct rspamd_map *map;
	gsize total_size;
};

struct RSPAMD_ALIGNED(64) rspamd_regexp_map_helper {
	rspamd_cryptobox_hash_state_t hst;
	unsigned char re_digest[rspamd_cryptobox_HASHBYTES];
	rspamd_mempool_t *pool;
	struct rspamd_map *map;
	GPtrArray *regexps;
	GPtrArray *values;
	khash_t(rspamd_map_hash) * htb;
	enum rspamd_regexp_map_flags map_flags;
#ifdef WITH_HYPERSCAN
	rspamd_hyperscan_t *hs_db;
	hs_scratch_t *hs_scratch;
	char **patterns;
	int *flags;
	int *ids;
#endif
};

/**
 * FSM for parsing lists
 */

#define MAP_STORE_KEY                                 \
	do {                                              \
		while (p > c && g_ascii_isspace(*c)) { c++; } \
		key = g_malloc(p - c + 1);                    \
		rspamd_strlcpy(key, c, p - c + 1);            \
		stripped_key = g_strstrip(key);               \
	} while (0)

#define MAP_STORE_VALUE                               \
	do {                                              \
		while (p > c && g_ascii_isspace(*c)) { c++; } \
		value = g_malloc(p - c + 1);                  \
		rspamd_strlcpy(value, c, p - c + 1);          \
		stripped_value = g_strstrip(value);           \
	} while (0)

char *
rspamd_parse_kv_list(
	char *chunk,
	int len,
	struct map_cb_data *data,
	rspamd_map_insert_func func,
	const char *default_value,
	gboolean final)
{
	enum {
		map_skip_spaces_before_key = 0,
		map_read_key,
		map_read_key_quoted,
		map_read_key_slashed,
		map_skip_spaces_after_key,
		map_backslash_quoted,
		map_backslash_slashed,
		map_read_key_after_slash,
		map_read_value,
		map_read_comment_start,
		map_skip_comment,
		map_read_eol,
	};

	char *c, *p, *key = NULL, *value = NULL, *stripped_key, *stripped_value, *end;
	/* Start of the current entry including its quote, if any */
	char *entry;
	struct rspamd_map *map = data->map;
	unsigned int line_number = 0;

	p = chunk;
	c = p;
	entry = p;
	end = p + len;

	while (p < end) {
		switch (data->state) {
		case map_skip_spaces_before_key:
			if (g_ascii_isspace(*p)) {
				p++;
			}
			else {
				entry = p;

				if (*p == '"') {
					p++;
					c = p;
					data->state = map_read_key_quoted;
				}
				else if (*p == '/') {
					/* Note that c is on '/' here as '/' is a part of key */
					c = p;
					p++;
					data->state = map_read_key_slashed;
				}
				else {
					c = p;
					data->state = map_read_key;
				}
			}
			break;
		case map_read_key:
			/* read key */
			/* Check here comments, eol and end of buffer */
			if (*p == '#' && (p == c || *(p - 1) != '\\')) {
				if (p - c > 0) {
					/* Store a single key */
					MAP_STORE_KEY;
					func(data->cur_data, stripped_key, default_value);
					msg_debug_map("insert key only pair: %s -> %s; line: %d",
								  stripped_key, default_value, line_number);
					g_free(key);
				}

				key = NULL;
				data->state = map_read_comment_start;
			}
			else if (*p == '\r' || *p == '\n') {
				if (p - c > 0) {
					/* Store a single key */
					MAP_STORE_KEY;
					func(data->cur_data, stripped_key, default_value);
					msg_debug_map("insert key only pair: %s -> %s; line: %d",
								  stripped_key, default_value, line_number);
					g_free(key);
				}

				data->state = map_read_eol;
				key = NULL;
			}
			else if (g_ascii_isspace(*p)) {
				if (p - c > 0) {
					MAP_STORE_KEY;
					data->state = map_skip_spaces_after_key;
				}
				else {
					msg_err_map("empty or invalid key found on line %d", line_number);
					data->state = map_skip_comment;
				}
			}
			else {
				p++;
			}
			break;
		case map_read_key_quoted:
			if (*p == '\\') {
				data->state = map_backslash_quoted;
				p++;
			}
			else if (*p == '"') {
				/* Allow empty keys in this case */
				if (p - c >= 0) {
					MAP_STORE_KEY;
					data->state = map_skip_spaces_after_key;
				}
				else {
					g_assert_not_reached();
				}
				p++;
			}
			else {
				p++;
			}
			break;
		case map_read_key_slashed:
			if (*p == '\\') {
				data->state = map_backslash_slashed;
				p++;
			}
			else if (*p == '/') {
				/* Allow empty keys in this case */
				if (p - c >= 0) {
					data->state = map_read_key_after_slash;
				}
				else {
					g_assert_not_reached();
				}
			}
			else {
				p++;
			}
			break;
		case map_read_key_after_slash:
			/*
			 * This state is equal to reading of key but '/' is not
			 * treated specially
			 */
			if (*p == '#') {
				if (p - c > 0) {
					/* Store a single key */
					MAP_STORE_KEY;
					func(data->cur_data, stripped_key, default_value);
					msg_debug_map("insert key only pair: %s -> %s; line: %d",
								  stripped_key, default_value, line_number);
					g_free(key);
					key = NULL;
				}

				data->state = map_read_comment_start;
			}
			else if (*p == '\r' || *p == '\n') {
				if (p - c > 0) {
					/* Store a single key */
					MAP_STORE_KEY;
					func(data->cur_data, stripped_key, default_value);

					msg_debug_map("insert key only pair: %s -> %s; line: %d",
								  stripped_key, default_value, line_number);
					g_free(key);
					key = NULL;
				}

				data->state = map_read_eol;
				key = NULL;
			}
			else if (g_ascii_isspace(*p)) {
				if (p - c > 0) {
					MAP_STORE_KEY;
					data->state = map_skip_spaces_after_key;
				}
				else {
					msg_err_map("empty or invalid key found on line %d", line_number);
					data->state = map_skip_comment;
				}
			}
			else {
				p++;
			}
			break;
		case map_backslash_quoted:
			p++;
			data->state = map_read_key_quoted;
			break;
		case map_backslash_slashed:
			p++;
			data->state = map_read_key_slashed;
			break;
		case map_skip_spaces_after_key:
			if (*p == ' ' || *p == '\t') {
				p++;
			}
			else {
				c = p;
				data->state = map_read_value;
			}
			break;
		case map_read_value:
			if (key == NULL) {
				/* Ignore line */
				msg_err_map("empty or invalid key found on line %d", line_number);
				data->state = map_skip_comment;
			}
			else {
				if (*p == '#') {
					if (p - c > 0) {
						/* Store a single key */
						MAP_STORE_VALUE;
						func(data->cur_data, stripped_key, stripped_value);
						msg_debug_map("insert key value pair: %s -> %s; line: %d",
									  stripped_key, stripped_value, line_number);
						g_free(key);
						g_free(value);
						key = NULL;
						value = NULL;
					}
					else {
						func(data->cur_data, stripped_key, default_value);
						msg_debug_map("insert key only pair: %s -> %s; line: %d",
									  stripped_key, default_value, line_number);
						g_free(key);
						key = NULL;
					}

					data->state = map_read_comment_start;
				}
				else if (*p == '\r' || *p == '\n') {
					if (p - c > 0) {
						/* Store a single key */
						MAP_STORE_VALUE;
						func(data->cur_data, stripped_key, stripped_value);
						msg_debug_map("insert key value pair: %s -> %s",
									  stripped_key, stripped_value);
						g_free(key);
						g_free(value);
						key = NULL;
						value = NULL;
					}
					else {
						func(data->cur_data, stripped_key, default_value);
						msg_debug_map("insert key only pair: %s -> %s",
									  stripped_key, default_value);
						g_free(key);
						key = NULL;
					}

					data->state = map_read_eol;
					key = NULL;
				}
				else {
					p++;
				}
			}
			break;
		case map_read_comment_start:
			if (*p == '#') {
				data->state = map_skip_comment;
				p++;
				key = NULL;
				value = NULL;
			}
			else {
				g_assert_not_reached();
			}
			break;
		case map_skip_comment:
			if (*p == '\r' || *p == '\n') {
				data->state = map_read_eol;
			}
			else {
				p++;
			}
			break;
		case map_read_eol:
			/* Skip \r\n and whitespaces */
			if (*p == '\r' || *p == '\n') {
				if (*p == '\n') {
					/* We don't care about \r only line separators, they are too rare */
					line_number++;
				}
				p++;
			}
			else {
				data->state = map_skip_spaces_before_key;
			}
			break;
		default:
			g_assert_not_reached();
			break;
		}
	}

	if (final) {
		/* Examine the state */
		switch (data->state) {
		case map_read_key:
		case map_read_key_slashed:
		case map_read_key_quoted:
		case map_backslash_quoted:
		case map_backslash_slashed:
		case map_read_key_after_slash:
			if (p - c > 0) {
				/* Store a single key */
				MAP_STORE_KEY;
				func(data->cur_data, stripped_key, default_value);
				msg_debug_map("insert key only pair: %s -> %s",
							  stripped_key, default_value);
				g_free(key);
				key = NULL;
			}
			break;
		case map_skip_spaces_after_key:
			/* There is a key but no value */
			func(data->cur_data, stripped_key, default_value);
			msg_debug_map("insert key only pair: %s -> %s",
						  stripped_key, default_value);
			g_free(key);
			key = NULL;
			break;
		case map_read_value:
			if (key == NULL) {
				/* Ignore line */
				msg_err_map("empty or invalid key found on line %d", line_number);
				data->state = map_skip_comment;
			}
			else {
				if (p - c > 0) {
					/* Store a single key */
					MAP_STORE_VALUE;
					func(data->cur_data, stripped_key, stripped_value);
					msg_debug_map("insert key value pair: %s -> %s",
								  stripped_key, stripped_value);
					g_free(key);
					g_free(value);
					key = NULL;
					value = NULL;
				}
				else {
					func(data->cur_data, stripped_key, default_value);
					msg_debug_map("insert key only pair: %s -> %s",
								  stripped_key, default_value);
					g_free(key);
					key = NULL;
				}
			}
			break;
		}

		data->state = map_skip_spaces_before_key;
	}
	else {
		switch (data->state) {
		case map_read_key:
		case map_read_key_quoted:
		case map_read_key_slashed:
		case map_skip_spaces_after_key:
		case map_backslash_quoted:
		case map_backslash_slashed:
		case map_read_key_after_slash:
		case map_read_value:
			/*
			 * The rest of this entry is in the next chunk. A key that has been
			 * read is not kept between the calls, so parse the entry again
			 * from its start when all of it is there.
			 */
			g_free(key);
			data->state = map_skip_spaces_before_key;

			return entry;
		default:
			/* Between the entries or in a comment: nothing to repeat */
			break;
		}
	}

	return p;
}

/**
 * Radix tree helper function
 */
void rspamd_map_helper_insert_radix(gpointer st, gconstpointer key, gconstpointer value)
{
	struct rspamd_radix_map_helper *r = (struct rspamd_radix_map_helper *) st;
	struct rspamd_map_helper_value *val;
	gsize vlen;
	khiter_t k;
	gconstpointer nk;
	rspamd_ftok_t tok;
	int res;
	struct rspamd_map *map;

	map = r->map;
	tok.begin = key;
	tok.len = strlen(key);

	k = kh_get(rspamd_map_hash, r->htb, tok);

	if (k == kh_end(r->htb)) {
		nk = rspamd_mempool_strdup(r->pool, key);
		tok.begin = nk;
		k = kh_put(rspamd_map_hash, r->htb, tok, &res);
	}
	else {
		val = kh_value(r->htb, k);

		if (strcmp(value, val->value) == 0) {
			/* Same element, skip */
			return;
		}
		else {
			msg_warn_map("duplicate radix entry found for map %s: %s (old value: '%s', new: '%s')",
						 map->name, key, val->value, value);
		}

		nk = kh_key(r->htb, k).begin;
		val->key = nk;
		kh_value(r->htb, k) = val;

		return; /* do not touch radix in case of exact duplicate */
	}

	vlen = strlen(value);
	val = rspamd_mempool_alloc0(r->pool, sizeof(*val) +
											 vlen + 1);
	memcpy(val->value, value, vlen);

	nk = kh_key(r->htb, k).begin;
	val->key = nk;
	kh_value(r->htb, k) = val;
	rspamd_radix_add_iplist(key, ",", r->trie, val, FALSE,
							r->map->name);
	rspamd_cryptobox_fast_hash_update(&r->hst, nk, tok.len);
}

void rspamd_map_helper_insert_radix_resolve(gpointer st, gconstpointer key, gconstpointer value)
{
	struct rspamd_radix_map_helper *r = (struct rspamd_radix_map_helper *) st;
	struct rspamd_map_helper_value *val;
	gsize vlen;
	khiter_t k;
	gconstpointer nk;
	rspamd_ftok_t tok;
	int res;
	struct rspamd_map *map;

	map = r->map;

	if (!key) {
		msg_warn_map("cannot insert NULL value in the map: %s",
					 map->name);
		return;
	}

	tok.begin = key;
	tok.len = strlen(key);

	k = kh_get(rspamd_map_hash, r->htb, tok);

	if (k == kh_end(r->htb)) {
		nk = rspamd_mempool_strdup(r->pool, key);
		tok.begin = nk;
		k = kh_put(rspamd_map_hash, r->htb, tok, &res);
	}
	else {
		val = kh_value(r->htb, k);

		if (strcmp(value, val->value) == 0) {
			/* Same element, skip */
			return;
		}
		else {
			msg_warn_map("duplicate radix entry found for map %s: %s (old value: '%s', new: '%s')",
						 map->name, key, val->value, value);
		}

		nk = kh_key(r->htb, k).begin;
		val->key = nk;
		kh_value(r->htb, k) = val;

		return; /* do not touch radix in case of exact duplicate */
	}

	vlen = strlen(value);
	val = rspamd_mempool_alloc0(r->pool, sizeof(*val) +
											 vlen + 1);
	memcpy(val->value, value, vlen);
	nk = kh_key(r->htb, k).begin;
	val->key = nk;
	kh_value(r->htb, k) = val;
	rspamd_radix_add_iplist(key, ",", r->trie, val, TRUE,
							r->map->name);
	rspamd_cryptobox_fast_hash_update(&r->hst, nk, tok.len);
}

void rspamd_map_helper_insert_hash(gpointer st, gconstpointer key, gconstpointer value)
{
	struct rspamd_hash_map_helper *ht = st;
	struct rspamd_map_helper_value *val;
	khiter_t k;
	gconstpointer nk;
	gsize vlen;
	int r;
	rspamd_ftok_t tok;
	struct rspamd_map *map;

	tok.begin = key;
	tok.len = strlen(key);
	map = ht->map;

	k = kh_get(rspamd_map_hash, ht->htb, tok);

	if (k == kh_end(ht->htb)) {
		nk = rspamd_mempool_strdup(ht->pool, key);
		tok.begin = nk;
		k = kh_put(rspamd_map_hash, ht->htb, tok, &r);
	}
	else {
		val = kh_value(ht->htb, k);

		if (strcmp(value, val->value) == 0) {
			/* Same element, skip */
			return;
		}
		else {
			msg_warn_map("duplicate hash entry found for map %s: %s (old value: '%s', new: '%s')",
						 map->name, key, val->value, value);
		}
	}

	/* Null termination due to alloc0 */
	vlen = strlen(value);
	val = rspamd_mempool_alloc0(ht->pool, sizeof(*val) + vlen + 1);
	memcpy(val->value, value, vlen);

	tok = kh_key(ht->htb, k);
	nk = tok.begin;
	val->key = nk;
	kh_value(ht->htb, k) = val;

	rspamd_cryptobox_fast_hash_update(&ht->hst, nk, tok.len);
}

void rspamd_map_helper_insert_re(gpointer st, gconstpointer key, gconstpointer value)
{
	struct rspamd_regexp_map_helper *re_map = st;
	struct rspamd_map *map;
	rspamd_regexp_t *re;
	char *escaped;
	GError *err = NULL;
	int pcre_flags;
	gsize escaped_len;
	struct rspamd_map_helper_value *val;
	khiter_t k;
	rspamd_ftok_t tok;
	gconstpointer nk;
	gsize vlen;
	int r;

	map = re_map->map;

	tok.begin = key;
	tok.len = strlen(key);

	k = kh_get(rspamd_map_hash, re_map->htb, tok);

	if (k == kh_end(re_map->htb)) {
		nk = rspamd_mempool_strdup(re_map->pool, key);
		tok.begin = nk;
		k = kh_put(rspamd_map_hash, re_map->htb, tok, &r);
	}
	else {
		val = kh_value(re_map->htb, k);

		/* Always warn about regexp duplicate as it's likely a bad mistake */
		msg_warn_map("duplicate re entry found for map %s: %s (old value: '%s', new: '%s')",
					 map->name, key, val->value, value);

		if (strcmp(val->value, value) == 0) {
			/* Same value, skip */
			return;
		}

		/* Replace value but do not touch regexp */
		nk = kh_key(re_map->htb, k).begin;
		val->key = nk;
		kh_value(re_map->htb, k) = val;

		return;
	}

	/* Check regexp stuff */
	if (re_map->map_flags & RSPAMD_REGEXP_MAP_FLAG_GLOB) {
		/* Glob semantics: the pattern must match the subject as a whole */
		escaped = rspamd_str_regexp_escape(key, strlen(key), &escaped_len,
										   RSPAMD_REGEXP_ESCAPE_GLOB | RSPAMD_REGEXP_ESCAPE_UTF |
											   RSPAMD_REGEXP_ESCAPE_ANCHOR);
		re = rspamd_regexp_new(escaped, NULL, &err);
		g_free(escaped);
	}
	else {
		re = rspamd_regexp_new(key, NULL, &err);
	}

	if (re == NULL) {
		msg_err_map("cannot parse regexp %s: %e", key, err);

		if (err) {
			g_error_free(err);
		}

		/* Drop the key: a later duplicate or a map traversal would read its unset value */
		kh_del(rspamd_map_hash, re_map->htb, k);

		return;
	}

	vlen = strlen(value);
	val = rspamd_mempool_alloc0(re_map->pool, sizeof(*val) +
												  vlen + 1);
	memcpy(val->value, value, vlen); /* Null terminated due to alloc0 previously */
	nk = kh_key(re_map->htb, k).begin;
	val->key = nk;
	kh_value(re_map->htb, k) = val;
	rspamd_cryptobox_hash_update(&re_map->hst, nk, tok.len);

	pcre_flags = rspamd_regexp_get_pcre_flags(re);

#ifndef WITH_PCRE2
	if (pcre_flags & PCRE_FLAG(UTF8)) {
		re_map->map_flags |= RSPAMD_REGEXP_MAP_FLAG_UTF;
	}
#else
	if (pcre_flags & PCRE_FLAG(UTF)) {
		re_map->map_flags |= RSPAMD_REGEXP_MAP_FLAG_UTF;
	}
#endif

	g_ptr_array_add(re_map->regexps, re);
	g_ptr_array_add(re_map->values, val);
}

static void
rspamd_map_helper_traverse_regexp(void *data,
								  rspamd_map_traverse_cb cb,
								  gpointer cbdata,
								  gboolean reset_hits)
{
	rspamd_ftok_t tok;
	struct rspamd_map_helper_value *val;
	struct rspamd_regexp_map_helper *re_map = data;

	kh_foreach(re_map->htb, tok, val, {
		if (!cb(tok.begin, val->value, val->hits, cbdata)) {
			break;
		}

		if (reset_hits) {
			val->hits = 0;
		}
	});
}

struct rspamd_hash_map_helper *
rspamd_map_helper_new_hash(struct rspamd_map *map)
{
	struct rspamd_hash_map_helper *htb;
	rspamd_mempool_t *pool;

	if (map) {
		pool = rspamd_mempool_new_long_lived(rspamd_mempool_suggest_size(),
											 map->tag);
	}
	else {
		pool = rspamd_mempool_new_long_lived(rspamd_mempool_suggest_size(),
											 "map");
	}

	htb = rspamd_mempool_alloc0_type(pool, struct rspamd_hash_map_helper);
	htb->htb = kh_init(rspamd_map_hash);
	htb->pool = pool;
	htb->map = map;
	rspamd_cryptobox_fast_hash_init(&htb->hst, map_hash_seed);

	return htb;
}

void rspamd_map_helper_destroy_hash(struct rspamd_hash_map_helper *r)
{
	if (r == NULL || r->pool == NULL) {
		return;
	}

	rspamd_mempool_t *pool = r->pool;
	kh_destroy(rspamd_map_hash, r->htb);
	memset(r, 0, sizeof(*r));
	rspamd_mempool_delete(pool);
}

static void
rspamd_map_helper_traverse_hash(void *data,
								rspamd_map_traverse_cb cb,
								gpointer cbdata,
								gboolean reset_hits)
{
	rspamd_ftok_t tok;
	struct rspamd_map_helper_value *val;
	struct rspamd_hash_map_helper *ht = data;

	kh_foreach(ht->htb, tok, val, {
		if (!cb(tok.begin, val->value, val->hits, cbdata)) {
			break;
		}

		if (reset_hits) {
			val->hits = 0;
		}
	});
}

struct rspamd_radix_map_helper *
rspamd_map_helper_new_radix(struct rspamd_map *map)
{
	struct rspamd_radix_map_helper *r;
	rspamd_mempool_t *pool;
	const char *name = "unnamed";

	if (map) {
		pool = rspamd_mempool_new_long_lived(rspamd_mempool_suggest_size(),
											 map->tag);
		name = map->name;
	}
	else {
		pool = rspamd_mempool_new_long_lived(rspamd_mempool_suggest_size(),
											 "radix_map");
	}

	r = rspamd_mempool_alloc0_type(pool, struct rspamd_radix_map_helper);
	r->trie = radix_create_compressed_with_pool(pool, name);
	r->htb = kh_init(rspamd_map_hash);
	r->pool = pool;
	r->map = map;
	rspamd_cryptobox_fast_hash_init(&r->hst, map_hash_seed);

	return r;
}

void rspamd_map_helper_destroy_radix(struct rspamd_radix_map_helper *r)
{
	if (r == NULL || !r->pool) {
		return;
	}

	kh_destroy(rspamd_map_hash, r->htb);
	rspamd_mempool_t *pool = r->pool;
	memset(r, 0, sizeof(*r));
	rspamd_mempool_delete(pool);
}

static void
rspamd_map_helper_traverse_radix(void *data,
								 rspamd_map_traverse_cb cb,
								 gpointer cbdata,
								 gboolean reset_hits)
{
	rspamd_ftok_t tok;
	struct rspamd_map_helper_value *val;
	struct rspamd_radix_map_helper *r = data;

	kh_foreach(r->htb, tok, val, {
		if (!cb(tok.begin, val->value, val->hits, cbdata)) {
			break;
		}

		if (reset_hits) {
			val->hits = 0;
		}
	});
}

struct rspamd_regexp_map_helper *
rspamd_map_helper_new_regexp(struct rspamd_map *map,
							 enum rspamd_regexp_map_flags flags)
{
	struct rspamd_regexp_map_helper *re_map;
	rspamd_mempool_t *pool;

	pool = rspamd_mempool_new_long_lived(rspamd_mempool_suggest_size(),
										 map->tag);

	re_map = rspamd_mempool_alloc0_type(pool, struct rspamd_regexp_map_helper);
	re_map->pool = pool;
	re_map->values = g_ptr_array_new();
	re_map->regexps = g_ptr_array_new();
	re_map->map = map;
	re_map->map_flags = flags;
	re_map->htb = kh_init(rspamd_map_hash);
	rspamd_cryptobox_hash_init(&re_map->hst, NULL, 0);

	return re_map;
}


void rspamd_map_helper_destroy_regexp(struct rspamd_regexp_map_helper *re_map)
{
	rspamd_regexp_t *re;
	unsigned int i;

	if (!re_map || !re_map->regexps) {
		return;
	}

	/*
	 * The compilation queue keeps raw pointers to the helpers: a reload that
	 * does not queue its new version (an empty or a small map, a read error)
	 * would otherwise leave a dangling entry behind, see #6263
	 */
	rspamd_regexp_map_forget_pending(re_map);

#ifdef WITH_HYPERSCAN
	if (re_map->hs_scratch) {
		hs_free_scratch(re_map->hs_scratch);
	}
	if (re_map->hs_db) {
		rspamd_hyperscan_free(re_map->hs_db, false);
	}
	if (re_map->patterns) {
		for (i = 0; i < re_map->regexps->len; i++) {
			g_free(re_map->patterns[i]);
		}

		g_free(re_map->patterns);
	}
	if (re_map->flags) {
		g_free(re_map->flags);
	}
	if (re_map->ids) {
		g_free(re_map->ids);
	}
#endif

	for (i = 0; i < re_map->regexps->len; i++) {
		re = g_ptr_array_index(re_map->regexps, i);
		rspamd_regexp_unref(re);
	}

	g_ptr_array_free(re_map->regexps, TRUE);
	g_ptr_array_free(re_map->values, TRUE);
	kh_destroy(rspamd_map_hash, re_map->htb);

	rspamd_mempool_t *pool = re_map->pool;
	memset(re_map, 0, sizeof(*re_map));
	rspamd_mempool_delete(pool);
}

char *
rspamd_kv_list_read(
	char *chunk,
	int len,
	struct map_cb_data *data,
	gboolean final)
{
	if (data->cur_data == NULL) {
		data->cur_data = rspamd_map_helper_new_hash(data->map);
	}

	return rspamd_parse_kv_list(
		chunk,
		len,
		data,
		rspamd_map_helper_insert_hash,
		"",
		final);
}

void rspamd_kv_list_fin(struct map_cb_data *data, void **target)
{
	struct rspamd_map *map = data->map;
	struct rspamd_hash_map_helper *htb;

	if (data->errored) {
		/* Clean up the current data and do not touch prev data */
		if (data->cur_data) {
			msg_info_map("cleanup unfinished new data as error occurred for %s",
						 map->name);
			htb = (struct rspamd_hash_map_helper *) data->cur_data;
			rspamd_map_helper_destroy_hash(htb);
			data->cur_data = NULL;
		}
	}
	else {
		if (data->cur_data) {
			htb = (struct rspamd_hash_map_helper *) data->cur_data;
			msg_info_map("read hash of %d elements from %s", kh_size(htb->htb),
						 map->name);
			data->map->traverse_function = rspamd_map_helper_traverse_hash;
			data->map->nelts = kh_size(htb->htb);
			data->map->digest = rspamd_cryptobox_fast_hash_final(&htb->hst);
		}

		if (target) {
			*target = data->cur_data;
		}

		if (data->prev_data) {
			htb = (struct rspamd_hash_map_helper *) data->prev_data;
			rspamd_map_helper_destroy_hash(htb);
		}
	}
}

void rspamd_kv_list_dtor(struct map_cb_data *data)
{
	struct rspamd_hash_map_helper *htb;

	if (data->cur_data) {
		htb = (struct rspamd_hash_map_helper *) data->cur_data;
		rspamd_map_helper_destroy_hash(htb);
	}
}

char *
rspamd_radix_read(
	char *chunk,
	int len,
	struct map_cb_data *data,
	gboolean final)
{
	struct rspamd_radix_map_helper *r;
	struct rspamd_map *map = data->map;

	if (data->cur_data == NULL) {
		r = rspamd_map_helper_new_radix(map);
		data->cur_data = r;
	}

	return rspamd_parse_kv_list(
		chunk,
		len,
		data,
		rspamd_map_helper_insert_radix,
		hash_fill,
		final);
}

void rspamd_radix_fin(struct map_cb_data *data, void **target)
{
	struct rspamd_map *map = data->map;
	struct rspamd_radix_map_helper *r;

	if (data->errored) {
		/* Clean up the current data and do not touch prev data */
		if (data->cur_data) {
			msg_info_map("cleanup unfinished new data as error occurred for %s",
						 map->name);
			r = (struct rspamd_radix_map_helper *) data->cur_data;
			rspamd_map_helper_destroy_radix(r);
			data->cur_data = NULL;
		}
	}
	else {
		if (data->cur_data) {
			r = (struct rspamd_radix_map_helper *) data->cur_data;
			msg_info_map("read radix trie of %z elements: %s",
						 radix_get_size(r->trie), radix_get_info(r->trie));
			data->map->traverse_function = rspamd_map_helper_traverse_radix;
			data->map->nelts = kh_size(r->htb);
			data->map->digest = rspamd_cryptobox_fast_hash_final(&r->hst);
		}

		if (target) {
			*target = data->cur_data;
		}

		if (data->prev_data) {
			r = (struct rspamd_radix_map_helper *) data->prev_data;
			rspamd_map_helper_destroy_radix(r);
		}
	}
}

void rspamd_radix_dtor(struct map_cb_data *data)
{
	struct rspamd_radix_map_helper *r;

	if (data->cur_data) {
		r = (struct rspamd_radix_map_helper *) data->cur_data;
		rspamd_map_helper_destroy_radix(r);
	}
}

#ifdef WITH_HYPERSCAN

static gboolean
rspamd_try_load_re_map_cache(struct rspamd_regexp_map_helper *re_map)
{
	char fp[PATH_MAX];
	struct rspamd_map *map;

	map = re_map->map;

	if (!map->cfg->hs_cache_dir) {
		return FALSE;
	}

	rspamd_snprintf(fp, sizeof(fp), "%s/%*xs.hsmc",
					map->cfg->hs_cache_dir,
					(int) rspamd_cryptobox_HASHBYTES / 2, re_map->re_digest);

	re_map->hs_db = rspamd_hyperscan_maybe_load(fp, 0);

	return re_map->hs_db != NULL;
}

static gboolean
rspamd_try_save_re_map_cache(struct rspamd_regexp_map_helper *re_map)
{
	char fp[PATH_MAX], np[PATH_MAX];
	gsize len;
	int fd;
	char *bytes = NULL;
	struct rspamd_map *map;

	map = re_map->map;

	if (!map->cfg->hs_cache_dir) {
		return FALSE;
	}

	rspamd_snprintf(fp, sizeof(fp), "%s/hsmc-XXXXXXXXXXXXX",
					re_map->map->cfg->hs_cache_dir);

	if ((fd = g_mkstemp_full(fp, O_WRONLY | O_CREAT | O_EXCL, 00644)) != -1) {
		if (hs_serialize_database(rspamd_hyperscan_get_database(re_map->hs_db), &bytes, &len) == HS_SUCCESS) {
			if (write(fd, bytes, len) == -1) {
				msg_warn_map("cannot write hyperscan cache to %s: %s",
							 fp, strerror(errno));
				unlink(fp);
				free(bytes);
			}
			else {
				free(bytes);
				fsync(fd);

				rspamd_snprintf(np, sizeof(np), "%s/%*xs.hsmc",
								re_map->map->cfg->hs_cache_dir,
								(int) rspamd_cryptobox_HASHBYTES / 2, re_map->re_digest);

				if (rename(fp, np) == -1) {
					msg_warn_map("cannot rename hyperscan cache from %s to %s: %s",
								 fp, np, strerror(errno));
					unlink(fp);
				}
				else {
					msg_info_map("written cached hyperscan data for %s to %s (%Hz length)",
								 map->name, np, len);
					rspamd_hyperscan_notice_known(np);
				}
			}
		}
		else {
			msg_warn_map("cannot serialize hyperscan cache to %s: %s",
						 fp, strerror(errno));
			unlink(fp);
		}


		close(fd);
	}

	return FALSE;
}

static void
rspamd_regexp_map_cache_probe_cb(gboolean success, void *ud)
{
	char *name = ud;

	if (success) {
		msg_info("hot-swapped queued regexp map '%s' to a hyperscan database "
				 "found in the cache backend",
				 name);
	}
	else {
		msg_debug("no cached hyperscan database for the queued regexp map '%s'",
				  name);
	}

	g_free(name);
}

#endif

static void
rspamd_re_map_finalize(struct rspamd_regexp_map_helper *re_map)
{
#ifdef WITH_HYPERSCAN
	unsigned int i;
	hs_platform_info_t plt;
	struct rspamd_map *map;
	rspamd_regexp_t *re;
	int pcre_flags;

	map = re_map->map;

	if (re_map->regexps == NULL || re_map->regexps->len == 0) {
		msg_err_map("regexp map is empty");
		return;
	}

#if !defined(__aarch64__) && !defined(__powerpc64__)
	if (!(map->cfg->libs_ctx->crypto_ctx->cpu_config & CPUID_SSSE3)) {
		msg_info_map("disable hyperscan for map %s, ssse3 instructions are not supported by CPU",
					 map->name);
		return;
	}
#endif

	if (hs_populate_platform(&plt) != HS_SUCCESS) {
		msg_err_map("cannot populate hyperscan platform");
		return;
	}

	/* Prepare patterns for hyperscan compilation */
	re_map->patterns = g_new(char *, re_map->regexps->len);
	re_map->flags = g_new(int, re_map->regexps->len);
	re_map->ids = g_new(int, re_map->regexps->len);

	for (i = 0; i < re_map->regexps->len; i++) {
		const char *pat;
		char *escaped;
		int pat_flags;

		re = g_ptr_array_index(re_map->regexps, i);
		pcre_flags = rspamd_regexp_get_pcre_flags(re);
		pat = rspamd_regexp_get_pattern(re);
		pat_flags = rspamd_regexp_get_flags(re);

		if (pat_flags & RSPAMD_REGEXP_FLAG_UTF) {
			escaped = rspamd_str_regexp_escape(pat, strlen(pat), NULL,
											   RSPAMD_REGEXP_ESCAPE_RE | RSPAMD_REGEXP_ESCAPE_UTF);
			re_map->flags[i] |= HS_FLAG_UTF8;
		}
		else {
			escaped = rspamd_str_regexp_escape(pat, strlen(pat), NULL,
											   RSPAMD_REGEXP_ESCAPE_RE);
		}

		re_map->patterns[i] = escaped;
		re_map->flags[i] = HS_FLAG_SINGLEMATCH;

#ifndef WITH_PCRE2
		if (pcre_flags & PCRE_FLAG(UTF8)) {
			re_map->flags[i] |= HS_FLAG_UTF8;
		}
#else
		if (pcre_flags & PCRE_FLAG(UTF)) {
			re_map->flags[i] |= HS_FLAG_UTF8;
		}
#endif
		if (pcre_flags & PCRE_FLAG(CASELESS)) {
			re_map->flags[i] |= HS_FLAG_CASELESS;
		}
		if (pcre_flags & PCRE_FLAG(MULTILINE)) {
			re_map->flags[i] |= HS_FLAG_MULTILINE;
		}
		if (pcre_flags & PCRE_FLAG(DOTALL)) {
			re_map->flags[i] |= HS_FLAG_DOTALL;
		}
		if (rspamd_regexp_get_maxhits(re) == 1) {
			re_map->flags[i] |= HS_FLAG_SINGLEMATCH;
		}

		re_map->ids[i] = i;
	}

	/*
	 * Small regexp maps: compile in memory synchronously.
	 * They will be shared with workers via fork() COW.
	 * Large maps: queue for async compilation via hs_helper.
	 */
	if (re_map->regexps->len < RSPAMD_REGEXP_MAP_SMALL_THRESHOLD) {
		hs_database_t *db = NULL;
		hs_compile_error_t *hs_errors = NULL;

		msg_info_map("regexp map %s (%ud patterns) is small, compiling in memory",
					 map->name, re_map->regexps->len);

		if (hs_compile_multi((const char **) re_map->patterns,
							 re_map->flags,
							 re_map->ids,
							 re_map->regexps->len,
							 HS_MODE_BLOCK,
							 &plt,
							 &db,
							 &hs_errors) != HS_SUCCESS) {
			msg_warn_map("cannot compile hyperscan for regexp map %s: %s (pattern %d), using PCRE fallback",
						 map->name,
						 hs_errors ? hs_errors->message : "unknown error",
						 hs_errors ? hs_errors->expression : -1);
			if (hs_errors) {
				hs_free_compile_error(hs_errors);
			}
			/* Fall through - will use PCRE fallback */
		}
		else {
			/* Create hyperscan wrapper without file association */
			re_map->hs_db = rspamd_hyperscan_from_raw_db(db, NULL);

			if (hs_alloc_scratch(rspamd_hyperscan_get_database(re_map->hs_db),
								 &re_map->hs_scratch) != HS_SUCCESS) {
				msg_err_map("cannot allocate scratch for regexp map %s, using PCRE fallback",
							map->name);
				rspamd_hyperscan_free(re_map->hs_db, true);
				re_map->hs_db = NULL;
				re_map->hs_scratch = NULL;
			}
			else {
				msg_info_map("regexp map %s compiled in memory successfully",
							 map->name);
			}
		}
	}
	else {
		/*
		 * Large regexp maps: queue for async compilation via hs_helper.
		 * Use PCRE fallback until hyperscan is ready.
		 */
		msg_info_map("regexp map %s (%ud patterns) queued for async hyperscan compilation, using PCRE fallback",
					 map->name, re_map->regexps->len);

		rspamd_regexp_map_add_pending(re_map, map->name);

		/*
		 * Somebody might have compiled this very content already: another
		 * process of ours, or another instance sharing the cache backend. A
		 * notification is only broadcast when a database is compiled anew, so
		 * without looking into the cache here a map that has been read after
		 * that would keep using the fallback until the next compilation.
		 */
		if (rspamd_hs_cache_has_lua_backend() && map->event_loop != NULL &&
			!rspamd_worker_is_primary_controller(map->wrk)) {
			rspamd_regexp_map_load_from_cache_async(re_map,
													map->cfg->hs_cache_dir ? map->cfg->hs_cache_dir : RSPAMD_DBDIR,
													map->event_loop,
													rspamd_regexp_map_cache_probe_cb,
													g_strdup(map->name));
		}
	}
#endif
}

char *
rspamd_regexp_list_read_single(
	char *chunk,
	int len,
	struct map_cb_data *data,
	gboolean final)
{
	struct rspamd_regexp_map_helper *re_map;

	if (data->cur_data == NULL) {
		re_map = rspamd_map_helper_new_regexp(data->map, 0);
		data->cur_data = re_map;
	}

	return rspamd_parse_kv_list(
		chunk,
		len,
		data,
		rspamd_map_helper_insert_re,
		hash_fill,
		final);
}

char *
rspamd_glob_list_read_single(
	char *chunk,
	int len,
	struct map_cb_data *data,
	gboolean final)
{
	struct rspamd_regexp_map_helper *re_map;

	if (data->cur_data == NULL) {
		re_map = rspamd_map_helper_new_regexp(data->map, RSPAMD_REGEXP_MAP_FLAG_GLOB);
		data->cur_data = re_map;
	}

	return rspamd_parse_kv_list(
		chunk,
		len,
		data,
		rspamd_map_helper_insert_re,
		hash_fill,
		final);
}

char *
rspamd_regexp_list_read_multiple(
	char *chunk,
	int len,
	struct map_cb_data *data,
	gboolean final)
{
	struct rspamd_regexp_map_helper *re_map;

	if (data->cur_data == NULL) {
		re_map = rspamd_map_helper_new_regexp(data->map,
											  RSPAMD_REGEXP_MAP_FLAG_MULTIPLE);
		data->cur_data = re_map;
	}

	return rspamd_parse_kv_list(
		chunk,
		len,
		data,
		rspamd_map_helper_insert_re,
		hash_fill,
		final);
}

char *
rspamd_glob_list_read_multiple(
	char *chunk,
	int len,
	struct map_cb_data *data,
	gboolean final)
{
	struct rspamd_regexp_map_helper *re_map;

	if (data->cur_data == NULL) {
		re_map = rspamd_map_helper_new_regexp(data->map,
											  RSPAMD_REGEXP_MAP_FLAG_GLOB | RSPAMD_REGEXP_MAP_FLAG_MULTIPLE);
		data->cur_data = re_map;
	}

	return rspamd_parse_kv_list(
		chunk,
		len,
		data,
		rspamd_map_helper_insert_re,
		hash_fill,
		final);
}


void rspamd_regexp_list_fin(struct map_cb_data *data, void **target)
{
	struct rspamd_regexp_map_helper *re_map = NULL, *old_re_map;
	struct rspamd_map *map = data->map;

	if (data->errored) {
		/* Clean up the current data and do not touch prev data */
		if (data->cur_data) {
			msg_info_map("cleanup unfinished new data as error occurred for %s",
						 map->name);
			re_map = (struct rspamd_regexp_map_helper *) data->cur_data;
			rspamd_map_helper_destroy_regexp(re_map);
			data->cur_data = NULL;
		}
	}
	else {
		if (data->cur_data) {
			re_map = data->cur_data;
#ifdef WITH_HYPERSCAN
			/* Include serialization magic so version bumps invalidate cache */
			gsize magic_len;
			const unsigned char *magic = rspamd_hyperscan_get_magic(&magic_len);
			rspamd_cryptobox_hash_update(&re_map->hst, magic, magic_len);
#endif
			rspamd_cryptobox_hash_final(&re_map->hst, re_map->re_digest);
			memcpy(&data->map->digest, re_map->re_digest, sizeof(data->map->digest));
			rspamd_re_map_finalize(re_map);
			msg_info_map("read regexp list of %ud elements",
						 re_map->regexps->len);
			data->map->traverse_function = rspamd_map_helper_traverse_regexp;
			data->map->nelts = kh_size(re_map->htb);
		}

		if (target) {
			*target = data->cur_data;
		}

		if (data->prev_data) {
			old_re_map = data->prev_data;
			rspamd_map_helper_destroy_regexp(old_re_map);
		}
	}
}
void rspamd_regexp_list_dtor(struct map_cb_data *data)
{
	if (data->cur_data) {
		rspamd_map_helper_destroy_regexp(data->cur_data);
	}
}

#ifdef WITH_HYPERSCAN
static int
rspamd_match_hs_single_handler(unsigned int id, unsigned long long from,
							   unsigned long long to,
							   unsigned int flags, void *context)
{
	unsigned int *i = context;
	/* Always return non-zero as we need a single match here */

	*i = id;

	return 1;
}
#endif

gconstpointer
rspamd_match_regexp_map_single(struct rspamd_regexp_map_helper *map,
							   const char *in, gsize len)
{
	unsigned int i;
	rspamd_regexp_t *re;
	int res = 0;
	gpointer ret = NULL;
	struct rspamd_map_helper_value *val;
	gboolean validated = FALSE;

	g_assert(in != NULL);

	if (map == NULL || len == 0 || map->regexps == NULL) {
		return NULL;
	}

	if (map->map_flags & RSPAMD_REGEXP_MAP_FLAG_UTF) {
		if (rspamd_fast_utf8_validate(in, len) == 0) {
			validated = TRUE;
		}
	}
	else {
		validated = TRUE;
	}

#ifdef WITH_HYPERSCAN
	if (map->hs_db && map->hs_scratch) {

		if (validated) {

			res = hs_scan(rspamd_hyperscan_get_database(map->hs_db), in, len, 0,
						  map->hs_scratch,
						  rspamd_match_hs_single_handler, (void *) &i);

			if (res == HS_SCAN_TERMINATED) {
				res = 1;
				val = g_ptr_array_index(map->values, i);

				ret = val->value;
				val->hits++;
			}

			return ret;
		}
	}
#endif

	if (!res) {
		/* PCRE version */
		for (i = 0; i < map->regexps->len; i++) {
			re = g_ptr_array_index(map->regexps, i);

			if (rspamd_regexp_search(re, in, len, NULL, NULL, !validated, NULL)) {
				val = g_ptr_array_index(map->values, i);

				ret = val->value;
				val->hits++;
				break;
			}
		}
	}

	return ret;
}

#ifdef WITH_HYPERSCAN
struct rspamd_multiple_cbdata {
	GPtrArray *ar;
	struct rspamd_regexp_map_helper *map;
};

static int
rspamd_match_hs_multiple_handler(unsigned int id, unsigned long long from,
								 unsigned long long to,
								 unsigned int flags, void *context)
{
	struct rspamd_multiple_cbdata *cbd = context;
	struct rspamd_map_helper_value *val;


	if (id < cbd->map->values->len) {
		val = g_ptr_array_index(cbd->map->values, id);
		val->hits++;
		g_ptr_array_add(cbd->ar, val->value);
	}

	/* Always return zero as we need all matches here */
	return 0;
}
#endif

GPtrArray *
rspamd_match_regexp_map_all(struct rspamd_regexp_map_helper *map,
							const char *in, gsize len)
{
	unsigned int i;
	rspamd_regexp_t *re;
	GPtrArray *ret;
	int res = 0;
	gboolean validated = FALSE;
	struct rspamd_map_helper_value *val;

	if (map == NULL || map->regexps == NULL || len == 0) {
		return NULL;
	}

	g_assert(in != NULL);

	if (map->map_flags & RSPAMD_REGEXP_MAP_FLAG_UTF) {
		if (rspamd_fast_utf8_validate(in, len) == 0) {
			validated = TRUE;
		}
	}
	else {
		validated = TRUE;
	}

	ret = g_ptr_array_new();

#ifdef WITH_HYPERSCAN
	if (map->hs_db && map->hs_scratch) {

		if (validated) {
			struct rspamd_multiple_cbdata cbd;

			cbd.ar = ret;
			cbd.map = map;

			if (hs_scan(rspamd_hyperscan_get_database(map->hs_db), in, len,
						0, map->hs_scratch,
						rspamd_match_hs_multiple_handler, &cbd) == HS_SUCCESS) {
				res = 1;
			}
		}
	}
#endif

	if (!res) {
		/* PCRE version */
		for (i = 0; i < map->regexps->len; i++) {
			re = g_ptr_array_index(map->regexps, i);

			if (rspamd_regexp_search(re, in, len, NULL, NULL,
									 !validated, NULL)) {
				val = g_ptr_array_index(map->values, i);
				val->hits++;
				g_ptr_array_add(ret, val->value);
			}
		}
	}

	if (ret->len > 0) {
		return ret;
	}

	g_ptr_array_free(ret, TRUE);

	return NULL;
}

gconstpointer
rspamd_match_hash_map(struct rspamd_hash_map_helper *map, const char *in,
					  gsize len)
{
	khiter_t k;
	struct rspamd_map_helper_value *val;
	rspamd_ftok_t tok;

	if (map == NULL || map->htb == NULL) {
		return NULL;
	}

	tok.begin = in;
	tok.len = len;

	k = kh_get(rspamd_map_hash, map->htb, tok);

	if (k != kh_end(map->htb)) {
		val = kh_value(map->htb, k);
		val->hits++;

		return val->value;
	}

	return NULL;
}

gconstpointer
rspamd_match_radix_map(struct rspamd_radix_map_helper *map,
					   const unsigned char *in, gsize inlen)
{
	struct rspamd_map_helper_value *val;

	if (map == NULL || map->trie == NULL) {
		return NULL;
	}

	val = (struct rspamd_map_helper_value *) radix_find_compressed(map->trie,
																   in, inlen);

	if (val != (gconstpointer) RADIX_NO_VALUE) {
		val->hits++;

		return val->value;
	}

	return NULL;
}

gconstpointer
rspamd_match_radix_map_addr(struct rspamd_radix_map_helper *map,
							const rspamd_inet_addr_t *addr)
{
	struct rspamd_map_helper_value *val;

	if (map == NULL || map->trie == NULL) {
		return NULL;
	}

	val = (struct rspamd_map_helper_value *) radix_find_compressed_addr(map->trie, addr);

	if (val != (gconstpointer) RADIX_NO_VALUE) {
		val->hits++;

		return val->value;
	}

	return NULL;
}


/*
 * CBD stuff
 */

struct rspamd_cdb_map_helper *
rspamd_map_helper_new_cdb(struct rspamd_map *map)
{
	struct rspamd_cdb_map_helper *n;

	/* Ensure alignment for vectorized hash state inside */
	int ret = posix_memalign((void **) &n,
							 RSPAMD_ALIGNOF(struct rspamd_cdb_map_helper),
							 sizeof(*n));
	if (ret != 0 || n == NULL) {
		abort();
	}
	memset(n, 0, sizeof(*n));
	n->cdbs = (GQueue) G_QUEUE_INIT;
	n->map = map;

	rspamd_cryptobox_fast_hash_init(&n->hst, map_hash_seed);

	return n;
}

void rspamd_map_helper_destroy_cdb(struct rspamd_cdb_map_helper *c)
{
	if (c == NULL) {
		return;
	}

	GList *cur = c->cdbs.head;

	while (cur) {
		struct cdb *cdb = (struct cdb *) cur->data;

		cdb_free(cdb);
		g_free(cdb->filename);
		close(cdb->cdb_fd);
		g_free(cdb);

		cur = g_list_next(cur);
	}

	g_queue_clear(&c->cdbs);

	free(c);
}

char *
rspamd_cdb_list_read(char *chunk,
					 int len,
					 struct map_cb_data *data,
					 gboolean final)
{
	struct rspamd_cdb_map_helper *cdb_data;
	struct cdb *found = NULL;
	struct rspamd_map *map = data->map;

	g_assert(map->no_file_read);

	if (data->cur_data == NULL) {
		cdb_data = rspamd_map_helper_new_cdb(data->map);
		data->cur_data = cdb_data;
	}
	else {
		cdb_data = (struct rspamd_cdb_map_helper *) data->cur_data;
	}

	GList *cur = cdb_data->cdbs.head;

	while (cur) {
		struct cdb *elt = (struct cdb *) cur->data;

		if (strcmp(elt->filename, chunk) == 0) {
			found = elt;
			break;
		}

		cur = g_list_next(cur);
	}

	if (found == NULL) {
		/* New cdb */
		int fd;
		struct cdb *cdb;

		fd = rspamd_file_xopen(chunk, O_RDONLY, 0, TRUE);

		if (fd == -1) {
			msg_err_map("cannot open cdb map from %s: %s", chunk, strerror(errno));

			return NULL;
		}

		cdb = g_malloc0(sizeof(struct cdb));

		/* A cached HTTP map has its data behind a header */
		if (cdb_init_offset(cdb, fd, rspamd_map_get_no_file_read_offset(data->map)) == -1) {
			g_free(cdb);
			msg_err_map("cannot init cdb map from %s: %s", chunk, strerror(errno));

			return NULL;
		}

		cdb->filename = g_strdup(chunk);
		g_queue_push_tail(&cdb_data->cdbs, cdb);
		cdb_data->total_size += cdb->cdb_fsize;
		rspamd_cryptobox_fast_hash_update(&cdb_data->hst, chunk, len);
	}

	return chunk + len;
}

void rspamd_cdb_list_fin(struct map_cb_data *data, void **target)
{
	struct rspamd_map *map = data->map;
	struct rspamd_cdb_map_helper *cdb_data;

	if (data->errored) {
		/* Clean up the current data and do not touch prev data */
		if (data->cur_data) {
			msg_info_map("cleanup unfinished new data as error occurred for %s",
						 map->name);
			cdb_data = (struct rspamd_cdb_map_helper *) data->cur_data;
			rspamd_map_helper_destroy_cdb(cdb_data);
			data->cur_data = NULL;
		}
	}
	else {
		if (data->cur_data) {
			cdb_data = (struct rspamd_cdb_map_helper *) data->cur_data;
			msg_info_map("read cdb of %Hz size", cdb_data->total_size);
			data->map->traverse_function = NULL;
			data->map->nelts = 0;
			data->map->digest = rspamd_cryptobox_fast_hash_final(&cdb_data->hst);
		}

		if (target) {
			*target = data->cur_data;
		}

		if (data->prev_data) {
			cdb_data = (struct rspamd_cdb_map_helper *) data->prev_data;
			rspamd_map_helper_destroy_cdb(cdb_data);
		}
	}
}
void rspamd_cdb_list_dtor(struct map_cb_data *data)
{
	if (data->cur_data) {
		rspamd_map_helper_destroy_cdb(data->cur_data);
	}
}

gconstpointer
rspamd_match_cdb_map(struct rspamd_cdb_map_helper *map,
					 const char *in, gsize inlen)
{
	if (map == NULL || map->cdbs.head == NULL) {
		return NULL;
	}

	GList *cur = map->cdbs.head;
	static rspamd_ftok_t found;

	while (cur) {
		struct cdb *cdb = (struct cdb *) cur->data;

		if (cdb_find(cdb, in, inlen) > 0) {
			/* Extract and push value to lua as string */
			unsigned vlen;
			gconstpointer vpos;

			vpos = cdb->cdb_mem + cdb_datapos(cdb);
			vlen = cdb_datalen(cdb);
			found.len = vlen;
			found.begin = vpos;

			return &found; /* Do not reuse! */
		}

		cur = g_list_next(cur);
	}

	return NULL;
}

/*
 * Pending regexp map compilation queue for deferred HS compilation
 */
static GArray *pending_regexp_maps = NULL;

void rspamd_regexp_map_add_pending(struct rspamd_regexp_map_helper *re_map,
								   const char *name)
{
	struct rspamd_regexp_map_pending entry;
	struct rspamd_map *map;

	g_assert(re_map != NULL);
	g_assert(name != NULL);

	map = re_map->map;

	if (pending_regexp_maps == NULL) {
		pending_regexp_maps = g_array_new(FALSE, FALSE,
										  sizeof(struct rspamd_regexp_map_pending));
	}

	/* Replace existing entry with the same name to avoid stale re_map pointers
	 * after map reload (the old re_map gets destroyed but the pending entry
	 * would still reference it, causing use-after-free) */
	for (unsigned int i = 0; i < pending_regexp_maps->len; i++) {
		struct rspamd_regexp_map_pending *existing;

		existing = &g_array_index(pending_regexp_maps,
								  struct rspamd_regexp_map_pending, i);
		if (strcmp(existing->name, name) == 0) {
			existing->re_map = re_map;
			existing->queued_by = getpid();
			rspamd_regexp_map_get_hash(re_map, existing->hash);

			msg_info_map("updated pending regexp map '%s' (%ud patterns) in compilation queue",
						 name, re_map->regexps ? re_map->regexps->len : 0);
			return;
		}
	}

	entry.re_map = re_map;
	entry.name = g_strdup(name);
	entry.queued_by = getpid();
	rspamd_regexp_map_get_hash(re_map, entry.hash);

	g_array_append_val(pending_regexp_maps, entry);

	msg_info_map("added regexp map '%s' (%ud patterns) to pending compilation queue",
				 name, re_map->regexps ? re_map->regexps->len : 0);
}

struct rspamd_regexp_map_pending *
rspamd_regexp_map_get_pending(unsigned int *count)
{
	if (pending_regexp_maps == NULL || pending_regexp_maps->len == 0) {
		*count = 0;
		return NULL;
	}

	*count = pending_regexp_maps->len;
	return (struct rspamd_regexp_map_pending *) pending_regexp_maps->data;
}

void rspamd_regexp_map_clear_pending(void)
{
	if (pending_regexp_maps == NULL) {
		return;
	}

	for (unsigned int i = 0; i < pending_regexp_maps->len; i++) {
		struct rspamd_regexp_map_pending *entry;

		entry = &g_array_index(pending_regexp_maps,
							   struct rspamd_regexp_map_pending, i);
		g_free(entry->name);
	}

	g_array_free(pending_regexp_maps, TRUE);
	pending_regexp_maps = NULL;
}

void rspamd_regexp_map_remove_pending(const char *name)
{
	if (pending_regexp_maps == NULL || name == NULL) {
		return;
	}

	for (unsigned int i = 0; i < pending_regexp_maps->len; i++) {
		struct rspamd_regexp_map_pending *entry;

		entry = &g_array_index(pending_regexp_maps,
							   struct rspamd_regexp_map_pending, i);

		if (strcmp(entry->name, name) == 0) {
			g_free(entry->name);
			g_array_remove_index(pending_regexp_maps, i);

			return;
		}
	}
}

void rspamd_regexp_map_forget_pending(struct rspamd_regexp_map_helper *re_map)
{
	if (pending_regexp_maps == NULL || re_map == NULL) {
		return;
	}

	struct rspamd_map *map = re_map->map;

	for (unsigned int i = 0; i < pending_regexp_maps->len;) {
		struct rspamd_regexp_map_pending *entry;

		entry = &g_array_index(pending_regexp_maps,
							   struct rspamd_regexp_map_pending, i);

		if (entry->re_map == re_map) {
			msg_debug_map("regexp map '%s' is destroyed, dropping it from the compilation queue",
						  entry->name);
			g_free(entry->name);
			g_array_remove_index(pending_regexp_maps, i);
		}
		else {
			i++;
		}
	}
}

struct rspamd_regexp_map_helper *
rspamd_regexp_map_find_pending_by_hash(const unsigned char *hash)
{
	if (pending_regexp_maps == NULL || hash == NULL) {
		return NULL;
	}

	for (unsigned int i = 0; i < pending_regexp_maps->len; i++) {
		struct rspamd_regexp_map_pending *entry;

		entry = &g_array_index(pending_regexp_maps,
							   struct rspamd_regexp_map_pending, i);

		if (memcmp(entry->hash, hash, rspamd_cryptobox_HASHBYTES) == 0) {
			return entry->re_map;
		}
	}

	return NULL;
}

struct rspamd_regexp_map_helper *
rspamd_regexp_map_find_pending(const char *name)
{
	if (pending_regexp_maps == NULL || name == NULL) {
		return NULL;
	}

	for (unsigned int i = 0; i < pending_regexp_maps->len; i++) {
		struct rspamd_regexp_map_pending *entry;

		entry = &g_array_index(pending_regexp_maps,
							   struct rspamd_regexp_map_pending, i);
		if (strcmp(entry->name, name) == 0) {
			return entry->re_map;
		}
	}

	return NULL;
}

void rspamd_regexp_map_get_hash(struct rspamd_regexp_map_helper *re_map,
								unsigned char *hash_out)
{
	g_assert(re_map != NULL);
	g_assert(hash_out != NULL);

	memcpy(hash_out, re_map->re_digest, rspamd_cryptobox_HASHBYTES);
}

#ifdef WITH_HYPERSCAN

gboolean
rspamd_regexp_map_compile_hs_to_cache(struct rspamd_regexp_map_helper *re_map,
									  const char *cache_dir,
									  GError **err)
{
	hs_platform_info_t plt;
	hs_compile_error_t *hs_errors = NULL;
	hs_database_t *db = NULL;
	char *bytes = NULL;
	gsize len;
	char fp[PATH_MAX], np[PATH_MAX];
	int fd;
	struct rspamd_map *map;

	g_assert(re_map != NULL);
	g_assert(cache_dir != NULL);

	map = re_map->map;

	if (re_map->regexps == NULL || re_map->regexps->len == 0) {
		g_set_error(err, g_quark_from_static_string("regexp_map"), EINVAL,
					"regexp map is empty");
		return FALSE;
	}

	/* Patterns must already be prepared */
	if (re_map->patterns == NULL) {
		g_set_error(err, g_quark_from_static_string("regexp_map"), EINVAL,
					"regexp map patterns not prepared");
		return FALSE;
	}

	if (hs_populate_platform(&plt) != HS_SUCCESS) {
		g_set_error(err, g_quark_from_static_string("regexp_map"), EINVAL,
					"cannot populate hyperscan platform");
		return FALSE;
	}

	if (hs_compile_multi((const char **) re_map->patterns,
						 re_map->flags,
						 re_map->ids,
						 re_map->regexps->len,
						 HS_MODE_BLOCK,
						 &plt,
						 &db,
						 &hs_errors) != HS_SUCCESS) {
		g_set_error(err, g_quark_from_static_string("regexp_map"), EINVAL,
					"cannot compile hyperscan database: %s (pattern %d)",
					hs_errors ? hs_errors->message : "unknown error",
					hs_errors ? hs_errors->expression : -1);
		if (hs_errors) {
			hs_free_compile_error(hs_errors);
		}
		return FALSE;
	}

	if (hs_serialize_database(db, &bytes, &len) != HS_SUCCESS) {
		g_set_error(err, g_quark_from_static_string("regexp_map"), EINVAL,
					"cannot serialize hyperscan database");
		hs_free_database(db);
		return FALSE;
	}

	hs_free_database(db);

	/* Write to temp file and rename atomically */
	rspamd_snprintf(fp, sizeof(fp), "%s/hsmc-XXXXXXXXXXXXX", cache_dir);

	if ((fd = g_mkstemp_full(fp, O_WRONLY | O_CREAT | O_EXCL, 00644)) == -1) {
		g_set_error(err, g_quark_from_static_string("regexp_map"), errno,
					"cannot create temp file %s: %s", fp, strerror(errno));
		free(bytes);
		return FALSE;
	}

	if (write(fd, bytes, len) != (ssize_t) len) {
		g_set_error(err, g_quark_from_static_string("regexp_map"), errno,
					"cannot write to %s: %s", fp, strerror(errno));
		close(fd);
		unlink(fp);
		free(bytes);
		return FALSE;
	}

	free(bytes);
	fsync(fd);
	close(fd);

	rspamd_snprintf(np, sizeof(np), "%s/%*xs.hsmc",
					cache_dir,
					(int) rspamd_cryptobox_HASHBYTES / 2, re_map->re_digest);

	if (rename(fp, np) == -1) {
		g_set_error(err, g_quark_from_static_string("regexp_map"), errno,
					"cannot rename %s to %s: %s", fp, np, strerror(errno));
		unlink(fp);
		return FALSE;
	}

	msg_info_map("written cached hyperscan data for %s to %s (%Hz length)",
				 map ? map->name : "unknown", np, len);
	rspamd_hyperscan_notice_known(np);

	return TRUE;
}

struct rspamd_regexp_map_async_compile_ctx {
	struct rspamd_regexp_map_helper *re_map;
	rspamd_regexp_map_hs_cache_cb_t cb;
	void *ud;
	char *cache_dir;
	unsigned char *serialized_db;
	gsize serialized_len;
	gboolean callback_processed;
};

static void
rspamd_regexp_map_async_store_cb(gboolean success,
								 const unsigned char *data,
								 gsize len,
								 const char *error,
								 void *ud)
{
	struct rspamd_regexp_map_async_compile_ctx *ctx = ud;
	GError *err = NULL;

	(void) data;
	(void) len;

	if (ctx->callback_processed) {
		return;
	}
	ctx->callback_processed = TRUE;

	if (!success) {
		g_set_error(&err, g_quark_from_static_string("regexp_map"), EINVAL,
					"failed to store regexp map to cache backend: %s",
					error ? error : "unknown error");
	}

	if (ctx->cb) {
		ctx->cb(ctx->re_map, success, err, ctx->ud);
	}

	if (err) {
		g_error_free(err);
	}

	g_free(ctx->serialized_db);
	g_free(ctx->cache_dir);
	g_free(ctx);
}

void rspamd_regexp_map_compile_hs_to_cache_async(struct rspamd_regexp_map_helper *re_map,
												 const char *cache_dir,
												 struct ev_loop *event_loop,
												 rspamd_regexp_map_hs_cache_cb_t cb,
												 void *ud)
{
	GError *err = NULL;
	struct rspamd_map *map;

	g_assert(re_map != NULL);
	g_assert(cache_dir != NULL);

	map = re_map->map;

	/* All file operations go through Lua backend */
	g_assert(rspamd_hs_cache_has_lua_backend());
	hs_platform_info_t plt;
	hs_compile_error_t *hs_errors = NULL;
	hs_database_t *db = NULL;
	char *bytes = NULL;
	gsize len;

	if (re_map->regexps == NULL || re_map->regexps->len == 0) {
		g_set_error(&err, g_quark_from_static_string("regexp_map"), EINVAL,
					"regexp map is empty");
		if (cb) {
			cb(re_map, FALSE, err, ud);
		}
		g_error_free(err);
		return;
	}

	if (re_map->patterns == NULL) {
		g_set_error(&err, g_quark_from_static_string("regexp_map"), EINVAL,
					"regexp map patterns not prepared");
		if (cb) {
			cb(re_map, FALSE, err, ud);
		}
		g_error_free(err);
		return;
	}

	if (hs_populate_platform(&plt) != HS_SUCCESS) {
		g_set_error(&err, g_quark_from_static_string("regexp_map"), EINVAL,
					"cannot populate hyperscan platform");
		if (cb) {
			cb(re_map, FALSE, err, ud);
		}
		g_error_free(err);
		return;
	}

	if (hs_compile_multi((const char **) re_map->patterns,
						 re_map->flags,
						 re_map->ids,
						 re_map->regexps->len,
						 HS_MODE_BLOCK,
						 &plt,
						 &db,
						 &hs_errors) != HS_SUCCESS) {
		g_set_error(&err, g_quark_from_static_string("regexp_map"), EINVAL,
					"cannot compile hyperscan database: %s (pattern %d)",
					hs_errors ? hs_errors->message : "unknown error",
					hs_errors ? hs_errors->expression : -1);
		if (hs_errors) {
			hs_free_compile_error(hs_errors);
		}
		if (cb) {
			cb(re_map, FALSE, err, ud);
		}
		g_error_free(err);
		return;
	}

	if (hs_serialize_database(db, &bytes, &len) != HS_SUCCESS) {
		g_set_error(&err, g_quark_from_static_string("regexp_map"), EINVAL,
					"cannot serialize hyperscan database");
		hs_free_database(db);
		if (cb) {
			cb(re_map, FALSE, err, ud);
		}
		g_error_free(err);
		return;
	}

	hs_free_database(db);

	msg_info_map("compiled hyperscan database for %s (%Hz bytes), storing via Lua backend",
				 map ? map->name : "unknown", len);

	char cache_key[rspamd_cryptobox_HASHBYTES * 2 + 1];
	rspamd_snprintf(cache_key, sizeof(cache_key), "%*xs",
					(int) rspamd_cryptobox_HASHBYTES / 2, re_map->re_digest);

	struct rspamd_regexp_map_async_compile_ctx *ctx = g_malloc0(sizeof(*ctx));
	ctx->re_map = re_map;
	ctx->cb = cb;
	ctx->ud = ud;
	ctx->cache_dir = g_strdup(cache_dir);
	ctx->serialized_db = (unsigned char *) bytes;
	ctx->serialized_len = len;

	rspamd_hs_cache_lua_save_async(cache_key,
								   re_map->map ? re_map->map->name : "regexp_map",
								   ctx->serialized_db, ctx->serialized_len,
								   rspamd_regexp_map_async_store_cb, ctx);
}

gboolean
rspamd_regexp_map_load_from_cache(struct rspamd_regexp_map_helper *re_map,
								  const char *cache_dir)
{
	char fp[PATH_MAX];
	struct rspamd_map *map;

	g_assert(re_map != NULL);
	g_assert(cache_dir != NULL);

	map = re_map->map;

	rspamd_snprintf(fp, sizeof(fp), "%s/%*xs.hsmc",
					cache_dir,
					(int) rspamd_cryptobox_HASHBYTES / 2, re_map->re_digest);

	rspamd_hyperscan_t *hs_db = rspamd_hyperscan_maybe_load(fp, 0);

	if (hs_db == NULL) {
		msg_info_map("cannot load hyperscan database from %s for %s",
					 fp, map ? map->name : "unknown");
		return FALSE;
	}

	/* Free old database if any */
	if (re_map->hs_db != NULL) {
		rspamd_hyperscan_free(re_map->hs_db, true);
		re_map->hs_db = NULL;
	}

	if (re_map->hs_scratch != NULL) {
		hs_free_scratch(re_map->hs_scratch);
		re_map->hs_scratch = NULL;
	}

	re_map->hs_db = hs_db;

	if (hs_alloc_scratch(rspamd_hyperscan_get_database(re_map->hs_db),
						 &re_map->hs_scratch) != HS_SUCCESS) {
		msg_err_map("cannot allocate scratch space for hyperscan");
		rspamd_hyperscan_free(re_map->hs_db, true);
		re_map->hs_db = NULL;
		return FALSE;
	}

	msg_info_map("loaded hyperscan database from %s for %s",
				 fp, map ? map->name : "unknown");

	return TRUE;
}

struct rspamd_regexp_map_async_load_ctx {
	/*
	 * The helper is not kept here on purpose: a map can be re-read whilst the
	 * load is in flight and the old helper is then destroyed. The map itself
	 * lives as long as the configuration and knows the digest of its current
	 * content, which is enough to find the helper to install the database in
	 */
	struct rspamd_map *map;
	uint64_t map_digest;
	void (*cb)(gboolean success, void *ud);
	void *ud;
	char *cache_dir;
	/*
	 * The cache key of the entry being loaded: the load callback needs it to
	 * drop the entry when deserialization fails. By that time the load request
	 * itself no longer carries the key, and the map may have been re-read in
	 * the meantime, so the key cannot be recovered from the current helper
	 */
	char cache_key[rspamd_cryptobox_HASHBYTES * 2 + 1];
	gboolean callback_processed;
};

/*
 * Digests of the databases being loaded right now: a map is put in the queue by
 * the read callback and announced by a notification, so without this the very
 * same database would be fetched twice, and these are megabytes
 */
static GArray *inflight_map_loads = NULL;

static gboolean
rspamd_regexp_map_load_inflight(uint64_t digest, gboolean add)
{
	if (inflight_map_loads == NULL) {
		if (!add) {
			return FALSE;
		}

		inflight_map_loads = g_array_new(FALSE, FALSE, sizeof(uint64_t));
	}

	for (unsigned int i = 0; i < inflight_map_loads->len; i++) {
		if (g_array_index(inflight_map_loads, uint64_t, i) == digest) {
			if (!add) {
				g_array_remove_index_fast(inflight_map_loads, i);
			}

			return TRUE;
		}
	}

	if (add) {
		g_array_append_val(inflight_map_loads, digest);
	}

	return FALSE;
}

static void
rspamd_regexp_map_async_load_cb(gboolean success,
								const unsigned char *data,
								gsize len,
								const char *error,
								void *ud)
{
	struct rspamd_regexp_map_async_load_ctx *ctx = ud;
	struct rspamd_map *map = ctx->map;
	struct rspamd_regexp_map_helper *re_map = NULL;
	gboolean result = FALSE;

	if (ctx->callback_processed) {
		return;
	}
	ctx->callback_processed = TRUE;
	rspamd_regexp_map_load_inflight(ctx->map_digest, FALSE);

	if (map->user_data != NULL && map->digest == ctx->map_digest) {
		re_map = (struct rspamd_regexp_map_helper *) *map->user_data;
	}

	if (re_map == NULL) {
		/* The map has been re-read: the database we have asked for is stale */
		msg_info_map("skip the hyperscan database from the cache backend for %s, "
					 "the map has been re-read in the meantime",
					 map->name);
	}
	else if (!success || data == NULL || len == 0) {
		msg_warn_map("failed to load regexp map from cache backend: %s",
					 error ? error : "no data");
	}
	else {
		hs_database_t *db = NULL;

		if (hs_deserialize_database((const char *) data, len, &db) != HS_SUCCESS) {
			msg_err_map("cannot deserialize hyperscan database from the cache backend for %s: "
						"removing the stale entry",
						map ? map->name : "unknown");
			/*
			 * Stale blob (e.g. serialized by an incompatible hyperscan version
			 * or fork): remove it so that the pending compilation queue or
			 * hs_helper recompiles and re-stores a valid database, as re_cache does
			 */
			rspamd_hs_cache_lua_delete_async(ctx->cache_key,
											 map ? map->name : "regexp_map",
											 NULL, NULL);
		}
		else {
			/* Free old database if any */
			if (re_map->hs_db != NULL) {
				rspamd_hyperscan_free(re_map->hs_db, true);
				re_map->hs_db = NULL;
			}

			if (re_map->hs_scratch != NULL) {
				hs_free_scratch(re_map->hs_scratch);
				re_map->hs_scratch = NULL;
			}

			re_map->hs_db = rspamd_hyperscan_from_raw_db(db, NULL);

			if (hs_alloc_scratch(rspamd_hyperscan_get_database(re_map->hs_db),
								 &re_map->hs_scratch) != HS_SUCCESS) {
				msg_err_map("cannot allocate scratch space for hyperscan");
				rspamd_hyperscan_free(re_map->hs_db, true);
				re_map->hs_db = NULL;
			}
			else {
				msg_info_map("loaded hyperscan database from cache backend for %s",
							 map ? map->name : "unknown");
				result = TRUE;
			}
		}
	}

	if (ctx->cb) {
		ctx->cb(result, ctx->ud);
	}

	g_free(ctx->cache_dir);
	g_free(ctx);
}

void rspamd_regexp_map_load_from_cache_async(struct rspamd_regexp_map_helper *re_map,
											 const char *cache_dir,
											 struct ev_loop *event_loop,
											 void (*cb)(gboolean success, void *ud),
											 void *ud)
{
	g_assert(re_map != NULL);
	g_assert(cache_dir != NULL);

	/* All file operations go through Lua backend */
	g_assert(rspamd_hs_cache_has_lua_backend());

	/* msg_debug_map expects a `map` in scope */
	struct rspamd_map *map = re_map->map;

	char cache_key[rspamd_cryptobox_HASHBYTES * 2 + 1];
	rspamd_snprintf(cache_key, sizeof(cache_key), "%*xs",
					(int) rspamd_cryptobox_HASHBYTES / 2, re_map->re_digest);

	uint64_t map_digest;

	/* Same tag the map keeps for its current content, see rspamd_regexp_list_fin */
	memcpy(&map_digest, re_map->re_digest, sizeof(map_digest));

	if (re_map->hs_db != NULL) {
		/* A helper belongs to one version of the content, so this one is ours */
		msg_debug_map("hyperscan database is already installed for %s", map->name);

		if (cb) {
			cb(TRUE, ud);
		}

		return;
	}

	if (rspamd_regexp_map_load_inflight(map_digest, TRUE)) {
		msg_debug_map("the very database is already being loaded for %s", map->name);

		if (cb) {
			cb(FALSE, ud);
		}

		return;
	}

	struct rspamd_regexp_map_async_load_ctx *ctx = g_malloc0(sizeof(*ctx));
	ctx->map = re_map->map;
	ctx->cb = cb;
	ctx->ud = ud;
	ctx->cache_dir = g_strdup(cache_dir);
	rspamd_strlcpy(ctx->cache_key, cache_key, sizeof(ctx->cache_key));
	ctx->map_digest = map_digest;

	rspamd_hs_cache_lua_load_async(cache_key,
								   re_map->map ? re_map->map->name : "regexp_map",
								   rspamd_regexp_map_async_load_cb, ctx);
}

/*
 * Compile the queued regexp maps and notify the workers so that they hot-swap
 * their databases. The queue is process local, so every process that has read
 * a map on its own has to drive this: hs_helper only inherits what has been
 * read before the fork.
 */
struct rspamd_regexp_map_pending_ctx {
	struct rspamd_worker *worker;
	struct ev_loop *event_loop;
	char *cache_dir;
	/*
	 * Own copy of the queued names: the queue itself is an array that a map
	 * read can reallocate whilst we are working, so pointers into it must not
	 * be kept, and the helper behind a name can be replaced by a map reload
	 */
	GPtrArray *names;
	unsigned int idx;
	unsigned int flags;
	/* An entry has been left queued, so another round is due */
	gboolean requeue;
	/* Digest of the version we are working on, to detect a map reload */
	unsigned char hash[rspamd_cryptobox_HASHBYTES];
	gboolean compile_cb_called;
	ref_entry_t ref;
};

/* Only one drain at a time, as every map update triggers another attempt */
static gboolean pending_regexp_maps_compiling = FALSE;

static void rspamd_regexp_map_compile_pending_next(struct rspamd_regexp_map_pending_ctx *rmctx);

/* Deferred restart of the draining, see the context destructor */
struct rspamd_regexp_map_requeue {
	struct rspamd_worker *worker;
	struct ev_loop *event_loop;
	char *cache_dir;
	unsigned int flags;
	ev_timer tm;
};

static void
rspamd_regexp_map_requeue_cb(EV_P_ ev_timer *w, int revents)
{
	struct rspamd_regexp_map_requeue *rq = (struct rspamd_regexp_map_requeue *) w->data;

	ev_timer_stop(EV_A_ w);
	rspamd_regexp_map_compile_pending_async(rq->worker, rq->event_loop,
											rq->cache_dir, rq->flags);
	g_free(rq->cache_dir);
	g_free(rq);
}

static void
rspamd_regexp_map_pending_ctx_dtor(void *p)
{
	struct rspamd_regexp_map_pending_ctx *rmctx = p;

	pending_regexp_maps_compiling = FALSE;

	/*
	 * A map has been re-read whilst we were compiling it, so its new version is
	 * still queued: compile it at once instead of waiting for the next map
	 * update to trigger the draining again
	 */
	if (rmctx->requeue && rmctx->worker->state == rspamd_worker_state_running) {
		struct rspamd_regexp_map_requeue *rq = g_malloc0(sizeof(*rq));

		rq->worker = rmctx->worker;
		rq->event_loop = rmctx->event_loop;
		rq->cache_dir = g_strdup(rmctx->cache_dir);
		rq->flags = rmctx->flags;
		rq->tm.data = rq;
		ev_timer_init(&rq->tm, rspamd_regexp_map_requeue_cb, 0.0, 0.0);
		ev_timer_start(rq->event_loop, &rq->tm);
	}

	g_ptr_array_free(rmctx->names, TRUE);
	g_free(rmctx->cache_dir);
	g_free(rmctx);
}

/*
 * Resolve the helper currently queued under this name and remember its digest.
 * It has to be done afresh at every step, as a map reload replaces the helper
 * and frees the old one whilst we are working
 */
static struct rspamd_regexp_map_helper *
rspamd_regexp_map_pending_resolve(struct rspamd_regexp_map_pending_ctx *rmctx,
								  const char *name)
{
	struct rspamd_regexp_map_helper *re_map;

	re_map = rspamd_regexp_map_find_pending(name);

	if (re_map != NULL) {
		rspamd_regexp_map_get_hash(re_map, rmctx->hash);
	}

	return re_map;
}

/*
 * Drop the entry unless the map has been re-read whilst we were compiling: in
 * that case the queue holds a newer version that still has to be compiled
 */
static void
rspamd_regexp_map_pending_done_with(struct rspamd_regexp_map_pending_ctx *rmctx,
									const char *name)
{
	struct rspamd_regexp_map_helper *re_map;
	unsigned char hash[rspamd_cryptobox_HASHBYTES];

	re_map = rspamd_regexp_map_find_pending(name);

	if (re_map == NULL) {
		return;
	}

	rspamd_regexp_map_get_hash(re_map, hash);

	if (memcmp(hash, rmctx->hash, sizeof(hash)) == 0) {
		rspamd_regexp_map_remove_pending(name);
	}
	else {
		msg_debug_hyperscan("regexp map '%s' has been re-read, leaving it queued",
							name);
		rmctx->requeue = TRUE;
	}
}

static void
rspamd_regexp_map_pending_notify(struct rspamd_regexp_map_pending_ctx *rmctx,
								 const char *name)
{
	struct rspamd_srv_command srv_cmd;

	memset(&srv_cmd, 0, sizeof(srv_cmd));
	srv_cmd.type = RSPAMD_SRV_REGEXP_MAP_LOADED;
	memcpy(srv_cmd.cmd.re_map_loaded.digest, rmctx->hash,
		   sizeof(srv_cmd.cmd.re_map_loaded.digest));
	rspamd_strlcpy(srv_cmd.cmd.re_map_loaded.name, name,
				   sizeof(srv_cmd.cmd.re_map_loaded.name));

	rspamd_srv_send_command(rmctx->worker, rmctx->event_loop, &srv_cmd, -1,
							NULL, NULL);
	msg_debug_hyperscan("sent regexp map loaded notification for '%s'", name);
}

/*
 * Load the database for our own copy of the map: compiling merely stores it,
 * and the notification we have just sent never comes back to us, as the main
 * process excludes the sender from the broadcast
 */
static void
rspamd_regexp_map_pending_install(struct rspamd_regexp_map_pending_ctx *rmctx,
								  const char *name)
{
	struct rspamd_regexp_map_helper *re_map;

	if (!(rmctx->flags & RSPAMD_REGEXP_MAP_PENDING_INSTALL)) {
		return;
	}

	re_map = rspamd_regexp_map_find_pending(name);

	if (re_map != NULL) {
		rspamd_regexp_map_load_from_cache_async(re_map, rmctx->cache_dir,
												rmctx->event_loop,
												rspamd_regexp_map_cache_probe_cb,
												g_strdup(name));
	}
}

static void
rspamd_regexp_map_pending_compiled_cb(struct rspamd_regexp_map_helper *re_map,
									  gboolean success,
									  GError *err,
									  void *ud)
{
	struct rspamd_regexp_map_pending_ctx *rmctx = ud;
	const char *name;

	(void) re_map;

	if (rmctx->compile_cb_called) {
		REF_RELEASE(rmctx);
		return;
	}
	rmctx->compile_cb_called = TRUE;

	name = g_ptr_array_index(rmctx->names, rmctx->idx);
	rspamd_worker_set_busy(rmctx->worker, rmctx->event_loop, NULL);

	if (!success) {
		msg_err("failed to compile regexp map '%s': %e", name, err);
	}
	else {
		rspamd_regexp_map_pending_notify(rmctx, name);
		rspamd_regexp_map_pending_install(rmctx, name);
	}

	/* Done either way: a broken map would burn CPU on every map update */
	rspamd_regexp_map_pending_done_with(rmctx, name);
	rmctx->idx++;
	rspamd_regexp_map_compile_pending_next(rmctx);
	REF_RELEASE(rmctx);
}

static void
rspamd_regexp_map_pending_cache_cb(gboolean success,
								   const unsigned char *data,
								   gsize len,
								   const char *error,
								   void *ud)
{
	struct rspamd_regexp_map_pending_ctx *rmctx = ud;
	const char *name = g_ptr_array_index(rmctx->names, rmctx->idx);
	gboolean valid = FALSE;
	unsigned char hash[rspamd_cryptobox_HASHBYTES];
	struct rspamd_regexp_map_helper *re_map;

	(void) error;

	/* Resolve the current helper before trusting the cached version */
	memcpy(hash, rmctx->hash, sizeof(hash));
	re_map = rspamd_regexp_map_pending_resolve(rmctx, name);

	if (re_map == NULL) {
		msg_debug_hyperscan("regexp map '%s' has left the queue", name);
		rmctx->idx++;
		rspamd_regexp_map_compile_pending_next(rmctx);
		REF_RELEASE(rmctx);
		return;
	}

	if (success && data != NULL && len > 0 &&
		memcmp(hash, rmctx->hash, sizeof(hash)) == 0) {
		hs_database_t *db = NULL;
		hs_error_t ret = hs_deserialize_database((const char *) data, len, &db);

		if (ret == HS_SUCCESS) {
			hs_free_database(db);
			valid = TRUE;
		}
		else {
			msg_info("recompiling stale regexp map cache for '%s': error %d", name, ret);
		}
	}

	if (valid) {
		msg_debug_hyperscan("valid regexp map cache for '%s', skipping compilation",
							name);
		rspamd_regexp_map_pending_notify(rmctx, name);
		rspamd_regexp_map_pending_install(rmctx, name);
		rspamd_regexp_map_pending_done_with(rmctx, name);
		rmctx->idx++;
		rspamd_regexp_map_compile_pending_next(rmctx);
		REF_RELEASE(rmctx);
		return;
	}

	/* Need to compile+store */
	rspamd_worker_set_busy(rmctx->worker, rmctx->event_loop, "compile regexp map");
	/*
	 * DO NOT call ev_run() here - we're inside a Redis callback chain and
	 * ev_run can trigger Lua GC which may try to finalize lua_redis userdata
	 * while we're still processing. The busy notification will be sent on
	 * the next event loop iteration after this callback returns.
	 */
	rmctx->compile_cb_called = FALSE;
	REF_RETAIN(rmctx);
	rspamd_regexp_map_compile_hs_to_cache_async(re_map, rmctx->cache_dir,
												rmctx->event_loop,
												rspamd_regexp_map_pending_compiled_cb,
												rmctx);
	/* Release the reference from load_async callback */
	REF_RELEASE(rmctx);
}

static void
rspamd_regexp_map_compile_pending_next(struct rspamd_regexp_map_pending_ctx *rmctx)
{
	struct rspamd_regexp_map_helper *re_map;
	const char *name;

	while (rmctx->idx < rmctx->names->len) {
		if (rmctx->worker->state != rspamd_worker_state_running) {
			msg_debug_hyperscan("worker terminating, stopping regexp map compilation");
			goto done;
		}

		name = g_ptr_array_index(rmctx->names, rmctx->idx);
		re_map = rspamd_regexp_map_pending_resolve(rmctx, name);

		if (re_map == NULL) {
			/* Compiled by an earlier drain or the map is gone */
			rmctx->idx++;
			continue;
		}

		msg_debug_hyperscan("processing regexp map '%s'", name);

		if (rspamd_hs_cache_has_lua_backend()) {
			char cache_key[rspamd_cryptobox_HASHBYTES * 2 + 1];

			rspamd_snprintf(cache_key, sizeof(cache_key), "%*xs",
							(int) rspamd_cryptobox_HASHBYTES / 2, rmctx->hash);
			REF_RETAIN(rmctx);
			rspamd_hs_cache_lua_load_async(cache_key, name,
										   rspamd_regexp_map_pending_cache_cb, rmctx);
			return;
		}

		/* File backend path: check if cache file exists */
		char fp[PATH_MAX];

		rspamd_snprintf(fp, sizeof(fp), "%s/%*xs.hsmc", rmctx->cache_dir,
						(int) rspamd_cryptobox_HASHBYTES / 2, rmctx->hash);

		if (access(fp, R_OK) == 0) {
			msg_debug_hyperscan("cache file %s already exists for regexp map '%s', "
								"skipping compilation",
								fp, name);
		}
		else {
			GError *err = NULL;

			rspamd_worker_set_busy(rmctx->worker, rmctx->event_loop, "compile regexp map");
			/* Flush the busy notification before blocking on compilation */
			ev_run(rmctx->event_loop, EVRUN_NOWAIT);
			/* That could have re-read the map, so resolve the helper again */
			re_map = rspamd_regexp_map_pending_resolve(rmctx, name);

			if (re_map != NULL &&
				!rspamd_regexp_map_compile_hs_to_cache(re_map, rmctx->cache_dir, &err)) {
				msg_err("failed to compile regexp map '%s': %e", name, err);

				if (err) {
					g_error_free(err);
				}
			}

			rspamd_worker_set_busy(rmctx->worker, rmctx->event_loop, NULL);
		}

		rspamd_regexp_map_pending_notify(rmctx, name);
		rspamd_regexp_map_pending_done_with(rmctx, name);
		rmctx->idx++;
	}

done:
	REF_RELEASE(rmctx);
}

void rspamd_regexp_map_compile_pending_async(struct rspamd_worker *worker,
											 struct ev_loop *event_loop,
											 const char *cache_dir,
											 unsigned int flags)
{
	struct rspamd_regexp_map_pending *pending;
	unsigned int count = 0, i;

	if (worker == NULL || event_loop == NULL || cache_dir == NULL) {
		return;
	}

	if (pending_regexp_maps_compiling) {
		msg_debug_hyperscan("regexp map compilation is already in progress");
		return;
	}

	pending = rspamd_regexp_map_get_pending(&count);

	if (pending == NULL || count == 0) {
		msg_debug_hyperscan("no pending regexp map compilations");
		return;
	}

	msg_debug_hyperscan("processing %ud pending regexp map compilations", count);

	struct rspamd_regexp_map_pending_ctx *rmctx = g_malloc0(sizeof(*rmctx));
	rmctx->worker = worker;
	rmctx->event_loop = event_loop;
	rmctx->cache_dir = g_strdup(cache_dir);
	rmctx->flags = flags;
	rmctx->names = g_ptr_array_new_full(count, g_free);

	for (i = 0; i < count; i++) {
		if ((flags & RSPAMD_REGEXP_MAP_PENDING_OWN_ONLY) &&
			pending[i].queued_by != getpid()) {
			/* Inherited from the main process, hence hs_helper deals with it */
			msg_debug_hyperscan("skip regexp map '%s' queued before the fork",
								pending[i].name);
			continue;
		}

		g_ptr_array_add(rmctx->names, g_strdup(pending[i].name));
	}

	if (rmctx->names->len == 0) {
		g_ptr_array_free(rmctx->names, TRUE);
		g_free(rmctx->cache_dir);
		g_free(rmctx);

		return;
	}

	pending_regexp_maps_compiling = TRUE;
	REF_INIT_RETAIN(rmctx, rspamd_regexp_map_pending_ctx_dtor);

	rspamd_regexp_map_compile_pending_next(rmctx);
}

#else /* !WITH_HYPERSCAN */

gboolean
rspamd_regexp_map_compile_hs_to_cache(struct rspamd_regexp_map_helper *re_map,
									  const char *cache_dir,
									  GError **err)
{
	(void) re_map;
	(void) cache_dir;
	g_set_error(err, g_quark_from_static_string("regexp_map"), ENOTSUP,
				"hyperscan not supported");
	return FALSE;
}

void rspamd_regexp_map_compile_hs_to_cache_async(struct rspamd_regexp_map_helper *re_map,
												 const char *cache_dir,
												 struct ev_loop *event_loop,
												 rspamd_regexp_map_hs_cache_cb_t cb,
												 void *ud)
{
	(void) re_map;
	(void) cache_dir;
	(void) event_loop;
	GError *err = NULL;
	g_set_error(&err, g_quark_from_static_string("regexp_map"), ENOTSUP,
				"hyperscan not supported");
	if (cb) {
		cb(re_map, FALSE, err, ud);
	}
	g_error_free(err);
}

gboolean
rspamd_regexp_map_load_from_cache(struct rspamd_regexp_map_helper *re_map,
								  const char *cache_dir)
{
	(void) re_map;
	(void) cache_dir;
	return FALSE;
}

void rspamd_regexp_map_load_from_cache_async(struct rspamd_regexp_map_helper *re_map,
											 const char *cache_dir,
											 struct ev_loop *event_loop,
											 void (*cb)(gboolean success, void *ud),
											 void *ud)
{
	(void) re_map;
	(void) cache_dir;
	(void) event_loop;
	if (cb) {
		cb(FALSE, ud);
	}
}

void rspamd_regexp_map_compile_pending_async(struct rspamd_worker *worker,
											 struct ev_loop *event_loop,
											 const char *cache_dir,
											 unsigned int flags)
{
	(void) worker;
	(void) event_loop;
	(void) cache_dir;
	(void) flags;
}

#endif /* WITH_HYPERSCAN */
