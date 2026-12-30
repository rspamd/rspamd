/*
 * Copyright 2026 Vsevolod Stakhov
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

#ifndef RSPAMD_SPF_PARSER_H
#define RSPAMD_SPF_PARSER_H

#include "config.h"
#include "libserver/spf.h"
#include "libutil/addr.h"
#include "libutil/fstring.h"
#include "libutil/mem_pool.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Syntax of SPF records (RFC 7208). There are no DNS requests, no logging and
 * no decisions about a record here, all that is done in spf.c
 */

enum rspamd_spf_term_kind {
	RSPAMD_SPF_TERM_UNKNOWN = 0,
	RSPAMD_SPF_TERM_VERSION, /* starts with `v`, as a rule `v=spf1` once more */
	RSPAMD_SPF_TERM_ALL,
	RSPAMD_SPF_TERM_A,
	RSPAMD_SPF_TERM_MX,
	RSPAMD_SPF_TERM_PTR,
	RSPAMD_SPF_TERM_IP4,
	RSPAMD_SPF_TERM_IP6,
	RSPAMD_SPF_TERM_EXISTS,
	RSPAMD_SPF_TERM_INCLUDE,
	RSPAMD_SPF_TERM_REDIRECT,
	RSPAMD_SPF_TERM_EXP,
};

enum rspamd_spf_term_error {
	RSPAMD_SPF_TERM_OK = 0,
	RSPAMD_SPF_TERM_BAD_ADDRESS,
	RSPAMD_SPF_TERM_BAD_PREFIX,
};

struct rspamd_spf_term {
	enum rspamd_spf_term_kind kind;
	enum rspamd_spf_term_error error;
	spf_mech_t mech;
	/* Both are parts of the parsed text, a domain that is too long for DNS is cut */
	rspamd_ftok_t text;                          /* the term without its qualifier */
	rspamd_ftok_t value;                         /* domain or address without prefix lengths, can be empty */
	unsigned char addr[sizeof(struct in6_addr)]; /* of ip4 and ip6 */
	/* Prefix lengths, those of a single address if omitted */
	unsigned int prefix_v4;
	unsigned int prefix_v6;
};

/**
 * Parse a term of a record, its macros must be expanded already
 */
void rspamd_spf_parse_term(const char *text, struct rspamd_spf_term *term);

/**
 * Tells if a term is `all` with any qualifier, this is faster than to parse it
 */
gboolean rspamd_spf_is_all(const char *text);

/* What macros stand for, NULL means that a value is not known */
struct rspamd_spf_macro_values {
	const char *sender;
	const char *local_part;
	const char *sender_domain;
	const char *cur_domain;
	const char *helo;
	const rspamd_inet_addr_t *addr;
};

enum rspamd_spf_macro_status {
	RSPAMD_SPF_MACRO_NONE = 0, /* nothing to expand, the text is used as it is */
	RSPAMD_SPF_MACRO_EXPANDED,
	/* Errors */
	RSPAMD_SPF_MACRO_BAD_ESCAPE, /* something unknown after `%` */
	RSPAMD_SPF_MACRO_BAD_CHAR,   /* unknown macro letter or transformer */
	RSPAMD_SPF_MACRO_UNFINISHED, /* the text ends inside of a macro */
};

struct rspamd_spf_expansion {
	enum rspamd_spf_macro_status status;
	char bad_char;
	const char *text; /* allocated from the pool, NULL if not expanded */
};

/**
 * Expand the macros of a term
 */
void rspamd_spf_expand_macros(rspamd_mempool_t *pool,
							  const struct rspamd_spf_macro_values *values,
							  const char *text,
							  struct rspamd_spf_expansion *res);

/**
 * Tells if a text is a record of SPF version 1
 */
gboolean rspamd_spf_is_spf1(const char *record);

/**
 * Returns the terms of an SPF or a Sender ID record, that is what follows its
 * version, or NULL if it is neither of them.
 * @param bad_sender_id set if the version of a Sender ID record is malformed
 */
const char *rspamd_spf_skip_version(const char *record, gboolean *bad_sender_id);

#ifdef __cplusplus
}
#endif

#endif
