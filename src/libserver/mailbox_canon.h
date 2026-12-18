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

#ifndef RSPAMD_MAILBOX_CANON_H
#define RSPAMD_MAILBOX_CANON_H

/**
 * @file mailbox_canon.h
 * C interface of the mailbox canonicaliser (see mailbox_canon.hxx for the
 * C++ one and for the rules).
 *
 * The canonical form of a mailbox is a comparison and lookup key. It is not
 * an address to deliver to and must never be written back to a task.
 */

#include "config.h"
#include "mem_pool.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Option flags
 */
enum rspamd_mailbox_canon_opt_flags {
	/* Do not lowercase: the local part and a domain that is not folded keep
	 * the case of the input (domains are still compared without case) */
	RSPAMD_MAILBOX_CANON_KEEP_CASE = 1u << 0,
};

/**
 * What the canonicaliser did, a bitset in the result
 */
enum rspamd_mailbox_canon_flags {
	/* The local part was cut at a tag delimiter */
	RSPAMD_MAILBOX_CANON_TAG_STRIPPED = 1u << 0,
	/* Dots were removed from the local part (dotless domain) */
	RSPAMD_MAILBOX_CANON_DOTS_REMOVED = 1u << 1,
	/* The domain was replaced by an equivalent one */
	RSPAMD_MAILBOX_CANON_DOMAIN_FOLDED = 1u << 2,
	/* At least one ASCII letter was lowercased */
	RSPAMD_MAILBOX_CANON_LOWERCASED = 1u << 3,
};

enum rspamd_mailbox_canon_status {
	RSPAMD_MAILBOX_CANON_OK = 0,
	/* The local part is empty: such a mailbox has no canonical form */
	RSPAMD_MAILBOX_CANON_NO_LOCAL,
	/* The buffer is too small, `needed` in the result tells the size */
	RSPAMD_MAILBOX_CANON_NO_SPACE,
};

/**
 * Equivalent domain lookup
 * @param domain lowercased domain (not zero terminated)
 * @param len its length
 * @param outlen length of the returned domain
 * @param ud opaque data
 * @return the domain to use instead, or NULL to keep the domain. The memory
 * must stay valid until the canonicaliser returns and must not be a part of
 * the output buffer. The result is lowercased by the canonicaliser.
 */
typedef const char *(*rspamd_mailbox_fold_fn)(const char *domain, gsize len,
											  gsize *outlen, void *ud);

/**
 * Dotless domain check
 * @param domain lowercased domain after the fold (not zero terminated)
 * @param len its length
 * @param ud opaque data
 * @return TRUE if dots in the local part mean nothing in this domain
 */
typedef gboolean (*rspamd_mailbox_dotless_fn)(const char *domain, gsize len,
											  void *ud);

/**
 * Options. A zeroed structure gives the defaults.
 */
struct rspamd_mailbox_canon_opts {
	/* Each character is a tag delimiter; NULL means "+", "" disables */
	const char *tag_delimiters;
	/* NULL means the default list: gmail.com and googlemail.com */
	rspamd_mailbox_dotless_fn is_dotless;
	void *dotless_ud;
	/* NULL means no fold */
	rspamd_mailbox_fold_fn fold;
	void *fold_ud;
	/* enum rspamd_mailbox_canon_opt_flags */
	unsigned int flags;
};

struct rspamd_mailbox_canon_result {
	/* `local@domain`, zero terminated, in the output buffer */
	const char *canon;
	gsize canon_len;
	/* The parts of `canon` */
	const char *local;
	gsize local_len;
	const char *domain;
	gsize domain_len;
	/* Everything after the first tag delimiter, as it was written; points
	 * into the input. Valid when RSPAMD_MAILBOX_CANON_TAG_STRIPPED is set */
	const char *tags;
	gsize tags_len;
	/* enum rspamd_mailbox_canon_flags */
	unsigned int flags;
	/* Buffer size to retry with on RSPAMD_MAILBOX_CANON_NO_SPACE */
	gsize needed;
};

/**
 * Splits an address at the last `@`; without one the whole string is the
 * local part and the domain is empty. Nothing is copied.
 */
void rspamd_mailbox_split(const char *addr, gsize len,
						  const char **local, gsize *local_len,
						  const char **domain, gsize *domain_len);

/**
 * Canonicalises a mailbox into a caller's buffer; allocates nothing.
 * `local_len + domain_len + 2` bytes are always enough unless the fold
 * returns a longer domain. The input must not overlap the buffer.
 * @param opts options or NULL for the defaults
 * @param res result (pointers are valid on RSPAMD_MAILBOX_CANON_OK only)
 */
enum rspamd_mailbox_canon_status rspamd_mailbox_canon_buf(
	const char *local, gsize local_len,
	const char *domain, gsize domain_len,
	const struct rspamd_mailbox_canon_opts *opts,
	char *buf, gsize buflen,
	struct rspamd_mailbox_canon_result *res);

/**
 * Same, but the output is allocated from a memory pool
 * @return FALSE if the local part is empty
 */
gboolean rspamd_mailbox_canon_pool(
	const char *local, gsize local_len,
	const char *domain, gsize domain_len,
	const struct rspamd_mailbox_canon_opts *opts,
	rspamd_mempool_t *pool,
	struct rspamd_mailbox_canon_result *res);

/**
 * Canonical form of a domain alone: lowercased and folded. Only the fold
 * and the flags of the options are used. `len + 1` bytes are always enough
 * unless the fold returns a longer domain.
 * @param out the result, zero terminated, in the buffer
 * @param outlen its length, or the buffer size to retry with on
 * RSPAMD_MAILBOX_CANON_NO_SPACE
 * @param flags if not NULL, gets enum rspamd_mailbox_canon_flags
 * @return RSPAMD_MAILBOX_CANON_OK or RSPAMD_MAILBOX_CANON_NO_SPACE
 */
enum rspamd_mailbox_canon_status rspamd_mailbox_canon_domain_buf(
	const char *domain, gsize len,
	const struct rspamd_mailbox_canon_opts *opts,
	char *buf, gsize buflen,
	const char **out, gsize *outlen,
	unsigned int *flags);

/**
 * Walks over the tags of a result: the stripped part is cut at each tag
 * delimiter and empty pieces are reported too (`user+@` has one empty tag).
 * @param delimiters tag delimiters, NULL means "+"
 * @param pos iterator state, must be 0 before the first call
 * @return FALSE when there are no more tags
 */
gboolean rspamd_mailbox_next_tag(const char *tags, gsize tags_len,
								 const char *delimiters, gsize *pos,
								 const char **tag, gsize *tag_len);

#ifdef __cplusplus
}
#endif

#endif /* RSPAMD_MAILBOX_CANON_H */
