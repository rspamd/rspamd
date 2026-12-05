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

#ifndef RSPAMD_MAILBOX_CANON_HXX
#define RSPAMD_MAILBOX_CANON_HXX
#pragma once

/**
 * @file mailbox_canon.hxx
 * The mailbox canonicaliser.
 *
 * The canonical form of a mailbox is a key to compare and to look up
 * mailboxes with: two addresses that reach the same mailbox should give the
 * same key. It is not an address: never write it back to a task and never
 * send mail to it.
 *
 * Rules, in this order:
 *
 *  1. The domain is lowercased (ASCII letters only).
 *  2. The domain is folded through the caller's equivalent domain lookup, if
 *     any: one step, the result is lowercased and is not folded again. There
 *     is no built-in fold and no remote data is ever consulted here.
 *  3. If the folded domain is one of the dotless domains (gmail.com and
 *     googlemail.com unless told otherwise), every `.` of the local part is
 *     dropped.
 *  4. The local part is cut at the first tag delimiter (`+` unless told
 *     otherwise). What follows the delimiter is reported as the tags, as it
 *     was written (case and dots included).
 *  5. The local part is lowercased (ASCII letters only).
 *
 * All domain comparisons ignore the ASCII case.
 *
 * Shapes that need a decision (they follow what the Lua code that this
 * replaces did, see lua_aliases.mailbox_identity):
 *
 *  - Empty local part: there is no canonical form (`no_local`). No rule may
 *    produce an empty local part either: a delimiter in the first position
 *    (after the dots of a dotless domain are dropped) is an ordinary
 *    character, so `+tag@example.com` is left alone, and a local part made
 *    of dots only keeps its dots.
 *  - No domain: the domain is empty and the canonical form is `local@`; tags
 *    are still stripped. A caller that needs the bare login takes `local`.
 *  - Quoted local parts: the local part is a sequence of bytes. Quotes and
 *    backslashes are ordinary characters and a delimiter or a dot inside the
 *    quotes counts, so `"a+b"@example.com` gives `"a@example.com` and
 *    `"user"@example.com` differs from `user@example.com`. Addresses parsed
 *    by rspamd (task envelope and MIME addresses) are unquoted already; pass
 *    their user and domain parts, not a string.
 *  - `split_address` cuts at the last `@`, so an `@` inside a local part
 *    needs no quotes to survive.
 *  - Non-ASCII (EAI) local parts: bytes above 0x7f are copied as they are.
 *    There is no Unicode case folding and no normalisation, so two spellings
 *    of one letter (case or NFC/NFD) are different keys. The input is not
 *    checked to be valid UTF-8 and is never cut inside a character, because
 *    only ASCII bytes (`.`, the delimiters) are ever removed.
 *  - IDN domains: nothing is converted. An A-label (`xn--...`) is lowercased
 *    like any ASCII domain; a U-label is copied byte by byte, so the two
 *    forms of one domain are different keys. Callers that may see U-labels
 *    convert to A-labels first.
 *  - Trailing dot of a domain, comments, whitespace: not interpreted.
 */

#include "config.h"
#include "mem_pool.h"
#include "mailbox_canon.h"

#include <array>
#include <cstddef>
#include <span>
#include <string>
#include <string_view>
#include <utility>

namespace rspamd::mailbox {

inline constexpr std::string_view default_tag_delimiters{"+"};

inline constexpr std::array<std::string_view, 2> default_dotless_domains{
	std::string_view{"gmail.com"},
	std::string_view{"googlemail.com"},
};

/**
 * Equivalent domain lookup: gets a lowercased domain, returns the domain to
 * use instead or an empty view to keep it. The returned memory must stay
 * valid until the canonicaliser returns and must not be a part of the output.
 */
using fold_fn = std::string_view (*)(std::string_view domain, void *ud);

struct canon_options {
	/* Each character is a delimiter; empty disables tag stripping */
	std::string_view tag_delimiters = default_tag_delimiters;
	/* Compared without case; empty disables dot removal */
	std::span<const std::string_view> dotless_domains = default_dotless_domains;
	fold_fn fold = nullptr;
	void *fold_ud = nullptr;
	/* Do not lowercase: the local part and a domain that is not folded keep
	 * the case of the input */
	bool keep_case = false;
};

enum class canon_status {
	ok = RSPAMD_MAILBOX_CANON_OK,
	no_local = RSPAMD_MAILBOX_CANON_NO_LOCAL,
	no_space = RSPAMD_MAILBOX_CANON_NO_SPACE,
};

struct canon_result {
	/* `local@domain` in the output, zero terminated */
	std::string_view canonical;
	/* Its parts */
	std::string_view local;
	std::string_view domain;
	/* Everything after the first tag delimiter as it was written, a view of
	 * the input; meaningful when RSPAMD_MAILBOX_CANON_TAG_STRIPPED is set */
	std::string_view tags;
	/* enum rspamd_mailbox_canon_flags */
	unsigned int flags = 0;
	/* Buffer size to retry with on canon_status::no_space */
	std::size_t needed = 0;

	[[nodiscard]] constexpr auto tag_stripped() const noexcept -> bool
	{
		return (flags & RSPAMD_MAILBOX_CANON_TAG_STRIPPED) != 0;
	}
	[[nodiscard]] constexpr auto dots_removed() const noexcept -> bool
	{
		return (flags & RSPAMD_MAILBOX_CANON_DOTS_REMOVED) != 0;
	}
	[[nodiscard]] constexpr auto domain_folded() const noexcept -> bool
	{
		return (flags & RSPAMD_MAILBOX_CANON_DOMAIN_FOLDED) != 0;
	}
	/* The canonical form differs from the input in any way, case included */
	[[nodiscard]] constexpr auto changed() const noexcept -> bool
	{
		return flags != 0;
	}
};

/**
 * Splits an address at the last `@`. Without one the whole string is the
 * local part and the domain is empty.
 * @return {local, domain} views of the input
 */
[[nodiscard]] auto split_address(std::string_view addr) noexcept
	-> std::pair<std::string_view, std::string_view>;

/**
 * Canonicalises a mailbox into a caller's buffer. Nothing is allocated.
 * `local.size() + domain.size() + 2` bytes are always enough unless the fold
 * returns a longer domain; on `no_space` the result tells the size needed.
 * The input must not overlap the buffer.
 */
[[nodiscard]] auto canon_mailbox(std::string_view local, std::string_view domain,
								 const canon_options &opts,
								 char *buf, std::size_t buflen,
								 canon_result &res) -> canon_status;

/**
 * Same with a string as the output: the only allocation is the string's own
 * storage, so a reused string costs nothing once it has grown. The input must
 * not be a view of `out`.
 * @return false if the local part is empty (`out` is cleared then)
 */
auto canon_mailbox(std::string_view local, std::string_view domain,
				   const canon_options &opts,
				   std::string &out, canon_result &res) -> bool;

/**
 * Same with the output allocated from a memory pool
 * @return false if the local part is empty
 */
auto canon_mailbox(std::string_view local, std::string_view domain,
				   const canon_options &opts,
				   rspamd_mempool_t *pool, canon_result &res) -> bool;

/**
 * Canonical form of a domain alone (rules 1 and 2). `domain.size() + 1`
 * bytes are always enough unless the fold returns a longer domain.
 * @param out the result in the buffer, zero terminated
 * @param needed buffer size to retry with on `no_space`
 * @param flags if not null, gets enum rspamd_mailbox_canon_flags
 * @return `ok` or `no_space`
 */
[[nodiscard]] auto canon_domain(std::string_view domain,
								const canon_options &opts,
								char *buf, std::size_t buflen,
								std::string_view &out, std::size_t &needed,
								unsigned int *flags = nullptr) -> canon_status;

/**
 * Same with a string as the output
 * @return enum rspamd_mailbox_canon_flags
 */
auto canon_domain(std::string_view domain, const canon_options &opts,
				  std::string &out) -> unsigned int;

/**
 * Calls `fn(std::string_view)` for each tag of a result: the stripped part
 * cut at every delimiter. Empty pieces are reported too, so `user+@` has one
 * empty tag and `user+a++b` has `a`, an empty one and `b`.
 */
template<typename F>
auto for_each_tag(const canon_result &res, std::string_view delimiters, F &&fn) -> void
{
	if (!res.tag_stripped()) {
		return;
	}

	auto rest = res.tags;

	for (;;) {
		const auto pos = delimiters.empty() ? std::string_view::npos : rest.find_first_of(delimiters);

		if (pos == std::string_view::npos) {
			fn(rest);
			break;
		}

		fn(rest.substr(0, pos));
		rest.remove_prefix(pos + 1);
	}
}

}// namespace rspamd::mailbox

#endif /* RSPAMD_MAILBOX_CANON_HXX */
