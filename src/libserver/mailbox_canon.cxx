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

#include "config.h"
#include "mailbox_canon.hxx"

#include <cstring>

namespace rspamd::mailbox {

namespace {

/* ASCII only on purpose: no locale, and bytes of UTF-8 sequences survive */
constexpr auto ascii_lc(char c) noexcept -> char
{
	return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : c;
}

auto iequal(std::string_view a, std::string_view b) noexcept -> bool
{
	if (a.size() != b.size()) {
		return false;
	}

	for (std::size_t i = 0; i < a.size(); i++) {
		if (ascii_lc(a[i]) != ascii_lc(b[i])) {
			return false;
		}
	}

	return true;
}

/*
 * Lowercased copy; `dst` may be `src.data()` or lie before it
 * @return true if any byte has been changed
 */
auto copy_lc(char *dst, std::string_view src) noexcept -> bool
{
	bool changed = false;

	for (std::size_t i = 0; i < src.size(); i++) {
		const auto c = ascii_lc(src[i]);

		changed |= (c != src[i]);
		dst[i] = c;
	}

	return changed;
}

struct staged_domain {
	char *buf = nullptr;   /* start of the output buffer */
	char *stage = nullptr; /* lowercased final domain inside the buffer */
	std::size_t len = 0;
	bool folded = false;
	bool lowered = false; /* lowercasing has changed the input domain */
};

/*
 * Rules 1 and 2: asks for a buffer with `reserve` bytes before the domain
 * and one after it, then puts the lowercased and folded domain there.
 * `get_buf(n)` returns a buffer of at least `n` bytes or nullptr; it can be
 * called twice (when the fold returns a longer domain) and nothing has to
 * survive between the calls.
 */
template<typename Fold, typename GetBuf>
auto stage_domain(std::string_view domain, std::size_t reserve,
				  Fold &&fold, GetBuf &&get_buf,
				  staged_domain &sd, std::size_t &needed) -> bool
{
	needed = reserve + domain.size() + 1;
	sd.buf = get_buf(needed);

	if (sd.buf == nullptr) {
		return false;
	}

	sd.stage = sd.buf + reserve;
	sd.len = domain.size();
	sd.lowered = copy_lc(sd.stage, domain);

	if (domain.empty()) {
		return true;
	}

	const std::string_view equivalent = fold(std::string_view{sd.stage, sd.len});

	if (!equivalent.empty() && !iequal(equivalent, std::string_view{sd.stage, sd.len})) {
		if (equivalent.size() > domain.size()) {
			needed = reserve + equivalent.size() + 1;
			sd.buf = get_buf(needed);

			if (sd.buf == nullptr) {
				return false;
			}

			sd.stage = sd.buf + reserve;
		}

		copy_lc(sd.stage, equivalent);
		sd.len = equivalent.size();
		sd.folded = true;
	}

	return true;
}

template<typename Dotless, typename Fold, typename GetBuf>
auto canon_core(std::string_view local, std::string_view domain,
				std::string_view delimiters, bool keep_case,
				Dotless &&is_dotless, Fold &&fold, GetBuf &&get_buf,
				canon_result &res) -> canon_status
{
	res = canon_result{};

	if (local.empty()) {
		return canon_status::no_local;
	}

	staged_domain sd;

	/*
	 * The domain goes first, as the rules for the local part depend on it.
	 * It is staged where it would end if the local part kept its length and
	 * is moved down afterwards.
	 */
	if (!stage_domain(domain, local.size() + 1, fold, get_buf, sd, res.needed)) {
		return canon_status::no_space;
	}

	const bool dotless = sd.len > 0 && is_dotless(std::string_view{sd.stage, sd.len});
	char *out = sd.buf;
	std::size_t olen = 0;
	unsigned int flags = 0;
	bool tags_allowed = !delimiters.empty();
	bool lowered = sd.lowered && !sd.folded;
	bool dots = false;

	if (sd.folded) {
		flags |= RSPAMD_MAILBOX_CANON_DOMAIN_FOLDED;
	}

	for (std::size_t i = 0; i < local.size(); i++) {
		const char c = local[i];

		if (dotless && c == '.') {
			dots = true;
			continue;
		}

		if (tags_allowed && delimiters.find(c) != std::string_view::npos) {
			if (olen == 0) {
				/* Not a tag: stripping it would leave no local part */
				tags_allowed = false;
			}
			else {
				res.tags = local.substr(i + 1);
				flags |= RSPAMD_MAILBOX_CANON_TAG_STRIPPED;
				break;
			}
		}

		if (keep_case) {
			out[olen++] = c;
		}
		else {
			const auto lc = ascii_lc(c);

			lowered |= (lc != c);
			out[olen++] = lc;
		}
	}

	if (olen == 0) {
		/* Dots only: keep them, a local part is never emptied */
		std::memcpy(out, local.data(), local.size());
		olen = local.size();
		dots = false;
	}

	if (dots) {
		flags |= RSPAMD_MAILBOX_CANON_DOTS_REMOVED;
	}

	out[olen] = '@';

	char *dom = out + olen + 1;

	if (keep_case && !sd.folded) {
		if (sd.len > 0) {
			std::memcpy(dom, domain.data(), sd.len);
		}
	}
	else {
		if (lowered) {
			flags |= RSPAMD_MAILBOX_CANON_LOWERCASED;
		}
		if (dom != sd.stage) {
			std::memmove(dom, sd.stage, sd.len);
		}
	}

	dom[sd.len] = '\0';

	res.canonical = std::string_view{out, olen + 1 + sd.len};
	res.local = std::string_view{out, olen};
	res.domain = std::string_view{dom, sd.len};
	res.flags = flags;
	res.needed = 0;

	return canon_status::ok;
}

template<typename Fold, typename GetBuf>
auto domain_core(std::string_view domain, bool keep_case,
				 Fold &&fold, GetBuf &&get_buf,
				 std::string_view &out, std::size_t &needed,
				 unsigned int *flags) -> canon_status
{
	staged_domain sd;

	if (!stage_domain(domain, 0, fold, get_buf, sd, needed)) {
		return canon_status::no_space;
	}

	unsigned int fl = 0;

	if (sd.folded) {
		fl |= RSPAMD_MAILBOX_CANON_DOMAIN_FOLDED;
	}
	else if (keep_case) {
		if (sd.len > 0) {
			std::memcpy(sd.stage, domain.data(), sd.len);
		}
	}
	else if (sd.lowered) {
		fl |= RSPAMD_MAILBOX_CANON_LOWERCASED;
	}

	sd.stage[sd.len] = '\0';
	out = std::string_view{sd.stage, sd.len};
	needed = 0;

	if (flags != nullptr) {
		*flags = fl;
	}

	return canon_status::ok;
}

struct fixed_buf {
	char *buf;
	std::size_t len;

	auto operator()(std::size_t n) const noexcept -> char *
	{
		return n <= len ? buf : nullptr;
	}
};

struct string_buf {
	std::string &str;

	auto operator()(std::size_t n) const -> char *
	{
		str.resize(n);
		return str.data();
	}
};

struct pool_buf {
	rspamd_mempool_t *pool;

	auto operator()(std::size_t n) const -> char *
	{
		return static_cast<char *>(rspamd_mempool_alloc(pool, n));
	}
};

auto in_list(std::span<const std::string_view> list, std::string_view domain) noexcept -> bool
{
	for (const auto &elt: list) {
		if (iequal(elt, domain)) {
			return true;
		}
	}

	return false;
}

struct cxx_dotless {
	std::span<const std::string_view> list;

	auto operator()(std::string_view domain) const noexcept -> bool
	{
		return in_list(list, domain);
	}
};

struct cxx_fold {
	fold_fn fn;
	void *ud;

	auto operator()(std::string_view domain) const -> std::string_view
	{
		return fn != nullptr ? fn(domain, ud) : std::string_view{};
	}
};

struct c_dotless {
	rspamd_mailbox_dotless_fn fn;
	void *ud;

	auto operator()(std::string_view domain) const -> bool
	{
		if (fn == nullptr) {
			return in_list(default_dotless_domains, domain);
		}

		return fn(domain.data(), domain.size(), ud) != FALSE;
	}
};

struct c_fold {
	rspamd_mailbox_fold_fn fn;
	void *ud;

	auto operator()(std::string_view domain) const -> std::string_view
	{
		if (fn == nullptr) {
			return {};
		}

		gsize len = 0;
		const char *equivalent = fn(domain.data(), domain.size(), &len, ud);

		return equivalent != nullptr ? std::string_view{equivalent, len} : std::string_view{};
	}
};

const struct rspamd_mailbox_canon_opts default_c_opts = {};

auto c_delimiters(const struct rspamd_mailbox_canon_opts *opts) noexcept -> std::string_view
{
	return opts->tag_delimiters != nullptr ? std::string_view{opts->tag_delimiters} : default_tag_delimiters;
}

auto to_c_result(const canon_result &from, struct rspamd_mailbox_canon_result *to) noexcept -> void
{
	to->canon = from.canonical.data();
	to->canon_len = from.canonical.size();
	to->local = from.local.data();
	to->local_len = from.local.size();
	to->domain = from.domain.data();
	to->domain_len = from.domain.size();
	to->tags = from.tag_stripped() ? from.tags.data() : nullptr;
	to->tags_len = from.tag_stripped() ? from.tags.size() : 0;
	to->flags = from.flags;
	to->needed = from.needed;
}

template<typename GetBuf>
auto c_canon(const char *local, gsize local_len,
			 const char *domain, gsize domain_len,
			 const struct rspamd_mailbox_canon_opts *opts,
			 GetBuf &&get_buf,
			 struct rspamd_mailbox_canon_result *res) -> canon_status
{
	if (opts == nullptr) {
		opts = &default_c_opts;
	}

	canon_result cxx_res;
	const auto st = canon_core(std::string_view{local, local_len},
							   std::string_view{domain, domain_len},
							   c_delimiters(opts),
							   (opts->flags & RSPAMD_MAILBOX_CANON_KEEP_CASE) != 0,
							   c_dotless{opts->is_dotless, opts->dotless_ud},
							   c_fold{opts->fold, opts->fold_ud},
							   get_buf, cxx_res);

	to_c_result(cxx_res, res);

	return st;
}

}// namespace

auto split_address(std::string_view addr) noexcept
	-> std::pair<std::string_view, std::string_view>
{
	const auto at = addr.rfind('@');

	if (at == std::string_view::npos) {
		return {addr, std::string_view{}};
	}

	return {addr.substr(0, at), addr.substr(at + 1)};
}

auto canon_mailbox(std::string_view local, std::string_view domain,
				   const canon_options &opts,
				   char *buf, std::size_t buflen,
				   canon_result &res) -> canon_status
{
	return canon_core(local, domain, opts.tag_delimiters, opts.keep_case,
					  cxx_dotless{opts.dotless_domains},
					  cxx_fold{opts.fold, opts.fold_ud},
					  fixed_buf{buf, buflen}, res);
}

auto canon_mailbox(std::string_view local, std::string_view domain,
				   const canon_options &opts,
				   std::string &out, canon_result &res) -> bool
{
	const auto st = canon_core(local, domain, opts.tag_delimiters, opts.keep_case,
							   cxx_dotless{opts.dotless_domains},
							   cxx_fold{opts.fold, opts.fold_ud},
							   string_buf{out}, res);

	if (st != canon_status::ok) {
		out.clear();
		return false;
	}

	/* Shrinking keeps the storage, so the views stay valid */
	out.resize(res.canonical.size());

	return true;
}

auto canon_mailbox(std::string_view local, std::string_view domain,
				   const canon_options &opts,
				   rspamd_mempool_t *pool, canon_result &res) -> bool
{
	return canon_core(local, domain, opts.tag_delimiters, opts.keep_case,
					  cxx_dotless{opts.dotless_domains},
					  cxx_fold{opts.fold, opts.fold_ud},
					  pool_buf{pool}, res) == canon_status::ok;
}

auto canon_domain(std::string_view domain, const canon_options &opts,
				  char *buf, std::size_t buflen,
				  std::string_view &out, std::size_t &needed,
				  unsigned int *flags) -> canon_status
{
	return domain_core(domain, opts.keep_case,
					   cxx_fold{opts.fold, opts.fold_ud},
					   fixed_buf{buf, buflen}, out, needed, flags);
}

auto canon_domain(std::string_view domain, const canon_options &opts,
				  std::string &out) -> unsigned int
{
	std::string_view view;
	std::size_t needed = 0;
	unsigned int flags = 0;

	(void) domain_core(domain, opts.keep_case,
					   cxx_fold{opts.fold, opts.fold_ud},
					   string_buf{out}, view, needed, &flags);
	out.resize(view.size());

	return flags;
}

}// namespace rspamd::mailbox

using namespace rspamd::mailbox;

void rspamd_mailbox_split(const char *addr, gsize len,
						  const char **local, gsize *local_len,
						  const char **domain, gsize *domain_len)
{
	const auto [l, d] = split_address(std::string_view{addr, len});

	*local = l.data();
	*local_len = l.size();
	*domain = d.data();
	*domain_len = d.size();
}

enum rspamd_mailbox_canon_status
rspamd_mailbox_canon_buf(const char *local, gsize local_len,
						 const char *domain, gsize domain_len,
						 const struct rspamd_mailbox_canon_opts *opts,
						 char *buf, gsize buflen,
						 struct rspamd_mailbox_canon_result *res)
{
	return static_cast<enum rspamd_mailbox_canon_status>(
		c_canon(local, local_len, domain, domain_len, opts,
				fixed_buf{buf, buflen}, res));
}

gboolean
rspamd_mailbox_canon_pool(const char *local, gsize local_len,
						  const char *domain, gsize domain_len,
						  const struct rspamd_mailbox_canon_opts *opts,
						  rspamd_mempool_t *pool,
						  struct rspamd_mailbox_canon_result *res)
{
	return c_canon(local, local_len, domain, domain_len, opts,
				   pool_buf{pool}, res) == canon_status::ok;
}

enum rspamd_mailbox_canon_status
rspamd_mailbox_canon_domain_buf(const char *domain, gsize len,
								const struct rspamd_mailbox_canon_opts *opts,
								char *buf, gsize buflen,
								const char **out, gsize *outlen,
								unsigned int *flags)
{
	if (opts == nullptr) {
		opts = &default_c_opts;
	}

	std::string_view view;
	std::size_t needed = 0;
	const auto st = domain_core(std::string_view{domain, len},
								(opts->flags & RSPAMD_MAILBOX_CANON_KEEP_CASE) != 0,
								c_fold{opts->fold, opts->fold_ud},
								fixed_buf{buf, buflen}, view, needed, flags);

	if (st == canon_status::ok) {
		*out = view.data();
		*outlen = view.size();
	}
	else {
		*out = nullptr;
		*outlen = needed;
	}

	return static_cast<enum rspamd_mailbox_canon_status>(st);
}

gboolean
rspamd_mailbox_next_tag(const char *tags, gsize tags_len,
						const char *delimiters, gsize *pos,
						const char **tag, gsize *tag_len)
{
	if (tags == nullptr || *pos > tags_len) {
		return FALSE;
	}

	const auto delims = delimiters != nullptr ? std::string_view{delimiters} : default_tag_delimiters;
	const auto rest = std::string_view{tags, tags_len}.substr(*pos);
	const auto next = delims.empty() ? std::string_view::npos : rest.find_first_of(delims);

	*tag = rest.data();

	if (next == std::string_view::npos) {
		*tag_len = rest.size();
		*pos = tags_len + 1;
	}
	else {
		*tag_len = next;
		*pos += next + 1;
	}

	return TRUE;
}
