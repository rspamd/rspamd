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
#include "regexp_escape.hxx"
#include "libutil/str_util.h"
#include "rspamd_simdutf.h"

#include <unicode/utf8.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <cstdint>
#include <cstring>

namespace rspamd::util {

namespace {

constexpr auto hexdigits = std::string_view{"0123456789abcdef"};

/* In a regexp, only the last kind needs any change */
enum class char_kind : std::uint8_t {
	ordinary = 0,
	special,
	wildcard,
	/* Control and non-ASCII characters */
	unprintable,
};

constexpr auto char_kinds = []() {
	std::array<char_kind, 256> res{};

	for (std::size_t i = 0; i < res.size(); i++) {
		res[i] = i < 0x20 || i >= 0x7f ? char_kind::unprintable : char_kind::ordinary;
	}
	for (const unsigned char c: std::string_view{"[]{}()\\.,^$|#- \t\r\n\f"}) {
		res[c] = char_kind::special;
	}
	for (const unsigned char c: std::string_view{"*?+"}) {
		res[c] = char_kind::wildcard;
	}

	return res;
}();

constexpr auto kind_of(char c) -> char_kind
{
	return char_kinds[static_cast<unsigned char>(c)];
}

/* Whether the string ends with a backslash that is not escaped itself */
auto ends_with_backslash(std::string_view text) -> bool
{
	const auto last_other = text.find_last_not_of('\\');
	const auto nbackslashes = text.size() - (last_other == std::string_view::npos ? 0 : last_other + 1);

	return nbackslashes % 2 == 1;
}

/* Append the first character of a valid UTF-8 string as \x{code} and return its length */
auto append_codepoint(std::string &out, std::string_view text) -> std::size_t
{
	const auto len = static_cast<std::int32_t>(std::min<std::size_t>(text.size(), U8_MAX_LENGTH));
	std::int32_t off = 0;
	UChar32 uc;

	U8_NEXT(text.data(), off, len, uc);

	std::array<char, 8> hex;
	const auto res = std::to_chars(hex.data(), hex.data() + hex.size(), static_cast<std::uint32_t>(uc), 16);

	out += "\\x{";
	out.append(hex.data(), res.ptr);
	out += '}';

	return off;
}

auto make_utf_valid(std::string_view text) -> std::string
{
	gsize len;
	auto *valid = rspamd_str_make_utf_valid(reinterpret_cast<const unsigned char *>(text.data()),
											text.size(), &len, nullptr);
	std::string res{valid, len};
	g_free(valid);

	return res;
}

}// namespace

auto regexp_escape(std::string_view pattern, unsigned int flags) noexcept -> std::string
{
	const bool is_re = flags & RSPAMD_REGEXP_ESCAPE_RE;
	const bool is_glob = flags & RSPAMD_REGEXP_ESCAPE_GLOB;
	const bool is_utf = flags & RSPAMD_REGEXP_ESCAPE_UTF;
	const bool is_anchored = flags & RSPAMD_REGEXP_ESCAPE_ANCHOR;
	const auto first_kind = is_re && !is_glob ? char_kind::unprintable : char_kind::special;
	std::string valid_copy, out;

	if (is_utf && rspamd_fast_utf8_validate(reinterpret_cast<const unsigned char *>(pattern.data()),
											pattern.size()) != 0) {
		valid_copy = make_utf_valid(pattern);
		pattern = valid_copy;
	}

	out.reserve(pattern.size());

	if (is_anchored) {
		out += "^(?:";
	}

	while (true) {
		const auto *next = std::find_if(pattern.data(), pattern.data() + pattern.size(), [first_kind](char c) {
			return kind_of(c) >= first_kind;
		});
		const std::size_t nkept = next - pattern.data();

		out += pattern.substr(0, nkept);
		pattern.remove_prefix(nkept);

		if (pattern.empty()) {
			break;
		}

		const auto c = pattern.front();
		const auto kind = kind_of(c);

		if (kind != char_kind::unprintable) {
			if (is_glob && kind == char_kind::wildcard) {
				/* Treat * as .* and ? as .? */
				out += '.';
			}
			else if (!is_re || (is_glob && c == '-')) {
				out += '\\';
			}

			out += c;
			pattern.remove_prefix(1);
			continue;
		}

		if (is_re && ends_with_backslash(out)) {
			/* It has no meaning here, but it would escape the one that we add */
			out.pop_back();
		}

		if (!is_utf) {
			out += "\\x";
			out += hexdigits[(c >> 4) & 0xf];
			out += hexdigits[c & 0xf];
			pattern.remove_prefix(1);
		}
		else if (is_re || is_glob || c == '\0') {
			/* A bare zero byte would end the result for those who use it as a C string */
			pattern.remove_prefix(append_codepoint(out, pattern));
		}
		else {
			out += c;
			pattern.remove_prefix(1);
		}
	}

	if (is_anchored) {
		out += ")$";
	}

	return out;
}

}// namespace rspamd::util

extern "C" char *
rspamd_str_regexp_escape(const char *pattern, gsize slen,
						 gsize *dst_len, enum rspamd_regexp_escape_flags flags)
{
	const auto escaped = rspamd::util::regexp_escape({pattern, slen}, flags);
	auto *res = static_cast<char *>(g_malloc(escaped.size() + 1));

	memcpy(res, escaped.c_str(), escaped.size() + 1);

	if (dst_len != nullptr) {
		*dst_len = escaped.size();
	}

	return res;
}
