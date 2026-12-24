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

/* Escaping of strings, globs and regexps for PCRE and Hyperscan */

#ifndef RSPAMD_RSPAMD_CXX_UNIT_REGEXP_ESCAPE_HXX
#define RSPAMD_RSPAMD_CXX_UNIT_REGEXP_ESCAPE_HXX

#define DOCTEST_CONFIG_IMPLEMENTATION_IN_DLL
#include "doctest/doctest.h"

#include "libutil/regexp.h"
#include "libutil/str_util.h"
#include "libutil/cxx/regexp_escape.hxx"

#include <string>
#include <string_view>
#include <vector>

TEST_SUITE("regexp_escape")
{
	constexpr unsigned int esc_plain = RSPAMD_REGEXP_ESCAPE_ASCII;
	constexpr unsigned int esc_utf = RSPAMD_REGEXP_ESCAPE_UTF;
	constexpr unsigned int esc_glob = RSPAMD_REGEXP_ESCAPE_GLOB;
	constexpr unsigned int esc_re = RSPAMD_REGEXP_ESCAPE_RE;
	constexpr unsigned int esc_anchor = RSPAMD_REGEXP_ESCAPE_ANCHOR;

	TEST_CASE("regexp escape: each kind of pattern in each mode")
	{
		using namespace std::string_literals;

		struct {
			std::string pattern;
			std::string plain, plain_utf, glob, glob_utf, re, re_utf;
		} cases[] = {
			{"", "", "", "", "", "", ""},
			{"abc_09/@:!\"'<>=&%~`", "abc_09/@:!\"'<>=&%~`", "abc_09/@:!\"'<>=&%~`", "abc_09/@:!\"'<>=&%~`",
			 "abc_09/@:!\"'<>=&%~`", "abc_09/@:!\"'<>=&%~`", "abc_09/@:!\"'<>=&%~`"},
			{"[]{}()\\.,^$|#", R"(\[\]\{\}\(\)\\\.\,\^\$\|\#)", R"(\[\]\{\}\(\)\\\.\,\^\$\|\#)",
			 R"(\[\]\{\}\(\)\\\.\,\^\$\|\#)", R"(\[\]\{\}\(\)\\\.\,\^\$\|\#)", "[]{}()\\.,^$|#", "[]{}()\\.,^$|#"},
			{"*?+", R"(\*\?\+)", R"(\*\?\+)", ".*.?.+", ".*.?.+", "*?+", "*?+"},
			{"[a-z]", R"(\[a\-z\])", R"(\[a\-z\])", R"(\[a\-z\])", R"(\[a\-z\])", "[a-z]", "[a-z]"},
			{" \t\r\n\f", "\\ \\\t\\\r\\\n\\\f", "\\ \\\t\\\r\\\n\\\f", "\\ \\\t\\\r\\\n\\\f", "\\ \\\t\\\r\\\n\\\f",
			 " \t\r\n\f", " \t\r\n\f"},
			{"\v\x01\x7f", R"(\x0b\x01\x7f)", "\v\x01\x7f", R"(\x0b\x01\x7f)", R"(\x{b}\x{1}\x{7f})",
			 R"(\x0b\x01\x7f)", R"(\x{b}\x{1}\x{7f})"},
			{"a\0b"s, R"(a\x00b)", R"(a\x{0}b)", R"(a\x00b)", R"(a\x{0}b)", R"(a\x00b)", R"(a\x{0}b)"},
			/* 2, 3 and 4 bytes of UTF-8 */
			{"\xc3\xa9\xe2\x82\xac\xf0\x9f\x98\x80", R"(\xc3\xa9\xe2\x82\xac\xf0\x9f\x98\x80)",
			 "\xc3\xa9\xe2\x82\xac\xf0\x9f\x98\x80", R"(\xc3\xa9\xe2\x82\xac\xf0\x9f\x98\x80)",
			 R"(\x{e9}\x{20ac}\x{1f600})", R"(\xc3\xa9\xe2\x82\xac\xf0\x9f\x98\x80)", R"(\x{e9}\x{20ac}\x{1f600})"},
			/* Not UTF-8: each bad sequence becomes U+FFFD */
			{"\xe9.\xe2\x82", R"(\xe9\.\xe2\x82)", "\xef\xbf\xbd\\.\xef\xbf\xbd", R"(\xe9\.\xe2\x82)",
			 R"(\x{fffd}\.\x{fffd})", R"(\xe9.\xe2\x82)", R"(\x{fffd}.\x{fffd})"},
			/* The backslash of a regexp */
			{"\\\xc3\xa9\\\\\x7f\\", R"(\\\xc3\xa9\\\\\x7f\\)", "\\\\\xc3\xa9\\\\\\\\\x7f\\\\",
			 R"(\\\xc3\xa9\\\\\x7f\\)", R"(\\\x{e9}\\\\\x{7f}\\)", "\\xc3\\xa9\\\\\\x7f\\", "\\x{e9}\\\\\\x{7f}\\"},
		};

		for (const auto &c: cases) {
			CAPTURE(c.pattern);
			CHECK(rspamd::util::regexp_escape(c.pattern, esc_plain) == c.plain);
			CHECK(rspamd::util::regexp_escape(c.pattern, esc_plain | esc_utf) == c.plain_utf);
			CHECK(rspamd::util::regexp_escape(c.pattern, esc_glob) == c.glob);
			CHECK(rspamd::util::regexp_escape(c.pattern, esc_glob | esc_utf) == c.glob_utf);
			CHECK(rspamd::util::regexp_escape(c.pattern, esc_re) == c.re);
			CHECK(rspamd::util::regexp_escape(c.pattern, esc_re | esc_utf) == c.re_utf);

			for (auto mode: {esc_plain, esc_glob, esc_re}) {
				for (auto utf: {0u, esc_utf}) {
					CHECK(rspamd::util::regexp_escape(c.pattern, mode | utf | esc_anchor) ==
						  "^(?:" + rspamd::util::regexp_escape(c.pattern, mode | utf) + ")$");
				}
			}
		}
	}

	TEST_CASE("regexp escape: a glob with the regexp flag")
	{
		CHECK(rspamd::util::regexp_escape("a*[b-c].(d)? ", esc_glob | esc_re) == R"(a.*[b\-c].(d).? )");
	}

	TEST_CASE("regexp escape: each byte matches itself")
	{
		for (int i = 1; i < 256; i++) {
			CAPTURE(i);
			const std::string text{static_cast<char>(i), 'x'};

			for (auto mode: {esc_plain, esc_glob}) {
				const auto escaped = rspamd::util::regexp_escape(text, mode | esc_anchor);
				auto *re = rspamd_regexp_new(escaped.c_str(), "s", nullptr);
				REQUIRE(re != nullptr);
				CHECK(rspamd_regexp_match(re, text.data(), text.size(), TRUE));
				/* Only `*` and `?` of a glob match nothing as well */
				CHECK(rspamd_regexp_match(re, "x", 1, TRUE) == (mode == esc_glob && (i == '*' || i == '?')));
				rspamd_regexp_unref(re);
			}
		}
	}

	TEST_CASE("regexp escape: C interface")
	{
		gsize len = 0;
		auto *escaped = rspamd_str_regexp_escape("a.b.c", 4, &len, RSPAMD_REGEXP_ESCAPE_ASCII);
		CHECK(len == 6);
		CHECK(std::string_view{escaped} == "a\\.b\\.");
		g_free(escaped);

		escaped = rspamd_str_regexp_escape("*.com", 5, nullptr, RSPAMD_REGEXP_ESCAPE_GLOB);
		CHECK(std::string_view{escaped} == ".*\\.com");
		g_free(escaped);

		escaped = rspamd_str_regexp_escape("", 0, &len, RSPAMD_REGEXP_ESCAPE_ASCII);
		CHECK(len == 0);
		CHECK(*escaped == '\0');
		g_free(escaped);
	}
}

#endif
