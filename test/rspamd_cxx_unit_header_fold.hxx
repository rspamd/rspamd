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

/* Folding of structured header values */

#ifndef RSPAMD_RSPAMD_CXX_UNIT_HEADER_FOLD_HXX
#define RSPAMD_RSPAMD_CXX_UNIT_HEADER_FOLD_HXX

#define DOCTEST_CONFIG_IMPLEMENTATION_IN_DLL
#include "doctest/doctest.h"

#include "libutil/str_util.h"
#include "libutil/cxx/header_fold.hxx"

#include <algorithm>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

TEST_SUITE("header_fold")
{
	using fold_cases = std::vector<std::pair<std::string, std::string>>;

	static auto word(std::size_t len, char c = 'a') -> std::string
	{
		return std::string(len, c);
	}

	/* The header is `X`, and the line is 20 characters */
	static void check_folding(const fold_cases &cases)
	{
		for (const auto &c: cases) {
			CAPTURE(c.first);
			CHECK(rspamd::util::fold_header_value(1, c.first, 20, RSPAMD_TASK_NEWLINES_LF) == c.second);
		}
	}

	TEST_CASE("header fold: short values are not changed")
	{
		check_folding({
			{"", ""},
			{" ", " "},
			{"a", "a"},
			{"a, b; c", "a, b; c"},
			{" a\t b ", " a\t b "},
			{",;,;", ",;,;"},
			{word(100), word(100)},
			{word(100) + ",", word(100) + ","},
			{word(100) + "  ", word(100) + "  "},
			{word(100, ' '), word(100, ' ')},
			/* 20 characters with `X: ` are neither almost a full line nor too many */
			{word(17) + ",", word(17) + ","},
			{"a " + word(15, 'b') + ",", "a " + word(15, 'b') + ","},
		});
	}

	TEST_CASE("header fold: a line that is almost full is folded after the token")
	{
		/* 17 to 19 characters with `X: ` */
		check_folding({
			{word(13) + " b", word(13) + " b"},
			{word(14) + " b", word(14) + "\n\tb"},
			{word(16) + " b", word(16) + "\n\tb"},
			{word(14) + ",b", word(14) + ",\n\tb"},
			{word(14) + ";b", word(14) + ";\n\tb"},
			{word(14) + ", b", word(14) + ",\n\tb"},
			{word(14) + "\tb", word(14) + "\n\tb"},
			/* One space is replaced by the fold, others stay */
			{word(14) + "  b", word(14) + "\n\t b"},
			{word(12) + "   b", word(12) + "\n\t  b"},
			{word(14) + "   " + word(20, 'b'), word(14) + "\n\t  " + word(20, 'b')},
			/* The new line starts from zero */
			{word(14) + " " + word(17, 'b') + " c", word(14) + "\n\t" + word(17, 'b') + "\n\tc"},
		});
	}

	TEST_CASE("header fold: a line that is too long is folded before the last token")
	{
		check_folding({
			{"a " + word(20, 'b') + " c", "a\n\t" + word(20, 'b') + "\n\tc"},
			/* What follows a separator stays with a token that has just been moved */
			{"a " + word(20, 'b') + ",c d", "a\n\t" + word(20, 'b') + ",c\n\td"},
			{"a " + word(20, 'b'), "a\n\t" + word(20, 'b')},
			{"a," + word(20, 'b'), "a,\n\t" + word(20, 'b')},
			/* The first word has nowhere to go */
			{word(20) + " b", word(20) + "\n\tb"},
			{word(20) + "  " + word(20, 'b'), word(20) + "\n\t " + word(20, 'b')},
			{word(20) + ", " + word(20, 'b'), word(20) + ",\n\t " + word(20, 'b')},
			/* A fold that is already there is enough, the space after it is dropped */
			{word(14) + "  " + word(20, 'b') + " c", word(14) + "\n\t" + word(20, 'b') + "\n\tc"},
			/* Spaces that are moved with the word count */
			{"a   " + word(16, 'b') + " c", "a\n\t  " + word(16, 'b') + "\n\tc"},
			/* A form feed is a space too */
			{"a\f" + word(20) + " b", "a\n\t" + word(20) + "\n\tb"},
		});
	}

	TEST_CASE("header fold: the end of the value")
	{
		check_folding({
			/* A separator has nothing after it, so its token gets the new line */
			{word(14) + ",", "\n\t" + word(14) + ","},
			{"a " + word(14) + ",", "a\n\t " + word(14) + ","},
			{"a " + word(20, 'b') + ",", "a\n\t " + word(20, 'b') + ","},
			/* Spaces do not get a new line */
			{word(14) + " ", word(14) + " "},
			{word(14) + ", ", word(14) + ", "},
			{word(14) + " \t\f ", word(14) + " \t\f "},
			{word(20) + ",  ", word(20) + ",  "},
			/* The words before them do */
			{"a " + word(20, 'b') + " ", "a\n\t" + word(20, 'b') + " "},
			{"a " + word(20, 'b') + ",  ", "a\n\t" + word(20, 'b') + ",  "},
			/* Line breaks are dropped with all that comes after them */
			{"\n", ""},
			{"a\n", "a"},
			{"a\n ", "a"},
			{"a \r\n\t\n", "a "},
			{word(14) + ",\r\n", "\n\t" + word(14) + ","},
			{"\"a\"\n", "\"a\""},
			{"\"a\n", "\"a"},
		});
	}

	TEST_CASE("header fold: a long run of spaces")
	{
		check_folding({
			/* 17 spaces are almost a line, the 18th would be replaced by the next fold */
			{word(14) + word(18, ' ') + "b", word(14) + "\n\t" + word(17, ' ') + "b"},
			{word(14) + word(19, ' ') + "b", word(14) + "\n\t" + word(19, ' ') + "b"},
			{word(14) + word(1 + 18 * 1000, ' ') + "b", word(14) + "\n\t" + word(19 * 1000, ' ') + "b"},
			/* A quoted string is not moved, so the first fold leaves the space before it */
			{"\"" + word(12) + "\" " + word(40, ' ') + "b", "\"" + word(12) + "\"\n\t" + word(42, ' ') + "b"},
			/* This one is replaced as a whole */
			{word(14) + word(100, ' ') + "\nb", word(14) + "\n\tb"},
			{word(20) + word(100, ' ') + "\nb", word(20) + word(100, ' ') + "\n\tb"},
		});

		const auto n = 5 * 1000 * 1000;
		const auto folded = rspamd::util::fold_header_value(1, "a" + word(n, ' ') + "\"b\"", 20, RSPAMD_TASK_NEWLINES_LF);
		CHECK(std::count(folded.begin(), folded.end(), '\t') == 1);
		CHECK(folded.size() > n);
	}

	TEST_CASE("header fold: quoted strings are not folded")
	{
		const auto quoted = "\"" + word(20) + " b, c; d " + word(20) + "\"";

		check_folding({
			{quoted, quoted},
			{"a=" + quoted + "; b", "a=" + quoted + ";\n\tb"},
			{"\"a\n\nb\" c", "\"a\n\nb\" c"},
			/* A word right after them starts from the length that they have */
			{"a \"bb\"" + word(16, 'c') + " d", "a \"bb\"" + word(16, 'c') + "\n\td"},
			/* With no closing quote, all the rest is quoted */
			{word(10) + "\"b c d e f g h i j k", word(10) + "\"b c d e f g h i j k"},
			/* The character after the quote is not looked at */
			{"\"\"\"" + word(20) + " b\"", "\"\"\"" + word(20) + " b\""},
			{"\"a\"," + word(20) + " b", "\"a\"," + word(20) + "\n\tb"},
			/* The space there stays, and the fold replaces the next one */
			{"\"" + word(12) + "\"  b", "\"" + word(12) + "\" \n\tb"},
			/* The spaces that are moved without a word do not count */
			{"\"" + word(14) + "\"     " + word(12) + " ,", "\"" + word(14) + "\"\n\t    " + word(12) + " ,"},
			/* A line break there is looked at */
			{"\"a\"\nb", "\"a\"\n\tb"},
			{"\"a\"\n\n b", "\"a\"\n\tb"},
			{"\"a\"\r\n b", "\"a\"\r\n b"},
			{"\"" + word(14) + "\"\n b c", "\"" + word(14) + "\"\n b c"},
			{"\"", "\""},
			{"\"\"", "\"\""},
		});
	}

	TEST_CASE("header fold: line breaks of the value")
	{
		check_folding({
			/* These are folds already */
			{"a\n b", "a\n b"},
			{"a\r\n\tb", "a\r\n\tb"},
			{"a\r b", "a\r b"},
			{"a\n  \t b", "a\n  \t b"},
			{word(14) + "\n " + word(14) + "\n b", word(14) + "\n " + word(14) + "\n b"},
			/* These are not */
			{"a\nb", "a\n\tb"},
			{"a\r\nb", "a\n\tb"},
			{"a\n\n b", "a\n\tb"},
			{"a\r\n\r\n b", "a\n\tb"},
			{"a\n \n b", "a\n\tb"},
			{"\nb", "\n\tb"},
			{"a\n\f b", "a\n\tb"},
			/* There is only one fold in each place */
			{word(14) + ",\r\n b", word(14) + ",\n\t b"},
			{word(14) + " \n b", word(14) + "\n\t b"},
			{word(20) + ",\n b", word(20) + ",\n b"},
			{word(20) + " \n b", word(20) + " \n b"},
			{word(20) + "  \n b", word(20) + "  \n b"},
			{"a " + word(20, 'b') + "\n c", "a\n\t" + word(20, 'b') + "\n c"},
			{word(14) + ",\n\n b", word(14) + ",\n\t b"},
			{word(14) + ",\r\n\r\n b", word(14) + ",\n\t b"},
			{word(14) + ",  \n \n\tb", word(14) + ",\n\t\tb"},
			/* The length starts from zero after a fold of the value, but not after ours */
			{word(12) + "\n b c d", word(12) + "\n b c d"},
			{word(12) + "\nb c d", word(12) + "\n\tb c\n\td"},
		});
	}

	TEST_CASE("header fold: line length and newline types")
	{
		const std::vector<std::pair<enum rspamd_newlines_type, std::string>> newlines{
			{RSPAMD_TASK_NEWLINES_CR, "\r\t"},
			{RSPAMD_TASK_NEWLINES_LF, "\n\t"},
			{RSPAMD_TASK_NEWLINES_CRLF, "\r\n\t"},
			{RSPAMD_TASK_NEWLINES_MAX, "\r\n\t"},
		};

		for (const auto &nl: newlines) {
			CAPTURE(static_cast<int>(nl.first));

			/* All limits below 20 are the default one, 76 */
			for (auto fold_max: {0u, 1u, 19u, 76u}) {
				CAPTURE(fold_max);
				CHECK(rspamd::util::fold_header_value(1, word(57) + " b", fold_max, nl.first) == word(57) + " b");
				CHECK(rspamd::util::fold_header_value(1, word(58) + " b", fold_max, nl.first) == word(58) + nl.second + "b");
			}

			CHECK(rspamd::util::fold_header_value(1, word(14) + " b", 20, nl.first) == word(14) + nl.second + "b");
			CHECK(rspamd::util::fold_header_value(1, word(80) + " b", 200, nl.first) == word(80) + " b");
			/* The name alone is longer than a line */
			CHECK(rspamd::util::fold_header_value(100, "a b c", 0, nl.first) == "a" + nl.second + "b c");
			CHECK(rspamd::util::fold_header_value(100, " ", 0, nl.first) == " ");
			CHECK(rspamd::util::fold_header_value(100, "\f", 0, nl.first) == "\f");
			CHECK(rspamd::util::fold_header_value_on(",", "a,b", nl.first) == "a," + nl.second + "b");
		}
	}

	TEST_CASE("header fold: folding on given characters")
	{
		struct {
			std::string_view stop_chars;
			std::string value;
			std::string expected;
		} cases[] = {
			{",", "", ""},
			{",", "a", "a"},
			{",", "a,b,c", "a,\n\tb,\n\tc"},
			{",", "a, b,  c", "a,\n\tb,\n\t c"},
			{",", ",,a", ",\n\t,\n\ta"},
			{",", "a,b,", "a,\n\tb,"},
			{",", "a,b, ", "a,\n\tb, "},
			{",", "a,", "\n\ta,"},
			{",", "a, ", "a, "},
			{",", "a,\n", "\n\ta,"},
			{",", "a\n", "a"},
			{",", "\n,", "\n,"},
			{",", "a,\n\n b", "a,\n\t b"},
			{",", "a," + word(100, ' ') + "b", "a,\n\t" + word(99, ' ') + "b"},
			{",", "a;b c", "a;b c"},
			{",;", "a;b,c", "a;\n\tb,\n\tc"},
			{"", "a,b", "a,b"},
			{" ", "a b", "a\n\t b"},
			{" ", "a ", "\n\ta "},
			{" ", "a  ", "\n\ta  "},
			{" ", " ", " "},
			/* Neither the length nor quotes matter */
			{",", word(100) + " b", word(100) + " b"},
			{",", "\"a,b\"", "\"a,\n\tb\""},
			{",", "a,\r\n b", "a,\n\t b"},
			{",", "a\n\n b", "a\n\n b"},
			{",", std::string("a\0b,c", 5), std::string("a\0b,\n\tc", 7)},
		};

		for (const auto &c: cases) {
			CAPTURE(c.stop_chars);
			CAPTURE(c.value);
			CHECK(rspamd::util::fold_header_value_on(c.stop_chars, c.value, RSPAMD_TASK_NEWLINES_LF) == c.expected);
		}
	}

	TEST_CASE("header fold: C interface")
	{
		auto *folded = rspamd_header_value_fold("X", 1, "a,b\0c!", 5, 0, RSPAMD_TASK_NEWLINES_CR, ",");
		CHECK(std::string_view{folded->str, folded->len} == std::string_view{"a,\r\tb\0c", 7});
		CHECK(folded->str[folded->len] == '\0');
		g_string_free(folded, TRUE);

		const auto value = word(14) + " b";
		folded = rspamd_header_value_fold("X", 1, value.data(), value.size(), 20, RSPAMD_TASK_NEWLINES_LF, nullptr);
		CHECK(std::string_view{folded->str, folded->len} == word(14) + "\n\tb");
		g_string_free(folded, TRUE);

		folded = rspamd_header_value_fold("", 0, "", 0, 0, RSPAMD_TASK_NEWLINES_LF, nullptr);
		CHECK(folded->len == 0);
		g_string_free(folded, TRUE);
	}
}

#endif
