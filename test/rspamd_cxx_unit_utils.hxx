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

/* Detached unit tests for the utils */

#ifndef RSPAMD_RSPAMD_CXX_UNIT_UTILS_HXX
#define RSPAMD_RSPAMD_CXX_UNIT_UTILS_HXX

#define DOCTEST_CONFIG_IMPLEMENTATION_IN_DLL
#include "doctest/doctest.h"

#include "libmime/mime_headers.h"
#include "contrib/libottery/ottery.h"
#include "libcryptobox/cryptobox.h"
#include "libserver/http/http_message.h"
#include "libutil/str_util.h"

#include <vector>
#include <utility>
#include <string>
#include <csignal>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

extern "C" long rspamd_http_parse_keepalive_timeout(const rspamd_ftok_t *tok);

TEST_SUITE("rspamd_utils")
{

	TEST_CASE("rspamd_str_regexp_escape of a pattern with invalid UTF-8")
	{
		const int utf_glob = RSPAMD_REGEXP_ESCAPE_UTF | RSPAMD_REGEXP_ESCAPE_GLOB;
		struct {
			std::string pattern;
			int flags;
			std::string expected;
		} cases[] = {
			/* These used to give an empty pattern, which matches everything */
			{"caf\xe9*.example.com", utf_glob, "caf\\x{fffd}.*\\.example\\.com"},
			{"caf\xe9*", utf_glob | RSPAMD_REGEXP_ESCAPE_ANCHOR, "^(?:caf\\x{fffd}.*)$"},
			{"\xff.\xc3", RSPAMD_REGEXP_ESCAPE_UTF | RSPAMD_REGEXP_ESCAPE_RE, "\\x{fffd}.\\x{fffd}"},
			{"\xe9.", RSPAMD_REGEXP_ESCAPE_UTF, "\xef\xbf\xbd\\."},
			{"caf\xc3\xa9.", RSPAMD_REGEXP_ESCAPE_UTF, "caf\xc3\xa9\\."},
		};

		for (const auto &c: cases) {
			gsize len = 0;
			auto *escaped = rspamd_str_regexp_escape(c.pattern.data(), c.pattern.size(), &len,
													 (enum rspamd_regexp_escape_flags) c.flags);
			CHECK(std::string{escaped, len} == c.expected);
			g_free(escaped);
		}
	}

	TEST_CASE("rspamd_strip_smtp_comments_inplace")
	{
		std::vector<std::pair<std::string, std::string>> cases{
			{"abc", "abc"},
			{"abc(foo)", "abc"},
			/* Unbalanced comments are no comments */
			{"abc(foo()", "abc(foo()"},
			{"a((b)", "a((b)"},
			{"(a)b(c", "(a)b(c"},
			{"a(b\\)", "a(b\\)"},
			{"a(b(c)d)e", "ae"},
			{"(())x", "x"},
			{"a)b", "a)b"},
			{"a\\(b", "a(b"},
			{"abc(foo))", "abc)"},
			{"abc(foo(bar))", "abc"},
			{"(bar)abc(foo)", "abc"},
			{"ab(ololo)c(foo)", "abc"},
			{"ab(olo\\)lo)c(foo)", "abc"},
			{"ab(trol\\\1lo)c(foo)", "abc"},
			{"\\ab(trol\\\1lo)c(foo)", "abc"},
			{"", ""},
			{"<test_id@example.net> (added by postmaster@example.net)", "<test_id@example.net> "}};

		for (const auto &c: cases) {
			SUBCASE(("strip comments in " + c.first).c_str())
			{
				auto *cpy = new char[c.first.size()];
				memcpy(cpy, c.first.data(), c.first.size());
				auto nlen = rspamd_strip_smtp_comments_inplace(cpy, c.first.size());
				CHECK(std::string{cpy, nlen} == c.second);
				delete[] cpy;
			}
		}
	}

	TEST_CASE("rspamd_str_regexp_escape of control characters in UTF mode")
	{
		std::vector<std::pair<std::string, std::string>> cases{
			{"\x7f", "\\x{7f}"},
			{"\x01", "\\x{1}"},
			{"a\x1f", "a\\x{1f}"},
			{"\x7f\x7f\x7f\x7f\x7f\x7f"
			 "abc",
			 "\\x{7f}\\x{7f}\\x{7f}\\x{7f}\\x{7f}\\x{7f}abc"},
			{"\xc2\x80", "\\x{80}"},
			{"\xf4\x8f\xbf\xbf", "\\x{10ffff}"},
		};

		for (auto mode: {RSPAMD_REGEXP_ESCAPE_RE, RSPAMD_REGEXP_ESCAPE_GLOB}) {
			for (const auto &c: cases) {
				gsize len = 0;
				auto *escaped = rspamd_str_regexp_escape(c.first.data(), c.first.size(), &len,
														 (enum rspamd_regexp_escape_flags)(mode | RSPAMD_REGEXP_ESCAPE_UTF));
				CHECK(std::string{escaped, len} == c.second);
				g_free(escaped);
			}
		}
	}

	TEST_CASE("rspamd_http_parse_keepalive_timeout")
	{
		std::vector<std::pair<std::string, long>> cases{
			{"timeout=5, max=1000", 5},
			{"max=1000, timeout=5", 5},
			{"max=1000, timeout=", -1},
			{"max=1000, timeout=0", 0},
			{"max=1000, timeout=-5", -1},
			{"timeout=5", 5},
			{"    timeout=5;    ", 5},
			{"timeout  =   5", 5},
		};

		for (const auto &c: cases) {
			SUBCASE(("parse http keepalive header " + c.first).c_str())
			{
				rspamd_ftok_t t;
				t.begin = c.first.data();
				t.len = c.first.size();
				auto res = rspamd_http_parse_keepalive_timeout(&t);
				CHECK(res == c.second);
			}
		}
	}

	TEST_CASE("rspamd_header_value_fold stops at the end of the value")
	{
		const std::string word(100, 'a');
		/* Only the first `len` bytes are the value */
		struct {
			std::string buf;
			std::size_t len;
			std::string expected;
		} cases[] = {
			{word + ", secret", 101, word + ","},
			{word + ",", 101, word + ","},
		};

		for (const auto &c: cases) {
			auto *folded = rspamd_header_value_fold("X", 1, c.buf.data(), c.len,
													0, RSPAMD_TASK_NEWLINES_LF, nullptr);
			CHECK(std::string{folded->str, folded->len} == c.expected);
			g_string_free(folded, TRUE);
		}

		/* The spaces after the value are not a part of its last line */
		auto *folded = rspamd_header_value_fold("X", 1, "abc\n     def", 5,
												0, RSPAMD_TASK_NEWLINES_LF, nullptr);
		CHECK(folded->len <= 5);
		g_string_free(folded, TRUE);
	}

	TEST_CASE("rspamd_fstring_gzip tests")
	{
		rspamd_fstring_t *fstr;

		// Test empty data compression
		// Note: gzip has 10-byte header + 8-byte trailer = 18 bytes minimum
		// Different zlib implementations (zlib vs zlib-ng) may produce slightly different sizes
		SUBCASE("Empty data")
		{
			fstr = rspamd_fstring_new_init("", 0);
			gboolean result = rspamd_fstring_gzip(&fstr);
			CHECK(result == TRUE);
			CHECK(fstr->len >= 18);// gzip minimum overhead
			CHECK(fstr->len <= 24);// reasonable upper bound for empty data
			result = rspamd_fstring_gunzip(&fstr);
			CHECK(result == TRUE);
			CHECK(fstr->len == 0);
			rspamd_fstring_free(fstr);
		}

		SUBCASE("Non empty data")
		{
			fstr = RSPAMD_FSTRING_LIT("helohelo");
			gboolean result = rspamd_fstring_gzip(&fstr);
			CHECK(result == TRUE);
			// Compressed size varies by zlib implementation (zlib: 26, zlib-ng: 28)
			CHECK(fstr->len >= 24);
			CHECK(fstr->len <= 32);
			result = rspamd_fstring_gunzip(&fstr);
			CHECK(result == TRUE);
			CHECK(memcmp(fstr->str, "helohelo", fstr->len) == 0);
			CHECK(fstr->len == sizeof("helohelo") - 1);
			rspamd_fstring_free(fstr);
		}

		SUBCASE("Some real compression")
		{
			fstr = rspamd_fstring_sized_new(sizeof("helohelo") * 1024);
			for (int i = 0; i < 1024; i++) {
				fstr = rspamd_fstring_append(fstr, "helohelo", sizeof("helohelo") - 1);
			}
			gboolean result = rspamd_fstring_gzip(&fstr);
			CHECK(result == TRUE);
			// Highly compressible data, compressed size varies by implementation
			CHECK(fstr->len >= 40);
			CHECK(fstr->len <= 60);
			result = rspamd_fstring_gunzip(&fstr);
			CHECK(result == TRUE);
			CHECK(memcmp(fstr->str, "helohelo", sizeof("helohelo") - 1) == 0);
			CHECK(fstr->len == (sizeof("helohelo") - 1) * 1024);
			rspamd_fstring_free(fstr);
		}

		SUBCASE("Random data compression")
		{
			rspamd_cryptobox_fast_hash_state_t hst;
			rspamd_cryptobox_fast_hash_init(&hst, 0);
			fstr = rspamd_fstring_sized_new(30 * 1024 * 1024);
			for (int i = 0; i < 30 * 1024; i++) {
				char tmp[1024];
				ottery_rand_bytes(tmp, sizeof(tmp));
				fstr = rspamd_fstring_append(fstr, tmp, sizeof(tmp));
				rspamd_cryptobox_fast_hash_update(&hst, tmp, sizeof(tmp));
			}
			auto crc = rspamd_cryptobox_fast_hash(fstr->str, fstr->len, 0);
			CHECK(crc == rspamd_cryptobox_fast_hash_final(&hst));
			gboolean result = rspamd_fstring_gzip(&fstr);
			CHECK(result == TRUE);
			// Assuming there are no miracles
			CHECK(fstr->len >= 30 * 1024 * 1024);
			result = rspamd_fstring_gunzip(&fstr);
			CHECK(result == TRUE);
			CHECK(fstr->len == 30 * 1024 * 1024);
			auto final_crc = rspamd_cryptobox_fast_hash(fstr->str, fstr->len, 0);
			CHECK(crc == final_crc);
			rspamd_fstring_free(fstr);
		}
	}

	TEST_CASE("rspamd_header_value_fold leaves no empty line")
	{
		std::vector<std::pair<std::string, std::string>> cases{
			{"a\r\n\r\n b", "a\r\n\tb"},
			{"a\n\n b", "a\r\n\tb"},
			{"a\r\r b", "a\r\n\tb"},
			{"a\n \n\n b", "a\r\n\tb"},
			{"a\r\n\r\nb", "a\r\n\tb"},
			{"a\n\f b", "a\r\n\tb"},
			/* One line break and spaces are a fold */
			{"a\r\n b", "a\r\n b"},
			{"a\n \t b", "a\n \t b"},
			{"a\r\tb", "a\r\tb"},
		};

		for (const auto &c: cases) {
			auto *folded = rspamd_header_value_fold("X", 1, c.first.data(), c.first.size(),
													0, RSPAMD_TASK_NEWLINES_CRLF, nullptr);
			CHECK(std::string{folded->str, folded->len} == c.second);
			g_string_free(folded, TRUE);
		}
	}

	TEST_CASE("rspamd_message_header_unfold_inplace")
	{
		std::vector<std::pair<std::string, std::string>> cases{
			{"abc", "abc"},
			{"abc\r\n def", "abc def"},
			{"abc\r\n\tdef", "abc def"},
			{"abc\r\n\tdef\r\n\tghi", "abc def ghi"},
			{"abc\r\n\tdef\r\n\tghi\r\n", "abc def ghi"},
			{"abc\r\n\tdef\r\n\tghi\r\n\t", "abc def ghi"},
			{"abc\r\n\tdef\r\n\tghi\r\n\tjkl", "abc def ghi jkl"},
			{"abc\r\n\tdef\r\n\tghi\r\n\tjkl\r\n", "abc def ghi jkl"},
			{"abc\r\n\tdef\r\n\tghi\r\n\tjkl\r\n\t", "abc def ghi jkl"},
			{"abc\r\n\tdef\r\n\tghi\r\n\tjkl\r\n\tmno", "abc def ghi jkl mno"},
			{"abc\r\n\tdef\r\n\tghi\r\n\tjkl\r\n\tmno\r\n", "abc def ghi jkl mno"},
			{"abc\r\n\tdef\r\n\tghi\r\n\tjkl\r\n\tmno\r\n\t", "abc def ghi jkl mno"},
			{"abc\r\n\tdef\r\n\tghi\r\n\tjkl\r\n\tmno\r\n\tpqr", "abc def ghi jkl mno pqr"},
			{"abc\r\n\tdef\r\n\tghi\r\n\tjkl\r\n\tmno\r\n\tpqr\r\n", "abc def ghi jkl mno pqr"},
			{"abc\r\n\tdef\r\n\tghi\r\n\tjkl\r\n\tmno\r\n\tpqr\r\n\t", "abc def ghi jkl mno pqr"},
			{"abc\r\n\tdef\r\n\tghi\r\n\tjkl\r\n\tmno\r\n\tpqr\r\n\tstu", "abc def ghi jkl mno pqr stu"},
			// Newline at the end
			{
				"abc\r\n\tdef\r\n\tghi\r\n\tjkl\r\n\tmno\r\n\tpqr\r\n\tstu\r\n", "abc def ghi jkl mno pqr stu"},
			// Spaces at the end
			{
				"abc\r\n\tdef\r\n\tghi\r\n\tjkl\r\n\tmno\r\n\tpqr\r\n\tstu\r\n\t", "abc def ghi jkl mno pqr stu"},
			// Multiple spaces at the end
			{
				"abc\r\n\tdef\r\n\tghi\r\n\tjkl\r\n\tmno\r\n\tpqr\r\n\tstu\r\n\t   ", "abc def ghi jkl mno pqr stu"},
			// Multiple spaces in middle
			{
				"abc\r\n\tdef\r\n\tghi\r\n\tjkl\r\n\tmno\r\n\tpqr\r\n\tstu   \r\n\t   a", "abc def ghi jkl mno pqr stu    a"},
		};

		for (const auto &c: cases) {
			SUBCASE(("unfold header " + c.second).c_str())
			{
				auto *cpy = new char[c.first.size()];
				memcpy(cpy, c.first.data(), c.first.size());
				auto nlen = rspamd_message_header_unfold_inplace(cpy, c.first.size());
				CHECK(std::string{cpy, nlen} == c.second);
				delete[] cpy;
			}
		}
	}

	TEST_CASE("rspamd_header_value_fold with nothing before the first fold")
	{
		/*
		 * The result is still empty when these values are folded, and the bytes
		 * before it used to be checked: only ASan or valgrind can see that
		 */
		struct {
			std::string value;
			const char *fold_on;
			std::string expected;
		} cases[] = {
			{" " + std::string(119, 'a') + " b", nullptr, "\n\t" + std::string(119, 'a') + "\n\tb"},
			{std::string(65, 'a') + ",", nullptr, "\n\t" + std::string(65, 'a') + ","},
			{"abc,", ",", "\n\tabc,"},
			{" a", " ", "\n\t a"},
		};

		for (const auto &c: cases) {
			auto *folded = rspamd_header_value_fold("X", 1, c.value.data(), c.value.size(),
													0, RSPAMD_TASK_NEWLINES_LF, c.fold_on);
			CHECK(std::string{folded->str, folded->len} == c.expected);
			g_string_free(folded, TRUE);
		}
	}

	TEST_CASE("rspamd_http_message_from_url")
	{
		std::vector<std::pair<std::string, std::string>> cases{
			{"http://example.com", "/"},
			{"http://example.com/", "/"},
			{"http://example.com/lol", "/lol"},
			{"http://example.com/lol#keke", "/lol"},
			{"http://example.com/lol?omg=huh&oh", "/lol?omg=huh&oh"},
			{"http://example.com/lol?omg=huh&oh#", "/lol?omg=huh&oh"},
			{"http://example.com/lol?omg=huh&oh#keke", "/lol?omg=huh&oh"},
			{"http://example.com/lol?", "/lol"},
			{"http://example.com/lol?#", "/lol"},
		};

		for (const auto &c: cases) {
			SUBCASE(("rspamd_http_message_from_url: " + c.first).c_str())
			{
				auto *msg = rspamd_http_message_from_url(c.first.c_str());
				std::size_t nlen;
				auto *path = rspamd_http_message_get_url(msg, &nlen);
				CHECK(std::string{path, nlen} == c.second);
				rspamd_http_message_unref(msg);
			}
		}
	}

	TEST_CASE("rspamd_str_regexp_escape keeps zero bytes in UTF mode")
	{
		const std::string pattern("a\0b", 3);

		for (int mode: {0, (int) RSPAMD_REGEXP_ESCAPE_RE, (int) RSPAMD_REGEXP_ESCAPE_GLOB}) {
			gsize len = 0;
			auto *escaped = rspamd_str_regexp_escape(pattern.data(), pattern.size(), &len,
													 (enum rspamd_regexp_escape_flags)(mode | RSPAMD_REGEXP_ESCAPE_UTF));
			CHECK(std::string{escaped, len} == "a\\x{0}b");
			g_free(escaped);
		}
	}

	TEST_CASE("rspamd_write_all")
	{
		const std::string data = "0123456789abcdef";
		std::string path = std::string{g_get_tmp_dir()} + "/rspamd-write-all-XXXXXX";
		int fd = g_mkstemp(path.data());
		struct stat st;

		REQUIRE(fd != -1);

		SUBCASE("whole buffer is written")
		{
			CHECK(rspamd_write_all(fd, data.data(), data.size()));
			REQUIRE(fstat(fd, &st) == 0);
			CHECK(st.st_size == (off_t) data.size());
		}

		SUBCASE("empty buffer")
		{
			CHECK(rspamd_write_all(fd, data.data(), 0));
		}

		SUBCASE("bad fd")
		{
			errno = 0;
			CHECK_FALSE(rspamd_write_all(-1, data.data(), data.size()));
			CHECK(errno == EBADF);
		}

#if defined(RLIMIT_FSIZE) && defined(SIGXFSZ)
		SUBCASE("short write is not reported as success")
		{
			struct rlimit old_limit, limit;
			struct sigaction old_action, action;

			REQUIRE(getrlimit(RLIMIT_FSIZE, &old_limit) == 0);
			limit = old_limit;
			limit.rlim_cur = 4;
			memset(&action, 0, sizeof(action));
			action.sa_handler = SIG_IGN;
			sigemptyset(&action.sa_mask);
			REQUIRE(sigaction(SIGXFSZ, &action, &old_action) == 0);
			REQUIRE(setrlimit(RLIMIT_FSIZE, &limit) == 0);
			/*
			 * Linux writes up to the limit and fails the next write with EFBIG;
			 * the BSDs refuse a write that crosses the limit as a whole
			 */
			auto ret = rspamd_write_all(fd, data.data(), data.size());
			auto saved_errno = errno;
			/* Restore before any doctest output, it may go to a regular file */
			setrlimit(RLIMIT_FSIZE, &old_limit);
			sigaction(SIGXFSZ, &old_action, nullptr);

			CHECK_FALSE(ret);
			CHECK(saved_errno == EFBIG);
			REQUIRE(fstat(fd, &st) == 0);
			CHECK(st.st_size <= 4);
		}
#endif

		close(fd);
		unlink(path.c_str());
	}

	TEST_CASE("rspamd_header_value_fold makes no line of only spaces at the end")
	{
		const std::string word(65, 'a'), long_word(100, 'a');
		const std::string two_words = "x; " + std::string(43, 'a') + " " + std::string(30, 'c');
		struct {
			std::string value;
			const char *fold_on;
			std::string expected;
		} cases[] = {
			{word + " ", nullptr, word + " "},
			{word + ", ", nullptr, word + ", "},
			{long_word + "  ", nullptr, long_word + "  "},
			{std::string(200, ' '), nullptr, std::string(200, ' ')},
			{"a,b, ", ",", "a,\n\tb, "},
			{" ", " ", " "},
			/* The other folds of such a value stay where they are */
			{two_words + ", ", nullptr, "x; " + std::string(43, 'a') + "\n\t" + std::string(30, 'c') + ", "},
			{"a b ", " ", "a\n\t b "},
			{"b ", " ", "\n\tb "},
		};

		for (const auto &c: cases) {
			auto *folded = rspamd_header_value_fold("X", 1, c.value.data(), c.value.size(),
													0, RSPAMD_TASK_NEWLINES_LF, c.fold_on);
			CHECK(std::string{folded->str, folded->len} == c.expected);
			g_string_free(folded, TRUE);
		}
	}

	TEST_CASE("rspamd_strto* reject an empty string, also as (NULL, 0)")
	{
		glong l = 42;
		gulong ul = 42;
		uint64_t u64 = 42;

		/* An empty std::string_view is (nullptr, 0): no arithmetic on it (UBSan) */
		CHECK_FALSE(rspamd_strtol(nullptr, 0, &l));
		CHECK_FALSE(rspamd_strtoul(nullptr, 0, &ul));
		CHECK_FALSE(rspamd_strtou64(nullptr, 0, &u64));
		CHECK_FALSE(rspamd_xstrtoul(nullptr, 0, &ul));
		/* An empty string is not zero */
		CHECK_FALSE(rspamd_strtol("", 0, &l));
		CHECK_FALSE(rspamd_strtoul("", 0, &ul));
		CHECK_FALSE(rspamd_strtou64("", 0, &u64));
		CHECK_FALSE(rspamd_xstrtoul("", 0, &ul));
		CHECK(l == 42);
		CHECK(ul == 42);
		CHECK(u64 == 42);

		CHECK(rspamd_strtol("-12", 3, &l));
		CHECK(l == -12);
		CHECK(rspamd_strtoul("12", 2, &ul));
		CHECK(ul == 12);
		CHECK(rspamd_strtou64("12", 2, &u64));
		CHECK(u64 == 12);
		CHECK(rspamd_xstrtoul("1f", 2, &ul));
		CHECK(ul == 0x1f);
	}

	TEST_CASE("rspamd_header_value_fold does not fold on a zero byte")
	{
		const std::string value("a\0b,c", 5);
		auto *folded = rspamd_header_value_fold("X", 1, value.data(), value.size(),
												0, RSPAMD_TASK_NEWLINES_LF, ",");
		CHECK(std::string{folded->str, folded->len} == std::string("a\0b,\n\tc", 7));
		g_string_free(folded, TRUE);
	}

	TEST_CASE("rspamd_xstrtoul detects an overflow")
	{
		/* All the hex digits a gulong holds, then one more */
		std::string max(sizeof(gulong) * 2, 'f');
		std::string over = "1" + std::string(sizeof(gulong) * 2, '0');
		gulong ul = 42;

		CHECK(rspamd_xstrtoul(max.data(), max.size(), &ul));
		CHECK(ul == G_MAXULONG);
		CHECK_FALSE(rspamd_xstrtoul(over.data(), over.size(), &ul));
	}

	TEST_CASE("rspamd_header_value_fold replaces a fold of the value with its own")
	{
		const std::string word(65, 'a'), long_word(100, 'a');
		struct {
			std::string value;
			enum rspamd_newlines_type how;
			std::string expected;
		} cases[] = {
			{word + ",\r\n b", RSPAMD_TASK_NEWLINES_CRLF, word + ",\r\n\t b"},
			{word + ",\r\nb", RSPAMD_TASK_NEWLINES_CRLF, word + ",\r\n\tb"},
			{word + " \r\n b", RSPAMD_TASK_NEWLINES_CRLF, word + "\r\n\t b"},
			{word + " \n b", RSPAMD_TASK_NEWLINES_LF, word + "\n\t b"},
			{word + ",\n b", RSPAMD_TASK_NEWLINES_LF, word + ",\n\t b"},
			{word + ", b", RSPAMD_TASK_NEWLINES_LF, word + ",\n\tb"},
			/* These lines are too long already, so the fold of the value is enough */
			{long_word + ",\r\n b", RSPAMD_TASK_NEWLINES_CRLF, long_word + ",\r\n b"},
			{long_word + " \r\n b", RSPAMD_TASK_NEWLINES_CRLF, long_word + " \r\n b"},
			{long_word + " bb\r\n b", RSPAMD_TASK_NEWLINES_CRLF, long_word + "\r\n\tbb\r\n b"},
			{long_word + "  \r\n b", RSPAMD_TASK_NEWLINES_CRLF, long_word + "  \r\n b"},
			/* Several line breaks are replaced by one fold too */
			{word + ",\r\n\r\n b", RSPAMD_TASK_NEWLINES_CRLF, word + ",\r\n\t b"},
			{word + ", \n \n b", RSPAMD_TASK_NEWLINES_LF, word + ",\n\t b"},
			{word + " \n\nb", RSPAMD_TASK_NEWLINES_LF, word + "\n\tb"},
		};

		for (const auto &c: cases) {
			auto *folded = rspamd_header_value_fold("X", 1, c.value.data(), c.value.size(),
													0, c.how, nullptr);
			CHECK(std::string{folded->str, folded->len} == c.expected);
			g_string_free(folded, TRUE);
		}
	}

	TEST_CASE("rspamd_tm_to_time")
	{
		/* Compared as int64_t, so dates outside 32-bit time_t work everywhere */
		auto to_time = [](int year, int mon, int mday, glong tz) -> int64_t {
			struct tm tm;

			memset(&tm, 0, sizeof(tm));
			tm.tm_year = year - 1900;
			tm.tm_mon = mon - 1;
			tm.tm_mday = mday;

			return (int64_t) rspamd_tm_to_time(&tm, tz);
		};

		/* Expected values are Python's calendar.timegm */
		CHECK(to_time(1970, 1, 1, 0) == 0);
		CHECK(to_time(1970, 1, 1, 130) == -5400);
		/* Years 1902-2038: leap days before 1968 round down */
		CHECK(to_time(1967, 1, 1, 0) == -94694400);
		CHECK(to_time(1964, 2, 29, 0) == -184291200);
		CHECK(to_time(1964, 3, 1, 0) == -184204800);
		CHECK(to_time(1902, 1, 1, 0) == -2145916800);
		CHECK(to_time(2000, 2, 29, 0) == 951782400);
		/* Other years: centuries are leap years only when divisible by 400 */
		CHECK(to_time(1900, 1, 1, 0) == -2208988800LL);
		CHECK(to_time(2100, 1, 1, 0) == 4102444800LL);
		CHECK(to_time(2100, 3, 1, 0) == 4107542400LL);
		CHECK(to_time(2400, 2, 29, 0) == 13574563200LL);
	}

	TEST_CASE("rspamd_str_regexp_escape with both the glob and the regexp flag")
	{
		std::vector<std::pair<std::string, std::string>> cases{
			{" ****", " .*.*.*.*"},
			{"****", ".*.*.*.*"},
			{"--------", "\\-\\-\\-\\-\\-\\-\\-\\-"},
			{"a.(b)?", "a.(b).?"},
		};

		for (const auto &c: cases) {
			gsize len = 0;
			auto *escaped = rspamd_str_regexp_escape(c.first.data(), c.first.size(), &len,
													 (enum rspamd_regexp_escape_flags)(RSPAMD_REGEXP_ESCAPE_GLOB | RSPAMD_REGEXP_ESCAPE_RE));
			CHECK(std::string{escaped, len} == c.second);
			g_free(escaped);
		}
	}

	TEST_CASE("rspamd_gmtime")
	{
		struct tm tm;

		/* Times before 2000-03-01 have negative days */
		rspamd_gmtime(0, &tm);
		CHECK(tm.tm_year == 70);
		CHECK(tm.tm_mon == 0);
		CHECK(tm.tm_mday == 1);
		CHECK(tm.tm_hour == 0);
		CHECK(tm.tm_wday == 4);
		CHECK(tm.tm_yday == 0);

		rspamd_gmtime(-1, &tm);
		CHECK(tm.tm_year == 69);
		CHECK(tm.tm_mon == 11);
		CHECK(tm.tm_mday == 31);
		CHECK(tm.tm_hour == 23);
		CHECK(tm.tm_min == 59);
		CHECK(tm.tm_sec == 59);
		CHECK(tm.tm_wday == 3);
		CHECK(tm.tm_yday == 364);

		rspamd_gmtime(951868799, &tm);
		CHECK(tm.tm_year == 100);
		CHECK(tm.tm_mon == 1);
		CHECK(tm.tm_mday == 29);
		CHECK(tm.tm_wday == 2);
		CHECK(tm.tm_yday == 59);

		/* Out of range times are clamped to the years an int can hold */
		rspamd_gmtime(INT64_MAX, &tm);
		CHECK(tm.tm_year == INT_MAX - 1900);
		CHECK(tm.tm_mon == 11);
		CHECK(tm.tm_mday == 31);
		CHECK(tm.tm_hour == 23);
		CHECK(tm.tm_sec == 59);

		rspamd_gmtime(INT64_MIN, &tm);
		CHECK(tm.tm_year == INT_MIN);
		CHECK(tm.tm_mon == 0);
		CHECK(tm.tm_mday == 1);
		CHECK(tm.tm_hour == 0);
		CHECK(tm.tm_sec == 0);

		/* 1900-2100 in steps of a week and an hour or so */
		int mismatches = 0;
		int64_t first_bad = 0;

		for (int64_t ts = -2208988800LL; ts < 4102444800LL; ts += 7 * 86400 + 3601) {
			struct tm ours;

			rspamd_gmtime(ts, &ours);
			/* Days since the epoch, rounded down; 1970-01-01 was a Thursday */
			int64_t days = ts / 86400 - (ts % 86400 < 0);
			int wday = (int) (((days + 4) % 7 + 7) % 7);
			auto bad = (int64_t) rspamd_tm_to_time(&ours, 0) != ts || ours.tm_wday != wday;

			if constexpr (sizeof(time_t) >= 8) {
				struct tm libc;
				time_t tt = ts;

				gmtime_r(&tt, &libc);
				bad = bad || ours.tm_year != libc.tm_year || ours.tm_mon != libc.tm_mon ||
					  ours.tm_mday != libc.tm_mday || ours.tm_hour != libc.tm_hour ||
					  ours.tm_min != libc.tm_min || ours.tm_sec != libc.tm_sec ||
					  ours.tm_wday != libc.tm_wday || ours.tm_yday != libc.tm_yday;
			}

			if (bad && mismatches++ == 0) {
				first_bad = ts;
			}
		}

		INFO("first mismatch at " << first_bad);
		CHECK(mismatches == 0);
	}

	TEST_CASE("rspamd_string_find_eoh with several CRs in a line break")
	{
		struct {
			std::string headers;
			std::string separator;
		} cases[] = {
			/* \r\r\n is one line break */
			{"A: 1\r\r\nB: 2\r\n", "\r\n"},
			{"A: 1\r\r\nB: 2\r\r\n", "\r\r\n"},
			{"A: 1\r\r\n B\r\n", "\r\n"},
			/* So is any number of CRs before LF */
			{"A: 1\r\r\r\nB: 2\r\n", "\r\n"},
			{"A: 1\r\r\r\r\nB: 2\r\r\r\n", "\r\r\r\n"},
			/* \r\r is two of them */
			{"A: 1\r", "\r"},
			{"A: 1\r\r\nB: 2\r", "\r"},
		};

		for (const auto &c: cases) {
			auto input = c.headers + c.separator + "body";
			CAPTURE(input);
			GString str{input.data(), input.size(), input.size()};
			goffset body = -1;

			CHECK(rspamd_string_find_eoh(&str, &body) == c.headers.size());
			CHECK(body == c.headers.size() + c.separator.size());
		}

		std::string no_body = "A: 1\r\r\nB: 2\r\r\n";
		GString str{no_body.data(), no_body.size(), no_body.size()};
		CHECK(rspamd_string_find_eoh(&str, nullptr) == -1);
	}

	TEST_CASE("rspamd_str_regexp_escape stops at the given length")
	{
		/* The rest of the buffer is not a part of the pattern */
		gsize len = 0;
		auto *escaped = rspamd_str_regexp_escape("abcdef", 3, &len, RSPAMD_REGEXP_ESCAPE_ASCII);
		CHECK(len == 3);
		CHECK(std::string{escaped} == "abc");
		g_free(escaped);

		/* With no terminator, any read past the end is visible to ASan and valgrind */
		for (const auto *pattern: {"abc", "a-"}) {
			auto plen = strlen(pattern);
			auto *raw = (char *) g_malloc(plen);
			memcpy(raw, pattern, plen);
			escaped = rspamd_str_regexp_escape(raw, plen, nullptr, RSPAMD_REGEXP_ESCAPE_GLOB);
			CHECK(std::string{escaped} == (plen == 3 ? "abc" : "a\\-"));
			g_free(escaped);
			g_free(raw);
		}
	}
}

#endif
