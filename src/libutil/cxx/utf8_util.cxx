/*-
 * Copyright 2021 Vsevolod Stakhov
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#define U_CHARSET_IS_UTF8 1
#include <unicode/utypes.h>
#include <unicode/utf8.h>
#include <unicode/uchar.h>
#include <unicode/normalizer2.h>
#include <unicode/schriter.h>
#include <unicode/coll.h>
#include <unicode/translit.h>
#include <unicode/uspoof.h>
#include <algorithm>
#include <array>
#include <cstring>
#include <utility>
#include <tuple>
#include <string>
#include <limits>
#include <memory>

#include "utf8_util.h"
#include "str_util.h"

#define DOCTEST_CONFIG_IMPLEMENTATION_IN_DLL
#include "doctest/doctest.h"

struct rspamd_unicode_spoof_checker {
	USpoofChecker *impl = nullptr;
};

struct rspamd_unicode_spoof_checker *
rspamd_unicode_spoof_checker_create(void)
{
	auto *checker = new rspamd_unicode_spoof_checker;
	auto uc_err = U_ZERO_ERROR;

	checker->impl = uspoof_open(&uc_err);
	if (U_FAILURE(uc_err)) {
		delete checker;
		return nullptr;
	}

	uspoof_setRestrictionLevel(checker->impl, USPOOF_HIGHLY_RESTRICTIVE);
	uspoof_setChecks(checker->impl,
					 USPOOF_RESTRICTION_LEVEL | USPOOF_INVISIBLE | USPOOF_MIXED_NUMBERS,
					 &uc_err);
	if (U_FAILURE(uc_err)) {
		uspoof_close(checker->impl);
		delete checker;
		return nullptr;
	}

	return checker;
}

void rspamd_unicode_spoof_checker_destroy(void *p)
{
	auto *checker = static_cast<rspamd_unicode_spoof_checker *>(p);

	if (checker != nullptr) {
		if (checker->impl != nullptr) {
			uspoof_close(checker->impl);
		}
		delete checker;
	}
}

int rspamd_unicode_spoof_check(const struct rspamd_unicode_spoof_checker *checker,
							   const char *start, gsize len)
{
	if (checker == nullptr || checker->impl == nullptr || start == nullptr ||
		len > INT32_MAX) {
		return -1;
	}

	auto uc_err = U_ZERO_ERROR;
	auto ret = uspoof_checkUTF8(checker->impl, start, static_cast<int32_t>(len),
								nullptr, &uc_err);
	if (U_FAILURE(uc_err)) {
		return -1;
	}

	int flags = RSPAMD_UNICODE_SPOOF_NONE;
	if (ret & USPOOF_RESTRICTION_LEVEL) {
		flags |= RSPAMD_UNICODE_SPOOF_RESTRICTION;
	}
	if (ret & USPOOF_INVISIBLE) {
		flags |= RSPAMD_UNICODE_SPOOF_INVISIBLE;
	}
	if (ret & USPOOF_MIXED_NUMBERS) {
		flags |= RSPAMD_UNICODE_SPOOF_MIXED_NUMBERS;
	}

	return flags;
}

gssize
rspamd_unicode_spoof_skeleton(const struct rspamd_unicode_spoof_checker *checker,
							  const char *start, gsize len,
							  char *dest, gsize dest_capacity)
{
	if (checker == nullptr || checker->impl == nullptr || start == nullptr ||
		len > INT32_MAX || dest_capacity > INT32_MAX) {
		return -1;
	}

	auto uc_err = U_ZERO_ERROR;
	auto ret = uspoof_getSkeletonUTF8(checker->impl, 0, start,
									  static_cast<int32_t>(len), dest,
									  static_cast<int32_t>(dest_capacity), &uc_err);
	if (U_FAILURE(uc_err) && uc_err != U_BUFFER_OVERFLOW_ERROR) {
		return -1;
	}

	return ret;
}

const char *
rspamd_string_unicode_trim_inplace(const char *str, size_t *len)
{
	const auto *p = str, *end = str + *len;
	auto i = 0;

	while (i < *len) {
		UChar32 uc;
		auto prev_i = i;

		U8_NEXT(p, i, *len, uc);

		if (!u_isUWhiteSpace(uc) && !IS_ZERO_WIDTH_SPACE(uc)) {
			i = prev_i;
			break;
		}
	}

	p += i;
	(*len) -= i;
	i = end - p;
	auto *ret = p;

	if (i > 0) {

		while (i > 0) {
			UChar32 uc;
			auto prev_i = i;

			U8_PREV(p, 0, i, uc);

			if (!u_isUWhiteSpace(uc) && !IS_ZERO_WIDTH_SPACE(uc)) {
				i = prev_i;
				break;
			}
		}

		*len = i;
	}

	return ret;
}

/*
 * A row of more combining marks than this is not sorted, as the stream-safe
 * text format has no more in a row
 */
static constexpr const auto max_marks_in_row = 30;

/*
 * Finds the first row of more than max_marks_in_row combining marks in UTF-16
 * text, starting from `pos`. Returns its first position and the position after
 * it, or {len, len} if there is no such row.
 */
static auto
find_long_marks(const char16_t *s, int32_t len, int32_t pos) -> std::pair<int32_t, int32_t>
{
	UErrorCode uc_err = U_ZERO_ERROR;
	const auto *nfkd_norm = icu::Normalizer2::getNFKDInstance(uc_err);

	g_assert(U_SUCCESS(uc_err));

	/*
	 * A character that decomposes to marks counts as one of them, also by its
	 * compatibility form: the halfwidth U+FF9E is U+3099, a mark, in NFKC
	 */
	auto is_mark = [nfkd_norm](UChar32 uc) { return !nfkd_norm->hasBoundaryBefore(uc); };

	/*
	 * A long row that starts at `pos` or later has a mark at this distance from
	 * `pos`, or it starts after that place. So most of a usual text is not looked at
	 */
	while (len - pos > max_marks_in_row) {
		UChar32 uc;
		auto row_start = pos + max_marks_in_row;

		U16_SET_CP_START(s, pos, row_start);

		auto row_end = row_start;
		U16_NEXT(s, row_end, len, uc);

		if (!is_mark(uc)) {
			pos = row_end;
			continue;
		}

		auto marks = 1;

		for (auto prev = row_start; prev > pos; row_start = prev) {
			U16_PREV(s, pos, prev, uc);

			if (!is_mark(uc)) {
				break;
			}

			marks++;
		}

		for (auto next = row_end; next < len; row_end = next) {
			U16_NEXT(s, next, len, uc);

			if (!is_mark(uc)) {
				break;
			}

			marks++;
		}

		if (marks > max_marks_in_row) {
			return {row_start, row_end};
		}

		pos = row_end;
	}

	return {len, len};
}

/*
 * Normalises text to NFKC. Long rows of combining marks are copied as they are
 * and the pieces of the text around them are normalised.
 */
static auto
normalise_around_long_marks(const icu::Normalizer2 *norm, const icu::UnicodeString &in,
							bool &has_long_marks, UErrorCode &uc_err) -> icu::UnicodeString
{
	const auto len = in.length();
	auto [row_start, row_end] = find_long_marks(in.getBuffer(), len, 0);

	if (row_start == len) {
		return norm->normalize(in, uc_err);
	}

	icu::UnicodeString out;
	int32_t pos = 0;

	has_long_marks = true;

	while (pos < len) {
		out.append(norm->normalize(in.tempSubStringBetween(pos, row_start), uc_err));
		out.append(in, row_start, row_end - row_start);
		pos = row_end;
		std::tie(row_start, row_end) = find_long_marks(in.getBuffer(), len, pos);
	}

	return out;
}

gboolean
rspamd_utf16_has_long_marks(const gunichar2 *s, gsize len)
{
	const auto ulen = static_cast<int32_t>(len);

	return find_long_marks(reinterpret_cast<const char16_t *>(s), ulen, 0).first < ulen;
}

gboolean
rspamd_unicode_has_long_marks(const char *start, gsize len)
{
	/* Each of the marks has two bytes at least */
	if (len <= max_marks_in_row * 2 ||
		!rspamd_str_has_8bit(reinterpret_cast<const unsigned char *>(start), len)) {
		return FALSE;
	}

	auto uc_string = icu::UnicodeString::fromUTF8(icu::StringPiece(start, len));

	if (find_long_marks(uc_string.getBuffer(), uc_string.length(), 0).first == uc_string.length()) {
		return FALSE;
	}

	/* A row that is normal already is not told of */
	UErrorCode uc_err = U_ZERO_ERROR;
	const auto *nfkc_norm = icu::Normalizer2::getNFKCInstance(uc_err);

	g_assert(U_SUCCESS(uc_err));

	auto is_normal = nfkc_norm->quickCheck(uc_string, uc_err);

	return U_SUCCESS(uc_err) && is_normal != UNORM_YES;
}

/*
 * Normalises `in` to NFKC and drops zero width spaces. The result is written
 * to `out` as far as `out_cap` allows, `*out_len` is the number of bytes
 * written and `*needed` is the size of the complete result.
 */
static enum rspamd_utf8_normalise_result
normalise_unicode_impl(const char *in, size_t in_len,
					   char *out, size_t out_cap,
					   size_t *out_len, size_t *needed)
{
	if (!rspamd_str_has_8bit(reinterpret_cast<const unsigned char *>(in), in_len)) {
		/* ASCII is normal and has no zero width spaces */
		*out_len = std::min(in_len, out_cap);
		*needed = in_len;

		if (out != in && *out_len > 0) {
			memmove(out, in, *out_len);
		}

		return RSPAMD_UNICODE_NORM_NORMAL;
	}

	UErrorCode uc_err = U_ZERO_ERROR;
	const auto *nfkc_norm = icu::Normalizer2::getNFKCInstance(uc_err);
	static icu::UnicodeSet zw_spaces{};

	if (!zw_spaces.isFrozen()) {
		/* Add zw spaces to the set */
		zw_spaces.add(0x200B);
		/* TODO: ZW non joiner, it might be used for ligatures, so it should possibly be excluded as well */
		zw_spaces.add(0x200C);
		/* See github issue #4290 for explanation. It seems that the ZWJ has many legit use cases */
		//zw_spaces.add(0x200D);
		zw_spaces.add(0xFEFF);
		zw_spaces.add(0x00AD);
		zw_spaces.freeze();
	}

	int ret = RSPAMD_UNICODE_NORM_NORMAL;

	g_assert(U_SUCCESS(uc_err));

	*out_len = 0;
	*needed = 0;

	auto uc_string = icu::UnicodeString::fromUTF8(icu::StringPiece(in, in_len));
	auto is_normal = nfkc_norm->quickCheck(uc_string, uc_err);

	if (!U_SUCCESS(uc_err)) {
		return RSPAMD_UNICODE_NORM_ERROR;
	}

	/* Filter zero width spaces and push the result to the output */
	const auto filter_zw_spaces_and_push_back = [&](const icu::UnicodeString &input) {
		icu::StringCharacterIterator it{input};
		size_t i = 0, total = 0;
		bool full = false;

		while (it.hasNext()) {
			auto uc = it.next32PostInc();

			if (zw_spaces.contains(uc)) {
				ret |= RSPAMD_UNICODE_NORM_ZERO_SPACES;
			}
			else {
				if (uc == 0xFFFD) {
					ret |= RSPAMD_UNICODE_NORM_UNNORMAL;
				}

				/* Surrogates cannot be encoded: they become U+FFFD like in fromUTF8 */
				if (U_IS_SURROGATE(uc)) {
					uc = 0xFFFD;
				}

				total += U8_LENGTH(uc);

				/* The ASCII branch of U8_APPEND does not check the capacity */
				if (!full && i >= out_cap) {
					full = true;
				}

				if (!full) {
					UBool err = 0;
					size_t ni = i;

					U8_APPEND((uint8_t *) out, ni, out_cap, uc, err);

					if (err) {
						full = true;
					}
					else {
						i = ni;
					}
				}
			}
		}

		*out_len = i;
		*needed = total;
	};

	if (is_normal != UNORM_YES) {
		/* Need to normalise */
		ret |= RSPAMD_UNICODE_NORM_UNNORMAL;

		auto has_long_marks = false;
		auto normalised = normalise_around_long_marks(nfkc_norm, uc_string, has_long_marks, uc_err);

		if (!U_SUCCESS(uc_err)) {
			return RSPAMD_UNICODE_NORM_ERROR;
		}

		if (has_long_marks) {
			ret |= RSPAMD_UNICODE_NORM_LONG_MARKS;
		}

		filter_zw_spaces_and_push_back(normalised);
	}
	else {
		filter_zw_spaces_and_push_back(uc_string);
	}

	return static_cast<enum rspamd_utf8_normalise_result>(ret);
}

enum rspamd_utf8_normalise_result
rspamd_normalise_unicode_inplace(char *start, size_t *len)
{
	size_t out_len, needed;
	/* The input is converted before the output is written, so they may overlap */
	auto ret = normalise_unicode_impl(start, *len, start, *len, &out_len, &needed);

	if (ret & RSPAMD_UNICODE_NORM_ERROR) {
		/* Nothing has been written */
		return static_cast<enum rspamd_utf8_normalise_result>(ret);
	}

	if (needed > *len) {
		/* The result has been cut */
		ret = static_cast<enum rspamd_utf8_normalise_result>(ret | RSPAMD_UNICODE_NORM_ERROR);
	}

	*len = out_len;

	return ret;
}

enum rspamd_utf8_normalise_result
rspamd_normalise_unicode_to(const char *in, size_t in_len,
							char *out, size_t out_cap,
							size_t *out_len, size_t *needed)
{
	return normalise_unicode_impl(in, in_len, out, out_cap, out_len, needed);
}

char *
rspamd_utf8_transliterate(const char *start, gsize len, gsize *target_len)
{
	UErrorCode uc_err = U_ZERO_ERROR;

	static std::unique_ptr<icu::Transliterator> transliterator;

	if (!transliterator) {
		UParseError parse_err;
		static const auto rules = icu::UnicodeString{":: Any-Latin;"
													 ":: [:Nonspacing Mark:] Remove;"
													 ":: [:Punctuation:] Remove;"
													 ":: [:Symbol:] Remove;"
													 ":: [:Format:] Remove;"
													 ":: Latin-ASCII;"
													 ":: Lower();"
													 ":: NULL;"
													 "[:Space Separator:] > ' '"};
		transliterator = std::unique_ptr<icu::Transliterator>(
			icu::Transliterator::createFromRules("RspamdTranslit", rules, UTRANS_FORWARD, parse_err, uc_err));

		if (U_FAILURE(uc_err) || !transliterator) {
			auto context = icu::UnicodeString(parse_err.postContext, sizeof(parse_err.preContext) / sizeof(UChar));
			g_error("fatal error: cannot init libicu transliteration engine: %s, line: %d, offset: %d",
					u_errorName(uc_err), parse_err.line, parse_err.offset);
			abort();
		}
	}

	auto uc_string = icu::UnicodeString::fromUTF8(icu::StringPiece(start, len));
	transliterator->transliterate(uc_string);

	// We assume that all characters are now ascii
	auto dest_len = uc_string.length();
	char *dest = (char *) g_malloc(dest_len + 1);
	auto sink = icu::CheckedArrayByteSink(dest, dest_len);
	uc_string.toUTF8(sink);

	*target_len = sink.NumberOfBytesWritten();
	dest[*target_len] = '\0';

	return dest;
}

struct rspamd_icu_collate_storage {
	icu::Collator *collator = nullptr;
	rspamd_icu_collate_storage()
	{
		UErrorCode uc_err = U_ZERO_ERROR;
		collator = icu::Collator::createInstance(icu::Locale::getEnglish(), uc_err);

		if (U_FAILURE(uc_err) || collator == nullptr) {
			g_error("fatal error: cannot init libicu collation engine: %s",
					u_errorName(uc_err));
			abort();
		}
		/* Ignore all difference except functional */
		collator->setStrength(icu::Collator::PRIMARY);
	}

	~rspamd_icu_collate_storage()
	{
		if (collator) {
			delete collator;
		}
	}
};

static rspamd_icu_collate_storage collate_storage;

int rspamd_utf8_strcmp_sizes(const char *s1, gsize n1, const char *s2, gsize n2)
{
	if (n1 >= std::numeric_limits<int>::max() || n2 >= std::numeric_limits<int>::max()) {
		/*
		 * It's hard to say what to do here... But libicu wants int, so we fall
		 * back to g_ascii_strcasecmp which can deal with size_t
		 */
		if (n1 == n2) {
			return g_ascii_strncasecmp(s1, s2, n1);
		}
		else {
			return n1 - n2;
		}
	}

	UErrorCode success = U_ZERO_ERROR;
	auto res = collate_storage.collator->compareUTF8({s1, (int) n1}, {s2, (int) n2},
													 success);

	switch (res) {
	case UCOL_EQUAL:
		return 0;
	case UCOL_GREATER:
		return 1;
	case UCOL_LESS:
	default:
		return -1;
	}
}

int rspamd_utf8_strcmp(const char *s1, const char *s2, gsize n)
{
	return rspamd_utf8_strcmp_sizes(s1, n, s2, n);
}

TEST_SUITE("utf8 utils")
{
	TEST_CASE("utf8 normalise")
	{
		std::tuple<const char *, const char *, int> cases[] = {
			{"abc", "abc", RSPAMD_UNICODE_NORM_NORMAL},
			{"тест", "тест", RSPAMD_UNICODE_NORM_NORMAL},
			/* Zero width spaces */
			{"\xE2\x80\x8B"
			 "те"
			 "\xE2\x80\x8B"
			 "ст",
			 "тест", RSPAMD_UNICODE_NORM_ZERO_SPACES},
			/* Special case of diacritic */
			{"13_\u0020\u0308\u0301\u038e\u03ab", "13_ ̈́ΎΫ", RSPAMD_UNICODE_NORM_UNNORMAL},
			// String containing a non-joiner character
			{"س\u200Cت", "ست", RSPAMD_UNICODE_NORM_ZERO_SPACES},
			// String containing a soft hyphen
			{"in\u00ADter\u00ADest\u00ADing", "interesting", RSPAMD_UNICODE_NORM_ZERO_SPACES},
			// String containing a zero width no-break space (BOM)
			{"\uFEFFte\uFEFFst", "test", RSPAMD_UNICODE_NORM_ZERO_SPACES},
			// String with ligature
			{"ﬁsh", "fish", RSPAMD_UNICODE_NORM_UNNORMAL},
			// String with accented characters and zero-width spaces
			{"café\u200Blatté\u200C", "cafélatté", RSPAMD_UNICODE_NORM_ZERO_SPACES},
			/* Same with zw spaces */
			{"13\u200C_\u0020\u0308\u0301\u038e\u03ab", "13_ ̈́ΎΫ",
			 RSPAMD_UNICODE_NORM_UNNORMAL | RSPAMD_UNICODE_NORM_ZERO_SPACES},
			/* Buffer overflow case */
			{"u\xC2\xC2\xC2\xC2\xC2\xC2"
			 "abcdef"
			 "abcdef",
			 "u\uFFFD\uFFFD\uFFFD\uFFFD\uFFFD\uFFFD",
			 RSPAMD_UNICODE_NORM_UNNORMAL | RSPAMD_UNICODE_NORM_ERROR},
			// String with a mix of special characters, ligatures, and zero-width spaces
			{"ﬁsh\u200Bcafé\u200C\u200Dlatté\u200D\u00AD", "fishcafé\u200Dlatté\u200D", RSPAMD_UNICODE_NORM_UNNORMAL | RSPAMD_UNICODE_NORM_ZERO_SPACES},
			// Empty string
			{"", "", RSPAMD_UNICODE_NORM_NORMAL},
		};

		for (const auto &c: cases) {
			std::string cpy{std::get<0>(c)};
			auto ns = cpy.size();
			auto res = rspamd_normalise_unicode_inplace(cpy.data(), &ns);
			cpy.resize(ns);
			CHECK(cpy == std::string(std::get<1>(c)));
			CHECK(res == std::get<2>(c));
		}
	}

	TEST_CASE("utf8 normalise to a separate buffer")
	{
		/* U+01C6 is 2 bytes and becomes 3 bytes under NFKC */
		std::string in;

		for (auto i = 0; i < 12; i++) {
			in += "\xC7\x86";
		}
		in += ".example.com";

		std::string expected;

		for (auto i = 0; i < 12; i++) {
			expected += "d\xC5\xBE";
		}
		expected += ".example.com";

		/* A short buffer reports the size needed */
		std::string out(in.size(), '\0');
		size_t out_len = 0, needed = 0;
		auto res = rspamd_normalise_unicode_to(in.data(), in.size(), out.data(), out.size(),
											   &out_len, &needed);
		CHECK((res & RSPAMD_UNICODE_NORM_UNNORMAL) != 0);
		CHECK((res & RSPAMD_UNICODE_NORM_ERROR) == 0);
		CHECK(needed == expected.size());
		CHECK(out_len <= out.size());

		/* The whole result fits a buffer of that size */
		out.assign(needed, '\0');
		res = rspamd_normalise_unicode_to(in.data(), in.size(), out.data(), out.size(),
										  &out_len, &needed);
		CHECK(out_len == expected.size());
		CHECK(out == expected);

		/* Nothing is written without a buffer, the size is still known */
		res = rspamd_normalise_unicode_to(in.data(), in.size(), nullptr, 0, &out_len, &needed);
		CHECK(out_len == 0);
		CHECK(needed == expected.size());

		/* The shrinking cases are the same as in place */
		std::string zw = "a\xE2\x80\x8B"
						 "b";
		out.assign(zw.size(), '\0');
		res = rspamd_normalise_unicode_to(zw.data(), zw.size(), out.data(), out.size(),
										  &out_len, &needed);
		CHECK((res & RSPAMD_UNICODE_NORM_ZERO_SPACES) != 0);
		CHECK(std::string(out.data(), out_len) == "ab");
		CHECK(needed == 2);

		/* ASCII is copied as far as it fits, NUL is a character like the others */
		using namespace std::literals;
		const auto ascii = "ab\0cd"sv;

		for (size_t cap = 0; cap <= ascii.size() + 1; cap++) {
			const auto expected_len = std::min(cap, ascii.size());

			out.assign(ascii.size() + 1, 'x');
			res = rspamd_normalise_unicode_to(ascii.data(), ascii.size(), cap > 0 ? out.data() : nullptr, cap,
											  &out_len, &needed);
			CHECK(res == RSPAMD_UNICODE_NORM_NORMAL);
			CHECK(out_len == expected_len);
			CHECK(needed == ascii.size());
			CHECK(std::string_view{out}.substr(0, expected_len) == ascii.substr(0, expected_len));
			CHECK(out[expected_len] == 'x');
		}
	}

	TEST_CASE("utf8 normalise rows of combining marks")
	{
		auto repeat = [](std::string_view what, int times) {
			std::string res;

			for (auto i = 0; i < times; i++) {
				res += what;
			}

			return res;
		};
		auto normalise = [](std::string in) {
			auto len = in.size();
			auto res = rspamd_normalise_unicode_inplace(in.data(), &len);
			in.resize(len);

			return std::make_pair(in, static_cast<int>(res));
		};

		/* U+0345 goes after U+0316 in the normal form */
		const auto sorted = repeat("\xCC\x96", 15) + repeat("\xCD\x85", 15);
		const auto unsorted = repeat("\xCD\x85", 15) + repeat("\xCC\x96", 15);

		/* 30 marks in a row are sorted */
		auto [text, res] = normalise("a" + unsorted + "b");
		CHECK(text == "a" + sorted + "b");
		CHECK(res == RSPAMD_UNICODE_NORM_UNNORMAL);

		/* As are two rows of 30 marks */
		std::tie(text, res) = normalise("a" + unsorted + "b" + unsorted);
		CHECK(text == "a" + sorted + "b" + sorted);
		CHECK(res == RSPAMD_UNICODE_NORM_UNNORMAL);

		/* 31 marks are kept, the text around them is normalised (U+FB01 is fi) */
		std::tie(text, res) = normalise("\uFB01" + unsorted + "\xCC\x96" + "\uFB01\u200Bsh");
		CHECK(text == "fi" + unsorted + "\xCC\x96" + "fish");
		CHECK(res == (RSPAMD_UNICODE_NORM_UNNORMAL | RSPAMD_UNICODE_NORM_LONG_MARKS | RSPAMD_UNICODE_NORM_ZERO_SPACES));

		/* The halfwidth voiced marks U+FF9E and U+FF9F are the marks U+3099 and U+309A in NFKC */
		std::tie(text, res) = normalise("a" + repeat("\xCD\x85\uFF9E\uFF9F", 10) + "b");
		CHECK(text == "a" + repeat("\u3099\u309A", 10) + repeat("\xCD\x85", 10) + "b");
		CHECK(res == RSPAMD_UNICODE_NORM_UNNORMAL);

		for (const auto *what: {"\xCD\x85\uFF9E", "\xCD\x85\uFF9F"}) {
			const auto row = repeat(what, 16);

			std::tie(text, res) = normalise("\uFB01" + row + "\uFB01");
			CHECK(text == "fi" + row + "fi");
			CHECK(res == (RSPAMD_UNICODE_NORM_UNNORMAL | RSPAMD_UNICODE_NORM_LONG_MARKS));
		}

		/* Long and short rows in one text, marks at both its ends */
		std::tie(text, res) = normalise(unsorted + unsorted + "a" + unsorted + "\uFB01" + unsorted + unsorted);
		CHECK(text == unsorted + unsorted + "a" + sorted + "fi" + unsorted + unsorted);
		CHECK(res == (RSPAMD_UNICODE_NORM_UNNORMAL | RSPAMD_UNICODE_NORM_LONG_MARKS));
	}

	TEST_CASE("utf8 trim")
	{
		std::pair<const char *, const char *> cases[] = {
			{" \u200B"
			 "abc ",
			 "abc"},
			{"   ", ""},
			{"   a", "a"},
			{"a   ", "a"},
			{"a a", "a a"},
			{"abc", "abc"},
			{"a ", "a"},
			{"   abc      ", "abc"},
			{" abc ", "abc"},
			{" \xE2\x80\x8B"
			 "a\xE2\x80\x8B"
			 "bc ",
			 "a\xE2\x80\x8B"
			 "bc"},
			{" \xE2\x80\x8B"
			 "abc\xE2\x80\x8B ",
			 "abc"},
			{" \xE2\x80\x8B"
			 "abc \xE2\x80\x8B  ",
			 "abc"},
		};

		for (const auto &c: cases) {
			std::string cpy{c.first};
			auto ns = cpy.size();
			auto *nstart = rspamd_string_unicode_trim_inplace(cpy.data(), &ns);
			std::string res{nstart, ns};
			CHECK(res == std::string{c.second});
		}
	}


	TEST_CASE("utf8 strcmp")
	{
		std::tuple<const char *, const char *, int, int> cases[] = {
			{"abc", "abc", -1, 0},
			{"", "", -1, 0},
			{"aBc", "AbC", -1, 0},
			{"abc", "ab", 2, 0},
			{"теСт", "ТесТ", -1, 0},
			{"теСт", "Тезт", 4, 0},
			{"теСт", "Тезт", -1, 1},
			{"abc", "ABD", -1, -1},
			{"\0a\0", "\0a\1", 2, 0},
			{"\0a\0", "\0b\1", 3, -1},
		};

		for (const auto &c: cases) {
			auto [s1, s2, n, expected] = c;
			if (n == -1) {
				n = MIN(strlen(s1), strlen(s2));
			}
			SUBCASE((std::string("test case: ") + s1 + " <=> " + s2).c_str())
			{
				auto ret = rspamd_utf8_strcmp(s1, s2, n);
				CHECK(ret == expected);
			}
		}
	}

	TEST_CASE("transliterate")
	{
		using namespace std::literals;
		std::tuple<std::string_view, const char *> cases[] = {
			{"abc"sv, "abc"},
			{""sv, ""},
			{"тест"sv, "test"},
			// Diacritic to ascii
			{"Ύ"sv, "y"},
			// Chinese to pinyin
			{"你好"sv, "ni hao"},
			// Japanese to romaji
			{"こんにちは"sv, "konnichiha"},
			// Devanagari to latin
			{"नमस्ते"sv, "namaste"},
			// Arabic to latin
			{"مرحبا"sv, "mrhba"},
			// Remove of punctuation
			{"a.b.c"sv, "abc"},
			// Lowercase
			{"ABC"sv, "abc"},
			// Remove zero-width spaces
			{"\xE2\x80\x8B"
			 "abc\xE2\x80\x8B"
			 "def"sv,
			 "abcdef"},
		};

		for (const auto &c: cases) {
			auto [s1, s2] = c;
			SUBCASE((std::string("test case: ") + std::string(s1) + " => " + s2).c_str())
			{
				gsize tlen;
				auto *ret = rspamd_utf8_transliterate(s1.data(), s1.length(), &tlen);
				CHECK(tlen == strlen(s2));
				CHECK(strcmp(s2, ret) == 0);
			}
		}
	}

	TEST_CASE("unicode spoof checks and skeletons")
	{
		auto *checker = rspamd_unicode_spoof_checker_create();
		REQUIRE(checker != nullptr);

		const auto mixed = std::string_view{"аpple"};
		CHECK((rspamd_unicode_spoof_check(checker, mixed.data(), mixed.size()) &
			   RSPAMD_UNICODE_SPOOF_RESTRICTION) != 0);

		const auto mixed_numbers = std::string_view{"1١"};
		CHECK((rspamd_unicode_spoof_check(checker, mixed_numbers.data(),
										  mixed_numbers.size()) &
			   RSPAMD_UNICODE_SPOOF_MIXED_NUMBERS) != 0);

		const auto japanese = std::string_view{"日本語"};
		CHECK(rspamd_unicode_spoof_check(checker, japanese.data(), japanese.size()) ==
			  RSPAMD_UNICODE_SPOOF_NONE);

		const auto invisible = std::string_view{"ä̈"};
		CHECK((rspamd_unicode_spoof_check(checker, invisible.data(), invisible.size()) &
			   RSPAMD_UNICODE_SPOOF_INVISIBLE) != 0);

		const auto homograph = std::string_view{"раура"};
		std::array<char, 32> skeleton;
		const auto skeleton_len = rspamd_unicode_spoof_skeleton(
			checker, homograph.data(), homograph.size(), skeleton.data(), skeleton.size());
		REQUIRE(skeleton_len > 0);
		CHECK(std::string_view{skeleton.data(), static_cast<std::size_t>(skeleton_len)} ==
			  "paypa");

		rspamd_unicode_spoof_checker_destroy(checker);
	}
}
