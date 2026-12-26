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

#ifndef RSPAMD_RSPAMD_CXX_UNIT_ARCHIVES_HXX
#define RSPAMD_RSPAMD_CXX_UNIT_ARCHIVES_HXX

#define DOCTEST_CONFIG_IMPLEMENTATION_IN_DLL
#include "doctest/doctest.h"

#include "config.h"
#include "libmime/archive_7z.hxx"
#include "libmime/archive_gzip.hxx"
#include "libmime/archives.h"
#include "libmime/content_type.h"
#include "libmime/message.h"
#include "libserver/task.h"

#include <string>
#include <string_view>
#include <tuple>
#include <vector>

TEST_SUITE("archives")
{
	using namespace std::string_literals;
	using namespace std::string_view_literals;
	using rspamd::mime::parse_7z;

	static constexpr rspamd::mime::archive_7z_limits no_limit{SIZE_MAX, SIZE_MAX};

	static constexpr auto max_files(std::size_t files) -> rspamd::mime::archive_7z_limits
	{
		return {files, SIZE_MAX};
	}

	static constexpr auto max_bytes(std::size_t bytes) -> rspamd::mime::archive_7z_limits
	{
		return {SIZE_MAX, bytes};
	}

	/* A 7z number with `more` bytes after the first one */
	static auto number(std::uint64_t n, unsigned int more) -> std::string
	{
		std::string res;
		const auto high = more < 7 ? n >> (8 * more) : 0;

		res.push_back(static_cast<char>((0xFF00U >> more) | high));
		for (auto i = 0U; i < more; i++) {
			res.push_back(static_cast<char>(n >> (8 * i)));
		}

		return res;
	}

	static auto le64(std::uint64_t n) -> std::string
	{
		return number(n, 8).substr(1);
	}

	static auto file_7z(std::string_view header, std::string_view packed = {}) -> std::string
	{
		return "7z\xBC\xAF\x27\x1C\0\4"s + "\0\0\0\0"s + le64(packed.size()) + le64(header.size()) +
			   "\0\0\0\0"s + std::string{packed} + std::string{header};
	}

	/* CRC-32 as it is written in an archive */
	static auto checksum(std::string_view data) -> std::string
	{
		auto crc = UINT32_MAX;

		for (const auto c: data) {
			crc ^= static_cast<unsigned char>(c);

			for (auto bit = 0; bit < 8; bit++) {
				crc = (crc >> 1) ^ (0xEDB88320U & -(crc & 1U));
			}
		}

		return le64(~crc).substr(0, 4);
	}

	/* With the right checksum of the place, the size and the checksum of the header */
	static auto with_checksum(std::string archive) -> std::string
	{
		return archive.replace(8, 4, checksum(std::string_view{archive}.substr(12, 20)));
	}

	static auto wide(std::string_view name) -> std::string
	{
		std::string res;

		for (const auto c: name) {
			res += {c, '\0'};
		}

		return res;
	}

	/* The property of names, each of them in UTF-16LE with no terminator */
	static auto raw_names(const std::vector<std::string> &names) -> std::string
	{
		auto body = "\0"s;

		for (const auto &name: names) {
			body += name + "\0\0"s;
		}

		return "\x11"s + number(body.size(), 1) + body;
	}

	static auto files_info(const std::vector<std::string> &names) -> std::string
	{
		std::vector<std::string> wide_names;

		for (const auto &name: names) {
			wide_names.push_back(wide(name));
		}

		return "\x05"s + static_cast<char>(names.size()) + raw_names(wide_names) + "\0"s;
	}

	/* A plain header with information on streams before that on files */
	static auto with_streams(std::string_view streams, const std::vector<std::string> &names = {"evil.exe"}) -> std::string
	{
		return file_7z("\x01\x04"s + std::string{streams} + "\0"s + files_info(names) + "\0"s);
	}

	static auto joined(const rspamd::mime::archive_7z &res) -> std::string
	{
		std::string names;

		for (const auto &file: res.files) {
			names += (names.empty() ? "" : "|") + file.name;
		}

		return names;
	}

	static auto from_base64(const char *in) -> std::string
	{
		gsize len;
		auto *decoded = g_base64_decode(in, &len);
		std::string res{reinterpret_cast<const char *>(decoded), len};
		g_free(decoded);

		return res;
	}

	/* One folder of one coder that copies */
	static const auto copy_folder = "\x01\x01\x00"s;
	static const auto crc = "\xDE\xAD\xBE\xEF"s;
	/* BCJ2 as 7-Zip packs programs: 7 streams in, 4 out, 3 pairs of them, 4 packed */
	static const auto bcj2_folder = "\x04"
									"\x14\x03\x03\x01\x1B\x04\x01"
									"\x23\x03\x01\x01\x05\x5D\0\0\1\0"
									"\x23\x03\x01\x01\x05\x5D\0\0\1\0"
									"\x23\x03\x01\x01\x05\x5D\0\0\1\0"
									"\0\1\1\2\2\3\6\5\4\3"s;

	TEST_CASE("7z: numbers of all lengths")
	{
		const auto body = "\0"s + wide("a.txt") + "\0\0"s + wide("evil.exe") + "\0\0"s;

		for (auto more = 0U; more <= 8; more++) {
			CAPTURE(more);
			const auto header = "\x01\x05"s + number(2, more) + "\x11"s + number(body.size(), more) + body + "\0\0"s;
			auto res = parse_7z(file_7z(header), no_limit);

			CHECK(joined(res) == "a.txt|evil.exe");
			CHECK_FALSE(res.unreadable);
			CHECK(res.error.empty());
		}
	}

	TEST_CASE("7z: the high bits of a number are in its first byte")
	{
		/* Properties with a size of over 256, 16384 and 2^21 bytes */
		for (const auto &[size, more]: std::vector<std::pair<std::size_t, unsigned int>>{
				 {300, 1},
				 {0x3FFF, 1},
				 {20000, 2},
				 {0x1FFFFF, 2},
				 {0x200001, 3}}) {
			const auto header = "\x01\x05\x01\x19"s + number(size, more) + std::string(size, '\x11') +
								raw_names({wide("evil.exe")}) + "\0\0"s;

			CHECK(joined(parse_7z(file_7z(header), no_limit)) == "evil.exe");
		}

		/* The highest bit alone makes a size that is more than all the data */
		for (auto more = 0U; more < 7; more++) {
			CAPTURE(more);
			const auto header = "\x01\x05\x01\x19"s + number(std::uint64_t{1} << (7 * more + 6), more) +
								raw_names({wide("evil.exe")}) + "\0\0"s;

			CHECK(parse_7z(file_7z(header), no_limit).unreadable);
		}
	}

	TEST_CASE("7z: ids are numbers too")
	{
		const auto names = raw_names({wide("evil.exe")}).substr(1);

		for (auto more = 0U; more <= 8; more++) {
			CAPTURE(more);
			const auto id = [more](std::uint64_t n) { return number(n, more); };
			const auto lists = id(6) + "\0\1"s + id(9) + "\1"s + id(10) + "\1"s + crc + id(0) +
							   id(7) + id(11) + "\1\0"s + copy_folder + id(12) + "\1"s + id(10) + "\1"s + crc + id(0) +
							   id(8) + id(13) + "\2"s + id(9) + "\1"s + id(10) + "\1"s + crc + crc + id(0);
			const auto res = parse_7z(file_7z(id(1) + id(2) + id(0x30) + "\1x"s + id(0) +
											  id(3) + lists + id(0) + id(4) + lists + id(0) +
											  id(5) + "\1"s + id(0x19) + "\1\0"s + id(0x11) + names + id(0) + id(0)),
									  no_limit);

			CHECK(joined(res) == "evil.exe");
			CHECK_FALSE(res.unreadable);

			/* 7-Zip shows the last list of names */
			CHECK(joined(parse_7z(file_7z("\x01\x05\1"s + raw_names({wide("a")}) + id(0x11) + names + "\0\0"s), no_limit)) == "a|evil.exe");
			/* A packed header, which is not one here */
			CHECK_FALSE(parse_7z(file_7z(id(0x17) + "\6\0\0"s), no_limit).error.empty());
		}

		/* Not cut to a byte or to 32 bits */
		for (const auto n: {std::uint64_t{0x111}, (std::uint64_t{1} << 32) + 0x11, (std::uint64_t{1} << 63) + 0x11}) {
			CHECK(joined(parse_7z(file_7z("\x01\x05\1"s + raw_names({wide("a")}) + number(n, 8) + names + "\0\0"s), no_limit)) == "a");
		}
	}

	TEST_CASE("7z: a number that is cut")
	{
		/* It is not one that has all of its bytes: 0x17 is the mark of a packed header */
		for (auto more = 1U; more <= 8; more++) {
			CAPTURE(more);

			for (auto len = 1U; len <= more; len++) {
				const auto res = parse_7z(file_7z("\1"s + number(0x17, more).substr(0, len)), no_limit);

				CHECK(res.unreadable);
				CHECK(res.error.empty());
			}
		}
	}

	TEST_CASE("7z: long numbers in the lists that are skipped")
	{
		for (auto more = 0U; more <= 8; more++) {
			CAPTURE(more);
			/* No byte of it is zero, which would end a list */
			const auto num = number(more == 0 ? 0x2C : 0x2C2C2C2C2C2C2C2CULL >> (64 - 8 * more), more);
			const auto pair = num + num;
			const auto folders = "\x07\x0B\1\0"s + copy_folder + "\x0C"s + num;

			for (const auto &streams: {
					 "\x06"s + num + "\2\x09"s + pair + "\0"s,
					 folders + "\0"s,
					 folders + "\0\x08\x0D\3\x09"s + pair + "\0"s,
					 /* Two coders, 3 streams in and 2 out: a pair of them, then two packed */
					 "\x07\x0B\1\0\2\x11\x21\2\1\1\x21"s + pair + pair + "\x0C"s + pair + "\0"s,
				 }) {
				const auto res = parse_7z(with_streams(streams), no_limit);

				CHECK(joined(res) == "evil.exe");
				CHECK_FALSE(res.unreadable);
			}
		}
	}

	TEST_CASE("7z: an archive cut at any place gives the names before it")
	{
		const auto packed = "hello!"s;
		const auto header = "\x01"
							"\x02\x05\x03xyz\0"
							"\x04"
							"\x06\0\x05\x09\1\1\1\1\1\x0A\x00\x88"s +
							crc + crc + "\0"s +
							"\x07\x0B\2\0"s + bcj2_folder + copy_folder +
							"\x0C\x09\x09\x09\x09\x09\x0A\x01"s + crc + crc + "\0"s +
							"\x08\x0D\3\1\x09\1\1\x0A\1"s + crc + crc + crc + "\0\0"s +
							files_info({"a.txt", "b/c", "third", "evil.exe"}) + "\0"s;
		const auto archive = file_7z(header, packed);
		const auto all = "a.txt|b/c|third|evil.exe"s;

		REQUIRE(joined(parse_7z(archive, no_limit)) == all);

		std::size_t most_files = 0;

		for (std::size_t len = 0; len < archive.size(); len++) {
			CAPTURE(len);
			const auto res = parse_7z(std::string_view{archive}.substr(0, len), no_limit);
			const auto names = joined(res);

			CHECK(all.compare(0, names.size(), names) == 0);
			CHECK(res.files.size() >= most_files);
			CHECK(res.unreadable == res.files.empty());
			CHECK_FALSE(res.encrypted);
			most_files = res.files.size();
		}

		CHECK(most_files == 4);
	}

	TEST_CASE("7z: numbers of streams that no data can have")
	{
		for (const auto n: {std::uint64_t{1} << 30, std::uint64_t{1} << 32, (std::uint64_t{1} << 32) + 1, std::uint64_t{1} << 40,
							std::uint64_t{INT64_MAX}, std::uint64_t{1} << 63, UINT64_MAX}) {
			CAPTURE(n);
			const auto num = number(n, 8);
			const auto folders = "\x07\x0B\1\0"s + copy_folder + "\x0C\1\0"s;

			for (const auto &streams: {
					 "\x06\0"s + num + "\x09\1\0"s,
					 "\x07\x0B"s + num + "\0"s + copy_folder,
					 /* One coder with that many streams in, out and both */
					 "\x07\x0B\1\0\1\x11\0"s + num + "\1\x0C\1\0"s,
					 "\x07\x0B\1\0\1\x11\0\1"s + num + "\x0C\1\0"s,
					 "\x07\x0B\1\0\2\x11\0"s + num + num + "\x11\0"s + num + num + "\x0C\0"s,
					 /* Coders and their properties */
					 "\x07\x0B\1\0"s + num + "\1\0\x0C\1\0"s,
					 "\x07\x0B\1\0\1\x21\0"s + num + "\x0C\1\0"s,
					 folders + "\x08\x0D"s + num + "\x09\1\0"s,
					 folders + "\x08\x0D"s + num + "\x0A\1"s + crc + "\0"s,
					 folders + "\x08\x0D"s + num + "\x0A\1\0"s,
					 folders + "\x08\x0D"s + num + "\x0A\0\x80"s + crc + "\0"s,
				 }) {
				const auto res = parse_7z(with_streams(streams), no_limit);

				CHECK(joined(res).empty());
				CHECK(res.unreadable);
			}

			/* More files than there are names, and names that are longer than the data */
			const auto res = parse_7z(file_7z("\x01\x05"s + num + raw_names({wide("a")}) + "\0\0"s), no_limit);
			CHECK(joined(res) == "a");
			CHECK(res.unreadable);
			CHECK(parse_7z(file_7z("\x01\x05\1\x11"s + num + "\0a\0\0\0\0\0"s), no_limit).files.empty());
		}

		/* A bitmap of digests for all of these streams is not gone through if it is not there */
		std::string folders, counts;

		for (auto i = 0; i < 1000; i++) {
			folders += copy_folder;
			counts += number(UINT32_MAX, 4);
		}

		const auto num = number(1000, 2);
		CHECK(parse_7z(with_streams("\x07\x0B"s + num + "\0"s + folders + "\x0C"s + std::string(1000, '\1') + "\0\x08\x0D"s + counts + "\x0A\0\0"s), no_limit).unreadable);
	}

	TEST_CASE("7z: the data limits how many folders and digests are read")
	{
		for (const auto n: {8U, 8193U, 100000U}) {
			CAPTURE(n);
			const auto num = number(n, 3);
			/* Folders of no coders, which have no sizes */
			const auto folders = "\x07\x0B"s + num + "\0"s + std::string(n, '\0');
			/* A bitmap of digests, none of which is there */
			const auto bitmap = "\x0A\0"s + std::string((n + 7) / 8, '\0');
			const auto pack = "\x06\0"s + num + "\x09"s + std::string(n, '\1');

			for (const auto &streams: {folders + "\0"s, folders + "\x0C"s + bitmap + "\0"s, pack + bitmap + "\0"s}) {
				const auto res = parse_7z(with_streams(streams), no_limit);

				CHECK(joined(res) == "evil.exe");
				CHECK_FALSE(res.unreadable);
			}

			/* A byte less than there has to be */
			CHECK(parse_7z(file_7z("\x01\x04"s + folders.substr(0, folders.size() - 1)), no_limit).unreadable);
			CHECK(parse_7z(file_7z("\x01\x04"s + pack + bitmap.substr(0, bitmap.size() - 1)), no_limit).unreadable);
		}
	}

	TEST_CASE("7z: what 7-Zip skips in the streams is skipped")
	{
		/* Read as anything but the data of a property, it ends the streams and lists a.txt */
		const auto decoy = "\0\0"s + files_info({"a.txt"}) + "\0"s;
		const auto pack = "\x06\0\1"s, pack_size = pack + "\x09\1"s;
		const auto folders = "\x07\x0B\1\0"s + copy_folder, unpack = folders + "\x0C\1"s;
		const auto substreams = unpack + "\0\x08"s, two_streams = substreams + "\x0D\2"s;

		struct {
			std::string before;
			/* A list that is known has its own place, and is read there once */
			std::vector<unsigned int> ids;
			std::string after;
		} cases[] = {
			{pack, {0x0A, 0x0B, 0x0C, 0x0D}, "\x09\1\0"s},
			{pack_size, {0x09, 0x0B, 0x0C, 0x0D}, "\x0A\1"s + crc + "\0"s},
			{pack_size + "\x0A\1"s + crc, {0x09, 0x0B}, "\x0A\1"s + crc + "\0"s},
			{"\x07"s, {0x09, 0x0A, 0x0C, 0x0D}, "\x0B\1\0"s + copy_folder + "\x0C\1\0"s},
			{folders, {0x09, 0x0A, 0x0B, 0x0D}, "\x0C\1\0"s},
			{unpack, {0x09, 0x0B, 0x0C, 0x0D}, "\x0A\1"s + crc + "\0"s},
			{unpack + "\x0A\1"s + crc, {0x0B, 0x0C}, "\0"s},
			{substreams, {0x0B, 0x0C, 0x0E}, "\x0D\2\x09\1\0"s},
			{two_streams, {0x0B, 0x0C, 0x0E}, "\x09\1\0"s},
			{two_streams + "\x09\1"s, {0x09, 0x0B, 0x0C, 0x0D}, "\x0A\1"s + crc + crc + "\0"s},
			{two_streams + "\x0A\1"s + crc + crc, {0x09, 0x0B, 0x0D}, "\0"s},
			{substreams + "\x0A\1"s + crc, {0x09, 0x0B, 0x0D}, "\0"s},
		};

		for (const auto &c: cases) {
			auto ids = c.ids;
			ids.insert(ids.end(), {1, 5, 0x30, 0x111});

			for (const auto id: ids) {
				CAPTURE(c.before);
				CAPTURE(id);
				const auto res = parse_7z(with_streams(c.before + number(id, id > 0xFF ? 1 : 0) + number(decoy.size(), 0) + decoy + c.after), no_limit);

				CHECK(joined(res) == "evil.exe");
				CHECK_FALSE(res.unreadable);
				/* It is longer than the data */
				CHECK(parse_7z(with_streams(c.before + number(id, id > 0xFF ? 1 : 0) + "\x7F"s), no_limit).unreadable);
			}
		}
	}

	TEST_CASE("7z: digests of some items only")
	{
		/* Ten packed streams, the bitmap takes two bytes */
		CHECK(joined(parse_7z(with_streams("\x06\0\x0A\x09"s + std::string(10, '\1') + "\x0A\0\x81\x40"s + crc + crc + crc + "\0"s), no_limit)) == "evil.exe");

		struct {
			char bitmap;
			std::string nstreams;
			int ndigests;
		} cases[] = {
			/* The digest of a single stream of a folder is that of the folder */
			{'\x80', "\1\3", 3},
			{'\x40', "\1\3", 4},
			{'\x80', "\3\1", 4},
			{'\x40', "\3\1", 3},
			{'\xC0', "\1\1", 0},
			{'\x00', "\1\1", 2},
			{'\xC0', "\2\2", 4},
			{'\x00', "\0\1"s, 1},
		};

		for (const auto &c: cases) {
			CAPTURE(c.nstreams);
			auto streams = "\x07\x0B\2\0"s + copy_folder + copy_folder + "\x0C\x09\x09\x0A\0"s + c.bitmap;
			auto nsizes = 0;

			for (auto bits = static_cast<unsigned char>(c.bitmap); bits != 0; bits <<= 1) {
				streams += (bits & 0x80) ? crc : ""s;
			}

			streams += "\0\x08\x0D"s + c.nstreams + "\x09"s;

			for (const auto n: c.nstreams) {
				nsizes += n > 1 ? n - 1 : 0;
			}

			streams += std::string(nsizes, '\1') + "\x0A\1"s;

			for (auto i = 0; i < c.ndigests; i++) {
				streams += crc;
			}

			const auto res = parse_7z(with_streams(streams + "\0"s), no_limit);
			CHECK(joined(res) == "evil.exe");
			CHECK_FALSE(res.unreadable);
		}
	}

	TEST_CASE("7z: a folder of several packed streams")
	{
		const auto sizes = "\x0C\x09\x09\x09\x09"s;
		const auto info = "\x07\x0B\1\0"s + bcj2_folder + sizes;

		/* One digest for the folder, or one for its only file */
		CHECK(joined(parse_7z(with_streams(info + "\x0A\1"s + crc + "\0\x08\0"s), no_limit)) == "evil.exe");
		CHECK(joined(parse_7z(with_streams(info + "\0\x08\x0A\1"s + crc + "\0"s), no_limit)) == "evil.exe");
	}

	TEST_CASE("7z: encryption")
	{
		const auto aes_folder = "\1\x24\6\xF1\7\1\2\0\0"s;
		auto res = parse_7z(with_streams("\x07\x0B\1\0"s + aes_folder + "\x0C\1\0"s), no_limit);

		CHECK(res.encrypted);
		CHECK_FALSE(res.unreadable);
		CHECK(joined(res) == "evil.exe");

		/* ZipCrypto and AES of rar 3 are encryption too, and codecs with close numbers are not */
		struct {
			std::string codec;
			bool encrypted;
		} cases[] = {
			{"\4\6\xF1\1\1"s, true},
			{"\4\6\xF1\3\3"s, true},
			{"\4\6\xF1\1\2"s, false},
			{"\4\6\xF1\3\1"s, false},
			{"\3\6\xF1\7"s, false},
			/* The longest number of a codec */
			{"\x0F"s + std::string(15, '\x21'), false},
		};

		for (const auto &c: cases) {
			CAPTURE(c.codec);
			res = parse_7z(with_streams("\x07\x0B\1\0\1"s + c.codec + "\x0C\1\0"s), no_limit);
			CHECK(res.encrypted == c.encrypted);
			CHECK(joined(res) == "evil.exe");
		}

		/* It is told also when the data ends right after the coder */
		res = parse_7z(file_7z("\x01\x04\x07\x0B\1\0"s + aes_folder), no_limit);
		CHECK(res.encrypted);
		CHECK_FALSE(res.unreadable);
		CHECK(res.files.empty());

		/* A packed header that is encrypted with the names in it */
		res = parse_7z(from_base64("N3q8ryccAARBckVIQAAAAAAAAAAzAAAAAAAAAL8NJ9AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
								   "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAFwYAAQlAAAcLAQACJAbxBwEK"
								   "UwcAAAAAAAAAACMDAQEFXQAAAQABAAxAQAoBNmONdQAA"),
					   no_limit);
		CHECK(res.encrypted);
		CHECK_FALSE(res.unreadable);
		CHECK(res.files.empty());
		/* Nobody tries to unpack it */
		CHECK(res.error.empty());
	}

	/* The information on a header of that many bytes, packed after the first byte of the data */
	static auto packed_info(std::size_t packed_size, std::size_t size, const std::string &folder = copy_folder) -> std::string
	{
		return "\x06\1\1\x09"s + number(packed_size, 3) + "\0\x07\x0B\1\0"s + folder + "\x0C"s + number(size, 3) + "\0\0"s;
	}

	static auto packed_7z(const std::string &header) -> std::string
	{
		return file_7z("\x17"s + packed_info(header.size(), header.size()), "x"s + header);
	}

	TEST_CASE("7z: packed headers")
	{
		/* The files are U+20AC U+D83D "A.txt", which is not valid, and a.txt */
		const auto archive = from_base64("N3q8ryccAASx8LXHVwAAAAAAAAASAAAAAAAAAACkRhloZWxsbyEKeAoBBAYAAgkHAgAHCwIA"
										 "AQEAAQEADAcCAAgKAQLh/38fCOpGAAAFAhkFAAAAAAARHQCsID3YQQAuAHQAeAB0AAAAYQAu"
										 "AHQAeAB0AAAAAAAXBgkBCU4ABwsBAAEBAAxOAAA=");
		auto res = parse_7z(archive, no_limit);

		CHECK(joined(res) == "\xE2\x82\xAC\xEF\xBF\xBD\x41.txt|a.txt");
		CHECK(res.obfuscated);
		CHECK_FALSE(res.unreadable);
		CHECK_FALSE(res.truncated);

		res = parse_7z(archive, max_files(1));
		CHECK(res.files.size() == 1);
		CHECK(res.truncated);

		/* The files are "a" U+200B ".txt" and ok.txt: the first name hides a character */
		res = parse_7z(from_base64("N3q8ryccAARJ5Ld1QgAAAAAAAAAYAAAAAAAAAI9MjfVoZWxsbyEBBAYAAQkGAAcLAQABAQAMBgAIDQIJ"
								   "AQAABQIRHQBhAAsgLgB0AHgAdAAAAG8AawAuAHQAeAB0AAAAAAAXBgYBCTwABwsBAAEBAAw8CgFzY01S"
								   "AAA="),
					   no_limit);
		REQUIRE(joined(res) == "a\xE2\x80\x8B.txt|ok.txt");
		CHECK(res.obfuscated);
		CHECK(res.files[0].obfuscated);
		CHECK_FALSE(res.files[1].obfuscated);

		/* After a plain header it does not drop the names of that one */
		res = parse_7z(file_7z("\x01"s + files_info({"evil.exe"}) + "\x17"s), no_limit);
		CHECK(joined(res) == "evil.exe");
		CHECK_FALSE(res.unreadable);

		/* Neither it adds its own ones to them */
		const auto header = "\1"s + files_info({"a.txt"}) + "\0"s;
		res = parse_7z(file_7z("\x01"s + files_info({"evil.exe"}) + "\x17"s + packed_info(header.size(), header.size()), "x"s + header), no_limit);
		CHECK(joined(res) == "evil.exe");
		CHECK(res.error.empty());
	}

	TEST_CASE("7z: how a header is packed")
	{
		const auto header = "\1"s + files_info({"evil.exe"}) + "\0"s;
		const auto size = number(header.size(), 0), data = "x"s + header;
		const auto pack = "\x06\1\1\x09"s + size + "\0"s, folder = "\x07\x0B\1\0"s + copy_folder;
		const auto unpack = folder + "\x0C"s + size;
		const auto digest = "\x0A\1"s + checksum(header), wrong = "\x0A\1"s + crc;

		for (const auto &info: {
				 pack + unpack + "\0\0"s,
				 pack + unpack + digest + "\0\0"s,
				 pack + unpack + "\x0A\0\x80"s + checksum(header) + "\0\0"s,
				 /* No digest, and a digest of something else */
				 pack + unpack + "\x0A\0\0\0\0"s,
				 pack + unpack + "\0\x08\x0A\1"s + crc + "\0\0"s,
				 "\x06\1\1\x09"s + size + wrong + "\0"s + unpack + digest + "\0\0"s,
				 /* Long numbers, an unknown list, one more list of sizes, one more stream */
				 number(6, 1) + number(1, 8) + number(1, 2) + number(9, 1) + number(header.size(), 7) + number(0, 3) +
					 number(7, 1) + number(11, 1) + number(1, 1) + "\0"s + copy_folder +
					 number(12, 1) + number(header.size(), 6) + "\0\0"s,
				 "\x06\1\1\x30\1\0\x09"s + size + "\x09\1\1\0"s + folder + "\x0B\1\0\x0C"s + size + "\x0C\1\0\0\0"s,
				 "\x06\1\2\x09"s + size + "\0\0"s + unpack + "\0\0"s,
				 /* The others are not used, whatever they are */
				 "\x06\1\3\x09"s + size + number(UINT64_MAX, 8) + number(2, 0) + "\0"s + unpack + "\0\0"s,
				 "\x06\1\x41\x09"s + size + std::string(64, '\1') + "\0"s + unpack + "\0\0"s,
				 /* The data ends after what is needed */
				 pack + unpack,
			 }) {
			const auto res = parse_7z(file_7z("\x17"s + info, data), no_limit);

			CHECK(joined(res) == "evil.exe");
			CHECK_FALSE(res.unreadable);
			CHECK(res.error.empty());
		}

		for (const auto &info: {
				 /* It is cut, it has a section that is not known, or no folder at all */
				 pack + folder + "\x0C"s,
				 pack + unpack + "\0\x30"s,
				 pack + "\0"s,
				 /* No folders and two of them */
				 pack + "\x07\x0B\0\0\x0C\0\0"s,
				 pack + "\x07\x0B\2\0"s + copy_folder + copy_folder + "\x0C"s + size + size + "\0\0"s,
				 /* A folder of no coders */
				 pack + "\x07\x0B\1\0\0\x0C\0\0"s,
				 /* More data than there is: the place, the size; no sizes, no streams */
				 "\x06"s + number(header.size() * 2 + 100, 2) + "\1\x09"s + size + "\0"s + unpack + "\0\0"s,
				 "\x06\1\1\x09"s + number(1000, 2) + "\0"s + unpack + "\0\0"s,
				 "\x06\1\1\0"s + unpack + "\0\0"s,
				 "\x06\1\0\x09\0"s + unpack + "\0\0"s,
				 unpack + "\0\0"s,
			 }) {
			const auto res = parse_7z(file_7z("\x17"s + info, data), no_limit);

			CHECK(res.files.empty());
			CHECK(res.unreadable);
			CHECK(res.error == "it is not one packed folder");
		}

		auto res = parse_7z(file_7z("\x17"s + pack + unpack + wrong + "\0\0"s, data), no_limit);
		CHECK(res.files.empty());
		CHECK(res.unreadable);
		CHECK(res.error == "wrong checksum");

		/* The stream may take all the data up to its end, where the header is, and not a byte more */
		const auto long_stream = [&](std::uint64_t len) {
			return "\x17\x06\1\1\x09"s + number(len, 3) + "\0"s + unpack + "\0\0"s;
		};
		const auto all = header.size() + long_stream(0).size();
		CHECK(joined(parse_7z(file_7z(long_stream(all), data), no_limit)) == "evil.exe");
		CHECK(parse_7z(file_7z(long_stream(all + 1), data), no_limit).error == "it is not one packed folder");

		/* All the data may be the header, and it may be what is not a header */
		CHECK(joined(parse_7z(file_7z("\x17\x06\0"s + (pack + unpack).substr(2), header), no_limit)) == "evil.exe");
		CHECK(parse_7z(packed_7z("\x30"s), no_limit).unreadable);
		CHECK(parse_7z(packed_7z("\x01\0"s), no_limit).unreadable);
		/* One that is packed again */
		CHECK(parse_7z(file_7z("\x17"s + pack + folder + "\x0C"s + size + "\0\0"s, data), no_limit).files.size() == 1);
		const auto again = "\x17"s + pack + unpack + "\0\0"s;
		const auto info = "\x17\x06"s + number(data.size(), 0) + "\1\x09"s + number(again.size(), 0) + "\0"s + folder + "\x0C"s + number(again.size(), 0) + "\0\0"s;
		CHECK(parse_7z(file_7z(info, data + again), no_limit).unreadable);
	}

	TEST_CASE("7z: a header that was packed is read as a plain one")
	{
		const auto streams = "\4\x06\0\1\x09\1\0\x07\x0B\1\0"s + copy_folder + "\x0C\1\0\x08\0\0"s;
		const auto list = [&](const std::string &files) {
			return parse_7z(packed_7z("\1"s + streams + "\x05"s + files + "\0\0"s), no_limit);
		};
		const auto a = raw_names({wide("a.txt")}), evil = raw_names({wide("evil.exe")});

		/* The decoy is in what 7-Zip skips */
		const auto decoy = "\0"s + streams + files_info({"a.txt"}) + "\0"s;
		CHECK(joined(parse_7z(packed_7z("\1\2\x30"s + number(decoy.size(), 1) + decoy + "\0"s + streams + files_info({"evil.exe"}) + "\0"s), no_limit)) == "evil.exe");
		CHECK(joined(list("\1\x80\x30"s + number(a.size(), 0) + a + evil)) == "evil.exe");
		CHECK(joined(list("\1"s + a + evil)) == "a.txt|evil.exe");
		CHECK(list("\1"s + a + "\x11\2\1\0"s).unreadable);

		/* 7-Zip shows some other name for an empty one */
		auto res = list("\3"s + raw_names({wide("a"), "", wide("b")}));
		CHECK(joined(res) == "a|b");
		CHECK(res.unreadable);

		/* The second file is a symlink, and libarchive unpacks all the data before that */
		res = parse_7z(from_base64("N3q8ryccAARW73KHUgAAAAAAAAASAAAAAAAAAJ2z5pR4eHh4eHh4eHh4AQQGAAEJCgAHCwEAAQEADGQACA0C"
								   "CRQAAAUCER0AZgAwAC4AdAB4AHQAAABmADEALgB0AHgAdAAAABUKAQAAgKSBAID/oQAAFwYKAQlIAAcLAQAB"
								   "AQAMSAAA"),
					   no_limit);
		CHECK(joined(res) == "f0.txt|f1.txt");
		CHECK_FALSE(res.unreadable);

		/* The files are encrypted, their names are not */
		res = parse_7z(packed_7z("\1\4\x07\x0B\1\0\1\x24\6\xF1\7\1\2\0\0\x0C\1\0\0"s + files_info({"evil.exe"}) + "\0"s), no_limit);
		CHECK(joined(res) == "evil.exe");
		CHECK(res.encrypted);
		CHECK_FALSE(res.unreadable);
	}

	TEST_CASE("7z: directories in a header that was packed")
	{
		const auto names = raw_names({wide("site.com"), wide("a"), wide("empty"), wide("b/"), wide("c")});

		struct {
			std::string before, after, names;
		} cases[] = {
			/* The items with no data, and which of those are files */
			{"\x0E\1\xB0\x0F\1\x40"s, "", "site.com/|a|empty|b/|c"},
			{"", "\x0E\1\xB0\x0F\1\x40"s, "site.com/|a|empty|b/|c"},
			{"\x0E\1\xB0"s, "", "site.com/|a|empty/|b/|c"},
			{"\x0E\1\x08"s, "", "site.com|a|empty|b/|c/"},
			/* The last list is what counts, and it starts a new one of files */
			{"\x0E\1\x08\x0F\1\x80"s, "\x0E\1\x40"s, "site.com|a/|empty|b/|c"},
			{"\x0E\1\xB0\x0F\1\0"s, "\x0F\1\x40"s, "site.com/|a|empty|b/|c"},
			/* Lists with fewer bits than items, or none; long ids */
			{"\x0E\0"s, "", "site.com|a|empty|b/|c"},
			{"\x0E\1\xB0\x0F\0"s, "", "site.com/|a|empty/|b/|c"},
			{"\x80\x0E\1\xB0\x80\x0F\1\x40"s, "", "site.com/|a|empty|b/|c"},
			/* One that is longer than the data */
			{"\x0E\1\xB0\x0F\1\x40"s, "\x0E\x7F\0"s, "site.com/|a|empty|b/|c"},
			{"", "\x15\0"s, "site.com|a|empty|b/|c"},
		};

		for (const auto &c: cases) {
			CAPTURE(c.before);
			CAPTURE(c.after);
			const auto header = "\1\x05\5"s + c.before + names + c.after + "\0\0"s;
			const auto res = parse_7z(packed_7z(header), no_limit);

			CHECK(joined(res) == c.names);
			CHECK_FALSE(res.unreadable);
			/* The names of a plain header are listed as they are */
			CHECK(joined(parse_7z(file_7z(header), no_limit)) == "site.com|a|empty|b/|c");
		}

		/* An empty name takes its place in the lists */
		CHECK(joined(parse_7z(packed_7z("\1\x05\3\x0E\1\xE0\x0F\1\x80"s + raw_names({"", wide("a"), wide("b")}) + "\0\0"s), no_limit)) == "a/|b/");
	}

	TEST_CASE("7z: the coders of a header")
	{
		const auto header = "\1\5\2"s + raw_names({wide("a.txt"), wide("evil.exe")}) + "\0\0"s;
		const auto len = header.size();
		const auto lzma_coder = "\1\x23\3\1\1\5\x5D\0\0\1\0"s, lzma2_coder = "\1\x21\x21\1\x08"s;
		/* A header of 80 bytes with these files that 7-Zip has packed: there is no mark of the end */
		const auto packed = from_base64("AACBMweuD87ysgwHyEN/QbH6/duItu9sks0KiHn5UnuRo0BqDOutpSCPXD6oOCRGnlQAlmx9gMDH"
										"UKRYB02MQ50SfY7gFCAAAA==");
		/* The one above, with a mark after it. LZMA2 always has one */
		const auto marked = from_base64("AACBepT+Wr8TUgoirbKeub5k4fGgbF6OBXM5ECHLvFMU1kOE//nFoAA="),
				   lzma2 = from_base64("4AAmACNdAACBepT+Wr8TUgoirbKeub5k4fGgbF6OBXM5ECHLvFMIW7gAAA==");
		const auto copied = "\1\0"s + static_cast<char>(len - 1) + header;

		struct {
			std::string data, coder;
			std::size_t size;
			std::string error;
		} cases[] = {
			{packed, lzma_coder, 80, ""},
			{marked, lzma_coder, len, ""},
			{lzma2, lzma2_coder, len, ""},
			{header, copy_folder, len, ""},
			{header, "\1\0"s, len, ""},
			/* A dictionary of 4 GB, and more than there may be */
			{lzma2, "\1\x21\x21\1\x28"s, len, ""},
			{lzma2, "\1\x21\x21\1\x29"s, len, "libarchive cannot unpack it"},
			{lzma2, "\1\x21\x21\1\xFF"s, len, "libarchive cannot unpack it"},
			/* A chunk that is not packed, and two of them */
			{copied + "\0"s, lzma2_coder, len, ""},
			{"\1\0\4"s + header.substr(0, 5) + "\2\0"s + static_cast<char>(len - 6) + header.substr(5) + "\0"s, lzma2_coder, len, ""},
			/* The mark of the end may be not there, and there may be more data than that of the header */
			{copied, lzma2_coder, len, ""},
			{copied + "\1\0\0x\0"s, lzma2_coder, len, ""},
			{from_base64("AACBepT+Wr8TUgoirbKeub5k4fGgbF6OBXM5ECHLvFMNpgy9iJU6mv//XHwAAA=="), lzma_coder, len, ""},
			{header + "more", copy_folder, len, ""},
			/* The data does not unpack to the size */
			{marked, lzma_coder, len + 1, "libarchive cannot unpack it"},
			{packed.substr(0, 40), lzma_coder, 80, "libarchive cannot unpack it"},
			{"\xFF"s + packed.substr(1), lzma_coder, 80, "libarchive cannot unpack it"},
			{packed, "\1\x23\3\1\1\5\xFF\0\0\1\0"s, 80, "libarchive cannot unpack it"},
			{lzma2, lzma2_coder, len + 1, "its data has another size"},
			{lzma2, lzma2_coder, len - 1, "its data has another size"},
			{lzma2.substr(0, lzma2.size() - 2), lzma2_coder, len, "its data has another size"},
			{lzma2.substr(0, 4), lzma2_coder, len, "its data has another size"},
			{"", lzma2_coder, len, "its data has another size"},
			{lzma2.substr(0, 10) + std::string(lzma2.size() - 10, '\xFF'), lzma2_coder, len, "libarchive cannot unpack it"},
			{header, copy_folder, len + 1, "its data has another size"},
			/* BZIP2, PPMd, LZMA with other properties */
			{packed, "\1\3\4\2\2"s, 80, "no known program packs it so"},
			{packed, "\1\x23\3\4\1\5\6\0\0\1\0"s, 80, "no known program packs it so"},
			{packed, "\1\x23\3\1\1\4\x5D\0\0\1"s, 80, "no known program packs it so"},
			/* One coder, whose number is longer than anyone writes it */
			{header, number(1, 4) + "\1\0"s, len, "no known program packs it so"},
		};

		for (const auto &c: cases) {
			CAPTURE(c.error);
			CAPTURE(c.size);
			CAPTURE(c.data.size());
			const auto res = parse_7z(file_7z("\x17"s + packed_info(c.data.size(), c.size, c.coder), "x"s + c.data), no_limit);

			CHECK(res.error == c.error);
			CHECK(joined(res) == (c.error.empty() ? "a.txt|evil.exe" : ""));
			CHECK(res.unreadable == !c.error.empty());
		}

		/* Two coders, and four that take four streams */
		for (const auto &[folder, sizes]: {
				 std::tuple{"\2"s + lzma_coder.substr(1) + "\x21\3\1\0\1\0"s, "\x50\x50"s},
				 std::tuple{bcj2_folder, "\x50\x50\x50\x50"s},
			 }) {
			const auto info = "\x17\x06\1\1\x09"s + number(packed.size(), 0) + "\0\x07\x0B\1\0"s + folder + "\x0C"s + sizes + "\0\0"s;
			CHECK(parse_7z(file_7z(info, "x"s + packed), no_limit).error == "no known program packs it so");
		}

		/* 50000 files named "a": it is unpacked to more than libarchive gives at once */
		const auto many = from_base64("AACBmhz+0Y0xeQ5dFD6Qt+dGsbMvYH1Uq5eIseX5Zl3tSDLxPHKaZX2ltCpiqt0jmVsQIKXPjClpcdJc"
									  "HY9EQU/ricikFAkSjC6H/toS25GDb9heUauwTeVrKJ/Fmv8Lf2BycvmGrN7/lnVmLEsrVK1NAcD9///RZgAA");
		CHECK(parse_7z(file_7z("\x17"s + packed_info(many.size(), 200014, lzma_coder), "x"s + many), no_limit).files.size() == 50000);
	}

	TEST_CASE("7z: the limit on bytes of headers")
	{
		const auto plain = "\1"s + files_info({"evil.exe"}) + "\0"s;
		const auto size = plain.size();

		/* A plain header takes what it is long */
		const auto right = with_checksum(file_7z(plain));
		auto res = parse_7z(right, max_bytes(size));
		CHECK(joined(res) == "evil.exe");
		CHECK(res.bytes == size);
		CHECK(res.bytes_refused == 0);

		res = parse_7z(right, max_bytes(size - 1));
		CHECK(res.files.empty());
		CHECK(res.unreadable);
		CHECK_FALSE(res.truncated);
		CHECK(res.error.empty());
		CHECK(res.bytes == 0);
		CHECK(res.bytes_refused == size);

		/* A packed one takes what it is packed to and what it is unpacked to too; LZMA2 takes more for each chunk */
		const auto chunk = "\1\0"s + static_cast<char>(size - 1) + plain + "\0"s;

		for (const auto &[data, coder, price]: {
				 std::tuple{plain, copy_folder, std::size_t{0}},
				 std::tuple{chunk, "\1\x21\x21\1\x08"s, std::size_t{256}},
			 }) {
			const auto info = "\x17"s + packed_info(data.size(), size, coder);
			const auto archive = with_checksum(file_7z(info, "x"s + data));
			const auto needed = info.size() + data.size() + size + price;

			res = parse_7z(archive, max_bytes(needed));
			CHECK(joined(res) == "evil.exe");
			CHECK(res.bytes == needed);

			res = parse_7z(archive, max_bytes(needed - 1));
			CHECK(res.files.empty());
			CHECK(res.unreadable);
			CHECK(res.error.empty());
			CHECK(res.bytes_refused != 0);
		}

		/* A size that no archive has does not wrap the sum */
		const auto endless = "\x17\x06\1\1\x09"s + number(size, 0) + "\0\x07\x0B\1\0"s + copy_folder + "\x0C"s + number(UINT64_MAX, 8) + "\0\0"s;
		res = parse_7z(file_7z(endless, "x"s + plain), max_bytes(1U << 20U));
		CHECK(res.unreadable);
		CHECK(res.bytes_refused != 0);

		/*
		 * After a start header with a wrong checksum the next right one is looked
		 * for: that takes a byte for 16 ones, and 32 for each start header
		 */
		const auto wrong = file_7z("\1"s + files_info({"a.txt"}) + "\0"s);
		const auto two = wrong + right;
		const auto to_find = two.size() / 16 + 32, all = to_find + two.size() - 32 + size;

		res = parse_7z(two, max_bytes(all));
		CHECK(joined(res) == "a.txt|evil.exe");
		CHECK(res.bytes == all);

		/* The names of the first one stay, and it is told that there may be others */
		res = parse_7z(two, max_bytes(all - 1));
		CHECK(joined(res) == "a.txt");
		CHECK(res.unreadable);
		CHECK(res.bytes_refused == size);

		/* If the first one takes too much, that is told too */
		res = parse_7z(two, max_bytes(to_find + size));
		CHECK(joined(res) == "evil.exe");
		CHECK(res.unreadable);
		CHECK(res.bytes_refused == two.size() - 32);

		/* So is it if there is not enough for the search */
		res = parse_7z(two, max_bytes(two.size() / 16));
		CHECK(res.unreadable);
		CHECK(res.bytes_refused == 32);

		/* Nothing is looked for after a right one */
		CHECK(parse_7z(right + std::string(1000, '7'), max_bytes(size + 1000)).bytes == size + 1000);
	}

	TEST_CASE("7z: a right checksum of the start header")
	{
		const auto broken = file_7z("\x01\x30"s), empty = file_7z("");

		CHECK_FALSE(parse_7z(broken, no_limit).checked);
		CHECK(parse_7z(with_checksum(broken), no_limit).checked);
		CHECK(parse_7z(broken + with_checksum(broken), no_limit).checked);
		/* There is no header */
		CHECK_FALSE(parse_7z(with_checksum(empty), no_limit).checked);
		CHECK_FALSE(parse_7z(broken + with_checksum(empty) + "more", no_limit).checked);
	}

	TEST_CASE("7z: what is in a stream is not read")
	{
		/* 7-Zip shows the last list of names, wherever it is */
		const auto names = raw_names({wide("a.txt")}), stream = "\x11\2\1\0"s;
		CHECK(parse_7z(file_7z("\x01\x05\1"s + stream + "\0\0"s), no_limit).unreadable);

		for (const auto &lists: {names + stream, stream + names}) {
			const auto res = parse_7z(file_7z("\x01\x05\1"s + lists + "\0\0"s), no_limit);

			CHECK(joined(res) == "a.txt");
			CHECK(res.unreadable);
		}

		/* Folders. What tells of it is one byte and not a number, which this one would start */
		CHECK(parse_7z(with_streams("\x07\x0B\1\1\0\x0C\1\0"s), no_limit).unreadable);
		CHECK(parse_7z(with_streams("\x07\x0B\1\x80\0"s + copy_folder + "\x0C\1\0"s), no_limit).unreadable);
		CHECK(parse_7z(file_7z("\x01\x05\1\x11\5\x80\0a\0\0\0\0\0"s), no_limit).unreadable);
	}

	TEST_CASE("7z: names")
	{
		struct {
			std::string utf16, utf8;
			bool obfuscated;
		} cases[] = {
			{wide("a b~.txt"), "a b~.txt", false},
			{"\xAC\x20\x3D\xD8\x00\xDE"s, "\xE2\x82\xAC\xF0\x9F\x98\x80", false},
			{"\xE9\0\xFF\x07"s, "\xC3\xA9\xDF\xBF", false},
			/* Halves of a pair: alone, before a letter, at the end, in a wrong order */
			{"\x3D\xD8"s, "\xEF\xBF\xBD", true},
			{"\x3D\xD8\x41\0"s, "\xEF\xBF\xBD\x41", true},
			{"\x41\0\x00\xDE"s, "\x41\xEF\xBF\xBD", true},
			{"\x00\xDE\x3D\xD8"s, "\xEF\xBF\xBD\xEF\xBF\xBD", true},
			{"\x3D\xD8\x3D\xD8\x00\xDE"s, "\xEF\xBF\xBD\xF0\x9F\x98\x80", true},
			/* Characters that hide others */
			{"\x2E\x20\x41\0"s, "\xE2\x80\xAE\x41", true},
			{"\x0B\x20"s, "\xE2\x80\x8B", true},
			{"\x0A\0"s, "\n", true},
			{"\x7F\0"s, "\x7F", true},
		};

		for (const auto &c: cases) {
			CAPTURE(c.utf8);
			const auto res = parse_7z(file_7z("\x01\x05\2"s + raw_names({c.utf16, wide("next")}) + "\0\0"s), no_limit);

			REQUIRE(res.files.size() == 2);
			CHECK(res.files[0].name == c.utf8);
			CHECK(res.files[0].obfuscated == c.obfuscated);
			CHECK_FALSE(res.files[1].obfuscated);
			CHECK(res.obfuscated == c.obfuscated);
		}
	}

	TEST_CASE("7z: lists of names that are odd")
	{
		const auto after = raw_names({wide("evil.exe")}) + "\0\0"s;

		struct {
			std::string files, names;
			bool unreadable;
		} cases[] = {
			/* Empty names take no place */
			{"\3"s + raw_names({"", wide("a"), ""}) + "\0\0"s, "a", false},
			/* A name with no end; one byte is not a character */
			{"\2\x11\7\0a\0\0\0b\0"s + after, "a|evil.exe", true},
			{"\2\x11\6\0a\0\0\0\0"s + after, "a|evil.exe", true},
			/* Fewer names than files */
			{"\3"s + raw_names({wide("a"), wide("b")}) + "\0\0"s, "a|b", true},
			/* Fewer files than names, which 7-Zip does not show */
			{"\1"s + raw_names({wide("a"), wide("b")}) + "\0\0"s, "a", false},
			/* A property of no bytes has no place for the flag */
			{"\2\x11\0"s + after, "", true},
			{"\1"s + raw_names({wide("a")}) + "\x11\0"s + after, "a", true},
			/* A list that is longer than the data, and other properties that are */
			{"\1"s + raw_names({wide("a")}) + "\x11\x7F"s + after, "a", true},
			{"\1"s + raw_names({wide("a")}) + "\x14\x7F"s + after, "a", false},
			/* The data ends before the size of a property */
			{"\1"s + raw_names({wide("a")}) + "\x11"s, "a", false},
		};

		for (const auto &c: cases) {
			CAPTURE(c.files);
			const auto res = parse_7z(file_7z("\x01\x05"s + c.files), no_limit);

			CHECK(joined(res) == c.names);
			CHECK(res.unreadable == c.unreadable);
		}
	}

	TEST_CASE("7z: properties that are not known")
	{
		const auto names = raw_names({wide("evil.exe")}) + "\0\0"s;

		/* Those of files have a size */
		CHECK(joined(parse_7z(file_7z("\x01\x05\1\x0E\1\x80\x19\0\x30\2\0\0"s + names), no_limit)) == "evil.exe");
		CHECK(parse_7z(file_7z("\x01\x05\1\x30\x7F"s + names), no_limit).unreadable);
		/* Sections of streams do not */
		CHECK(parse_7z(with_streams("\x30\0"s), no_limit).unreadable);
		/* Sections of streams are not repeated */
		CHECK(joined(parse_7z(with_streams("\x06\0\0\0\x08\0"s), no_limit)) == "evil.exe");
		CHECK(parse_7z(with_streams("\x06\0\0\0\x06\0\0\0"s), no_limit).unreadable);
		CHECK(parse_7z(with_streams("\x07\0\x07\0"s), no_limit).unreadable);
		CHECK(parse_7z(with_streams("\x08\0\x08\0"s), no_limit).unreadable);
		/* Streams of other data may be there before the main ones */
		CHECK(joined(parse_7z(file_7z("\1\3\x06\0\0\0\0\4\x06\0\0\0\0"s + files_info({"evil.exe"}) + "\0"s), no_limit)) == "evil.exe");
		/* A section that is not known has no size, so nothing is read after it */
		CHECK(joined(parse_7z(file_7z("\1"s + files_info({"a"}) + "\x30"s + files_info({"b"}) + "\0"s), no_limit)) == "a");
	}

	TEST_CASE("7z: the limit on files")
	{
		const auto archive = file_7z("\x01\x05\3"s + raw_names({wide("a"), wide("b"), "\x0A\0"s}) + "\0\0"s);

		auto res = parse_7z(archive, max_files(3));
		CHECK(res.files.size() == 3);
		CHECK_FALSE(res.truncated);

		/* What is known of the file that did not fit is told */
		res = parse_7z(archive, max_files(2));
		CHECK(joined(res) == "a|b");
		CHECK(res.truncated);
		CHECK(res.obfuscated);
		CHECK_FALSE(res.unreadable);

		/* It was read, though nothing is listed */
		res = parse_7z(archive, max_files(0));
		CHECK(res.files.empty());
		CHECK(res.truncated);
		CHECK_FALSE(res.unreadable);
	}

	TEST_CASE("7z: the start of an archive")
	{
		using rspamd::mime::is_7z;
		const auto archive = file_7z("\x01"s + files_info({"evil.exe"}) + "\0"s);

		CHECK(is_7z(archive));
		CHECK_FALSE(is_7z(archive.substr(0, 12)));
		CHECK_FALSE(is_7z("8" + archive.substr(1)));
		CHECK_FALSE(is_7z(""));

		/* No header at all is an archive with no files, if there is no data in it */
		const auto empty = archive.substr(0, 12) + std::string(20, '\0');
		CHECK_FALSE(parse_7z(empty, no_limit).unreadable);
		CHECK(parse_7z(archive.substr(0, 12) + std::string(19, '\0'), no_limit).unreadable);
		CHECK(parse_7z(empty + "x", no_limit).unreadable);
		CHECK(parse_7z(empty + archive.substr(32), no_limit).unreadable);

		/* A header is read whatever its size is said to be */
		auto no_size = archive.substr(0, 12) + le64(4) + std::string(12, '\0') + "data" + archive.substr(32);
		CHECK(joined(parse_7z(no_size, no_limit)) == "evil.exe");
		no_size[12] = 1;
		CHECK(parse_7z(no_size, no_limit).unreadable);

		/* A header that is out of the data */
		for (const auto offset: {std::uint64_t{archive.size() - 32}, std::uint64_t{1} << 40, UINT64_MAX}) {
			auto broken = archive;
			broken.replace(12, 8, le64(offset));
			CHECK(parse_7z(broken, no_limit).unreadable);
		}
	}

	TEST_CASE("7z: the archive that 7-Zip opens is not the first one")
	{
		const auto wrong = file_7z("\x01"s + files_info({"a.txt"}) + "\0"s);
		const auto right = with_checksum(file_7z("\x01"s + files_info({"evil.exe"}) + "\0"s));
		const auto broken = file_7z("\x01\x30"s);
		const auto packed = from_base64("N3q8ryccAASx8LXHVwAAAAAAAAASAAAAAAAAAACkRhloZWxsbyEKeAoBBAYAAgkHAgAHCwIA"
										"AQEAAQEADAcCAAgKAQLh/38fCOpGAAAFAhkFAAAAAAARHQCsID3YQQAuAHQAeAB0AAAAYQAu"
										"AHQAeAB0AAAAAAAXBgkBCU4ABwsBAAEBAAxOAAA=");

		struct {
			std::string data, names;
			bool unreadable;
		} cases[] = {
			{wrong + right, "a.txt|evil.exe", false},
			{wrong + "7z"s + wrong + "\x37\x7A"s + right + "more"s, "a.txt|evil.exe", false},
			/* A signature in the bytes before it does not hide it */
			{wrong + "7z\xBC\xAF\x27\x1C"s + right, "a.txt|evil.exe", false},
			/* The place of a packed header is told from there too */
			{wrong + packed, "a.txt|\xE2\x82\xAC\xEF\xBF\xBD\x41.txt|a.txt", false},
			/* What is not read of the first one is not told, what is not read of the other one is */
			{broken + right, "evil.exe", false},
			{file_7z("\x17\6\0\0"s) + right, "evil.exe", false},
			{wrong + with_checksum(broken), "a.txt", true},
			/* Only one more is read, and none if the first one is right */
			{wrong + right + packed, "a.txt|evil.exe", false},
			{right + with_checksum(wrong), "evil.exe", false},
			/* There is none */
			{wrong + wrong, "a.txt", false},
			{broken + broken, "", true},
			/* All of a start header has to be there */
			{wrong + with_checksum(file_7z("").substr(0, 31)), "a.txt", false},
			{broken + with_checksum(file_7z("")), "", false},
		};

		for (const auto &c: cases) {
			CAPTURE(c.names);
			const auto res = parse_7z(c.data, no_limit);

			CHECK(joined(res) == c.names);
			CHECK(res.unreadable == c.unreadable);
		}

		/* The limit is for the files of both */
		CHECK(joined(parse_7z(wrong + right, max_files(1))) == "a.txt");
		CHECK(parse_7z(wrong + right, max_files(1)).truncated);

		/* That the first one is encrypted does not explain that the other one has no names */
		const auto encrypted = with_streams("\x07\x0B\1\0\1\x24\6\xF1\7\1\2\0\0\x0C\1\0"s, {"a.txt"});

		for (const auto &other: {right, with_checksum(broken)}) {
			const auto res = parse_7z(encrypted + other, no_limit);

			CHECK(joined(res) == (other == right ? "a.txt|evil.exe" : "a.txt"));
			CHECK(res.encrypted);
			CHECK(res.unreadable == (other != right));
		}

		/* All that is known of the other one is told too */
		CHECK(parse_7z(wrong + with_checksum(encrypted), no_limit).encrypted);
		const auto hiding = with_checksum(file_7z("\x01"s + files_info({"a\x01.txt"}) + "\0"s));
		CHECK_FALSE(parse_7z(wrong + right, no_limit).obfuscated);
		CHECK(parse_7z(wrong + hiding, no_limit).obfuscated);
		CHECK(parse_7z(with_checksum(hiding).replace(8, 1, "x"s) + right, no_limit).obfuscated);
		CHECK_FALSE(parse_7z(wrong + with_checksum(file_7z("\x17\6\0\0"s)), no_limit).error.empty());
	}

	TEST_CASE("7z: an empty start header")
	{
		const auto start = "7z\xBC\xAF\x27\x1C\0\4"s + std::string(24, '\0');
		const auto header = [](const std::string &names, std::size_t more = 0) {
			return "\x01\x04\0\x05\1"s + names + "\x19"s + number(more, 2) + std::string(more, '\1') + "\0\0"s;
		};
		const auto a = raw_names({wide("a.txt")}), evil = raw_names({wide("evil.exe")});
		const auto max_more = 512 - header(evil).size();
		const auto short_header = "\1"s + files_info({"evil.exe"}) + "\0"s;
		const auto right = with_checksum(file_7z("\x01"s + files_info({"b"}) + "\0"s));
		/* As in the test above, without its start header */
		const auto packed = from_base64("aGVsbG8hCngKAQQGAAIJBwIABwsCAAEBAAEBAAwHAgAICgEC4f9/HwjqRgAABQIZBQAAAAAA"
										"ER0ArCA92EEALgB0AHgAdAAAAGEALgB0AHgAdAAAAAAAFwYJAQlOAAcLAQABAQAMTgAA");

		struct {
			std::string data, names;
			bool unreadable;
		} cases[] = {
			{start + header(evil), "evil.exe", false},
			/* The last header there is read, in 512 bytes from the end */
			{start + header(a) + header(evil), "evil.exe", false},
			{start + "data"s + header(evil, max_more), "evil.exe", false},
			{start + "data"s + header(evil, max_more + 1), "", true},
			{start + packed, "\xE2\x82\xAC\xEF\xBF\xBD\x41.txt|a.txt", false},
			/* This one has no other place that looks as a header */
			{start + "x"s + short_header + "\x17"s + packed_info(short_header.size(), short_header.size()), "evil.exe", false},
			/* Any version will do, but not zeros */
			{std::string{start}.replace(6, 2, "\1\0"s) + header(evil), "evil.exe", false},
			{std::string{start}.replace(6, 2, "\0\0"s) + header(evil), "", true},
			/* The last byte ends a header, and there are 24 zeros */
			{start + header(evil) + "\1"s, "", true},
			{std::string{start}.replace(31, 1, "\1"s) + header(evil), "", true},
			/* Further in a file 7-Zip takes no empty start header, but the next right one */
			{start + header(evil) + right, "evil.exe|b", false},
			{start + right + header(evil), "evil.exe|b", false},
			{start + header("\x11\2\1\0"s) + right, "b", true},
			/* There is no header, or nothing at all */
			{start + std::string(1000, '\0'), "", true},
			{start + "\x01\x04"s, "", true},
			{start + "\0"s, "", true},
			{start, "", false},
		};

		for (const auto &c: cases) {
			CAPTURE(c.data.size());
			const auto res = parse_7z(c.data, no_limit);

			CHECK(joined(res) == c.names);
			CHECK(res.unreadable == c.unreadable);
		}
	}

	static auto gzip(char flags, std::string_view optional) -> std::string
	{
		return "\x1F\x8B\x08"s + flags + "\1\2\3\4\0\3"s + std::string{optional} + "\3\0"s;
	}

	TEST_CASE("gzip: the parts of a header")
	{
		using rspamd::mime::parse_gzip_header;
		struct {
			char flags;
			std::string optional;
			std::string_view name;
			bool encrypted, unreadable;
		} cases[] = {
			{0, "", "", false, false},
			{8, "evil.exe\0"s, "evil.exe", false, false},
			{8, "\0"s, "", false, false},
			/* The comment and the checksum are after the name */
			{31, "\4\0abcdevil.exe\0comment\0\1\2"s, "evil.exe", false, false},
			{4 + 8, "\0\0evil.exe\0"s, "evil.exe", false, false},
			{0x20 + 8, "evil.exe\0"s, "evil.exe", true, false},
			/* An extra field that takes all the data, or more of it */
			{4 + 8, "\7\0abcde"s, "", false, true},
			{4, "\7\0abcde"s, "", false, true},
			{4, "\6\0abcde"s, "", false, false},
			{0x20 + 4 + 8, "\xFF\xFF"s, "", true, true},
		};

		for (const auto &c: cases) {
			CAPTURE(c.optional);
			const auto data = gzip(c.flags, c.optional);
			const auto res = parse_gzip_header(data);

			REQUIRE(res);
			CHECK(res->name == c.name);
			CHECK(res->encrypted == c.encrypted);
			CHECK(res->unreadable == c.unreadable);
		}

		CHECK_FALSE(parse_gzip_header(""));
		CHECK_FALSE(parse_gzip_header("\x1F\x8B\x08\0\0\0\0\0\0\3"sv));
		CHECK_FALSE(parse_gzip_header("\x1F\x8C\x08\0\0\0\0\0\0\3\3\0"sv));
	}

	TEST_CASE("gzip: a header cut at any place")
	{
		const auto data = "\x1F\x8B\x08\x1F\1\2\3\4\0\3\4\0abcdevil.exe\0comment\0\1\2"s;

		for (std::size_t len = 0; len <= data.size(); len++) {
			CAPTURE(len);
			const auto res = rspamd::mime::parse_gzip_header(std::string_view{data}.substr(0, len));

			CHECK(res.has_value() == (len > 10));

			if (res) {
				/* 10 bytes, 6 of the extra field, 9 of the name */
				CHECK(res->unreadable == (len < 25));
				CHECK(res->name == (len < 25 ? ""sv : "evil.exe"sv));
			}
		}
	}

	TEST_CASE("gzip: a name by that of the attachment")
	{
		using rspamd::mime::gzip_name_by_attachment;

		CHECK(gzip_name_by_attachment("foo.exe.gz") == "foo.exe"sv);
		CHECK(gzip_name_by_attachment("dir/foo.gz") == "foo"sv);
		CHECK(gzip_name_by_attachment("dir/foo.tar.gz") == "foo.tar"sv);
		CHECK(gzip_name_by_attachment("dir.x/foo") == "dir.x/foo"sv);
		/* The extension may tell something */
		CHECK(gzip_name_by_attachment("foo.gzz") == "foo.gzz"sv);
		CHECK(gzip_name_by_attachment(".gz") == ".gz"sv);
		CHECK(gzip_name_by_attachment("dir/.gz") == ""sv);
		CHECK_FALSE(gzip_name_by_attachment("foo"));
		CHECK_FALSE(gzip_name_by_attachment(""));
	}

	/* A task with a part of one file */
	struct archive_fixture {
		rspamd_task task{};
		rspamd_message message{};
		rspamd_mime_part part{};
		rspamd_content_disposition cd{};

		archive_fixture()
		{
			task.task_pool = rspamd_mempool_new(rspamd_mempool_suggest_size(), "archives_test", 0);
			task.message = &message;
			message.parts = g_ptr_array_new();
			g_ptr_array_add(message.parts, &part);
		}

		~archive_fixture()
		{
			g_ptr_array_unref(message.parts);
			rspamd_mempool_delete(task.task_pool);
		}

		archive_fixture(const archive_fixture &) = delete;
		archive_fixture &operator=(const archive_fixture &) = delete;

		/* `listed` is the number of files that the task has from other parts */
		auto process(const char *ext, std::string_view data, unsigned int listed = 0) -> const rspamd_archive &
		{
			REQUIRE(is_archive(ext, data, listed));
			CHECK(part.specific.arch->size == data.size());

			return *part.specific.arch;
		}

		auto is_archive(const char *ext, std::string_view data, unsigned int listed = 0) -> bool
		{
			part.part_type = RSPAMD_MIME_PART_UNDEFINED;
			part.specific.arch = nullptr;
			part.detected_ext = const_cast<char *>(ext);
			part.parsed_data = {data.size(), data.data()};
			message.narchive_files = listed;
			message.archive_files_limit_reached = FALSE;
			message.archive_headers_limit_reached = FALSE;
			rspamd_archives_process(&task);

			return part.part_type == RSPAMD_MIME_PART_ARCHIVE;
		}

		auto attach(std::string_view filename) -> void
		{
			cd.filename = {filename.size(), filename.data()};
			part.cd = &cd;
		}

		static auto file(const rspamd_archive &arch, unsigned int i) -> const rspamd_archive_file &
		{
			return *static_cast<rspamd_archive_file *>(g_ptr_array_index(arch.files, i));
		}

		static auto name(const rspamd_archive &arch, unsigned int i) -> std::string_view
		{
			return {file(arch, i).fname->str, file(arch, i).fname->len};
		}
	};

	/* More files than that are not listed for a task */
	static constexpr auto max_listed = 100000U;
	/* Nor are more bytes of 7z headers read */
	static constexpr std::size_t max_headers = 40 * 1024 * 1024;

	TEST_CASE_FIXTURE(archive_fixture, "7z: the archive of a part")
	{
		const auto aes = "\x07\x0B\1\0\1\x24\6\xF1\7\1\2\0\0\x0C\1\0"s;

		SUBCASE("files")
		{
			attach("x.7z");
			const auto &arch = process("7z", file_7z("\x01\x05\2"s + raw_names({wide("a"), "\x0A\0"s}) + "\0\0"s));

			CHECK(arch.type == RSPAMD_ARCHIVE_7ZIP);
			CHECK(arch.archive_name == &cd.filename);
			CHECK(arch.flags == RSPAMD_ARCHIVE_HAS_OBFUSCATED_FILES);
			REQUIRE(arch.files->len == 2);
			CHECK(name(arch, 0) == "a");
			CHECK(file(arch, 0).flags == 0);
			CHECK(name(arch, 1) == "\n");
			CHECK(file(arch, 1).flags == RSPAMD_ARCHIVE_FILE_OBFUSCATED);
			CHECK(message.narchive_files == 2);
		}

		SUBCASE("encryption")
		{
			const auto &arch = process("7z", with_streams(aes));

			CHECK(arch.archive_name == nullptr);
			CHECK(arch.flags == RSPAMD_ARCHIVE_ENCRYPTED);
			REQUIRE(arch.files->len == 1);
			CHECK(name(arch, 0) == "evil.exe");
		}

		SUBCASE("no files")
		{
			CHECK(process("7z", with_streams("\x30"s)).flags == RSPAMD_ARCHIVE_CANNOT_READ);
			CHECK(process("7z", file_7z("")).flags == 0);
			/* Not a 7z file, though it was taken for one */
			CHECK(process("7z", "7z").flags == RSPAMD_ARCHIVE_CANNOT_READ);
		}

		SUBCASE("the limit on files of a task")
		{
			const auto two = with_streams("", {"a", "b"});

			CHECK(process("7z", two, max_listed - 2).flags == 0);
			CHECK_FALSE(message.archive_files_limit_reached);

			const auto &arch = process("7z", two, max_listed - 1);
			CHECK(arch.flags == RSPAMD_ARCHIVE_FILES_TRUNCATED);
			REQUIRE(arch.files->len == 1);
			CHECK(name(arch, 0) == "a");
			CHECK(message.narchive_files == max_listed);
			CHECK(message.archive_files_limit_reached);

			/* An archive after that is not looked in */
			CHECK(process("7z", with_streams(aes), max_listed).flags == RSPAMD_ARCHIVE_FILES_TRUNCATED);
			CHECK(part.specific.arch->files->len == 0);
			CHECK(message.archive_files_limit_reached);

			/* A text that starts as an archive stays a text then */
			part.flags |= RSPAMD_MIME_PART_TEXT_CONTENT;
			CHECK(is_archive("7z", two));
			CHECK_FALSE(is_archive("7z", two, max_listed));
			CHECK_FALSE(is_archive("gz", gzip(8, "a\0"s), max_listed));
			CHECK_FALSE(is_archive("exe", "MZ" + two, max_listed));
		}

		SUBCASE("the limit on headers of a task")
		{
			constexpr auto unread = RSPAMD_ARCHIVE_CANNOT_READ | RSPAMD_ARCHIVE_FILES_TRUNCATED;
			const auto header = "\1"s + files_info({"evil.exe"}) + "\0"s;
			const auto archive = file_7z(header);
			/* The header, and a sixteenth of the file, where a start with the right checksum is looked for */
			const auto needed = header.size() + archive.size() / 16;

			CHECK(process("7z", archive).flags == 0);
			CHECK(message.narchive_headers == needed);
			CHECK(process("7z", archive).flags == 0);
			CHECK(message.narchive_headers == 2 * needed);

			message.narchive_headers = max_headers - needed;
			CHECK(process("7z", archive).flags == 0);
			CHECK(message.narchive_headers == max_headers);
			CHECK_FALSE(message.archive_headers_limit_reached);

			message.narchive_headers = max_headers - needed + 1;
			CHECK(process("7z", archive).flags == unread);
			CHECK(message.archive_headers_limit_reached);

			/* It is told if there is other data before the archive too, but a text is a text */
			message.narchive_headers = max_headers;
			CHECK(process("exe", "MZ" + archive).flags == unread);
			part.flags |= RSPAMD_MIME_PART_TEXT_CONTENT;
			CHECK_FALSE(is_archive("7z", archive));
			CHECK_FALSE(is_archive("exe", "MZ" + archive));
		}

		SUBCASE("other data before the archive")
		{
			/* A right checksum tells that it is an archive, whose files are not known */
			const auto unread = "MZ" + with_checksum(file_7z("\1\x30"s));
			const auto &arch = process("exe", unread);
			CHECK(arch.type == RSPAMD_ARCHIVE_7ZIP);
			CHECK(arch.flags == (RSPAMD_ARCHIVE_CANNOT_READ | RSPAMD_ARCHIVE_CHECKED));

			/* The next one is listed all the same */
			const auto &listed = process("exe", unread + with_streams("", {"a", "b"}));
			CHECK(listed.flags == RSPAMD_ARCHIVE_CANNOT_READ);
			CHECK(listed.files->len == 2);
			CHECK(message.narchive_files == 2);

			/* It is not told in a text, which would not be read then */
			part.flags |= RSPAMD_MIME_PART_TEXT_CONTENT;
			CHECK_FALSE(is_archive("exe", unread));
		}
	}

	TEST_CASE_FIXTURE(archive_fixture, "gzip: the archive of a part")
	{
		const auto named = gzip(8, "evil.exe\0"s), unnamed = gzip(0, "");

		SUBCASE("the name in the header")
		{
			attach("x.txt.gz");
			auto *arch = &process("gz", named);

			CHECK(arch->type == RSPAMD_ARCHIVE_GZIP);
			CHECK(arch->archive_name == &cd.filename);
			CHECK(arch->flags == 0);
			REQUIRE(arch->files->len == 1);
			CHECK(name(*arch, 0) == "evil.exe");
			CHECK(message.narchive_files == 1);

			arch = &process("gz", gzip(8, "fdp.\xE2\x80\xAE.exe\0"s));
			CHECK(arch->flags == RSPAMD_ARCHIVE_HAS_OBFUSCATED_FILES);
			REQUIRE(arch->files->len == 1);
			CHECK((file(*arch, 0).flags & RSPAMD_ARCHIVE_FILE_OBFUSCATED) != 0);
		}

		SUBCASE("the name of the attachment")
		{
			attach("evil.exe.gz");
			auto *arch = &process("gz", unnamed);
			CHECK(arch->flags == 0);
			REQUIRE(arch->files->len == 1);
			CHECK(name(*arch, 0) == "evil.exe");

			/* An empty name in the header is no name */
			REQUIRE(process("gz", gzip(8, "\0"s)).files->len == 1);

			/* A file with no name is one */
			attach("dir/.gz");
			arch = &process("gz", unnamed);
			REQUIRE(arch->files->len == 1);
			CHECK(name(*arch, 0).empty());

			attach("evil");
			CHECK(process("gz", unnamed).files->len == 0);
		}

		SUBCASE("no name at all")
		{
			CHECK(process("gz", unnamed).files->len == 0);
			CHECK(part.specific.arch->archive_name == nullptr);
			CHECK(part.specific.arch->flags == 0);
		}

		SUBCASE("encryption and a header that is cut")
		{
			attach("evil.exe.gz");
			CHECK(process("gz", gzip(0x20, "")).flags == RSPAMD_ARCHIVE_ENCRYPTED);
			CHECK(part.specific.arch->files->len == 1);

			/* The name in it is lost, and that of the attachment is not a replacement */
			CHECK(process("gz", std::string_view{named}.substr(0, 14)).flags == RSPAMD_ARCHIVE_CANNOT_READ);
			CHECK(part.specific.arch->files->len == 0);
		}

		SUBCASE("the limit on files of a task")
		{
			CHECK(process("gz", named, max_listed - 1).flags == 0);
			CHECK(part.specific.arch->files->len == 1);

			/* Told also when there is no file to list */
			for (const auto &data: {named, unnamed}) {
				CHECK(process("gz", data, max_listed).flags == RSPAMD_ARCHIVE_FILES_TRUNCATED);
				CHECK(part.specific.arch->files->len == 0);
			}
		}
	}
}

#endif
