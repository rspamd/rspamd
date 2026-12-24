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
#include "archive_7z.hxx"
#include "archives_private.h"
#include "message.h"
#include "task.h"
#include "libutil/cxx/byte_reader.hxx"
#include "libutil/str_util.h"
#include "contrib/expected/expected.hpp"

#include <unicode/uchar.h>
#include <unicode/utf16.h>
#include <unicode/utf8.h>

#include <archive.h>
#include <archive_entry.h>
#include <zlib.h>

#include <algorithm>
#include <bit>
#include <cstdint>
#include <iterator>
#include <memory>
#include <optional>
#include <utility>

#define msg_debug_archive(...) rspamd_conditional_debug_fast(NULL, NULL,                                                 \
															 rspamd_archive_log_id, "archive", task->task_pool->tag.uid, \
															 RSPAMD_LOG_FUNC,                                            \
															 __VA_ARGS__)

INIT_LOG_MODULE(archive)

namespace rspamd::mime {

namespace {

using namespace std::string_literals;
using namespace std::string_view_literals;

constexpr auto magic_7z = "7z\xBC\xAF\x27\x1C"sv;
/* Magic, version and the checksum of what is after it */
constexpr std::size_t signature_size = 12;
/* The place, the size and the checksum of the header are there too */
constexpr std::size_t start_header_size = 32;

/* What a part of the header is, see 7zFormat.txt. It is a number, and may be one not known here */
enum class prop : std::uint64_t {
	end = 0x00,
	header = 0x01,
	archive_properties = 0x02,
	additional_streams_info = 0x03,
	main_streams_info = 0x04,
	files_info = 0x05,
	pack_info = 0x06,
	unpack_info = 0x07,
	substreams_info = 0x08,
	size = 0x09,
	crc = 0x0A,
	folder = 0x0B,
	coders_unpack_size = 0x0C,
	num_unpack_stream = 0x0D,
	empty_stream = 0x0E,
	empty_file = 0x0F,
	names = 0x11,
	encoded_header = 0x17,
};

/*
 * A number has as many bytes after the first one as that byte has leading
 * ones: they are the low bits, and what is left of the first byte the high ones.
 * A number that is cut is zero
 */
auto read_number(byte_reader &rd) -> std::uint64_t
{
	const auto first = rd.u8();
	const auto more = static_cast<unsigned int>(std::countl_one(first));
	std::uint64_t res = 0;

	for (auto i = 0U; i < more; i++) {
		res |= std::uint64_t{rd.u8()} << (i * 8);
	}

	if (more < 7) {
		res |= std::uint64_t{first & (0x7FU >> more)} << (more * 8);
	}

	return rd.ok() ? res : 0;
}

auto read_prop(byte_reader &rd) -> prop
{
	return prop{read_number(rd)};
}

/*
 * Goes to the list with this id. 7-Zip waits for the lists of a section in
 * their order, and skips by its size whatever else stands there, one more list
 * of the same kind too. FALSE if the section ends before
 */
auto find_list(byte_reader &rd, prop id) -> bool
{
	while (!rd.empty()) {
		const auto cur = read_prop(rd);

		if (cur == id || cur == prop::end) {
			return cur == id;
		}

		rd.skip(read_number(rd));
	}

	return false;
}

/*
 * How many items a list after this number has. It is cut to 32 bits, for sums
 * of such numbers not to wrap: no data has that many items anyway
 */
auto read_count(byte_reader &rd) -> std::uint64_t
{
	return std::min<std::uint64_t>(read_number(rd), UINT32_MAX);
}

auto skip_numbers(byte_reader &rd, std::uint64_t n) -> void
{
	/* A copy may live in registers, which makes long lists much faster */
	auto cur = rd;

	for (; n > 0 && cur.ok(); n--) {
		if (const auto first = cur.u8(); first >= 0x80) {
			cur.skip(std::countl_one(first));
		}
	}

	rd = cur;
}

/* What a function reads, as it is written in the data */
template<typename F>
auto as_written(byte_reader &rd, F &&read) -> std::string_view
{
	auto before = rd;
	read();

	return before.bytes(before.remaining() - rd.remaining());
}

/* There is nothing after the end of a bitmap */
auto has_bit(std::string_view bitmap, std::uint64_t i) -> bool
{
	return i / 8 < bitmap.size() && (bitmap[i / 8] & (0x80U >> (i % 8))) != 0;
}

/* Which items of a list have a CRC, and these CRCs in a row */
struct digests {
	bool all = false;
	std::string_view bitmap;
	std::string_view values;

	auto has(std::uint64_t item) const -> bool
	{
		return all || has_bit(bitmap, item);
	}
};

auto read_digests(byte_reader &rd, std::uint64_t nitems) -> digests
{
	digests res;
	auto ndefined = nitems;

	res.all = rd.u8() != 0;

	if (!res.all) {
		res.bitmap = rd.bytes((nitems + 7) / 8);
		ndefined = 0;

		for (std::uint64_t i = 0; i < nitems && rd.ok(); i++) {
			ndefined += res.has(i);
		}
	}

	res.values = rd.bytes(ndefined * sizeof(std::uint32_t));

	return res;
}

struct pack_info {
	std::uint64_t pos = 0; /* After the start header */
	std::uint64_t nstreams = 0;
	std::string_view sizes; /* As they are written */
};

struct folders_info {
	std::uint64_t count = 0;
	std::string_view folders, unpack_sizes; /* As they are written */
	digests crcs;
};

struct streams_info {
	pack_info packed;
	folders_info unpacked;
};

auto read_pack_info(byte_reader &rd) -> pack_info
{
	pack_info packed;

	packed.pos = read_number(rd);
	packed.nstreams = read_count(rd);

	if (find_list(rd, prop::size)) {
		packed.sizes = as_written(rd, [&] { skip_numbers(rd, packed.nstreams); });

		while (find_list(rd, prop::crc)) {
			read_digests(rd, packed.nstreams);
		}
	}

	return packed;
}

auto is_encryption(std::uint64_t codec) -> bool
{
	return codec == 0x06F10101 || /* ZipCrypto */
		   codec == 0x06F10303 || /* AES-128 of rar 3 */
		   codec == 0x06F10701;   /* AES-256 */
}

/* Returns the number of streams that the folder unpacks to */
auto read_folder(byte_reader &rd, archive_7z &res) -> std::uint64_t
{
	std::uint64_t nin = 0, nout = 0;

	for (auto ncoders = read_number(rd); ncoders > 0 && !rd.empty(); ncoders--) {
		const auto flags = rd.u8();
		std::uint64_t codec = 0;

		for (const auto c: rd.bytes(flags & 0x0FU)) {
			codec = (codec << 8) | static_cast<unsigned char>(c);
		}

		if (is_encryption(codec)) {
			res.encrypted = true;
		}

		if (flags & 0x10U) {
			nin += read_count(rd);
			nout += read_count(rd);
		}
		else {
			nin++;
			nout++;
		}

		if (flags & 0x20U) {
			rd.skip(read_number(rd)); /* Properties of the coder */
		}
	}

	/* All streams out of coders but one go in others, as pairs of numbers tell */
	if (nout > 1) {
		skip_numbers(rd, (nout - 1) * 2);
	}

	/* The rest of streams in are packed ones, which are listed if there are several */
	if (nin > nout) {
		skip_numbers(rd, nin - nout + 1);
	}

	return nout;
}

auto read_unpack_info(byte_reader &rd, archive_7z &res) -> folders_info
{
	folders_info folders;

	if (!find_list(rd, prop::folder)) {
		return folders;
	}

	folders.count = read_number(rd);

	/*
	 * Each folder takes a byte at least. The byte before them tells, if it is
	 * set, that they are in a stream, which is not read here
	 */
	if (folders.count >= rd.remaining() || rd.u8() != 0) {
		rd.fail();
	}

	std::uint64_t nsizes = 0;

	folders.folders = as_written(rd, [&] {
		for (std::uint64_t i = 0; i < folders.count && !rd.empty(); i++) {
			nsizes += read_folder(rd, res);
		}
	});

	if (find_list(rd, prop::coders_unpack_size)) {
		folders.unpack_sizes = as_written(rd, [&] { skip_numbers(rd, nsizes); });

		while (find_list(rd, prop::crc)) {
			folders.crcs = read_digests(rd, folders.count);
		}
	}

	return folders;
}

auto read_substreams_info(byte_reader &rd, const folders_info &folders) -> void
{
	/* Counted once, as lists of digests may be repeated */
	std::uint64_t nsizes = 0, ndigests = 0;
	const auto add_folder = [&](std::uint64_t folder, std::uint64_t nstreams) {
		/* The size of the last stream is what is left of the folder */
		nsizes += nstreams > 1 ? nstreams - 1 : 0;

		/* The only stream of a folder has the digest of that folder, if any */
		if (nstreams != 1 || !folders.crcs.has(folder)) {
			ndigests += nstreams;
		}
	};

	/* A folder holds one stream if nothing else is told */
	for (std::uint64_t i = 0; i < folders.count; i++) {
		add_folder(i, 1);
	}

	/* After the sizes, or digests with no sizes, only digests are not skipped */
	auto digests_only = false;

	while (!rd.empty()) {
		const auto id = read_prop(rd);

		if (id == prop::end) {
			return;
		}

		if (id == prop::crc) {
			read_digests(rd, ndigests);
			digests_only = true;
		}
		else if (id == prop::size && !digests_only) {
			skip_numbers(rd, nsizes);
			digests_only = true;
		}
		else if (id == prop::num_unpack_stream && !digests_only) {
			nsizes = ndigests = 0;

			for (std::uint64_t i = 0; i < folders.count && rd.ok(); i++) {
				add_folder(i, read_count(rd));
			}
		}
		else {
			rd.skip(read_number(rd));
		}
	}
}

auto read_streams_info(byte_reader &rd, archive_7z &res) -> streams_info
{
	streams_info streams;
	bool has_pack = false, has_unpack = false, has_substreams = false;
	/* Each section may be there once */
	const auto once = [&rd](bool &seen) {
		if (std::exchange(seen, true)) {
			rd.fail();
		}
	};

	while (!rd.empty()) {
		switch (read_prop(rd)) {
		case prop::pack_info:
			once(has_pack);
			streams.packed = read_pack_info(rd);
			break;
		case prop::unpack_info:
			once(has_unpack);
			streams.unpacked = read_unpack_info(rd, res);
			break;
		case prop::substreams_info:
			once(has_substreams);
			read_substreams_info(rd, streams.unpacked);
			break;
		case prop::end:
			return streams;
		default:
			rd.fail();
			break;
		}
	}

	return streams;
}

/* Characters that change how a name is shown */
auto is_hiding(UChar32 uc) -> bool
{
	if (uc < 0x7F) {
		return uc < 0x20;
	}

	return IS_ZERO_WIDTH_SPACE(uc) || u_iscntrl(uc);
}

/* FALSE when no more files can be listed */
auto add_file(archive_7z &res, std::size_t max_files, archive_7z_file &&file) -> bool
{
	res.obfuscated |= file.obfuscated;

	if (res.files.size() >= max_files) {
		res.truncated = true;
		return false;
	}

	res.files.push_back(std::move(file));

	return true;
}

/* Takes a name up to a zero unit, which is skipped. The reader fails if there is none */
auto take_name(byte_reader &rd) -> byte_reader
{
	auto after = rd;
	std::size_t len = 0;

	while (after.le16() != 0) {
		len += 2;
	}

	const auto name = rd.sub(len);
	rd = after;

	return name;
}

/* The buffer is that of the caller, for a long list not to allocate one per name */
auto utf16le_to_file(byte_reader name, std::string &buf) -> archive_7z_file
{
	auto obfuscated = false;
	std::size_t len = 0;

	/* A unit takes up to 3 bytes in UTF-8, and a pair of them takes 4 */
	if (const auto max_len = name.remaining() / 2 * 3; buf.size() < max_len) {
		buf.resize(max_len);
	}

	while (!name.empty()) {
		UChar32 uc = name.le16();

		if (U16_IS_LEAD(uc)) {
			auto after = name;

			if (const auto trail = after.le16(); U16_IS_TRAIL(trail)) {
				uc = U16_GET_SUPPLEMENTARY(uc, trail);
				name = after;
			}
		}

		if (U_IS_SURROGATE(uc)) {
			/* One bad character does not hide the rest of the name */
			uc = 0xFFFD;
			obfuscated = true;
		}
		else if (is_hiding(uc)) {
			obfuscated = true;
		}

		U8_APPEND_UNSAFE(buf, len, uc);
	}

	return {buf.substr(0, len), obfuscated};
}

/* Bitmaps: which items have no data, and which of those are empty files, not directories */
struct empty_items {
	std::string_view streams, files;
};

/* The bitmaps may stand after the names, so they are looked for before these are read */
auto find_empty(byte_reader rd) -> empty_items
{
	empty_items res;

	for (;;) {
		const auto id = read_prop(rd);
		const auto body = rd.bytes(read_number(rd));

		if (id == prop::end || !rd.ok()) {
			return res;
		}

		if (id == prop::empty_stream) {
			res = {body, {}};
		}
		else if (id == prop::empty_file) {
			res.files = body;
		}
	}
}

/*
 * In a header that was packed, a slash is added to the names of directories, so
 * that one named www.site.com is not taken for a program, and an empty name is
 * told: 7-Zip shows some other name for it. A plain header is listed as it is,
 * `empty` is not set for it. Returns FALSE when no more files can be listed
 */
auto read_names(byte_reader rd, std::uint64_t nfiles, const std::optional<empty_items> &empty,
				std::size_t max_files, archive_7z &res) -> bool
{
	if (rd.u8() != 0) {
		/* Names are in a stream, which is not read here: 7-Zip may show them and not others */
		res.unreadable = true;
		return true;
	}

	std::string buf;
	std::uint64_t nempty = 0;

	/* The shortest name is one unit and a terminator */
	res.files.reserve(std::min<std::uint64_t>({nfiles, max_files, rd.remaining() / 4}));

	for (std::uint64_t i = 0; i < nfiles; i++) {
		const auto name = take_name(rd);

		if (!rd.ok()) {
			/* There are more files than names */
			res.unreadable = true;
			break;
		}

		const auto no_data = empty && has_bit(empty->streams, i);
		const auto is_dir = no_data && !has_bit(empty->files, nempty);
		nempty += no_data;

		if (name.empty()) {
			/* 7-Zip takes it, and the names after it are read */
			res.unreadable |= empty.has_value();
			continue;
		}

		auto file = utf16le_to_file(name, buf);

		if (is_dir && file.name.back() != '/') {
			file.name += '/';
		}

		if (!add_file(res, max_files, std::move(file))) {
			return false;
		}
	}

	return true;
}

auto read_files_info(byte_reader &rd, bool was_packed, std::size_t max_files, archive_7z &res) -> void
{
	const auto nfiles = read_number(rd);
	const auto empty = was_packed ? std::optional{find_empty(rd)} : std::nullopt;

	while (!rd.empty()) {
		const auto id = read_prop(rd);

		if (id == prop::end) {
			return;
		}

		/* All properties have a size here, so 7-Zip skips those it does not know */
		const auto size = read_number(rd);

		if (!rd.ok()) {
			return;
		}

		const auto body = rd.sub(size);

		if (id == prop::names) {
			if (body.empty()) {
				/* There is no such list, or it is longer than the data */
				res.unreadable = true;
				rd.fail();
			}
			else if (!read_names(body, nfiles, empty, max_files, res)) {
				rd.fail();
			}
		}
	}
}

/*
 * Reads a plain header, or one that was packed. Returns TRUE if it turns out to
 * be a packed one, and stops right after the mark of that
 */
auto read_header(byte_reader &rd, bool was_packed, std::size_t max_files, archive_7z &res) -> bool
{
	while (!rd.empty()) {
		switch (read_prop(rd)) {
		case prop::header:
			break;
		case prop::encoded_header:
			return true;
		case prop::archive_properties:
			while (read_prop(rd) != prop::end) {
				rd.skip(read_number(rd));
			}
			break;
		case prop::additional_streams_info:
		case prop::main_streams_info:
			read_streams_info(rd, res);
			break;
		case prop::files_info:
			read_files_info(rd, was_packed, max_files, res);
			break;
		default:
			return false;
		}
	}

	return false;
}

auto checksum(std::string_view data) -> std::uint32_t
{
	return crc32(0, reinterpret_cast<const Bytef *>(data.data()), data.size());
}

/* What may still be read of headers */
struct budget {
	std::size_t left;
	std::size_t refused = 0;

	/* Counts the bytes that are to be read. Returns FALSE if that is too many */
	auto take(std::uint64_t nbytes) -> bool
	{
		if (nbytes > left) {
			refused = refused == 0 ? nbytes : refused;
			return false;
		}

		left -= nbytes;

		return true;
	}
};

/* Bytes of a number, the low ones first */
auto to_le(std::uint64_t value, std::size_t nbytes) -> std::string
{
	std::string res;

	for (; nbytes > 0; nbytes--, value >>= 8) {
		res += static_cast<char>(value);
	}

	return res;
}

/*
 * The last byte of an LZMA2 coder is its dictionary: 0 is 4 KB, 1 is 6 KB, 2 is
 * 8 KB and so on to 40. It is allocated, up to 4 GB, but a match cannot be
 * further than the start of the data. More than 40 is an error, and it stays
 */
auto shorten_dictionary(std::string coder, std::uint64_t size) -> std::string
{
	const auto told = static_cast<unsigned char>(coder.back());
	unsigned char needed = 0;

	while (needed < told && (std::uint64_t{2U | (needed & 1U)} << (needed / 2U + 11U)) < size) {
		needed++;
	}

	coder.back() = static_cast<char>(told > 40 ? told : needed);

	return coder;
}

/*
 * Makes an archive with one file, whose data is the packed header: libarchive
 * is only asked to unpack that. It does not read all headers as 7-Zip does, and
 * to list a symlink it unpacks all data before it, which may take hours or not
 * end at all, so it does not get the archive itself. `chunks` are of LZMA2, with
 * no mark of their end, and unpack to `size` bytes, as is told in `unpacked`
 */
auto make_archive(const folders_info &unpacked, std::string_view chunks, std::uint64_t size) -> std::string
{
	/* The lists have the ids that they had, and the name of the file is "x" */
	auto header = "\x01\x04\x06\0\1\x09\xFF"s + to_le(chunks.size() + 1, 8);
	header.append("\0\x07\x0B\1\0"sv).append(shorten_dictionary(std::string{unpacked.folders}, size));
	header.append("\x0C"sv).append(unpacked.unpack_sizes).append("\0\x08\0\0"sv);
	header.append("\x05\1\x11\5\0x\0\0\0\0\0"sv);
	const auto place = to_le(chunks.size() + 1, 8) + to_le(header.size(), 8) + to_le(checksum(header), 4);

	std::string res{magic_7z};
	res.append("\0\4"sv).append(to_le(checksum(place), 4)).append(place);
	res.append(chunks).append("\0"sv).append(header);

	return res;
}

struct lzma2_chunks {
	std::string_view data;
	std::uint64_t count;
};

/* LZMA2 chunks that unpack to `size` bytes, if there are such ones: each chunk tells its size */
auto take_chunks(std::string_view data, std::uint64_t size) -> std::optional<lzma2_chunks>
{
	byte_reader rd{data};
	std::uint64_t count = 0;
	const auto read_size = [&rd]() -> std::uint64_t {
		const auto high = rd.u8();
		return (high << 8U) + rd.u8() + 1;
	};

	for (; size > 0; count++) {
		/* The first byte is 1 or 2 if the data of a chunk is not packed */
		const auto first = rd.u8();
		const auto is_packed = first >= 0x80;
		const auto unpacked = (is_packed ? (first & 0x1FU) << 16U : 0) + read_size();
		const auto packed = is_packed ? read_size() + (first >= 0xC0) : unpacked;
		rd.skip(packed);

		if (!rd.ok() || first == 0 || unpacked > size) {
			return std::nullopt;
		}

		size -= unpacked;
	}

	return lzma2_chunks{data.substr(0, data.size() - rd.remaining()), count};
}

struct archive_deleter {
	auto operator()(struct archive *a) const -> void
	{
		archive_read_free(a);
	}
};

using archive_ptr = std::unique_ptr<struct archive, archive_deleter>;

/* Unpacks the only file of an archive, if it has as many bytes */
auto read_file(const archive_ptr &a, std::string_view archive, std::size_t size) -> std::optional<std::string>
{
	std::string res(size, '\0');
	struct archive_entry *ae;

	if (archive_read_open_memory(a.get(), archive.data(), archive.size()) != ARCHIVE_OK ||
		archive_read_next_header(a.get(), &ae) != ARCHIVE_OK ||
		archive_read_data(a.get(), res.data(), size) != static_cast<la_ssize_t>(size)) {
		return std::nullopt;
	}

	return res;
}

/*
 * Unpacks `size` bytes of LZMA data as a file of the .lzma format: its decoder
 * stops after that many bytes. If `is_known` is false, the decoder is not told
 * the size, and 64 KB more may be unpacked
 */
auto unpack_lzma(char props, std::string_view data, std::size_t size, bool is_known) -> std::optional<std::string>
{
	/* A match cannot be further than the start of the data, whatever dictionary was asked for */
	const auto dict = std::bit_ceil(std::max<std::uint64_t>(size, 4096));
	const archive_ptr a{archive_read_new()};
	archive_read_support_format_raw(a.get());

	if (archive_read_support_filter_lzma(a.get()) != ARCHIVE_OK) {
		/* There is no LZMA in libarchive, and it runs a program for that */
		return std::nullopt;
	}

	archive_read_append_filter(a.get(), ARCHIVE_FILTER_LZMA);
	auto file = props + to_le(dict, 4) + to_le(is_known ? size : UINT64_MAX, 8);

	return read_file(a, file.append(data), size);
}

/*
 * Unpacks a header, and no more than the size that it tells: libarchive goes on
 * to the end of the packed data of a 7z file, whatever that size is, and gives
 * nothing till then. Returns the header or what is wrong with it, which is empty
 * if there is no budget for it
 */
auto unpack_header(const streams_info &streams, std::string_view data, budget &bytes) -> tl::expected<std::string, std::string>
{
	/*
	 * The only coder of the folder, as it is written: programs pack a header with
	 * LZMA (all of the 7-Zip family) or LZMA2 (py7zr), or copy it, and the id of
	 * that may have no bytes. With other coders 1 MB may take minutes or gigabytes
	 */
	constexpr auto copy = "\1\1\0"sv, copy_no_id = "\1\0"sv, lzma = "\1\x23\3\1\1\5"sv, lzma2 = "\1\x21\x21\1"sv;
	/* It takes time to start a chunk, and real ones are not short */
	constexpr std::uint64_t chunk_price = 256;
	const auto &[packed, unpacked] = streams;
	const auto coder = unpacked.folders;
	const auto is_coder = [&](std::string_view expected, std::size_t nprops) {
		return coder.size() == expected.size() + nprops && coder.substr(0, expected.size()) == expected;
	};
	byte_reader pack_sizes{packed.sizes}, unpack_sizes{unpacked.unpack_sizes};
	const auto packed_size = read_number(pack_sizes), size = read_number(unpack_sizes);

	/* A coder takes one stream, which is the first one */
	if (unpacked.count != 1 || packed.nstreams == 0 || !pack_sizes.ok() || !unpack_sizes.ok() ||
		packed.pos > data.size() || packed_size > data.size() - packed.pos) {
		return tl::make_unexpected("it is not one packed folder");
	}

	/* The first number is a size of real data, and the other one is cut not to wrap */
	if (!bytes.take(packed_size + std::min<std::uint64_t>(size, UINT32_MAX))) {
		return tl::make_unexpected("");
	}

	data = data.substr(packed.pos, packed_size);
	std::optional<std::string> res;

	if (is_coder(copy, 0) || is_coder(copy_no_id, 0)) {
		if (size > packed_size) {
			return tl::make_unexpected("its data has another size");
		}

		res = std::string{data.substr(0, size)};
	}
	else if (is_coder(lzma, 5)) {
		res = unpack_lzma(coder[lzma.size()], data, size, true);

		if (!res) {
			/*
			 * There may be a mark of the end, as libarchive writes it. For liblzma
			 * before 5.2.6 such data is wrong if the size is known
			 */
			if (!bytes.take(packed_size + size + 64 * 1024)) {
				return tl::make_unexpected("");
			}

			res = unpack_lzma(coder[lzma.size()], data, size, false);
		}
	}
	else if (is_coder(lzma2, 1)) {
		const auto chunks = take_chunks(data, size);

		if (!chunks) {
			return tl::make_unexpected("its data has another size");
		}
		if (!bytes.take(chunks->count * chunk_price)) {
			return tl::make_unexpected("");
		}

		const archive_ptr a{archive_read_new()};
		archive_read_support_format_7zip(a.get());
		res = read_file(a, make_archive(unpacked, chunks->data, size), size);
	}
	else {
		return tl::make_unexpected("no known program packs it so");
	}

	if (!res) {
		return tl::make_unexpected("libarchive cannot unpack it");
	}

	const auto &crcs = unpacked.crcs;

	if (crcs.has(0) && byte_reader{crcs.values}.le32() != checksum(*res)) {
		return tl::make_unexpected("wrong checksum");
	}

	return std::move(*res);
}

/* What follows the mark of a packed header is how it is packed */
auto read_packed_header(byte_reader &rd, std::string_view data, std::size_t max_files, budget &bytes, archive_7z &res) -> void
{
	const auto streams = read_streams_info(rd, res);

	if (res.encrypted) {
		return;
	}

	const auto header = unpack_header(rd.ok() ? streams : streams_info{}, data, bytes);

	if (header) {
		byte_reader unpacked{*header};
		/* 7-Zip does not read one that is packed again */
		read_header(unpacked, true, max_files, res);
	}
	else {
		res.error = header.error();
	}
}

/* Whether the start header has the right checksum, if the data has one */
auto is_right_start(std::string_view data) -> bool
{
	const auto start = data.substr(0, start_header_size);

	return start.size() == start_header_size && byte_reader{start.substr(8)}.le32() == checksum(start.substr(signature_size));
}

/*
 * 7-Zip opens the first archive whose start header has the right checksum,
 * wherever it starts. `data` starts as an archive. Returns npos if there is
 * none, or if there is no budget to look for it
 */
auto find_start(std::string_view data, budget &bytes) -> std::size_t
{
	/* So many bytes are searched in the time that it takes to unpack one, or less */
	constexpr std::size_t search_speed = 16;

	if (is_right_start(data)) {
		return 0;
	}

	if (data.size() < start_header_size || !bytes.take(data.size() / search_speed)) {
		return std::string_view::npos;
	}

	for (std::size_t pos = 1;; pos++) {
		const auto rest = data.substr(pos);
		/* std::string_view::find is slow in data full of the first byte of the magic */
		const auto off = rspamd_substring_search(rest.data(), rest.size(), magic_7z.data(), magic_7z.size());

		if (off == -1 || rest.size() - off < start_header_size || !bytes.take(start_header_size)) {
			return std::string_view::npos;
		}

		pos += off;

		if (is_right_start(data.substr(pos))) {
			return pos;
		}
	}
}

/*
 * A start header with a version and with zeros after it is that of an archive
 * which was not finished. 7-Zip looks for the header in the last bytes of such
 * a file then. Returns the place of the header if it is there
 */
auto recover_header(std::string_view data) -> std::optional<std::size_t>
{
	constexpr std::size_t max_look = 512;

	if (data.size() <= start_header_size || data.substr(6, 2) == "\0\0"sv || data.back() != '\0' ||
		data.substr(8, start_header_size - 8).find_first_not_of('\0') != std::string_view::npos) {
		return std::nullopt;
	}

	const auto first = std::max(start_header_size, data.size() - std::min(data.size(), max_look));

	for (auto pos = data.size() - 2; pos >= first; pos--) {
		/* A packed header, and a plain one with streams */
		if (const auto mark = data.substr(pos, 2); mark == "\x17\x06"sv || mark == "\x01\x04"sv) {
			return pos;
		}
	}

	return std::nullopt;
}

/* Reads the archive at the start of data. The place of its header is given if it is not told there */
auto read_archive(std::string_view data, std::optional<std::size_t> header, std::size_t max_files, budget &bytes) -> archive_7z
{
	archive_7z res;
	byte_reader rd{data};

	if (header) {
		rd.skip(*header);
	}
	else {
		rd.skip(signature_size);
		const auto offset = rd.le64(), size = rd.le64();
		rd.skip(sizeof(std::uint32_t)); /* The checksum of the header */

		if (rd.ok() && offset == 0 && size == 0) {
			/* An archive with no header is one with no files, unless it has data */
			res.unreadable = !rd.empty();
			return res;
		}

		rd.skip(offset);
	}

	/*
	 * A header is the last thing in a file, and what follows it may be read too.
	 * The names of a plain header are not dropped for what follows it
	 */
	if (bytes.take(rd.remaining()) && read_header(rd, false, max_files, res) && res.files.empty()) {
		read_packed_header(rd, data.substr(start_header_size), max_files, bytes, res);
	}

	if (res.files.empty() && !res.encrypted && !res.truncated) {
		/* It has data, and no name was read from it */
		res.unreadable = true;
	}

	return res;
}

}// namespace

auto is_7z(std::string_view data) noexcept -> bool
{
	return data.size() > signature_size && data.substr(0, magic_7z.size()) == magic_7z;
}

auto parse_7z(std::string_view data, const archive_7z_limits &limits) noexcept -> archive_7z
{
	budget bytes{limits.bytes};
	const auto opened = find_start(data, bytes);
	const auto recovered = recover_header(data);
	auto res = read_archive(data, recovered, limits.files, bytes);

	if (opened != 0 && opened != std::string_view::npos) {
		auto other = read_archive(data.substr(opened), std::nullopt, limits.files - res.files.size(), bytes);

		/*
		 * The names of the first archive stay, as an unpacker may not look at the
		 * checksum, but what is not read of it is not told, if that is not for a
		 * limit. It is told if the start header is empty, as 7-Zip opens the first
		 * archive then, unless there is other data before it
		 */
		res.unreadable = other.unreadable || ((recovered || res.truncated) && res.unreadable);
		res.encrypted |= other.encrypted;
		res.obfuscated |= other.obfuscated;
		res.truncated |= other.truncated;
		res.files.insert(res.files.end(), std::make_move_iterator(other.files.begin()),
						 std::make_move_iterator(other.files.end()));

		if (!other.error.empty()) {
			res.error = std::move(other.error);
		}
	}

	if (opened != std::string_view::npos) {
		byte_reader header_size{data.substr(opened + 20)};
		/* With no header it is an archive with no files, and nothing to tell of */
		res.checked = header_size.le64() != 0;
	}

	res.unreadable |= bytes.refused != 0;
	res.bytes = limits.bytes - bytes.left;
	res.bytes_refused = bytes.refused;

	return res;
}

}// namespace rspamd::mime

void rspamd_archive_process_7zip(struct rspamd_task *task,
								 struct rspamd_mime_part *part)
{
	const std::string_view data{part->parsed_data.begin, part->parsed_data.len};

	if (!rspamd::mime::is_7z(data)) {
		msg_debug_archive("7z archive is invalid (no 7z magic)");
		return;
	}

	/*
	 * All 7z headers of a message may take so many bytes, as they are and unpacked:
	 * an attachment of 300 bytes may unpack to 1 MB, a message may have thousands of
	 * them, and a part may be read many times. It is less than a second of work.
	 * The header of 100000 files needs about 20 MB, and an attachment in base64 has
	 * less than 40 MB if the message is not longer than 50 MB
	 */
	constexpr std::size_t max_archive_headers = 40 * 1024 * 1024;
	auto *arch = rspamd_archive_new(task, part, RSPAMD_ARCHIVE_7ZIP);

	if (rspamd_archive_file_limit_check(task, arch)) {
		auto &headers_read = MESSAGE_FIELD(task, narchive_headers);
		const auto parsed = rspamd::mime::parse_7z(data, {.files = rspamd_archive_files_left(task),
														  .bytes = max_archive_headers - headers_read});
		unsigned int flags = arch->flags;

		headers_read += parsed.bytes;

		if (parsed.bytes_refused != 0) {
			flags |= RSPAMD_ARCHIVE_FILES_TRUNCATED;

			if (!MESSAGE_FIELD(task, archive_headers_limit_reached)) {
				msg_info_task("7zip: limit of %uz bytes for the headers in a message is reached: "
							  "%uz more are not read",
							  max_archive_headers, parsed.bytes_refused);
				MESSAGE_FIELD(task, archive_headers_limit_reached) = TRUE;
			}
		}

		for (const auto &file: parsed.files) {
			auto *f = g_new0(struct rspamd_archive_file, 1);

			f->fname = g_string_new_len(file.name.data(), file.name.size());

			if (file.obfuscated) {
				f->flags = RSPAMD_ARCHIVE_FILE_OBFUSCATED;
			}

			msg_debug_archive("7zip: found file %v", f->fname);
			rspamd_archive_file_add(task, arch, f);
		}

		if (!parsed.error.empty()) {
			msg_info_task("7zip: cannot read the packed header: %s", parsed.error.c_str());
		}

		flags |= parsed.encrypted ? RSPAMD_ARCHIVE_ENCRYPTED : 0;
		flags |= parsed.obfuscated ? RSPAMD_ARCHIVE_HAS_OBFUSCATED_FILES : 0;
		flags |= parsed.unreadable ? RSPAMD_ARCHIVE_CANNOT_READ : 0;
		flags |= parsed.checked ? RSPAMD_ARCHIVE_CHECKED : 0;
		arch->flags = static_cast<enum rspamd_archive_flags>(flags);

		if (parsed.truncated) {
			/* This tells about it, as for other formats */
			rspamd_archive_file_limit_check(task, arch);
		}
	}

	part->part_type = RSPAMD_MIME_PART_ARCHIVE;
	part->specific.arch = arch;
}
