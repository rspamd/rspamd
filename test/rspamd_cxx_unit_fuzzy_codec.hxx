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

/* Unit tests for fuzzy commands, replies and TCP frames */

#ifndef RSPAMD_RSPAMD_CXX_UNIT_FUZZY_CODEC_HXX
#define RSPAMD_RSPAMD_CXX_UNIT_FUZZY_CODEC_HXX

#define DOCTEST_CONFIG_IMPLEMENTATION_IN_DLL
#include "doctest/doctest.h"
#include "libserver/fuzzy_wire.h"

#include <algorithm>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

/*
 * Fields of packed structures are checked as `+field`: doctest takes
 * references to its arguments and there are none to unaligned fields
 */
namespace rspamd::test::fuzzy_codec {

using bytes = std::vector<unsigned char>;

template<class T>
static auto append(bytes &out, const T &data) -> void
{
	const auto *p = reinterpret_cast<const unsigned char *>(&data);
	out.insert(out.end(), p, p + sizeof(data));
}

/* Both sides calculate the same secret */
struct key_pair {
	rspamd_pk_t client_pk, storage_pk;
	rspamd_sk_t client_sk, storage_sk;
	rspamd_nm_t client_nm, storage_nm;

	key_pair()
	{
		rspamd_cryptobox_keypair(client_pk, client_sk);
		rspamd_cryptobox_keypair(storage_pk, storage_sk);
		rspamd_cryptobox_nm(client_nm, storage_pk, client_sk);
		rspamd_cryptobox_nm(storage_nm, client_pk, storage_sk);
	}
};

static auto make_command(int version, bool shingles, const bytes &extensions = {}) -> bytes
{
	rspamd_fuzzy_shingle_cmd cmd;
	bytes res;

	memset(&cmd, 0, sizeof(cmd));
	cmd.basic.version = version;
	cmd.basic.cmd = FUZZY_WRITE;
	cmd.basic.flag = 11;
	cmd.basic.value = -5;
	cmd.basic.tag = 0xdeadbeef;
	memset(cmd.basic.digest, 'd', sizeof(cmd.basic.digest));
	append(res, cmd.basic);

	if (shingles) {
		res[offsetof(rspamd_fuzzy_cmd, shingles_count)] = RSPAMD_SHINGLE_SIZE;
		for (unsigned int i = 0; i < RSPAMD_SHINGLE_SIZE; i++) {
			cmd.sgl.hashes[i] = i + 1;
		}
		append(res, cmd.sgl);
	}

	res.insert(res.end(), extensions.begin(), extensions.end());

	return res;
}

static auto encrypt_command(const bytes &plain, const key_pair &keys) -> bytes
{
	rspamd_fuzzy_encrypted_req_hdr hdr;
	auto body = plain;
	bytes res;

	memcpy(hdr.magic, fuzzy_encrypted_magic, sizeof(hdr.magic));
	memcpy(hdr.key_id, keys.storage_pk, sizeof(hdr.key_id));
	memcpy(hdr.pubkey, keys.client_pk, sizeof(hdr.pubkey));
	memset(hdr.nonce, 'n', sizeof(hdr.nonce));
	rspamd_cryptobox_encrypt_nm_inplace(body.data(), body.size(), hdr.nonce, keys.client_nm, hdr.mac);
	append(res, hdr);
	res.insert(res.end(), body.begin(), body.end());

	return res;
}

struct decoded_command {
	rspamd_fuzzy_wire_status status;
	rspamd_fuzzy_shingle_cmd cmd;
	rspamd_fuzzy_epoch epoch = RSPAMD_FUZZY_EPOCH_MAX;
	std::unique_ptr<rspamd_fuzzy_cmd_extension, decltype(&g_free)> extensions{nullptr, g_free};
};

/* Takes a copy, so a sanitizer sees any access after its end */
static auto decode_command(bytes packet, const unsigned char *nm = nullptr) -> decoded_command
{
	decoded_command res;
	rspamd_fuzzy_cmd_extension *extensions = nullptr;

	packet.shrink_to_fit();
	memset(&res.cmd, 0, sizeof(res.cmd));
	res.status = rspamd_fuzzy_cmd_from_wire(packet.data(), packet.size(), nm,
											&res.cmd, &res.epoch, &extensions);
	res.extensions.reset(extensions);

	return res;
}

static auto make_reply(rspamd_fuzzy_epoch epoch, unsigned int n_extra) -> rspamd_fuzzy_reply_buf
{
	rspamd_fuzzy_reply_buf res;

	memset(&res, 0, sizeof(res));

	/* The common part is at the same place in both layouts */
	auto &rep = res.v2.rep;
	rep.v1.value = 42;
	rep.v1.flag = 3;
	rep.v1.tag = 0xcafe;
	rep.v1.prob = 0.75f;
	memset(rep.digest, 'x', sizeof(rep.digest));
	rep.ts = 1234567;

	if (epoch == RSPAMD_FUZZY_EPOCH12) {
		rep.n_extra_flags = n_extra;
		rep.reserved[0] = RSPAMD_FUZZY_REPLY_FLAG_MATCHED_DIGEST;

		for (unsigned int i = 0; i < RSPAMD_FUZZY_MAX_EXTRA_FLAGS; i++) {
			rep.extra_flags[i].value = -static_cast<int32_t>(i);
			rep.extra_flags[i].flag = 100 + i;
		}
	}
	else {
		res.v1.rep.reserved[0] = RSPAMD_FUZZY_REPLY_FLAG_MATCHED_DIGEST;
	}

	return res;
}

static auto reply_to_wire(const rspamd_fuzzy_reply_buf &reply, rspamd_fuzzy_epoch epoch, bool encrypted) -> bytes
{
	gsize len = 0;
	const auto *data = rspamd_fuzzy_reply_to_wire(&reply, epoch, encrypted, &len);

	return {data, data + len};
}

static auto make_frame(const std::string &payload) -> std::string
{
	std::string res;

	res += static_cast<char>(payload.size() & 0xff);
	res += static_cast<char>(payload.size() >> 8);

	return res + payload;
}

/* Passes a stream to a reader in pieces of the given size and collects the frames */
struct frames_result {
	std::vector<std::string> frames;
	rspamd_fuzzy_frame_status status = RSPAMD_FUZZY_FRAME_WANT_MORE;
	std::size_t last_len = 0;
};

static auto read_frames(const std::string &stream, std::size_t piece, std::size_t max_len) -> frames_result
{
	auto reader = std::make_unique<rspamd_fuzzy_frame_reader>();
	frames_result res;

	rspamd_fuzzy_frame_reader_init(reader.get(), max_len);

	for (std::size_t pos = 0; pos < stream.size() && res.status != RSPAMD_FUZZY_FRAME_BAD_LENGTH;) {
		unsigned char *data;
		gsize len;

		data = rspamd_fuzzy_frame_reader_space(reader.get(), &len);
		REQUIRE(len > 0);
		len = std::min({len, piece, stream.size() - pos});
		memcpy(data, stream.data() + pos, len);
		rspamd_fuzzy_frame_reader_add(reader.get(), len);
		pos += len;

		while ((res.status = rspamd_fuzzy_frame_reader_next(reader.get(), &data, &len)) ==
			   RSPAMD_FUZZY_FRAME_READY) {
			res.frames.emplace_back(reinterpret_cast<const char *>(data), len);
		}

		res.last_len = len;
	}

	return res;
}

}// namespace rspamd::test::fuzzy_codec

TEST_SUITE("rspamd_fuzzy_codec")
{
	using namespace rspamd::test::fuzzy_codec;

	TEST_CASE("versions and sizes of commands")
	{
		struct {
			int version;
			rspamd_fuzzy_epoch epoch;
			bool extensions;
		} cases[] = {
			{3, RSPAMD_FUZZY_EPOCH10, false},
			{4, RSPAMD_FUZZY_EPOCH11, true},
			{5, RSPAMD_FUZZY_EPOCH12, true},
			/* The capability bit matters for version 4 only */
			{3 | RSPAMD_FUZZY_V2_CAP, RSPAMD_FUZZY_EPOCH10, false},
			{4 | RSPAMD_FUZZY_V2_CAP, RSPAMD_FUZZY_EPOCH12, true},
			{5 | RSPAMD_FUZZY_V2_CAP, RSPAMD_FUZZY_EPOCH12, true},
			/* Other high bits are ignored */
			{4 | 0xe0, RSPAMD_FUZZY_EPOCH11, true},
		};
		const bytes ext = {RSPAMD_FUZZY_EXT_SOURCE_IP4, 127, 0, 0, 1};

		for (const auto &c: cases) {
			for (const auto shingles: {false, true}) {
				CAPTURE(c.version);
				CAPTURE(shingles);

				auto res = decode_command(make_command(c.version, shingles));
				REQUIRE(res.status == RSPAMD_FUZZY_WIRE_OK);
				CHECK(res.epoch == c.epoch);
				CHECK(res.extensions == nullptr);
				CHECK(+res.cmd.basic.cmd == FUZZY_WRITE);
				CHECK(+res.cmd.basic.flag == 11);
				CHECK(+res.cmd.basic.value == -5);
				CHECK(+res.cmd.basic.tag == 0xdeadbeef);
				CHECK(std::string(res.cmd.basic.digest, sizeof(res.cmd.basic.digest)) ==
					  std::string(sizeof(res.cmd.basic.digest), 'd'));
				CHECK(+res.cmd.sgl.hashes[0] == (shingles ? 1 : 0));
				CHECK(+res.cmd.sgl.hashes[RSPAMD_SHINGLE_SIZE - 1] == (shingles ? RSPAMD_SHINGLE_SIZE : 0));

				res = decode_command(make_command(c.version, shingles, ext));

				if (c.extensions) {
					REQUIRE(res.status == RSPAMD_FUZZY_WIRE_OK);
					REQUIRE(res.extensions != nullptr);
					CHECK(res.extensions->ext == RSPAMD_FUZZY_EXT_SOURCE_IP4);
					CHECK(res.extensions->next == nullptr);
				}
				else {
					CHECK(res.status == RSPAMD_FUZZY_WIRE_BAD_COMMAND);
				}
			}
		}

		for (const auto version: {0, 1, 2, 6, 15, 0x10, 0xf0, 0xff}) {
			CAPTURE(version);
			CHECK(decode_command(make_command(version, false)).status == RSPAMD_FUZZY_WIRE_BAD_COMMAND);
			CHECK(decode_command(make_command(version, true)).status == RSPAMD_FUZZY_WIRE_BAD_COMMAND);
		}
	}

	TEST_CASE("truncated commands")
	{
		const key_pair keys;
		const bytes ext = {RSPAMD_FUZZY_EXT_SOURCE_DOMAIN, 3, 'f', 'o', 'o'};

		for (const auto shingles: {false, true}) {
			const auto whole = make_command(5, shingles, ext);
			const auto without_ext = whole.size() - ext.size();
			const auto encrypted = encrypt_command(whole, keys);

			for (std::size_t len = 0; len < whole.size(); len++) {
				CAPTURE(len);
				const auto part = bytes(whole.begin(), whole.begin() + len);
				const auto ok = len == without_ext;

				CHECK((decode_command(part).status == RSPAMD_FUZZY_WIRE_OK) == ok);
				/* The same when a sender has encrypted a wrong command */
				CHECK((decode_command(encrypt_command(part, keys), keys.storage_nm).status ==
					   RSPAMD_FUZZY_WIRE_OK) == ok);
			}

			for (std::size_t len = 0; len < encrypted.size(); len++) {
				CAPTURE(len);
				const auto part = bytes(encrypted.begin(), encrypted.begin() + len);
				CHECK(decode_command(part, keys.storage_nm).status != RSPAMD_FUZZY_WIRE_OK);
			}
		}
	}

	TEST_CASE("encrypted commands")
	{
		const key_pair keys, other_keys;
		const auto plain = make_command(4, true, {RSPAMD_FUZZY_EXT_SOURCE_IP4, 127, 0, 0, 1});
		auto packet = encrypt_command(plain, keys);

		const auto *hdr = rspamd_fuzzy_cmd_encryption_hdr(packet.data(), packet.size());
		REQUIRE(hdr != nullptr);
		CHECK(memcmp(hdr->key_id, keys.storage_pk, sizeof(hdr->key_id)) == 0);
		CHECK(memcmp(hdr->pubkey, keys.client_pk, sizeof(hdr->pubkey)) == 0);

		const auto res = decode_command(packet, keys.storage_nm);
		REQUIRE(res.status == RSPAMD_FUZZY_WIRE_OK);
		CHECK(res.epoch == RSPAMD_FUZZY_EPOCH11);
		CHECK(+res.cmd.basic.tag == 0xdeadbeef);
		CHECK(+res.cmd.sgl.hashes[1] == 2);
		REQUIRE(res.extensions != nullptr);
		CHECK(res.extensions->length == 4);

		CHECK(decode_command(packet, other_keys.storage_nm).status == RSPAMD_FUZZY_WIRE_BAD_MAC);
		packet.back() ^= 1;
		CHECK(decode_command(packet, keys.storage_nm).status == RSPAMD_FUZZY_WIRE_BAD_MAC);
	}

	TEST_CASE("encryption header needs the magic and a whole command")
	{
		const key_pair keys;
		auto packet = encrypt_command(make_command(4, false), keys);

		REQUIRE(packet.size() == sizeof(rspamd_fuzzy_encrypted_cmd));
		CHECK(rspamd_fuzzy_cmd_encryption_hdr(packet.data(), packet.size()) != nullptr);
		CHECK(rspamd_fuzzy_cmd_encryption_hdr(packet.data(), packet.size() - 1) == nullptr);
		CHECK(rspamd_fuzzy_cmd_encryption_hdr(packet.data(), 0) == nullptr);
		packet[3] = 'x';
		CHECK(rspamd_fuzzy_cmd_encryption_hdr(packet.data(), packet.size()) == nullptr);
	}

	TEST_CASE("malformed extensions make a command invalid")
	{
		CHECK(decode_command(make_command(4, false, {'x', 1, 2})).status == RSPAMD_FUZZY_WIRE_BAD_EXTENSIONS);
		CHECK(decode_command(make_command(5, true, {RSPAMD_FUZZY_EXT_SOURCE_IP6, 1})).status ==
			  RSPAMD_FUZZY_WIRE_BAD_EXTENSIONS);
	}

	TEST_CASE("sizes of replies")
	{
		const auto reply = make_reply(RSPAMD_FUZZY_EPOCH12, 0);

		CHECK(reply_to_wire(reply, RSPAMD_FUZZY_EPOCH10, false).size() == 16);
		CHECK(reply_to_wire(reply, RSPAMD_FUZZY_EPOCH11, false).size() == 96);
		CHECK(reply_to_wire(reply, RSPAMD_FUZZY_EPOCH12, false).size() == 144);
		CHECK(reply_to_wire(reply, RSPAMD_FUZZY_EPOCH10, true).size() == 16 + 40);
		CHECK(reply_to_wire(reply, RSPAMD_FUZZY_EPOCH11, true).size() == 96 + 40);
		CHECK(reply_to_wire(reply, RSPAMD_FUZZY_EPOCH12, true).size() == 144 + 40);

		CHECK(rspamd_fuzzy_reply_wire_size(0, FALSE) == 0);
		CHECK(rspamd_fuzzy_reply_wire_size(95, FALSE) == 0);
		CHECK(rspamd_fuzzy_reply_wire_size(96, FALSE) == 96);
		CHECK(rspamd_fuzzy_reply_wire_size(143, FALSE) == 96);
		CHECK(rspamd_fuzzy_reply_wire_size(1000, FALSE) == 144);
		CHECK(rspamd_fuzzy_reply_wire_size(135, TRUE) == 0);
		CHECK(rspamd_fuzzy_reply_wire_size(136, TRUE) == 136);
		CHECK(rspamd_fuzzy_reply_wire_size(183, TRUE) == 136);
		CHECK(rspamd_fuzzy_reply_wire_size(1000, TRUE) == 184);
	}

	TEST_CASE("a client reads what a storage sends")
	{
		const key_pair keys, other_keys;

		for (const auto epoch: {RSPAMD_FUZZY_EPOCH11, RSPAMD_FUZZY_EPOCH12}) {
			for (const auto encrypted: {false, true}) {
				CAPTURE(epoch);
				CAPTURE(encrypted);
				const auto is_v2 = epoch == RSPAMD_FUZZY_EPOCH12;
				const auto *nm = encrypted ? keys.client_nm : nullptr;
				auto reply = make_reply(epoch, 2);
				rspamd_fuzzy_decoded_reply res;

				if (encrypted) {
					rspamd_fuzzy_reply_encrypt(&reply, epoch, keys.storage_nm);
				}

				auto wire = reply_to_wire(reply, epoch, encrypted);
				REQUIRE(rspamd_fuzzy_reply_from_wire(wire.data(), wire.size(), nm, &res) == RSPAMD_FUZZY_WIRE_OK);
				CHECK(+res.rep.v1.value == 42);
				CHECK(+res.rep.v1.flag == 3);
				CHECK(+res.rep.v1.tag == 0xcafe);
				CHECK(+res.rep.v1.prob == 0.75f);
				CHECK(+res.rep.ts == 1234567);
				CHECK(+res.rep.digest[63] == 'x');
				CHECK(+res.rep.reserved[0] == RSPAMD_FUZZY_REPLY_FLAG_MATCHED_DIGEST);
				CHECK((res.is_v2 != FALSE) == is_v2);
				REQUIRE(res.n_extra_flags == (is_v2 ? 2 : 0));

				if (is_v2) {
					CHECK(+res.extra_flags[1].value == -1);
					CHECK(+res.extra_flags[1].flag == 101);
				}

				/* A shorter v2 reply is long enough for the previous layout */
				for (std::size_t len = 0; len < wire.size(); len++) {
					CAPTURE(len);
					const auto part = bytes(wire.begin(), wire.begin() + len);
					const auto status = rspamd_fuzzy_reply_from_wire(part.data(), part.size(), nm, &res);

					if (len < (encrypted ? 136 : 96)) {
						CHECK(status == RSPAMD_FUZZY_WIRE_TRUNCATED);
					}
					else {
						CHECK(status == (encrypted ? RSPAMD_FUZZY_WIRE_BAD_MAC : RSPAMD_FUZZY_WIRE_OK));
						CHECK(!res.is_v2 == (encrypted ? !is_v2 : true));
					}
				}

				if (encrypted) {
					const auto copy = wire;
					CHECK(rspamd_fuzzy_reply_from_wire(wire.data(), wire.size(), other_keys.client_nm, &res) ==
						  RSPAMD_FUZZY_WIRE_BAD_MAC);
					/* So another key can be tried */
					CHECK(wire == copy);
					CHECK(rspamd_fuzzy_reply_from_wire(wire.data(), wire.size(), nm, &res) == RSPAMD_FUZZY_WIRE_OK);
				}
			}
		}
	}

	TEST_CASE("the first clients get an encrypted reply of the old size")
	{
		const key_pair keys;
		auto reply = make_reply(RSPAMD_FUZZY_EPOCH10, 0);

		rspamd_fuzzy_reply_encrypt(&reply, RSPAMD_FUZZY_EPOCH10, keys.storage_nm);

		auto wire = reply_to_wire(reply, RSPAMD_FUZZY_EPOCH10, true);
		rspamd_fuzzy_encrypted_rep_hdr hdr;
		rspamd_fuzzy_reply_v1 v1;

		REQUIRE(wire.size() == sizeof(hdr) + sizeof(v1));
		memcpy(&hdr, wire.data(), sizeof(hdr));
		REQUIRE(rspamd_cryptobox_decrypt_nm_inplace(wire.data() + sizeof(hdr), sizeof(v1),
													hdr.nonce, keys.client_nm, hdr.mac));
		memcpy(&v1, wire.data() + sizeof(hdr), sizeof(v1));
		CHECK(+v1.tag == 0xcafe);
	}

	TEST_CASE("each encrypted reply has its own nonce")
	{
		const key_pair keys;
		rspamd_fuzzy_reply_buf first, second;

		memset(&first, 0, sizeof(first));
		second = first;
		rspamd_fuzzy_reply_encrypt(&first, RSPAMD_FUZZY_EPOCH12, keys.storage_nm);
		rspamd_fuzzy_reply_encrypt(&second, RSPAMD_FUZZY_EPOCH12, keys.storage_nm);

		CHECK(memcmp(first.v2.hdr.nonce, second.v2.hdr.nonce, sizeof(first.v2.hdr.nonce)) != 0);
		CHECK(memcmp(&first.v2.rep, &second.v2.rep, sizeof(first.v2.rep)) != 0);
	}

	TEST_CASE("number of extra flags comes from the network")
	{
		const auto wire = reply_to_wire(make_reply(RSPAMD_FUZZY_EPOCH12, 255), RSPAMD_FUZZY_EPOCH12, false);
		rspamd_fuzzy_decoded_reply res;

		REQUIRE(rspamd_fuzzy_reply_from_wire(wire.data(), wire.size(), nullptr, &res) == RSPAMD_FUZZY_WIRE_OK);
		CHECK(res.n_extra_flags == RSPAMD_FUZZY_MAX_EXTRA_FLAGS);
	}

	TEST_CASE("frames in pieces of any size")
	{
		const std::vector<std::string> frames = {"a", std::string(255, 'b'), std::string(256, 'c'),
												 std::string("\0\0\0", 3), std::string(700, 'd')};
		std::string stream;

		for (const auto &frame: frames) {
			stream += make_frame(frame);
		}

		for (std::size_t piece = 1; piece <= stream.size(); piece++) {
			CAPTURE(piece);
			const auto res = read_frames(stream, piece, RSPAMD_FUZZY_TCP_MAX_FRAME);
			CHECK(res.frames == frames);
			CHECK(res.status == RSPAMD_FUZZY_FRAME_WANT_MORE);
		}

		/* The last frame is not complete */
		for (std::size_t cut = 1; cut <= 702; cut++) {
			CAPTURE(cut);
			const auto res = read_frames(stream.substr(0, stream.size() - cut), 100, RSPAMD_FUZZY_TCP_MAX_FRAME);
			CHECK(res.frames.size() == frames.size() - 1);
			CHECK(res.status == RSPAMD_FUZZY_FRAME_WANT_MORE);
		}
	}

	TEST_CASE("frames of the maximum length")
	{
		const auto longest = std::string(RSPAMD_FUZZY_TCP_MAX_FRAME, 'x');
		const auto stream = make_frame(longest) + make_frame("y") + make_frame(longest) + make_frame(longest);

		for (const std::size_t piece: {1, 1000, 8191, 8192, 8193, 100000}) {
			CAPTURE(piece);
			const auto res = read_frames(stream, piece, RSPAMD_FUZZY_TCP_MAX_FRAME);
			CHECK(res.frames == std::vector<std::string>{longest, "y", longest, longest});
		}
	}

	TEST_CASE("wrong length of a frame")
	{
		struct {
			unsigned int len;
			std::size_t max_len;
			bool ok;
		} cases[] = {
			{0, 184, false},
			{1, 184, true},
			{184, 184, true},
			{185, 184, false},
			/* These bits must not be ignored */
			{0x4000, 184, false},
			{0x8000 | 144, 184, false},
			{0xc000 | 144, 184, false},
			{0xffff, 184, false},
			{8192, 8192, true},
			{8193, 8192, false},
			{0x4000 | 100, 8192, false},
			{0xffff, 8192, false},
		};

		for (const auto &c: cases) {
			for (const std::size_t piece: {1, 2, 3, 10000}) {
				CAPTURE(c.len);
				CAPTURE(piece);
				auto stream = make_frame("good");
				stream += static_cast<char>(c.len & 0xff);
				stream += static_cast<char>(c.len >> 8);

				const auto res = read_frames(stream, piece, c.max_len);
				/* Frames before the wrong one are still good */
				CHECK(res.frames == std::vector<std::string>{"good"});
				CHECK(res.status == (c.ok ? RSPAMD_FUZZY_FRAME_WANT_MORE : RSPAMD_FUZZY_FRAME_BAD_LENGTH));
				CHECK(res.last_len == c.len);
			}
		}
	}
}

#endif
