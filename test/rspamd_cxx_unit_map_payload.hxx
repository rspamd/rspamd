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

/* Decoding of the data of maps: decryption, then decompression */

#ifndef RSPAMD_RSPAMD_CXX_UNIT_MAP_PAYLOAD_HXX
#define RSPAMD_RSPAMD_CXX_UNIT_MAP_PAYLOAD_HXX

#define DOCTEST_CONFIG_IMPLEMENTATION_IN_DLL
#include "doctest/doctest.h"

#include "libcryptobox/cryptobox.h"
#include "libserver/cfg_file.h"
#include "libserver/logger.h"
#include "libserver/maps/map_payload.hxx"
#include "libserver/maps/map_private.h"
#include "libutil/compression.h"

#include <sodium.h>

#include <string>
#include <utility>
#include <vector>

TEST_SUITE("map_payload")
{
	using namespace rspamd::maps;

	static const secretbox_key test_key{1, 2, 3};

	static auto encrypt(const std::string &text, const secretbox_key &key = test_key) -> std::string
	{
		std::string out(crypto_secretbox_NONCEBYTES + crypto_secretbox_MACBYTES + text.size(), '\7');
		auto *nonce = reinterpret_cast<unsigned char *>(out.data());
		crypto_secretbox_easy(nonce + crypto_secretbox_NONCEBYTES,
							  reinterpret_cast<const unsigned char *>(text.data()), text.size(),
							  nonce, key.data());

		return out;
	}

	/* The size of the content is optional in the header of a frame */
	static auto compress(const std::string &text, bool with_size = true) -> std::string
	{
		std::string out(ZSTD_compressBound(text.size()), '\0');
		auto *ctx = ZSTD_createCCtx();
		ZSTD_CCtx_setParameter(ctx, ZSTD_c_contentSizeFlag, with_size);
		auto r = ZSTD_compress2(ctx, out.data(), out.size(), text.data(), text.size());
		ZSTD_freeCCtx(ctx);
		REQUIRE(!ZSTD_isError(r));
		out.resize(r);

		return out;
	}

	static auto make_text(std::size_t size) -> std::string
	{
		std::string text;
		for (unsigned int i = 0; text.size() < size; i++) {
			text += "host" + std::to_string(i * 7919) + ".example.com value\n";
		}
		text.resize(size);

		return text;
	}

	static auto with_key(bool compressed = false, std::size_t max_size = 0) -> decode_options
	{
		return {true, secretbox_key_view{test_key}, compressed, max_size};
	}

	static auto without_key(bool compressed = false, std::size_t max_size = 0) -> decode_options
	{
		return {false, std::nullopt, compressed, max_size};
	}

	/* Content of a map, or an error as "stage: text" */
	static auto decode(const std::string &in, const decode_options &opts) -> std::string
	{
		auto res = decode_payload(in, opts);

		if (res) {
			/* Nothing that has been encrypted may stay in memory */
			if (res->storage) {
				CHECK(res->storage.get_deleter().secret == opts.encrypted);
			}

			return std::string{res->data};
		}

		return (res.error().error_code == RSPAMD_MAP_PAYLOAD_ERROR_DECRYPT ? "decrypt: " : "decompress: ") +
			   std::string{res.error().error_message};
	}

	TEST_CASE("plain data are not copied")
	{
		for (const std::string &in: {make_text(1000), std::string{}, std::string{"\x28\xb5\x2f", 3}}) {
			auto res = decode_payload(in, without_key());
			REQUIRE(res);
			CHECK(res->data.data() == in.data());
			CHECK(res->data.size() == in.size());
			CHECK(res->storage == nullptr);
			CHECK_FALSE(res->compressed_size.has_value());
		}
	}

	TEST_CASE("encrypted and compressed data")
	{
		for (std::size_t size: {0, 1, 100, 100000, 1000000}) {
			CAPTURE(size);
			const auto text = make_text(size);
			/* Not decomposed, as a failure would print the whole text */
			CHECK((decode(encrypt(text), with_key()) == text));

			for (bool with_size: {true, false}) {
				CAPTURE(with_size);
				const auto compressed = compress(text, with_size);

				/* A frame of zstd is found with no flag as well */
				for (bool flag: {true, false}) {
					CAPTURE(flag);
					CHECK((decode(compressed, without_key(flag)) == text));
					CHECK((decode(encrypt(compressed), with_key(flag)) == text));

					auto res = decode_payload(compressed, without_key(flag));
					REQUIRE(res);
					CHECK(res->compressed_size == compressed.size());
				}
			}
		}
	}

	TEST_CASE("data that cannot be decrypted")
	{
		const auto text = make_text(100);
		const auto encrypted = encrypt(text);
		const std::string auth_error = "decrypt: secretbox authentication failed (nonce_len=24, ct_len=116)";

		CHECK(decode(encrypt(text, {3, 2, 1}), with_key()) == auth_error);
		CHECK(decode(encrypted, {true, std::nullopt}) == "decrypt: secretbox key is not configured");

		for (std::size_t len: {0, 1, 24, 39}) {
			CAPTURE(len);
			CHECK(decode(encrypted.substr(0, len), with_key()) ==
				  "decrypt: too short buffer for secretbox: " + std::to_string(len) + " bytes (need >= 40)");
		}
		CHECK(decode(encrypted.substr(0, 40), with_key()) ==
			  "decrypt: secretbox authentication failed (nonce_len=24, ct_len=16)");

		for (std::size_t pos: {0, 23, 24, 39, 40, 139}) {
			CAPTURE(pos);
			auto damaged = encrypted;
			damaged[pos] ^= 1;
			CHECK(decode(damaged, with_key()) == auth_error);
		}
	}

	TEST_CASE("limit for the decompressed data")
	{
		const auto text = make_text(200000);
		const auto sized = compress(text), unsized = compress(text, false);

		for (const auto &in: {sized, unsized}) {
			CHECK((decode(in, without_key(true, text.size())) == text));
			CHECK((decode(encrypt(in), with_key(true, text.size())) == text));
		}

		CHECK(decode(sized, without_key(true, text.size() - 1)) ==
			  "decompress: declared decompressed size 200000 exceeds limit 199999");
		CHECK(decode(unsized, without_key(false, text.size() - 1)) ==
			  "decompress: decompressed size exceeds limit 199999");
		CHECK(decode(encrypt(unsized), with_key(false, text.size() - 1)) ==
			  "decompress: decompressed size exceeds limit 199999");

		/* Other data are as large as the input, which has its own limit */
		CHECK((decode(text, without_key(false, 1)) == text));
		CHECK((decode(encrypt(text), with_key(false, 1)) == text));
	}

	TEST_CASE("data that cannot be decompressed")
	{
		const auto text = make_text(1000);
		const auto frame = compress(text);
		const std::string bad_frame = "decompress: decompression error: Unknown frame descriptor";
		const std::string truncated = "decompress: truncated zstd input: the frame is incomplete";

		/* Must be compressed but it is not */
		CHECK(decode(text, without_key(true)) == bad_frame);
		CHECK(decode(encrypt(text), with_key(true)) == bad_frame);
		CHECK(decode("", without_key(true)) == truncated);
		CHECK(decode(encrypt(""), with_key(true)) == truncated);

		/* Only looks like it is compressed */
		CHECK(decode(frame.substr(0, 4), without_key()) == truncated);
		CHECK(decode(frame.substr(0, 4) + text, without_key()).compare(0, 12, "decompress: ") == 0);

		CHECK(decode(frame.substr(0, frame.size() - 1), without_key()) == truncated);
		CHECK(decode(encrypt(frame.substr(0, frame.size() / 2)), with_key()) == truncated);
		CHECK(decode(frame + "\n", without_key()) == bad_frame);
		CHECK(decode(frame + text, without_key()) == bad_frame);
	}

	TEST_CASE("several frames")
	{
		const auto text = make_text(100000);
		const auto frames = compress(text) + compress(text, false) + compress("") + compress(text);
		/* Its content is ignored, tools like pzstd use it for their own data */
		const std::string skippable{"\x50\x2a\x4d\x18\x04\0\0\0abcd", 12};

		CHECK((decode(frames, without_key()) == text + text + text));
		CHECK((decode(frames, without_key(false, text.size() * 3)) == text + text + text));
		/* The first frame declares only its own size */
		CHECK(decode(frames, without_key(false, text.size() * 3 - 1)) ==
			  "decompress: decompressed size exceeds limit 299999");

		CHECK((decode(compress(text) + skippable, without_key()) == text));
		CHECK((decode(skippable + compress(text), without_key(true)) == text));
		/* No magic of a compressed frame, so the flag is needed */
		CHECK((decode(skippable + compress(text), without_key()) == skippable + compress(text)));
	}

	TEST_CASE("key from a secret")
	{
		const auto hash_of = [](const std::string &raw) {
			secretbox_key key;
			crypto_generichash(key.data(), key.size(),
							   reinterpret_cast<const unsigned char *>(raw.data()), raw.size(),
							   nullptr, 0);
			return key;
		};
		const std::string raw = "0123456789abcdefghijklmnopqrstu\xff";
		const std::vector<std::pair<std::string, std::string>> cases{
			{"303132333435363738396162636465666768696a6b6c6d6e6f707172737475ff", raw},
			{"303132333435363738396162636465666768696A6B6C6D6E6F707172737475FF", raw},
			{"MDEyMzQ1Njc4OWFiY2RlZmdoaWprbG1ub3BxcnN0df8=", raw},
			/* Even a short string is decoded if it can be */
			{"abcd", "\xab\xcd"},
			{"abc", "\x69\xb7"},
			{"word", "\xc2\x8a\xdd"},
			/* Neither of them */
			{"not an encoded key!", "not an encoded key!"},
			{"====", "===="},
			{"a_b", "a_b"},
		};

		for (const auto &c: cases) {
			CAPTURE(c.first);
			auto key = derive_secretbox_key(c.first);
			REQUIRE(key);
			CHECK((*key == hash_of(c.second)));
		}

		CHECK_FALSE(derive_secretbox_key(""));
	}

	/* Gives access to the errors that are logged during its life */
	struct error_log {
		rspamd_logger_t *previous = rspamd_log_default_logger();
		rspamd_mempool_t *pool = rspamd_mempool_new(rspamd_mempool_suggest_size(), "test", 0);
		rspamd_logger_t *logger;

		error_log()
		{
			struct rspamd_config cfg{};
			cfg.log_type = RSPAMD_LOG_CONSOLE;
			cfg.log_level = G_LOG_LEVEL_CRITICAL;
			cfg.log_error_elts = 10;
			cfg.log_error_elt_maxlen = 1000;
			logger = rspamd_log_open_specific(pool, &cfg, "test", -1, -1);
		}

		~error_log()
		{
			rspamd_log_close(logger);
			rspamd_log_set_default_logger(previous);
			rspamd_mempool_delete(pool);
		}

		error_log(const error_log &) = delete;
		error_log &operator=(const error_log &) = delete;

		auto messages() const -> std::vector<std::string>
		{
			std::vector<std::string> res;
			auto *lines = rspamd_log_errorbuf_export(logger);
			for (unsigned int i = 0; i < ucl_array_size(lines); i++) {
				res.emplace_back(ucl_object_tostring(ucl_object_lookup(ucl_array_find_index(lines, i), "message")));
			}
			ucl_object_unref(lines);

			return res;
		}
	};

	TEST_CASE("interface for the maps")
	{
		struct rspamd_map map{};
		struct rspamd_map_backend bk{};
		struct rspamd_map_payload payload;
		GError *err = nullptr;
		const auto text = make_text(1000);
		const auto compressed = compress(text);
		const auto encrypted = encrypt(compressed);

		/* Nothing of it may be left after an error */
		memset(&payload, 0xff, sizeof(payload));
		rspamd_strlcpy(map.tag, "test", sizeof(map.tag));
		bk.map = &map;
		bk.uri = (char *) "http://user:password@test";
		bk.uri_log = (char *) "http://test";

		/* The reason why data cannot be decrypted is only logged */
		bk.is_encrypted = TRUE;
		{
			const error_log log;
			CHECK_FALSE(rspamd_map_payload_decode(&bk, encrypted.data(), encrypted.size(), 0, &payload, &err));
			CHECK(log.messages() == std::vector<std::string>{"http://test: secretbox key is not configured"});
		}
		REQUIRE(err != nullptr);
		CHECK(err->code == RSPAMD_MAP_PAYLOAD_ERROR_DECRYPT);
		CHECK(std::string{err->message} == "cannot decrypt data");
		g_clear_error(&err);
		CHECK(payload.data == nullptr);
		CHECK(payload.len == 0);
		REQUIRE(payload.storage == nullptr);
		/* There is nothing to release after an error, but it is allowed */
		rspamd_map_payload_free(&payload);

		/* Plain data stay where they are, there is nothing to free */
		bk.is_encrypted = FALSE;
		REQUIRE(rspamd_map_payload_decode(&bk, text.data(), text.size(), 0, &payload, &err));
		CHECK(payload.data == text.data());
		CHECK(payload.len == text.size());
		CHECK_FALSE(payload.decompressed);
		CHECK(payload.storage == nullptr);
		rspamd_map_payload_free(&payload);

		/* The same data are an error if they must be compressed */
		bk.is_compressed = TRUE;
		CHECK_FALSE(rspamd_map_payload_decode(&bk, text.data(), text.size(), 0, &payload, &err));
		REQUIRE(err != nullptr);
		CHECK(err->code == RSPAMD_MAP_PAYLOAD_ERROR_DECOMPRESS);
		CHECK(std::string{err->message} ==
			  "cannot decompress data: decompression error: Unknown frame descriptor");
		g_clear_error(&err);
		bk.is_compressed = FALSE;

		bk.is_encrypted = TRUE;
		bk.has_secretbox_key = TRUE;
		memcpy(bk.secretbox_key, test_key.data(), test_key.size());
		REQUIRE(rspamd_map_payload_decode(&bk, encrypted.data(), encrypted.size(), 0, &payload, &err));
		CHECK((std::string{payload.data, payload.len} == text));
		CHECK(payload.decompressed);
		CHECK(payload.compressed_len == compressed.size());
		CHECK(payload.secret);
		rspamd_map_payload_free(&payload);
		CHECK(payload.data == nullptr);
		CHECK(payload.len == 0);
		/* The second time does nothing */
		rspamd_map_payload_free(&payload);

		CHECK_FALSE(rspamd_map_payload_decode(&bk, encrypted.data(), encrypted.size(), 10, &payload, &err));
		REQUIRE(err != nullptr);
		CHECK(err->code == RSPAMD_MAP_PAYLOAD_ERROR_DECOMPRESS);
		CHECK(std::string{err->message} ==
			  "cannot decompress data: declared decompressed size 1000 exceeds limit 10");
		g_clear_error(&err);
	}
}

#endif
