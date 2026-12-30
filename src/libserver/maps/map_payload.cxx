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
#include "map_payload.hxx"
#include "map_private.h"
#include "libcryptobox/cryptobox.h"
#include "libutil/compression.h"
#include "libutil/str_util.h"

#include "contrib/fmt/include/fmt/format.h"

#include <algorithm>
#include <string>
#include <utility>
#include <vector>

#include <sodium.h>

namespace rspamd::maps {

static_assert(RSPAMD_MAP_SECRETBOX_KEY_LEN == crypto_secretbox_KEYBYTES);

using namespace std::string_view_literals;

auto buffer_deleter::operator()(rspamd_fstring_t *buf) const -> void
{
	if (secret) {
		/* The unused rest of the buffer may have old secrets from the heap */
		rspamd_explicit_memzero(buf->str, buf->allocated);
	}

	rspamd_fstring_free(buf);
}

static auto to_bytes(std::string_view in) -> const unsigned char *
{
	return reinterpret_cast<const unsigned char *>(in.data());
}

static auto decrypt_error(std::string &&reason)
{
	return tl::make_unexpected(util::error{std::move(reason), RSPAMD_MAP_PAYLOAD_ERROR_DECRYPT});
}

/* The nonce goes first, then the authentication tag and the data */
static constexpr std::size_t nonce_len = crypto_secretbox_NONCEBYTES;
static constexpr std::size_t tag_len = crypto_secretbox_MACBYTES;

static auto decrypt(std::string_view in, secretbox_key_view key) -> tl::expected<buffer_ptr, util::error>
{
	if (in.size() < nonce_len + tag_len) {
		return decrypt_error(fmt::format("too short buffer for secretbox: {} bytes (need >= {})",
										 in.size(), nonce_len + tag_len));
	}

	const auto nonce = in.substr(0, nonce_len);
	const auto sealed = in.substr(nonce_len);

	auto out = buffer_ptr{rspamd_fstring_sized_new(sealed.size() - tag_len), buffer_deleter{true}};
	out->len = sealed.size() - tag_len;

	if (crypto_secretbox_open_easy(reinterpret_cast<unsigned char *>(out->str),
								   to_bytes(sealed), sealed.size(),
								   to_bytes(nonce), key.data()) != 0) {
		return decrypt_error(fmt::format("secretbox authentication failed (nonce_len={}, ct_len={})",
										 nonce_len, sealed.size()));
	}

	return out;
}

static auto decompress(std::string_view in, std::size_t max_size, bool secret)
	-> tl::expected<buffer_ptr, util::error>
{
	GError *err = nullptr;
	auto out = buffer_ptr{
		rspamd_zstd_decompress_complete(nullptr, in.data(), in.size(), max_size, &err),
		buffer_deleter{secret}};

	if (!out) {
		auto reason = std::string{err->message};
		g_error_free(err);

		return tl::make_unexpected(util::error{std::move(reason), RSPAMD_MAP_PAYLOAD_ERROR_DECOMPRESS});
	}

	return out;
}

static auto is_zstd_frame(std::string_view in) -> bool
{
	return in.substr(0, 4) == "\x28\xB5\x2F\xFD"sv;
}

auto decode_payload(std::string_view in, const decode_options &opts) noexcept
	-> tl::expected<payload, util::error>
{
	payload res{in, nullptr, std::nullopt};

	const auto replace_with = [&res](buffer_ptr &&next) {
		res.data = {next->str, next->len};
		res.storage = std::move(next);
	};

	if (opts.encrypted) {
		if (!opts.key) {
			return decrypt_error("secretbox key is not configured");
		}

		auto decrypted = decrypt(in, *opts.key);

		if (!decrypted) {
			return tl::make_unexpected(std::move(decrypted.error()));
		}

		replace_with(std::move(*decrypted));
	}

	if (opts.compressed || is_zstd_frame(res.data)) {
		auto decompressed = decompress(res.data, opts.max_size, opts.encrypted);

		if (!decompressed) {
			return tl::make_unexpected(std::move(decompressed.error()));
		}

		res.compressed_size = res.data.size();
		replace_with(std::move(*decompressed));
	}

	return res;
}

auto derive_secretbox_key(std::string_view secret) noexcept -> std::optional<secretbox_key>
{
	if (secret.empty()) {
		return std::nullopt;
	}

	/* Enough for any encoding and for base64 decoders that write whole words */
	std::vector<unsigned char> decoded(secret.size() / 4 * 3 + 11);
	gsize decoded_len = 0;

	const auto is_hex = secret.size() % 2 == 0 &&
						std::all_of(secret.begin(), secret.end(), [](char c) { return g_ascii_isxdigit(c); });

	if (is_hex) {
		decoded_len = rspamd_decode_hex_buf(secret.data(), secret.size(), decoded.data(), decoded.size());
	}

	const auto is_encoded = is_hex ||
							(rspamd_cryptobox_base64_is_valid(secret.data(), secret.size()) &&
							 rspamd_cryptobox_base64_decode(secret.data(), secret.size(),
															decoded.data(), &decoded_len));

	/* As in lua_secretbox, which does not decode its secret, however */
	secretbox_key key;
	crypto_generichash(key.data(), key.size(),
					   is_encoded ? decoded.data() : to_bytes(secret),
					   is_encoded ? decoded_len : secret.size(),
					   nullptr, 0);
	rspamd_explicit_memzero(decoded.data(), decoded.size());

	return key;
}

}// namespace rspamd::maps

gboolean
rspamd_map_payload_decode(const struct rspamd_map_backend *bk,
						  const void *in, gsize inlen, gsize max_size,
						  struct rspamd_map_payload *out, GError **err)
{
	const auto *map = bk->map;
	rspamd::maps::decode_options opts;

	memset(out, 0, sizeof(*out));
	opts.encrypted = bk->is_encrypted;
	opts.compressed = bk->is_compressed;
	opts.max_size = max_size;

	if (bk->has_secretbox_key) {
		opts.key = rspamd::maps::secretbox_key_view{bk->secretbox_key};
	}

	if (opts.encrypted) {
		msg_debug_map("%s: attempting secretbox decrypt of %z bytes", bk->uri_log, inlen);
	}

	auto res = rspamd::maps::decode_payload({static_cast<const char *>(in), inlen}, opts);

	if (!res) {
		const auto quark = g_quark_from_static_string("rspamd-map-payload");
		const auto code = res.error().error_code;
		const auto *reason = res.error().error_message.data();

		if (code == RSPAMD_MAP_PAYLOAD_ERROR_DECRYPT) {
			msg_err_map("%s: %s", bk->uri_log, reason);
			g_set_error(err, quark, code, "cannot decrypt data");
		}
		else {
			g_set_error(err, quark, code, "cannot decompress data: %s", reason);
		}

		return FALSE;
	}

	out->data = const_cast<char *>(res->data.data());
	out->len = res->data.size();
	out->decompressed = res->compressed_size.has_value();
	out->compressed_len = res->compressed_size.value_or(0);
	out->secret = res->storage.get_deleter().secret;
	out->storage = res->storage.release();

	return TRUE;
}

void rspamd_map_payload_free(struct rspamd_map_payload *payload)
{
	const auto storage = rspamd::maps::buffer_ptr{
		payload->storage, rspamd::maps::buffer_deleter{payload->secret != FALSE}};
	memset(payload, 0, sizeof(*payload));
}

gboolean
rspamd_map_decode_secretbox_key(const char *in, gsize inlen,
								unsigned char out[RSPAMD_MAP_SECRETBOX_KEY_LEN])
{
	auto key = rspamd::maps::derive_secretbox_key({in, inlen});

	if (!key) {
		return FALSE;
	}

	memcpy(out, key->data(), key->size());
	rspamd_explicit_memzero(key->data(), key->size());

	return TRUE;
}
