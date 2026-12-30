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
#ifndef RSPAMD_MAP_PAYLOAD_HXX
#define RSPAMD_MAP_PAYLOAD_HXX

#include "config.h"
#include "map_payload.h"
#include "contrib/expected/expected.hpp"
#include "libutil/cxx/error.hxx"
#include "libutil/fstring.h"

#include <array>
#include <cstddef>
#include <memory>
#include <optional>
#include <span>
#include <string_view>

/*
 * Turns what a source of a map has sent into the content of this map: bytes in,
 * plain data out, with no files, no logging and no knowledge of a map.
 *
 * Like in the rest of the code, a failed allocation is fatal, thus `noexcept`.
 */
namespace rspamd::maps {

using secretbox_key = std::array<unsigned char, RSPAMD_MAP_SECRETBOX_KEY_LEN>;
using secretbox_key_view = std::span<const unsigned char, RSPAMD_MAP_SECRETBOX_KEY_LEN>;

struct buffer_deleter {
	/* Do not leave the content in the heap */
	bool secret = false;

	auto operator()(rspamd_fstring_t *buf) const -> void;
};

using buffer_ptr = std::unique_ptr<rspamd_fstring_t, buffer_deleter>;

struct decode_options {
	bool encrypted = false;
	/* Encrypted data are an error if there is none */
	std::optional<secretbox_key_view> key;
	/* Data that start as a zstd frame are decompressed without this flag too */
	bool compressed = false;
	/* Limit for the decompressed data, zero if there is none */
	std::size_t max_size = 0;
};

struct payload {
	/* Points to the input if that is plain, otherwise to `storage` */
	std::string_view data;
	buffer_ptr storage;
	/* How much data have been decompressed, if any */
	std::optional<std::size_t> compressed_size;
};

/* The code of an error is one of `enum rspamd_map_payload_error` */
auto decode_payload(std::string_view in, const decode_options &opts) noexcept
	-> tl::expected<payload, util::error>;

/* The secret can be hex, base64 or any other string, which is used as is */
auto derive_secretbox_key(std::string_view secret) noexcept -> std::optional<secretbox_key>;

}// namespace rspamd::maps

#endif
