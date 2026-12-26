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
#ifndef RSPAMD_CLIENT_PROTOCOL_HXX
#define RSPAMD_CLIENT_PROTOCOL_HXX

#include "config.h"
#include "ucl.h"
#include "contrib/expected/expected.hpp"
#include "libutil/cxx/error.hxx"
#include "libutil/fstring.h"

#include <cstdio>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

/*
 * The client side of the rspamd protocols v2 (one HTTP body, metadata in the
 * headers) and v3 (multipart in both directions): bytes in, plain data out,
 * with no connection and no event loop
 */
namespace rspamd::client {

/* Binds the function that releases a C object to its pointer */
template<auto release>
struct c_deleter {
	template<typename T>
	auto operator()(T *ptr) const -> void
	{
		release(ptr);
	}
};

using ucl_object_ptr = std::unique_ptr<ucl_object_t, c_deleter<ucl_object_unref>>;
/* An HTTP message takes it as its body with no copy */
using fstring_ptr = std::unique_ptr<rspamd_fstring_t, c_deleter<rspamd_fstring_free>>;

inline auto to_view(const rspamd_fstring_t *str) -> std::string_view
{
	return str ? std::string_view{str->str, str->len} : std::string_view{};
}

/* What a reply is decoded from; a header that is absent is not an empty one */
struct raw_reply {
	int code = 200;
	std::string_view status = {};
	std::optional<std::string_view> compression = {};
	std::optional<std::string_view> message_offset = {};
	std::optional<std::string_view> content_type = {};
	std::string_view body = {};
};

struct reply {
	tl::expected<ucl_object_ptr, util::error> result;
	/* The rewritten message, present with some of the errors as well. It points
	 * to the body of the raw reply or to `storage` */
	std::optional<std::string_view> body;
	std::vector<fstring_ptr> storage;
};

auto decode_reply_v2(const raw_reply &raw) -> reply;
/* The same for a learn command: with HTTP code 422 a server tells why a message is not learned */
auto decode_learn_reply_v2(const raw_reply &raw) -> reply;
/* Falls back to a single body if the server has not sent a multipart one */
auto decode_reply_v3(const raw_reply &raw) -> reply;

auto read_input(FILE *in) -> tl::expected<fstring_ptr, util::error>;

/* Does this look like data that is compressed already? */
auto is_zstd_frame(std::string_view data) -> bool;
auto zstd_compress(std::string_view data, std::string_view dictionary = {})
	-> tl::expected<fstring_ptr, util::error>;

/* An empty message is not sent, there is only the metadata part then */
auto make_request_body_v3(std::string_view boundary, const ucl_object_t *metadata, bool msgpack,
						  std::string_view message, bool compressed)
	-> tl::expected<fstring_ptr, util::error>;

}// namespace rspamd::client

#endif
