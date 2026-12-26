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
#ifndef RSPAMDCLIENT_HXX
#define RSPAMDCLIENT_HXX

#include "client_protocol.hxx"

#include <cstdint>
#include <functional>
#include <utility>

struct rspamd_http_context;
struct rspamd_http_message;

namespace rspamd::client {

struct response : reply {
	/* The message that was sent, if there was one */
	std::optional<std::string_view> input;
	/* nullptr if there was no HTTP reply */
	struct rspamd_http_message *msg;
	double start_time;
	/* Zero if the request has not been sent */
	double send_time;
};

/* Everything in a response, `result` too if it is not moved away, is valid
 * until the callback returns */
using callback = std::function<void(response &)>;

using header_list = std::vector<std::pair<std::string, std::string>>;

struct request_v2 {
	std::string_view path;
	const header_list &headers;
	/* nullptr for a command with no message */
	FILE *in;
	const char *filename;
	bool compressed;
	/* nullptr if not used */
	const char *dictionary;
	/* HTTP code 422 is a reply with the reason why a message is not learned, not a failure */
	bool learn = false;
	/* Send POST even if there is no message, as the command changes data */
	bool post = false;
};

struct request_v3 {
	std::string_view path;
	const ucl_object_t *metadata;
	FILE *in;
	bool compressed;
	bool msgpack;
};

/*
 * HTTP replies are not tagged, so a connection serves one request. Once that is
 * sent nobody but the connection itself owns it: it calls the callback exactly
 * once, with a reply or with an error, and destroys itself after that.
 */
class connection;

struct connection_deleter {
	auto operator()(connection *conn) const -> void;
};

using connection_ptr = std::unique_ptr<connection, connection_deleter>;

/**
 * Start connecting to a server
 * @param host name, IP address or a path to a unix socket
 * @param key public key of the server in base32, nullptr for no encryption
 * @return nullptr on failure, errno tells why
 */
auto connect(struct rspamd_http_context *http_ctx, const char *host, std::uint16_t port,
			 double timeout, const char *key) -> connection_ptr;

/* Nothing is sent and `cb` is never called if these return an error */
auto send(connection_ptr conn, const request_v2 &req, callback cb) -> tl::expected<void, util::error>;
auto send(connection_ptr conn, const request_v3 &req, callback cb) -> tl::expected<void, util::error>;

}// namespace rspamd::client

#endif
