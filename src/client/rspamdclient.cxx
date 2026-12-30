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
#include "rspamdclient.hxx"
#include "libserver/http/http_connection.h"
#include "libserver/http/http_private.h"
#include "libserver/protocol_internal.h"
#include "libutil/util.h"
#include "ottery.h"
#include "contrib/fmt/include/fmt/format.h"

#include <cerrno>
#include <cstring>

#include <sys/mman.h>

namespace rspamd::client {

namespace {

using pubkey_ptr = std::unique_ptr<struct rspamd_cryptobox_pubkey, c_deleter<rspamd_pubkey_unref>>;
using keypair_ptr = std::unique_ptr<struct rspamd_cryptobox_keypair, c_deleter<rspamd_keypair_unref>>;
using http_message_ptr = std::unique_ptr<struct rspamd_http_message, c_deleter<rspamd_http_message_unref>>;
using http_connection_ptr = std::unique_ptr<struct rspamd_http_connection, c_deleter<rspamd_http_connection_unref>>;

auto find_header(struct rspamd_http_message *msg, const char *name) -> std::optional<std::string_view>
{
	const auto *tok = rspamd_http_message_find_header(msg, name);

	return tok ? std::make_optional<std::string_view>(tok->begin, tok->len) : std::nullopt;
}

auto compress_with_dictionary(std::string_view input, const char *dictionary) -> tl::expected<fstring_ptr, util::error>
{
	gsize len = 0;
	auto unmap = [&len](void *map) { munmap(map, len); };
	auto map = std::unique_ptr<void, decltype(unmap)>{
		rspamd_file_xmap(dictionary, PROT_READ, &len, TRUE), unmap};

	if (!map) {
		auto err = errno;
		return tl::make_unexpected(util::error{
			fmt::format("cannot open dictionary {}: {}", dictionary, strerror(err)), err});
	}

	return zstd_compress(input, {static_cast<const char *>(map.get()), len});
}

}// namespace

class connection {
public:
	using decoder = auto (*)(const raw_reply &) -> reply;

	connection(struct rspamd_http_context *http_ctx, int fd, double timeout);

	auto set_server_key(pubkey_ptr key) -> void;
	auto new_message(std::string_view path) const -> http_message_ptr;

	/* Reads the message to send, returns a view that lives as long as the connection */
	auto load_input(FILE *in) -> tl::expected<std::string_view, util::error>;

	static auto start(connection_ptr conn, http_message_ptr msg, const char *content_type,
					  decoder decode, callback cb) -> void;

private:
	auto on_finish(struct rspamd_http_message *msg) -> void;
	auto finish(reply &&rep, struct rspamd_http_message *msg) -> void;

	double timeout;
	pubkey_ptr server_key;
	keypair_ptr own_key;
	http_connection_ptr http;
	fstring_ptr input;
	decoder decode = nullptr;
	callback cb;
	bool request_sent = false;
	double start_time = 0;
	double send_time = 0;
};

connection::connection(struct rspamd_http_context *http_ctx, int fd, double timeout)
	: timeout(timeout)
{
	/* `ud` is reset when a connection is over: it does not exist anymore then */
	auto on_error = [](struct rspamd_http_connection *http, GError *err) {
		if (auto *self = static_cast<connection *>(http->ud)) {
			reply rep;
			rep.result = tl::make_unexpected(util::error{std::string{err->message}, err->code});
			self->finish(std::move(rep), nullptr);
		}
	};
	auto on_finish = [](struct rspamd_http_connection *http, struct rspamd_http_message *msg) {
		if (auto *self = static_cast<connection *>(http->ud)) {
			self->on_finish(msg);
		}
		return 0;
	};

	http.reset(rspamd_http_connection_new_client_socket(http_ctx, nullptr, on_error, on_finish, 0, fd));
	rspamd_http_connection_own_socket(http.get());
}

auto connection::set_server_key(pubkey_ptr key) -> void
{
	server_key = std::move(key);
	own_key.reset(rspamd_keypair_new(RSPAMD_KEYPAIR_KEX));
	rspamd_http_connection_set_key(http.get(), own_key.get());
}

auto connection::new_message(std::string_view path) const -> http_message_ptr
{
	auto msg = http_message_ptr{rspamd_http_new_message(HTTP_REQUEST)};

	rspamd_http_message_set_peer_key(msg.get(), server_key.get());

	if (path.empty() || path.front() != '/') {
		msg->url = rspamd_fstring_append(msg->url, "/", 1);
	}
	msg->url = rspamd_fstring_append(msg->url, path.data(), path.size());

	return msg;
}

auto connection::load_input(FILE *in) -> tl::expected<std::string_view, util::error>
{
	auto data = read_input(in);

	if (!data) {
		return tl::make_unexpected(data.error());
	}

	input = std::move(*data);

	return to_view(input.get());
}

auto connection::start(connection_ptr conn, http_message_ptr msg, const char *content_type,
					   decoder decode, callback cb) -> void
{
	auto *self = conn.release();

	self->decode = decode;
	self->cb = std::move(cb);
	self->start_time = rspamd_get_ticks(FALSE);
	/* A failure is reported by the error handler */
	rspamd_http_connection_write_message(self->http.get(), msg.release(), nullptr, content_type,
										 self, self->timeout);
}

auto connection::on_finish(struct rspamd_http_message *msg) -> void
{
	/* The first call means that the request is written */
	if (!request_sent) {
		request_sent = true;
		send_time = rspamd_get_ticks(FALSE);
		rspamd_http_connection_reset(http.get());
		rspamd_http_connection_read_message(http.get(), this, timeout);
		return;
	}

	auto raw = raw_reply{
		.code = msg->code,
		.status = to_view(msg->status),
		.compression = find_header(msg, COMPRESSION_HEADER),
		.message_offset = find_header(msg, MESSAGE_OFFSET_HEADER),
		.content_type = find_header(msg, "Content-Type"),
		.body = {msg->body_buf.begin, msg->body_buf.len},
	};
	finish(decode(raw), msg);
}

auto connection::finish(reply &&rep, struct rspamd_http_message *msg) -> void
{
	auto self = connection_ptr{this};

	http->ud = nullptr;

	auto resp = response{std::move(rep), std::nullopt, msg, start_time, send_time};
	if (input) {
		resp.input = to_view(input.get());
	}
	cb(resp);
}

auto connection_deleter::operator()(connection *conn) const -> void
{
	delete conn;
}

auto connect(struct rspamd_http_context *http_ctx, const char *host, std::uint16_t port,
			 double timeout, const char *key) -> connection_ptr
{
	auto fd = rspamd_socket(host, port, SOCK_STREAM, TRUE, FALSE, TRUE);

	if (fd == -1) {
		return nullptr;
	}

	auto conn = connection_ptr{new connection{http_ctx, fd, timeout}};

	if (key != nullptr) {
		auto server_key = pubkey_ptr{rspamd_pubkey_from_base32(key, 0, RSPAMD_KEYPAIR_KEX)};

		if (!server_key) {
			return nullptr;
		}

		conn->set_server_key(std::move(server_key));
	}

	return conn;
}

auto send(connection_ptr conn, const request_v2 &req, callback cb) -> tl::expected<void, util::error>
{
	auto msg = conn->new_message(req.path);
	auto compressed = req.compressed;

	if (req.post) {
		/* Otherwise the method depends on whether there is a body */
		msg->method = HTTP_POST;
	}

	if (req.in != nullptr) {
		auto input = conn->load_input(req.in);

		if (!input) {
			return tl::make_unexpected(input.error());
		}

		if (compressed) {
			auto packed = req.dictionary ? compress_with_dictionary(*input, req.dictionary) : zstd_compress(*input);

			if (!packed) {
				return tl::make_unexpected(packed.error());
			}

			rspamd_http_message_set_body_from_fstring_steal(msg.get(), packed->release());
		}
		else {
			compressed = is_zstd_frame(*input);
			rspamd_http_message_set_body_from_fstring_steal(msg.get(), rspamd_fstring_new_init(input->data(), input->size()));
		}
	}

	auto add_header = [&](const char *name, const char *value) {
		rspamd_http_message_add_header(msg.get(), name, value);
	};

	for (const auto &[name, value]: req.headers) {
		add_header(name.c_str(), value.c_str());
	}

	if (compressed) {
		add_header(COMPRESSION_HEADER, "zstd");
		add_header(CONTENT_ENCODING_HEADER, "zstd");
	}
	if (req.in != nullptr && req.compressed && req.dictionary) {
		/* (uint32_t) -1 in place of the real id, which has never been sent */
		add_header("Dictionary", "4294967295");
	}

	add_header("Filename", req.filename);
	add_header("Accept", "application/msgpack");

	connection::start(std::move(conn), std::move(msg), compressed ? "application/x-compressed" : "text/plain",
					  req.learn ? decode_learn_reply_v2 : decode_reply_v2, std::move(cb));

	return {};
}

auto send(connection_ptr conn, const request_v3 &req, callback cb) -> tl::expected<void, util::error>
{
	auto msg = conn->new_message(req.path);
	std::string_view message;

	if (req.in != nullptr) {
		auto input = conn->load_input(req.in);

		if (!input) {
			return tl::make_unexpected(input.error());
		}

		message = *input;
	}

	auto boundary = fmt::format("rspamc-v3-{:016x}-{:016x}", ottery_rand_uint64(), ottery_rand_uint64());
	auto body = make_request_body_v3(boundary, req.metadata, req.msgpack, message, req.compressed);

	if (!body) {
		return tl::make_unexpected(body.error());
	}

	rspamd_http_message_set_body_from_fstring_steal(msg.get(), body->release());

	/* This selects the envelope only: `application/json` or `application/msgpack`
	 * would give a v2 reply. The result has the same format as the metadata */
	rspamd_http_message_add_header(msg.get(), "Accept", "multipart/form-data");
	if (req.compressed) {
		rspamd_http_message_add_header(msg.get(), "Accept-Encoding", "zstd");
	}

	connection::start(std::move(conn), std::move(msg), fmt::format("multipart/form-data; boundary={}", boundary).c_str(),
					  decode_reply_v3, std::move(cb));

	return {};
}

}// namespace rspamd::client
