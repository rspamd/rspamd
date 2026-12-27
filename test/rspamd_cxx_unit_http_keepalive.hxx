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

/* Client connections in the keepalive pool: who may take them and when */

#ifndef RSPAMD_CXX_UNIT_HTTP_KEEPALIVE_HXX
#define RSPAMD_CXX_UNIT_HTTP_KEEPALIVE_HXX

#define DOCTEST_CONFIG_IMPLEMENTATION_IN_DLL
#include "doctest/doctest.h"

#include "libserver/http/http_connection.h"
#include "libserver/http/http_context.h"
#include "libserver/http/http_message.h"
#include "libserver/http/http_private.h"
#include "libcryptobox/keypair.h"
#include "libutil/addr.h"
#include "rspamd_test_fake_time.hxx"
#include "libutil/util.h"
#include "contrib/libev/ev.h"

#include <sys/socket.h>
#include <unistd.h>
#include <cerrno>
#include <cstring>
#include <string>

namespace http_keepalive_test {

struct user_state {
	int errors = 0;
	int finishes = 0;
};

static void
user_error(struct rspamd_http_connection *conn, GError *)
{
	static_cast<user_state *>(conn->ud)->errors++;
}

/* All users release their reference here, the pool has its own one */
static int
user_finish(struct rspamd_http_connection *conn, struct rspamd_http_message *)
{
	static_cast<user_state *>(conn->ud)->finishes++;
	rspamd_http_connection_unref(conn);

	return 0;
}

static int
other_finish(struct rspamd_http_connection *conn, struct rspamd_http_message *)
{
	static_cast<user_state *>(conn->ud)->finishes += 100;
	rspamd_http_connection_unref(conn);

	return 0;
}

static int
other_body(struct rspamd_http_connection *, struct rspamd_http_message *, const char *, gsize)
{
	return 0;
}

/* A server that lets the client keep the connection */
static int
server_finish(struct rspamd_http_connection *conn, struct rspamd_http_message *msg)
{
	auto *replies = static_cast<int *>(conn->ud);

	if (msg->type == HTTP_REQUEST) {
		rspamd_http_connection_reset(conn);

		auto *reply = rspamd_http_new_message(HTTP_RESPONSE);
		reply->code = 200;
		rspamd_http_message_add_header(reply, "Connection", "keep-alive");
		rspamd_http_message_set_body(reply, "ok", 2);
		rspamd_http_connection_write_message(conn, reply, nullptr, "text/plain",
											 replies, 1000.0);
	}
	else {
		(*replies)++;
	}

	return 0;
}

static void
server_error(struct rspamd_http_connection *, GError *)
{
}

struct keepalive_fixture {
	static constexpr const char *host = "example.com";
	struct ev_loop *loop = nullptr;
	struct rspamd_http_context *ctx = nullptr;
	struct rspamd_http_connection *conn = nullptr;
	rspamd_inet_addr_t *addr = nullptr;
	int remote_fd = -1;
	user_state state;

	explicit keepalive_fixture(double read_timeout = 0)
	{
		loop = ev_loop_new(EVFLAG_AUTO);
		REQUIRE(loop != nullptr);

		struct rspamd_http_context_cfg cfg;
		memset(&cfg, 0, sizeof(cfg));
		cfg.keepalive_interval = 65.0;
		cfg.read_timeout = read_timeout;
		ctx = rspamd_http_context_create_config(&cfg, loop, nullptr);
		REQUIRE(ctx != nullptr);

		constexpr const char addr_str[] = "127.0.0.1:80";
		REQUIRE(rspamd_parse_inet_address(&addr, addr_str, sizeof(addr_str) - 1,
										  RSPAMD_INET_ADDRESS_PARSE_DEFAULT));

		int fds[2];
		REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
		remote_fd = fds[1];
		rspamd_socket_nonblocking(fds[0]);
		rspamd_socket_nonblocking(remote_fd);

		conn = rspamd_http_connection_new_client_socket(ctx, nullptr,
														user_error, user_finish,
														RSPAMD_HTTP_CLIENT_SIMPLE | RSPAMD_HTTP_CLIENT_KEEP_ALIVE,
														fds[0]);
		REQUIRE(conn != nullptr);
		rspamd_http_connection_own_socket(conn);
		rspamd_http_context_prepare_keepalive(ctx, conn, addr, host, 0);
	}

	~keepalive_fixture()
	{
		rspamd_http_context_free(ctx);
		rspamd_inet_address_free(addr);
		close(remote_fd);
		ev_loop_destroy(loop);
	}

	keepalive_fixture(const keepalive_fixture &) = delete;
	keepalive_fixture &operator=(const keepalive_fixture &) = delete;

	void run()
	{
		for (int i = 0; i < 8; i++) {
			ev_run(loop, EVRUN_NOWAIT);
		}
	}

	void request(struct rspamd_http_connection *c, user_state *ud, size_t body_len = 0,
				 struct rspamd_cryptobox_pubkey *key = nullptr, double timeout = 1000.0)
	{
		auto *msg = rspamd_http_message_from_url("http://example.com/");
		REQUIRE(msg != nullptr);

		if (body_len > 0) {
			std::string body(body_len, 'x');
			rspamd_http_message_set_body(msg, body.data(), body.size());
		}

		if (key) {
			msg->peer_key = rspamd_pubkey_ref(key);
		}

		REQUIRE(rspamd_http_connection_write_message(c, msg, host, nullptr, ud, timeout));
		run();
	}

	/* With a clock the timer of the connection expires before the reply is read */
	void reply(const std::string &tail = "", rspamd_test::fake_clock *clk = nullptr)
	{
		auto data = "HTTP/1.1 200 OK\r\nConnection: keep-alive\r\n"
					"Content-Length: 2\r\n\r\nok" +
					tail;
		REQUIRE(write(remote_fd, data.data(), data.size()) == (ssize_t) data.size());
		if (clk) {
			clk->advance(2.0);
		}
		run();
	}

	struct rspamd_http_connection *reuse()
	{
		return rspamd_http_connection_reuse_keepalive(ctx, nullptr,
													  user_error, user_finish,
													  addr, host, 0);
	}

	/* Reads all that was sent, returns true if the connection is closed */
	bool drain(size_t &len)
	{
		static char buf[65536];
		ssize_t r;
		len = 0;

		while ((r = read(remote_fd, buf, sizeof(buf))) > 0) {
			len += r;
		}

		return r == 0 || errno != EAGAIN;
	}
};

}// namespace http_keepalive_test

TEST_SUITE("http_keepalive")
{
	TEST_CASE("a reused connection belongs to its new user")
	{
		using namespace http_keepalive_test;
		keepalive_fixture t;
		size_t len;

		/* The proxy and Lua scripts of one worker have the same pool */
		t.conn->body_handler = other_body;
		t.conn->finish_handler = other_finish;
		rspamd_http_connection_set_max_size(t.conn, 100);
		t.request(t.conn, &t.state);
		t.reply();
		REQUIRE(t.state.finishes == 100);
		CHECK_FALSE(t.drain(len));

		user_state next;
		auto *conn = t.reuse();
		REQUIRE(conn == t.conn);
		CHECK(conn->body_handler == nullptr);
		CHECK(conn->max_size == 0);

		/* It is not in the pool while it is in use */
		CHECK(t.reuse() == nullptr);

		t.request(conn, &next);
		CHECK_FALSE(t.drain(len));
		CHECK(len > 0);
		t.reply();
		CHECK(next.finishes == 1);
		CHECK(next.errors == 0);
		CHECK(t.state.finishes == 100);
	}

	TEST_CASE("a plain request may follow an encrypted one")
	{
		using namespace http_keepalive_test;
		keepalive_fixture t;
		int replies = 0;

		auto *kp = rspamd_keypair_new(RSPAMD_KEYPAIR_KEX);
		unsigned int pk_len;
		const auto *pk_data = rspamd_keypair_component(kp, RSPAMD_KEYPAIR_COMPONENT_PK, &pk_len);
		auto *pk = rspamd_pubkey_from_bin(pk_data, pk_len, RSPAMD_KEYPAIR_KEX);
		REQUIRE(pk != nullptr);

		/* Only the client side is reused here */
		auto serve = [&]() {
			auto *server = rspamd_http_connection_new_server(t.ctx, t.remote_fd, nullptr,
															 server_error, server_finish, 0);
			rspamd_http_connection_set_key(server, kp);
			rspamd_http_connection_read_message(server, &replies, 1000.0);

			return server;
		};

		auto *server = serve();
		t.request(t.conn, &t.state, 10, pk);
		REQUIRE(replies == 1);
		REQUIRE(t.state.finishes == 1);
		CHECK(rspamd_http_connection_is_encrypted(server));
		rspamd_http_connection_unref(server);
		server = serve();

		user_state next;
		auto *conn = t.reuse();
		REQUIRE(conn == t.conn);
		t.request(conn, &next);
		CHECK(replies == 2);
		CHECK(next.finishes == 1);
		CHECK(next.errors == 0);

		rspamd_http_connection_unref(server);
		rspamd_pubkey_unref(pk);
		rspamd_keypair_unref(kp);
	}

	TEST_CASE("a connection is not kept after a reply to a half-sent request")
	{
		using namespace http_keepalive_test;
		keepalive_fixture t;
		size_t len;
		constexpr size_t body_len = 16 * 1024 * 1024;

		/* More than a socket takes, so the end of the request is not sent yet */
		t.request(t.conn, &t.state, body_len);
		t.reply();
		REQUIRE(t.state.finishes == 1);
		CHECK(t.state.errors == 0);
		CHECK(t.reuse() == nullptr);

		/* The server must not wait for the rest of the body */
		CHECK(t.drain(len));
		CHECK(len < body_len);
	}

	TEST_CASE("a half-sent request is not forgotten if the timer reads the reply")
	{
		using namespace http_keepalive_test;
		keepalive_fixture t;
		rspamd_test::fake_clock clk(1000.0, t.loop);

		t.request(t.conn, &t.state, 16 * 1024 * 1024, nullptr, 1.0);
		t.reply("", &clk);
		REQUIRE(t.state.finishes == 1);
		CHECK(t.state.errors == 0);
		CHECK(t.reuse() == nullptr);
	}

	TEST_CASE("data after a reply that the timer reads is not an error of the request")
	{
		using namespace http_keepalive_test;

		for (const auto *tail: {"X", "HTTP/1.1 200 OK\r\n\r\n"}) {
			CAPTURE(tail);
			keepalive_fixture t;
			rspamd_test::fake_clock clk(1000.0, t.loop);

			t.request(t.conn, &t.state, 0, nullptr, 1.0);
			t.reply(tail, &clk);
			CHECK(t.state.finishes == 1);
			CHECK(t.state.errors == 0);
			CHECK(t.reuse() == nullptr);
		}
	}

	TEST_CASE("a reused connection has the configured timeouts")
	{
		using namespace http_keepalive_test;
		keepalive_fixture t(1.0);
		rspamd_test::fake_clock clk(1000.0, t.loop);

		rspamd_http_connection_set_timeouts(t.conn, 0, 0, 0, 1000.0);
		t.request(t.conn, &t.state);
		t.reply();
		REQUIRE(t.state.finishes == 1);

		user_state next;
		auto *conn = t.reuse();
		REQUIRE(conn == t.conn);
		t.request(conn, &next);
		clk.advance(2.0);
		t.run();
		CHECK(next.finishes == 0);
		CHECK(next.errors == 1);
		rspamd_http_connection_unref(conn);
	}
}

#endif
