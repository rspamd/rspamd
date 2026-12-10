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

/*
 * Lifecycle tests for the milter library. The library owns the transport
 * reference, so every way a connection ends (QUIT, EOF, timeout) has to reach
 * the close callback exactly once, and the finish callback only ever sees
 * complete messages. A message completed with TEMPFAIL, either from the
 * end-of-body callback or later from outside of the IO dispatch (as the proxy
 * does from a backend callback), must leave the connection usable for the
 * next transaction. A MAIL or CONNECT repeated without ABORT or QUIT_NC
 * replaces the previous state instead of leaking or mixing it. With the DATA
 * checkpoint enabled, an envelope the address parser did not accept still
 * reaches the owner as a DATA event: closing the connection instead would
 * hand the rest of the SMTP session to the MTA's default action. For the same
 * reason a refused DATA stays refused for whatever the client sends next in
 * that transaction, and a DATA repeated after CONTINUE is a new checkpoint.
 */

#ifndef RSPAMD_CXX_UNIT_MILTER_LIFECYCLE_HXX
#define RSPAMD_CXX_UNIT_MILTER_LIFECYCLE_HXX

#define DOCTEST_CONFIG_IMPLEMENTATION_IN_DLL
#include "doctest/doctest.h"

#include "libserver/milter.h"
#include "libmime/email_addr.h"
#include "libutil/addr.h"
#include "libutil/util.h"
#include "rspamd_test_fake_time.hxx"
#include "contrib/libev/ev.h"

#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>
#include <cerrno>
#include <cstring>
#include <string>
#include <vector>

namespace milter_lifecycle_test {

using namespace std::string_literals;

enum class eob_mode {
	tempfail_now,
	defer,
};

struct milter_state {
	eob_mode mode = eob_mode::defer;
	int finishes = 0;
	int data_events = 0;
	bool data_had_from = false;
	unsigned int data_rcpts = 0;
	uint64_t data_transaction = 0;
	enum rspamd_milter_reply data_action = RSPAMD_MILTER_CONTINUE;
	std::string data_reason;
	bool data_defer = false;
	int closes = 0;
	bool close_had_error = false;
	int close_code = 0;
	struct rspamd_milter_session *session = nullptr;
};

/* The library must keep its own copy of the reason, as the proxy frees it */
static bool
reply_data(milter_state *st, uint64_t transaction)
{
	rspamd_fstring_t *reason = st->data_reason.empty() ? nullptr : rspamd_fstring_new_init(st->data_reason.data(), st->data_reason.size());
	auto ret = rspamd_milter_reply_data(st->session, transaction, st->data_action, reason);

	if (reason) {
		memset(reason->str, 'X', reason->len);
		rspamd_fstring_free(reason);
	}

	return ret;
}

static void
on_finish(int fd, struct rspamd_milter_session *session, enum rspamd_milter_event event, void *ud)
{
	auto *st = static_cast<milter_state *>(ud);

	if (event == RSPAMD_MILTER_EVENT_DATA) {
		/* The owner has to answer every checkpoint, as the proxy does */
		st->data_events++;
		st->data_had_from = session->from != nullptr;
		st->data_rcpts = session->rcpts ? session->rcpts->len : 0;
		st->data_transaction = session->transaction;
		st->session = session;

		if (!st->data_defer) {
			reply_data(st, session->transaction);
		}

		return;
	}

	/* ABORT and RESET notifications carry no complete message */
	if (event != RSPAMD_MILTER_EVENT_EOM) {
		return;
	}

	st->finishes++;
	st->session = session;

	if (st->mode == eob_mode::tempfail_now) {
		rspamd_milter_send_tempfail(session);
	}
}

static void
on_close(int fd, struct rspamd_milter_session *session, void *ud, GError *err)
{
	auto *st = static_cast<milter_state *>(ud);
	st->closes++;
	st->session = nullptr;
	st->close_had_error = err != nullptr;
	st->close_code = err ? err->code : 0;
}

static std::string
milter_cmd(char cmd, const std::string &data = {})
{
	uint32_t len = htonl(data.size() + 1);
	std::string out(reinterpret_cast<const char *>(&len), sizeof(len));

	out += cmd;
	out += data;

	return out;
}

static std::string
milter_connect(const std::string &host, char family,
			   uint16_t port = 0, const std::string &addr = {})
{
	std::string data = host + '\0' + family;

	if (family != 'U') {
		uint16_t nport = htons(port);

		data.append(reinterpret_cast<const char *>(&nport), sizeof(nport));
		data += addr + '\0';
	}

	return milter_cmd('C', data);
}

static std::string
milter_message(const std::string &from)
{
	return milter_cmd('M', "<" + from + ">" + '\0') +
		   milter_cmd('R', "<rcpt@example.com>\0"s) +
		   milter_cmd('L', "Subject\0test\0"s) +
		   milter_cmd('N') +
		   milter_cmd('B', "hello\r\n") +
		   milter_cmd('E');
}

struct milter_fixture {
	struct ev_loop *loop = nullptr;
	int server_fd = -1;
	int client_fd = -1;
	milter_state state;

	explicit milter_fixture(bool data_checkpoint = false)
	{
		static struct rspamd_milter_context ctx;

		loop = ev_loop_new(EVFLAG_AUTO);
		REQUIRE(loop != nullptr);
		memset(&ctx, 0, sizeof(ctx));
		ctx.data_checkpoint = data_checkpoint;
		rspamd_milter_init_library(&ctx);

		int fds[2];
		REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
		server_fd = fds[0];
		client_fd = fds[1];
		rspamd_socket_nonblocking(server_fd);
		rspamd_socket_nonblocking(client_fd);
	}

	~milter_fixture()
	{
		/* Let the library see EOF and free a session a test left open */
		if (client_fd != -1) {
			close(client_fd);
			pump();
		}

		close(server_fd);
		ev_loop_destroy(loop);
	}

	milter_fixture(const milter_fixture &) = delete;
	milter_fixture &operator=(const milter_fixture &) = delete;

	void start(double timeout = 0.0)
	{
		/* The library works on its own dup of the descriptor */
		rspamd_milter_handle_socket(server_fd, timeout, nullptr, loop,
									on_finish, on_close, &state);
	}

	void send(const std::string &data)
	{
		REQUIRE(write(client_fd, data.data(), data.size()) == (ssize_t) data.size());
	}

	void pump()
	{
		for (int i = 0; i < 8; i++) {
			ev_run(loop, EVRUN_NOWAIT);
		}
	}

	/* All replies written so far: the command code and its data */
	std::vector<std::string> frames()
	{
		std::string buf;
		std::vector<std::string> out;
		char tmp[4096];
		ssize_t r;

		while ((r = read(client_fd, tmp, sizeof(tmp))) > 0) {
			buf.append(tmp, r);
		}

		size_t pos = 0;

		while (pos + sizeof(uint32_t) < buf.size()) {
			uint32_t len;

			memcpy(&len, buf.data() + pos, sizeof(len));
			len = ntohl(len);
			REQUIRE(len >= 1);
			REQUIRE(pos + sizeof(len) + len <= buf.size());
			out.emplace_back(buf, pos + sizeof(len), len);
			pos += sizeof(len) + len;
		}

		CHECK(pos == buf.size());

		return out;
	}

	/* Command codes of all replies written so far */
	std::string replies()
	{
		std::string cmds;

		for (const auto &frame: frames()) {
			cmds += frame[0];
		}

		return cmds;
	}
};

TEST_SUITE("milter_lifecycle")
{
	TEST_CASE("QUIT closes the connection through the close callback only")
	{
		milter_fixture t;
		t.start();
		t.send(milter_cmd('Q'));
		t.pump();
		CHECK(t.state.finishes == 0);
		CHECK(t.state.closes == 1);
		CHECK_FALSE(t.state.close_had_error);
	}

	TEST_CASE("EOF is reported once")
	{
		milter_fixture t;
		t.start();
		close(t.client_fd);
		t.client_fd = -1;
		t.pump();
		CHECK(t.state.finishes == 0);
		CHECK(t.state.closes == 1);
		CHECK(t.state.close_code == ECONNRESET);
	}

	TEST_CASE("timeout closes the connection once")
	{
		milter_fixture t;
		rspamd_test::fake_clock clk(1000.0, t.loop);
		t.start(5.0);
		t.pump();
		clk.advance(4.0);
		t.pump();
		CHECK(t.state.closes == 0);
		clk.advance(2.0);
		t.pump();
		CHECK(t.state.closes == 1);
		CHECK(t.state.close_code == ETIMEDOUT);
		clk.advance(10.0);
		t.pump();
		CHECK(t.state.closes == 1);
	}

	TEST_CASE("TEMPFAIL from the end-of-body callback keeps the connection")
	{
		milter_fixture t;
		t.state.mode = eob_mode::tempfail_now;
		t.start();
		t.send(milter_message("first@example.com"));
		t.pump();
		CHECK(t.state.finishes == 1);
		CHECK(t.replies() == "t");
		t.send(milter_message("second@example.com"));
		t.pump();
		CHECK(t.state.finishes == 2);
		CHECK(t.replies() == "t");
		CHECK(t.state.closes == 0);
		t.send(milter_cmd('Q'));
		t.pump();
		CHECK(t.state.closes == 1);
		CHECK_FALSE(t.state.close_had_error);
	}

	TEST_CASE("deferred TEMPFAIL resets the transaction and keeps the connection")
	{
		milter_fixture t;
		t.start();
		t.send(milter_message("first@example.com"));
		t.pump();
		REQUIRE(t.state.finishes == 1);
		REQUIRE(t.state.session != nullptr);
		CHECK(t.replies().empty());
		/* As the proxy does from a backend callback, outside of milter IO */
		rspamd_milter_send_tempfail(t.state.session);
		CHECK(t.state.session->from == nullptr);
		CHECK(t.state.session->rcpts == nullptr);
		t.pump();
		CHECK(t.replies() == "t");
		CHECK(t.state.closes == 0);
		t.send(milter_message("second@example.com"));
		t.pump();
		REQUIRE(t.state.finishes == 2);
		REQUIRE(t.state.session != nullptr);
		REQUIRE(t.state.session->rcpts != nullptr);
		CHECK(t.state.session->rcpts->len == 1);
		rspamd_milter_send_tempfail(t.state.session);
		t.pump();
		CHECK(t.replies() == "t");
		t.send(milter_cmd('Q'));
		t.pump();
		CHECK(t.state.closes == 1);
	}

	TEST_CASE("QUIT behind a queued reply drains it before closing")
	{
		milter_fixture t;
		t.state.mode = eob_mode::tempfail_now;
		t.start();
		t.send(milter_message("first@example.com") + milter_cmd('Q'));
		t.pump();
		CHECK(t.state.finishes == 1);
		CHECK(t.state.closes == 1);
		CHECK_FALSE(t.state.close_had_error);
		CHECK(t.replies() == "t");
	}

	TEST_CASE("MAIL without ABORT drops the unfinished transaction")
	{
		milter_fixture t;
		t.start();
		/* Two transactions are abandoned without ABORT */
		t.send(milter_cmd('M', "<first@example.com>\0SIZE=100\0"s) +
			   milter_cmd('R', "<rcpt1@example.com>\0NOTIFY=NEVER\0"s) +
			   milter_cmd('T') +
			   milter_cmd('L', "X-First\0yes\0"s));
		t.send(milter_cmd('M', "<second@example.com>\0BODY=8BITMIME\0"s));
		t.send(milter_cmd('M', "<third@example.com>\0"s) +
			   milter_cmd('R', "<rcpt3@example.com>\0"s) +
			   milter_cmd('L', "Subject\0test\0"s) +
			   milter_cmd('N') +
			   milter_cmd('B', "hello\r\n") +
			   milter_cmd('E'));
		t.pump();
		REQUIRE(t.state.finishes == 1);
		auto *session = t.state.session;
		REQUIRE(session != nullptr);
		REQUIRE(session->from != nullptr);
		CHECK(std::string(session->from->addr, session->from->addr_len) ==
			  "third@example.com");
		/* SIZE and BODY belonged to the abandoned transactions */
		CHECK(session->mail_esmtp_args == nullptr);
		REQUIRE(session->rcpts != nullptr);
		REQUIRE(session->rcpts->len == 1);
		auto *rcpt = static_cast<struct rspamd_email_address *>(
			g_ptr_array_index(session->rcpts, 0));
		CHECK(std::string(rcpt->addr, rcpt->addr_len) == "rcpt3@example.com");
		REQUIRE(session->rcpt_esmtp_args != nullptr);
		REQUIRE(session->rcpt_esmtp_args->len == 1);
		CHECK(g_ptr_array_index(session->rcpt_esmtp_args, 0) == nullptr);
		REQUIRE(session->message != nullptr);
		CHECK(std::string(session->message->str, session->message->len) ==
			  "Subject: test\r\n\r\nhello\r\n");
		rspamd_milter_send_tempfail(session);
		t.pump();
		CHECK(t.replies() == "t");
		/* The arguments of the current MAIL are kept */
		t.send(milter_cmd('M', "<fourth@example.com>\0SIZE=5\0"s) +
			   milter_cmd('R', "<rcpt4@example.com>\0"s) +
			   milter_cmd('E'));
		t.pump();
		REQUIRE(t.state.finishes == 2);
		session = t.state.session;
		REQUIRE(session != nullptr);
		REQUIRE(session->from != nullptr);
		CHECK(std::string(session->from->addr, session->from->addr_len) ==
			  "fourth@example.com");
		REQUIRE(session->mail_esmtp_args != nullptr);
		CHECK(g_hash_table_size(session->mail_esmtp_args) == 1);
		REQUIRE(session->rcpts != nullptr);
		CHECK(session->rcpts->len == 1);
		rspamd_milter_send_tempfail(session);
		t.pump();
		CHECK(t.replies() == "t");
		t.send(milter_cmd('Q'));
		t.pump();
		CHECK(t.state.closes == 1);
	}

	TEST_CASE("repeated CONNECT replaces the address")
	{
		milter_fixture t;
		t.start();
		t.send(milter_connect("mx1.example.com", '4', 25, "192.0.2.1") +
			   milter_connect("mx2.example.com", '6', 587, "2001:db8::1") +
			   milter_message("first@example.com"));
		t.pump();
		REQUIRE(t.state.finishes == 1);
		REQUIRE(t.state.session != nullptr);
		REQUIRE(t.state.session->addr != nullptr);
		CHECK(std::string(rspamd_inet_address_to_string(t.state.session->addr)) ==
			  "2001:db8::1");
		CHECK(rspamd_inet_address_get_port(t.state.session->addr) == 587);
		rspamd_milter_send_tempfail(t.state.session);
		t.pump();
		CHECK(t.replies() == "t");
		/* An unknown peer must not inherit the previous address */
		t.send(milter_connect("unknown", 'U') +
			   milter_message("second@example.com"));
		t.pump();
		REQUIRE(t.state.finishes == 2);
		REQUIRE(t.state.session != nullptr);
		CHECK(t.state.session->addr == nullptr);
		REQUIRE(t.state.session->hostname != nullptr);
		CHECK(std::string(t.state.session->hostname->str,
						  t.state.session->hostname->len) == "unknown");
		rspamd_milter_send_tempfail(t.state.session);
		t.pump();
		CHECK(t.replies() == "t");
		t.send(milter_cmd('Q'));
		t.pump();
		CHECK(t.state.closes == 1);
	}

	/*
	 * The finish callback owns a message until it is replied: a second end
	 * of body used to start another scan of the same proxy session, which
	 * freed the session under the first one.
	 */
	TEST_CASE("end of body before the previous reply is a protocol error")
	{
		milter_fixture t;
		t.start();
		t.send(milter_message("first@example.com") + milter_cmd('E'));
		t.pump();
		CHECK(t.state.finishes == 1);
		CHECK(t.state.closes == 1);
		CHECK(t.state.close_had_error);
		CHECK(t.state.close_code == EINVAL);
	}

	TEST_CASE("end of body after the previous reply starts a new message")
	{
		milter_fixture t;
		t.start();
		t.send(milter_message("first@example.com"));
		t.pump();
		REQUIRE(t.state.finishes == 1);
		REQUIRE(t.state.session != nullptr);
		rspamd_milter_send_tempfail(t.state.session);
		t.pump();
		CHECK(t.replies() == "t");
		/* ABORT does not end the pending end of body, the reply does */
		t.send(milter_message("second@example.com"));
		t.pump();
		REQUIRE(t.state.finishes == 2);
		t.send(milter_cmd('A') + milter_cmd('E'));
		t.pump();
		CHECK(t.state.finishes == 2);
		CHECK(t.state.closes == 1);
		CHECK(t.state.close_had_error);
	}

	/*
	 * The MTA forwards MAIL and RCPT arguments as the client typed them, and
	 * the SMTP grammar here is stricter than what MTAs accept.
	 */
	TEST_CASE("DATA checkpoint with an envelope that did not parse")
	{
		struct envelope_case {
			std::string name;
			std::string mail;
			std::string rcpt;
			bool has_from;
			unsigned int nrcpts;
		};
		const envelope_case cases[] = {
			{"parsed envelope", "<sender@example.com>\0"s, "<rcpt@example.com>\0"s, true, 1},
			{"sender without a domain", "<x>\0"s, "<rcpt@example.com>\0"s, false, 1},
			{"sender with an empty atom", "<a..b@example.com>\0"s, "<rcpt@example.com>\0"s, false, 1},
			/* What Postfix sends for the null sender of non-SMTP mail */
			{"empty sender string", "\0"s, "<rcpt@example.com>\0"s, false, 1},
			{"no sender argument", ""s, "<rcpt@example.com>\0"s, false, 1},
			{"postmaster as the only recipient", "<sender@example.com>\0"s, "<postmaster>\0"s, true, 0},
			{"neither sender nor recipient", "<x>\0"s, "<postmaster>\0"s, false, 0},
		};

		for (const auto &c: cases) {
			CAPTURE(c.name);
			milter_fixture t(true);
			t.start();
			t.send(milter_cmd('M', c.mail) + milter_cmd('R', c.rcpt) + milter_cmd('T'));
			t.pump();
			CHECK(t.state.data_events == 1);
			CHECK(t.state.data_had_from == c.has_from);
			CHECK(t.state.data_rcpts == c.nrcpts);
			CHECK(t.state.closes == 0);
			CHECK(t.replies() == "c");
			/* The message still completes on the same connection */
			t.send(milter_cmd('L', "Subject\0test\0"s) +
				   milter_cmd('N') +
				   milter_cmd('B', "hello\r\n") +
				   milter_cmd('E'));
			t.pump();
			REQUIRE(t.state.finishes == 1);
			REQUIRE(t.state.session != nullptr);
			CHECK(t.state.closes == 0);
			rspamd_milter_send_tempfail(t.state.session);
			t.pump();
			CHECK(t.replies() == "t");
			/* And so does the next transaction */
			t.send(milter_cmd('M', "<next@example.com>\0"s) +
				   milter_cmd('R', "<rcpt@example.com>\0"s) +
				   milter_cmd('T'));
			t.pump();
			CHECK(t.state.data_events == 2);
			CHECK(t.state.data_had_from);
			CHECK(t.state.closes == 0);
			CHECK(t.replies() == "c");
			t.send(milter_cmd('Q'));
			t.pump();
			CHECK(t.state.closes == 1);
			CHECK_FALSE(t.state.close_had_error);
		}
	}

	TEST_CASE("DATA checkpoint after message content is a protocol error")
	{
		milter_fixture t(true);
		t.start();
		t.send(milter_cmd('M', "<x>\0"s) +
			   milter_cmd('R', "<rcpt@example.com>\0"s) +
			   milter_cmd('L', "Subject\0test\0"s) +
			   milter_cmd('T'));
		t.pump();
		CHECK(t.state.data_events == 0);
		CHECK(t.state.closes == 1);
		CHECK(t.state.close_had_error);
		CHECK(t.state.close_code == EINVAL);
	}

	/*
	 * An MTA does not reset the SMTP transaction when a milter refuses DATA:
	 * the client may repeat DATA, add recipients, send an unknown verb or a
	 * new EHLO (forwarded as HELO, then ABORT), and none of that expects the
	 * milter to go away.
	 */
	TEST_CASE("refused DATA is repeated and keeps the connection")
	{
		enum rspamd_milter_reply action = RSPAMD_MILTER_REJECT;
		std::string reason, frame;
		bool with_abort = true;

		SUBCASE("reject with a reason")
		{
			reason = "blocked by policy";
			frame = "y554 5.7.1 blocked by policy\0"s;
		}
		SUBCASE("soft reject with a reason")
		{
			action = RSPAMD_MILTER_TEMPFAIL;
			reason = "try later";
			frame = "y451 4.7.1 try later\0"s;
		}
		SUBCASE("reject")
		{
			frame = "r";
		}
		SUBCASE("soft reject")
		{
			action = RSPAMD_MILTER_TEMPFAIL;
			frame = "t";
		}
		SUBCASE("reject, next MAIL without ABORT")
		{
			reason = "blocked by policy";
			frame = "y554 5.7.1 blocked by policy\0"s;
			with_abort = false;
		}
		SUBCASE("soft reject, next MAIL without ABORT")
		{
			action = RSPAMD_MILTER_TEMPFAIL;
			frame = "t";
			with_abort = false;
		}

		const std::vector<std::string> same{frame};
		milter_fixture t(true);
		t.state.data_action = action;
		t.state.data_reason = reason;
		t.start();
		t.send(milter_cmd('H', "first.example.com\0"s) +
			   milter_cmd('M', "<sender@example.com>\0"s) +
			   milter_cmd('R', "<rcpt@example.com>\0"s) +
			   milter_cmd('T'));
		t.pump();
		REQUIRE(t.state.data_events == 1);
		REQUIRE(t.state.session != nullptr);
		CHECK(t.frames() == same);

		/* DATA again: the same refusal and no second decision */
		t.send(milter_cmd('T'));
		t.pump();
		CHECK(t.frames() == same);
		CHECK(t.state.data_events == 1);
		CHECK(t.state.closes == 0);

		/* One more recipient does not revive the transaction */
		t.send(milter_cmd('R', "<other@example.com>\0NOTIFY=NEVER\0"s));
		t.pump();
		CHECK(t.frames().empty());
		REQUIRE(t.state.session != nullptr);
		CHECK(t.state.session->rcpts == nullptr);
		CHECK(t.state.session->rcpt_esmtp_args == nullptr);
		t.send(milter_cmd('D', "T"s) + milter_cmd('T'));
		t.pump();
		CHECK(t.frames() == same);
		CHECK(t.state.data_events == 1);

		t.send(milter_cmd('U', "FOO bar\0"s));
		t.pump();
		CHECK(t.frames().empty());
		CHECK(t.state.closes == 0);

		/* An MTA that ignored the refusal gets it again, nothing is scanned */
		t.send(milter_cmd('L', "Subject\0test\0"s) +
			   milter_cmd('N') +
			   milter_cmd('B', "hello\r\n"));
		t.pump();
		CHECK(t.frames().empty());
		REQUIRE(t.state.session != nullptr);
		CHECK((t.state.session->message == nullptr || t.state.session->message->len == 0));
		t.send(milter_cmd('E'));
		t.pump();
		CHECK(t.frames() == same);
		CHECK(t.state.finishes == 0);
		CHECK(t.state.data_events == 1);
		CHECK(t.state.closes == 0);

		if (with_abort) {
			/* EHLO inside a transaction: HELO first, ABORT after it */
			t.send(milter_cmd('H', "second.example.com\0"s));
			t.pump();
			CHECK(t.frames().empty());
			REQUIRE(t.state.session != nullptr);
			REQUIRE(t.state.session->helo != nullptr);
			CHECK(std::string(t.state.session->helo->str, t.state.session->helo->len) ==
				  "second.example.com");
			/* The refusal stands until the ABORT arrives */
			t.send(milter_cmd('T'));
			t.pump();
			CHECK(t.frames() == same);
			t.send(milter_cmd('A'));
			t.pump();
			CHECK(t.frames().empty());
		}

		/* The next transaction is an ordinary one */
		t.state.data_action = RSPAMD_MILTER_CONTINUE;
		t.state.data_reason.clear();
		t.send(milter_cmd('M', "<next@example.com>\0"s) +
			   milter_cmd('R', "<rcpt1@example.com>\0"s) +
			   milter_cmd('R', "<rcpt2@example.com>\0"s) +
			   milter_cmd('T'));
		t.pump();
		CHECK(t.state.data_events == 2);
		CHECK(t.state.data_had_from);
		CHECK(t.state.data_rcpts == 2);
		CHECK(t.replies() == "c");
		t.send(milter_cmd('L', "Subject\0test\0"s) +
			   milter_cmd('N') +
			   milter_cmd('B', "hello\r\n") +
			   milter_cmd('E'));
		t.pump();
		REQUIRE(t.state.finishes == 1);
		REQUIRE(t.state.session != nullptr);
		REQUIRE(t.state.session->from != nullptr);
		CHECK(std::string(t.state.session->from->addr, t.state.session->from->addr_len) ==
			  "next@example.com");
		REQUIRE(t.state.session->message != nullptr);
		CHECK(std::string(t.state.session->message->str, t.state.session->message->len) ==
			  "Subject: test\r\n\r\nhello\r\n");
		CHECK(t.state.closes == 0);
		rspamd_milter_send_tempfail(t.state.session);
		t.pump();
		CHECK(t.replies() == "t");
		t.send(milter_cmd('Q'));
		t.pump();
		CHECK(t.state.closes == 1);
		CHECK_FALSE(t.state.close_had_error);
	}

	TEST_CASE("negotiation after a refused DATA is a protocol error")
	{
		milter_fixture t(true);
		t.state.data_action = RSPAMD_MILTER_REJECT;
		t.start();
		t.send(milter_cmd('M', "<sender@example.com>\0"s) +
			   milter_cmd('R', "<rcpt@example.com>\0"s) +
			   milter_cmd('T'));
		t.pump();
		CHECK(t.replies() == "r");
		CHECK(t.state.closes == 0);
		t.send(milter_cmd('O', std::string(12, '\0')));
		t.pump();
		CHECK(t.replies().empty());
		CHECK(t.state.closes == 1);
		CHECK(t.state.close_code == EINVAL);
	}

	/*
	 * Another milter or a proxy filter may refuse the DATA this library let
	 * through; the client then retries DATA, possibly with more recipients.
	 */
	TEST_CASE("DATA repeated after CONTINUE is a new checkpoint")
	{
		milter_fixture t(true);
		t.state.data_defer = true;
		t.start();
		t.send(milter_cmd('M', "<sender@example.com>\0"s) +
			   milter_cmd('R', "<rcpt1@example.com>\0"s) +
			   milter_cmd('T'));
		t.pump();
		REQUIRE(t.state.data_events == 1);
		CHECK(t.state.data_rcpts == 1);
		CHECK(t.replies().empty());
		auto first = t.state.data_transaction;
		CHECK(reply_data(&t.state, first));
		t.pump();
		CHECK(t.replies() == "c");

		t.send(milter_cmd('R', "<rcpt2@example.com>\0"s) + milter_cmd('T'));
		t.pump();
		REQUIRE(t.state.data_events == 2);
		CHECK(t.state.data_had_from);
		CHECK(t.state.data_rcpts == 2);
		REQUIRE(t.state.closes == 0);
		auto second = t.state.data_transaction;
		CHECK(second != first);
		/* A late reply to the superseded event answers nothing */
		CHECK_FALSE(reply_data(&t.state, first));
		t.pump();
		CHECK(t.replies().empty());
		CHECK(reply_data(&t.state, second));
		t.pump();
		CHECK(t.replies() == "c");
		/* One reply for one DATA */
		CHECK_FALSE(reply_data(&t.state, second));
		CHECK_FALSE(reply_data(&t.state, first));
		t.pump();
		CHECK(t.replies().empty());

		/* A refusal of the new checkpoint is as sticky as any other */
		t.state.data_action = RSPAMD_MILTER_TEMPFAIL;
		t.send(milter_cmd('T'));
		t.pump();
		REQUIRE(t.state.data_events == 3);
		auto third = t.state.data_transaction;
		CHECK(third != second);
		CHECK(reply_data(&t.state, third));
		t.pump();
		CHECK(t.replies() == "t");
		t.send(milter_cmd('T'));
		t.pump();
		CHECK(t.replies() == "t");
		CHECK(t.state.data_events == 3);
		REQUIRE(t.state.closes == 0);
		CHECK_FALSE(reply_data(&t.state, third));
		t.send(milter_cmd('Q'));
		t.pump();
		CHECK(t.state.closes == 1);
		CHECK_FALSE(t.state.close_had_error);
	}

	TEST_CASE("DATA repeated after CONTINUE still completes the message")
	{
		milter_fixture t(true);
		t.start();
		t.send(milter_cmd('M', "<sender@example.com>\0"s) +
			   milter_cmd('R', "<rcpt@example.com>\0"s) +
			   milter_cmd('T') +
			   milter_cmd('T'));
		t.pump();
		CHECK(t.state.data_events == 2);
		CHECK(t.replies() == "cc");
		t.send(milter_cmd('L', "Subject\0test\0"s) +
			   milter_cmd('N') +
			   milter_cmd('B', "hello\r\n") +
			   milter_cmd('E'));
		t.pump();
		REQUIRE(t.state.finishes == 1);
		REQUIRE(t.state.session != nullptr);
		REQUIRE(t.state.session->rcpts != nullptr);
		CHECK(t.state.session->rcpts->len == 1);
		CHECK(t.state.closes == 0);
		rspamd_milter_send_tempfail(t.state.session);
		t.pump();
		CHECK(t.replies() == "t");
	}

	/* The MTA is blocked on the reply: nothing but the end of the transaction is legal */
	TEST_CASE("command before the reply to DATA is a protocol error")
	{
		for (const auto &next: {milter_cmd('T'), milter_cmd('R', "<other@example.com>\0"s), milter_cmd('E')}) {
			milter_fixture t(true);
			t.state.data_defer = true;
			t.start();
			t.send(milter_cmd('M', "<sender@example.com>\0"s) +
				   milter_cmd('R', "<rcpt@example.com>\0"s) +
				   milter_cmd('T') +
				   next);
			t.pump();
			CHECK(t.state.data_events == 1);
			CHECK(t.state.finishes == 0);
			CHECK(t.replies().empty());
			CHECK(t.state.closes == 1);
			CHECK(t.state.close_code == EINVAL);
		}
	}
}

}// namespace milter_lifecycle_test

#endif /* RSPAMD_CXX_UNIT_MILTER_LIFECYCLE_HXX */
