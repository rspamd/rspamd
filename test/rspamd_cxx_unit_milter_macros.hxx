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
 * The macros of a milter session and the request that is made of them. A
 * macro lives as long as the stage it came with: the ones of CONNECT and
 * HELO for the connection, all the others for one transaction, so nothing of
 * an aborted or a finished transaction reaches the scan of the next one. A
 * client certificate of the operator's CA gets its own request header. The
 * `milter_macros` option of a proxy passes more macros as request headers.
 */

#ifndef RSPAMD_CXX_UNIT_MILTER_MACROS_HXX
#define RSPAMD_CXX_UNIT_MILTER_MACROS_HXX

#define DOCTEST_CONFIG_IMPLEMENTATION_IN_DLL
#include "doctest/doctest.h"

#include "libserver/milter.h"
#include "libserver/http/http_message.h"
#include "libutil/mem_pool.h"
#include "libutil/util.h"
#include "contrib/libev/ev.h"

#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>
#include <cstring>
#include <initializer_list>
#include <map>
#include <string>
#include <utility>
#include <vector>

namespace milter_macros_test {

using namespace std::string_literals;

/* The request headers that the tests look at */
static const char *const watched_headers[] = {
	"Queue-ID",
	"User",
	"Mailer",
	"MTA-Name",
	"TLS-Version",
	"TLS-Cert-Issuer",
	"TLS-Cert-Subject",
	"From",
	"MTA-Tag",
	"Identity-Tenant",
	"Deliver-To",
	"X-Note",
};

/* All values of each watched header of one request, joined with `|` */
using request_headers = std::map<std::string, std::string>;

struct macros_state {
	std::vector<request_headers> requests;
	int closes = 0;
};

static void
on_finish(int fd, struct rspamd_milter_session *session, void *ud)
{
	auto *st = static_cast<macros_state *>(ud);
	auto *msg = rspamd_milter_to_http(session);
	request_headers hdrs;

	for (const auto *name: watched_headers) {
		auto *values = rspamd_http_message_find_header_multiple(msg, name);

		if (values != nullptr) {
			std::string joined;

			for (unsigned int i = 0; i < values->len; i++) {
				const auto *tok = static_cast<const rspamd_ftok_t *>(g_ptr_array_index(values, i));

				if (i > 0) {
					joined += '|';
				}

				joined.append(tok->begin, tok->len);
			}

			hdrs[name] = joined;
			g_ptr_array_free(values, TRUE);
		}
	}

	st->requests.push_back(std::move(hdrs));
	rspamd_http_message_unref(msg);
	/* Reply and finish the transaction, as a scan result does */
	rspamd_milter_send_tempfail(session);
}

static void
on_close(int fd, struct rspamd_milter_session *session, void *ud, GError *err)
{
	static_cast<macros_state *>(ud)->closes++;
}

static std::string
cmd(char code, const std::string &data = {})
{
	uint32_t len = htonl(data.size() + 1);
	std::string out(reinterpret_cast<const char *>(&len), sizeof(len));

	out += code;
	out += data;

	return out;
}

/* A macro command that goes with the command `stage` */
static std::string
macros(char stage, std::initializer_list<std::pair<const char *, const char *>> defs)
{
	std::string data(1, stage);

	for (const auto &[name, value]: defs) {
		data += name;
		data += '\0';
		data += value;
		data += '\0';
	}

	return cmd('D', data);
}

static std::string
mail(const std::string &from = "sender@example.com")
{
	return cmd('M', "<" + from + ">" + '\0');
}

static std::string
rcpt()
{
	return cmd('R', "<rcpt@example.com>\0"s);
}

/* Headers, body and the end of a message */
static std::string
body()
{
	return cmd('L', "Subject\0test\0"s) +
		   cmd('N') +
		   cmd('B', "hello\r\n") +
		   cmd('E');
}

struct macros_fixture {
	struct ev_loop *loop = nullptr;
	int server_fd = -1;
	int client_fd = -1;
	macros_state state;
	struct rspamd_milter_context ctx;

	macros_fixture()
	{
		loop = ev_loop_new(EVFLAG_AUTO);
		REQUIRE(loop != nullptr);
		memset(&ctx, 0, sizeof(ctx));
		rspamd_milter_init_library(&ctx);

		int fds[2];
		REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
		server_fd = fds[0];
		client_fd = fds[1];
		rspamd_socket_nonblocking(server_fd);
		rspamd_socket_nonblocking(client_fd);
		rspamd_milter_handle_socket(server_fd, 0.0, nullptr, loop,
									on_finish, on_close, &state);
	}

	~macros_fixture()
	{
		/* Let the library see EOF and free the session */
		close(client_fd);
		pump();
		close(server_fd);
		ev_loop_destroy(loop);

		/* The library keeps the pointer: leave it one that stays valid */
		static struct rspamd_milter_context empty_ctx;

		memset(&empty_ctx, 0, sizeof(empty_ctx));
		rspamd_milter_init_library(&empty_ctx);
	}

	macros_fixture(const macros_fixture &) = delete;
	macros_fixture &operator=(const macros_fixture &) = delete;

	void pump()
	{
		for (int i = 0; i < 8; i++) {
			ev_run(loop, EVRUN_NOWAIT);
		}
	}

	void send(const std::string &data)
	{
		REQUIRE(write(client_fd, data.data(), data.size()) == (ssize_t) data.size());
		pump();
	}

	/* What an MTA says once per connection */
	void greet()
	{
		send(macros('C', {{"{daemon_name}", "mta.example.com"}, {"j", "mx.example.com"}}) +
			 cmd('C', "client.example.net\0U"s) +
			 macros('H', {{"{tls_version}", "TLSv1.3"}}) +
			 cmd('H', "client.example.net\0"s));
	}

	/* The start of a transaction that has a login and a mailer */
	void first_envelope()
	{
		send(macros('M', {{"i", "first"}, {"{auth_authen}", "alice@example.org"}}) +
			 mail("first@example.com") +
			 macros('R', {{"{rcpt_mailer}", "local"}}) +
			 rcpt());
	}

	/* A header of the last request, "<none>" if it has no such header */
	std::string last(const char *name) const
	{
		REQUIRE_FALSE(state.requests.empty());

		const auto &hdrs = state.requests.back();
		auto it = hdrs.find(name);

		return it == hdrs.end() ? "<none>"s : it->second;
	}

	/* The scan of a second transaction that has no login and no mailer */
	void check_second_is_clean(const char *queue_id = "second")
	{
		CHECK(last("From") == "<second@example.com>");
		CHECK(last("Queue-ID") == queue_id);
		CHECK(last("User") == "<none>");
		CHECK(last("Mailer") == "<none>");
		/* The connection is still the same */
		CHECK(last("MTA-Name") == "mta.example.com");
		CHECK(last("TLS-Version") == "TLSv1.3");
	}
};

TEST_SUITE("milter_macros")
{
	TEST_CASE("scope: a transaction gets the macros of all its stages")
	{
		macros_fixture t;

		t.greet();
		t.first_envelope();
		t.send(macros('T', {{"i", "first-data"}}) + cmd('T') + body());
		REQUIRE(t.state.requests.size() == 1);
		/* The last value of a macro that several stages define */
		CHECK(t.last("Queue-ID") == "first-data");
		CHECK(t.last("User") == "alice@example.org");
		CHECK(t.last("Mailer") == "local");
		CHECK(t.last("MTA-Name") == "mta.example.com");
		CHECK(t.last("TLS-Version") == "TLSv1.3");
	}

	TEST_CASE("scope: ABORT ends the macros of the transaction")
	{
		macros_fixture t;

		t.greet();
		t.first_envelope();
		t.send(cmd('A'));
		t.send(macros('M', {{"i", "second"}}) + mail("second@example.com") + rcpt() + body());
		REQUIRE(t.state.requests.size() == 1);
		t.check_second_is_clean();
	}

	TEST_CASE("scope: a second MAIL FROM with no ABORT")
	{
		macros_fixture t;

		t.greet();
		t.first_envelope();

		SUBCASE("with macros of its own")
		{
			t.send(macros('M', {{"i", "second"}}) + mail("second@example.com") + rcpt() + body());
			REQUIRE(t.state.requests.size() == 1);
			t.check_second_is_clean();
		}

		SUBCASE("with no macros at all")
		{
			t.send(mail("second@example.com") + rcpt() + body());
			REQUIRE(t.state.requests.size() == 1);
			t.check_second_is_clean("<none>");
		}

		SUBCASE("with an empty macro command")
		{
			t.send(macros('M', {}) + mail("second@example.com") + rcpt() + body());
			REQUIRE(t.state.requests.size() == 1);
			t.check_second_is_clean("<none>");
		}
	}

	TEST_CASE("scope: a finished transaction leaves nothing")
	{
		macros_fixture t;

		t.greet();
		t.first_envelope();
		t.send(body());
		REQUIRE(t.state.requests.size() == 1);
		CHECK(t.last("User") == "alice@example.org");

		SUBCASE("the next one has macros")
		{
			t.send(macros('M', {{"i", "second"}}) + mail("second@example.com") + rcpt() + body());
			REQUIRE(t.state.requests.size() == 2);
			t.check_second_is_clean();
		}

		SUBCASE("the next one has none")
		{
			t.send(mail("second@example.com") + rcpt() + body());
			REQUIRE(t.state.requests.size() == 2);
			t.check_second_is_clean("<none>");
		}

		SUBCASE("ABORT comes in between, as an MTA sends it")
		{
			t.send(cmd('A'));
			t.send(macros('M', {{"i", "second"}}) + mail("second@example.com") + rcpt() + body());
			REQUIRE(t.state.requests.size() == 2);
			t.check_second_is_clean();
		}
	}

	TEST_CASE("scope: the next transaction gets its own macros")
	{
		macros_fixture t;

		t.greet();
		t.first_envelope();
		t.send(cmd('A'));
		t.send(macros('M', {{"i", "second"}, {"{auth_authen}", "bob@example.org"}}) +
			   mail("second@example.com") +
			   macros('R', {{"{rcpt_mailer}", "relay"}}) + rcpt() + body());
		REQUIRE(t.state.requests.size() == 1);
		CHECK(t.last("User") == "bob@example.org");
		CHECK(t.last("Mailer") == "relay");
		CHECK(t.last("Queue-ID") == "second");
	}

	TEST_CASE("scope: two macro commands of one stage add up")
	{
		macros_fixture t;

		t.greet();
		t.send(macros('M', {{"i", "second"}}) +
			   macros('M', {{"{auth_authen}", "bob@example.org"}}) +
			   mail("second@example.com") + rcpt() + body());
		REQUIRE(t.state.requests.size() == 1);
		CHECK(t.last("User") == "bob@example.org");
		CHECK(t.last("Queue-ID") == "second");
	}

	TEST_CASE("scope: what comes with CONNECT and HELO is of the connection")
	{
		macros_fixture t;

		/* The MTA decides what belongs to the connection, a login included */
		t.send(macros('C', {{"{daemon_name}", "mta.example.com"}, {"{auth_authen}", "carol@example.org"}}) +
			   cmd('C', "client.example.net\0U"s) +
			   macros('H', {{"{tls_version}", "TLSv1.3"}}) +
			   cmd('H', "client.example.net\0"s));
		/* A transaction with its own login hides it... */
		t.first_envelope();
		t.send(body());
		REQUIRE(t.state.requests.size() == 1);
		CHECK(t.last("User") == "alice@example.org");
		/* ...for itself only */
		t.send(macros('M', {{"i", "second"}}) + mail("second@example.com") + rcpt() + body());
		REQUIRE(t.state.requests.size() == 2);
		CHECK(t.last("User") == "carol@example.org");
		CHECK(t.last("MTA-Name") == "mta.example.com");
		CHECK(t.last("Queue-ID") == "second");

		SUBCASE("a new HELO replaces what it defines again")
		{
			t.send(macros('H', {{"{tls_version}", "TLSv1.2"}}) +
				   cmd('H', "client.example.net\0"s) +
				   macros('M', {{"i", "third"}}) + mail("third@example.com") + rcpt() + body());
			REQUIRE(t.state.requests.size() == 3);
			CHECK(t.last("TLS-Version") == "TLSv1.2");
			CHECK(t.last("MTA-Name") == "mta.example.com");
			CHECK(t.last("User") == "carol@example.org");
		}

		SUBCASE("QUIT_NC ends the connection macros as well")
		{
			t.send(cmd('K'));
			t.send(macros('M', {{"i", "third"}}) + mail("third@example.com") + rcpt() + body());
			REQUIRE(t.state.requests.size() == 3);
			CHECK(t.last("User") == "<none>");
			CHECK(t.last("MTA-Name") == "<none>");
			CHECK(t.last("TLS-Version") == "<none>");
			CHECK(t.last("Queue-ID") == "third");
		}
	}

	TEST_CASE("scope: a macro of any other stage belongs to the transaction")
	{
		macros_fixture t;

		t.greet();
		/* End of headers, end of message, an unknown command, garbage */
		for (char stage: {'N', 'E', 'U', 'L', 'B', '\x01'}) {
			CAPTURE(stage);
			t.send(macros('M', {{"i", "first"}}) + mail("first@example.com") + rcpt() +
				   macros(stage, {{"{auth_authen}", "alice@example.org"}}) + body());
			REQUIRE_FALSE(t.state.requests.empty());
			CHECK(t.last("User") == "alice@example.org");
			t.send(macros('M', {{"i", "second"}}) + mail("second@example.com") + rcpt() + body());
			t.check_second_is_clean();
		}
	}

	TEST_CASE("certificate: the subject has its own header")
	{
		macros_fixture t;

		SUBCASE("a certificate of the configured CA")
		{
			t.ctx.client_ca_name = "Test CA";
			t.send(macros('H', {{"{cert_issuer}", "Test CA"}, {"{cert_subject}", "client.example.org"}}) +
				   cmd('H', "client.example.net\0"s) +
				   macros('M', {{"i", "first"}}) + mail() + rcpt() + body());
			REQUIRE(t.state.requests.size() == 1);
			CHECK(t.last("TLS-Cert-Subject") == "client.example.org");
			CHECK(t.last("TLS-Cert-Issuer") == "Test CA");
			/* As it always was */
			CHECK(t.last("User") == "client.example.org");
		}

		SUBCASE("a certificate and a login")
		{
			t.ctx.client_ca_name = "Test CA";
			t.send(macros('H', {{"{cert_issuer}", "Test CA"}, {"{cert_subject}", "client.example.org"}}) +
				   cmd('H', "client.example.net\0"s) +
				   macros('M', {{"{auth_authen}", "alice@example.org"}}) + mail() + rcpt() + body());
			REQUIRE(t.state.requests.size() == 1);
			CHECK(t.last("TLS-Cert-Subject") == "client.example.org");
			CHECK(t.last("User") == "alice@example.org|client.example.org");
		}

		SUBCASE("a certificate of another CA")
		{
			t.ctx.client_ca_name = "Test CA";
			t.send(macros('H', {{"{cert_issuer}", "Some Public CA"}, {"{cert_subject}", "client.example.org"}}) +
				   cmd('H', "client.example.net\0"s) +
				   macros('M', {{"i", "first"}}) + mail() + rcpt() + body());
			REQUIRE(t.state.requests.size() == 1);
			CHECK(t.last("TLS-Cert-Subject") == "<none>");
			CHECK(t.last("User") == "<none>");
			CHECK(t.last("TLS-Cert-Issuer") == "Some Public CA");
		}

		SUBCASE("no CA is configured")
		{
			t.send(macros('H', {{"{cert_issuer}", "Test CA"}, {"{cert_subject}", "client.example.org"}}) +
				   cmd('H', "client.example.net\0"s) +
				   macros('M', {{"i", "first"}}) + mail() + rcpt() + body());
			REQUIRE(t.state.requests.size() == 1);
			CHECK(t.last("TLS-Cert-Subject") == "<none>");
			CHECK(t.last("User") == "<none>");
			CHECK(t.last("TLS-Cert-Issuer") == "Test CA");
		}

		SUBCASE("a subject with no issuer")
		{
			t.ctx.client_ca_name = "Test CA";
			t.send(macros('H', {{"{cert_subject}", "client.example.org"}}) +
				   cmd('H', "client.example.net\0"s) +
				   macros('M', {{"i", "first"}}) + mail() + rcpt() + body());
			REQUIRE(t.state.requests.size() == 1);
			CHECK(t.last("TLS-Cert-Subject") == "<none>");
			CHECK(t.last("User") == "<none>");
		}
	}

	TEST_CASE("macro map: entries are checked")
	{
		auto *pool = rspamd_mempool_new(rspamd_mempool_suggest_size(), "milter-test", 0);
		auto *map = g_ptr_array_new();

		auto add = [&](const char *macro, const char *header) -> std::string {
			GError *err = nullptr;

			if (rspamd_milter_macro_map_add(map, pool, macro, header, &err)) {
				REQUIRE(err == nullptr);

				return "ok";
			}

			REQUIRE(err != nullptr);
			std::string msg{err->message};
			g_error_free(err);

			return msg;
		};
		auto refused = [&](const char *macro, const char *header, const char *why) {
			auto len = map->len;
			auto res = add(macro, header);

			CAPTURE(macro);
			CAPTURE(header);
			CAPTURE(res);
			CHECK(res.find(why) != std::string::npos);
			/* Nothing is added for a refused entry */
			CHECK(map->len == len);
		};

		SUBCASE("what is accepted")
		{
			CHECK(add("{daemon_port}", "MTA-Tag") == "ok");
			CHECK(add("{rspamd_tenant}", "Identity-Tenant") == "ok");
			CHECK(add("{rspamd.account-1}", "identity-account") == "ok");
			CHECK(add("{rcpt_addr}", "Deliver-To") == "ok");
			CHECK(add("{policy}", "Settings-ID") == "ok");
			CHECK(add("i", "X-Queue") == "ok");
			CHECK(add("_", "X_Client") == "ok");
			CHECK(add("{v}", "X-Version") == "ok");
			CHECK(add("{daemon_port}", "X-Port") == "ok");
			CHECK(add(("{" + std::string(64, 'a') + "}").c_str(),
					  std::string(64, 'h').c_str()) == "ok");
			REQUIRE(map->len == 10);

			const auto *first = static_cast<const rspamd_milter_macro_header *>(
				g_ptr_array_index(map, 0));
			CHECK(first->macro == "{daemon_port}"s);
			CHECK(first->header == "MTA-Tag"s);
			CHECK(first->alt_macro == nullptr);

			/* A one character macro comes with or without braces */
			const auto *bare = static_cast<const rspamd_milter_macro_header *>(
				g_ptr_array_index(map, 5));
			CHECK(bare->macro == "i"s);
			REQUIRE(bare->alt_macro != nullptr);
			CHECK(bare->alt_macro == "{i}"s);

			const auto *braced = static_cast<const rspamd_milter_macro_header *>(
				g_ptr_array_index(map, 7));
			CHECK(braced->macro == "{v}"s);
			REQUIRE(braced->alt_macro != nullptr);
			CHECK(braced->alt_macro == "v"s);
		}

		SUBCASE("macro names")
		{
			refused(nullptr, "X-Note", "are required");
			refused("", "X-Note", "invalid macro");
			refused("daemon_port", "X-Note", "write it as the MTA sends it");
			refused("{daemon_port", "X-Note", "invalid macro");
			refused("daemon_port}", "X-Note", "invalid macro");
			refused("{}", "X-Note", "invalid macro");
			refused("{daemon port}", "X-Note", "a name is made of");
			refused("{daemon}}", "X-Note", "a name is made of");
			refused("{{daemon}", "X-Note", "a name is made of");
			refused("{dae\nmon}", "X-Note", "a name is made of");
			refused("{d\xc3\xa4mon}", "X-Note", "a name is made of");
			refused("$", "X-Note", "a one character macro");
			refused("{", "X-Note", "a one character macro");
			refused(" ", "X-Note", "a one character macro");
			refused(("{" + std::string(65, 'a') + "}").c_str(), "X-Note", "longer than");
		}

		SUBCASE("header names")
		{
			refused("{note}", nullptr, "are required");
			refused("{note}", "", "invalid header name");
			refused("{note}", "X Note", "invalid header name");
			refused("{note}", "X-Note:", "invalid header name");
			refused("{note}", "X-Note\r\nUser", "invalid header name");
			refused("{note}", "-Note", "invalid header name");
			refused("{note}", "_Note", "invalid header name");
			refused("{note}", "X.Note", "invalid header name");
			refused("{note}", "X-N\xc3\xb6te", "invalid header name");
			refused("{note}", std::string(65, 'h').c_str(), "invalid header name");
		}

		SUBCASE("headers that a macro cannot be passed as")
		{
			/* What a milter session sets from the session itself */
			for (const auto *name: {"User", "user", "USER", "Queue-ID", "User-Agent",
									"TLS-Cipher", "TLS-Version", "Mailer", "TLS-Cert-Issuer",
									"TLS-Cert-Subject", "Hostname", "MTA-Name", "Helo", "From",
									"Rcpt", "IP", "ip", "Flags", "X-Rspamd-Mail-Esmtp-Args",
									"X-Rspamd-Rcpt-Esmtp-Args"}) {
				refused("{note}", name, "a milter session sets it itself");
			}

			for (const auto *name: {"Host", "host", "Connection", "Keep-Alive", "Content-Length",
									"Content-Type", "Content-Encoding", "Transfer-Encoding",
									"Accept-Encoding", "Key", "Dictionary", "Compression",
									"Message-Offset"}) {
				refused("{note}", name, "it belongs to the HTTP transport");
			}

			for (const auto *name: {"File", "Path", "Shm", "shm", "Shm-Offset", "Shm-Length"}) {
				refused("{note}", name, "it names another source of the message");
			}

			refused("{note}", "Identity-Connector", "a proxy writes it itself");
			refused("{note}", "identity-connector", "a proxy writes it itself");
		}

		g_ptr_array_free(map, TRUE);
		rspamd_mempool_delete(pool);
	}

	TEST_CASE("macro map: macros are passed as request headers")
	{
		auto *pool = rspamd_mempool_new(rspamd_mempool_suggest_size(), "milter-test", 0);
		auto *map = g_ptr_array_new();
		auto add = [&](const char *macro, const char *header) {
			GError *err = nullptr;

			REQUIRE(rspamd_milter_macro_map_add(map, pool, macro, header, &err));
		};

		add("{daemon_port}", "MTA-Tag");
		add("{rspamd_tenant}", "Identity-Tenant");
		add("{note}", "X-Note");
		add("{other_note}", "X-Note");
		/* One macro, two headers */
		add("{rcpt_addr}", "Deliver-To");
		add("{rcpt_addr}", "X-Note");
		/* Spelled one way here, sent the other way */
		add("{q}", "X-Note");
		add("z", "X-Note");

		{
			macros_fixture t;

			t.ctx.macro_headers = map;

			SUBCASE("of the connection and of the transaction")
			{
				t.send(macros('C', {{"{daemon_name}", "mta.example.com"}, {"{daemon_port}", "587"}}) +
					   cmd('C', "client.example.net\0U"s) +
					   macros('M', {{"i", "first"}, {"{rspamd_tenant}", "acme"}, {"{note}", "one"}}) +
					   mail("first@example.com") +
					   macros('R', {{"{rcpt_addr}", "box@example.org"}}) + rcpt() + body());
				REQUIRE(t.state.requests.size() == 1);
				CHECK(t.last("MTA-Tag") == "587");
				CHECK(t.last("Identity-Tenant") == "acme");
				CHECK(t.last("Deliver-To") == "box@example.org");
				/* In the order of the option */
				CHECK(t.last("X-Note") == "one|box@example.org");
				/* The fixed table is as it was */
				CHECK(t.last("MTA-Name") == "mta.example.com");
				CHECK(t.last("Queue-ID") == "first");

				/* The next transaction has what belongs to the connection */
				t.send(macros('M', {{"i", "second"}}) + mail("second@example.com") + rcpt() + body());
				REQUIRE(t.state.requests.size() == 2);
				CHECK(t.last("MTA-Tag") == "587");
				CHECK(t.last("Identity-Tenant") == "<none>");
				CHECK(t.last("Deliver-To") == "<none>");
				CHECK(t.last("X-Note") == "<none>");
			}

			SUBCASE("after an aborted transaction")
			{
				t.send(macros('M', {{"{rspamd_tenant}", "acme"}, {"{note}", "one"}}) +
					   mail("first@example.com") + rcpt() + cmd('A'));
				t.send(macros('M', {{"i", "second"}}) + mail("second@example.com") + rcpt() + body());
				REQUIRE(t.state.requests.size() == 1);
				CHECK(t.last("Identity-Tenant") == "<none>");
				CHECK(t.last("X-Note") == "<none>");
			}

			SUBCASE("two macros for one header")
			{
				t.send(macros('M', {{"{other_note}", "two"}, {"{note}", "one"}}) +
					   mail() + rcpt() + body());
				REQUIRE(t.state.requests.size() == 1);
				CHECK(t.last("X-Note") == "one|two");
			}

			SUBCASE("a macro with no value gives no header")
			{
				t.send(macros('M', {{"{rspamd_tenant}", ""}, {"{note}", ""}, {"{unmapped}", "x"}}) +
					   mail() + rcpt() + body());
				REQUIRE(t.state.requests.size() == 1);
				CHECK(t.last("Identity-Tenant") == "<none>");
				CHECK(t.last("X-Note") == "<none>");
				CHECK(t.last("MTA-Tag") == "<none>");
			}

			SUBCASE("macro names are compared without case")
			{
				t.send(macros('M', {{"{RSPAMD_Tenant}", "acme"}}) + mail() + rcpt() + body());
				REQUIRE(t.state.requests.size() == 1);
				CHECK(t.last("Identity-Tenant") == "acme");
			}

			SUBCASE("both spellings of a one character macro")
			{
				t.send(macros('M', {{"q", "bare"}, {"{z}", "braced"}}) + mail() + rcpt() + body());
				REQUIRE(t.state.requests.size() == 1);
				CHECK(t.last("X-Note") == "bare|braced");
			}

			SUBCASE("a line break in a value does not make a header")
			{
				t.send(macros('M', {{"{note}", "one\r\nIdentity-Tenant: evil"}}) +
					   mail() + rcpt() + body());
				REQUIRE(t.state.requests.size() == 1);
				CHECK(t.last("Identity-Tenant") == "<none>");
				CHECK(t.last("X-Note").find('\n') == std::string::npos);
				CHECK(t.last("X-Note").find('\r') == std::string::npos);
			}
		}

		g_ptr_array_free(map, TRUE);
		rspamd_mempool_delete(pool);
	}
}

}// namespace milter_macros_test

#endif
