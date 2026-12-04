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

/* Unit tests for the scan identity: configuration, connectors, the object */

#ifndef RSPAMD_CXX_UNIT_SCAN_IDENTITY_HXX
#define RSPAMD_CXX_UNIT_SCAN_IDENTITY_HXX

#define DOCTEST_CONFIG_IMPLEMENTATION_IN_DLL
#include "doctest/doctest.h"
#include "rspamd_test_fake_time.hxx"

#include "libserver/cfg_file.h"
#include "libserver/scan_identity.h"
#include "libserver/mailbox_canon.h"
#include "libserver/task.h"
#include "libserver/async_session.h"
#include "libmime/email_addr.h"
#include "libmime/message.h"
#include "libutil/addr.h"
#include "libserver/maps/map.h"
#include "lua/lua_common.h"
#include "contrib/libev/ev.h"
#include <ucl.h>

#include <array>
#include <cstring>
#include <string>
#include <string_view>
#include <utility>

namespace rspamd_scan_identity_test {

using namespace std::literals;

/*
 * A configuration with the `identity` sections of a UCL text parsed into it.
 * `error` is empty when the text was accepted.
 */
class identity_config {
public:
	explicit identity_config(const char *text)
	{
		cfg = rspamd_config_new(RSPAMD_CONFIG_INIT_DEFAULT);

		auto *parser = ucl_parser_new(0);

		if (!ucl_parser_add_string(parser, text, 0)) {
			error = "ucl: "s + ucl_parser_get_error(parser);
			ucl_parser_free(parser);

			return;
		}

		top = ucl_parser_get_object(parser);
		ucl_parser_free(parser);

		GError *err = nullptr;
		const auto *cur = ucl_object_lookup(top, "identity");
		auto ok = true;

		/* The same walk as the configuration parser does */
		for (; cur != nullptr && ok; cur = cur->next) {
			ok = rspamd_identity_config_parse(cfg, cur, &err);
		}

		if (ok) {
			ok = rspamd_identity_config_finalize(cfg, &err);
		}

		if (!ok) {
			error = err != nullptr ? err->message : "no error message";
		}

		if (err != nullptr) {
			g_error_free(err);
		}
	}

	identity_config(const identity_config &) = delete;
	identity_config &operator=(const identity_config &) = delete;

	~identity_config()
	{
		if (top != nullptr) {
			ucl_object_unref(top);
		}

		rspamd_config_free(cfg);
	}

	[[nodiscard]] bool ok() const
	{
		return error.empty();
	}

	[[nodiscard]] bool error_has(std::string_view what) const
	{
		return error.find(what) != std::string::npos;
	}

	/* Both steps of the match; the name of the connector or "" */
	std::string match(const char *peer_addr, const char *tag = nullptr,
					  const char *mta_name = nullptr) const
	{
		auto peer = accept(peer_addr);
		const auto *conn = rspamd_identity_peer_bind(&peer,
													 tag, tag != nullptr ? strlen(tag) : 0,
													 mta_name, mta_name != nullptr ? strlen(mta_name) : 0);

		return conn != nullptr ? rspamd_identity_connector_name(conn) : "";
	}

	/* Step one only */
	struct rspamd_identity_peer accept(const char *peer_addr) const
	{
		struct rspamd_identity_peer peer;
		rspamd_inet_addr_t *addr = nullptr;

		REQUIRE(rspamd_parse_inet_address(&addr, peer_addr, strlen(peer_addr),
										  RSPAMD_INET_ADDRESS_PARSE_DEFAULT));
		rspamd_identity_match_peer(cfg, addr, &peer);
		rspamd_inet_address_free(addr);

		return peer;
	}

	unsigned int trust(const char *peer_addr, const char *tag = nullptr) const
	{
		auto peer = accept(peer_addr);

		rspamd_identity_peer_bind(&peer, tag, tag != nullptr ? strlen(tag) : 0, nullptr, 0);

		return rspamd_identity_peer_trust(&peer);
	}

	bool trusts(const char *peer_addr, enum rspamd_identity_trust bit) const
	{
		auto peer = accept(peer_addr);

		rspamd_identity_peer_bind(&peer, nullptr, 0, nullptr, 0);

		return rspamd_identity_peer_trusts(cfg, &peer, bit);
	}

	std::string canon(std::string_view local, std::string_view domain) const
	{
		char buf[256];
		struct rspamd_mailbox_canon_result res;

		if (rspamd_mailbox_canon_buf(local.data(), local.size(),
									 domain.data(), domain.size(),
									 rspamd_identity_get_canon_opts(cfg),
									 buf, sizeof(buf), &res) != RSPAMD_MAILBOX_CANON_OK) {
			return "";
		}

		return std::string{res.canon, res.canon_len};
	}

	struct rspamd_config *cfg = nullptr;
	ucl_object_t *top = nullptr;
	std::string error;
};

/*
 * A task of a configuration. Its fields are set the way the protocol code
 * sets them.
 */
class identity_task {
public:
	explicit identity_task(const identity_config &conf, const char *peer_addr = nullptr)
	{
		task = rspamd_task_new(nullptr, conf.cfg, nullptr, nullptr, nullptr, FALSE);

		if (peer_addr != nullptr) {
			const auto peer = conf.accept(peer_addr);

			rspamd_task_set_identity_peer(task, &peer);
		}
	}

	identity_task(const identity_task &) = delete;
	identity_task &operator=(const identity_task &) = delete;

	~identity_task()
	{
		rspamd_task_free(task);
	}

	identity_task &user(const char *login)
	{
		task->auth_user = rspamd_mempool_strdup(task->task_pool, login);

		return *this;
	}

	identity_task &deliver_to(const char *addr)
	{
		task->deliver_to = rspamd_mempool_strdup(task->task_pool, addr);

		return *this;
	}

	identity_task &rcpt(const char *addr)
	{
		/* As the `Rcpt` request header is processed */
		auto *parsed = rspamd_email_address_from_smtp(addr, strlen(addr));

		REQUIRE(parsed != nullptr);

		if (task->rcpt_envelope == nullptr) {
			task->rcpt_envelope = g_ptr_array_sized_new(2);
		}

		g_ptr_array_add(task->rcpt_envelope, parsed);

		return *this;
	}

	identity_task &mta_tag(const char *tag)
	{
		rspamd_mempool_set_variable(task->task_pool, "MTA-Tag",
									rspamd_mempool_strdup(task->task_pool, tag), nullptr);

		return *this;
	}

	/* Parses a message into the task, as the READ_MESSAGE stage does */
	identity_task &message(const char *text)
	{
		read_message(task, text);

		return *this;
	}

	static void read_message(struct rspamd_task *task, const char *text)
	{
		/*
		 * The parser needs lua_magic: lualib comes from the installed tree,
		 * LUALIBDIR overrides it
		 */
		rspamd_lua_set_path(RSPAMD_LUA_CFG_STATE(task->cfg), nullptr, nullptr);
		task->msg.begin = rspamd_mempool_strdup(task->task_pool, text);
		task->msg.len = strlen(text);
		REQUIRE(rspamd_message_parse(task));
		REQUIRE(task->message != nullptr);
	}

	/* The recipients of the message headers, as the task shows them */
	GPtrArray *mime_rcpts()
	{
		REQUIRE(task->message != nullptr);
		REQUIRE(MESSAGE_FIELD(task, rcpt_mime) != nullptr);

		return MESSAGE_FIELD(task, rcpt_mime);
	}

	const struct rspamd_scan_identity *identity()
	{
		return rspamd_task_get_identity(task);
	}

	std::string account()
	{
		const auto *id = identity();

		return id->account != nullptr ? id->account : "(null)";
	}

	std::string connector()
	{
		const auto *id = identity();

		return id->connector != nullptr ? id->connector : "(null)";
	}

	enum rspamd_identity_lane lane()
	{
		return identity()->lane;
	}

	struct rspamd_task *task = nullptr;
};

/*
 * A configuration with a Lua resolver, and one task that goes through the
 * stage machine the way a worker drives it: the fin callback of the session
 * enters rspamd_task_process again with the stage mask of the entry point.
 */
class resolver_fixture {
public:
	/* Only the stages that need no worker around the task */
	static constexpr unsigned int stages = RSPAMD_TASK_STAGE_CONNECT | RSPAMD_TASK_STAGE_DONE;

	explicit resolver_fixture(const char *resolver_src,
							  const char *conf_text = "identity { timeout = 30ms; }")
		: conf(conf_text)
	{
		REQUIRE_MESSAGE(conf.ok(), conf.error);
		L = RSPAMD_LUA_CFG_STATE(conf.cfg);
		REQUIRE(L != nullptr);
		/* What the resolvers of the tests keep between the calls */
		run("calls = 0; saved_done = nil; seen = nil; done_result = nil");

		if (resolver_src != nullptr) {
			set_resolver(resolver_src);
		}

		loop = ev_loop_new(EVFLAG_AUTO);
	}

	resolver_fixture(const resolver_fixture &) = delete;
	resolver_fixture &operator=(const resolver_fixture &) = delete;

	~resolver_fixture()
	{
		destroy_task();
		ev_loop_destroy(loop);
	}

	/* `src` is a chunk that returns the resolver function */
	void set_resolver(const char *src)
	{
		REQUIRE_MESSAGE(luaL_loadstring(L, src) == 0, lua_tostring(L, -1));
		REQUIRE_MESSAGE(lua_pcall(L, 0, 1, 0) == 0, lua_tostring(L, -1));
		REQUIRE(lua_isfunction(L, -1));
		rspamd_identity_set_resolver(conf.cfg, luaL_ref(L, LUA_REGISTRYINDEX));
	}

	/* A task with a session and an event loop, as a worker makes it */
	struct rspamd_task *new_task(const char *peer_addr = nullptr)
	{
		destroy_task();
		task = rspamd_task_new(nullptr, conf.cfg, nullptr, nullptr, loop, FALSE);
		task->fin_arg = this;
		task->s = rspamd_task_create_session(task, task->task_pool, session_fin,
											 nullptr, session_cleanup);

		if (peer_addr != nullptr) {
			const auto peer = conf.accept(peer_addr);

			rspamd_task_set_identity_peer(task, &peer);
		}

		fin_calls = 0;

		return task;
	}

	/* A task that cannot wait: no session, no event loop */
	struct rspamd_task *new_plain_task()
	{
		destroy_task();
		task = rspamd_task_new(nullptr, conf.cfg, nullptr, nullptr, nullptr, FALSE);

		return task;
	}

	void destroy_task()
	{
		if (task == nullptr) {
			return;
		}

		if (task->s != nullptr) {
			/* Ends in session_cleanup */
			rspamd_session_destroy(task->s);
		}
		else {
			rspamd_task_free(task);
			task = nullptr;
		}
	}

	void process()
	{
		rspamd_task_process(task, stages);
	}

	[[nodiscard]] bool processed() const
	{
		return (task->processed_stages & RSPAMD_TASK_STAGE_DONE) != 0;
	}

	[[nodiscard]] bool connect_done() const
	{
		return (task->processed_stages & RSPAMD_TASK_STAGE_CONNECT) != 0;
	}

	[[nodiscard]] bool sealed() const
	{
		return task->identity != nullptr &&
			   (task->identity->flags & RSPAMD_IDENTITY_FLAG_SEALED) != 0;
	}

	[[nodiscard]] unsigned int pending() const
	{
		return rspamd_session_events_pending(task->s);
	}

	/* One pass over what is due now; the loop never waits */
	void turn()
	{
		ev_run(loop, EVRUN_NOWAIT);
	}

	/* No watcher is left in the loop: no timer, nothing that is yet to run */
	[[nodiscard]] bool idle()
	{
		return ev_run(loop, EVRUN_NOWAIT) == 0;
	}

	/* Runs a chunk, fails the test on an error */
	void run(const char *chunk)
	{
		REQUIRE_MESSAGE(luaL_dostring(L, chunk) == 0, lua_tostring(L, -1));
		lua_settop(L, 0);
	}

	/* Evaluates an expression to a string ("nil" for nil) */
	std::string eval(const char *expr)
	{
		const auto chunk = "return tostring("s + expr + ")";

		REQUIRE_MESSAGE(luaL_dostring(L, chunk.c_str()) == 0, lua_tostring(L, -1));

		std::string res{lua_tostring(L, -1)};
		lua_settop(L, 0);

		return res;
	}

	static std::string str(const char *what)
	{
		return what != nullptr ? what : "(null)";
	}

	identity_config conf;
	lua_State *L = nullptr;
	struct ev_loop *loop = nullptr;
	struct rspamd_task *task = nullptr;
	int fin_calls = 0;

	static gboolean test_fin(gpointer ud)
	{
		return session_fin(ud);
	}

	static void test_cleanup(gpointer ud)
	{
		session_cleanup(ud);
	}

private:
	static gboolean session_fin(gpointer ud)
	{
		auto *task = static_cast<struct rspamd_task *>(ud);
		auto *self = static_cast<resolver_fixture *>(task->fin_arg);

		self->fin_calls++;

		if (RSPAMD_TASK_IS_PROCESSED(task)) {
			return TRUE;
		}

		rspamd_task_process(task, stages);

		return RSPAMD_TASK_IS_PROCESSED(task) ? TRUE : FALSE;
	}

	static void session_cleanup(gpointer ud)
	{
		auto *task = static_cast<struct rspamd_task *>(ud);
		auto *self = static_cast<resolver_fixture *>(task->fin_arg);

		self->task = nullptr;
		rspamd_task_free(task);
	}
};

/* The example of the specification */
constexpr auto spec_connectors = R"(
identity {
  connectors {
    mx   { clients = ["192.0.2.10"]; lane = "inbound";  trust = ["ip", "deliver_to"]; }
    msa  { clients = ["192.0.2.10"]; mta_tags = ["msa"]; lane = "outbound"; trust = ["ip", "user"]; }
    api  { clients = ["10.1.0.0/28"]; trust = ["identity", "settings", "ip", "user", "deliver_to"]; }
    acme { clients = ["198.51.100.7"]; lane = "outbound"; tenant = "acme"; }
  }
}
)";

}// namespace rspamd_scan_identity_test

TEST_SUITE("scan_identity")
{
	using namespace rspamd_scan_identity_test;

	TEST_CASE("config: nothing configured")
	{
		SUBCASE("no section")
		{
			identity_config c{"options { }"};

			REQUIRE(c.ok());
			CHECK(c.cfg->identity_ctx == nullptr);
			CHECK_FALSE(rspamd_identity_has_connectors(c.cfg));
			CHECK_FALSE(rspamd_identity_has_directory(c.cfg));
			CHECK(rspamd_identity_get_timeout(c.cfg) == doctest::Approx(0.2));
			CHECK(rspamd_identity_get_max_rcpts(c.cfg) == 64);
			CHECK(rspamd_identity_get_on_error(c.cfg, RSPAMD_IDENTITY_LANE_INBOUND) ==
				  RSPAMD_IDENTITY_ON_ERROR_NEUTRAL);
			CHECK(rspamd_identity_get_on_error(c.cfg, RSPAMD_IDENTITY_LANE_OUTBOUND) ==
				  RSPAMD_IDENTITY_ON_ERROR_DEFER);
			CHECK_FALSE(rspamd_identity_get_learn_on_error(c.cfg));
			CHECK(rspamd_identity_get_profile(c.cfg, RSPAMD_IDENTITY_LANE_OUTBOUND) == nullptr);
			CHECK(rspamd_identity_connectors_count(c.cfg) == 0);
			/* The canonicaliser defaults */
			CHECK(c.canon("First.Last+tag", "GMail.com") == "firstlast@gmail.com");
			CHECK(c.canon("user-tag", "example.com") == "user-tag@example.com");
		}

		SUBCASE("an empty section allocates nothing")
		{
			identity_config c{"identity { }"};

			REQUIRE(c.ok());
			CHECK(c.cfg->identity_ctx == nullptr);
		}
	}

	TEST_CASE("config: options")
	{
		identity_config c{R"(
identity {
  timeout = 150ms;
  max_rcpts = 10;
  on_error { inbound = "defer"; outbound = "neutral"; }
  learn_on_error = true;
  verify_tenant = true;
  profiles { outbound = "out_profile"; }
  tag_delimiters = "+-";
  dotless_domains = ["Dots.example"];
  equivalent_domains { "Alias.example" = "main.example"; }
}
)"};

		REQUIRE_MESSAGE(c.ok(), c.error);
		CHECK(c.cfg->identity_ctx != nullptr);
		CHECK(rspamd_identity_get_timeout(c.cfg) == doctest::Approx(0.15));
		CHECK(rspamd_identity_get_max_rcpts(c.cfg) == 10);
		CHECK(rspamd_identity_get_on_error(c.cfg, RSPAMD_IDENTITY_LANE_INBOUND) ==
			  RSPAMD_IDENTITY_ON_ERROR_DEFER);
		CHECK(rspamd_identity_get_on_error(c.cfg, RSPAMD_IDENTITY_LANE_OUTBOUND) ==
			  RSPAMD_IDENTITY_ON_ERROR_NEUTRAL);
		CHECK(rspamd_identity_get_on_error(c.cfg, RSPAMD_IDENTITY_LANE_UNKNOWN) ==
			  RSPAMD_IDENTITY_ON_ERROR_NEUTRAL);
		CHECK(rspamd_identity_get_learn_on_error(c.cfg));
		CHECK(rspamd_identity_get_verify_tenant(c.cfg));
		CHECK(rspamd_identity_get_profile(c.cfg, RSPAMD_IDENTITY_LANE_OUTBOUND) == "out_profile"sv);
		CHECK(rspamd_identity_get_profile(c.cfg, RSPAMD_IDENTITY_LANE_INBOUND) == nullptr);
		CHECK_FALSE(rspamd_identity_has_connectors(c.cfg));

		/* The canonicaliser follows the section */
		CHECK(c.canon("User-tag", "example.com") == "user@example.com");
		CHECK(c.canon("User+tag", "example.com") == "user@example.com");
		CHECK(c.canon("a.b", "dots.example") == "ab@dots.example");
		/* The default dotless list is replaced, not extended */
		CHECK(c.canon("a.b", "gmail.com") == "a.b@gmail.com");
		CHECK(c.canon("user", "ALIAS.example") == "user@main.example");
	}

	TEST_CASE("config: option forms")
	{
		SUBCASE("on_error as one word")
		{
			identity_config c{R"(identity { on_error = "defer"; })"};

			REQUIRE_MESSAGE(c.ok(), c.error);
			CHECK(rspamd_identity_get_on_error(c.cfg, RSPAMD_IDENTITY_LANE_INBOUND) ==
				  RSPAMD_IDENTITY_ON_ERROR_DEFER);
			CHECK(rspamd_identity_get_on_error(c.cfg, RSPAMD_IDENTITY_LANE_OUTBOUND) ==
				  RSPAMD_IDENTITY_ON_ERROR_DEFER);
		}

		SUBCASE("timeout as a number of seconds")
		{
			identity_config c{"identity { timeout = 0.5; }"};

			REQUIRE_MESSAGE(c.ok(), c.error);
			CHECK(rspamd_identity_get_timeout(c.cfg) == doctest::Approx(0.5));
		}

		SUBCASE("equivalent domains as pairs")
		{
			identity_config c{R"(identity { equivalent_domains = ["googlemail.com gmail.com", "b.example   a.example"]; })"};

			REQUIRE_MESSAGE(c.ok(), c.error);
			CHECK(c.canon("f.l", "googlemail.com") == "fl@gmail.com");
			CHECK(c.canon("user", "b.example") == "user@a.example");
			/* One step only */
			CHECK(c.canon("user", "a.example") == "user@a.example");
		}

		SUBCASE("equivalent domains from a local file")
		{
			auto path = std::string{g_get_tmp_dir()} + "/rspamd-identity-eq-XXXXXX";
			const auto fd = g_mkstemp(path.data());

			REQUIRE(fd != -1);
			const auto content = "# alias canonical\nfile-alias.example file-main.example\n"
								 "Other-Alias.example other-main.example\n"sv;
			REQUIRE(write(fd, content.data(), content.size()) == static_cast<ssize_t>(content.size()));
			close(fd);

			{
				const auto text = "identity { equivalent_domains = [\"inline.example main.example\", \"" +
								  path + "\"]; }";
				identity_config c{text.c_str()};

				REQUIRE_MESSAGE(c.ok(), c.error);
				/* The file is not read yet: nothing is folded by it */
				CHECK(c.canon("user", "file-alias.example") == "user@file-alias.example");
				CHECK(c.canon("user", "inline.example") == "user@main.example");

				/* What a starting rspamd does with its file maps */
				rspamd_map_preload(c.cfg);
				CHECK(c.canon("User+tag", "File-Alias.example") == "user@file-main.example");
				CHECK(c.canon("user", "other-alias.example") == "user@other-main.example");
				CHECK(c.canon("user", "unrelated.example") == "user@unrelated.example");
				/* The pairs of the section go first */
				CHECK(c.canon("user", "inline.example") == "user@main.example");
			}

			unlink(path.c_str());
		}

		SUBCASE("an empty tag_delimiters keeps the tags")
		{
			identity_config c{R"(identity { tag_delimiters = ""; })"};

			REQUIRE_MESSAGE(c.ok(), c.error);
			CHECK(c.canon("user+tag", "example.com") == "user+tag@example.com");
		}

		SUBCASE("several sections add up")
		{
			identity_config c{R"(
identity { connectors { one { clients = ["192.0.2.1"]; } } }
identity { timeout = 1s; connectors { two { clients = ["192.0.2.2"]; } } }
)"};

			REQUIRE_MESSAGE(c.ok(), c.error);
			CHECK(rspamd_identity_connectors_count(c.cfg) == 2);
			CHECK(rspamd_identity_get_timeout(c.cfg) == doctest::Approx(1.0));
			CHECK(c.match("192.0.2.1") == "one");
			CHECK(c.match("192.0.2.2") == "two");
		}

		SUBCASE("one connector in two sections is an error")
		{
			identity_config c{R"(
identity { connectors { one { clients = ["192.0.2.1"]; } } }
identity { connectors { one { clients = ["192.0.2.2"]; } } }
)"};

			CHECK_FALSE(c.ok());
			CHECK_MESSAGE(c.error_has("connector `one' is defined twice"), c.error);
		}

		SUBCASE("one connector written twice in a section is merged by UCL")
		{
			identity_config c{R"(identity { connectors {
				one { clients = ["192.0.2.1"]; } one { clients = ["192.0.2.2"]; } } })"};

			REQUIRE_MESSAGE(c.ok(), c.error);
			CHECK(rspamd_identity_connectors_count(c.cfg) == 1);
			CHECK(c.match("192.0.2.1") == "one");
			CHECK(c.match("192.0.2.2") == "one");
		}

		SUBCASE("a repeated key: lists add up, the last scalar counts")
		{
			identity_config c{R"(identity {
				timeout = 1s; timeout = 2s;
				dotless_domains = ["a.example"]; dotless_domains = ["b.example"];
				connectors { one {
					clients = ["192.0.2.1"]; clients = ["192.0.2.2"]; clients = "192.0.2.3";
					trust = ["ip"]; trust = ["user"];
					lane = "inbound"; lane = "outbound"; } } })"};

			REQUIRE_MESSAGE(c.ok(), c.error);
			CHECK(rspamd_identity_get_timeout(c.cfg) == doctest::Approx(2.0));
			CHECK(c.canon("x.y", "a.example") == "xy@a.example");
			CHECK(c.canon("x.y", "b.example") == "xy@b.example");

			for (const auto *addr: {"192.0.2.1", "192.0.2.2", "192.0.2.3"}) {
				CAPTURE(addr);
				CHECK(c.match(addr) == "one");
				CHECK(c.trust(addr) == (RSPAMD_IDENTITY_TRUST_IP | RSPAMD_IDENTITY_TRUST_USER));
			}

			const auto *one = rspamd_identity_find_connector(c.cfg, "one");
			REQUIRE(one != nullptr);
			CHECK(rspamd_identity_connector_lane(one) == RSPAMD_IDENTITY_LANE_OUTBOUND);
		}

		SUBCASE("the directory is kept as it is written")
		{
			identity_config c{R"(
identity {
  connectors { mx { clients = ["192.0.2.1"]; } }
  directory { backends = [ { type = "map"; domains = "/nonexistent"; } ]; cache_ttl = 1min; }
}
)"};

			REQUIRE_MESSAGE(c.ok(), c.error);
			CHECK(rspamd_identity_has_directory(c.cfg));

			const auto *dir = rspamd_identity_get_directory(c.cfg);
			REQUIRE(dir != nullptr);
			const auto *backends = ucl_object_lookup(dir, "backends");
			REQUIRE(backends != nullptr);
			REQUIRE(ucl_object_type(backends) == UCL_ARRAY);
			const auto *type = ucl_object_lookup(ucl_array_head(backends), "type");
			REQUIRE(type != nullptr);
			CHECK(ucl_object_tostring(type) == "map"sv);
			/* What only its backend knows is not looked at here */
			CHECK(ucl_object_lookup(ucl_array_head(backends), "domains") != nullptr);
			CHECK(ucl_object_todouble(ucl_object_lookup(dir, "cache_ttl")) == doctest::Approx(60.0));
		}
	}

	TEST_CASE("config: bad options are errors")
	{
		struct bad_case {
			const char *text;
			const char *expect;
		};

		const bad_case cases[] = {
			{R"(identity { no_such_option = 1; })", "unknown option `no_such_option'"},
			{R"(identity { timeout = 0; })", "`timeout'"},
			{R"(identity { timeout = -1; })", "`timeout'"},
			{R"(identity { timeout = "soon"; })", "`timeout'"},
			{R"(identity { timeout = 1h; })", "`timeout'"},
			{R"(identity { max_rcpts = 0; })", "`max_rcpts'"},
			{R"(identity { max_rcpts = "many"; })", "`max_rcpts'"},
			{R"(identity { on_error = "panic"; })", "`on_error'"},
			{R"(identity { on_error { sideways = "defer"; } })", "unknown lane `sideways'"},
			{R"(identity { on_error { inbound = "panic"; } })", "`neutral' or `defer'"},
			{R"(identity { learn_on_error = "maybe"; })", "`learn_on_error' must be a boolean"},
			{R"(identity { profiles { sideways = "x"; } })", "unknown lane `sideways'"},
			{R"(identity { profiles { inbound = 1; } })", "settings id name"},
			{R"(identity { tag_delimiters = "+@"; })", "`tag_delimiters'"},
			{R"(identity { tag_delimiters = "x"; })", "`tag_delimiters'"},
			{R"(identity { dotless_domains = ["bad domain"]; })", "`dotless_domains'"},
			{R"(identity { connectors = "mx"; })", "`connectors' must be an object"},
			/* Remote data must never fold a domain */
			{R"(identity { equivalent_domains = ["https://maps.example.net/equivalent_domains.inc"]; })",
			 "only operator-local sources"},
			{R"(identity { equivalent_domains = ["http://maps.example.net/x"]; })",
			 "only operator-local sources"},
			{R"(identity { equivalent_domains = ["justoneword"]; })", "only operator-local sources"},
			{R"(identity { equivalent_domains { "a.example" = 1; } })", "must be a domain"},
		};

		for (const auto &tc: cases) {
			INFO(std::string{tc.text});
			identity_config c{tc.text};

			CHECK_FALSE(c.ok());
			CHECK_MESSAGE(c.error_has(tc.expect), c.error);
		}
	}

	TEST_CASE("config: bad connectors are errors")
	{
		struct bad_case {
			const char *body;
			const char *expect;
		};

		const bad_case cases[] = {
			/* Trust bits */
			{R"(c { clients = ["192.0.2.1"]; trust = ["ip", "root"]; })", "unknown trust bit `root'"},
			{R"(c { clients = ["192.0.2.1"]; trust = ["IP"]; })", "unknown trust bit `IP'"},
			{R"(c { clients = ["192.0.2.1"]; trust = [1]; })", "`trust' must be a list of strings"},
			/* Tenant ids */
			{R"(c { clients = ["192.0.2.1"]; tenant = "default"; })", "bad tenant id `default'"},
			{R"(c { clients = ["192.0.2.1"]; tenant = "Acme"; })", "bad tenant id `Acme'"},
			{R"(c { clients = ["192.0.2.1"]; tenant = "-acme"; })", "bad tenant id `-acme'"},
			{R"(c { clients = ["192.0.2.1"]; tenant = "_acme"; })", "bad tenant id"},
			{R"(c { clients = ["192.0.2.1"]; tenant = "ac me"; })", "bad tenant id"},
			{R"(c { clients = ["192.0.2.1"]; tenant = "ac.me"; })", "bad tenant id"},
			{R"(c { clients = ["192.0.2.1"]; tenant = ""; })", "bad tenant id"},
			{R"(c { clients = ["192.0.2.1"]; tenant = 12; })", "bad tenant id"},
			{R"(c { clients = ["192.0.2.1"]; tenant = "a0123456789012345678901234567890123456789012345678901234567890123"; })",
			 "bad tenant id"},
			/* Lanes */
			{R"(c { clients = ["192.0.2.1"]; lane = "sideways"; })", "bad lane `sideways'"},
			{R"(c { clients = ["192.0.2.1"]; lane = "unknown"; })", "bad lane `unknown'"},
			{R"(c { clients = ["192.0.2.1"]; lane = "Inbound"; })", "bad lane `Inbound'"},
			{R"(c { clients = ["192.0.2.1"]; lane = true; })", "bad lane"},
			/* Clients */
			{R"(c { lane = "inbound"; })", "has no `clients'"},
			{R"(c { mta_tags = ["msa"]; })", "has no `clients'"},
			{R"(c { clients = []; })", "has no `clients'"},
			{R"(c { clients = ["mx.example.com"]; })", "bad client `mx.example.com'"},
			{R"(c { clients = ["192.0.2.1/33"]; })", "network mask is too long"},
			{R"(c { clients = ["192.0.2.1/x"]; })", "bad network mask"},
			{R"(c { clients = ["192.0.2.1/"]; })", "bad network mask"},
			{R"(c { clients = ["::1/129"]; })", "network mask is too long"},
			{R"(c { clients = ["/run/rspamd.sock"]; })", "bad client"},
			{R"(c { clients = [1]; })", "`clients' must be a list of strings"},
			/* The rest */
			{R"(c { clients = ["192.0.2.1"]; trsut = ["ip"]; })", "unknown option `trsut'"},
			{R"(c { clients = ["192.0.2.1"]; auth_domain = "yes please"; })", "`auth_domain' must be a boolean"},
			{R"(c { clients = ["192.0.2.1"]; per_recipient = 2; })", "`per_recipient' must be a boolean"},
			{R"(c { clients = ["192.0.2.1"]; auth_canon = "upper"; })", "`auth_canon'"},
			{R"(c { clients = ["192.0.2.1"]; mta_tags = [""]; })", "`mta_tags'"},
			{R"(c { clients = ["192.0.2.1"]; profile = ""; })", "`profile'"},
			{R"("bad name" { clients = ["192.0.2.1"]; })", "bad connector name"},
			{R"(c = "192.0.2.1";)", "must be an object"},
		};

		for (const auto &tc: cases) {
			INFO(std::string{tc.body});
			const auto text = "identity { connectors { "s + tc.body + " } }";
			identity_config c{text.c_str()};

			CHECK_FALSE(c.ok());
			CHECK_MESSAGE(c.error_has(tc.expect), c.error);
		}
	}

	TEST_CASE("config: tenant id grammar")
	{
		for (const auto *good: {"acme", "a", "0", "a-b_c", "9lives", "defaults",
								"a012345678901234567890123456789012345678901234567890123456789012"}) {
			CAPTURE(good);
			CHECK(rspamd_identity_tenant_is_valid(good, strlen(good)));
		}

		for (const auto *bad: {"", "default", "Acme", "-a", "_a", "a.b", "a b", "a/b", "\xc3\xa9",
							   "a0123456789012345678901234567890123456789012345678901234567890123"}) {
			CAPTURE(bad);
			CHECK_FALSE(rspamd_identity_tenant_is_valid(bad, strlen(bad)));
		}

		/* The length is honoured, not the terminator */
		CHECK(rspamd_identity_tenant_is_valid("acme!", 4));
		CHECK_FALSE(rspamd_identity_tenant_is_valid("acme\0x", 6));
		CHECK_FALSE(rspamd_identity_tenant_is_valid(nullptr, 0));
	}

	TEST_CASE("config: clients that cannot be told apart are errors")
	{
		struct bad_case {
			const char *body;
		};

		const bad_case cases[] = {
			/* The same address, nothing narrows */
			{R"(a { clients = ["192.0.2.1"]; } b { clients = ["192.0.2.1"]; })"},
			/* The same network written in two ways */
			{R"(a { clients = ["10.1.2.3/8"]; } b { clients = ["10.0.0.0/8"]; })"},
			/* An IPv4 address and its mapped form */
			{R"(a { clients = ["192.0.2.1"]; } b { clients = ["::ffff:192.0.2.1"]; })"},
			/* One of several clients is shared */
			{R"(a { clients = ["192.0.2.1", "192.0.2.2"]; } b { clients = ["192.0.2.3", "192.0.2.2"]; })"},
			/* Both narrowed, a tag in common */
			{R"(a { clients = ["192.0.2.1"]; mta_tags = ["msa", "x"]; } b { clients = ["192.0.2.1"]; mta_tags = ["y", "MSA"]; })"},
			/* Both narrowed, but on different things: one request can satisfy both */
			{R"(a { clients = ["192.0.2.1"]; mta_tags = ["msa"]; } b { clients = ["192.0.2.1"]; mta_names = ["mx1"]; })"},
			/* Tags differ for one pair only */
			{R"(a { clients = ["192.0.2.1"]; mta_tags = ["a"]; } b { clients = ["192.0.2.1"]; mta_tags = ["b"]; }
			    c { clients = ["192.0.2.1"]; mta_tags = ["a"]; mta_names = ["n"]; })"},
			/* Unix sockets follow the same rule */
			{R"(a { clients = ["unix"]; } b { clients = ["UNIX"]; })"},
		};

		for (const auto &tc: cases) {
			INFO(std::string{tc.body});
			const auto text = "identity { connectors { "s + tc.body + " } }";
			identity_config c{text.c_str()};

			CHECK_FALSE(c.ok());
			CHECK_MESSAGE(c.error_has("nothing tells them apart"), c.error);
		}
	}

	TEST_CASE("config: overlapping clients that can be resolved")
	{
		SUBCASE("one connector is narrowed")
		{
			identity_config c{R"(identity { connectors {
				a { clients = ["192.0.2.1"]; }
				b { clients = ["192.0.2.1"]; mta_tags = ["msa"]; } } })"};

			REQUIRE_MESSAGE(c.ok(), c.error);
			CHECK(c.match("192.0.2.1") == "a");
			CHECK(c.match("192.0.2.1", "msa") == "b");
			CHECK(c.match("192.0.2.1", "other") == "a");
		}

		SUBCASE("tags have nothing in common")
		{
			identity_config c{R"(identity { connectors {
				a { clients = ["192.0.2.1"]; mta_tags = ["in"]; }
				b { clients = ["192.0.2.1"]; mta_tags = ["out"]; } } })"};

			REQUIRE_MESSAGE(c.ok(), c.error);
			CHECK(c.match("192.0.2.1", "in") == "a");
			CHECK(c.match("192.0.2.1", "out") == "b");
			/* Neither accepts: the peer has no connector */
			CHECK(c.match("192.0.2.1") == "");
			CHECK(c.match("192.0.2.1", "msa") == "");
		}

		SUBCASE("names have nothing in common")
		{
			identity_config c{R"(identity { connectors {
				a { clients = ["192.0.2.1"]; mta_names = ["mx1.example.com"]; mta_tags = ["t"]; }
				b { clients = ["192.0.2.1"]; mta_names = ["mx2.example.com"]; mta_tags = ["t"]; } } })"};

			REQUIRE_MESSAGE(c.ok(), c.error);
			CHECK(c.match("192.0.2.1", "t", "MX1.example.com") == "a");
			CHECK(c.match("192.0.2.1", "t", "mx2.example.com") == "b");
			/* Both the tag and the name are needed */
			CHECK(c.match("192.0.2.1", nullptr, "mx1.example.com") == "");
			CHECK(c.match("192.0.2.1", "t") == "");
		}

		SUBCASE("networks inside each other")
		{
			identity_config c{R"(identity { connectors {
				wide { clients = ["10.0.0.0/8"]; }
				mid  { clients = ["10.1.0.0/16"]; }
				host { clients = ["10.1.2.3"]; } } })"};

			REQUIRE_MESSAGE(c.ok(), c.error);
			CHECK(c.match("10.1.2.3") == "host");
			CHECK(c.match("10.1.2.4") == "mid");
			CHECK(c.match("10.2.0.1") == "wide");
			CHECK(c.match("11.0.0.1") == "");
		}

		SUBCASE("the same client twice in one connector")
		{
			identity_config c{R"(identity { connectors {
				a { clients = ["192.0.2.1", "192.0.2.1/32", "192.0.2.0/24"]; } } })"};

			REQUIRE_MESSAGE(c.ok(), c.error);
			CHECK(c.match("192.0.2.1") == "a");
			CHECK(c.match("192.0.2.200") == "a");
		}
	}

	TEST_CASE("config: a directory needs connectors")
	{
		SUBCASE("refused without any")
		{
			identity_config c{R"(identity { directory { backends = [ { type = "redis"; } ]; } })"};

			CHECK_FALSE(c.ok());
			CHECK_MESSAGE(c.error_has("a directory is configured but no connector is"), c.error);
		}

		SUBCASE("refused whatever the backend is")
		{
			identity_config c{R"(identity { directory { backends { type = "from_a_plugin"; } } })"};

			CHECK_FALSE(c.ok());
			CHECK_MESSAGE(c.error_has("a directory is configured but no connector is"), c.error);
		}

		SUBCASE("accepted with one")
		{
			identity_config c{R"(identity {
				directory { backends = [ { type = "redis"; } ]; }
				connectors { mx { clients = ["192.0.2.1"]; } } })"};

			REQUIRE_MESSAGE(c.ok(), c.error);
			CHECK(rspamd_identity_has_directory(c.cfg));
			CHECK(rspamd_identity_has_connectors(c.cfg));
		}

		SUBCASE("the connector may come in another section")
		{
			identity_config c{R"(
identity { directory { backends = [ { type = "redis"; } ]; } }
identity { connectors { mx { clients = ["192.0.2.1"]; } } }
)"};

			REQUIRE_MESSAGE(c.ok(), c.error);
		}

		SUBCASE("an empty directory is no directory")
		{
			identity_config c{"identity { directory { } }"};

			REQUIRE_MESSAGE(c.ok(), c.error);
			CHECK_FALSE(rspamd_identity_has_directory(c.cfg));
		}
	}

	TEST_CASE("config: the shape of a directory")
	{
		const auto with_directory = [](const char *directory) {
			return std::string{"identity { connectors { mx { clients = [\"192.0.2.1\"]; } }\n"} +
				   directory + "\n}";
		};

		SUBCASE("everything that can be written")
		{
			identity_config c{with_directory(R"(directory {
				backends = [
					{ type = "map"; domains = "/nonexistent"; },
					{ type = "redis"; name = "main"; servers = "127.0.0.1"; timeout = 100ms; },
					{ type = "redis"; name = "second"; prefix = "other:"; kinds = ["a"]; },
					{ type = "from_a_plugin"; anything = { goes = true; } },
				];
				prefix = "dir:";
				cache_size = 1000;
				cache_ttl = 1min;
				negative_ttl = 0;
			})")
								  .c_str()};

			REQUIRE_MESSAGE(c.ok(), c.error);
			CHECK(rspamd_identity_has_directory(c.cfg));
		}

		SUBCASE("one backend needs no list")
		{
			identity_config c{with_directory(R"(directory { backends { type = "map"; } })").c_str()};

			REQUIRE_MESSAGE(c.ok(), c.error);
			CHECK(rspamd_identity_has_directory(c.cfg));
		}

		SUBCASE("backends written one by one")
		{
			identity_config c{with_directory(R"(directory {
				backends { type = "map"; }
				backends { type = "redis"; }
			})")
								  .c_str()};

			REQUIRE_MESSAGE(c.ok(), c.error);
		}

		struct bad_case {
			const char *directory;
			const char *error;
		};

		const bad_case bad[] = {
			{R"(directory = "/etc/rspamd/tenants.map";)", "`directory' must be an object"},
			{R"(directory = true;)", "`directory' must be an object"},
			{R"(directory = ["map"];)", "`directory' must be an object"},
			{R"(directory { prefix = "rsid:"; })", "`directory' has no backend"},
			{R"(directory { backends = []; })", "`directory' has no backend"},
			{R"(directory { backends = ["map"]; })", "backend #1 must be an object"},
			{R"(directory { backends = [ { type = "map"; }, "redis" ]; })", "backend #2 must be an object"},
			{R"(directory { backends = [ { domains = "/nonexistent"; } ]; })", "backend #1 has no `type'"},
			{R"(directory { backends = [ { type = ""; } ]; })", "backend #1 has no `type'"},
			{R"(directory { backends = [ { type = 5; } ]; })", "backend #1 has no `type'"},
			{R"(directory { backends = [ { type = "map"; name = ""; } ]; })", "backend #1: `name' must be a string"},
			{R"(directory { backends = [ { type = "redis"; }, { type = "redis"; } ]; })",
			 "two backends are named `redis'"},
			{R"(directory { backends = [ { type = "redis"; name = "a"; }, { type = "map"; name = "a"; } ]; })",
			 "two backends are named `a'"},
			{R"(directory { backends = [ { type = "map"; } ]; prefix = 5; })", "`prefix' must be a string"},
			{R"(directory { backends = [ { type = "map"; } ]; cache_size = 0; })",
			 "`cache_size' must be a whole number from 1 to 16777216"},
			{R"(directory { backends = [ { type = "map"; } ]; cache_size = 1.5; })",
			 "`cache_size' must be a whole number"},
			{R"(directory { backends = [ { type = "map"; } ]; cache_size = "big"; })",
			 "`cache_size' must be a whole number"},
			{R"(directory { backends = [ { type = "map"; } ]; cache_size = 100000000; })",
			 "`cache_size' must be a whole number"},
			{R"(directory { backends = [ { type = "map"; } ]; cache_ttl = -1; })",
			 "`cache_ttl' must be a time from 0 to 86400 seconds"},
			{R"(directory { backends = [ { type = "map"; } ]; cache_ttl = "long"; })",
			 "`cache_ttl' must be a time"},
			{R"(directory { backends = [ { type = "map"; } ]; negative_ttl = 2d; })",
			 "`negative_ttl' must be a time from 0 to 86400 seconds"},
			{R"(directory { backends = [ { type = "map"; } ]; backend = "map"; })", "unknown option `backend'"},
			{R"(directory { backends = [ { type = "map"; } ]; domains = "/nonexistent"; })",
			 "unknown option `domains'"},
			{R"(directory { backends = [ { type = "map"; } ]; } directory { backends = [ { type = "redis"; } ]; })",
			 "`directory' is written more than once"},
		};

		for (const auto &b: bad) {
			CAPTURE(b.directory);
			identity_config c{with_directory(b.directory).c_str()};

			CHECK_FALSE(c.ok());
			CHECK_MESSAGE(c.error_has(b.error), c.error);
		}
	}

	TEST_CASE("config: the directory is built after the plugins")
	{
		/*
		 * The Lua side: lua_identity.setup gets the object of the section and
		 * checks what each backend takes. lualib comes from the installed
		 * tree, LUALIBDIR overrides it.
		 */
		const auto post_load = [](identity_config &c, std::string &error) {
			auto *L = RSPAMD_LUA_CFG_STATE(c.cfg);

			REQUIRE(L != nullptr);
			rspamd_lua_set_path(L, nullptr, nullptr);
			rspamd_lua_set_globals(c.cfg, L);

			GError *err = nullptr;
			const auto ok = rspamd_identity_config_post_load(c.cfg, &err);

			if (err != nullptr) {
				error = err->message;
				g_error_free(err);
			}

			return ok;
		};
		const auto lua_string = [](identity_config &c, const char *expr) {
			auto *L = RSPAMD_LUA_CFG_STATE(c.cfg);
			const auto chunk = "return tostring("s + expr + ")";

			REQUIRE_MESSAGE(luaL_dostring(L, chunk.c_str()) == 0, lua_tostring(L, -1));

			std::string res{lua_tostring(L, -1)};
			lua_settop(L, 0);

			return res;
		};
		const auto with_directory = [](const char *directory) {
			return std::string{"identity { timeout = 300ms; connectors { mx { clients = [\"192.0.2.1\"]; } }\n"} +
				   directory + "\n}";
		};

		SUBCASE("no directory, nothing to build")
		{
			identity_config c{"identity { connectors { mx { clients = [\"192.0.2.1\"]; } } }"};
			std::string error;

			REQUIRE_MESSAGE(c.ok(), c.error);
			CHECK(post_load(c, error));
			CHECK(error.empty());
			CHECK(lua_string(c, "package.loaded['lua_identity']") == "nil");
		}

		SUBCASE("a directory is built and gets the options of the section")
		{
			identity_config c{with_directory(R"(directory {
				backends = [ { type = "map"; domains = ["example.com acme"]; } ];
				cache_size = 500;
				cache_ttl = 1min;
			})")
								  .c_str()};
			std::string error;

			REQUIRE_MESSAGE(c.ok(), c.error);
			REQUIRE_MESSAGE(post_load(c, error), error);
			CHECK(lua_string(c, "require('lua_identity').is_configured()") == "true");
			CHECK(lua_string(c, "require('lua_identity').stats().backends.map ~= nil") == "true");
		}

		SUBCASE("one backend written without a list")
		{
			identity_config c{
				with_directory(R"(directory { backends { type = "map"; domains = ["example.com acme"]; } })")
					.c_str()};
			std::string error;

			REQUIRE_MESSAGE(c.ok(), c.error);
			REQUIRE_MESSAGE(post_load(c, error), error);
			CHECK(lua_string(c, "require('lua_identity').is_configured()") == "true");
		}

		SUBCASE("a backend of a plugin")
		{
			identity_config c{with_directory(R"(directory {
				backends = [ { type = "from_a_plugin"; answer = "acme"; } ];
			})")
								  .c_str()};
			std::string error;

			REQUIRE_MESSAGE(c.ok(), c.error);

			auto *L = RSPAMD_LUA_CFG_STATE(c.cfg);

			rspamd_lua_set_path(L, nullptr, nullptr);
			rspamd_lua_set_globals(c.cfg, L);
			REQUIRE_MESSAGE(luaL_dostring(L, R"(
				seen_timeout = nil
				assert(require('lua_identity').register_backend('from_a_plugin', {
					configure = function(opts, ctx)
						seen_timeout = ctx.timeout
						return { sync = true, lookup = function(_, _, cb) cb(nil, {}) end, answer = opts.answer }
					end
				}))
			)") == 0,
							lua_tostring(L, -1));
			REQUIRE_MESSAGE(post_load(c, error), error);
			/* The backend is told how long it may take */
			CHECK(lua_string(c, "seen_timeout") == "0.3");
		}

		struct bad_case {
			const char *directory;
			const char *error;
		};

		const bad_case bad[] = {
			{R"(directory { backends = [ { type = "nosuch"; } ]; })",
			 "identity: `directory': backend `nosuch`: unknown type `nosuch`"},
			{R"(directory { backends = [ { type = "map"; } ]; })",
			 "identity: `directory': backend `map`: no map is defined"},
			{R"(directory { backends = [ { type = "map"; name = "local"; domain = "/nonexistent"; } ]; })",
			 "identity: `directory': backend `local`: unknown option `domain`"},
			{R"(directory { backends = [ { type = "map"; domains = ["example.com acme"]; kinds = ["u"]; } ]; })",
			 "identity: `directory': backend `map`: it has no keys of the kind `u`"},
			{R"(directory { backends = [ { type = "redis"; servers = "127.0.0.1"; timeout = 1s; } ]; })",
			 "identity: `directory': backend `redis`: `timeout` (1) is above identity.timeout (0.3)"},
			{R"(directory { backends = [ { type = "redis"; } ]; })",
			 "identity: `directory': backend `redis`: no Redis servers are defined"},
		};

		for (const auto &b: bad) {
			CAPTURE(b.directory);
			identity_config c{with_directory(b.directory).c_str()};
			std::string error;

			REQUIRE_MESSAGE(c.ok(), c.error);
			CHECK_FALSE(post_load(c, error));
			CHECK_MESSAGE(error.find(b.error) != std::string::npos, error);
		}
	}

	TEST_CASE("connectors: properties")
	{
		identity_config c{R"(identity { connectors {
			full { clients = ["192.0.2.1", "2001:db8::/32", "unix"]; mta_tags = "MSA"; mta_names = ["Mx.Example.Com"];
			       lane = "outbound"; trust = ["identity", "user", "ip", "deliver_to", "settings"];
			       tenant = "acme-1"; auth_domain = true; per_recipient = true; profile = "out"; auth_canon = "exact"; }
			bare { clients = "192.0.2.2"; } } })"};

		REQUIRE_MESSAGE(c.ok(), c.error);

		const auto *full = rspamd_identity_find_connector(c.cfg, "full");
		REQUIRE(full != nullptr);
		CHECK(rspamd_identity_connector_name(full) == "full"sv);
		CHECK(rspamd_identity_connector_lane(full) == RSPAMD_IDENTITY_LANE_OUTBOUND);
		CHECK(rspamd_identity_connector_trust(full) == RSPAMD_IDENTITY_TRUST_ALL);
		CHECK(rspamd_identity_connector_tenant(full) == "acme-1"sv);
		CHECK(rspamd_identity_connector_profile(full) == "out"sv);
		CHECK(rspamd_identity_connector_auth_domain(full));
		CHECK(rspamd_identity_connector_per_recipient(full));
		CHECK(rspamd_identity_connector_auth_exact(full));
		CHECK_FALSE(rspamd_identity_connector_is_implicit(full));

		const auto *bare = rspamd_identity_find_connector(c.cfg, "bare");
		REQUIRE(bare != nullptr);
		CHECK(rspamd_identity_connector_lane(bare) == RSPAMD_IDENTITY_LANE_UNKNOWN);
		CHECK(rspamd_identity_connector_trust(bare) == 0);
		CHECK(rspamd_identity_connector_tenant(bare) == nullptr);
		CHECK(rspamd_identity_connector_profile(bare) == nullptr);
		CHECK_FALSE(rspamd_identity_connector_auth_domain(bare));
		CHECK_FALSE(rspamd_identity_connector_per_recipient(bare));
		CHECK_FALSE(rspamd_identity_connector_auth_exact(bare));

		CHECK(rspamd_identity_find_connector(c.cfg, "nope") == nullptr);

		/* A scalar is a list of one; tags and names ignore the case */
		CHECK(c.match("192.0.2.1", "msa", "mx.example.com") == "full");
		CHECK(c.match("2001:db8::25", "Msa", "MX.EXAMPLE.COM") == "full");
		CHECK(c.match("2001:db9::25", "msa", "mx.example.com") == "");
		CHECK(c.match("192.0.2.2") == "bare");
	}

	TEST_CASE("connectors: the socket peer decides")
	{
		identity_config c{spec_connectors};

		REQUIRE_MESSAGE(c.ok(), c.error);
		CHECK(rspamd_identity_connectors_count(c.cfg) == 4);

		SUBCASE("by address and by network")
		{
			CHECK(c.match("192.0.2.10") == "mx");
			CHECK(c.match("10.1.0.1") == "api");
			CHECK(c.match("10.1.0.15") == "api");
			CHECK(c.match("10.1.0.16") == "");
			CHECK(c.match("198.51.100.7") == "acme");
			CHECK(c.match("198.51.100.8") == "");
			/* A mapped address is the same peer */
			CHECK(c.match("::ffff:192.0.2.10") == "mx");
			CHECK(c.match("2001:db8::1") == "");
		}

		SUBCASE("a tag chooses among the connectors of the peer")
		{
			CHECK(c.match("192.0.2.10", "msa") == "msa");
			CHECK(c.match("192.0.2.10", "MSA") == "msa");
			CHECK(c.match("192.0.2.10", "other") == "mx");
			CHECK(c.match("192.0.2.10", "") == "mx");
		}

		SUBCASE("a tag never gives a connector that does not list the peer")
		{
			/* Not a client of anything */
			CHECK(c.match("203.0.113.1", "msa") == "");
			/* A client of another connector */
			CHECK(c.match("198.51.100.7", "msa") == "acme");
			CHECK(c.match("10.1.0.1", "msa") == "api");

			auto peer = c.accept("203.0.113.1");
			CHECK(peer.candidates == nullptr);
			CHECK((peer.flags & RSPAMD_IDENTITY_PEER_SET) != 0);
		}

		SUBCASE("the first choice is final")
		{
			auto peer = c.accept("192.0.2.10");

			CHECK((peer.flags & RSPAMD_IDENTITY_PEER_BOUND) == 0);
			const auto *first = rspamd_identity_peer_bind(&peer, nullptr, 0, nullptr, 0);
			REQUIRE(first != nullptr);
			CHECK(rspamd_identity_connector_name(first) == "mx"sv);
			CHECK((peer.flags & RSPAMD_IDENTITY_PEER_BOUND) != 0);
			/* A tag that arrives later changes nothing */
			CHECK(rspamd_identity_peer_bind(&peer, "msa", 3, nullptr, 0) == first);
			CHECK(rspamd_identity_peer_trust(&peer) ==
				  (RSPAMD_IDENTITY_TRUST_IP | RSPAMD_IDENTITY_TRUST_DELIVER_TO));
		}
	}

	TEST_CASE("connectors: a specific connector hides a wider one")
	{
		identity_config c{R"(identity { connectors {
			edge  { clients = ["10.1.1.1"]; trust = ["ip"]; }
			admin { clients = ["10.0.0.0/8"]; mta_tags = ["admin"]; trust = ["identity", "user", "ip", "deliver_to", "settings"]; }
			tagged { clients = ["10.2.2.2"]; mta_tags = ["t"]; trust = ["ip"]; } } })"};

		REQUIRE_MESSAGE(c.ok(), c.error);

		/* The operator said what 10.1.1.1 is: a tag cannot move it to the wide,
		 * more privileged connector */
		CHECK(c.match("10.1.1.1", "admin") == "edge");
		CHECK(c.trust("10.1.1.1", "admin") == RSPAMD_IDENTITY_TRUST_IP);
		/* Other hosts of the network may use the tag */
		CHECK(c.match("10.9.9.9", "admin") == "admin");
		CHECK(c.match("10.9.9.9") == "");
		CHECK(c.trust("10.9.9.9") == 0);
		/* A narrowed connector that refuses the request does not hide the
		 * wider one: the peer is listed in both */
		CHECK(c.match("10.2.2.2", "t") == "tagged");
		CHECK(c.match("10.2.2.2", "admin") == "admin");
		CHECK(c.match("10.2.2.2") == "");
	}

	TEST_CASE("connectors: unix sockets and loopback")
	{
		SUBCASE("nothing configured")
		{
			identity_config c{"options { }"};

			/* A unix socket is trusted for everything */
			auto peer = c.accept("/tmp/rspamd-test.sock");
			CHECK((peer.flags & RSPAMD_IDENTITY_PEER_UNIX) != 0);
			const auto *conn = rspamd_identity_peer_bind(&peer, nullptr, 0, nullptr, 0);
			REQUIRE(conn != nullptr);
			CHECK(rspamd_identity_connector_is_implicit(conn));
			CHECK(rspamd_identity_connector_name(conn) == "unix"sv);
			CHECK(rspamd_identity_connector_lane(conn) == RSPAMD_IDENTITY_LANE_UNKNOWN);
			CHECK(rspamd_identity_peer_trust(&peer) == RSPAMD_IDENTITY_TRUST_ALL);
			CHECK(rspamd_identity_peer_trusts(c.cfg, &peer, RSPAMD_IDENTITY_TRUST_IDENTITY));

			/* Loopback is an ordinary peer */
			for (const auto *lo: {"127.0.0.1", "::1"}) {
				CAPTURE(lo);
				CHECK(c.match(lo) == "");
				CHECK(c.trust(lo) == 0);
				/* The assertion headers are closed in every mode */
				CHECK_FALSE(c.trusts(lo, RSPAMD_IDENTITY_TRUST_IDENTITY));
				/* The legacy ones are open while there are no connectors */
				CHECK(c.trusts(lo, RSPAMD_IDENTITY_TRUST_USER));
				CHECK(c.trusts(lo, RSPAMD_IDENTITY_TRUST_IP));
				CHECK(c.trusts(lo, RSPAMD_IDENTITY_TRUST_DELIVER_TO));
				CHECK(c.trusts(lo, RSPAMD_IDENTITY_TRUST_SETTINGS));
			}
		}

		SUBCASE("connectors configured")
		{
			identity_config c{spec_connectors};

			REQUIRE_MESSAGE(c.ok(), c.error);

			/* No connector lists unix: the implicit one still applies */
			CHECK(c.match("/tmp/rspamd-test.sock") == "unix");
			CHECK(c.trust("/tmp/rspamd-test.sock") == RSPAMD_IDENTITY_TRUST_ALL);

			/* Loopback and strangers get nothing at all now */
			for (const auto *addr: {"127.0.0.1", "::1", "203.0.113.1"}) {
				CAPTURE(addr);
				CHECK(c.match(addr) == "");

				for (auto bit: {RSPAMD_IDENTITY_TRUST_IDENTITY, RSPAMD_IDENTITY_TRUST_USER,
								RSPAMD_IDENTITY_TRUST_IP, RSPAMD_IDENTITY_TRUST_DELIVER_TO,
								RSPAMD_IDENTITY_TRUST_SETTINGS}) {
					CHECK_FALSE(c.trusts(addr, bit));
				}
			}

			/* A connector gives its bits and no other */
			CHECK(c.trusts("192.0.2.10", RSPAMD_IDENTITY_TRUST_IP));
			CHECK(c.trusts("192.0.2.10", RSPAMD_IDENTITY_TRUST_DELIVER_TO));
			CHECK_FALSE(c.trusts("192.0.2.10", RSPAMD_IDENTITY_TRUST_USER));
			CHECK_FALSE(c.trusts("192.0.2.10", RSPAMD_IDENTITY_TRUST_IDENTITY));
			CHECK(c.trusts("10.1.0.1", RSPAMD_IDENTITY_TRUST_IDENTITY));
			CHECK(c.trust("198.51.100.7") == 0);
		}

		SUBCASE("a connector for unix sockets")
		{
			identity_config c{R"(identity { connectors {
				local { clients = ["unix"]; trust = ["ip"]; lane = "inbound"; }
				submit { clients = ["unix"]; mta_tags = ["msa"]; trust = ["user"]; lane = "outbound"; } } })"};

			REQUIRE_MESSAGE(c.ok(), c.error);
			CHECK(c.match("/tmp/rspamd-test.sock") == "local");
			CHECK(c.trust("/tmp/rspamd-test.sock") == RSPAMD_IDENTITY_TRUST_IP);
			CHECK(c.match("/tmp/rspamd-test.sock", "msa") == "submit");
			/* `unix` names sockets, not hosts */
			CHECK(c.match("127.0.0.1") == "");
		}

		SUBCASE("a unix connector that refuses the request")
		{
			identity_config c{R"(identity { connectors {
				submit { clients = ["unix"]; mta_tags = ["msa"]; trust = ["user"]; } } })"};

			REQUIRE_MESSAGE(c.ok(), c.error);
			CHECK(c.match("/tmp/rspamd-test.sock", "msa") == "submit");
			CHECK(c.match("/tmp/rspamd-test.sock") == "unix");
		}
	}

	TEST_CASE("connectors: tasks with no client and transport trust")
	{
		identity_config c{spec_connectors};

		REQUIRE_MESSAGE(c.ok(), c.error);

		SUBCASE("a task that no network client is behind")
		{
			struct rspamd_identity_peer peer{};

			CHECK(rspamd_identity_peer_bind(&peer, "msa", 3, nullptr, 0) == nullptr);
			CHECK(rspamd_identity_peer_trust(&peer) == RSPAMD_IDENTITY_TRUST_ALL);
			CHECK(rspamd_identity_peer_trusts(c.cfg, &peer, RSPAMD_IDENTITY_TRUST_IDENTITY));
			CHECK(rspamd_identity_peer_trusts(c.cfg, &peer, RSPAMD_IDENTITY_TRUST_USER));
		}

		SUBCASE("no address at all is a stranger")
		{
			struct rspamd_identity_peer peer;

			rspamd_identity_match_peer(c.cfg, nullptr, &peer);
			CHECK((peer.flags & RSPAMD_IDENTITY_PEER_SET) != 0);
			CHECK(rspamd_identity_peer_bind(&peer, nullptr, 0, nullptr, 0) == nullptr);
			CHECK(rspamd_identity_peer_trust(&peer) == 0);
			CHECK_FALSE(rspamd_identity_peer_trusts(c.cfg, &peer, RSPAMD_IDENTITY_TRUST_USER));
		}

		SUBCASE("bits of the transport add to the connector's")
		{
			auto peer = c.accept("192.0.2.10");

			peer.trust |= RSPAMD_IDENTITY_TRUST_IDENTITY | RSPAMD_IDENTITY_TRUST_USER;
			rspamd_identity_peer_bind(&peer, nullptr, 0, nullptr, 0);
			CHECK(rspamd_identity_peer_trust(&peer) ==
				  (RSPAMD_IDENTITY_TRUST_IP | RSPAMD_IDENTITY_TRUST_DELIVER_TO |
				   RSPAMD_IDENTITY_TRUST_IDENTITY | RSPAMD_IDENTITY_TRUST_USER));

			/* With no connector too */
			auto stranger = c.accept("203.0.113.1");
			stranger.trust |= RSPAMD_IDENTITY_TRUST_DELIVER_TO;
			rspamd_identity_peer_bind(&stranger, nullptr, 0, nullptr, 0);
			CHECK(rspamd_identity_peer_trusts(c.cfg, &stranger, RSPAMD_IDENTITY_TRUST_DELIVER_TO));
			CHECK_FALSE(rspamd_identity_peer_trusts(c.cfg, &stranger, RSPAMD_IDENTITY_TRUST_USER));
		}
	}

	TEST_CASE("identity: a plain install")
	{
		identity_config c{"options { }"};

		SUBCASE("nothing is known")
		{
			identity_task t{c};
			const auto *id = t.identity();

			REQUIRE(id != nullptr);
			CHECK(id->tenant == nullptr);
			CHECK(id->account == nullptr);
			CHECK(id->connector == nullptr);
			CHECK(id->lane == RSPAMD_IDENTITY_LANE_INBOUND);
			CHECK(id->status == RSPAMD_IDENTITY_STATUS_IMPLICIT);
			CHECK(id->source == RSPAMD_IDENTITY_SOURCE_IMPLICIT);
			CHECK(id->flags == RSPAMD_IDENTITY_FLAG_SEALED);
			CHECK(id->n_tenants == 0);
			CHECK(id->n_unowned == 0);
		}

		SUBCASE("inbound: the first envelope recipient in its canonical form")
		{
			identity_task t{c};

			t.rcpt("<First.Last+tag@GMail.com>").rcpt("<second@example.com>");
			CHECK(t.lane() == RSPAMD_IDENTITY_LANE_INBOUND);
			CHECK(t.account() == "firstlast@gmail.com");
			CHECK(t.identity()->status == RSPAMD_IDENTITY_STATUS_IMPLICIT);
			CHECK(t.identity()->tenant == nullptr);
			/* The address itself is not touched */
			const auto *addr = static_cast<const struct rspamd_email_address *>(
				g_ptr_array_index(t.task->rcpt_envelope, 0));
			CHECK(std::string_view{addr->addr, addr->addr_len} == "First.Last+tag@GMail.com");
		}

		SUBCASE("inbound: Deliver-To goes first")
		{
			identity_task t{c};

			t.rcpt("<rcpt@example.com>").deliver_to("Mailbox+folder@Example.COM");
			CHECK(t.account() == "mailbox@example.com");
		}

		SUBCASE("inbound: a mailbox with no domain is its local part")
		{
			identity_task t{c};

			t.deliver_to("PostMaster+x");
			CHECK(t.account() == "postmaster");
		}

		SUBCASE("inbound: a recipient with no local part has no account")
		{
			identity_task t{c};

			t.deliver_to("@example.com");
			CHECK(t.identity()->account == nullptr);
		}

		SUBCASE("a login makes the scan outbound")
		{
			identity_task t{c};

			t.rcpt("<stranger@example.net>").user("Bob.Smith+imap@Example.COM");
			CHECK(t.lane() == RSPAMD_IDENTITY_LANE_OUTBOUND);
			/* The login, never the recipient */
			CHECK(t.account() == "bob.smith@example.com");
			CHECK(t.identity()->status == RSPAMD_IDENTITY_STATUS_IMPLICIT);
			CHECK(t.identity()->source == RSPAMD_IDENTITY_SOURCE_IMPLICIT);
		}

		SUBCASE("a login that is not a mailbox is lowercased and kept whole")
		{
			identity_task t{c};

			t.user("Bob+Smith");
			CHECK(t.lane() == RSPAMD_IDENTITY_LANE_OUTBOUND);
			CHECK(t.account() == "bob+smith");
		}

		SUBCASE("an empty login is no credential")
		{
			identity_task t{c};

			t.rcpt("<rcpt@example.com>").user("");
			CHECK(t.lane() == RSPAMD_IDENTITY_LANE_INBOUND);
			CHECK(t.account() == "rcpt@example.com");
		}

		SUBCASE("the wire recipient counts after a rewrite")
		{
			identity_task t{c};

			t.rcpt("<alias@example.com>").rcpt("<target@example.net>");
			/* What an alias rewrite leaves: the new address first, the one
			 * that was received kept as the original */
			auto *rewritten = static_cast<struct rspamd_email_address *>(
				g_ptr_array_index(t.task->rcpt_envelope, 0));
			auto *original = static_cast<struct rspamd_email_address *>(
				g_ptr_array_index(t.task->rcpt_envelope, 1));
			rewritten->flags |= RSPAMD_EMAIL_ADDR_ALIASED;
			original->flags |= RSPAMD_EMAIL_ADDR_ORIGINAL;
			CHECK(t.account() == "target@example.net");
		}
	}

	TEST_CASE("principal recipient: a plain install")
	{
		identity_config c{"options { }"};
		const auto principal = [](identity_task &t) -> std::string {
			const auto *r = rspamd_task_get_principal_recipient(t.task);
			return r != nullptr ? r : "(null)";
		};

		SUBCASE("no recipient at all")
		{
			identity_task t{c};

			CHECK(rspamd_task_get_principal_recipient(t.task) == nullptr);
			/* Asking is what resolves a task that never ran the stage */
			CHECK(t.task->identity != nullptr);
		}

		SUBCASE("the first envelope recipient in its canonical form")
		{
			identity_task t{c};

			t.rcpt("<First.Last+tag@GMail.com>").rcpt("<second@example.com>");
			CHECK(principal(t) == "firstlast@gmail.com");
			/* One string serves both on inbound */
			CHECK(rspamd_task_get_principal_recipient(t.task) == t.identity()->account);
		}

		SUBCASE("a tag and letter case fold into one recipient")
		{
			identity_task plain{c}, tagged{c}, upper{c};

			plain.rcpt("<user@example.com>");
			tagged.rcpt("<user+lists@example.com>");
			upper.rcpt("<User@EXAMPLE.com>");
			CHECK(principal(plain) == "user@example.com");
			CHECK(principal(tagged) == principal(plain));
			CHECK(principal(upper) == principal(plain));
		}

		SUBCASE("Deliver-To goes first when nothing gates it")
		{
			identity_task t{c};

			t.rcpt("<rcpt@example.com>").deliver_to("Mailbox+folder@Example.COM");
			CHECK(principal(t) == "mailbox@example.com");
		}

		SUBCASE("a Deliver-To with no domain is its local part")
		{
			identity_task t{c};

			t.rcpt("<rcpt@example.com>").deliver_to("PostMaster+x");
			CHECK(principal(t) == "postmaster");
		}

		SUBCASE("a Deliver-To with no local part gives nothing")
		{
			identity_task t{c};

			t.rcpt("<rcpt@example.com>").deliver_to("@example.com");
			CHECK(rspamd_task_get_principal_recipient(t.task) == nullptr);
		}

		SUBCASE("an empty Deliver-To is none")
		{
			identity_task t{c};

			t.rcpt("<Rcpt+x@example.com>").deliver_to("");
			CHECK(principal(t) == "rcpt@example.com");
		}

		SUBCASE("a value that cannot be a part of a key gives nothing")
		{
			identity_task t{c};

			t.deliver_to("user\x01name@example.com");
			CHECK(rspamd_task_get_principal_recipient(t.task) == nullptr);
		}

		SUBCASE("outbound: still the recipient, the account is the login")
		{
			identity_task t{c};

			t.rcpt("<Stranger+x@Example.NET>").user("bob@example.com");
			CHECK(t.lane() == RSPAMD_IDENTITY_LANE_OUTBOUND);
			CHECK(t.account() == "bob@example.com");
			CHECK(principal(t) == "stranger@example.net");
		}

		SUBCASE("outbound: Deliver-To goes first as well")
		{
			identity_task t{c};

			t.rcpt("<stranger@example.net>").user("bob@example.com").deliver_to("Box+a@example.org");
			CHECK(t.account() == "bob@example.com");
			CHECK(principal(t) == "box@example.org");
		}

		SUBCASE("outbound with no recipient")
		{
			identity_task t{c};

			t.user("bob@example.com");
			CHECK(t.account() == "bob@example.com");
			CHECK(rspamd_task_get_principal_recipient(t.task) == nullptr);
		}

		SUBCASE("the wire recipient counts when a rewrite came first")
		{
			identity_task t{c};

			t.rcpt("<target@example.net>").rcpt("<Alias+x@example.com>");
			/* What an alias rewrite leaves: the new address first, the one
			 * that was received kept as the original */
			auto *rewritten = static_cast<struct rspamd_email_address *>(
				g_ptr_array_index(t.task->rcpt_envelope, 0));
			auto *original = static_cast<struct rspamd_email_address *>(
				g_ptr_array_index(t.task->rcpt_envelope, 1));
			rewritten->flags |= RSPAMD_EMAIL_ADDR_ALIASED;
			original->flags |= RSPAMD_EMAIL_ADDR_ORIGINAL;
			CHECK(principal(t) == "alias@example.com");
		}

		SUBCASE("fixed once: a rewrite after the identity changes nothing")
		{
			identity_task t{c};

			t.rcpt("<Alias+x@example.com>");
			rspamd_task_resolve_identity(t.task);

			const auto *before = rspamd_task_get_principal_recipient(t.task);
			REQUIRE(before != nullptr);
			CHECK(std::string{before} == "alias@example.com");

			/* The recipients are replaced and a Deliver-To shows up */
			auto *first = static_cast<struct rspamd_email_address *>(
				g_ptr_array_index(t.task->rcpt_envelope, 0));
			first->flags |= RSPAMD_EMAIL_ADDR_ORIGINAL;
			g_ptr_array_remove_index(t.task->rcpt_envelope, 0);
			t.rcpt("<target@example.net>");
			g_ptr_array_add(t.task->rcpt_envelope, first);
			t.deliver_to("late@example.org");

			CHECK(rspamd_task_get_principal_recipient(t.task) == before);
			CHECK(std::string{before} == "alias@example.com");
		}

		SUBCASE("a learn request goes the same way")
		{
			/* The stage that fixes it is a part of both stage masks */
			CHECK((RSPAMD_TASK_PROCESS_LEARN & RSPAMD_TASK_STAGE_CONNECT) != 0);
			CHECK((RSPAMD_TASK_PROCESS_ALL & RSPAMD_TASK_STAGE_CONNECT) != 0);

			identity_task scan{c}, learn{c};

			scan.rcpt("<User.Name+tag@GMail.com>");
			learn.rcpt("<username@gmail.com>");
			learn.task->flags |= RSPAMD_TASK_FLAG_LEARN_SPAM;
			/* What the stage calls */
			rspamd_task_resolve_identity(scan.task);
			rspamd_task_resolve_identity(learn.task);
			CHECK(principal(scan) == "username@gmail.com");
			CHECK(principal(learn) == principal(scan));
		}
	}

	TEST_CASE("principal recipient: the headers of the message are the last resort")
	{
		identity_config c{"options { }"};
		const auto principal = [](identity_task &t) -> std::string {
			const auto *r = rspamd_task_get_principal_recipient(t.task);
			return r != nullptr ? r : "(null)";
		};
		constexpr auto msg = "From: <sender@example.net>\r\n"
							 "To: Somebody <Hdr.Rcpt+tag@GMail.com>, <second@example.org>\r\n"
							 "Cc: <copy@example.org>\r\n"
							 "Subject: test\r\n"
							 "\r\n"
							 "hello\r\n";

		SUBCASE("the order: Deliver-To, the envelope, the headers")
		{
			identity_task all{c}, envelope{c}, headers{c};

			all.rcpt("<Rcpt+x@example.com>").deliver_to("Box+folder@Example.COM").message(msg);
			envelope.rcpt("<Rcpt+x@example.com>").message(msg);
			headers.message(msg);
			CHECK(principal(all) == "box@example.com");
			CHECK(principal(envelope) == "rcpt@example.com");
			/* The first address of To, in the same canonical form */
			CHECK(principal(headers) == "hdrrcpt@gmail.com");
		}

		SUBCASE("nothing before the message is parsed, and that is not kept")
		{
			identity_task t{c};

			CHECK(rspamd_task_get_principal_recipient(t.task) == nullptr);
			CHECK(rspamd_task_get_principal_recipient(t.task) == nullptr);
			/* The identity is resolved by then, and the answer still comes */
			REQUIRE(t.task->identity != nullptr);
			CHECK((t.task->identity->flags & RSPAMD_IDENTITY_FLAG_SEALED) != 0);
			t.message(msg);
			CHECK(principal(t) == "hdrrcpt@gmail.com");
		}

		SUBCASE("the identity is not made of a header")
		{
			identity_task t{c};

			t.message(msg);
			CHECK(principal(t) == "hdrrcpt@gmail.com");
			CHECK(t.identity()->account == nullptr);
			CHECK(t.identity()->tenant == nullptr);
			CHECK(t.identity()->status == RSPAMD_IDENTITY_STATUS_IMPLICIT);
			CHECK(t.lane() == RSPAMD_IDENTITY_LANE_INBOUND);
		}

		SUBCASE("outbound: the account is the login")
		{
			identity_task t{c};

			t.user("bob@example.com").message(msg);
			CHECK(t.lane() == RSPAMD_IDENTITY_LANE_OUTBOUND);
			CHECK(t.account() == "bob@example.com");
			CHECK(principal(t) == "hdrrcpt@gmail.com");
		}

		SUBCASE("fixed once: a rewrite of the headers after the answer changes nothing")
		{
			identity_task t{c};

			t.message(msg);

			const auto *before = rspamd_task_get_principal_recipient(t.task);
			REQUIRE(before != nullptr);
			CHECK(std::string{before} == "hdrrcpt@gmail.com");

			/* Nothing of what was received is left, and a recipient shows up */
			auto *rcpts = t.mime_rcpts();

			while (rcpts->len > 0) {
				rspamd_email_address_free(static_cast<struct rspamd_email_address *>(
					g_ptr_array_index(rcpts, 0)));
				g_ptr_array_remove_index(rcpts, 0);
			}

			g_ptr_array_add(rcpts, rspamd_email_address_from_smtp("<target@example.net>",
																  sizeof("<target@example.net>") - 1));
			t.rcpt("<late@example.org>").deliver_to("later@example.org");
			CHECK(rspamd_task_get_principal_recipient(t.task) == before);
			CHECK(std::string{before} == "hdrrcpt@gmail.com");
		}

		SUBCASE("the wire address counts when a rewrite came before the question")
		{
			identity_task t{c};

			t.message(msg);

			/* What an alias rewrite leaves: what was received is kept as the
			 * original and the new address is added */
			auto *rcpts = t.mime_rcpts();

			for (auto i = 0u; i < rcpts->len; i++) {
				static_cast<struct rspamd_email_address *>(g_ptr_array_index(rcpts, i))->flags |=
					RSPAMD_EMAIL_ADDR_ORIGINAL;
			}

			auto *rewritten = rspamd_email_address_from_smtp("<target@example.net>",
															 sizeof("<target@example.net>") - 1);
			REQUIRE(rewritten != nullptr);
			rewritten->flags |= RSPAMD_EMAIL_ADDR_ALIASED;
			/* Before the others, so that the order alone does not decide */
			g_ptr_array_insert(rcpts, 0, rewritten);
			CHECK(principal(t) == "hdrrcpt@gmail.com");
		}

		SUBCASE("a message with no recipient: nobody, and that is final")
		{
			identity_task t{c};

			t.message("From: <sender@example.net>\r\nSubject: test\r\n\r\nhello\r\n");
			CHECK(rspamd_task_get_principal_recipient(t.task) == nullptr);

			/* A recipient that somebody adds to the headers later */
			if (MESSAGE_FIELD(t.task, rcpt_mime) == nullptr) {
				MESSAGE_FIELD(t.task, rcpt_mime) = g_ptr_array_sized_new(1);
			}

			g_ptr_array_add(MESSAGE_FIELD(t.task, rcpt_mime),
							rspamd_email_address_from_smtp("<late@example.org>",
														   sizeof("<late@example.org>") - 1));
			CHECK(rspamd_task_get_principal_recipient(t.task) == nullptr);
		}

		SUBCASE("Cc when there is no To")
		{
			identity_task t{c};

			t.message("From: <sender@example.net>\r\nCc: <Copy+x@Example.org>\r\n"
					  "Subject: test\r\n\r\nhello\r\n");
			CHECK(principal(t) == "copy@example.org");
		}

		SUBCASE("a recipient that the request names and that has no canonical form")
		{
			identity_task t{c};

			/* It was named: the headers do not stand in for it */
			t.deliver_to("@example.com").message(msg);
			CHECK(rspamd_task_get_principal_recipient(t.task) == nullptr);
		}

		SUBCASE("the first two are fixed with the identity: what comes later is no source")
		{
			identity_task t{c};

			rspamd_task_resolve_identity(t.task);
			/* Nobody was named when the identity was resolved */
			t.rcpt("<late@example.org>").deliver_to("later@example.org").message(msg);
			CHECK(principal(t) == "hdrrcpt@gmail.com");
		}

		SUBCASE("a Deliver-To of a source that is not trusted for it is no recipient")
		{
			identity_config gated{R"(identity { connectors {
				blind { clients = ["192.0.2.30"]; trust = ["ip", "user"]; }
			} })"};

			REQUIRE_MESSAGE(gated.ok(), gated.error);

			identity_task t{gated, "192.0.2.30"};

			t.deliver_to("victim@example.com");
			CHECK(rspamd_task_get_principal_recipient(t.task) == nullptr);
			t.message(msg);
			CHECK(principal(t) == "hdrrcpt@gmail.com");
		}

		SUBCASE("the options of the identity section apply")
		{
			identity_config opts{R"(identity {
				tag_delimiters = "+-";
				dotless_domains = ["dots.example"];
			})"};

			REQUIRE_MESSAGE(opts.ok(), opts.error);

			identity_task t{opts}, gmail{opts};

			t.message("To: <A.B-tag@Dots.Example>\r\nSubject: test\r\n\r\nhello\r\n");
			gmail.message(msg);
			CHECK(principal(t) == "ab@dots.example");
			/* gmail.com is not in the list of this configuration */
			CHECK(principal(gmail) == "hdr.rcpt@gmail.com");
		}
	}

	TEST_CASE("principal recipient: the stage that reads the message fixes it")
	{
		constexpr auto stages = RSPAMD_TASK_STAGE_CONNECT | RSPAMD_TASK_STAGE_READ_MESSAGE |
								RSPAMD_TASK_STAGE_DONE;
		constexpr auto msg = "From: <sender@example.net>\r\n"
							 "To: <Hdr.Rcpt+tag@example.org>\r\n"
							 "Subject: test\r\n"
							 "\r\n"
							 "hello\r\n";

		SUBCASE("nobody has asked, and a rewrite that keeps nothing comes too late")
		{
			resolver_fixture f{nullptr};

			f.new_task();
			rspamd_lua_set_path(f.L, nullptr, nullptr);
			f.task->msg.begin = msg;
			f.task->msg.len = strlen(msg);
			rspamd_task_process(f.task, stages);
			REQUIRE(f.task->message != nullptr);
			REQUIRE(MESSAGE_FIELD(f.task, rcpt_mime) != nullptr);

			auto *rcpts = MESSAGE_FIELD(f.task, rcpt_mime);

			while (rcpts->len > 0) {
				rspamd_email_address_free(static_cast<struct rspamd_email_address *>(
					g_ptr_array_index(rcpts, 0)));
				g_ptr_array_remove_index(rcpts, 0);
			}

			CHECK(f.str(rspamd_task_get_principal_recipient(f.task)) == "hdr.rcpt@example.org");
		}

		SUBCASE("a resolver at work sees nobody, the scan has the header later")
		{
			resolver_fixture f{R"(return function(task, ctx, done)
				seen = tostring(task:get_principal_recipient())
				return { status = 'unresolved' }
			end)"};

			f.new_task();
			rspamd_lua_set_path(f.L, nullptr, nullptr);
			f.task->msg.begin = msg;
			f.task->msg.len = strlen(msg);
			rspamd_task_process(f.task, stages);
			CHECK(f.eval("seen") == "nil");
			CHECK(f.str(rspamd_task_get_principal_recipient(f.task)) == "hdr.rcpt@example.org");

			const auto *id = rspamd_task_get_identity(f.task);
			CHECK(id->status == RSPAMD_IDENTITY_STATUS_UNRESOLVED);
			CHECK(id->account == nullptr);
		}

		SUBCASE("a Delivered-To header goes before To, and the resolver hears of neither")
		{
			resolver_fixture f{R"(return function(task, ctx, done)
				seen = tostring(task:get_principal_recipient()) .. ' ' ..
					tostring(ctx.deliver_to) .. ' ' .. tostring(task:get_deliver_to())
				return { status = 'unresolved' }
			end)"};
			constexpr auto delivered = "Delivered-To: Mail.Box+folder@example.org\r\n"
									   "From: <sender@example.net>\r\n"
									   "To: <List+tag@lists.example.org>\r\n"
									   "Subject: test\r\n"
									   "\r\n"
									   "hello\r\n";

			f.new_task();
			rspamd_lua_set_path(f.L, nullptr, nullptr);
			f.task->msg.begin = delivered;
			f.task->msg.len = strlen(delivered);
			rspamd_task_process(f.task, stages);
			CHECK(f.eval("seen") == "nil nil nil");
			CHECK(f.str(rspamd_task_get_principal_recipient(f.task)) == "mail.box@example.org");
			CHECK(rspamd_task_get_identity(f.task)->account == nullptr);
			/* The request had no Deliver-To, and the message gives it none */
			CHECK(f.task->deliver_to == nullptr);
		}

		SUBCASE("a Delivered-To header goes before the envelope recipient of a scan")
		{
			/* The resolver is asked before the message is read: the request only */
			resolver_fixture f{R"(return function(task, ctx, done)
				seen = tostring(task:get_principal_recipient()) .. ' ' ..
					tostring(ctx.deliver_to) .. ' ' .. tostring(ctx.account)
				return { status = 'unresolved', account = ctx.account }
			end)"};
			constexpr auto delivered = "Delivered-To: Mail.Box+folder@example.org\r\n"
									   "From: <sender@example.net>\r\n"
									   "To: <List+tag@lists.example.org>\r\n"
									   "Subject: test\r\n"
									   "\r\n"
									   "hello\r\n";

			f.new_task();
			rspamd_lua_set_path(f.L, nullptr, nullptr);
			f.task->rcpt_envelope = g_ptr_array_sized_new(1);
			g_ptr_array_add(f.task->rcpt_envelope,
							rspamd_email_address_from_smtp("<Rcpt+x@example.com>",
														   sizeof("<Rcpt+x@example.com>") - 1));
			f.task->msg.begin = delivered;
			f.task->msg.len = strlen(delivered);
			rspamd_task_process(f.task, stages);
			REQUIRE(f.task->message != nullptr);
			CHECK(f.eval("seen") == "rcpt@example.com nil rcpt@example.com");
			/* Nobody has asked after the parsing: the stage has fixed it */
			CHECK(f.str(rspamd_task_get_principal_recipient(f.task)) == "mail.box@example.org");
			/* The account is of the request, and so the two differ */
			CHECK(f.str(rspamd_task_get_identity(f.task)->account) == "rcpt@example.com");
			CHECK(f.task->deliver_to == nullptr);
		}

		SUBCASE("the stage fixes the header: a rewrite of the headers comes too late")
		{
			resolver_fixture f{nullptr};
			constexpr auto delivered = "Delivered-To: Mail.Box+folder@example.org\r\n"
									   "From: <sender@example.net>\r\n"
									   "To: <List+tag@lists.example.org>\r\n"
									   "Subject: test\r\n"
									   "\r\n"
									   "hello\r\n";

			f.new_task();
			rspamd_lua_set_path(f.L, nullptr, nullptr);
			f.task->rcpt_envelope = g_ptr_array_sized_new(1);
			g_ptr_array_add(f.task->rcpt_envelope,
							rspamd_email_address_from_smtp("<Rcpt+x@example.com>",
														   sizeof("<Rcpt+x@example.com>") - 1));
			f.task->msg.begin = delivered;
			f.task->msg.len = strlen(delivered);
			rspamd_task_process(f.task, stages);
			REQUIRE(f.task->message != nullptr);

			/* What a symbol does to the header later is no source */
			auto *rh = rspamd_message_get_header_array(f.task, "Delivered-To", FALSE);
			REQUIRE(rh != nullptr);
			rh->decoded = rspamd_mempool_strdup(f.task->task_pool, "late@example.net");
			CHECK(f.str(rspamd_task_get_principal_recipient(f.task)) == "mail.box@example.org");
		}

		SUBCASE("a trusted Deliver-To of the request goes before the header of a scan")
		{
			resolver_fixture f{nullptr};
			constexpr auto delivered = "Delivered-To: Mail.Box+folder@example.org\r\n"
									   "From: <sender@example.net>\r\n"
									   "To: <List+tag@lists.example.org>\r\n"
									   "Subject: test\r\n"
									   "\r\n"
									   "hello\r\n";

			f.new_task();
			rspamd_lua_set_path(f.L, nullptr, nullptr);
			f.task->deliver_to = rspamd_mempool_strdup(f.task->task_pool, "Asked+z@example.net");
			f.task->rcpt_envelope = g_ptr_array_sized_new(1);
			g_ptr_array_add(f.task->rcpt_envelope,
							rspamd_email_address_from_smtp("<Rcpt+x@example.com>",
														   sizeof("<Rcpt+x@example.com>") - 1));
			f.task->msg.begin = delivered;
			f.task->msg.len = strlen(delivered);
			rspamd_task_process(f.task, stages);
			REQUIRE(f.task->message != nullptr);
			CHECK(f.str(rspamd_task_get_principal_recipient(f.task)) == "asked@example.net");
			CHECK(f.str(rspamd_task_get_identity(f.task)->account) == "asked@example.net");
		}
	}

	TEST_CASE("identity: a Delivered-To header is no Deliver-To of the request")
	{
		identity_config c{"options { }"};
		const auto principal = [](identity_task &t) -> std::string {
			const auto *r = rspamd_task_get_principal_recipient(t.task);
			return r != nullptr ? r : "(null)";
		};
		/* A list message that was delivered to a mailbox and is scanned again */
		constexpr auto delivered = "Delivered-To: Mail.Box+folder@GMail.com\r\n"
								   "Delivered-To: <earlier@example.org>\r\n"
								   "From: <sender@example.net>\r\n"
								   "To: The List <List+tag@Lists.Example.org>\r\n"
								   "Subject: test\r\n"
								   "\r\n"
								   "hello\r\n";

		SUBCASE("the parser makes no Deliver-To of the header")
		{
			identity_task t{c};

			t.message(delivered);
			CHECK(t.task->deliver_to == nullptr);

			/* The header is there for whoever wants the header */
			const auto *rh = rspamd_message_get_header_array(t.task, "Delivered-To", FALSE);
			REQUIRE(rh != nullptr);
			CHECK((rh->flags & RSPAMD_HEADER_DELIVERED_TO) != 0);
			CHECK(std::string{rh->decoded} == "Mail.Box+folder@GMail.com");
		}

		SUBCASE("the header goes before the envelope recipient, the account is of the request")
		{
			/*
			 * The principal recipient is of the header, as it always was. The
			 * identity is made of the request alone, so the two name different
			 * mailboxes here
			 */
			identity_task asked_first{c}, parsed_first{c};

			asked_first.rcpt("<Rcpt+x@example.com>");
			/* Before the parsing nobody knows the header: the request answers */
			CHECK(principal(asked_first) == "rcpt@example.com");
			asked_first.message(delivered);
			CHECK(principal(asked_first) == "mailbox@gmail.com");
			CHECK(asked_first.account() == "rcpt@example.com");

			parsed_first.rcpt("<Rcpt+x@example.com>").message(delivered);
			CHECK(principal(parsed_first) == "mailbox@gmail.com");
			CHECK(parsed_first.account() == "rcpt@example.com");
			CHECK(parsed_first.task->deliver_to == nullptr);
		}

		SUBCASE("parsed before the identity is resolved: the identity is not made of the header")
		{
			/*
			 * A task that does not go through the stages (made in Lua, a
			 * tool): the message is parsed, then somebody asks
			 */
			identity_task envelope{c}, nobody{c}, outbound{c};

			envelope.message(delivered).rcpt("<Rcpt+x@example.com>");
			REQUIRE(envelope.task->identity == nullptr);
			CHECK(envelope.account() == "rcpt@example.com");
			/* The header names the principal recipient and nothing else */
			CHECK(principal(envelope) == "mailbox@gmail.com");
			CHECK(envelope.account() == "rcpt@example.com");
			CHECK(envelope.identity()->source == RSPAMD_IDENTITY_SOURCE_IMPLICIT);

			nobody.message(delivered);
			REQUIRE(nobody.task->identity == nullptr);
			CHECK(nobody.identity()->account == nullptr);
			CHECK(nobody.identity()->tenant == nullptr);
			CHECK(nobody.identity()->status == RSPAMD_IDENTITY_STATUS_IMPLICIT);
			CHECK(nobody.identity()->source == RSPAMD_IDENTITY_SOURCE_IMPLICIT);
			CHECK(nobody.lane() == RSPAMD_IDENTITY_LANE_INBOUND);

			outbound.message(delivered).user("bob@example.com");
			CHECK(outbound.lane() == RSPAMD_IDENTITY_LANE_OUTBOUND);
			CHECK(outbound.account() == "bob@example.com");
		}

		SUBCASE("the gate of the request has nothing to open for a header")
		{
			identity_config gated{R"(identity { connectors {
				mx    { clients = ["192.0.2.10"]; lane = "inbound"; trust = ["ip", "deliver_to"]; }
				blind { clients = ["192.0.2.30"]; trust = ["ip", "user"]; }
			} })"};

			REQUIRE_MESSAGE(gated.ok(), gated.error);

			/* Trusted for a Deliver-To, not trusted for it, a client of no connector */
			for (const auto *peer: {"192.0.2.10", "192.0.2.30", "203.0.113.5"}) {
				identity_task envelope{gated, peer}, nobody{gated, peer};

				CAPTURE(peer);
				envelope.message(delivered).rcpt("<Rcpt+x@example.com>");
				nobody.message(delivered);
				CHECK(envelope.account() == "rcpt@example.com");
				CHECK(principal(envelope) == "mailbox@gmail.com");
				CHECK(envelope.account() == "rcpt@example.com");
				CHECK(nobody.identity()->account == nullptr);
			}
		}
	}

	TEST_CASE("principal recipient: a Delivered-To header of the message")
	{
		identity_config c{"options { }"};
		const auto principal = [](identity_task &t) -> std::string {
			const auto *r = rspamd_task_get_principal_recipient(t.task);
			return r != nullptr ? r : "(null)";
		};
		/* A list message that was delivered to a mailbox and is scanned again */
		constexpr auto delivered = "Delivered-To: Mail.Box+folder@GMail.com\r\n"
								   "Delivered-To: <earlier@example.org>\r\n"
								   "From: <sender@example.net>\r\n"
								   "To: The List <List+tag@Lists.Example.org>\r\n"
								   "Cc: <copy@example.org>\r\n"
								   "Subject: test\r\n"
								   "\r\n"
								   "hello\r\n";
		constexpr auto plain = "From: <sender@example.net>\r\n"
							   "To: The List <List+tag@Lists.Example.org>\r\n"
							   "Subject: test\r\n"
							   "\r\n"
							   "hello\r\n";

		SUBCASE("the order: Deliver-To, Delivered-To, the envelope, To")
		{
			identity_task all{c}, both{c}, header{c}, envelope{c}, to{c};

			all.rcpt("<Rcpt+x@example.com>").deliver_to("Box+folder@Example.COM").message(delivered);
			both.rcpt("<Rcpt+x@example.com>").message(delivered);
			header.message(delivered);
			envelope.rcpt("<Rcpt+x@example.com>").message(plain);
			to.message(plain);
			/* The Deliver-To of the request, which its source is trusted for */
			CHECK(principal(all) == "box@example.com");
			/* The first Delivered-To header, in the same canonical form */
			CHECK(principal(both) == "mailbox@gmail.com");
			CHECK(principal(header) == "mailbox@gmail.com");
			/* A message with no such header: the envelope, then To */
			CHECK(principal(envelope) == "rcpt@example.com");
			CHECK(principal(to) == "list@lists.example.org");
			/* The account is of the request in all of them, never of a header */
			CHECK(all.account() == "box@example.com");
			CHECK(both.account() == "rcpt@example.com");
			CHECK(header.identity()->account == nullptr);
			CHECK(envelope.account() == "rcpt@example.com");
			CHECK(to.identity()->account == nullptr);
		}

		SUBCASE("parsing first and resolving first give the same answers")
		{
			struct request {
				const char *rcpt;
				const char *deliver_to;
				const char *user;
				const char *principal;
				const char *account;
			};
			const std::array<request, 8> requests{{
				{nullptr, nullptr, nullptr, "mailbox@gmail.com", "(null)"},
				/* The header names the key, the envelope names the account */
				{"<Rcpt+x@example.com>", nullptr, nullptr, "mailbox@gmail.com", "rcpt@example.com"},
				{nullptr, "Box+folder@Example.COM", nullptr, "box@example.com", "box@example.com"},
				{"<Rcpt+x@example.com>", "Box+folder@Example.COM", nullptr, "box@example.com", "box@example.com"},
				{nullptr, nullptr, "bob@example.com", "mailbox@gmail.com", "bob@example.com"},
				{"<Rcpt+x@example.com>", nullptr, "bob@example.com", "mailbox@gmail.com", "bob@example.com"},
				/* A Deliver-To that was named and is no key: no header for it */
				{nullptr, "@example.com", nullptr, "(null)", "(null)"},
				{"<Rcpt+x@example.com>", "@example.com", nullptr, "(null)", "(null)"},
			}};

			for (const auto &r: requests) {
				identity_task resolved_first{c}, parsed_first{c};

				for (auto *t: {&resolved_first, &parsed_first}) {
					if (r.rcpt != nullptr) {
						t->rcpt(r.rcpt);
					}

					if (r.deliver_to != nullptr) {
						t->deliver_to(r.deliver_to);
					}

					if (r.user != nullptr) {
						t->user(r.user);
					}
				}

				CAPTURE(r.principal);
				CAPTURE(r.account);
				/* What the CONNECT stage of a scan does, then the parsing */
				rspamd_task_resolve_identity(resolved_first.task);
				resolved_first.message(delivered);
				parsed_first.message(delivered);
				REQUIRE(parsed_first.task->identity == nullptr);
				CHECK(principal(resolved_first) == r.principal);
				CHECK(principal(parsed_first) == r.principal);
				CHECK(resolved_first.account() == r.account);
				CHECK(parsed_first.account() == r.account);
			}
		}

		SUBCASE("an untrusted Deliver-To of the request is none: the header, then the envelope")
		{
			identity_config gated{R"(identity { connectors {
				mx    { clients = ["192.0.2.10"]; lane = "inbound"; trust = ["ip", "deliver_to"]; }
				blind { clients = ["192.0.2.30"]; trust = ["ip", "user"]; }
			} })"};

			REQUIRE_MESSAGE(gated.ok(), gated.error);

			/* The gate is closed for the request: the header, then the envelope */
			for (const auto parse_first: {false, true}) {
				identity_task envelope{gated, "192.0.2.30"}, nobody{gated, "192.0.2.30"},
					no_header{gated, "192.0.2.30"};

				CAPTURE(parse_first);
				envelope.rcpt("<Rcpt+x@example.com>").deliver_to("victim@example.com");
				nobody.deliver_to("victim@example.com");
				no_header.rcpt("<Rcpt+x@example.com>").deliver_to("victim@example.com");

				if (!parse_first) {
					rspamd_task_resolve_identity(envelope.task);
					rspamd_task_resolve_identity(nobody.task);
					rspamd_task_resolve_identity(no_header.task);
				}

				envelope.message(delivered);
				nobody.message(delivered);
				no_header.message(plain);
				CHECK(principal(envelope) == "mailbox@gmail.com");
				CHECK(envelope.account() == "rcpt@example.com");
				CHECK(principal(nobody) == "mailbox@gmail.com");
				CHECK(nobody.identity()->account == nullptr);
				CHECK(principal(no_header) == "rcpt@example.com");
				CHECK(no_header.account() == "rcpt@example.com");
			}

			/* The gate is open: the request has said it, and no header goes before */
			for (const auto parse_first: {false, true}) {
				identity_task t{gated, "192.0.2.10"};

				CAPTURE(parse_first);
				t.rcpt("<Rcpt+x@example.com>").deliver_to("Asked+z@Example.NET");

				if (!parse_first) {
					rspamd_task_resolve_identity(t.task);
				}

				t.message(delivered);
				CHECK(principal(t) == "asked@example.net");
				CHECK(t.account() == "asked@example.net");
			}

			/* The gate is no matter of a header: a stranger's message has it too */
			identity_task stranger{gated, "203.0.113.5"}, trusted{gated, "192.0.2.10"};

			stranger.message(delivered);
			CHECK(principal(stranger) == "mailbox@gmail.com");
			CHECK(stranger.identity()->account == nullptr);
			/* And an open gate lets the request in, never the header */
			trusted.message(delivered);
			CHECK(principal(trusted) == "mailbox@gmail.com");
			CHECK(trusted.identity()->account == nullptr);
		}

		SUBCASE("nothing before the message is parsed, and that is not kept")
		{
			identity_task t{c};

			CHECK(rspamd_task_get_principal_recipient(t.task) == nullptr);
			t.message(delivered);
			CHECK(principal(t) == "mailbox@gmail.com");
		}

		SUBCASE("before the message is parsed the request answers, and that is not kept")
		{
			identity_task t{c}, no_header{c}, deliver_to{c};

			t.rcpt("<Rcpt+x@example.com>");
			/* Nobody knows the header yet: the envelope recipient, each time */
			CHECK(principal(t) == "rcpt@example.com");
			CHECK(principal(t) == "rcpt@example.com");
			REQUIRE(t.task->identity != nullptr);
			CHECK((t.task->identity->flags & RSPAMD_IDENTITY_FLAG_SEALED) != 0);
			t.message(delivered);
			CHECK(principal(t) == "mailbox@gmail.com");
			CHECK(t.account() == "rcpt@example.com");

			/* With no such header the answer stays what it was */
			no_header.rcpt("<Rcpt+x@example.com>");
			const auto *before = rspamd_task_get_principal_recipient(no_header.task);
			no_header.message(plain);
			CHECK(rspamd_task_get_principal_recipient(no_header.task) == before);
			CHECK(principal(no_header) == "rcpt@example.com");

			/* A trusted Deliver-To of the request is final at once */
			deliver_to.rcpt("<Rcpt+x@example.com>").deliver_to("Box+folder@Example.COM");
			CHECK(principal(deliver_to) == "box@example.com");
			deliver_to.message(delivered);
			CHECK(principal(deliver_to) == "box@example.com");
		}

		SUBCASE("fixed once: what comes later is no source")
		{
			identity_task t{c}, envelope{c};

			t.message(delivered);

			const auto *before = rspamd_task_get_principal_recipient(t.task);
			REQUIRE(before != nullptr);
			CHECK(std::string{before} == "mailbox@gmail.com");
			t.rcpt("<late@example.org>").deliver_to("later@example.org");
			CHECK(rspamd_task_get_principal_recipient(t.task) == before);

			/* The header is read once: what is written into it later is not */
			envelope.rcpt("<Rcpt+x@example.com>").message(delivered);
			before = rspamd_task_get_principal_recipient(envelope.task);
			REQUIRE(before != nullptr);
			CHECK(std::string{before} == "mailbox@gmail.com");

			auto *rh = rspamd_message_get_header_array(envelope.task, "Delivered-To", FALSE);
			REQUIRE(rh != nullptr);
			rh->decoded = rspamd_mempool_strdup(envelope.task->task_pool, "late@example.net");
			CHECK(rspamd_task_get_principal_recipient(envelope.task) == before);
		}

		SUBCASE("an envelope recipient that comes after the identity is no source")
		{
			identity_task t{c};

			rspamd_task_resolve_identity(t.task);
			/* Nobody was named when the identity was resolved */
			t.rcpt("<late@example.org>").message(plain);
			CHECK(principal(t) == "list@lists.example.org");
		}

		SUBCASE("the first header that has a value, brackets or not")
		{
			identity_task empty_first{c}, brackets{c}, spaces{c};

			empty_first.message("Delivered-To:\r\n"
								"Delivered-To: Second+x@Example.org\r\n"
								"To: <list@lists.example.org>\r\n"
								"Subject: test\r\n\r\nhello\r\n");
			/* The name of a header is the same in any letter case */
			brackets.message("DELIVERED-to: <In.Brackets+x@Example.org>\r\n"
							 "To: <list@lists.example.org>\r\n"
							 "Subject: test\r\n\r\nhello\r\n");
			spaces.message("Delivered-To:   \t Spaced+x@Example.org  \r\n"
						   "To: <list@lists.example.org>\r\n"
						   "Subject: test\r\n\r\nhello\r\n");
			CHECK(principal(empty_first) == "second@example.org");
			CHECK(principal(brackets) == "in.brackets@example.org");
			CHECK(principal(spaces) == "spaced@example.org");
		}

		SUBCASE("a header with no value at all leaves the envelope recipient, then To")
		{
			identity_task t{c}, envelope{c};
			constexpr auto blank = "Delivered-To:\r\n"
								   "To: <List+x@lists.example.org>\r\n"
								   "Subject: test\r\n\r\nhello\r\n";

			t.message(blank);
			CHECK(principal(t) == "list@lists.example.org");
			envelope.rcpt("<Rcpt+x@example.com>").message(blank);
			CHECK(principal(envelope) == "rcpt@example.com");
		}

		SUBCASE("a header that names nobody who is a key is skipped: the envelope, then To")
		{
			/*
			 * The header goes before a recipient that the request names, so a
			 * broken one must not erase that recipient
			 */
			constexpr auto no_local = "Delivered-To: @example.com\r\n"
									  "To: <List+x@lists.example.org>\r\n"
									  "Subject: test\r\n\r\nhello\r\n";
			/* The bounds of a key, as conf/statistic.conf tells them */
			const std::string rest{"@example.com\r\n"
								   "To: <List+x@lists.example.org>\r\n"
								   "Subject: test\r\n\r\nhello\r\n"};
			const auto too_long = "Delivered-To: " + std::string(600, 'a') + rest;

			for (const auto *msg: {no_local, too_long.c_str()}) {
				for (const auto parse_first: {false, true}) {
					identity_task envelope{c}, nobody{c};

					CAPTURE(parse_first);
					envelope.rcpt("<Rcpt+x@example.com>");

					if (!parse_first) {
						rspamd_task_resolve_identity(envelope.task);
						rspamd_task_resolve_identity(nobody.task);
					}

					envelope.message(msg);
					nobody.message(msg);
					CHECK(principal(envelope) == "rcpt@example.com");
					CHECK(envelope.account() == "rcpt@example.com");
					CHECK(principal(nobody) == "list@lists.example.org");
					CHECK(nobody.identity()->account == nullptr);
				}
			}
		}

		SUBCASE("a header that is no key does not make the next header count")
		{
			identity_task t{c};

			/* Only the first header that has a value is looked at */
			t.rcpt("<Rcpt+x@example.com>")
				.message("Delivered-To: @example.com\r\n"
						 "Delivered-To: second@example.org\r\n"
						 "To: <List+x@lists.example.org>\r\n"
						 "Subject: test\r\n\r\nhello\r\n");
			CHECK(principal(t) == "rcpt@example.com");
		}

		SUBCASE("an envelope recipient that is no key: a header stands in, To does not")
		{
			identity_task header{c}, to{c};

			/* A recipient that was named and has no canonical form */
			for (auto *t: {&header, &to}) {
				t->rcpt("<rcpt@example.com>");

				auto *addr = static_cast<struct rspamd_email_address *>(
					g_ptr_array_index(t->task->rcpt_envelope, 0));
				addr->user_len = 0;
			}

			header.message(delivered);
			to.message(plain);
			CHECK(principal(header) == "mailbox@gmail.com");
			CHECK(header.identity()->account == nullptr);
			CHECK(rspamd_task_get_principal_recipient(to.task) == nullptr);
		}

		SUBCASE("what a list manager writes there is taken whole")
		{
			identity_task t{c};

			t.message("Delivered-To: mailing list Dev@Lists.Example.org\r\n"
					  "To: <dev@lists.example.org>\r\n"
					  "Subject: test\r\n\r\nhello\r\n");
			CHECK(principal(t) == "mailing list dev@lists.example.org");
		}

		SUBCASE("a header of a part inside the message is none")
		{
			identity_task t{c};

			t.message("From: <sender@example.net>\r\n"
					  "To: <List+x@lists.example.org>\r\n"
					  "Subject: test\r\n"
					  "MIME-Version: 1.0\r\n"
					  "Content-Type: message/rfc822\r\n"
					  "\r\n"
					  "Delivered-To: inner@example.org\r\n"
					  "To: <other@example.org>\r\n"
					  "Subject: inner\r\n"
					  "\r\n"
					  "hello\r\n");
			CHECK(principal(t) == "list@lists.example.org");
		}

		SUBCASE("the options of the identity section apply")
		{
			identity_config opts{R"(identity {
				tag_delimiters = "+-";
				dotless_domains = ["dots.example"];
			})"};

			REQUIRE_MESSAGE(opts.ok(), opts.error);

			identity_task t{opts}, gmail{opts};

			t.message("Delivered-To: A.B-tag@Dots.Example\r\nTo: <list@lists.example.org>\r\n"
					  "Subject: test\r\n\r\nhello\r\n");
			gmail.message(delivered);
			CHECK(principal(t) == "ab@dots.example");
			/* gmail.com is not in the list of this configuration */
			CHECK(principal(gmail) == "mail.box@gmail.com");
		}
	}

	TEST_CASE("resolver: a message header is no Deliver-To of the request")
	{
		resolver_fixture f{R"(return function(task, ctx, done)
			seen = tostring(ctx.deliver_to) .. ' ' .. tostring(ctx.account) .. ' ' ..
				tostring(task:get_deliver_to())
			principal = tostring(task:get_principal_recipient())
			return { status = 'unresolved', account = ctx.account }
		end)"};
		constexpr auto delivered = "Delivered-To: Mail.Box+folder@example.org\r\n"
								   "From: <sender@example.net>\r\n"
								   "To: <List+tag@lists.example.org>\r\n"
								   "Subject: test\r\n"
								   "\r\n"
								   "hello\r\n";

		SUBCASE("a task that is parsed before anybody asks for its identity")
		{
			f.new_plain_task();
			identity_task::read_message(f.task, delivered);
			REQUIRE(f.task->identity == nullptr);

			const auto *id = rspamd_task_get_identity(f.task);

			CHECK(f.eval("seen") == "nil nil nil");
			/* As in the order of a scan: the resolver hears of no header */
			CHECK(f.eval("principal") == "nil");
			CHECK(id->account == nullptr);
			/* And that was not kept: the header counts once the identity is there */
			CHECK(f.str(rspamd_task_get_principal_recipient(f.task)) == "mail.box@example.org");
		}

		SUBCASE("the same task with an envelope recipient")
		{
			f.new_plain_task();
			identity_task::read_message(f.task, delivered);
			f.task->rcpt_envelope = g_ptr_array_sized_new(1);
			g_ptr_array_add(f.task->rcpt_envelope,
							rspamd_email_address_from_smtp("<Rcpt+x@example.com>",
														   sizeof("<Rcpt+x@example.com>") - 1));

			const auto *id = rspamd_task_get_identity(f.task);

			CHECK(f.eval("seen") == "nil rcpt@example.com nil");
			/* A resolver at work hears what the request names, never the header */
			CHECK(f.eval("principal") == "rcpt@example.com");
			CHECK(f.str(id->account) == "rcpt@example.com");
			/* The identity is there: now the header names the principal recipient */
			CHECK(f.str(rspamd_task_get_principal_recipient(f.task)) == "mail.box@example.org");
			CHECK(f.str(rspamd_task_get_identity(f.task)->account) == "rcpt@example.com");
		}

		SUBCASE("the Deliver-To of the request is told, whatever the message has")
		{
			f.new_plain_task();
			f.task->deliver_to = rspamd_mempool_strdup(f.task->task_pool, "Asked+z@example.net");
			identity_task::read_message(f.task, delivered);

			const auto *id = rspamd_task_get_identity(f.task);

			CHECK(f.eval("seen") == "Asked+z@example.net asked@example.net Asked+z@example.net");
			CHECK(f.eval("principal") == "asked@example.net");
			CHECK(f.str(id->account) == "asked@example.net");
			CHECK(f.str(rspamd_task_get_principal_recipient(f.task)) == "asked@example.net");
		}
	}

	TEST_CASE("resolver: the principal recipient of a header is no account")
	{
		/* A resolver of an operator that takes the principal recipient for the owner */
		resolver_fixture f{R"(return function(task, ctx, done)
			calls = calls + 1
			seen = tostring(task:get_principal_recipient())

			if wait then
				saved_done = done
				return nil
			end

			return { status = 'unresolved', account = task:get_principal_recipient() }
		end)"};
		constexpr auto delivered = "Delivered-To: Victim+folder@example.org\r\n"
								   "From: <sender@example.net>\r\n"
								   "To: <List+tag@lists.example.org>\r\n"
								   "Subject: test\r\n"
								   "\r\n"
								   "hello\r\n";
		constexpr auto to_only = "From: <sender@example.net>\r\n"
								 "To: <List+tag@lists.example.org>\r\n"
								 "Subject: test\r\n"
								 "\r\n"
								 "hello\r\n";

		f.run("wait = false");

		SUBCASE("parsed before the identity is resolved: Delivered-To")
		{
			f.new_plain_task();
			identity_task::read_message(f.task, delivered);
			REQUIRE(f.task->identity == nullptr);

			const auto *id = rspamd_task_get_identity(f.task);

			CHECK(f.eval("seen") == "nil");
			CHECK(id->status == RSPAMD_IDENTITY_STATUS_UNRESOLVED);
			CHECK(id->account == nullptr);
			/* The key of statistics and of limits is of the header */
			CHECK(f.str(rspamd_task_get_principal_recipient(f.task)) == "victim@example.org");
			CHECK(rspamd_task_get_identity(f.task)->account == nullptr);
		}

		SUBCASE("parsed before the identity is resolved: To")
		{
			f.new_plain_task();
			identity_task::read_message(f.task, to_only);

			const auto *id = rspamd_task_get_identity(f.task);

			CHECK(f.eval("seen") == "nil");
			CHECK(id->account == nullptr);
			CHECK(f.str(rspamd_task_get_principal_recipient(f.task)) == "list@lists.example.org");
		}

		SUBCASE("the principal recipient is asked first: the same")
		{
			f.new_plain_task();
			identity_task::read_message(f.task, delivered);
			REQUIRE(f.task->identity == nullptr);
			/* This question is what starts the resolver */
			CHECK(f.str(rspamd_task_get_principal_recipient(f.task)) == "victim@example.org");
			CHECK(f.eval("calls") == "1");
			CHECK(f.eval("seen") == "nil");
			CHECK(rspamd_task_get_identity(f.task)->account == nullptr);
		}

		SUBCASE("a recipient of the request is an account as before")
		{
			f.new_plain_task();
			identity_task::read_message(f.task, delivered);
			f.task->rcpt_envelope = g_ptr_array_sized_new(1);
			g_ptr_array_add(f.task->rcpt_envelope,
							rspamd_email_address_from_smtp("<Rcpt+x@example.com>",
														   sizeof("<Rcpt+x@example.com>") - 1));

			const auto *id = rspamd_task_get_identity(f.task);

			CHECK(f.eval("seen") == "rcpt@example.com");
			CHECK(f.str(id->account) == "rcpt@example.com");
			/* The header is for the key of statistics and of limits alone */
			CHECK(f.str(rspamd_task_get_principal_recipient(f.task)) == "victim@example.org");
			CHECK(f.str(rspamd_task_get_identity(f.task)->account) == "rcpt@example.com");
		}

		SUBCASE("the principal recipient is asked first, with an envelope recipient")
		{
			f.new_plain_task();
			identity_task::read_message(f.task, delivered);
			f.task->rcpt_envelope = g_ptr_array_sized_new(1);
			g_ptr_array_add(f.task->rcpt_envelope,
							rspamd_email_address_from_smtp("<Rcpt+x@example.com>",
														   sizeof("<Rcpt+x@example.com>") - 1));
			REQUIRE(f.task->identity == nullptr);
			/* This question is what starts the resolver */
			CHECK(f.str(rspamd_task_get_principal_recipient(f.task)) == "victim@example.org");
			CHECK(f.eval("calls") == "1");
			CHECK(f.eval("seen") == "rcpt@example.com");
			CHECK(f.str(rspamd_task_get_identity(f.task)->account) == "rcpt@example.com");
		}

		SUBCASE("a resolver that answers later: the request only while it is at work")
		{
			f.run("wait = true");
			f.new_task();
			identity_task::read_message(f.task, delivered);
			f.task->rcpt_envelope = g_ptr_array_sized_new(1);
			g_ptr_array_add(f.task->rcpt_envelope,
							rspamd_email_address_from_smtp("<Rcpt+x@example.com>",
														   sizeof("<Rcpt+x@example.com>") - 1));
			f.process();
			REQUIRE_FALSE(f.sealed());
			CHECK(f.eval("seen") == "rcpt@example.com");
			/* Whoever asks in the meantime gets no header, and that is not kept */
			CHECK(f.str(rspamd_task_get_principal_recipient(f.task)) == "rcpt@example.com");
			f.run("done_result = { saved_done({ status = 'unresolved' }) }");
			REQUIRE(f.sealed());
			CHECK(f.str(rspamd_task_get_principal_recipient(f.task)) == "victim@example.org");
			CHECK(rspamd_task_get_identity(f.task)->account == nullptr);
			ev_run(f.loop, EVRUN_NOWAIT);
		}

		SUBCASE("a resolver that answers later: nobody while it is at work")
		{
			f.run("wait = true");
			f.new_task();
			identity_task::read_message(f.task, delivered);
			f.process();
			REQUIRE_FALSE(f.sealed());
			CHECK(f.eval("seen") == "nil");
			/* Whoever asks in the meantime gets no header, and that is not kept */
			CHECK(rspamd_task_get_principal_recipient(f.task) == nullptr);
			f.run("done_result = { saved_done({ status = 'unresolved' }) }");
			REQUIRE(f.sealed());
			CHECK(f.str(rspamd_task_get_principal_recipient(f.task)) == "victim@example.org");
			CHECK(rspamd_task_get_identity(f.task)->account == nullptr);
			ev_run(f.loop, EVRUN_NOWAIT);
		}
	}

	TEST_CASE("principal recipient: options of the identity section")
	{
		identity_config c{R"(identity {
			tag_delimiters = "-";
			dotless_domains = ["dots.example"];
			equivalent_domains { "short.example" = "a-much-longer-domain-name.example"; }
		})"};

		REQUIRE_MESSAGE(c.ok(), c.error);

		const auto principal = [&](const char *rcpt, const char *deliver_to = nullptr,
								   const char *user = nullptr) -> std::string {
			identity_task t{c};

			if (rcpt != nullptr) {
				t.rcpt(rcpt);
			}

			if (deliver_to != nullptr) {
				t.deliver_to(deliver_to);
			}

			if (user != nullptr) {
				t.user(user);
			}

			const auto *r = rspamd_task_get_principal_recipient(t.task);
			return r != nullptr ? r : "(null)";
		};

		CHECK(principal("<user-tag+plus@example.com>") == "user@example.com");
		CHECK(principal("<a.b@dots.example>") == "ab@dots.example");
		/* The default list is replaced */
		CHECK(principal("<a.b@gmail.com>") == "a.b@gmail.com");
		CHECK(principal("<u@Short.example>") == "u@a-much-longer-domain-name.example");
		CHECK(principal(nullptr, "U-x@short.example") == "u@a-much-longer-domain-name.example");
		/* The fold is longer than the address: also for an outbound scan */
		CHECK(principal("<u@Short.example>", nullptr, "who@example.com") ==
			  "u@a-much-longer-domain-name.example");
	}

	TEST_CASE("principal recipient: Deliver-To needs the trust of its source")
	{
		identity_config c{R"(identity { connectors {
			mx    { clients = ["192.0.2.10"]; lane = "inbound"; trust = ["ip", "deliver_to"]; }
			blind { clients = ["192.0.2.30"]; trust = ["ip", "user"]; }
		} })"};

		REQUIRE_MESSAGE(c.ok(), c.error);

		const auto principal = [](identity_task &t) -> std::string {
			const auto *r = rspamd_task_get_principal_recipient(t.task);
			return r != nullptr ? r : "(null)";
		};

		SUBCASE("a connector with the bit")
		{
			identity_task t{c, "192.0.2.10"};

			t.rcpt("<rcpt@example.com>").deliver_to("Box+x@example.com");
			CHECK(principal(t) == "box@example.com");
			CHECK(t.account() == "box@example.com");
		}

		SUBCASE("a connector without it: the envelope recipient")
		{
			identity_task t{c, "192.0.2.30"};

			t.rcpt("<Rcpt+x@example.com>").deliver_to("victim@example.com");
			CHECK(principal(t) == "rcpt@example.com");
			CHECK(t.account() == "rcpt@example.com");
		}

		SUBCASE("a connector without it and no envelope recipient")
		{
			identity_task t{c, "192.0.2.30"};

			t.deliver_to("victim@example.com");
			CHECK(rspamd_task_get_principal_recipient(t.task) == nullptr);
		}

		SUBCASE("a client of no connector")
		{
			identity_task t{c, "203.0.113.5"};

			t.rcpt("<rcpt@example.com>").deliver_to("victim@example.com");
			CHECK(principal(t) == "rcpt@example.com");
		}

		SUBCASE("a task with no network peer is local")
		{
			identity_task t{c};

			t.rcpt("<rcpt@example.com>").deliver_to("box@example.com");
			CHECK(principal(t) == "box@example.com");
		}
	}

	TEST_CASE("principal recipient: a resolver does not change it")
	{
		SUBCASE("an answer with another account")
		{
			resolver_fixture f{R"(return function(task, ctx, done)
				return { status = 'resolved', tenant = 'acme', account = 'boss@example.com' }
			end)"};

			f.new_task();
			auto *parsed = rspamd_email_address_from_smtp("<Sales+q4@Example.com>",
														  sizeof("<Sales+q4@Example.com>") - 1);
			REQUIRE(parsed != nullptr);
			f.task->rcpt_envelope = g_ptr_array_sized_new(1);
			g_ptr_array_add(f.task->rcpt_envelope, parsed);
			f.process();
			CHECK(f.processed());

			const auto *id = rspamd_task_get_identity(f.task);
			CHECK(f.str(id->account) == "boss@example.com");
			CHECK(f.str(rspamd_task_get_principal_recipient(f.task)) == "sales@example.com");
		}

		SUBCASE("an identity that could not be resolved")
		{
			resolver_fixture f{"return function(task, ctx, done) error('no backend') end"};

			f.new_task();
			auto *parsed = rspamd_email_address_from_smtp("<Sales+q4@Example.com>",
														  sizeof("<Sales+q4@Example.com>") - 1);
			REQUIRE(parsed != nullptr);
			f.task->rcpt_envelope = g_ptr_array_sized_new(1);
			g_ptr_array_add(f.task->rcpt_envelope, parsed);
			f.process();

			const auto *id = rspamd_task_get_identity(f.task);
			CHECK(id->status == RSPAMD_IDENTITY_STATUS_ERROR);
			CHECK(id->account == nullptr);
			CHECK(f.str(rspamd_task_get_principal_recipient(f.task)) == "sales@example.com");
		}

		SUBCASE("known while the resolver is at work")
		{
			resolver_fixture f{R"(return function(task, ctx, done)
				seen = tostring(task:get_principal_recipient())
				return { status = 'unresolved' }
			end)"};

			f.new_task();
			auto *parsed = rspamd_email_address_from_smtp("<Sales+q4@Example.com>",
														  sizeof("<Sales+q4@Example.com>") - 1);
			REQUIRE(parsed != nullptr);
			f.task->rcpt_envelope = g_ptr_array_sized_new(1);
			g_ptr_array_add(f.task->rcpt_envelope, parsed);
			f.process();
			CHECK(f.eval("seen") == "sales@example.com");
			CHECK(f.str(rspamd_task_get_principal_recipient(f.task)) == "sales@example.com");
		}
	}

	TEST_CASE("identity: sealed once")
	{
		identity_config c{"options { }"};
		identity_task t{c};

		t.rcpt("<first@example.com>");

		const auto *id = t.identity();
		REQUIRE(id != nullptr);
		CHECK((id->flags & RSPAMD_IDENTITY_FLAG_SEALED) != 0);
		CHECK(t.account() == "first@example.com");

		/* Whatever happens to the task later, the identity stays */
		t.user("late@example.com").deliver_to("late@example.com");
		rspamd_task_resolve_identity(t.task);
		CHECK(t.identity() == id);
		CHECK(t.lane() == RSPAMD_IDENTITY_LANE_INBOUND);
		CHECK(t.account() == "first@example.com");
	}

	TEST_CASE("identity: the connect stage resolves once")
	{
		identity_config c{"options { }"};
		identity_task t{c};

		t.user("user@example.com");
		CHECK(t.task->identity == nullptr);
		rspamd_task_resolve_identity(t.task);

		const auto *id = t.task->identity;
		REQUIRE(id != nullptr);
		CHECK((id->flags & RSPAMD_IDENTITY_FLAG_SEALED) != 0);
		CHECK(id->lane == RSPAMD_IDENTITY_LANE_OUTBOUND);

		/* Entered again */
		rspamd_task_resolve_identity(t.task);
		CHECK(t.task->identity == id);
		CHECK(t.identity() == id);
	}

	TEST_CASE("identity: canonicaliser options of the section")
	{
		identity_config c{R"(identity {
			tag_delimiters = "-";
			equivalent_domains { "short.example" = "a-much-longer-domain-name.example"; }
		})"};

		REQUIRE_MESSAGE(c.ok(), c.error);

		SUBCASE("tag delimiters")
		{
			identity_task t{c};

			t.rcpt("<user-tag+plus@example.com>");
			CHECK(t.account() == "user@example.com");
		}

		SUBCASE("a fold that makes the address longer")
		{
			identity_task t{c};

			t.rcpt("<u@Short.example>");
			CHECK(t.account() == "u@a-much-longer-domain-name.example");
		}

		SUBCASE("logins are folded too")
		{
			identity_task t{c};

			t.user("Who-tag@short.example");
			CHECK(t.account() == "who@a-much-longer-domain-name.example");
		}
	}

	TEST_CASE("identity: connectors decide the lane and what is believed")
	{
		identity_config c{R"(identity { connectors {
			mx    { clients = ["192.0.2.10"]; lane = "inbound";  trust = ["ip", "deliver_to", "user"]; }
			msa   { clients = ["192.0.2.10"]; mta_tags = ["msa"]; lane = "outbound"; trust = ["ip", "user"]; }
			plain { clients = ["192.0.2.20"]; trust = ["user"]; auth_canon = "exact"; }
			blind { clients = ["192.0.2.30"]; }
		} })"};

		REQUIRE_MESSAGE(c.ok(), c.error);

		SUBCASE("the lane of the connector wins over a login")
		{
			identity_task t{c, "192.0.2.10"};

			t.rcpt("<rcpt@example.com>").user("user@example.com");
			CHECK(t.connector() == "mx");
			CHECK(t.lane() == RSPAMD_IDENTITY_LANE_INBOUND);
			CHECK(t.account() == "rcpt@example.com");
			CHECK(t.identity()->status == RSPAMD_IDENTITY_STATUS_IMPLICIT);
			/* A static tenant or a directory is what makes a tenant, not here */
			CHECK(t.identity()->tenant == nullptr);
		}

		SUBCASE("the tag of the request chooses the connector")
		{
			identity_task t{c, "192.0.2.10"};

			t.mta_tag("msa").rcpt("<rcpt@example.com>").user("user@example.com");
			CHECK(t.connector() == "msa");
			CHECK(t.lane() == RSPAMD_IDENTITY_LANE_OUTBOUND);
			CHECK(t.account() == "user@example.com");
		}

		SUBCASE("an outbound lane with no login has no account")
		{
			identity_task t{c, "192.0.2.10"};

			t.mta_tag("msa").rcpt("<rcpt@example.com>");
			CHECK(t.lane() == RSPAMD_IDENTITY_LANE_OUTBOUND);
			CHECK(t.identity()->account == nullptr);
		}

		SUBCASE("no lane: a trusted login decides")
		{
			identity_task t{c, "192.0.2.20"};

			t.rcpt("<rcpt@example.com>").user("BoB");
			CHECK(t.connector() == "plain");
			CHECK(t.lane() == RSPAMD_IDENTITY_LANE_OUTBOUND);
			/* auth_canon = exact */
			CHECK(t.account() == "BoB");
		}

		SUBCASE("a login from a source that is not trusted for it is no credential")
		{
			for (const auto *addr: {"192.0.2.30", "203.0.113.1", "127.0.0.1"}) {
				CAPTURE(addr);
				identity_task t{c, addr};

				t.rcpt("<rcpt@example.com>").user("user@example.com");
				CHECK(t.lane() == RSPAMD_IDENTITY_LANE_INBOUND);
				CHECK(t.account() == "rcpt@example.com");
			}
		}

		SUBCASE("Deliver-To from a source that is not trusted for it is ignored")
		{
			identity_task untrusted{c, "192.0.2.20"};

			untrusted.rcpt("<rcpt@example.com>").deliver_to("victim@example.org");
			CHECK(untrusted.account() == "rcpt@example.com");

			identity_task trusted{c, "192.0.2.10"};

			trusted.rcpt("<rcpt@example.com>").deliver_to("mailbox@example.org");
			CHECK(trusted.account() == "mailbox@example.org");
		}

		SUBCASE("a client of no connector")
		{
			identity_task t{c, "203.0.113.1"};

			t.rcpt("<rcpt@example.com>");
			CHECK(t.identity()->connector == nullptr);
			CHECK(t.lane() == RSPAMD_IDENTITY_LANE_INBOUND);
		}

		SUBCASE("a unix socket")
		{
			identity_task t{c, "/tmp/rspamd-test.sock"};

			t.rcpt("<rcpt@example.com>").user("user@example.com");
			CHECK(t.connector() == "unix");
			CHECK(t.lane() == RSPAMD_IDENTITY_LANE_OUTBOUND);
			CHECK(t.account() == "user@example.com");
		}

		SUBCASE("a task that no client is behind is believed")
		{
			identity_task t{c};

			t.rcpt("<rcpt@example.com>").user("user@example.com");
			CHECK(t.identity()->connector == nullptr);
			CHECK(t.lane() == RSPAMD_IDENTITY_LANE_OUTBOUND);
		}

		SUBCASE("the connector is chosen once per task")
		{
			identity_task t{c, "192.0.2.10"};

			CHECK(rspamd_identity_connector_name(rspamd_task_get_connector(t.task)) == "mx"sv);
			/* A tag that shows up later cannot move the task */
			t.mta_tag("msa");
			CHECK(t.connector() == "mx");
			CHECK(rspamd_task_identity_trusts(t.task, RSPAMD_IDENTITY_TRUST_DELIVER_TO));
			CHECK_FALSE(rspamd_task_identity_trusts(t.task, RSPAMD_IDENTITY_TRUST_IDENTITY));
		}

		SUBCASE("each task of a connection chooses for itself")
		{
			auto peer = c.accept("192.0.2.10");

			/* The session copy is bound by the first request... */
			rspamd_identity_peer_bind(&peer, "msa", 3, nullptr, 0);

			/* ...which must not leak into the next one */
			identity_task t{c};
			rspamd_task_set_identity_peer(t.task, &peer);
			CHECK(t.connector() == "mx");
		}
	}

	TEST_CASE("identity: names")
	{
		for (const auto *name: {"implicit", "resolved", "unresolved", "cross", "ambiguous", "error"}) {
			auto status = RSPAMD_IDENTITY_STATUS_IMPLICIT;

			CAPTURE(name);
			REQUIRE(rspamd_identity_status_from_string(name, strlen(name), &status));
			CHECK(rspamd_identity_status_to_string(status) == std::string_view{name});
		}

		for (const auto *name: {"implicit", "asserted", "connector", "cert", "auth", "auth_domain",
								"ip_sender", "deliver_to", "rcpt_addr", "rcpt_domain", "none"}) {
			auto source = RSPAMD_IDENTITY_SOURCE_IMPLICIT;

			CAPTURE(name);
			REQUIRE(rspamd_identity_source_from_string(name, strlen(name), &source));
			CHECK(rspamd_identity_source_to_string(source) == std::string_view{name});
		}

		auto status = RSPAMD_IDENTITY_STATUS_IMPLICIT;
		auto source = RSPAMD_IDENTITY_SOURCE_IMPLICIT;

		CHECK_FALSE(rspamd_identity_status_from_string("ok", 2, &status));
		CHECK_FALSE(rspamd_identity_status_from_string("Resolved", 8, &status));
		CHECK_FALSE(rspamd_identity_source_from_string("header_from", 11, &source));
		CHECK(rspamd_identity_status_to_string(static_cast<enum rspamd_identity_status>(99)) == "error"sv);
		CHECK(rspamd_identity_source_to_string(static_cast<enum rspamd_identity_source>(99)) == "none"sv);
		CHECK(rspamd_identity_flag_to_string(RSPAMD_IDENTITY_FLAG_SEALED) == "sealed"sv);
		CHECK(rspamd_identity_flag_to_string(RSPAMD_IDENTITY_FLAG_AUTHORITATIVE) == "authoritative"sv);
		CHECK(rspamd_identity_flag_to_string(RSPAMD_IDENTITY_FLAG_MULTI_ACCOUNT) == "multi_account"sv);
		CHECK(rspamd_identity_flag_to_string(RSPAMD_IDENTITY_FLAG_DISABLED) == "disabled"sv);
		CHECK(rspamd_identity_flag_to_string(RSPAMD_IDENTITY_FLAG_SENDER_MISMATCH) == "sender_mismatch"sv);
	}

	TEST_CASE("resolver: a result that is returned at once")
	{
		resolver_fixture f{R"(return function(task, ctx, done)
			calls = calls + 1
			return {
				status = 'resolved', tenant = 'acme', account = 'Boss@Example.com',
				lane = 'outbound', source = 'rcpt_domain',
				flags = { 'authoritative', 'disabled' },
			}
		end)"};

		SUBCASE("in the connect stage")
		{
			f.new_task();
			f.process();

			/* No waiting: the stage machine went through in one call */
			CHECK(f.processed());
			CHECK(f.connect_done());
			CHECK(f.fin_calls == 0);
			CHECK(f.pending() == 0);
			CHECK(f.eval("calls") == "1");

			const auto *id = rspamd_task_get_identity(f.task);
			CHECK(id->status == RSPAMD_IDENTITY_STATUS_RESOLVED);
			CHECK(f.str(id->tenant) == "acme");
			/* Taken as the resolver gives it */
			CHECK(f.str(id->account) == "Boss@Example.com");
			CHECK(id->lane == RSPAMD_IDENTITY_LANE_OUTBOUND);
			CHECK(id->source == RSPAMD_IDENTITY_SOURCE_RCPT_DOMAIN);
			CHECK(id->flags == (RSPAMD_IDENTITY_FLAG_AUTHORITATIVE | RSPAMD_IDENTITY_FLAG_DISABLED |
								RSPAMD_IDENTITY_FLAG_SEALED));
			CHECK(f.eval("calls") == "1");
		}

		SUBCASE("for a task that never ran the stage")
		{
			f.new_plain_task();

			const auto *id = rspamd_task_get_identity(f.task);
			CHECK(id->status == RSPAMD_IDENTITY_STATUS_RESOLVED);
			CHECK(f.str(id->tenant) == "acme");
			CHECK((id->flags & RSPAMD_IDENTITY_FLAG_SEALED) != 0);
			/* Once */
			CHECK(rspamd_task_get_identity(f.task) == id);
			CHECK(f.eval("calls") == "1");
		}

		SUBCASE("the stage entered again does not call it again")
		{
			f.new_task();
			rspamd_task_resolve_identity(f.task);
			rspamd_task_resolve_identity(f.task);
			CHECK(f.eval("calls") == "1");
		}
	}

	TEST_CASE("resolver: what it is told")
	{
		resolver_fixture f{R"(return function(task, ctx, done)
			seen = ctx
			seen.task_type = type(task)
			seen.done_type = type(done)
			return { status = 'implicit' }
		end)",
						   R"(identity {
			timeout = 250ms;
			connectors {
				msa { clients = ["192.0.2.10"]; lane = "outbound"; trust = ["user", "ip"];
				      tenant = "acme"; profile = "out"; auth_domain = true; auth_canon = "exact"; }
				mx { clients = ["192.0.2.20"]; lane = "inbound"; trust = ["deliver_to"]; }
			}
		})"};

		SUBCASE("a connector, a login")
		{
			f.new_task("192.0.2.10");
			f.task->auth_user = rspamd_mempool_strdup(f.task->task_pool, "Bob@Example.com");
			f.task->deliver_to = rspamd_mempool_strdup(f.task->task_pool, "rcpt@example.com");
			f.process();

			CHECK(f.eval("seen.task_type") == "userdata");
			CHECK(f.eval("seen.done_type") == "function");
			CHECK(f.eval("seen.lane") == "outbound");
			CHECK(f.eval("seen.account") == "bob@example.com");
			CHECK(f.eval("seen.login") == "Bob@Example.com");
			/* The connector is not trusted for Deliver-To: it is not a fact */
			CHECK(f.eval("seen.deliver_to") == "nil");
			CHECK(f.eval("seen.sync") == "false");
			CHECK(f.eval("seen.timeout") == "0.25");
			CHECK(f.eval("seen.trust.user") == "true");
			CHECK(f.eval("seen.trust.ip") == "true");
			CHECK(f.eval("seen.trust.deliver_to") == "false");
			CHECK(f.eval("seen.trust.identity") == "false");
			CHECK(f.eval("seen.trust.settings") == "false");
			CHECK(f.eval("seen.connector.name") == "msa");
			CHECK(f.eval("seen.connector.lane") == "outbound");
			CHECK(f.eval("seen.connector.tenant") == "acme");
			CHECK(f.eval("seen.connector.profile") == "out");
			CHECK(f.eval("seen.connector.auth_domain") == "true");
			CHECK(f.eval("seen.connector.per_recipient") == "false");
			CHECK(f.eval("seen.connector.auth_canon") == "exact");
			CHECK(f.eval("seen.connector.implicit") == "false");
			CHECK(f.eval("seen.connector.trust.user") == "true");
			CHECK(f.eval("seen.connector.trust.deliver_to") == "false");

			/* The connector's tenant is not applied by the core */
			const auto *id = rspamd_task_get_identity(f.task);
			CHECK(id->status == RSPAMD_IDENTITY_STATUS_IMPLICIT);
			CHECK(id->tenant == nullptr);
			/* What the resolver left out is what the core has decided */
			CHECK(id->lane == RSPAMD_IDENTITY_LANE_OUTBOUND);
			CHECK(f.str(id->connector) == "msa");
			/* But not the account: no account in the answer is no account */
			CHECK(id->account == nullptr);
			CHECK(id->source == RSPAMD_IDENTITY_SOURCE_IMPLICIT);
		}

		SUBCASE("a trusted Deliver-To")
		{
			f.new_task("192.0.2.20");
			f.task->auth_user = rspamd_mempool_strdup(f.task->task_pool, "bob@example.com");
			f.task->deliver_to = rspamd_mempool_strdup(f.task->task_pool, "Rcpt+tag@example.com");
			f.process();

			CHECK(f.eval("seen.lane") == "inbound");
			CHECK(f.eval("seen.account") == "rcpt@example.com");
			CHECK(f.eval("seen.deliver_to") == "Rcpt+tag@example.com");
			CHECK(f.eval("seen.login") == "nil");
			CHECK(f.eval("seen.connector.name") == "mx");
		}

		SUBCASE("no connector, a task that cannot wait")
		{
			f.new_plain_task();
			rspamd_task_get_identity(f.task);

			CHECK(f.eval("seen.connector") == "nil");
			CHECK(f.eval("seen.sync") == "true");
			CHECK(f.eval("seen.lane") == "inbound");
			CHECK(f.eval("seen.account") == "nil");
			/* A local task is trusted */
			CHECK(f.eval("seen.trust.identity") == "true");
		}
	}

	TEST_CASE("resolver: results are validated")
	{
		resolver_fixture f{"return function(task, ctx, done) calls = calls + 1; return answer() end"};

		SUBCASE("good ones")
		{
			struct good_case {
				const char *answer;
				enum rspamd_identity_status status;
				const char *tenant;
				const char *account;
				unsigned int flags;
			};

			const good_case cases[] = {
				{"{ status = 'implicit' }", RSPAMD_IDENTITY_STATUS_IMPLICIT, nullptr, nullptr, 0},
				{"{ status = 'implicit', account = 'cool user name' }",
				 RSPAMD_IDENTITY_STATUS_IMPLICIT, nullptr, "cool user name", 0},
				{"{ status = 'resolved', tenant = 'a' }", RSPAMD_IDENTITY_STATUS_RESOLVED, "a", nullptr, 0},
				{"{ status = 'resolved', tenant = '0-a_b', account = 'u@example.com' }",
				 RSPAMD_IDENTITY_STATUS_RESOLVED, "0-a_b", "u@example.com", 0},
				{"{ status = 'resolved', tenant = string.rep('a', 64) }", RSPAMD_IDENTITY_STATUS_RESOLVED,
				 "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", nullptr, 0},
				{"{ status = 'unresolved' }", RSPAMD_IDENTITY_STATUS_UNRESOLVED, nullptr, nullptr, 0},
				{"{ status = 'unresolved', account = 'u@example.com', flags = { multi_account = true, disabled = false } }",
				 RSPAMD_IDENTITY_STATUS_UNRESOLVED, nullptr, "u@example.com", RSPAMD_IDENTITY_FLAG_MULTI_ACCOUNT},
				{"{ status = 'cross', n_tenants = 2, n_unowned = 1 }", RSPAMD_IDENTITY_STATUS_CROSS, nullptr, nullptr, 0},
				{"{ status = 'ambiguous', flags = {} }", RSPAMD_IDENTITY_STATUS_AMBIGUOUS, nullptr, nullptr, 0},
				{"{ status = 'error' }", RSPAMD_IDENTITY_STATUS_ERROR, nullptr, nullptr, 0},
				{"{ status = 'resolved', tenant = 'acme', flags = { 'sender_mismatch', 'authoritative' } }",
				 RSPAMD_IDENTITY_STATUS_RESOLVED, "acme",
				 nullptr, RSPAMD_IDENTITY_FLAG_SENDER_MISMATCH | RSPAMD_IDENTITY_FLAG_AUTHORITATIVE},
			};

			for (const auto &tc: cases) {
				INFO(std::string{tc.answer});
				f.run(("function answer() return "s + tc.answer + " end").c_str());
				f.new_plain_task();

				const auto *id = rspamd_task_get_identity(f.task);
				CHECK(id->status == tc.status);
				CHECK(f.str(id->tenant) == f.str(tc.tenant));
				CHECK(f.str(id->account) == f.str(tc.account));
				CHECK(id->flags == (tc.flags | RSPAMD_IDENTITY_FLAG_SEALED));
			}
		}

		SUBCASE("counts and defaults")
		{
			f.run("function answer() return { status = 'cross', n_tenants = 3, n_unowned = 2, lane = 'unknown' } end");
			f.new_plain_task();

			const auto *id = rspamd_task_get_identity(f.task);
			CHECK(id->status == RSPAMD_IDENTITY_STATUS_CROSS);
			CHECK(id->n_tenants == 3);
			CHECK(id->n_unowned == 2);
			CHECK(id->lane == RSPAMD_IDENTITY_LANE_UNKNOWN);
			/* Not implicit and nothing said: no source */
			CHECK(id->source == RSPAMD_IDENTITY_SOURCE_NONE);
		}

		SUBCASE("bad ones give an error identity")
		{
			const char *cases[] = {
				/* Not a table */
				"'resolved'",
				"42",
				"true",
				"false",
				"function() end",
				/* The status */
				"{}",
				"{ tenant = 'acme' }",
				"{ status = 'ok' }",
				"{ status = 'Resolved', tenant = 'acme' }",
				"{ status = 1 }",
				/* A tenant if and only if resolved */
				"{ status = 'resolved' }",
				"{ status = 'unresolved', tenant = 'acme' }",
				"{ status = 'implicit', tenant = 'acme' }",
				"{ status = 'cross', tenant = 'acme' }",
				"{ status = 'ambiguous', tenant = 'acme' }",
				"{ status = 'error', tenant = 'acme' }",
				/* The tenant grammar */
				"{ status = 'resolved', tenant = '' }",
				"{ status = 'resolved', tenant = 'default' }",
				"{ status = 'resolved', tenant = 'Acme' }",
				"{ status = 'resolved', tenant = 'ac me' }",
				"{ status = 'resolved', tenant = '-acme' }",
				"{ status = 'resolved', tenant = 'acme\\0evil' }",
				"{ status = 'resolved', tenant = string.rep('a', 65) }",
				"{ status = 'resolved', tenant = 42 }",
				"{ status = 'resolved', tenant = { 'acme' } }",
				/* The other names */
				"{ status = 'implicit', lane = 'sideways' }",
				"{ status = 'implicit', lane = 1 }",
				"{ status = 'implicit', source = 'header_from' }",
				"{ status = 'implicit', flags = { 'sealed' } }",
				"{ status = 'implicit', flags = { sealed = true } }",
				"{ status = 'implicit', flags = { 'bogus' } }",
				"{ status = 'implicit', flags = { bogus = true } }",
				"{ status = 'implicit', flags = 'authoritative' }",
				"{ status = 'implicit', flags = { 1 } }",
				/* Counts */
				"{ status = 'cross', n_tenants = -1 }",
				"{ status = 'cross', n_tenants = 1.5 }",
				"{ status = 'cross', n_tenants = '2' }",
				"{ status = 'cross', n_unowned = 1e9 }",
				"{ status = 'cross', n_unowned = 0/0 }",
				/* The account */
				"{ status = 'implicit', account = '' }",
				"{ status = 'implicit', account = 'a\\nb@example.com' }",
				"{ status = 'implicit', account = 'a\\0b@example.com' }",
				"{ status = 'implicit', account = string.rep('a', 513) }",
				"{ status = 'implicit', account = 42 }",
				"{ status = 'cross', account = 'u@example.com' }",
				/* A scan that is nobody's for sure has no account */
				"{ status = 'ambiguous', account = 'u@example.com' }",
				"{ status = 'error', account = 'u@example.com' }",
				/* Anything unknown */
				"{ status = 'implicit', tennant = 'acme' }",
				"{ status = 'implicit', connector = 'api' }",
				"{ 'implicit' }",
				"{ status = 'implicit', [1] = 'x' }",
			};

			for (const auto *answer: cases) {
				INFO(std::string{answer});
				f.run(("function answer() return "s + answer + " end").c_str());
				f.new_plain_task();
				f.task->auth_user = rspamd_mempool_strdup(f.task->task_pool, "user@example.com");

				const auto *id = rspamd_task_get_identity(f.task);
				CHECK(id->status == RSPAMD_IDENTITY_STATUS_ERROR);
				CHECK(id->tenant == nullptr);
				CHECK(id->account == nullptr);
				CHECK(id->source == RSPAMD_IDENTITY_SOURCE_NONE);
				CHECK(id->flags == RSPAMD_IDENTITY_FLAG_SEALED);
				CHECK(id->n_tenants == 0);
				CHECK(id->n_unowned == 0);
				/* The lane is a fact of the transport and stays */
				CHECK(id->lane == RSPAMD_IDENTITY_LANE_OUTBOUND);
				/* The Lua stack is left as it was */
				CHECK(lua_gettop(f.L) == 0);
			}
		}

		SUBCASE("half of a bad result is not kept")
		{
			/* The tenant is fine, the flag is not: nothing of it may stay */
			f.run("function answer() return { status = 'resolved', tenant = 'acme', "
				  "account = 'u@example.com', n_tenants = 4, flags = { 'authoritative', 'bogus' } } end");
			f.new_plain_task();

			const auto *id = rspamd_task_get_identity(f.task);
			CHECK(id->status == RSPAMD_IDENTITY_STATUS_ERROR);
			CHECK(id->tenant == nullptr);
			CHECK(id->account == nullptr);
			CHECK(id->n_tenants == 0);
			CHECK(id->flags == RSPAMD_IDENTITY_FLAG_SEALED);
		}
	}

	TEST_CASE("resolver: a Lua error is an error identity")
	{
		resolver_fixture f{"return function(task, ctx, done) error('directory is on fire') end"};

		SUBCASE("in the connect stage")
		{
			f.new_task();
			f.process();

			CHECK(f.processed());
			CHECK(f.pending() == 0);
			const auto *id = rspamd_task_get_identity(f.task);
			CHECK(id->status == RSPAMD_IDENTITY_STATUS_ERROR);
			CHECK(id->tenant == nullptr);
			CHECK((id->flags & RSPAMD_IDENTITY_FLAG_SEALED) != 0);
			CHECK(lua_gettop(f.L) == 0);
		}

		SUBCASE("for a task that cannot wait")
		{
			f.new_plain_task();
			CHECK(rspamd_task_get_identity(f.task)->status == RSPAMD_IDENTITY_STATUS_ERROR);
		}

		SUBCASE("an error after it has answered keeps the answer")
		{
			f.set_resolver("return function(task, ctx, done) "
						   "done({ status = 'resolved', tenant = 'acme' }); error('late') end");
			f.new_task();
			f.process();

			CHECK(f.processed());
			const auto *id = rspamd_task_get_identity(f.task);
			CHECK(id->status == RSPAMD_IDENTITY_STATUS_RESOLVED);
			CHECK(f.str(id->tenant) == "acme");
		}
	}

	TEST_CASE("resolver: the record while it is at work")
	{
		/* The resolver looks at the identity it is resolving */
		resolver_fixture f{R"(return function(task, ctx, done)
			calls = calls + 1
			local id = task:get_identity()
			seen = { status = id.status, sealed = id.flags.sealed, account = id.account,
			         tenant = id.tenant, lane = id.lane }
			return { status = 'resolved', tenant = 'acme', account = 'final@example.com' }
		end)"};

		f.new_plain_task();
		f.task->auth_user = rspamd_mempool_strdup(f.task->task_pool, "user@example.com");

		const auto *id = rspamd_task_get_identity(f.task);

		/* No second call from inside, and nothing to key on was visible */
		CHECK(f.eval("calls") == "1");
		CHECK(f.eval("seen.status") == "error");
		CHECK(f.eval("seen.sealed") == "false");
		CHECK(f.eval("seen.account") == "nil");
		CHECK(f.eval("seen.tenant") == "nil");
		CHECK(f.eval("seen.lane") == "outbound");
		CHECK(id->status == RSPAMD_IDENTITY_STATUS_RESOLVED);
		CHECK(f.str(id->account) == "final@example.com");
	}

	TEST_CASE("resolver: done() before it returns")
	{
		resolver_fixture f{R"(return function(task, ctx, done)
			done_result = { done({ status = 'unresolved', account = ctx.account }) }
			-- A second answer in the same call
			done_result[#done_result + 1] = select('#', done({ status = 'resolved', tenant = 'late' }))
		end)"};

		f.new_task();
		f.task->deliver_to = rspamd_mempool_strdup(f.task->task_pool, "Rcpt@Example.com");
		f.process();

		/* Nothing to wait for */
		CHECK(f.processed());
		CHECK(f.fin_calls == 0);
		CHECK(f.pending() == 0);
		CHECK(f.eval("done_result[1]") == "true");
		/* false and a reason */
		CHECK(f.eval("done_result[2]") == "2");

		const auto *id = rspamd_task_get_identity(f.task);
		CHECK(id->status == RSPAMD_IDENTITY_STATUS_UNRESOLVED);
		CHECK(id->tenant == nullptr);
		CHECK(f.str(id->account) == "rcpt@example.com");
	}

	TEST_CASE("resolver: an answer that comes later")
	{
		resolver_fixture f{"return function(task, ctx, done) calls = calls + 1; saved_done = done end"};
		/*
		 * The time of the loop is moved by hand. With a real clock one
		 * iteration of the loop promises nothing: it may come back before a
		 * timer is due (a coarse clock, an interrupted wait) or with all of
		 * them fired at once (a machine that has stalled).
		 */
		rspamd_test::fake_clock clock{1000.0, f.loop};

		f.new_task();
		f.process();

		/* The stage is open: an event of the core holds it */
		CHECK_FALSE(f.processed());
		CHECK_FALSE(f.connect_done());
		CHECK(f.pending() == 1);
		CHECK_FALSE(f.sealed());
		CHECK(f.fin_calls == 0);

		/* Whoever asks in the meantime gets a record with nothing to key on */
		const auto *id = rspamd_task_get_identity(f.task);
		CHECK(id->status == RSPAMD_IDENTITY_STATUS_ERROR);
		CHECK(id->tenant == nullptr);
		CHECK(id->account == nullptr);
		CHECK((id->flags & RSPAMD_IDENTITY_FLAG_SEALED) == 0);

		/* Entering the stage again starts nothing */
		f.process();
		rspamd_task_resolve_identity(f.task);
		CHECK(f.eval("calls") == "1");
		CHECK(f.pending() == 1);

		SUBCASE("completes and the task goes on")
		{
			f.run("done_result = { saved_done({ status = 'resolved', tenant = 'acme', account = 'u@example.com' }) }");
			CHECK(f.eval("done_result[1]") == "true");

			/* Sealed at once, the same record */
			CHECK(f.sealed());
			CHECK(rspamd_task_get_identity(f.task) == id);
			CHECK(id->status == RSPAMD_IDENTITY_STATUS_RESOLVED);
			CHECK(f.str(id->tenant) == "acme");
			/* The task goes on from the event loop, not from inside done() */
			CHECK_FALSE(f.processed());
			CHECK(f.fin_calls == 0);

			ev_run(f.loop, EVRUN_NOWAIT);

			/* The fin callback entered the stage machine with its own mask */
			CHECK(f.fin_calls == 1);
			CHECK(f.connect_done());
			CHECK(f.processed());
			CHECK(f.pending() == 0);
			CHECK(f.eval("calls") == "1");
			CHECK(f.str(rspamd_task_get_identity(f.task)->tenant) == "acme");
		}

		SUBCASE("a second answer is ignored")
		{
			f.run("done_result = { saved_done({ status = 'unresolved' }) }");
			f.run("done_result = { saved_done({ status = 'resolved', tenant = 'second' }) }");
			CHECK(f.eval("done_result[1]") == "false");
			CHECK(f.eval("done_result[2]") == "the identity is sealed already");
			CHECK(id->status == RSPAMD_IDENTITY_STATUS_UNRESOLVED);
			CHECK(id->tenant == nullptr);

			ev_run(f.loop, EVRUN_NOWAIT);
			CHECK(f.processed());
			CHECK(f.fin_calls == 1);

			/* And after the task has gone on, too */
			f.run("done_result = { saved_done({ status = 'resolved', tenant = 'third' }) }");
			CHECK(f.eval("done_result[1]") == "false");
			CHECK(rspamd_task_get_identity(f.task)->tenant == nullptr);
			ev_run(f.loop, EVRUN_NOWAIT);
			CHECK(f.fin_calls == 1);
		}

		SUBCASE("a bad answer is an error identity, and the task goes on")
		{
			f.run("done_result = { saved_done({ status = 'resolved', tenant = 'Not A Tenant' }) }");
			CHECK(f.eval("done_result[1]") == "false");
			CHECK(f.eval("done_result[2]") == "bad result");
			CHECK(f.sealed());
			CHECK(id->status == RSPAMD_IDENTITY_STATUS_ERROR);
			CHECK(id->tenant == nullptr);

			ev_run(f.loop, EVRUN_NOWAIT);
			CHECK(f.processed());
		}

		SUBCASE("no answer: the timeout makes it an error")
		{
			/* Nothing but the timer of the core is in the loop: 30 ms */
			clock.advance(0.02);
			f.turn();
			CHECK_FALSE(f.sealed());
			CHECK(f.pending() == 1);
			CHECK(f.fin_calls == 0);

			clock.advance(0.02);
			f.turn();
			CHECK(f.sealed());
			CHECK(id->status == RSPAMD_IDENTITY_STATUS_ERROR);
			CHECK(id->tenant == nullptr);
			CHECK(id->account == nullptr);
			CHECK(f.fin_calls == 1);
			CHECK(f.connect_done());
			CHECK(f.processed());
			CHECK(f.pending() == 0);

			/* The answer arrives at last */
			f.run("done_result = { saved_done({ status = 'resolved', tenant = 'acme' }) }");
			CHECK(f.eval("done_result[1]") == "false");
			CHECK(f.eval("done_result[2]") == "the identity is sealed already");
			CHECK(id->status == RSPAMD_IDENTITY_STATUS_ERROR);
			CHECK(id->tenant == nullptr);
			ev_run(f.loop, EVRUN_NOWAIT);
			CHECK(f.fin_calls == 1);
		}

		SUBCASE("the session drops the event: sealed as an error, a late answer is ignored")
		{
			/* What the task timeout does when it forces the scan to go on */
			rspamd_session_cleanup(f.task->s, true);
			CHECK(f.pending() == 0);
			/* Nothing holds the scan back now, so the record must be final */
			CHECK(f.sealed());
			CHECK(rspamd_task_get_identity(f.task) == id);
			CHECK(id->status == RSPAMD_IDENTITY_STATUS_ERROR);
			CHECK(id->tenant == nullptr);

			f.process();
			CHECK(f.connect_done());
			CHECK(f.eval("calls") == "1");

			/* The resolver answers in the middle of the scan */
			f.run("done_result = { saved_done({ status = 'resolved', tenant = 'acme' }) }");
			CHECK(f.eval("done_result[1]") == "false");
			CHECK(f.eval("done_result[2]") == "the identity is sealed already");
			CHECK(id->status == RSPAMD_IDENTITY_STATUS_ERROR);
			CHECK(id->tenant == nullptr);

			/* And the timer of the core is not left behind */
			CHECK(f.idle());
			clock.advance(1.0);
			CHECK(f.idle());
			CHECK(id->status == RSPAMD_IDENTITY_STATUS_ERROR);
		}

		SUBCASE("the task is gone before the answer")
		{
			/* The client has hung up: the session is destroyed with the event in it */
			f.destroy_task();
			REQUIRE(f.task == nullptr);

			f.run("done_result = { saved_done({ status = 'resolved', tenant = 'acme' }) }");
			CHECK(f.eval("done_result[1]") == "false");
			CHECK(f.eval("done_result[2]") == "the task is gone");

			/* No timer was left behind to fire into the freed task */
			CHECK(f.idle());
			clock.advance(1.0);
			CHECK(f.idle());
		}

		SUBCASE("the task is gone after the answer, before it went on")
		{
			f.run("done_result = { saved_done({ status = 'resolved', tenant = 'acme' }) }");
			CHECK(f.eval("done_result[1]") == "true");
			f.destroy_task();
			REQUIRE(f.task == nullptr);

			/* The continuation that done() has scheduled must not run */
			ev_run(f.loop, EVRUN_NOWAIT);
			f.run("done_result = { saved_done({ status = 'unresolved' }) }");
			CHECK(f.eval("done_result[2]") == "the task is gone");
		}

		SUBCASE("the task is gone but its pool is not")
		{
			/* A controller task lives in the pool of its connection, which
			 * outlives it: the answer must still find nobody */
			auto *pool = rspamd_mempool_new(rspamd_mempool_suggest_size(), "conn", 0);

			f.destroy_task();
			f.task = rspamd_task_new(nullptr, f.conf.cfg, pool, nullptr, f.loop, FALSE);
			f.task->fin_arg = &f;
			f.task->s = rspamd_task_create_session(f.task, pool, resolver_fixture::test_fin,
												   nullptr, resolver_fixture::test_cleanup);
			f.process();
			CHECK(f.pending() == 1);
			CHECK(f.eval("calls") == "2");

			f.destroy_task();
			REQUIRE(f.task == nullptr);

			f.run("done_result = { saved_done({ status = 'resolved', tenant = 'acme' }) }");
			CHECK(f.eval("done_result[1]") == "false");
			CHECK(f.eval("done_result[2]") == "the task is gone");

			/* Neither the timeout nor a continuation is left in the loop */
			CHECK(f.idle());
			clock.advance(1.0);
			CHECK(f.idle());

			rspamd_mempool_delete(pool);
			f.run("done_result = { saved_done({ status = 'unresolved' }) }");
			CHECK(f.eval("done_result[2]") == "the task is gone");
		}

		SUBCASE("done() is dropped and collected")
		{
			f.run("saved_done = nil; collectgarbage(); collectgarbage()");

			/* The task still times out on its own */
			clock.advance(0.02);
			f.turn();
			CHECK_FALSE(f.sealed());
			clock.advance(0.02);
			f.turn();
			CHECK(f.processed());
			CHECK(id->status == RSPAMD_IDENTITY_STATUS_ERROR);
			CHECK(f.idle());
		}
	}

	TEST_CASE("resolver: an answer from a backend callback")
	{
		/* A timer of the task stands for a lookup that holds its own event */
		resolver_fixture f{R"(return function(task, ctx, done)
			task:add_timer(0.01, function()
				done_result = { done({ status = 'resolved', tenant = 'acme', account = ctx.account }) }
			end)
		end)"};

		f.new_task();
		f.task->deliver_to = rspamd_mempool_strdup(f.task->task_pool, "Rcpt+tag@Example.com");
		f.process();

		/* The event of the core and the one of the timer */
		CHECK_FALSE(f.processed());
		CHECK(f.pending() == 2);

		ev_run(f.loop, 0);

		CHECK(f.eval("done_result[1]") == "true");
		CHECK(f.processed());
		CHECK(f.connect_done());
		CHECK(f.pending() == 0);

		const auto *id = rspamd_task_get_identity(f.task);
		CHECK(id->status == RSPAMD_IDENTITY_STATUS_RESOLVED);
		CHECK(f.str(id->tenant) == "acme");
		CHECK(f.str(id->account) == "rcpt@example.com");
	}

	TEST_CASE("resolver: a backend that outlives the timeout")
	{
		/* The lookup takes 150 ms and never answers; the timeout is 30 ms */
		resolver_fixture f{"return function(task, ctx, done) task:add_timer(0.15, function() end) end"};
		/*
		 * The time of the loop is moved by hand, between the two timers: one
		 * iteration of a loop with a real clock may fire neither of them or
		 * both, and then nobody can tell which one has sealed the identity
		 */
		rspamd_test::fake_clock clock{1000.0, f.loop};

		f.new_task();
		f.process();
		CHECK(f.pending() == 2);

		/* Nothing is due yet */
		clock.advance(0.02);
		f.turn();
		CHECK_FALSE(f.sealed());
		CHECK(f.pending() == 2);

		/* The first thing to happen is the timeout of the core */
		clock.advance(0.02);
		f.turn();
		CHECK(f.sealed());
		CHECK(rspamd_task_get_identity(f.task)->status == RSPAMD_IDENTITY_STATUS_ERROR);
		/* The event of the lookup is not ours to cancel: the stage is left
		 * when that lookup gives up on its own */
		CHECK(f.pending() == 1);
		CHECK_FALSE(f.processed());
		CHECK(f.fin_calls == 0);

		/* Still nothing at 100 ms: only the lookup is waited for */
		clock.advance(0.06);
		f.turn();
		CHECK(f.pending() == 1);
		CHECK_FALSE(f.processed());

		clock.advance(0.1);
		f.turn();
		CHECK(f.processed());
		CHECK(f.pending() == 0);
		CHECK(f.fin_calls == 1);
		CHECK(f.idle());
	}

	TEST_CASE("resolver: the timeout counts from the call of the resolver")
	{
		/*
		 * A worker that has been busy since its loop has last looked at the
		 * clock: the loop is not told that a second has passed
		 */
		rspamd_test::fake_clock clock{1000.0};

		{
			/* A loop refreshes its time only where the clock is cheap to read */
			auto *probe = ev_loop_new(EVFLAG_AUTO);

			clock.advance(1.0);
			ev_now_update_if_cheap(probe);
			const auto cheap = ev_now(probe) > 1000.5;
			ev_loop_destroy(probe);

			if (!cheap) {
				MESSAGE("no cheap clock here, the time of a loop is not refreshed");
				return;
			}
		}

		resolver_fixture f{"return function(task, ctx, done) calls = calls + 1; saved_done = done end"};

		ev_now_resync(f.loop);
		clock.advance(1.0);
		f.new_task();
		f.process();
		REQUIRE(f.pending() == 1);

		/* The second that was spent before the call is not a part of the 30 ms */
		f.turn();
		CHECK_FALSE(f.sealed());
		clock.advance(0.02);
		f.turn();
		CHECK_FALSE(f.sealed());
		CHECK(f.pending() == 1);

		clock.advance(0.02);
		f.turn();
		CHECK(f.sealed());
		CHECK(rspamd_task_get_identity(f.task)->status == RSPAMD_IDENTITY_STATUS_ERROR);
		CHECK(f.processed());
	}

	TEST_CASE("resolver: a task that cannot wait gets no second chance")
	{
		resolver_fixture f{"return function(task, ctx, done) calls = calls + 1; saved_done = done end"};

		f.new_plain_task();

		const auto *id = rspamd_task_get_identity(f.task);
		CHECK(id->status == RSPAMD_IDENTITY_STATUS_ERROR);
		CHECK((id->flags & RSPAMD_IDENTITY_FLAG_SEALED) != 0);
		CHECK(f.eval("calls") == "1");

		/* The late answer changes nothing */
		f.run("done_result = { saved_done({ status = 'resolved', tenant = 'acme' }) }");
		CHECK(f.eval("done_result[1]") == "false");
		CHECK(rspamd_task_get_identity(f.task)->tenant == nullptr);
	}

	TEST_CASE("resolver: skipped tasks resolve nothing")
	{
		resolver_fixture f{"return function(task, ctx, done) calls = calls + 1; saved_done = done end"};

		/* A ping, a metrics request, a request that failed to load */
		f.new_task();
		f.task->flags |= RSPAMD_TASK_FLAG_SKIP;
		f.process();

		CHECK(f.processed());
		CHECK(f.pending() == 0);
		CHECK(f.task->identity == nullptr);
		CHECK(f.eval("calls") == "0");
	}

	TEST_CASE("resolver: none is registered")
	{
		SUBCASE("the core resolves alone")
		{
			resolver_fixture f{nullptr};

			CHECK_FALSE(rspamd_identity_has_resolver(f.conf.cfg));
			f.new_task();
			f.task->deliver_to = rspamd_mempool_strdup(f.task->task_pool, "Rcpt@Example.com");
			f.process();

			CHECK(f.processed());
			CHECK(f.connect_done());
			const auto *id = rspamd_task_get_identity(f.task);
			CHECK(id->status == RSPAMD_IDENTITY_STATUS_IMPLICIT);
			CHECK(f.str(id->account) == "rcpt@example.com");
		}

		SUBCASE("a resolver that was removed")
		{
			resolver_fixture f{"return function(task, ctx, done) calls = calls + 1; "
							   "return { status = 'unresolved' } end"};

			CHECK(rspamd_identity_has_resolver(f.conf.cfg));
			rspamd_identity_set_resolver(f.conf.cfg, -1);
			CHECK_FALSE(rspamd_identity_has_resolver(f.conf.cfg));

			f.new_plain_task();
			CHECK(rspamd_task_get_identity(f.task)->status == RSPAMD_IDENTITY_STATUS_IMPLICIT);
			CHECK(f.eval("calls") == "0");
		}

		SUBCASE("a resolver that was replaced")
		{
			resolver_fixture f{"return function(task, ctx, done) return { status = 'unresolved' } end"};

			f.set_resolver("return function(task, ctx, done) return { status = 'ambiguous' } end");
			f.new_plain_task();
			CHECK(rspamd_task_get_identity(f.task)->status == RSPAMD_IDENTITY_STATUS_AMBIGUOUS);
		}

		SUBCASE("rspamd_config:set_identity_resolver")
		{
			resolver_fixture f{nullptr, "options { }"};

			/* No section at all: the registration makes the state */
			CHECK(f.conf.cfg->identity_ctx == nullptr);

			auto **pcfg = static_cast<struct rspamd_config **>(lua_newuserdata(f.L, sizeof(void *)));
			*pcfg = f.conf.cfg;
			rspamd_lua_setclass(f.L, rspamd_config_classname, -1);
			lua_setglobal(f.L, "test_cfg");

			f.run("test_cfg:set_identity_resolver(function(task, ctx, done) "
				  "return { status = 'resolved', tenant = 'from-lua' } end)");
			CHECK(rspamd_identity_has_resolver(f.conf.cfg));
			f.new_plain_task();
			CHECK(f.str(rspamd_task_get_identity(f.task)->tenant) == "from-lua");

			f.run("test_cfg:set_identity_resolver(nil)");
			CHECK_FALSE(rspamd_identity_has_resolver(f.conf.cfg));
			CHECK(f.eval("pcall(test_cfg.set_identity_resolver, test_cfg, 'not a function')") == "false");
			f.run("test_cfg = nil");
		}
	}

	/*
	 * The trust gate
	 */

	TEST_CASE("gate: names of the guarded inputs")
	{
		const auto classify = [](std::string_view name) {
			return rspamd_identity_classify_input(name.data(), name.size());
		};

		CHECK(classify("User") == RSPAMD_IDENTITY_INPUT_USER);
		CHECK(classify("TLS-Cert-Subject") == RSPAMD_IDENTITY_INPUT_CERT_SUBJECT);
		CHECK(classify("IP") == RSPAMD_IDENTITY_INPUT_IP);
		CHECK(classify("Deliver-To") == RSPAMD_IDENTITY_INPUT_DELIVER_TO);
		CHECK(classify("Settings-ID") == RSPAMD_IDENTITY_INPUT_SETTINGS_ID);
		CHECK(classify("Settings-ID-Override") == RSPAMD_IDENTITY_INPUT_SETTINGS_ID_OVERRIDE);
		CHECK(classify("Settings") == RSPAMD_IDENTITY_INPUT_SETTINGS);
		CHECK(classify("Maxscore") == RSPAMD_IDENTITY_INPUT_MAXSCORE);
		CHECK(classify("Softscore") == RSPAMD_IDENTITY_INPUT_SOFTSCORE);
		CHECK(classify("Identity-Tenant") == RSPAMD_IDENTITY_INPUT_TENANT);
		CHECK(classify("Identity-Account") == RSPAMD_IDENTITY_INPUT_ACCOUNT);
		CHECK(classify("Identity-Lane") == RSPAMD_IDENTITY_INPUT_LANE);
		CHECK(classify("Identity-Connector") == RSPAMD_IDENTITY_INPUT_CONNECTOR);

		SUBCASE("names are compared without case")
		{
			CHECK(classify("user") == RSPAMD_IDENTITY_INPUT_USER);
			CHECK(classify("USER") == RSPAMD_IDENTITY_INPUT_USER);
			CHECK(classify("uSeR") == RSPAMD_IDENTITY_INPUT_USER);
			CHECK(classify("ip") == RSPAMD_IDENTITY_INPUT_IP);
			CHECK(classify("deliver-to") == RSPAMD_IDENTITY_INPUT_DELIVER_TO);
			CHECK(classify("settings-id") == RSPAMD_IDENTITY_INPUT_SETTINGS_ID);
			CHECK(classify("SETTINGS-ID-OVERRIDE") == RSPAMD_IDENTITY_INPUT_SETTINGS_ID_OVERRIDE);
			CHECK(classify("sEtTiNgS") == RSPAMD_IDENTITY_INPUT_SETTINGS);
			CHECK(classify("maxscore") == RSPAMD_IDENTITY_INPUT_MAXSCORE);
			CHECK(classify("MAXSCORE") == RSPAMD_IDENTITY_INPUT_MAXSCORE);
			CHECK(classify("softscore") == RSPAMD_IDENTITY_INPUT_SOFTSCORE);
			CHECK(classify("identity-tenant") == RSPAMD_IDENTITY_INPUT_TENANT);
			CHECK(classify("IDENTITY-ACCOUNT") == RSPAMD_IDENTITY_INPUT_ACCOUNT);
			CHECK(classify("iDENTITY-lANE") == RSPAMD_IDENTITY_INPUT_LANE);
			CHECK(classify("identity-connector") == RSPAMD_IDENTITY_INPUT_CONNECTOR);
			CHECK(classify("tls-cert-subject") == RSPAMD_IDENTITY_INPUT_CERT_SUBJECT);
		}

		SUBCASE("the whole Identity- prefix is reserved")
		{
			CHECK(classify("Identity-Whatever") == RSPAMD_IDENTITY_INPUT_RESERVED);
			CHECK(classify("identity-x") == RSPAMD_IDENTITY_INPUT_RESERVED);
			CHECK(classify("IDENTITY-TENANT-2") == RSPAMD_IDENTITY_INPUT_RESERVED);
			CHECK(classify("Identity-Tenantx") == RSPAMD_IDENTITY_INPUT_RESERVED);
			/* The prefix alone names nothing */
			CHECK(classify("Identity-") == RSPAMD_IDENTITY_INPUT_NONE);
			CHECK(classify("Identity") == RSPAMD_IDENTITY_INPUT_NONE);
			CHECK(classify("Identity_Tenant") == RSPAMD_IDENTITY_INPUT_NONE);
		}

		SUBCASE("other names are not guarded")
		{
			for (const auto *name: {"From", "Rcpt", "Helo", "Hostname", "Queue-Id",
									"MTA-Tag", "MTA-Name", "Flags", "Pass", "User-Agent",
									"Users", "Use", "I", "IPs", "Deliver", "Deliver-To2",
									"Settings-", "Settings-IDs", "Setting", "Max-Score",
									"X-User", "X-Identity-Tenant", "TLS-Cipher",
									"TLS-Cert-Issuer", " User", "User ", ""}) {
				CAPTURE(name);
				CHECK(classify(name) == RSPAMD_IDENTITY_INPUT_NONE);
			}

			CHECK(rspamd_identity_classify_input(nullptr, 0) == RSPAMD_IDENTITY_INPUT_NONE);
			/* The length counts, not a terminator */
			CHECK(rspamd_identity_classify_input("Username", 4) == RSPAMD_IDENTITY_INPUT_USER);
			CHECK(classify("User\0x"sv) == RSPAMD_IDENTITY_INPUT_NONE);
		}

		SUBCASE("the bit that guards each input")
		{
			CHECK(rspamd_identity_input_bit(RSPAMD_IDENTITY_INPUT_NONE) == 0);
			CHECK(rspamd_identity_input_bit(RSPAMD_IDENTITY_INPUT_USER) == RSPAMD_IDENTITY_TRUST_USER);
			CHECK(rspamd_identity_input_bit(RSPAMD_IDENTITY_INPUT_CERT_SUBJECT) == RSPAMD_IDENTITY_TRUST_USER);
			CHECK(rspamd_identity_input_bit(RSPAMD_IDENTITY_INPUT_IP) == RSPAMD_IDENTITY_TRUST_IP);
			CHECK(rspamd_identity_input_bit(RSPAMD_IDENTITY_INPUT_DELIVER_TO) == RSPAMD_IDENTITY_TRUST_DELIVER_TO);

			for (auto input: {RSPAMD_IDENTITY_INPUT_SETTINGS_ID, RSPAMD_IDENTITY_INPUT_SETTINGS_ID_OVERRIDE,
							  RSPAMD_IDENTITY_INPUT_SETTINGS, RSPAMD_IDENTITY_INPUT_MAXSCORE,
							  RSPAMD_IDENTITY_INPUT_SOFTSCORE}) {
				CHECK(rspamd_identity_input_bit(input) == RSPAMD_IDENTITY_TRUST_SETTINGS);
			}

			for (auto input: {RSPAMD_IDENTITY_INPUT_TENANT, RSPAMD_IDENTITY_INPUT_ACCOUNT,
							  RSPAMD_IDENTITY_INPUT_LANE, RSPAMD_IDENTITY_INPUT_RESERVED,
							  RSPAMD_IDENTITY_INPUT_CONNECTOR}) {
				CHECK(rspamd_identity_input_bit(input) == RSPAMD_IDENTITY_TRUST_IDENTITY);
			}
		}
	}

	TEST_CASE("gate: the decision")
	{
		constexpr std::array all_bits{
			RSPAMD_IDENTITY_TRUST_IDENTITY,
			RSPAMD_IDENTITY_TRUST_USER,
			RSPAMD_IDENTITY_TRUST_IP,
			RSPAMD_IDENTITY_TRUST_DELIVER_TO,
			RSPAMD_IDENTITY_TRUST_SETTINGS,
		};
		constexpr std::array carriers{
			RSPAMD_IDENTITY_CARRIER_HEADER,
			RSPAMD_IDENTITY_CARRIER_METADATA,
		};

		/* The honoured bits of a bound peer as a mask, for one carrier */
		const auto honoured = [&](const identity_config &c, const struct rspamd_identity_peer &peer,
								  enum rspamd_identity_carrier carrier) {
			auto mask = 0u;

			for (auto bit: all_bits) {
				if (rspamd_identity_peer_honours(c.cfg, &peer, bit, carrier)) {
					mask |= bit;
				}
			}

			return mask;
		};
		const auto bound = [](const identity_config &c, const char *addr, const char *tag = nullptr) {
			auto peer = c.accept(addr);

			rspamd_identity_peer_bind(&peer, tag, tag != nullptr ? strlen(tag) : 0, nullptr, 0);

			return peer;
		};
		constexpr auto legacy_bits = RSPAMD_IDENTITY_TRUST_USER | RSPAMD_IDENTITY_TRUST_IP |
									 RSPAMD_IDENTITY_TRUST_DELIVER_TO | RSPAMD_IDENTITY_TRUST_SETTINGS;

		SUBCASE("legacy mode: everything but the assertions is open to anyone")
		{
			for (const auto *text: {"", "identity { timeout = 1s; }"}) {
				identity_config c{text};

				REQUIRE_MESSAGE(c.ok(), c.error);

				for (auto carrier: carriers) {
					CAPTURE(carrier);

					for (const auto *addr: {"203.0.113.1", "127.0.0.1", "::1", "10.0.0.1"}) {
						CAPTURE(addr);
						CHECK(honoured(c, bound(c, addr), carrier) == legacy_bits);
					}

					/* A unix socket may assert as well */
					CHECK(honoured(c, bound(c, "/tmp/rspamd-test.sock"), carrier) == RSPAMD_IDENTITY_TRUST_ALL);
				}
			}
		}

		SUBCASE("legacy mode: a privileged controller request may assert")
		{
			identity_config c{""};
			auto peer = c.accept("203.0.113.1");

			/* What rspamd_controller_task_set_identity adds */
			peer.trust |= RSPAMD_IDENTITY_TRUST_IDENTITY | RSPAMD_IDENTITY_TRUST_USER |
						  RSPAMD_IDENTITY_TRUST_DELIVER_TO;
			rspamd_identity_peer_bind(&peer, nullptr, 0, nullptr, 0);

			for (auto carrier: carriers) {
				CHECK(honoured(c, peer, carrier) == RSPAMD_IDENTITY_TRUST_ALL);
			}
		}

		SUBCASE("connector mode: only the bits of the connector")
		{
			identity_config c{spec_connectors};

			REQUIRE_MESSAGE(c.ok(), c.error);

			for (auto carrier: carriers) {
				CAPTURE(carrier);
				CHECK(honoured(c, bound(c, "192.0.2.10"), carrier) ==
					  (RSPAMD_IDENTITY_TRUST_IP | RSPAMD_IDENTITY_TRUST_DELIVER_TO));
				CHECK(honoured(c, bound(c, "192.0.2.10", "msa"), carrier) ==
					  (RSPAMD_IDENTITY_TRUST_IP | RSPAMD_IDENTITY_TRUST_USER));
				CHECK(honoured(c, bound(c, "10.1.0.5"), carrier) == RSPAMD_IDENTITY_TRUST_ALL);
				/* A connector with no trust list */
				CHECK(honoured(c, bound(c, "198.51.100.7"), carrier) == 0);
				/* A client of no connector gets no bits, loopback included */
				CHECK(honoured(c, bound(c, "203.0.113.1"), carrier) == 0);
				CHECK(honoured(c, bound(c, "127.0.0.1"), carrier) == 0);
				CHECK(honoured(c, bound(c, "::1"), carrier) == 0);
				/* A unix socket that no connector takes */
				CHECK(honoured(c, bound(c, "/tmp/rspamd-test.sock"), carrier) == RSPAMD_IDENTITY_TRUST_ALL);
			}
		}

		SUBCASE("connector mode: a connector for unix sockets replaces the implicit one")
		{
			identity_config c{R"(identity { connectors {
				local { clients = ["unix"]; trust = ["user"]; }
			} })"};

			REQUIRE_MESSAGE(c.ok(), c.error);
			CHECK(honoured(c, bound(c, "/tmp/rspamd-test.sock"), RSPAMD_IDENTITY_CARRIER_HEADER) ==
				  RSPAMD_IDENTITY_TRUST_USER);
		}

		SUBCASE("a task that no network client is behind")
		{
			identity_config c{spec_connectors};
			struct rspamd_identity_peer local{};

			for (auto carrier: carriers) {
				CHECK(honoured(c, local, carrier) == RSPAMD_IDENTITY_TRUST_ALL);
			}
		}

		SUBCASE("a peer with no address is a stranger")
		{
			identity_config c{spec_connectors};
			struct rspamd_identity_peer peer;

			rspamd_identity_match_peer(c.cfg, nullptr, &peer);
			rspamd_identity_peer_bind(&peer, nullptr, 0, nullptr, 0);

			for (auto carrier: carriers) {
				CHECK(honoured(c, peer, carrier) == 0);
			}
		}

		SUBCASE("the task wrapper binds and decides the same")
		{
			identity_config c{spec_connectors};
			identity_task t{c, "192.0.2.10"};

			t.mta_tag("msa");
			CHECK(rspamd_task_identity_honours(t.task, RSPAMD_IDENTITY_TRUST_USER,
											   RSPAMD_IDENTITY_CARRIER_HEADER));
			CHECK_FALSE(rspamd_task_identity_honours(t.task, RSPAMD_IDENTITY_TRUST_DELIVER_TO,
													 RSPAMD_IDENTITY_CARRIER_HEADER));
			CHECK_FALSE(rspamd_task_identity_honours(t.task, RSPAMD_IDENTITY_TRUST_IDENTITY,
													 RSPAMD_IDENTITY_CARRIER_METADATA));
			CHECK(t.connector() == "msa");
		}
	}

	TEST_CASE("gate: the hop header")
	{
		identity_config c{R"(identity { connectors {
			mx     { clients = ["192.0.2.10"]; lane = "inbound"; trust = ["ip", "deliver_to"]; }
			msa    { clients = ["192.0.2.10"]; mta_tags = ["msa"]; lane = "outbound"; trust = ["ip", "user"]; }
			api    { clients = ["10.1.0.0/28"]; trust = ["identity", "settings", "ip", "user", "deliver_to"]; }
			proxy  { clients = ["192.0.2.50"]; trust = ["identity", "settings", "ip", "user", "deliver_to"]; }
			# One host runs a proxy and a mail server that talks to us itself
			proxy2 { clients = ["192.0.2.60"]; trust = ["identity", "settings", "ip", "user", "deliver_to"]; }
			direct { clients = ["192.0.2.60"]; mta_tags = ["direct"]; lane = "outbound"; trust = ["user", "ip"]; }
			# A proxy that is trusted for less than some of its clients are
			relay  { clients = ["192.0.2.70"]; trust = ["identity", "ip"]; }
			plain  { clients = ["198.51.100.7"]; lane = "outbound"; }
			# A host with a connector of its own inside a wider, tagged network
			edge   { clients = ["10.9.1.1"]; trust = ["ip"]; }
			admin  { clients = ["10.9.0.0/16"]; mta_tags = ["admin"]; trust = ["identity", "settings", "ip", "user", "deliver_to"]; }
		} })"};

		REQUIRE_MESSAGE(c.ok(), c.error);

		const auto hop = [&](const char *addr, const char *name, const char *tag = nullptr) {
			auto peer = c.accept(addr);

			rspamd_identity_peer_bind(&peer, tag, tag != nullptr ? strlen(tag) : 0, nullptr, 0);

			const auto res = rspamd_identity_peer_apply_hop(c.cfg, &peer, name,
															name != nullptr ? strlen(name) : 0);

			return std::pair{res, peer};
		};
		const auto name_of = [](const struct rspamd_identity_peer &peer) -> std::string {
			return peer.connector != nullptr ? rspamd_identity_connector_name(peer.connector) : "";
		};
		const auto honours = [&](const struct rspamd_identity_peer &peer, enum rspamd_identity_trust bit,
								 enum rspamd_identity_carrier carrier) {
			return rspamd_identity_peer_honours(c.cfg, &peer, bit, carrier) != FALSE;
		};
		constexpr std::array all_bits{
			RSPAMD_IDENTITY_TRUST_IDENTITY,
			RSPAMD_IDENTITY_TRUST_USER,
			RSPAMD_IDENTITY_TRUST_IP,
			RSPAMD_IDENTITY_TRUST_DELIVER_TO,
			RSPAMD_IDENTITY_TRUST_SETTINGS,
		};
		/* The honoured bits as a mask, for one carrier */
		const auto honoured = [&](const struct rspamd_identity_peer &peer,
								  enum rspamd_identity_carrier carrier) {
			auto mask = 0u;

			for (auto bit: all_bits) {
				if (honours(peer, bit, carrier)) {
					mask |= bit;
				}
			}

			return mask;
		};

		SUBCASE("a trusted hop names the connector of its client")
		{
			auto [res, peer] = hop("192.0.2.50", "mx");

			CHECK(res == RSPAMD_IDENTITY_HOP_KNOWN);
			CHECK(name_of(peer) == "mx");
			CHECK((peer.flags & RSPAMD_IDENTITY_PEER_HOP) != 0);
			CHECK(peer.vouched == RSPAMD_IDENTITY_TRUST_ALL);
			CHECK((peer.flags & RSPAMD_IDENTITY_PEER_HOP_UNKNOWN) == 0);
			/* The bits are the ones of the client: the hop's own do not pass on */
			CHECK(rspamd_identity_peer_trust(&peer) ==
				  (RSPAMD_IDENTITY_TRUST_IP | RSPAMD_IDENTITY_TRUST_DELIVER_TO));
			CHECK(rspamd_identity_connector_lane(peer.connector) == RSPAMD_IDENTITY_LANE_INBOUND);

			/* What the hop cannot gate is judged by these bits */
			CHECK(honours(peer, RSPAMD_IDENTITY_TRUST_IP, RSPAMD_IDENTITY_CARRIER_METADATA));
			CHECK(honours(peer, RSPAMD_IDENTITY_TRUST_DELIVER_TO, RSPAMD_IDENTITY_CARRIER_METADATA));
			CHECK_FALSE(honours(peer, RSPAMD_IDENTITY_TRUST_USER, RSPAMD_IDENTITY_CARRIER_METADATA));
			CHECK_FALSE(honours(peer, RSPAMD_IDENTITY_TRUST_SETTINGS, RSPAMD_IDENTITY_CARRIER_METADATA));
			CHECK_FALSE(honours(peer, RSPAMD_IDENTITY_TRUST_IDENTITY, RSPAMD_IDENTITY_CARRIER_METADATA));

			/* Its headers have passed the gate of the hop */
			for (auto bit: {RSPAMD_IDENTITY_TRUST_IDENTITY, RSPAMD_IDENTITY_TRUST_USER,
							RSPAMD_IDENTITY_TRUST_IP, RSPAMD_IDENTITY_TRUST_DELIVER_TO,
							RSPAMD_IDENTITY_TRUST_SETTINGS}) {
				CHECK(honours(peer, bit, RSPAMD_IDENTITY_CARRIER_HEADER));
			}
		}

		SUBCASE("the named connector may be one that needs a tag here")
		{
			auto [res, peer] = hop("192.0.2.50", "msa");

			CHECK(res == RSPAMD_IDENTITY_HOP_KNOWN);
			CHECK(name_of(peer) == "msa");
			CHECK(honours(peer, RSPAMD_IDENTITY_TRUST_USER, RSPAMD_IDENTITY_CARRIER_METADATA));
		}

		SUBCASE("a peer that is no hop: the header means nothing")
		{
			for (const auto *addr: {"192.0.2.10", "198.51.100.1", "127.0.0.1"}) {
				CAPTURE(addr);
				auto [res, peer] = hop(addr, "api");

				CHECK(res == RSPAMD_IDENTITY_HOP_IGNORED);
				CHECK((peer.flags & (RSPAMD_IDENTITY_PEER_HOP | RSPAMD_IDENTITY_PEER_GATED)) == 0);
				CHECK(peer.vouched == 0);
				CHECK(name_of(peer) != "api");
				CHECK_FALSE(honours(peer, RSPAMD_IDENTITY_TRUST_IDENTITY, RSPAMD_IDENTITY_CARRIER_HEADER));
				CHECK_FALSE(honours(peer, RSPAMD_IDENTITY_TRUST_SETTINGS, RSPAMD_IDENTITY_CARRIER_HEADER));
				CHECK_FALSE(honours(peer, RSPAMD_IDENTITY_TRUST_USER, RSPAMD_IDENTITY_CARRIER_HEADER));
			}

			/* The connector of the peer stays what it was */
			auto [res, peer] = hop("192.0.2.10", "api", "msa");

			CHECK(res == RSPAMD_IDENTITY_HOP_IGNORED);
			CHECK(name_of(peer) == "msa");
		}

		SUBCASE("a name that is not configured here: fail closed")
		{
			for (const auto *name: {"nosuch", "MX", "mx ,api", "mx,api", "*", "unix"}) {
				CAPTURE(name);
				auto [res, peer] = hop("192.0.2.50", name);

				CHECK(res == RSPAMD_IDENTITY_HOP_UNKNOWN);
				CHECK(peer.connector == nullptr);
				CHECK((peer.flags & RSPAMD_IDENTITY_PEER_HOP_UNKNOWN) != 0);
				CHECK(rspamd_identity_peer_trust(&peer) == 0);
				CHECK(peer.vouched == 0);
				/*
				 * The hop has gated the headers under a configuration that is
				 * not ours: what its gate has let through is not known here,
				 * so the headers are believed as little as the metadata is
				 */
				CHECK(honoured(peer, RSPAMD_IDENTITY_CARRIER_METADATA) == 0);
				CHECK(honoured(peer, RSPAMD_IDENTITY_CARRIER_HEADER) == 0);
			}
		}

		SUBCASE("the hop says that its client has no connector")
		{
			for (const auto *name: {RSPAMD_IDENTITY_HOP_NONE, "", "  "}) {
				CAPTURE(name);
				auto [res, peer] = hop("192.0.2.50", name);

				CHECK(res == RSPAMD_IDENTITY_HOP_NO_CONNECTOR);
				CHECK(peer.connector == nullptr);
				CHECK((peer.flags & RSPAMD_IDENTITY_PEER_HOP_UNKNOWN) == 0);
				CHECK(rspamd_identity_peer_trust(&peer) == 0);
				CHECK(honoured(peer, RSPAMD_IDENTITY_CARRIER_METADATA) == 0);
				/* What the hop adds itself (its extra_headers, the IP) counts */
				CHECK(honoured(peer, RSPAMD_IDENTITY_CARRIER_HEADER) == RSPAMD_IDENTITY_TRUST_ALL);
			}
		}

		SUBCASE("a unix socket client of the hop is one here too")
		{
			/* It has every bit at the hop, the metadata included: the same
			 * request must not lose its metadata on the way through a proxy */
			auto [res, peer] = hop("192.0.2.50", RSPAMD_IDENTITY_HOP_UNIX);

			CHECK(res == RSPAMD_IDENTITY_HOP_KNOWN);
			REQUIRE(peer.connector != nullptr);
			CHECK(rspamd_identity_connector_is_implicit(peer.connector));
			CHECK(name_of(peer) == "unix");
			CHECK((peer.flags & RSPAMD_IDENTITY_PEER_HOP_UNKNOWN) == 0);
			CHECK(honoured(peer, RSPAMD_IDENTITY_CARRIER_METADATA) == RSPAMD_IDENTITY_TRUST_ALL);
			CHECK(honoured(peer, RSPAMD_IDENTITY_CARRIER_HEADER) == RSPAMD_IDENTITY_TRUST_ALL);

			/* The next proxy of a chain says the same */
			rspamd_identity_peer_set_gated(c.cfg, &peer);
			CHECK(rspamd_identity_peer_hop_name(&peer) == RSPAMD_IDENTITY_HOP_UNIX ""sv);

			/* The word `unix` alone is a connector name, and not one of ours */
			CHECK(hop("192.0.2.50", "unix").first == RSPAMD_IDENTITY_HOP_UNKNOWN);
		}

		SUBCASE("a hop passes on no more than it is trusted for itself")
		{
			constexpr auto relay_bits = RSPAMD_IDENTITY_TRUST_IDENTITY | RSPAMD_IDENTITY_TRUST_IP;

			/* The identity bit makes `relay` a hop, and is not every bit:
			 * naming the most trusted connector gives what `relay` has */
			for (const auto *name: {"api", RSPAMD_IDENTITY_HOP_UNIX}) {
				CAPTURE(name);
				auto [res, peer] = hop("192.0.2.70", name);

				CHECK(res == RSPAMD_IDENTITY_HOP_KNOWN);
				CHECK(peer.hop_trust == relay_bits);
				CHECK(peer.vouched == relay_bits);
				CHECK(rspamd_identity_peer_trust(&peer) == relay_bits);
				CHECK(honoured(peer, RSPAMD_IDENTITY_CARRIER_HEADER) == relay_bits);
				CHECK(honoured(peer, RSPAMD_IDENTITY_CARRIER_METADATA) == relay_bits);
			}

			/* A connector with other bits: the metadata gets what both have */
			auto [res, peer] = hop("192.0.2.70", "mx");

			CHECK(res == RSPAMD_IDENTITY_HOP_KNOWN);
			CHECK(name_of(peer) == "mx");
			CHECK(honoured(peer, RSPAMD_IDENTITY_CARRIER_METADATA) == RSPAMD_IDENTITY_TRUST_IP);
			CHECK(honoured(peer, RSPAMD_IDENTITY_CARRIER_HEADER) == relay_bits);

			/* No connector: the headers of the hop, as far as it is trusted */
			auto [res2, peer2] = hop("192.0.2.70", RSPAMD_IDENTITY_HOP_NONE);

			CHECK(res2 == RSPAMD_IDENTITY_HOP_NO_CONNECTOR);
			CHECK(honoured(peer2, RSPAMD_IDENTITY_CARRIER_HEADER) == relay_bits);
			CHECK(honoured(peer2, RSPAMD_IDENTITY_CARRIER_METADATA) == 0);

			auto [res3, peer3] = hop("192.0.2.70", RSPAMD_IDENTITY_HOP_LEGACY);

			CHECK(res3 == RSPAMD_IDENTITY_HOP_NO_CONNECTOR);
			CHECK(honoured(peer3, RSPAMD_IDENTITY_CARRIER_HEADER) == RSPAMD_IDENTITY_TRUST_IDENTITY);

			auto [res4, peer4] = hop("192.0.2.70", "nosuch");

			CHECK(res4 == RSPAMD_IDENTITY_HOP_UNKNOWN);
			CHECK(honoured(peer4, RSPAMD_IDENTITY_CARRIER_HEADER) == 0);

			/*
			 * A proxy that such a hop talks to gates the headers with the cut
			 * bits, but it cannot gate the metadata. It does not pass on the
			 * name of a connector that has more bits than the hop.
			 */
			for (const auto *name: {"api", "mx", RSPAMD_IDENTITY_HOP_UNIX}) {
				CAPTURE(name);
				auto [r, p] = hop("192.0.2.70", name);

				rspamd_identity_peer_set_gated(c.cfg, &p);
				CHECK(rspamd_identity_peer_hop_name(&p) == RSPAMD_IDENTITY_HOP_NONE ""sv);
			}

			auto [res5, peer5] = hop("192.0.2.70", "plain");

			rspamd_identity_peer_set_gated(c.cfg, &peer5);
			CHECK(rspamd_identity_peer_hop_name(&peer5) == "plain"sv);
			/* A self-scan of that proxy still judges the metadata with the cut */
			auto [res6, peer6] = hop("192.0.2.70", "api");

			rspamd_identity_peer_set_gated(c.cfg, &peer6);
			CHECK(honoured(peer6, RSPAMD_IDENTITY_CARRIER_METADATA) == relay_bits);
		}

		SUBCASE("a connector that the peer can never get makes it no hop")
		{
			/* `edge` takes every request of 10.9.1.1 and has no identity bit;
			 * `admin` lists the network around it, but is never reached */
			CHECK(c.match("10.9.1.1", "admin") == "edge");

			for (const auto *tag: {static_cast<const char *>(nullptr), "admin"}) {
				for (const auto *name: {"admin", "api", RSPAMD_IDENTITY_HOP_NONE, RSPAMD_IDENTITY_HOP_UNIX}) {
					CAPTURE(name);
					auto [res, peer] = hop("10.9.1.1", name, tag);

					CHECK(res == RSPAMD_IDENTITY_HOP_IGNORED);
					CHECK((peer.flags & RSPAMD_IDENTITY_PEER_HOP) == 0);
					CHECK(name_of(peer) == "edge");
					CHECK(peer.vouched == 0);
					CHECK(honoured(peer, RSPAMD_IDENTITY_CARRIER_HEADER) == RSPAMD_IDENTITY_TRUST_IP);
					CHECK(honoured(peer, RSPAMD_IDENTITY_CARRIER_METADATA) == RSPAMD_IDENTITY_TRUST_IP);
				}
			}

			/* Another host of the network can get `admin`, with the tag */
			CHECK(hop("10.9.2.2", "mx", "admin").first == RSPAMD_IDENTITY_HOP_KNOWN);
			/* And it is a hop when the tag of its client is another one */
			CHECK(hop("10.9.2.2", "mx").first == RSPAMD_IDENTITY_HOP_KNOWN);
			CHECK(hop("10.9.2.2", "mx", "other").first == RSPAMD_IDENTITY_HOP_KNOWN);
		}

		SUBCASE("a hop with no connectors vouches for the assertions only")
		{
			/* It has gated nothing else: its mode leaves the rest open */
			auto [res, peer] = hop("192.0.2.50", RSPAMD_IDENTITY_HOP_LEGACY);

			CHECK(res == RSPAMD_IDENTITY_HOP_NO_CONNECTOR);
			CHECK(peer.connector == nullptr);
			CHECK(peer.vouched == RSPAMD_IDENTITY_TRUST_IDENTITY);
			CHECK(honours(peer, RSPAMD_IDENTITY_TRUST_IDENTITY, RSPAMD_IDENTITY_CARRIER_HEADER));

			/* Here connectors are configured, and its client has none */
			for (auto bit: {RSPAMD_IDENTITY_TRUST_USER, RSPAMD_IDENTITY_TRUST_IP,
							RSPAMD_IDENTITY_TRUST_DELIVER_TO, RSPAMD_IDENTITY_TRUST_SETTINGS}) {
				CHECK_FALSE(honours(peer, bit, RSPAMD_IDENTITY_CARRIER_HEADER));
				CHECK_FALSE(honours(peer, bit, RSPAMD_IDENTITY_CARRIER_METADATA));
			}

			CHECK_FALSE(honours(peer, RSPAMD_IDENTITY_TRUST_IDENTITY, RSPAMD_IDENTITY_CARRIER_METADATA));
		}

		SUBCASE("spaces around the name do not count")
		{
			auto [res, peer] = hop("192.0.2.50", " \tmx ");

			CHECK(res == RSPAMD_IDENTITY_HOP_KNOWN);
			CHECK(name_of(peer) == "mx");
		}

		SUBCASE("several different names: nothing is believed")
		{
			auto [res, peer] = hop("192.0.2.50", nullptr);

			CHECK(res == RSPAMD_IDENTITY_HOP_CONFLICT);
			CHECK(peer.connector == nullptr);
			CHECK(peer.vouched == 0);

			for (auto carrier: {RSPAMD_IDENTITY_CARRIER_HEADER, RSPAMD_IDENTITY_CARRIER_METADATA}) {
				for (auto bit: {RSPAMD_IDENTITY_TRUST_IDENTITY, RSPAMD_IDENTITY_TRUST_USER,
								RSPAMD_IDENTITY_TRUST_IP, RSPAMD_IDENTITY_TRUST_DELIVER_TO,
								RSPAMD_IDENTITY_TRUST_SETTINGS}) {
					CHECK_FALSE(honours(peer, bit, carrier));
				}
			}

			/* From a peer that is no hop even that means nothing */
			CHECK(hop("192.0.2.10", nullptr).first == RSPAMD_IDENTITY_HOP_IGNORED);
		}

		SUBCASE("the tag of the client cannot lead away from the hop connector")
		{
			/* `direct` is tried first for this tag and has no identity bit */
			CHECK(c.match("192.0.2.60", "direct") == "direct");

			auto [res, peer] = hop("192.0.2.60", RSPAMD_IDENTITY_HOP_NONE, "direct");

			CHECK(res == RSPAMD_IDENTITY_HOP_NO_CONNECTOR);
			CHECK(peer.connector == nullptr);
			/* The client of the proxy does not get what `direct` is trusted for */
			CHECK_FALSE(honours(peer, RSPAMD_IDENTITY_TRUST_USER, RSPAMD_IDENTITY_CARRIER_METADATA));
			CHECK_FALSE(honours(peer, RSPAMD_IDENTITY_TRUST_IP, RSPAMD_IDENTITY_CARRIER_METADATA));

			/* Without the header the tag chooses as before */
			auto plain = c.accept("192.0.2.60");

			rspamd_identity_peer_bind(&plain, "direct", 6, nullptr, 0);
			CHECK(honours(plain, RSPAMD_IDENTITY_TRUST_USER, RSPAMD_IDENTITY_CARRIER_METADATA));
		}

		SUBCASE("a connector with the identity bit can be named: its client may assert")
		{
			auto [res, peer] = hop("192.0.2.50", "api");

			CHECK(res == RSPAMD_IDENTITY_HOP_KNOWN);
			CHECK(honours(peer, RSPAMD_IDENTITY_TRUST_IDENTITY, RSPAMD_IDENTITY_CARRIER_METADATA));
		}

		SUBCASE("the header counts once")
		{
			auto [res, peer] = hop("192.0.2.50", "api");

			REQUIRE(res == RSPAMD_IDENTITY_HOP_KNOWN);
			/* `api` has the identity bit, but its client is no hop for us */
			CHECK(rspamd_identity_peer_apply_hop(c.cfg, &peer, "mx", 2) == RSPAMD_IDENTITY_HOP_IGNORED);
			CHECK(name_of(peer) == "api");
		}

		SUBCASE("a unix socket is a hop")
		{
			auto [res, peer] = hop("/tmp/rspamd-test.sock", "mx");

			CHECK(res == RSPAMD_IDENTITY_HOP_KNOWN);
			CHECK(name_of(peer) == "mx");
			CHECK(peer.hop_trust == RSPAMD_IDENTITY_TRUST_ALL);
			CHECK_FALSE(honours(peer, RSPAMD_IDENTITY_TRUST_IDENTITY, RSPAMD_IDENTITY_CARRIER_METADATA));
		}

		SUBCASE("the password of a controller request makes no hop")
		{
			constexpr auto password_bits = RSPAMD_IDENTITY_TRUST_IDENTITY | RSPAMD_IDENTITY_TRUST_USER |
										   RSPAMD_IDENTITY_TRUST_DELIVER_TO;

			/* A stranger, a host of a connector with no identity bit */
			for (const auto *addr: {"198.51.100.1", "192.0.2.10"}) {
				for (const auto *name: {"api", "nosuch", RSPAMD_IDENTITY_HOP_NONE, RSPAMD_IDENTITY_HOP_UNIX}) {
					CAPTURE(addr);
					CAPTURE(name);
					auto ctl = c.accept(addr);

					/* What rspamd_controller_task_set_identity adds */
					ctl.trust |= password_bits;
					rspamd_identity_peer_bind(&ctl, nullptr, 0, nullptr, 0);

					const auto before = rspamd_identity_peer_trust(&ctl);

					CHECK(rspamd_identity_peer_apply_hop(c.cfg, &ctl, name, strlen(name)) ==
						  RSPAMD_IDENTITY_HOP_IGNORED);
					/* The request is judged as its own: the password gives
					 * three bits, and a header does not turn them into five */
					CHECK((ctl.flags & RSPAMD_IDENTITY_PEER_HOP) == 0);
					CHECK(ctl.vouched == 0);
					CHECK(rspamd_identity_peer_trust(&ctl) == before);
					CHECK((before & RSPAMD_IDENTITY_TRUST_SETTINGS) == 0);
					CHECK(honoured(ctl, RSPAMD_IDENTITY_CARRIER_HEADER) == before);
					CHECK_FALSE(honours(ctl, RSPAMD_IDENTITY_TRUST_SETTINGS, RSPAMD_IDENTITY_CARRIER_HEADER));
				}
			}

			/* A proxy that sends the password as well stays a hop, and the
			 * bits of the password do not pass to the client behind it */
			auto ctl = c.accept("192.0.2.50");

			ctl.trust |= password_bits;
			rspamd_identity_peer_bind(&ctl, nullptr, 0, nullptr, 0);
			CHECK(rspamd_identity_peer_apply_hop(c.cfg, &ctl, "mx", 2) == RSPAMD_IDENTITY_HOP_KNOWN);
			CHECK(honoured(ctl, RSPAMD_IDENTITY_CARRIER_METADATA) ==
				  (RSPAMD_IDENTITY_TRUST_IP | RSPAMD_IDENTITY_TRUST_DELIVER_TO));
		}

		SUBCASE("unix sockets: the implicit connector counts when it can be reached")
		{
			/* Every unix connector needs a tag: a request with another tag,
			 * or with none, gets the implicit one */
			identity_config tagged{R"(identity { connectors {
				jail { clients = ["unix"]; mta_tags = ["jail"]; }
			} })"};

			REQUIRE_MESSAGE(tagged.ok(), tagged.error);

			auto peer = tagged.accept("/tmp/rspamd-test.sock");

			rspamd_identity_peer_bind(&peer, "jail", 4, nullptr, 0);
			CHECK(rspamd_identity_peer_trust(&peer) == 0);
			/* The tag of the client of a proxy must not make the proxy a plain source */
			CHECK(rspamd_identity_peer_apply_hop(tagged.cfg, &peer, "jail", 4) == RSPAMD_IDENTITY_HOP_KNOWN);

			/* A connector that takes every unix socket leaves no implicit one */
			identity_config closed{R"(identity { connectors {
				local { clients = ["unix"]; trust = ["user"]; }
			} })"};

			REQUIRE_MESSAGE(closed.ok(), closed.error);

			auto peer2 = closed.accept("/tmp/rspamd-test.sock");

			rspamd_identity_peer_bind(&peer2, nullptr, 0, nullptr, 0);
			CHECK(rspamd_identity_peer_apply_hop(closed.cfg, &peer2, "local", 5) == RSPAMD_IDENTITY_HOP_IGNORED);
		}

		SUBCASE("a task with no client has no hop")
		{
			struct rspamd_identity_peer local{};

			CHECK(rspamd_identity_peer_apply_hop(c.cfg, &local, "mx", 2) == RSPAMD_IDENTITY_HOP_IGNORED);
			CHECK(local.connector == nullptr);
		}

		SUBCASE("legacy mode: only a unix socket is a hop")
		{
			identity_config legacy{""};
			auto tcp = legacy.accept("127.0.0.1");

			rspamd_identity_peer_bind(&tcp, nullptr, 0, nullptr, 0);
			CHECK(rspamd_identity_peer_apply_hop(legacy.cfg, &tcp, "mx", 2) == RSPAMD_IDENTITY_HOP_IGNORED);

			auto local = legacy.accept("/tmp/rspamd-test.sock");

			rspamd_identity_peer_bind(&local, nullptr, 0, nullptr, 0);
			CHECK(rspamd_identity_peer_apply_hop(legacy.cfg, &local, RSPAMD_IDENTITY_HOP_LEGACY,
												 strlen(RSPAMD_IDENTITY_HOP_LEGACY)) ==
				  RSPAMD_IDENTITY_HOP_NO_CONNECTOR);
			/* A remote client of the proxy does not become a unix socket one */
			CHECK_FALSE(rspamd_identity_peer_honours(legacy.cfg, &local, RSPAMD_IDENTITY_TRUST_IDENTITY,
													 RSPAMD_IDENTITY_CARRIER_METADATA));
			/* What the proxy has let through or added as a header is believed */
			CHECK(rspamd_identity_peer_honours(legacy.cfg, &local, RSPAMD_IDENTITY_TRUST_IDENTITY,
											   RSPAMD_IDENTITY_CARRIER_HEADER));

			/* The legacy inputs stay open, as for a direct client */
			for (auto carrier: {RSPAMD_IDENTITY_CARRIER_HEADER, RSPAMD_IDENTITY_CARRIER_METADATA}) {
				for (auto bit: {RSPAMD_IDENTITY_TRUST_USER, RSPAMD_IDENTITY_TRUST_IP,
								RSPAMD_IDENTITY_TRUST_DELIVER_TO, RSPAMD_IDENTITY_TRUST_SETTINGS}) {
					CHECK(rspamd_identity_peer_honours(legacy.cfg, &local, bit, carrier));
				}
			}
		}

		SUBCASE("what a proxy writes for the rspamd behind it")
		{
			const auto written_by = [](const identity_config &conf, const char *addr,
									   const char *tag = nullptr) -> std::string {
				auto peer = conf.accept(addr);

				rspamd_identity_peer_bind(&peer, tag, tag != nullptr ? strlen(tag) : 0, nullptr, 0);
				rspamd_identity_peer_set_gated(conf.cfg, &peer);

				return rspamd_identity_peer_hop_name(&peer);
			};
			const auto written = [&](const char *addr, const char *tag = nullptr) {
				return written_by(c, addr, tag);
			};

			CHECK(written("192.0.2.10") == "mx");
			CHECK(written("192.0.2.10", "msa") == "msa");
			CHECK(written("203.0.113.1") == RSPAMD_IDENTITY_HOP_NONE);
			CHECK(written("/tmp/rspamd-test.sock") == RSPAMD_IDENTITY_HOP_UNIX);

			/* The markers are no connector names */
			/* A proxy with no connectors has gated the assertions only */
			identity_config legacy{""};

			CHECK(written_by(legacy, "203.0.113.1") == RSPAMD_IDENTITY_HOP_LEGACY);
			CHECK(written_by(legacy, "/tmp/rspamd-test.sock") == RSPAMD_IDENTITY_HOP_LEGACY);

			for (const auto *marker: {RSPAMD_IDENTITY_HOP_NONE, RSPAMD_IDENTITY_HOP_UNIX,
									  RSPAMD_IDENTITY_HOP_LEGACY}) {
				const auto text = "identity { connectors { \""s + marker +
								  "\" { clients = [\"192.0.2.1\"]; } } }";
				identity_config bad{text.c_str()};

				CHECK_FALSE(bad.ok());
			}

			/* A proxy in a chain passes on what the first one has said */
			auto [res, peer] = hop("192.0.2.50", "msa");

			rspamd_identity_peer_set_gated(c.cfg, &peer);
			CHECK(rspamd_identity_peer_hop_name(&peer) == "msa"sv);

			auto [res2, peer2] = hop("192.0.2.50", "nosuch");

			rspamd_identity_peer_set_gated(c.cfg, &peer2);
			CHECK(rspamd_identity_peer_hop_name(&peer2) == RSPAMD_IDENTITY_HOP_NONE ""sv);

			/* With connectors here, what a legacy proxy in front has left
			 * open has now met a gate */
			auto [res3, peer3] = hop("192.0.2.50", RSPAMD_IDENTITY_HOP_LEGACY);

			rspamd_identity_peer_set_gated(c.cfg, &peer3);
			CHECK(peer3.vouched == RSPAMD_IDENTITY_TRUST_ALL);
			CHECK(rspamd_identity_peer_hop_name(&peer3) == RSPAMD_IDENTITY_HOP_NONE ""sv);

			/* A peer that nothing has gated yet */
			auto ungated = c.accept("192.0.2.10");

			CHECK(rspamd_identity_peer_hop_name(&ungated) == RSPAMD_IDENTITY_HOP_LEGACY ""sv);
		}

		SUBCASE("a session copy does not keep the hop of a request")
		{
			auto [res, peer] = hop("192.0.2.50", "api");

			REQUIRE(res == RSPAMD_IDENTITY_HOP_KNOWN);

			identity_task t{c};

			rspamd_task_set_identity_peer(t.task, &peer);
			CHECK((t.task->identity_peer.flags & (RSPAMD_IDENTITY_PEER_HOP | RSPAMD_IDENTITY_PEER_GATED |
												  RSPAMD_IDENTITY_PEER_BOUND)) == 0);
			CHECK(t.task->identity_peer.vouched == 0);
		}

		SUBCASE("a request that the proxy scans itself keeps what the proxy has decided")
		{
			auto peer = c.accept("192.0.2.10");

			rspamd_identity_peer_bind(&peer, "msa", 3, nullptr, 0);

			identity_task t{c};

			rspamd_task_set_identity_gated_peer(t.task, &peer);
			/* A tag in the request does not choose again */
			t.mta_tag("nosuch");
			CHECK(t.connector() == "msa");
			CHECK(rspamd_task_identity_honours(t.task, RSPAMD_IDENTITY_TRUST_SETTINGS,
											   RSPAMD_IDENTITY_CARRIER_HEADER));
			CHECK_FALSE(rspamd_task_identity_honours(t.task, RSPAMD_IDENTITY_TRUST_SETTINGS,
													 RSPAMD_IDENTITY_CARRIER_METADATA));
			CHECK(rspamd_task_identity_honours(t.task, RSPAMD_IDENTITY_TRUST_USER,
											   RSPAMD_IDENTITY_CARRIER_METADATA));
			/* And a hop header in it is not looked at */
			CHECK(rspamd_identity_peer_apply_hop(c.cfg, &t.task->identity_peer, "api", 3) ==
				  RSPAMD_IDENTITY_HOP_IGNORED);
		}
	}

	TEST_CASE("gate: the log line about dropped inputs is rate limited")
	{
		auto held = 99u;
		/* Far from anything that another test may have left in the slots */
		const auto t0 = 4.0e9;

		CHECK(rspamd_identity_drop_log_allowed(RSPAMD_IDENTITY_TRUST_USER, t0, &held));
		CHECK_FALSE(rspamd_identity_drop_log_allowed(RSPAMD_IDENTITY_TRUST_USER, t0 + 1, &held));
		CHECK_FALSE(rspamd_identity_drop_log_allowed(RSPAMD_IDENTITY_TRUST_USER, t0 + 59, &held));
		/* Each bit has a line of its own */
		CHECK(rspamd_identity_drop_log_allowed(RSPAMD_IDENTITY_TRUST_SETTINGS, t0 + 1, &held));
		CHECK(rspamd_identity_drop_log_allowed(RSPAMD_IDENTITY_TRUST_USER, t0 + 60, &held));
		CHECK(held == 2);
		CHECK(rspamd_identity_drop_log_allowed(RSPAMD_IDENTITY_TRUST_USER, t0 + 120, &held));
		CHECK(held == 0);
		/* A clock that went back does not silence the line for ever */
		CHECK(rspamd_identity_drop_log_allowed(RSPAMD_IDENTITY_TRUST_USER, t0 - 1000, nullptr));
		/* The hop header of a peer that is no hop has a line of its own */
		CHECK(rspamd_identity_drop_log_allowed(0, t0, &held));
		CHECK_FALSE(rspamd_identity_drop_log_allowed(0, t0 + 1, &held));
		/* Not a single bit */
		CHECK_FALSE(rspamd_identity_drop_log_allowed(RSPAMD_IDENTITY_TRUST_ALL, t0, &held));
	}

	TEST_CASE("assertions: a trusted tenant, account and lane")
	{
		identity_config c{spec_connectors};

		REQUIRE_MESSAGE(c.ok(), c.error);

		const auto assert_one = [](identity_task &t, enum rspamd_identity_input input, std::string_view value) {
			return rspamd_task_assert_identity(t.task, input, value.data(), value.size());
		};

		SUBCASE("a tenant alone: resolved, asserted, authoritative")
		{
			identity_task t{c, "10.1.0.5"};

			t.rcpt("<Rcpt+tag@example.com>");
			CHECK(assert_one(t, RSPAMD_IDENTITY_INPUT_TENANT, "acme") == nullptr);

			const auto *id = t.identity();

			CHECK(id->status == RSPAMD_IDENTITY_STATUS_RESOLVED);
			CHECK(id->source == RSPAMD_IDENTITY_SOURCE_ASSERTED);
			CHECK(id->tenant == "acme"sv);
			CHECK((id->flags & RSPAMD_IDENTITY_FLAG_AUTHORITATIVE) != 0);
			CHECK((id->flags & RSPAMD_IDENTITY_FLAG_SEALED) != 0);
			/* No asserted account: the one of the lane rules */
			CHECK(t.account() == "rcpt@example.com");
			CHECK(id->lane == RSPAMD_IDENTITY_LANE_INBOUND);
			CHECK(t.connector() == "api");
		}

		SUBCASE("a tenant and an account: the account in its canonical form")
		{
			identity_task t{c, "10.1.0.5"};

			t.rcpt("<rcpt@example.com>");
			CHECK(assert_one(t, RSPAMD_IDENTITY_INPUT_TENANT, " acme ") == nullptr);
			CHECK(assert_one(t, RSPAMD_IDENTITY_INPUT_ACCOUNT, "First.Last+tag@GMail.com") == nullptr);
			CHECK(t.identity()->status == RSPAMD_IDENTITY_STATUS_RESOLVED);
			CHECK(t.identity()->tenant == "acme"sv);
			CHECK(t.account() == "firstlast@gmail.com");
		}

		SUBCASE("an account that is no mailbox is lowercased and kept whole")
		{
			identity_task t{c, "10.1.0.5"};

			CHECK(assert_one(t, RSPAMD_IDENTITY_INPUT_ACCOUNT, "BobSmith+x") == nullptr);
			CHECK(t.account() == "bobsmith+x");
			/* No tenant was asserted: nothing is resolved */
			CHECK(t.identity()->status == RSPAMD_IDENTITY_STATUS_IMPLICIT);
			CHECK(t.identity()->source == RSPAMD_IDENTITY_SOURCE_IMPLICIT);
			CHECK(t.identity()->tenant == nullptr);
			CHECK((t.identity()->flags & RSPAMD_IDENTITY_FLAG_AUTHORITATIVE) == 0);
		}

		SUBCASE("an asserted lane wins over the connector and over a login")
		{
			identity_task inbound{c, "198.51.100.7"};

			/* The connector says outbound */
			inbound.rcpt("<rcpt@example.com>");
			CHECK(assert_one(inbound, RSPAMD_IDENTITY_INPUT_LANE, "inbound") == nullptr);
			CHECK(inbound.lane() == RSPAMD_IDENTITY_LANE_INBOUND);
			CHECK(inbound.account() == "rcpt@example.com");

			identity_task outbound{c, "10.1.0.5"};

			outbound.rcpt("<rcpt@example.com>");
			CHECK(assert_one(outbound, RSPAMD_IDENTITY_INPUT_LANE, "Outbound") == nullptr);
			CHECK(outbound.lane() == RSPAMD_IDENTITY_LANE_OUTBOUND);
			/* Outbound with no login has no account */
			CHECK(outbound.identity()->account == nullptr);

			identity_task login{c, "10.1.0.5"};

			login.rcpt("<rcpt@example.com>").user("user@example.com");
			CHECK(assert_one(login, RSPAMD_IDENTITY_INPUT_LANE, "inbound") == nullptr);
			CHECK(login.lane() == RSPAMD_IDENTITY_LANE_INBOUND);
			CHECK(login.account() == "rcpt@example.com");
		}

		SUBCASE("a lane of `unknown` asserts nothing")
		{
			identity_task t{c, "10.1.0.5"};

			t.rcpt("<rcpt@example.com>").user("user@example.com");
			CHECK(assert_one(t, RSPAMD_IDENTITY_INPUT_LANE, "unknown") == nullptr);
			CHECK(t.lane() == RSPAMD_IDENTITY_LANE_OUTBOUND);
			CHECK(t.identity()->status == RSPAMD_IDENTITY_STATUS_IMPLICIT);
		}

		SUBCASE("the same value twice is one assertion")
		{
			identity_task t{c, "10.1.0.5"};

			CHECK(assert_one(t, RSPAMD_IDENTITY_INPUT_TENANT, "acme") == nullptr);
			CHECK(assert_one(t, RSPAMD_IDENTITY_INPUT_TENANT, "acme") == nullptr);
			CHECK(assert_one(t, RSPAMD_IDENTITY_INPUT_LANE, "outbound") == nullptr);
			CHECK(assert_one(t, RSPAMD_IDENTITY_INPUT_LANE, "OUTBOUND") == nullptr);
			CHECK(assert_one(t, RSPAMD_IDENTITY_INPUT_ACCOUNT, "User+a@Example.com") == nullptr);
			/* Another spelling of the same account */
			CHECK(assert_one(t, RSPAMD_IDENTITY_INPUT_ACCOUNT, "user+b@example.COM") == nullptr);
			CHECK(t.identity()->status == RSPAMD_IDENTITY_STATUS_RESOLVED);
			CHECK(t.account() == "user@example.com");
			CHECK(t.lane() == RSPAMD_IDENTITY_LANE_OUTBOUND);
		}

		SUBCASE("an empty value asserts nothing")
		{
			identity_task t{c, "10.1.0.5"};

			t.rcpt("<rcpt@example.com>");
			CHECK(assert_one(t, RSPAMD_IDENTITY_INPUT_TENANT, "") == nullptr);
			CHECK(assert_one(t, RSPAMD_IDENTITY_INPUT_ACCOUNT, "  ") == nullptr);
			CHECK(assert_one(t, RSPAMD_IDENTITY_INPUT_LANE, "\t") == nullptr);
			CHECK(rspamd_task_assert_identity(t.task, RSPAMD_IDENTITY_INPUT_TENANT, nullptr, 0) == nullptr);
			CHECK(t.identity()->status == RSPAMD_IDENTITY_STATUS_IMPLICIT);
			CHECK(t.account() == "rcpt@example.com");
		}

		SUBCASE("conflicting values make the identity ambiguous")
		{
			struct conflict {
				enum rspamd_identity_input input;
				const char *first;
				const char *second;
			};

			for (const auto &[input, first, second]: {
					 conflict{RSPAMD_IDENTITY_INPUT_TENANT, "acme", "umbrella"},
					 conflict{RSPAMD_IDENTITY_INPUT_ACCOUNT, "a@example.com", "b@example.com"},
					 conflict{RSPAMD_IDENTITY_INPUT_LANE, "inbound", "outbound"},
					 conflict{RSPAMD_IDENTITY_INPUT_LANE, "outbound", "unknown"},
				 }) {
				CAPTURE(first);
				CAPTURE(second);
				identity_task t{c, "10.1.0.5"};

				t.rcpt("<rcpt@example.com>").user("user@example.com");
				CHECK(assert_one(t, RSPAMD_IDENTITY_INPUT_TENANT, "acme") == nullptr);
				CHECK(assert_one(t, input, first) == nullptr);
				CHECK(assert_one(t, input, second) != nullptr);

				const auto *id = t.identity();

				CHECK(id->status == RSPAMD_IDENTITY_STATUS_AMBIGUOUS);
				CHECK(id->source == RSPAMD_IDENTITY_SOURCE_NONE);
				CHECK(id->tenant == nullptr);
				CHECK(id->account == nullptr);
				CHECK((id->flags & RSPAMD_IDENTITY_FLAG_AUTHORITATIVE) == 0);
				CHECK((id->flags & RSPAMD_IDENTITY_FLAG_SEALED) != 0);
				/* The lane is a fact of the transport: no asserted one is used */
				CHECK(id->lane == RSPAMD_IDENTITY_LANE_OUTBOUND);
				CHECK(t.connector() == "api");
			}
		}

		SUBCASE("a later good value does not heal a conflict")
		{
			identity_task t{c, "10.1.0.5"};

			CHECK(assert_one(t, RSPAMD_IDENTITY_INPUT_TENANT, "acme") == nullptr);
			CHECK(assert_one(t, RSPAMD_IDENTITY_INPUT_TENANT, "umbrella") != nullptr);
			CHECK(assert_one(t, RSPAMD_IDENTITY_INPUT_TENANT, "acme") == nullptr);
			CHECK(t.identity()->status == RSPAMD_IDENTITY_STATUS_AMBIGUOUS);
		}

		SUBCASE("values that are not valid make the identity ambiguous")
		{
			struct bad {
				enum rspamd_identity_input input;
				std::string_view value;
			};

			for (const auto &[input, value]: {
					 bad{RSPAMD_IDENTITY_INPUT_TENANT, "Acme"sv},
					 bad{RSPAMD_IDENTITY_INPUT_TENANT, "default"sv},
					 bad{RSPAMD_IDENTITY_INPUT_TENANT, "a b"sv},
					 bad{RSPAMD_IDENTITY_INPUT_TENANT, "acme,umbrella"sv},
					 bad{RSPAMD_IDENTITY_INPUT_TENANT, "-acme"sv},
					 bad{RSPAMD_IDENTITY_INPUT_TENANT, "a\0b"sv},
					 bad{RSPAMD_IDENTITY_INPUT_TENANT, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"sv},
					 bad{RSPAMD_IDENTITY_INPUT_LANE, "sideways"sv},
					 bad{RSPAMD_IDENTITY_INPUT_LANE, "in bound"sv},
					 bad{RSPAMD_IDENTITY_INPUT_ACCOUNT, "user\x01@example.com"sv},
					 bad{RSPAMD_IDENTITY_INPUT_ACCOUNT, "a\0b@example.com"sv},
					 bad{RSPAMD_IDENTITY_INPUT_ACCOUNT, "@example.com"sv},
				 }) {
				CAPTURE(value);
				identity_task t{c, "10.1.0.5"};

				t.rcpt("<rcpt@example.com>");
				CHECK(assert_one(t, input, value) != nullptr);
				CHECK(t.identity()->status == RSPAMD_IDENTITY_STATUS_AMBIGUOUS);
				CHECK(t.identity()->tenant == nullptr);
				CHECK(t.identity()->account == nullptr);
			}

			identity_task longer{c, "10.1.0.5"};
			const std::string too_long(600, 'a');

			CHECK(assert_one(longer, RSPAMD_IDENTITY_INPUT_ACCOUNT, too_long) != nullptr);
			CHECK(longer.identity()->status == RSPAMD_IDENTITY_STATUS_AMBIGUOUS);
		}

		SUBCASE("nothing changes an identity that is resolved")
		{
			identity_task t{c, "10.1.0.5"};

			t.rcpt("<rcpt@example.com>");
			REQUIRE(t.identity()->status == RSPAMD_IDENTITY_STATUS_IMPLICIT);
			CHECK(assert_one(t, RSPAMD_IDENTITY_INPUT_TENANT, "acme") != nullptr);
			CHECK(t.identity()->status == RSPAMD_IDENTITY_STATUS_IMPLICIT);
			CHECK(t.identity()->tenant == nullptr);
		}

		SUBCASE("a certificate subject is a credential")
		{
			identity_task t{c, "203.0.113.1"};

			t.rcpt("<rcpt@example.com>");
			rspamd_task_set_cert_subject(t.task, " CN=client.example.com ", 23);
			CHECK(t.lane() == RSPAMD_IDENTITY_LANE_OUTBOUND);
			/* A subject is no login: it gives no account on its own */
			CHECK(t.identity()->account == nullptr);

			identity_task empty{c, "203.0.113.1"};

			empty.rcpt("<rcpt@example.com>");
			rspamd_task_set_cert_subject(empty.task, "  ", 2);
			rspamd_task_set_cert_subject(empty.task, nullptr, 0);
			CHECK(empty.lane() == RSPAMD_IDENTITY_LANE_INBOUND);

			/* The lane of the connector still goes first */
			identity_task mx{c, "192.0.2.10"};

			rspamd_task_set_cert_subject(mx.task, "CN=x", 4);
			CHECK(mx.lane() == RSPAMD_IDENTITY_LANE_INBOUND);
		}
	}

	TEST_CASE("assertions: what a hop has gated is believed")
	{
		identity_config c{R"(identity { connectors {
			mx    { clients = ["192.0.2.10"]; lane = "inbound"; trust = ["ip"]; }
			proxy { clients = ["192.0.2.50"]; trust = ["identity", "deliver_to"]; }
			relay { clients = ["192.0.2.70"]; trust = ["identity"]; }
		} })"};

		REQUIRE_MESSAGE(c.ok(), c.error);

		const auto through = [&](const char *hop_addr) {
			auto peer = c.accept(hop_addr);

			rspamd_identity_peer_bind(&peer, nullptr, 0, nullptr, 0);
			REQUIRE(rspamd_identity_peer_apply_hop(c.cfg, &peer, "mx", 2) == RSPAMD_IDENTITY_HOP_KNOWN);

			return peer;
		};

		SUBCASE("a hop that is trusted for the input")
		{
			identity_task t{c};

			t.task->identity_peer = through("192.0.2.50");
			/*
			 * `mx` is not trusted for Deliver-To here, but the header has
			 * passed the gate of the hop, which is the one that decides for
			 * headers
			 */
			t.rcpt("<rcpt@example.com>").deliver_to("mailbox@example.org");
			CHECK(t.connector() == "mx");
			CHECK(t.lane() == RSPAMD_IDENTITY_LANE_INBOUND);
			CHECK(t.account() == "mailbox@example.org");
		}

		SUBCASE("a hop that is not: it vouches for nothing of that kind")
		{
			identity_task t{c};

			t.task->identity_peer = through("192.0.2.70");
			t.rcpt("<rcpt@example.com>").deliver_to("mailbox@example.org");
			CHECK(t.connector() == "mx");
			CHECK(t.account() == "rcpt@example.com");
		}
	}

	TEST_CASE("assertions: the resolver is told and decides")
	{
		resolver_fixture f{R"(return function(task, ctx, done)
			seen = ctx
			calls = calls + 1
			if ctx.asserted and ctx.asserted.tenant then
				return { status = 'resolved', tenant = ctx.asserted.tenant, source = 'asserted',
				         flags = { 'authoritative' }, account = ctx.account }
			end
			return { status = 'implicit', account = ctx.account }
		end)",
						   R"(identity { connectors {
			api { clients = ["10.1.0.0/28"]; trust = ["identity", "user"]; }
		} })"};

		SUBCASE("a tenant, an account and a lane")
		{
			f.new_task("10.1.0.5");
			CHECK(rspamd_task_assert_identity(f.task, RSPAMD_IDENTITY_INPUT_TENANT, "acme", 4) == nullptr);
			CHECK(rspamd_task_assert_identity(f.task, RSPAMD_IDENTITY_INPUT_ACCOUNT, "Bob+x@Example.com", 17) == nullptr);
			CHECK(rspamd_task_assert_identity(f.task, RSPAMD_IDENTITY_INPUT_LANE, "outbound", 8) == nullptr);
			rspamd_task_set_cert_subject(f.task, "CN=bob", 6);
			f.process();

			CHECK(f.eval("seen.asserted.tenant") == "acme");
			CHECK(f.eval("seen.asserted.account") == "bob@example.com");
			CHECK(f.eval("seen.asserted.lane") == "outbound");
			CHECK(f.eval("seen.lane") == "outbound");
			/* What the core would decide alone */
			CHECK(f.eval("seen.account") == "bob@example.com");
			CHECK(f.eval("seen.cert_subject") == "CN=bob");
			CHECK(f.eval("seen.trust.identity") == "true");

			const auto *id = rspamd_task_get_identity(f.task);

			CHECK(id->status == RSPAMD_IDENTITY_STATUS_RESOLVED);
			CHECK(f.str(id->tenant) == "acme");
			CHECK(f.str(id->account) == "bob@example.com");
			CHECK(id->source == RSPAMD_IDENTITY_SOURCE_ASSERTED);
		}

		SUBCASE("nothing asserted")
		{
			f.new_task("10.1.0.5");
			f.process();
			CHECK(f.eval("seen.asserted") == "nil");
			CHECK(f.eval("seen.cert_subject") == "nil");
		}

		SUBCASE("a conflict is sealed by the core, the resolver is not asked")
		{
			f.new_task("10.1.0.5");
			CHECK(rspamd_task_assert_identity(f.task, RSPAMD_IDENTITY_INPUT_TENANT, "acme", 4) == nullptr);
			CHECK(rspamd_task_assert_identity(f.task, RSPAMD_IDENTITY_INPUT_TENANT, "umbrella", 8) != nullptr);
			f.process();

			CHECK(f.eval("calls") == "0");
			CHECK(f.sealed());
			CHECK(f.processed());

			const auto *id = rspamd_task_get_identity(f.task);

			CHECK(id->status == RSPAMD_IDENTITY_STATUS_AMBIGUOUS);
			CHECK(id->tenant == nullptr);
		}
	}

	TEST_CASE("reply: who is told the identity of a scan")
	{
		resolver_fixture f{nullptr, R"(identity { connectors {
			api { clients = ["10.1.0.0/28"]; trust = ["identity", "user"]; }
			mx { clients = ["192.0.2.10"]; lane = "inbound"; trust = ["ip", "deliver_to", "user"]; }
			proxy { clients = ["192.0.2.20"]; trust = ["identity", "user"]; }
			deaf { clients = ["192.0.2.30"]; trust = ["user"]; }
			told { clients = ["unix"]; mta_tags = ["told"]; trust = ["identity"]; }
		} })"};

		/* The block as compact JSON, "" when there is none */
		const auto block = [&]() -> std::string {
			auto *obj = rspamd_task_identity_reply(f.task);

			if (obj == nullptr) {
				return "";
			}

			auto *emitted = ucl_object_emit(obj, UCL_EMIT_JSON_COMPACT);
			std::string res{reinterpret_cast<const char *>(emitted)};

			free(emitted);
			ucl_object_unref(obj);

			return res;
		};

		SUBCASE("a connector with the bit")
		{
			f.new_task("10.1.0.5");
			/* Nothing is resolved yet: there is nothing to tell */
			CHECK(block() == "");
			f.process();
			CHECK(block() == R"({"lane":"inbound","status":"implicit","source":"implicit"})");
		}

		SUBCASE("the tenant and the account when they are set")
		{
			f.new_task("10.1.0.5");
			CHECK(rspamd_task_assert_identity(f.task, RSPAMD_IDENTITY_INPUT_TENANT, "acme", 4) == nullptr);
			CHECK(rspamd_task_assert_identity(f.task, RSPAMD_IDENTITY_INPUT_ACCOUNT, "Bob+x@Example.com", 17) == nullptr);
			CHECK(rspamd_task_assert_identity(f.task, RSPAMD_IDENTITY_INPUT_LANE, "outbound", 8) == nullptr);
			f.process();
			CHECK(block() == R"({"tenant":"acme","account":"bob@example.com","lane":"outbound",)"
							 R"("status":"resolved","source":"asserted"})");
		}

		SUBCASE("everybody else is told nothing")
		{
			/* A connector without the bit */
			f.new_task("192.0.2.10");
			f.process();
			CHECK(block() == "");

			/* No connector */
			f.new_task("203.0.113.1");
			f.process();
			CHECK(block() == "");

			/* No network client */
			f.new_task();
			f.process();
			CHECK(f.sealed());
			CHECK(block() == "");
		}

		SUBCASE("what a password gives does not count")
		{
			auto peer = f.conf.accept("192.0.2.10");

			f.new_task();
			peer.trust |= RSPAMD_IDENTITY_TRUST_IDENTITY | RSPAMD_IDENTITY_TRUST_USER;
			rspamd_task_set_identity_peer(f.task, &peer);
			f.process();
			CHECK(rspamd_task_identity_trusts(f.task, RSPAMD_IDENTITY_TRUST_IDENTITY));
			CHECK(block() == "");
		}

		SUBCASE("unix sockets")
		{
			auto peer = f.conf.accept("/tmp/rspamd-test.sock");

			/* The implicit connector has every bit and is told nothing */
			f.new_task();
			rspamd_task_set_identity_peer(f.task, &peer);
			f.process();
			CHECK(f.str(rspamd_task_get_identity(f.task)->connector) == "unix");
			CHECK(rspamd_task_identity_trusts(f.task, RSPAMD_IDENTITY_TRUST_IDENTITY));
			CHECK(block() == "");

			/* A configured connector for unix sockets is */
			f.new_task();
			rspamd_task_set_identity_peer(f.task, &peer);
			rspamd_identity_peer_bind(&f.task->identity_peer, "told", 4, nullptr, 0);
			f.process();
			CHECK(f.str(rspamd_task_get_identity(f.task)->connector) == "told");
			CHECK(block() != "");
		}

		SUBCASE("through a hop the connector of its client decides")
		{
			const auto via = [&](const char *hop_addr, const char *name) {
				f.new_task(hop_addr);
				rspamd_identity_peer_bind(&f.task->identity_peer, nullptr, 0, nullptr, 0);
				rspamd_identity_peer_apply_hop(f.conf.cfg, &f.task->identity_peer,
											   name, strlen(name));
				f.process();

				return block();
			};

			CHECK(via("192.0.2.20", "api") != "");
			CHECK(via("192.0.2.20", "mx") == "");
			CHECK(via("192.0.2.20", "deaf") == "");
			CHECK(via("192.0.2.20", RSPAMD_IDENTITY_HOP_NONE) == "");
			CHECK(via("192.0.2.20", RSPAMD_IDENTITY_HOP_LEGACY) == "");
			CHECK(via("192.0.2.20", RSPAMD_IDENTITY_HOP_UNIX) == "");
			CHECK(via("192.0.2.20", "nobody") == "");
			/* A peer that is no hop is judged as itself */
			CHECK(via("192.0.2.30", "api") == "");
			CHECK(via("203.0.113.1", "api") == "");
		}

		SUBCASE("a made-up client")
		{
			f.new_task("192.0.2.10");
			REQUIRE(rspamd_task_simulate_identity_peer(f.task, "api", 3));
			f.process();
			CHECK(f.str(rspamd_task_get_identity(f.task)->connector) == "api");
			CHECK(block() == "");
		}
	}

	TEST_CASE("reply: an installation with no connectors")
	{
		resolver_fixture f{nullptr, "options { }"};

		for (const auto *addr: {"127.0.0.1", "203.0.113.1", "/tmp/rspamd-test.sock"}) {
			CAPTURE(addr);

			auto peer = f.conf.accept(addr);

			f.new_task();
			/* Even with what the enable password gives */
			peer.trust |= RSPAMD_IDENTITY_TRUST_IDENTITY;
			rspamd_task_set_identity_peer(f.task, &peer);
			f.process();
			CHECK(f.sealed());
			CHECK(rspamd_task_identity_reply(f.task) == nullptr);
		}
	}

	TEST_CASE("simulated peers")
	{
		resolver_fixture f{R"(return function(task, ctx, done)
			seen = ctx
			return { status = 'implicit', account = ctx.account }
		end)",
						   R"(identity { connectors {
			mx { clients = ["192.0.2.10"]; lane = "inbound"; trust = ["deliver_to"]; }
			msa { clients = ["192.0.2.10"]; mta_tags = ["msa"]; lane = "outbound"; trust = ["user"]; }
			api { clients = ["10.1.0.0/28"]; trust = ["identity", "user"]; }
		} })"};

		const auto trusts = [&](enum rspamd_identity_trust bit) {
			return rspamd_task_identity_honours(f.task, bit, RSPAMD_IDENTITY_CARRIER_HEADER) != FALSE;
		};

		SUBCASE("a name that is no connector")
		{
			/* The caller itself is trusted for everything */
			f.new_task();
			CHECK_FALSE(rspamd_task_simulate_identity_peer(f.task, "nobody", 6));
			CHECK(f.task->identity_peer.flags == 0);
			/* The implicit connector has this name, and it is no configured one */
			CHECK_FALSE(rspamd_task_simulate_identity_peer(f.task, "unix", 4));
		}

		SUBCASE("a client of no connector")
		{
			auto peer = f.conf.accept("10.1.0.5");

			f.new_task();
			/* Neither the connector of the caller nor its password is left */
			peer.trust |= RSPAMD_IDENTITY_TRUST_IDENTITY | RSPAMD_IDENTITY_TRUST_USER;
			rspamd_task_set_identity_peer(f.task, &peer);
			REQUIRE(rspamd_task_simulate_identity_peer(f.task, nullptr, 0));

			for (auto bit: {RSPAMD_IDENTITY_TRUST_IDENTITY, RSPAMD_IDENTITY_TRUST_USER,
							RSPAMD_IDENTITY_TRUST_IP, RSPAMD_IDENTITY_TRUST_DELIVER_TO,
							RSPAMD_IDENTITY_TRUST_SETTINGS}) {
				CHECK_FALSE(trusts(bit));
			}

			f.task->auth_user = rspamd_mempool_strdup(f.task->task_pool, "bob@example.com");
			f.process();
			CHECK(rspamd_task_get_identity(f.task)->connector == nullptr);
			CHECK(rspamd_task_get_identity(f.task)->lane == RSPAMD_IDENTITY_LANE_INBOUND);
			CHECK(f.eval("seen.login") == "nil");
			CHECK(f.eval("seen.explain") == "true");

			/* An empty name is the same */
			f.new_task();
			REQUIRE(rspamd_task_simulate_identity_peer(f.task, "", 0));
			CHECK_FALSE(trusts(RSPAMD_IDENTITY_TRUST_USER));
		}

		SUBCASE("a client of a connector")
		{
			f.new_task();
			REQUIRE(rspamd_task_simulate_identity_peer(f.task, "msa", 3));
			CHECK(trusts(RSPAMD_IDENTITY_TRUST_USER));
			CHECK_FALSE(trusts(RSPAMD_IDENTITY_TRUST_DELIVER_TO));
			CHECK_FALSE(trusts(RSPAMD_IDENTITY_TRUST_IDENTITY));
			f.task->auth_user = rspamd_mempool_strdup(f.task->task_pool, "Bob+x@Example.com");
			f.task->deliver_to = rspamd_mempool_strdup(f.task->task_pool, "rcpt@example.com");
			f.process();

			const auto *id = rspamd_task_get_identity(f.task);

			CHECK(f.str(id->connector) == "msa");
			CHECK(id->lane == RSPAMD_IDENTITY_LANE_OUTBOUND);
			CHECK(f.str(id->account) == "bob@example.com");
			CHECK(f.eval("seen.login") == "Bob+x@Example.com");
			CHECK(f.eval("seen.deliver_to") == "nil");
			CHECK(f.eval("seen.connector.name") == "msa");
			CHECK(f.eval("seen.explain") == "true");
		}

		SUBCASE("an assertion needs the bit of the made-up client")
		{
			f.new_task();
			REQUIRE(rspamd_task_simulate_identity_peer(f.task, "api", 3));
			CHECK(trusts(RSPAMD_IDENTITY_TRUST_IDENTITY));

			f.new_task();
			REQUIRE(rspamd_task_simulate_identity_peer(f.task, "mx", 2));
			CHECK_FALSE(trusts(RSPAMD_IDENTITY_TRUST_IDENTITY));
		}

		SUBCASE("a unix socket that no connector takes")
		{
			f.new_task();
			REQUIRE(rspamd_task_simulate_identity_peer(f.task, RSPAMD_IDENTITY_HOP_UNIX,
													   strlen(RSPAMD_IDENTITY_HOP_UNIX)));
			CHECK(trusts(RSPAMD_IDENTITY_TRUST_IDENTITY));
			CHECK(trusts(RSPAMD_IDENTITY_TRUST_SETTINGS));
			f.process();
			CHECK(f.str(rspamd_task_get_identity(f.task)->connector) == "unix");
		}

		SUBCASE("not after the identity is resolved")
		{
			f.new_task("192.0.2.10");
			f.process();
			CHECK_FALSE(rspamd_task_simulate_identity_peer(f.task, "api", 3));
			CHECK(f.str(rspamd_task_get_identity(f.task)->connector) == "mx");
		}

		SUBCASE("a real request is not told to explain")
		{
			f.new_task("192.0.2.10");
			f.process();
			CHECK(f.eval("seen.explain") == "nil");
		}
	}

	TEST_CASE("simulated peers: no connectors configured")
	{
		resolver_fixture f{nullptr, "options { }"};

		f.new_task();
		REQUIRE(rspamd_task_simulate_identity_peer(f.task, nullptr, 0));
		/* The legacy inputs are open to everyone, an assertion never is */
		CHECK(rspamd_task_identity_honours(f.task, RSPAMD_IDENTITY_TRUST_USER,
										   RSPAMD_IDENTITY_CARRIER_HEADER));
		CHECK_FALSE(rspamd_task_identity_honours(f.task, RSPAMD_IDENTITY_TRUST_IDENTITY,
												 RSPAMD_IDENTITY_CARRIER_HEADER));
		f.task->auth_user = rspamd_mempool_strdup(f.task->task_pool, "bob@example.com");
		f.process();
		CHECK(rspamd_task_get_identity(f.task)->lane == RSPAMD_IDENTITY_LANE_OUTBOUND);
		CHECK(f.str(rspamd_task_get_identity(f.task)->account) == "bob@example.com");
	}

	TEST_CASE("names of lanes and trust bits")
	{
		auto lane = RSPAMD_IDENTITY_LANE_UNKNOWN;

		CHECK(rspamd_identity_lane_from_string("inbound", 7, &lane));
		CHECK(lane == RSPAMD_IDENTITY_LANE_INBOUND);
		CHECK(rspamd_identity_lane_from_string("outbound", 8, &lane));
		CHECK(lane == RSPAMD_IDENTITY_LANE_OUTBOUND);
		CHECK(rspamd_identity_lane_from_string("unknown", 7, &lane));
		CHECK(lane == RSPAMD_IDENTITY_LANE_UNKNOWN);
		CHECK_FALSE(rspamd_identity_lane_from_string("inbound", 6, &lane));
		CHECK_FALSE(rspamd_identity_lane_from_string("INBOUND", 7, &lane));
		CHECK(rspamd_identity_lane_to_string(RSPAMD_IDENTITY_LANE_INBOUND) == "inbound"sv);
		CHECK(rspamd_identity_lane_to_string(RSPAMD_IDENTITY_LANE_OUTBOUND) == "outbound"sv);
		CHECK(rspamd_identity_lane_to_string(RSPAMD_IDENTITY_LANE_UNKNOWN) == "unknown"sv);
		CHECK(rspamd_identity_lane_to_string(static_cast<enum rspamd_identity_lane>(42)) == "unknown"sv);

		for (const auto *name: {"identity", "user", "ip", "deliver_to", "settings"}) {
			auto bit = RSPAMD_IDENTITY_TRUST_IDENTITY;

			CAPTURE(name);
			REQUIRE(rspamd_identity_trust_from_string(name, strlen(name), &bit));
			CHECK(rspamd_identity_trust_to_string(bit) == std::string_view{name});
		}

		auto bit = RSPAMD_IDENTITY_TRUST_IDENTITY;
		CHECK_FALSE(rspamd_identity_trust_from_string("tenant", 6, &bit));
		CHECK(rspamd_identity_trust_to_string(RSPAMD_IDENTITY_TRUST_ALL) == nullptr);
	}
}

#endif /* RSPAMD_CXX_UNIT_SCAN_IDENTITY_HXX */
