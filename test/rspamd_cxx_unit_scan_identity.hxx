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

#include "libserver/cfg_file.h"
#include "libserver/scan_identity.h"
#include "libserver/mailbox_canon.h"
#include "libserver/task.h"
#include "libserver/async_session.h"
#include "libmime/email_addr.h"
#include "libutil/addr.h"
#include "libserver/maps/map.h"
#include "lua/lua_common.h"
#include "contrib/libev/ev.h"
#include <ucl.h>

#include <cstring>
#include <string>
#include <string_view>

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
  directory { backend = "map"; domains = "/nonexistent"; }
}
)"};

			REQUIRE_MESSAGE(c.ok(), c.error);
			CHECK(rspamd_identity_has_directory(c.cfg));

			const auto *dir = rspamd_identity_get_directory(c.cfg);
			REQUIRE(dir != nullptr);
			const auto *backend = ucl_object_lookup(dir, "backend");
			REQUIRE(backend != nullptr);
			CHECK(ucl_object_tostring(backend) == "map"sv);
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
			identity_config c{R"(identity { directory { backend = "redis"; } })"};

			CHECK_FALSE(c.ok());
			CHECK_MESSAGE(c.error_has("a directory is configured but no connector is"), c.error);
		}

		SUBCASE("refused for a bare source too")
		{
			identity_config c{R"(identity { directory = "/etc/rspamd/tenants.map"; })"};

			CHECK_FALSE(c.ok());
			CHECK_MESSAGE(c.error_has("a directory is configured but no connector is"), c.error);
		}

		SUBCASE("accepted with one")
		{
			identity_config c{R"(identity {
				directory { backend = "redis"; }
				connectors { mx { clients = ["192.0.2.1"]; } } })"};

			REQUIRE_MESSAGE(c.ok(), c.error);
			CHECK(rspamd_identity_has_directory(c.cfg));
			CHECK(rspamd_identity_has_connectors(c.cfg));
		}

		SUBCASE("the connector may come in another section")
		{
			identity_config c{R"(
identity { directory { backend = "redis"; } }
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
			const auto started = ev_time();

			/* Nothing but the timer of the core is in the loop */
			ev_run(f.loop, 0);

			const auto waited = ev_time() - started;
			CHECK(waited >= 0.02);
			CHECK(waited < 5.0);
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

		SUBCASE("the task is gone before the answer")
		{
			/* The client has hung up: the session is destroyed with the event in it */
			f.destroy_task();
			REQUIRE(f.task == nullptr);

			f.run("done_result = { saved_done({ status = 'resolved', tenant = 'acme' }) }");
			CHECK(f.eval("done_result[1]") == "false");
			CHECK(f.eval("done_result[2]") == "the task is gone");

			/* No timer was left behind to fire into the freed task */
			const auto started = ev_time();
			ev_run(f.loop, 0);
			CHECK(ev_time() - started < 0.02);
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
			const auto started = ev_time();
			ev_run(f.loop, 0);
			CHECK(ev_time() - started < 0.02);

			rspamd_mempool_delete(pool);
			f.run("done_result = { saved_done({ status = 'unresolved' }) }");
			CHECK(f.eval("done_result[2]") == "the task is gone");
		}

		SUBCASE("done() is dropped and collected")
		{
			f.run("saved_done = nil; collectgarbage(); collectgarbage()");

			/* The task still times out on its own */
			ev_run(f.loop, 0);
			CHECK(f.processed());
			CHECK(id->status == RSPAMD_IDENTITY_STATUS_ERROR);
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

		f.new_task();
		f.process();
		CHECK(f.pending() == 2);

		/* The first thing to happen is the timeout of the core */
		ev_run(f.loop, EVRUN_ONCE);
		CHECK(f.sealed());
		CHECK(rspamd_task_get_identity(f.task)->status == RSPAMD_IDENTITY_STATUS_ERROR);
		/* The event of the lookup is not ours to cancel: the stage is left
		 * when that lookup gives up on its own */
		CHECK(f.pending() == 1);
		CHECK_FALSE(f.processed());

		ev_run(f.loop, 0);
		CHECK(f.processed());
		CHECK(f.pending() == 0);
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
