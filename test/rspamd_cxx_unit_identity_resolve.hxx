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
 * Unit tests for what the core and the resolver of the directory
 * (lua_identity.resolve) decide together: the tenant of a connector, the
 * registration of the resolver, the implicit identity as both of them make
 * it, and learning with an identity that is an error.
 *
 * lualib comes from the installed tree (LUALIBDIR overrides it), as for the
 * other tests that run Lua library code.
 */

#ifndef RSPAMD_CXX_UNIT_IDENTITY_RESOLVE_HXX
#define RSPAMD_CXX_UNIT_IDENTITY_RESOLVE_HXX

#define DOCTEST_CONFIG_IMPLEMENTATION_IN_DLL
#include "doctest/doctest.h"

#include "rspamd_cxx_unit_scan_identity.hxx"
#include "libstat/stat_api.h"

#include <functional>
#include <string>
#include <vector>

namespace rspamd_scan_identity_test {

/* Makes the Lua state of a configuration able to load lualib */
inline void lua_library(identity_config &c)
{
	auto *L = RSPAMD_LUA_CFG_STATE(c.cfg);

	REQUIRE(L != nullptr);
	rspamd_lua_set_path(L, nullptr, nullptr);
	rspamd_lua_set_globals(c.cfg, L);
}

/* What rspamd_config_post_load does for the identity */
inline bool lua_post_load(identity_config &c, std::string &error)
{
	lua_library(c);

	GError *err = nullptr;
	const auto ok = rspamd_identity_config_post_load(c.cfg, &err);

	if (err != nullptr) {
		error = err->message;
		g_error_free(err);
	}

	return ok != FALSE;
}

/* Every field of an identity, as one line */
inline std::string describe(const struct rspamd_scan_identity *id)
{
	std::string res;

	res += "status="s + rspamd_identity_status_to_string(id->status);
	res += " lane="s + rspamd_identity_lane_to_string(id->lane);
	res += " source="s + rspamd_identity_source_to_string(id->source);
	res += " tenant="s + (id->tenant != nullptr ? id->tenant : "(null)");
	res += " account="s + (id->account != nullptr ? id->account : "(null)");
	res += " connector="s + (id->connector != nullptr ? id->connector : "(null)");
	res += " flags=" + std::to_string(id->flags);
	res += " n_tenants=" + std::to_string(id->n_tenants);
	res += " n_unowned=" + std::to_string(id->n_unowned);

	return res;
}

inline void set_ip(struct rspamd_task *task, const char *ip)
{
	if (task->from_addr != nullptr) {
		rspamd_inet_address_free(task->from_addr);
		task->from_addr = nullptr;
	}

	REQUIRE(rspamd_parse_inet_address(&task->from_addr, ip, strlen(ip),
									  RSPAMD_INET_ADDRESS_PARSE_DEFAULT));
}

/* The tenant as a string: a check of it must fail, not crash, when there is none */
inline std::string tenant_of(const struct rspamd_scan_identity *id)
{
	return id->tenant != nullptr ? id->tenant : "(null)";
}

inline const char *assert_identity(struct rspamd_task *task, enum rspamd_identity_input input,
								   std::string_view value)
{
	return rspamd_task_assert_identity(task, input, value.data(), value.size());
}

}// namespace rspamd_scan_identity_test

TEST_SUITE("scan_identity")
{
	using namespace rspamd_scan_identity_test;

	TEST_CASE("connector tenant: the core applies it when it is alone")
	{
		identity_config c{R"(identity { connectors {
			acme  { clients = ["198.51.100.7"]; lane = "outbound"; tenant = "acme"; trust = ["user"]; }
			named { clients = ["198.51.100.8"]; tenant = "acme"; trust = ["identity", "deliver_to"]; }
			api   { clients = ["10.1.0.0/28"]; trust = ["identity"]; }
		} })"};

		REQUIRE_MESSAGE(c.ok(), c.error);

		SUBCASE("resolved, by the connector, authoritative")
		{
			identity_task t{c, "198.51.100.7"};

			t.rcpt("<rcpt@example.net>").user("Bob+x@Example.com");

			const auto *id = t.identity();

			CHECK(id->status == RSPAMD_IDENTITY_STATUS_RESOLVED);
			CHECK(id->source == RSPAMD_IDENTITY_SOURCE_CONNECTOR);
			CHECK(tenant_of(id) == "acme");
			CHECK(id->flags == (RSPAMD_IDENTITY_FLAG_AUTHORITATIVE | RSPAMD_IDENTITY_FLAG_SEALED));
			CHECK(id->lane == RSPAMD_IDENTITY_LANE_OUTBOUND);
			CHECK(t.account() == "bob@example.com");
			CHECK(t.connector() == "acme");
		}

		SUBCASE("an assertion of the same tenant changes nothing")
		{
			identity_task t{c, "198.51.100.8"};

			t.deliver_to("Rcpt@Example.com");
			CHECK(assert_identity(t.task, RSPAMD_IDENTITY_INPUT_TENANT, "acme") == nullptr);

			const auto *id = t.identity();

			CHECK(id->status == RSPAMD_IDENTITY_STATUS_RESOLVED);
			CHECK(id->source == RSPAMD_IDENTITY_SOURCE_CONNECTOR);
			CHECK(tenant_of(id) == "acme");
			CHECK(t.account() == "rcpt@example.com");
		}

		SUBCASE("an assertion of another tenant: ambiguous")
		{
			identity_task t{c, "198.51.100.8"};

			t.deliver_to("Rcpt@Example.com");
			CHECK(assert_identity(t.task, RSPAMD_IDENTITY_INPUT_TENANT, "umbrella") == nullptr);

			const auto *id = t.identity();

			CHECK(id->status == RSPAMD_IDENTITY_STATUS_AMBIGUOUS);
			CHECK(id->source == RSPAMD_IDENTITY_SOURCE_NONE);
			CHECK(id->tenant == nullptr);
			CHECK(id->account == nullptr);
			CHECK(id->flags == RSPAMD_IDENTITY_FLAG_SEALED);
			CHECK(t.connector() == "named");
		}

		SUBCASE("a connector with no tenant: the assertion, as before")
		{
			identity_task t{c, "10.1.0.5"};

			CHECK(assert_identity(t.task, RSPAMD_IDENTITY_INPUT_TENANT, "umbrella") == nullptr);
			CHECK(t.identity()->source == RSPAMD_IDENTITY_SOURCE_ASSERTED);
			CHECK(tenant_of(t.identity()) == "umbrella");
		}
	}

	TEST_CASE("connector tenant: a conflict is decided before the resolver")
	{
		resolver_fixture f{R"(return function(task, ctx, done)
			calls = calls + 1
			return { status = 'resolved', tenant = 'from-resolver' }
		end)",
						   R"(identity { connectors {
			named { clients = ["198.51.100.8"]; tenant = "acme"; trust = ["identity"]; }
		} })"};

		f.new_task("198.51.100.8");
		CHECK(assert_identity(f.task, RSPAMD_IDENTITY_INPUT_TENANT, "umbrella") == nullptr);
		f.process();
		CHECK(f.eval("calls") == "0");
		CHECK(rspamd_task_get_identity(f.task)->status == RSPAMD_IDENTITY_STATUS_AMBIGUOUS);

		/* With no conflict the resolver decides, the tenant of the connector included */
		f.new_task("198.51.100.8");
		f.process();
		CHECK(f.eval("calls") == "1");
		CHECK(f.str(rspamd_task_get_identity(f.task)->tenant) == "from-resolver");
	}

	TEST_CASE("resolver: the address of the client, the options")
	{
		resolver_fixture f{R"(return function(task, ctx, done)
			seen = ctx
			return { status = 'unresolved' }
		end)",
						   R"(identity {
			max_rcpts = 7;
			verify_tenant = true;
			connectors {
				msa  { clients = ["192.0.2.10"]; lane = "outbound"; trust = ["ip"]; }
				deaf { clients = ["192.0.2.20"]; lane = "outbound"; trust = ["user"]; }
			}
		})"};

		SUBCASE("an address that a trusted source has told")
		{
			f.new_task("192.0.2.10");
			set_ip(f.task, "203.0.113.5");
			f.process();
			CHECK(f.eval("seen.ip") == "203.0.113.5");
			CHECK(f.eval("seen.max_rcpts") == "7");
			CHECK(f.eval("seen.verify_tenant") == "true");
		}

		SUBCASE("a source that is not trusted for it")
		{
			f.new_task("192.0.2.20");
			set_ip(f.task, "203.0.113.5");
			f.process();
			CHECK(f.eval("seen.ip") == "nil");
		}

		SUBCASE("an address that the request has not carried")
		{
			/* What the parser of the message leaves when it takes the address
			 * from a Received header */
			f.new_task("192.0.2.10");
			set_ip(f.task, "203.0.113.5");
			f.task->flags |= RSPAMD_TASK_FLAG_NO_IP;
			f.process();
			CHECK(f.eval("seen.ip") == "nil");
		}

		SUBCASE("no address")
		{
			f.new_task("192.0.2.10");
			f.process();
			CHECK(f.eval("seen.ip") == "nil");
		}
	}

	TEST_CASE("resolver: done() before it returns counts for a task that cannot wait")
	{
		resolver_fixture f{R"(return function(task, ctx, done)
			done_result = { done({ status = 'resolved', tenant = 'acme', account = ctx.account }) }
		end)"};

		f.new_plain_task();
		f.task->deliver_to = rspamd_mempool_strdup(f.task->task_pool, "Rcpt@Example.com");

		const auto *id = rspamd_task_get_identity(f.task);

		CHECK(f.eval("seen == nil and done_result[1]") == "true");
		CHECK(id->status == RSPAMD_IDENTITY_STATUS_RESOLVED);
		CHECK(f.str(id->tenant) == "acme");
		CHECK(f.str(id->account) == "rcpt@example.com");
	}

	TEST_CASE("identity: an account that cannot be a key is no account")
	{
		identity_config c{"options { }"};

		SUBCASE("control characters")
		{
			identity_task t{c};

			t.deliver_to("bad\tbox@example.com");
			CHECK(t.identity()->account == nullptr);
			CHECK(t.identity()->status == RSPAMD_IDENTITY_STATUS_IMPLICIT);
		}

		SUBCASE("too long")
		{
			identity_task t{c};
			const auto login = std::string(600, 'a') + "@example.com";

			t.user(login.c_str());
			CHECK(t.lane() == RSPAMD_IDENTITY_LANE_OUTBOUND);
			CHECK(t.identity()->account == nullptr);
		}

		SUBCASE("as long as it may be")
		{
			identity_task t{c};
			const auto login = std::string(500, 'a') + "@example.com";

			t.user(login.c_str());
			CHECK(t.account() == login);
		}
	}

	TEST_CASE("directory: its resolver is set when the configuration is loaded")
	{
		constexpr auto with_directory = R"(identity {
			connectors { mx { clients = ["192.0.2.1"]; lane = "inbound"; } }
			directory { backends = [ { type = "map"; domains = ["example.com acme", "other.example other"]; } ]; }
		})";

		SUBCASE("no directory: no resolver, and nothing of Lua is loaded")
		{
			identity_config c{R"(identity { connectors { mx { clients = ["192.0.2.1"]; } } })"};
			std::string error;

			REQUIRE_MESSAGE(c.ok(), c.error);
			REQUIRE_MESSAGE(lua_post_load(c, error), error);
			CHECK_FALSE(rspamd_identity_has_resolver(c.cfg));

			auto *L = RSPAMD_LUA_CFG_STATE(c.cfg);

			REQUIRE(luaL_dostring(L, "return package.loaded['lua_identity'] == nil") == 0);
			CHECK(lua_toboolean(L, -1));
			lua_settop(L, 0);
		}

		SUBCASE("a directory: lua_identity.resolve, and it resolves")
		{
			identity_config c{with_directory};
			std::string error;

			REQUIRE_MESSAGE(c.ok(), c.error);
			CHECK_FALSE(rspamd_identity_has_resolver(c.cfg));
			REQUIRE_MESSAGE(lua_post_load(c, error), error);
			CHECK(rspamd_identity_has_resolver(c.cfg));

			/* A task that cannot wait: the map answers at once */
			{
				identity_task t{c, "192.0.2.1"};

				t.rcpt("<Some.Body+tag@Example.com>");

				const auto *id = t.identity();

				CHECK(describe(id) == "status=resolved lane=inbound source=rcpt_domain tenant=acme "
									  "account=some.body@example.com connector=mx flags=16 "
									  "n_tenants=1 n_unowned=0");
			}

			{
				identity_task t{c, "192.0.2.1"};

				t.rcpt("<a@example.com>").rcpt("<b@other.example>").rcpt("<c@nowhere.example>");
				CHECK(describe(t.identity()) == "status=cross lane=inbound source=none tenant=(null) "
												"account=(null) connector=mx flags=16 "
												"n_tenants=2 n_unowned=1");
			}

			{
				identity_task t{c, "192.0.2.1"};

				t.rcpt("<c@nowhere.example>");
				CHECK(describe(t.identity()) == "status=unresolved lane=inbound source=none tenant=(null) "
												"account=(null) connector=mx flags=16 "
												"n_tenants=0 n_unowned=1");
			}
		}

		SUBCASE("a resolver of the configuration is kept")
		{
			identity_config c{with_directory};
			std::string error;

			REQUIRE_MESSAGE(c.ok(), c.error);
			lua_library(c);

			auto *L = RSPAMD_LUA_CFG_STATE(c.cfg);

			REQUIRE(luaL_dostring(L, "return function(task, ctx, done) "
									 "return { status = 'resolved', tenant = 'mine' } end") == 0);
			rspamd_identity_set_resolver(c.cfg, luaL_ref(L, LUA_REGISTRYINDEX));
			REQUIRE_MESSAGE(lua_post_load(c, error), error);

			identity_task t{c, "192.0.2.1"};

			t.rcpt("<user@example.com>");
			CHECK(tenant_of(t.identity()) == "mine");
		}

		SUBCASE("a resolver that is set later replaces it")
		{
			identity_config c{with_directory};
			std::string error;

			REQUIRE_MESSAGE(c.ok(), c.error);
			REQUIRE_MESSAGE(lua_post_load(c, error), error);

			auto *L = RSPAMD_LUA_CFG_STATE(c.cfg);

			/* One that leaves a part of the work to the rules of the directory */
			REQUIRE(luaL_dostring(L, R"(return function(task, ctx, done)
				return require('lua_identity').resolve(task, ctx, function(result)
					if result.status == 'unresolved' then
						result = { status = 'resolved', tenant = 'fallback', source = 'connector' }
					end
					return done(result)
				end)
			end)") == 0);
			rspamd_identity_set_resolver(c.cfg, luaL_ref(L, LUA_REGISTRYINDEX));

			{
				identity_task t{c, "192.0.2.1"};

				t.rcpt("<user@example.com>");
				CHECK(tenant_of(t.identity()) == "acme");
			}

			{
				identity_task t{c, "192.0.2.1"};

				t.rcpt("<user@nowhere.example>");
				CHECK(tenant_of(t.identity()) == "fallback");
			}
		}
	}

	/*
	 * The same requests through the core alone and through lua_identity with
	 * no directory: every field of the identity must be the same.
	 */
	TEST_CASE("differential: lua_identity with no directory against the core")
	{
		struct request {
			const char *name;
			/* The address of the socket peer or nullptr for a local task */
			const char *peer;
			std::function<void(identity_task &)> fill;
		};

		constexpr auto conf_text = R"(identity {
			tag_delimiters = "+=";
			equivalent_domains { "alias.example" = "canonical.example"; }
			connectors {
				mx    { clients = ["192.0.2.10"]; lane = "inbound";  trust = ["ip", "deliver_to"]; }
				msa   { clients = ["192.0.2.10"]; mta_tags = ["msa"]; lane = "outbound"; trust = ["ip", "user"]; }
				exact { clients = ["192.0.2.20"]; trust = ["user"]; auth_canon = "exact"; }
				blind { clients = ["192.0.2.30"]; }
				api   { clients = ["10.1.0.0/28"]; trust = ["identity", "user", "deliver_to"]; }
				acme  { clients = ["198.51.100.7"]; lane = "outbound"; tenant = "acme"; trust = ["user"]; }
				named { clients = ["198.51.100.8"]; tenant = "acme"; trust = ["identity", "deliver_to"]; }
			}
		})";

		const auto tenant = RSPAMD_IDENTITY_INPUT_TENANT;
		const auto account = RSPAMD_IDENTITY_INPUT_ACCOUNT;
		const auto lane = RSPAMD_IDENTITY_INPUT_LANE;

		const std::vector<request> requests = {
			{"nothing is known", nullptr, [](identity_task &) {}},
			{"nothing is known, a connector", "192.0.2.10", [](identity_task &) {}},
			{"one recipient", "192.0.2.10", [](identity_task &t) { t.rcpt("<Rcpt@Example.com>"); }},
			{"the first of several, gmail rules", "192.0.2.10",
			 [](identity_task &t) { t.rcpt("<First.Last+tag@GMail.com>").rcpt("<second@example.com>"); }},
			{"a second tag delimiter", "192.0.2.10", [](identity_task &t) { t.rcpt("<user=tag@example.com>"); }},
			{"an equivalent domain", "192.0.2.10", [](identity_task &t) { t.rcpt("<User@Alias.Example>"); }},
			{"a quoted local part", "192.0.2.10", [](identity_task &t) { t.rcpt("<\"A B+c\"@example.com>"); }},
			{"a recipient in UTF-8", "192.0.2.10",
			 [](identity_task &t) { t.rcpt("<\xd0\xb1\xd0\xbe\xd0\xb1@b\xc3\xbc"
										   "cher.example>"); }},
			{"Deliver-To goes first", "192.0.2.10",
			 [](identity_task &t) { t.rcpt("<a@example.com>").rcpt("<b@example.com>").deliver_to("Box+folder@Example.COM"); }},
			{"Deliver-To with no domain", "192.0.2.10", [](identity_task &t) { t.deliver_to("PostMaster+x"); }},
			{"Deliver-To with no local part", "192.0.2.10",
			 [](identity_task &t) { t.rcpt("<rcpt@example.com>").deliver_to("@example.com"); }},
			{"Deliver-To that ends with @", "192.0.2.10", [](identity_task &t) { t.deliver_to("box@"); }},
			{"Deliver-To with two @", "192.0.2.10", [](identity_task &t) { t.deliver_to("a@b@Example.com"); }},
			{"Deliver-To with a control character", "192.0.2.10",
			 [](identity_task &t) { t.rcpt("<rcpt@example.com>").deliver_to("bad\tbox@example.com"); }},
			{"Deliver-To from a source that is not trusted for it", "192.0.2.30",
			 [](identity_task &t) { t.rcpt("<rcpt@example.com>").deliver_to("victim@example.org"); }},
			{"a login makes it outbound", "192.0.2.20",
			 [](identity_task &t) { t.rcpt("<stranger@example.net>").user("Bob.Smith+imap@Example.COM"); }},
			{"a login on the inbound connector is no credential", "192.0.2.10",
			 [](identity_task &t) { t.rcpt("<rcpt@example.com>").user("bob@example.com"); }},
			{"a login by the tag", "192.0.2.10",
			 [](identity_task &t) { t.mta_tag("msa").rcpt("<rcpt@example.com>").user("Bob+x@Alias.Example"); }},
			{"outbound and no login", "192.0.2.10", [](identity_task &t) { t.mta_tag("msa").rcpt("<rcpt@example.com>"); }},
			{"a login that is no mailbox", "192.0.2.10", [](identity_task &t) { t.mta_tag("msa").user("Bob+Smith"); }},
			{"a login that is no mailbox, compared exactly", "192.0.2.20", [](identity_task &t) { t.user("Bob+Smith"); }},
			{"a mailbox login, compared exactly", "192.0.2.20", [](identity_task &t) { t.user("Bob+x@Example.com"); }},
			{"a login that ends with @", "192.0.2.20", [](identity_task &t) { t.user("Bob@"); }},
			{"a login that starts with @", "192.0.2.10", [](identity_task &t) { t.mta_tag("msa").user("@Example.com"); }},
			{"a login that is too long", "192.0.2.20",
			 [](identity_task &t) { t.user((std::string(600, 'a') + "@example.com").c_str()); }},
			{"an empty login", "192.0.2.20", [](identity_task &t) { t.rcpt("<rcpt@example.com>").user(""); }},
			{"a login from a source that is not trusted for it", "192.0.2.30",
			 [](identity_task &t) { t.rcpt("<rcpt@example.com>").user("bob@example.com"); }},
			{"a recipient that a rewrite has replaced", "192.0.2.10",
			 [](identity_task &t) {
				 t.rcpt("<alias@example.com>").rcpt("<Target+x@example.net>");
				 static_cast<struct rspamd_email_address *>(g_ptr_array_index(t.task->rcpt_envelope, 0))->flags |=
					 RSPAMD_EMAIL_ADDR_ALIASED;
				 static_cast<struct rspamd_email_address *>(g_ptr_array_index(t.task->rcpt_envelope, 1))->flags |=
					 RSPAMD_EMAIL_ADDR_ORIGINAL;
			 }},
			{"an asserted tenant", "10.1.0.5",
			 [=](identity_task &t) {
				 t.rcpt("<Rcpt+tag@example.com>");
				 assert_identity(t.task, tenant, "acme");
			 }},
			{"an asserted tenant and account", "10.1.0.5",
			 [=](identity_task &t) {
				 t.rcpt("<rcpt@example.com>");
				 assert_identity(t.task, tenant, "acme");
				 assert_identity(t.task, account, "First.Last+tag@GMail.com");
			 }},
			{"an asserted account alone", "10.1.0.5",
			 [=](identity_task &t) {
				 t.rcpt("<rcpt@example.com>");
				 assert_identity(t.task, account, "BobSmith+x");
			 }},
			{"an asserted lane", "10.1.0.5",
			 [=](identity_task &t) {
				 t.rcpt("<rcpt@example.com>").user("Bob@Example.com");
				 assert_identity(t.task, lane, "inbound");
			 }},
			{"an asserted tenant on an asserted outbound lane", "10.1.0.5",
			 [=](identity_task &t) {
				 t.rcpt("<rcpt@example.com>").user("Bob@Example.com");
				 assert_identity(t.task, tenant, "acme");
				 assert_identity(t.task, lane, "outbound");
			 }},
			{"two different asserted tenants", "10.1.0.5",
			 [=](identity_task &t) {
				 t.rcpt("<rcpt@example.com>");
				 assert_identity(t.task, tenant, "acme");
				 assert_identity(t.task, tenant, "umbrella");
			 }},
			{"an assertion from a source that may not assert", "192.0.2.10",
			 [=](identity_task &t) {
				 t.rcpt("<rcpt@example.com>");
				 /* The request parser would have dropped it; here it is the
				  * task itself that has it */
				 assert_identity(t.task, tenant, "acme");
			 }},
			{"the tenant of a connector", "198.51.100.7",
			 [](identity_task &t) { t.rcpt("<rcpt@example.net>").user("Bob+x@Example.com"); }},
			{"the tenant of a connector, nothing else", "198.51.100.7", [](identity_task &) {}},
			{"the tenant of a connector and the same assertion", "198.51.100.8",
			 [=](identity_task &t) {
				 t.deliver_to("Rcpt@Example.com");
				 assert_identity(t.task, tenant, "acme");
			 }},
			{"the tenant of a connector and another assertion", "198.51.100.8",
			 [=](identity_task &t) {
				 t.deliver_to("Rcpt@Example.com");
				 assert_identity(t.task, tenant, "umbrella");
			 }},
			{"the tenant of a connector and an asserted account", "198.51.100.8",
			 [=](identity_task &t) {
				 t.deliver_to("Rcpt@Example.com");
				 assert_identity(t.task, account, "Told@Example.com");
			 }},
			{"a local task with a login and recipients", nullptr,
			 [](identity_task &t) { t.rcpt("<rcpt@example.com>").user("Bob@Example.com").deliver_to("box@example.com"); }},
		};

		identity_config core{conf_text};
		identity_config lua{conf_text};

		REQUIRE_MESSAGE(core.ok(), core.error);
		REQUIRE_MESSAGE(lua.ok(), lua.error);
		lua_library(lua);

		auto *L = RSPAMD_LUA_CFG_STATE(lua.cfg);

		/* Every call is counted: a comparison of the core with itself proves nothing */
		REQUIRE_MESSAGE(luaL_dostring(L, R"(
			local lua_identity = require 'lua_identity'
			assert(not lua_identity.is_configured())
			resolver_calls = 0
			return function(task, ctx, done)
				resolver_calls = resolver_calls + 1
				return lua_identity.resolve(task, ctx, done)
			end
		)") == 0,
						lua_tostring(L, -1));
		rspamd_identity_set_resolver(lua.cfg, luaL_ref(L, LUA_REGISTRYINDEX));
		REQUIRE_FALSE(rspamd_identity_has_resolver(core.cfg));

		auto asked = 0;

		for (const auto &req: requests) {
			const std::string name{req.name};

			CAPTURE(name);

			identity_task by_core{core, req.peer};
			identity_task by_lua{lua, req.peer};

			req.fill(by_core);
			req.fill(by_lua);

			const auto expected = describe(by_core.identity());
			const auto actual = describe(by_lua.identity());

			CHECK(actual == expected);
			CHECK((by_lua.identity()->flags & RSPAMD_IDENTITY_FLAG_SEALED) != 0);
			/* Not an error that both sides share by accident */
			CHECK(by_core.identity()->status != RSPAMD_IDENTITY_STATUS_ERROR);

			lua_getglobal(L, "resolver_calls");
			const auto calls = static_cast<int>(lua_tointeger(L, -1));
			lua_pop(L, 1);

			/* The core does not ask a resolver about assertions that it has
			 * found contradictory itself */
			if (by_core.identity()->status != RSPAMD_IDENTITY_STATUS_AMBIGUOUS) {
				CHECK(calls == asked + 1);
			}

			asked = calls;
		}

		CHECK(asked > 30);
	}

	TEST_CASE("learn: an identity that is an error")
	{
		constexpr auto learn_stages = RSPAMD_TASK_STAGE_CONNECT | RSPAMD_TASK_STAGE_LEARN_PRE |
									  RSPAMD_TASK_STAGE_LEARN | RSPAMD_TASK_STAGE_LEARN_POST |
									  RSPAMD_TASK_STAGE_DONE;
		constexpr auto failing = "return function(task, ctx, done) calls = calls + 1; "
								 "return { status = 'error' } end";
		const auto as_learn_request = [](struct rspamd_task *task) {
			/* What the controller does for /learnspam */
			task->flags &= ~RSPAMD_TASK_FLAG_LEARN_AUTO;
			rspamd_task_set_autolearn_class(task, "spam");
		};

		SUBCASE("a learn request is refused in the connect stage")
		{
			resolver_fixture f{failing};

			f.new_task();
			as_learn_request(f.task);
			CHECK(rspamd_task_process(f.task, learn_stages));
			CHECK(f.processed());
			REQUIRE(f.task->err != nullptr);
			CHECK(f.task->err->code == 503);
			CHECK(std::string_view{f.task->err->message}.find("identity") != std::string_view::npos);
			/* Nothing after the connect stage has run */
			CHECK((f.task->processed_stages & RSPAMD_TASK_STAGE_LEARN_PRE) == 0);
		}

		SUBCASE("a resolver that does not answer in time")
		{
			resolver_fixture f{"return function(task, ctx, done) calls = calls + 1 end"};

			f.new_task();
			as_learn_request(f.task);
			f.process();
			CHECK_FALSE(f.processed());
			CHECK(f.task->err == nullptr);
			/* The timeout of the core, then the connect stage once more */
			ev_run(f.loop, 0);
			CHECK(f.processed());
			REQUIRE(f.task->err != nullptr);
			CHECK(f.task->err->code == 503);
		}

		SUBCASE("learn_on_error lets it through")
		{
			resolver_fixture f{failing, "identity { timeout = 30ms; learn_on_error = true; }"};

			f.new_task();
			as_learn_request(f.task);
			/* Not the learn stages: there are no statistics to learn into here */
			f.process();
			CHECK(f.processed());
			CHECK(f.task->err == nullptr);
			CHECK(rspamd_task_get_identity(f.task)->status == RSPAMD_IDENTITY_STATUS_ERROR);
		}

		SUBCASE("an identity that is no error is no obstacle")
		{
			resolver_fixture f{"return function(task, ctx, done) return { status = 'unresolved' } end"};

			f.new_task();
			as_learn_request(f.task);
			f.process();
			CHECK(f.processed());
			CHECK(f.task->err == nullptr);
		}

		SUBCASE("a scan is not a learn request")
		{
			resolver_fixture f{failing};

			f.new_task();
			f.process();
			CHECK(f.processed());
			CHECK(f.task->err == nullptr);
		}

		SUBCASE("autolearn is skipped and the scan goes on")
		{
			resolver_fixture f{failing};

			f.new_task();
			f.process();
			REQUIRE(f.task->err == nullptr);
			/* What the scan decides after its filters */
			f.task->processed_stages = RSPAMD_TASK_STAGE_CONNECT;
			rspamd_task_set_autolearn_class(f.task, "ham");
			CHECK((f.task->flags & RSPAMD_TASK_FLAG_LEARN_AUTO) != 0);
			CHECK(rspamd_task_process(f.task, learn_stages));
			CHECK(f.processed());
			CHECK(f.task->err == nullptr);
			CHECK((f.task->processed_stages & RSPAMD_TASK_STAGE_LEARN) != 0);
		}

		SUBCASE("a learn that is asked for after the connect stage")
		{
			resolver_fixture f{failing};

			f.new_task();
			f.process();
			REQUIRE(f.task->err == nullptr);
			f.task->processed_stages = RSPAMD_TASK_STAGE_CONNECT;
			as_learn_request(f.task);
			CHECK(rspamd_task_process(f.task, learn_stages));
			CHECK(f.processed());
			REQUIRE(f.task->err != nullptr);
			CHECK(f.task->err->code == 503);
		}
	}

	TEST_CASE("profile: the settings id of a lane is bound when the identity is sealed")
	{
		constexpr auto conf_text = R"(identity {
			timeout = 30ms;
			profiles { inbound = "in_profile"; outbound = "out_profile"; }
			connectors {
				mx      { clients = ["192.0.2.10"]; lane = "inbound"; trust = ["deliver_to"]; }
				msa     { clients = ["192.0.2.11"]; lane = "outbound"; trust = ["user"]; }
				special { clients = ["192.0.2.12"]; lane = "outbound"; profile = "special_profile"; }
				typo    { clients = ["192.0.2.13"]; lane = "outbound"; profile = "no_such_id"; }
				api     { clients = ["192.0.2.14"]; trust = ["identity", "settings", "user"]; }
				proxy   { clients = ["192.0.2.50"]; trust = ["identity", "settings"]; }
				relay   { clients = ["192.0.2.70"]; trust = ["identity"]; }
			}
		})";
		const auto register_ids = [](struct rspamd_config *cfg) {
			for (const auto *name: {"in_profile", "out_profile", "special_profile", "asked"}) {
				rspamd_config_register_settings_id(cfg, name, nullptr, nullptr,
												   RSPAMD_SETTINGS_POLICY_DEFAULT);
			}
		};
		const auto profile_of = [](struct rspamd_task *task) -> std::string {
			return task->settings_elt != nullptr ? task->settings_elt->name : "(none)";
		};

		SUBCASE("by the lane")
		{
			resolver_fixture f{nullptr, conf_text};

			register_ids(f.conf.cfg);
			f.new_task("192.0.2.10");
			CHECK(profile_of(f.task) == "(none)");
			f.process();
			CHECK(f.sealed());
			CHECK(profile_of(f.task) == "in_profile");

			f.new_task("192.0.2.11");
			f.process();
			CHECK(profile_of(f.task) == "out_profile");

			/* No connector: the lane is still inbound */
			f.new_task("203.0.113.1");
			f.process();
			CHECK(profile_of(f.task) == "in_profile");

			/* A credential makes the scan outbound, and its profile follows */
			f.new_task("192.0.2.14");
			f.task->auth_user = rspamd_mempool_strdup(f.task->task_pool, "bob@example.com");
			f.process();
			CHECK(rspamd_task_get_identity(f.task)->lane == RSPAMD_IDENTITY_LANE_OUTBOUND);
			CHECK(profile_of(f.task) == "out_profile");
		}

		SUBCASE("the profile of a connector comes before the one of its lane")
		{
			resolver_fixture f{nullptr, conf_text};

			register_ids(f.conf.cfg);
			f.new_task("192.0.2.12");
			f.process();
			CHECK(profile_of(f.task) == "special_profile");
		}

		SUBCASE("a settings id of the request is kept")
		{
			resolver_fixture f{nullptr, conf_text};

			register_ids(f.conf.cfg);
			f.new_task("192.0.2.12");
			/* What the request parser does for a Settings-ID that has passed the gate */
			f.task->settings_elt = rspamd_config_find_settings_name_ref(f.conf.cfg, "asked", 5);
			REQUIRE(f.task->settings_elt != nullptr);
			f.process();
			CHECK(profile_of(f.task) == "asked");
		}

		SUBCASE("a name that is not registered binds nothing of its own")
		{
			resolver_fixture f{nullptr, conf_text};

			register_ids(f.conf.cfg);
			/* Only the profile of `typo` */
			CHECK(rspamd_identity_config_check_profiles(f.conf.cfg) == 1);
			f.new_task("192.0.2.13");
			f.process();
			/* The lane of the connector has a profile that exists */
			CHECK(profile_of(f.task) == "out_profile");
		}

		SUBCASE("no settings id is registered at all")
		{
			resolver_fixture f{nullptr, conf_text};

			/* Both lanes, `special` and `typo` */
			CHECK(rspamd_identity_config_check_profiles(f.conf.cfg) == 4);
			f.new_task("192.0.2.12");
			f.process();
			CHECK(f.sealed());
			CHECK(profile_of(f.task) == "(none)");
		}

		SUBCASE("a configuration with no profiles")
		{
			resolver_fixture f{nullptr, R"(identity { timeout = 30ms; connectors {
				mx { clients = ["192.0.2.10"]; lane = "inbound"; }
			} })"};

			register_ids(f.conf.cfg);
			CHECK(rspamd_identity_config_check_profiles(f.conf.cfg) == 0);
			f.new_task("192.0.2.10");
			f.process();
			CHECK(profile_of(f.task) == "(none)");

			identity_config plain{"identity { }"};

			CHECK(rspamd_identity_config_check_profiles(plain.cfg) == 0);
		}

		SUBCASE("a resolver that answers later: bound when it has answered")
		{
			resolver_fixture f{"return function(task, ctx, done) saved_done = done end", conf_text};

			register_ids(f.conf.cfg);
			f.new_task("192.0.2.11");
			f.process();
			CHECK_FALSE(f.sealed());
			CHECK(profile_of(f.task) == "(none)");
			f.run("saved_done({ status = 'unresolved' })");
			CHECK(f.sealed());
			CHECK(profile_of(f.task) == "out_profile");
		}

		SUBCASE("an identity that is an error has a lane and so a profile")
		{
			resolver_fixture f{"return function(task, ctx, done) return { status = 'error' } end",
							   conf_text};

			register_ids(f.conf.cfg);
			f.new_task("192.0.2.10");
			f.process();
			CHECK(rspamd_task_get_identity(f.task)->status == RSPAMD_IDENTITY_STATUS_ERROR);
			CHECK(profile_of(f.task) == "in_profile");
		}

		SUBCASE("a tenant and an account choose nothing")
		{
			resolver_fixture f{R"(return function(task, ctx, done)
				return { status = 'resolved', tenant = 'special_profile', account = 'asked' }
			end)",
							   conf_text};

			register_ids(f.conf.cfg);
			f.new_task("192.0.2.10");
			f.process();
			CHECK(f.str(rspamd_task_get_identity(f.task)->tenant) == "special_profile");
			CHECK(profile_of(f.task) == "in_profile");
		}

		SUBCASE("a task that is resolved outside of the connect stage gets none")
		{
			identity_config c{conf_text};

			REQUIRE_MESSAGE(c.ok(), c.error);
			register_ids(c.cfg);

			identity_task t{c, "192.0.2.12"};

			CHECK(t.lane() == RSPAMD_IDENTITY_LANE_OUTBOUND);
			CHECK(profile_of(t.task) == "(none)");
		}

		SUBCASE("the profile of a connector that a hop has named needs the settings bit of the hop")
		{
			resolver_fixture f{nullptr, conf_text};

			register_ids(f.conf.cfg);

			const auto through = [&](const char *hop_addr, const char *name) {
				auto peer = f.conf.accept(hop_addr);

				rspamd_identity_peer_bind(&peer, nullptr, 0, nullptr, 0);
				REQUIRE(rspamd_identity_peer_apply_hop(f.conf.cfg, &peer, name, strlen(name)) ==
						RSPAMD_IDENTITY_HOP_KNOWN);

				return peer;
			};

			/* `proxy` is trusted for settings */
			f.new_task();
			f.task->identity_peer = through("192.0.2.50", "special");
			f.process();
			CHECK(f.str(rspamd_task_get_identity(f.task)->connector) == "special");
			CHECK(profile_of(f.task) == "special_profile");

			/* `relay` is not: the lane of the connector is what is left */
			f.new_task();
			f.task->identity_peer = through("192.0.2.70", "special");
			f.process();
			CHECK(f.str(rspamd_task_get_identity(f.task)->connector) == "special");
			CHECK(rspamd_task_get_identity(f.task)->lane == RSPAMD_IDENTITY_LANE_OUTBOUND);
			CHECK(profile_of(f.task) == "out_profile");
		}

		SUBCASE("what was bound here is told apart from a settings id of the request")
		{
			resolver_fixture f{nullptr, conf_text};

			register_ids(f.conf.cfg);

			/* The lane */
			f.new_task("192.0.2.11");
			f.process();
			CHECK(f.str(rspamd_task_get_identity_profile(f.task)) == "out_profile");
			/* A copy in the task pool: the element may be replaced */
			CHECK(rspamd_task_get_identity_profile(f.task) != f.task->settings_elt->name);

			/* The connector */
			f.new_task("192.0.2.12");
			f.process();
			CHECK(f.str(rspamd_task_get_identity_profile(f.task)) == "special_profile");

			/* A settings id of the request: nothing was bound */
			f.new_task("192.0.2.12");
			f.task->settings_elt = rspamd_config_find_settings_name_ref(f.conf.cfg, "asked", 5);
			REQUIRE(f.task->settings_elt != nullptr);
			f.process();
			CHECK(profile_of(f.task) == "asked");
			CHECK(rspamd_task_get_identity_profile(f.task) == nullptr);

			/* The same name as the lane has, and still the choice of the request */
			f.new_task("192.0.2.11");
			f.task->settings_elt = rspamd_config_find_settings_name_ref(f.conf.cfg, "out_profile", 11);
			REQUIRE(f.task->settings_elt != nullptr);
			f.process();
			CHECK(profile_of(f.task) == "out_profile");
			CHECK(rspamd_task_get_identity_profile(f.task) == nullptr);

			/* A name that is no settings id binds nothing: the lane is told */
			f.new_task("192.0.2.13");
			f.process();
			CHECK(f.str(rspamd_task_get_identity_profile(f.task)) == "out_profile");
		}

		SUBCASE("a task that did not pass the stage has no bound settings id")
		{
			identity_config c{conf_text};

			REQUIRE_MESSAGE(c.ok(), c.error);
			register_ids(c.cfg);

			identity_task t{c, "192.0.2.12"};

			CHECK(rspamd_task_get_identity_profile(t.task) == nullptr);
			CHECK(t.lane() == RSPAMD_IDENTITY_LANE_OUTBOUND);
		}
	}
}

#endif /* RSPAMD_CXX_UNIT_IDENTITY_RESOLVE_HXX */
