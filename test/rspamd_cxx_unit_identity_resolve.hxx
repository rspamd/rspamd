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
}

#endif /* RSPAMD_CXX_UNIT_IDENTITY_RESOLVE_HXX */
