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
#include "libutil/addr.h"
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
