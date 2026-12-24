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

/* Text forms of IP networks and how a list of them gets to a radix tree */

#ifndef RSPAMD_RSPAMD_CXX_UNIT_IP_PREFIX_HXX
#define RSPAMD_RSPAMD_CXX_UNIT_IP_PREFIX_HXX

#define DOCTEST_CONFIG_IMPLEMENTATION_IN_DLL
#include "doctest/doctest.h"

#include "libutil/radix.h"
#include "libutil/cxx/ip_prefix.hxx"

#include <arpa/inet.h>

#include <string>
#include <string_view>
#include <utility>
#include <vector>

TEST_SUITE("ip_prefix")
{
	static auto to_string(const rspamd::util::ip_prefix &prefix) -> std::string
	{
		char buf[INET6_ADDRSTRLEN];
		REQUIRE(inet_ntop(AF_INET6, prefix.addr.data(), buf, sizeof(buf)) != nullptr);

		return std::string{buf} + "/" + std::to_string(prefix.len);
	}

	TEST_CASE("IP element: addresses")
	{
		const std::vector<std::pair<std::string_view, std::string_view>> cases{
			{"10.0.0.1", "::ffff:10.0.0.1/128"},
			{"10.0.0.0/8", "::ffff:10.0.0.0/104"},
			{"10.0.0.0/0", "::ffff:10.0.0.0/96"},
			{"10.0.0.1/32", "::ffff:10.0.0.1/128"},
			{"10.0.0.1/33", "::ffff:10.0.0.1/128"},
			/* Host bits are kept */
			{"10.1.2.3/8", "::ffff:10.1.2.3/104"},
			{"2001:db8::1", "2001:db8::1/128"},
			{"2001:db8::/32", "2001:db8::/32"},
			{"2001:db8::1/129", "2001:db8::1/128"},
			{"::/0", "::/0"},
			/* A mask of a mapped address is a mask of an IPv6 one */
			{"::ffff:10.0.0.0/104", "::ffff:10.0.0.0/104"},
			{"[2001:db8::1]", "2001:db8::1/128"},
			{"[2001:db8::]/32", "2001:db8::/32"},
			/* Text after the bracket is ignored */
			{"[2001:db8::]:25/32", "2001:db8::/32"},
			{" \t\r\n\f10.0.0.0/8 \t\r\n\f", "::ffff:10.0.0.0/104"},
		};

		for (const auto &c: cases) {
			CAPTURE(c.first);
			const auto elt = rspamd::util::parse_ip_element(c.first);
			CHECK_FALSE(elt.invalid_mask.has_value());
			REQUIRE(elt.prefix.has_value());
			CHECK(to_string(*elt.prefix) == c.second);
		}
	}

	TEST_CASE("IP element: numbers in masks are read as strtoul does")
	{
		const std::vector<std::pair<std::string_view, unsigned int>> valid{
			{"8", 8},
			{"008", 8},
			{"+8", 8},
			{" \v8", 8},
			{"8x", 8},
			{"8 9", 8},
			{"8/9", 8},
			{"-0", 0},
			{"0x10", 0},
			{"255.255.255.0", 128},
			{"-1", 128},
			{"2147483648", 128},
		};

		for (const auto &c: valid) {
			CAPTURE(c.first);
			const auto text = "2001:db8::/" + std::string{c.first};
			const auto elt = rspamd::util::parse_ip_element(text);
			CHECK_FALSE(elt.invalid_mask.has_value());
			CHECK(elt.mask == c.second);
			REQUIRE(elt.prefix.has_value());
			CHECK(elt.prefix->len == c.second);
		}

		for (const std::string mask: {"", "x", "x8", "-", "- 8", "/8", "99999999999999999999999999"}) {
			CAPTURE(mask);
			const auto text = " [2001:db8::]/" + mask + " ";
			const auto elt = rspamd::util::parse_ip_element(text);
			REQUIRE(elt.invalid_mask.has_value());
			CHECK(*elt.invalid_mask == mask);
			CHECK(elt.addr_text == "[2001:db8::]");
			REQUIRE(elt.prefix.has_value());
			CHECK(to_string(*elt.prefix) == "2001:db8::/128");
		}
	}

	TEST_CASE("IP element: not an address")
	{
		using namespace std::string_view_literals;

		struct bad_case {
			std::string_view element;
			std::string_view text;
			bool maybe_host;
			unsigned int mask;
		};
		const std::vector<bad_case> cases{
			{"example.com", "example.com", true, 128},
			{" example.com/24 ", "example.com", true, 24},
			{"example.com/x", "example.com", true, 128},
			{"127.1", "127.1", true, 128},
			{"10.0.0.1 /8", "10.0.0.1 ", true, 8},
			{"10.0.0.1\v", "10.0.0.1\v", true, 128},
			{"", "", true, 128},
			{"  ", "", true, 128},
			{"/8", "", true, 8},
			{"[example.com]/24", "example.com", false, 24},
			{"[10.0.0.1]", "10.0.0.1", false, 128},
			{"[]", "", false, 128},
			{"[2001:db8::1", "[2001:db8::1", false, 128},
			{"[2001:db8::1/64]", "[2001:db8::1", false, 64},
			{"[2001:db8::1]]", "2001:db8::1]", false, 128},
			{"2001:db8::1]", "2001:db8::1]", true, 128},
			{"10.0.0.1\0.example.com"sv, "10.0.0.1\0.example.com"sv, false, 128},
		};

		for (const auto &c: cases) {
			CAPTURE(c.element);
			const auto elt = rspamd::util::parse_ip_element(c.element);
			REQUIRE_FALSE(elt.prefix.has_value());
			CHECK(elt.prefix.error().text == c.text);
			CHECK(elt.prefix.error().maybe_host == c.maybe_host);
			CHECK(elt.mask == c.mask);
		}
	}

	TEST_CASE("IP prefixes of a host with several addresses")
	{
		struct sockaddr_in sin[2] = {};
		struct sockaddr_in6 sin6[2] = {};
		struct sockaddr other = {};

		REQUIRE(inet_pton(AF_INET, "10.1.2.3", &sin[0].sin_addr) == 1);
		REQUIRE(inet_pton(AF_INET, "192.168.1.1", &sin[1].sin_addr) == 1);
		REQUIRE(inet_pton(AF_INET6, "2001:db8::1", &sin6[0].sin6_addr) == 1);
		REQUIRE(inet_pton(AF_INET6, "fd00::1", &sin6[1].sin6_addr) == 1);

		struct addrinfo ai[6] = {};
		const auto set = [&ai](int i, int family, void *addr) {
			ai[i].ai_family = family;
			ai[i].ai_addr = static_cast<struct sockaddr *>(addr);
			ai[i].ai_next = i + 1 < 6 ? &ai[i + 1] : nullptr;
		};
		set(0, AF_INET6, &sin6[0]);
		set(1, AF_INET, &sin[0]);
		set(2, AF_UNIX, &other);
		set(3, AF_INET, &sin[1]);
		set(4, AF_INET6, &sin6[1]);
		set(5, AF_INET, &sin[0]);

		const auto prefixes = [&ai](unsigned int mask) {
			std::vector<std::string> res;
			for (const auto &prefix: rspamd::util::prefixes_from_addrinfo(ai, mask)) {
				res.push_back(to_string(prefix));
			}
			return res;
		};

		/* The mask is cut to the length of IPv4, but not for the IPv6 address after it */
		CHECK(prefixes(64) == std::vector<std::string>{
								  "2001:db8::1/64",
								  "::ffff:10.1.2.3/128",
								  "::ffff:192.168.1.1/128",
								  "fd00::1/64",
								  "::ffff:10.1.2.3/128",
							  });
		CHECK(prefixes(24) == std::vector<std::string>{
								  "2001:db8::1/24",
								  "::ffff:10.1.2.3/120",
								  "::ffff:192.168.1.1/120",
								  "fd00::1/24",
								  "::ffff:10.1.2.3/120",
							  });
		CHECK(prefixes(rspamd::util::max_ip_mask) == prefixes(1000));
		CHECK(rspamd::util::prefixes_from_addrinfo(nullptr, 24).empty());
	}

	TEST_CASE("IP list: number of the inserted networks")
	{
		const auto count = [](const std::string &list, const char *separators, bool resolve) {
			auto *tree = radix_create_compressed("test");
			auto res = rspamd_radix_add_iplist(list.c_str(), separators, tree, "1", resolve, nullptr);
			CHECK(radix_get_size(tree) == static_cast<gsize>(res));
			radix_destroy_compressed(tree);

			return res;
		};

		const std::vector<std::pair<std::string, int>> cases{
			{"", 0},
			{",,", 0},
			{" ", 0},
			{",10.0.0.1,,10.0.0.2,", 2},
			{" 10.0.0.1 , 10.0.0.2 ", 2},
			{"10.0.0.1 10.0.0.2", 0},
			{"10.0.0.1/x,10.0.0.2/33", 2},
			{"10.0.0.1 /8,10.0.0.2/ 8", 1},
			{"/8,10.0.0.1", 1},
			{"[2001:db8::1],[2001:db8::2,2001:db8::3],2001:db8::4", 2},
			{"[10.0.0.1],10.0.0.2", 1},
		};
		for (const auto &c: cases) {
			CAPTURE(c.first);
			CHECK(count(c.first, ",", false) == c.second);
		}

		CHECK(count("10.0.0.1, 10.0.0.2;10.0.0.3 ;; 10.0.0.4", ",; ", false) == 4);
		/* No separators: one element */
		CHECK(count("10.0.0.1", "", false) == 1);
		CHECK(count("10.0.0.1,10.0.0.2", "", false) == 0);
		/* Text in brackets is never resolved */
		CHECK(count("[127.1],[localhost],127.1", ",", true) == 1);
		/* No name is resolved if it is not asked for */
		CHECK(count("127.1", ",", false) == 0);
	}

	TEST_CASE("IP list: what gets to the tree")
	{
		static const char first[] = "first", second[] = "second";
		auto *tree = radix_create_compressed("test");
		const auto find = [tree](const char *addr) {
			struct in6_addr in6;
			REQUIRE(inet_pton(AF_INET6, addr, &in6) == 1);

			return radix_find_compressed(tree, reinterpret_cast<const std::uint8_t *>(&in6), sizeof(in6));
		};

		CHECK(rspamd_radix_add_iplist("10.0.0.0/8,2001:db8::/32", ",", tree, first, false, nullptr) == 2);
		CHECK(rspamd_radix_add_iplist("192.168.1.1", ",", tree, second, false, nullptr) == 1);
		CHECK(find("::ffff:10.1.2.3") == reinterpret_cast<uintptr_t>(first));
		CHECK(find("2001:db8::1") == reinterpret_cast<uintptr_t>(first));
		CHECK(find("::ffff:192.168.1.1") == reinterpret_cast<uintptr_t>(second));
		CHECK(find("::ffff:192.168.1.2") == RADIX_NO_VALUE);

		/* A duplicate is counted, but the first value stays */
		CHECK(rspamd_radix_add_iplist("192.168.1.1", ",", tree, first, false, nullptr) == 1);
		CHECK(radix_get_size(tree) == 3);
		CHECK(find("::ffff:192.168.1.1") == reinterpret_cast<uintptr_t>(second));

		/* A value of another type than string in the configuration */
		CHECK(rspamd_radix_add_iplist(nullptr, ",", tree, first, false, nullptr) == 0);
		CHECK(radix_get_size(tree) == 3);

		radix_destroy_compressed(tree);
	}
}

#endif
