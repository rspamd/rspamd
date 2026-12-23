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

/* Parsing of IP lists (secure_ip, local_addrs, radix maps...) to a radix tree */

#ifndef RSPAMD_RSPAMD_CXX_UNIT_RADIX_HXX
#define RSPAMD_RSPAMD_CXX_UNIT_RADIX_HXX

#define DOCTEST_CONFIG_IMPLEMENTATION_IN_DLL
#include "doctest/doctest.h"

#include "libutil/addr.h"
#include "libutil/radix.h"

#include <string>
#include <vector>

TEST_SUITE("radix")
{
	struct iplist_case {
		std::string list;
		std::vector<std::string> matching;
		std::vector<std::string> not_matching;
	};

	static void check_iplists(const std::vector<iplist_case> &cases, bool resolve)
	{
		for (const auto &c: cases) {
			CAPTURE(c.list);
			auto *tree = radix_create_compressed("test");
			rspamd_radix_add_iplist(c.list.c_str(), ",", tree, "1", resolve, "test");

			const auto matches = [&](const std::string &ip) {
				rspamd_inet_addr_t *addr = nullptr;
				REQUIRE(rspamd_parse_inet_address(&addr, ip.c_str(), ip.size(),
												  RSPAMD_INET_ADDRESS_PARSE_DEFAULT));
				auto found = radix_find_compressed_addr(tree, addr);
				rspamd_inet_address_free(addr);

				return found != RADIX_NO_VALUE;
			};

			for (const auto &ip: c.matching) {
				CAPTURE(ip);
				CHECK(matches(ip));
			}
			for (const auto &ip: c.not_matching) {
				CAPTURE(ip);
				CHECK_FALSE(matches(ip));
			}

			radix_destroy_compressed(tree);
		}
	}

	TEST_CASE("IP list: valid masks")
	{
		check_iplists({
						  {"10.0.0.0/8", {"10.0.0.1", "10.255.255.255"}, {"11.0.0.1", "2001:db8::1"}},
						  {"192.168.1.1/32", {"192.168.1.1"}, {"192.168.1.2"}},
						  {"2001:db8::/32", {"2001:db8:ffff::1"}, {"2001:db9::1", "10.0.0.1"}},
						  {"[2001:db8::]/32", {"2001:db8:ffff::1"}, {"2001:db9::1"}},
						  /* Too long for the family: a single address */
						  {"192.168.1.1/33", {"192.168.1.1"}, {"192.168.1.2"}},
						  {"2001:db8::1/129", {"2001:db8::1"}, {"2001:db8::2"}},
						  /* An explicit zero mask is still the whole family */
						  {"0.0.0.0/0", {"8.8.8.8"}, {"2001:db8::1"}},
						  {"::/0", {"2001:db8::1", "8.8.8.8"}, {}},
					  },
					  false);
	}

	TEST_CASE("IP list: a mask applies to its own element only")
	{
		const std::vector<iplist_case> cases{
			{"fd00::/8, 1.2.3.4", {"fd12::1", "1.2.3.4"}, {"1.2.3.5", "1.99.99.99"}},
			{"1.2.3.4, fd00::/8", {"fd12::1", "1.2.3.4"}, {"1.2.3.5", "1.99.99.99"}},
			{"10.0.0.0/8,2001:db8::1", {"10.1.1.1", "2001:db8::1"}, {"2001:db8::2", "2001:db8::ffff"}},
			{"10.0.0.0/8,[2001:db8::1]", {"10.1.1.1", "2001:db8::1"}, {"2001:db8::2", "2001:db8::ffff"}},
			{"fd00::/8,2001:db8::1", {"fd12::1", "2001:db8::1"}, {"2001:db8::2", "20ff::1"}},
			{"10.0.0.0/8,192.168.1.1", {"10.1.1.1", "192.168.1.1"}, {"192.168.1.2"}},
			/* The mask of an element that is skipped is not used either */
			{"bad address/8,1.2.3.4", {"1.2.3.4"}, {"1.2.3.5", "1.99.99.99"}},
		};

		SUBCASE("no resolving")
		{
			check_iplists(cases, false);
		}

		SUBCASE("resolving")
		{
			/*
			 * 127.1 is an address for getaddrinfo, but not for inet_pton,
			 * so it is resolved, and needs no DNS for that
			 */
			check_iplists({
							  {"127.1/8", {"127.0.0.1", "127.99.99.99"}, {"128.0.0.1"}},
							  {"fd00::/8,127.1", {"fd12::1", "127.0.0.1"}, {"127.0.0.2", "127.99.99.99"}},
							  {"127.1/8,2001:db8::1", {"127.99.99.99", "2001:db8::1"}, {"2001:db8::2"}},
						  },
						  true);
		}
	}

	TEST_CASE("IP list: an address with an invalid mask is a single address")
	{
		for (const auto *mask: {"/", "/ ", "/x", "/x8", "/-1",
								/* Zero when cut to 32 bits */
								"/4294967296",
								"/99999999999999999999999999"}) {
			check_iplists({
							  {std::string{"127.0.0.1"} + mask, {"127.0.0.1"}, {"127.0.0.2", "8.8.8.8", "2001:db8::1"}},
							  {std::string{"2001:db8::1"} + mask, {"2001:db8::1"}, {"2001:db8::2", "fd00::1", "8.8.8.8"}},
							  {std::string{"[2001:db8::1]"} + mask, {"2001:db8::1"}, {"2001:db8::2", "fd00::1", "8.8.8.8"}},
							  {std::string{"10.0.0.0/8,127.0.0.1"} + mask, {"10.1.1.1", "127.0.0.1"}, {"127.0.0.2", "8.8.8.8"}},
						  },
						  false);
			check_iplists({
							  {std::string{"127.1"} + mask, {"127.0.0.1"}, {"127.0.0.2", "8.8.8.8", "2001:db8::1"}},
						  },
						  true);
		}
	}
}

#endif
