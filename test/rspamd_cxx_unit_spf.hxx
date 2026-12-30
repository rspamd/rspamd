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

/* Syntax of SPF records: macros, terms and versions */

#ifndef RSPAMD_RSPAMD_CXX_UNIT_SPF_HXX
#define RSPAMD_RSPAMD_CXX_UNIT_SPF_HXX

#define DOCTEST_CONFIG_IMPLEMENTATION_IN_DLL
#include "doctest/doctest.h"

#include "contrib/libev/ev.h"
#include "contrib/librdns/rdns.h"
#include "contrib/librdns/rdns_ev.h"
#include "libserver/dns.h"
#include "libserver/spf_parser.hxx"
#include "libserver/task.h"
#include "libutil/addr.h"
#include "libutil/mem_pool.h"

#include <arpa/inet.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

namespace rspamd_spf_test {

using namespace rspamd::spf;
using cases = std::vector<std::pair<std::string_view, std::string_view>>;

constexpr std::array<unsigned char, 4> ip4{192, 0, 2, 3};
constexpr std::array<unsigned char, 16> ip6{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0,
											0, 0, 0, 0, 0, 0, 0xcb, 0x01};

/* The sender of the examples in RFC 7208, section 7.4 */
inline auto rfc_values(std::span<const unsigned char> ip = ip4) -> macro_values
{
	macro_values res;

	res.sender = "strong-bad@email.example.com";
	res.local_part = "strong-bad";
	res.sender_domain = "email.example.com";
	res.cur_domain = "email.example.com";
	res.helo = "mx.example.org";
	res.ip = ip;

	return res;
}

/* What is used for a term: the text itself if there is nothing to expand */
inline auto expand(std::string_view text, const macro_values &values) -> std::string
{
	const auto res = expand_macros(text, values);

	if (!res) {
		return "error";
	}

	return res->value_or(std::string{text});
}

inline auto check_expand(const cases &all, const macro_values &values) -> void
{
	for (const auto &c: all) {
		CAPTURE(c.first);
		CHECK(expand(c.first, values) == c.second);
	}
}

inline auto to_view(const rspamd_ftok_t &tok) -> std::string_view
{
	return {tok.begin, tok.len};
}

struct client_addr {
	rspamd_inet_addr_t *ptr = nullptr;

	explicit client_addr(std::string_view text)
	{
		REQUIRE(rspamd_parse_inet_address(&ptr, text.data(), text.size(), RSPAMD_INET_ADDRESS_PARSE_DEFAULT));
	}
	client_addr(const client_addr &) = delete;
	auto operator=(const client_addr &) -> client_addr & = delete;
	~client_addr()
	{
		rspamd_inet_address_free(ptr);
	}
};

/* What spf.c makes of the records of a zone that it is given instead of DNS */
class resolver {
public:
	struct result {
		bool done = false;
		unsigned int ttl = 0;
		int flags = 0;
		/* Texts of the terms */
		std::vector<std::string> terms = {};
	};

	resolver()
	{
		dns.r = rdns_resolver_new(RDNS_RESOLVER_NOIDN);
		dns.event_loop = loop;
		rdns_bind_libev(dns.r, loop);
		/* It gets no requests, but there are no replies without a server */
		REQUIRE(rdns_resolver_add_server(dns.r, "127.0.0.1", 53, 0, 1) != nullptr);
		REQUIRE(rdns_resolver_init(dns.r));
	}

	auto add_txt(const char *name, const char *record, int ttl) -> void
	{
		auto *entry = make_entry(RDNS_REQUEST_TXT, ttl);
		entry->content.txt.data = strdup(record);
		rdns_resolver_set_fake_reply(dns.r, name, RDNS_REQUEST_TXT, RDNS_RC_NOERROR, entry);
	}

	auto add_a(const char *name, const char *addr, int ttl) -> void
	{
		auto *entry = make_entry(RDNS_REQUEST_A, ttl);
		REQUIRE(inet_pton(AF_INET, addr, &entry->content.a.addr) == 1);
		rdns_resolver_set_fake_reply(dns.r, name, RDNS_REQUEST_A, RDNS_RC_NOERROR, entry);
		rdns_resolver_set_fake_reply(dns.r, name, RDNS_REQUEST_AAAA, RDNS_RC_NOREC, nullptr);
	}

	auto resolve(std::string domain, const rspamd_inet_addr_t *client) -> result
	{
		auto *task = rspamd_task_new(nullptr, nullptr, nullptr, nullptr, loop, FALSE);
		std::string local_part = "user", sender = "user@" + domain;
		rspamd_spf_cred cred{local_part.data(), domain.data(), sender.data()};
		result res;

		task->resolver = &dns;
		current = &res;
		REQUIRE(rspamd_spf_resolve(task, on_result, this, &cred, client));

		while (!res.done) {
			ev_run(loop, EVRUN_ONCE);
		}

		rspamd_task_free(task);

		return res;
	}

private:
	static auto make_entry(rdns_request_type type, int ttl) -> rdns_reply_entry *
	{
		auto *entry = static_cast<rdns_reply_entry *>(calloc(1, sizeof(rdns_reply_entry)));
		entry->type = type;
		entry->ttl = ttl;
		/* As in a list of one element */
		entry->prev = entry;

		return entry;
	}

	static void on_result(spf_resolved *record, rspamd_task *, gpointer ud)
	{
		auto &res = *static_cast<resolver *>(ud)->current;

		res.done = true;
		res.ttl = record->ttl;
		res.flags = record->flags;

		for (unsigned int i = 0; i < record->elts->len; i++) {
			res.terms.emplace_back(g_array_index(record->elts, spf_addr, i).spf_string);
		}
	}

	struct ev_loop *loop = ev_loop_new(EVFLAG_AUTO);
	rspamd_dns_resolver dns{};
	result *current = nullptr;
};

}// namespace rspamd_spf_test

TEST_SUITE("spf parser")
{
	using namespace rspamd_spf_test;

	TEST_CASE("examples of RFC 7208 7.4")
	{
		check_expand({
						 {"%{s}", "strong-bad@email.example.com"},
						 {"%{o}", "email.example.com"},
						 {"%{d}", "email.example.com"},
						 {"%{d4}", "email.example.com"},
						 {"%{d3}", "email.example.com"},
						 {"%{d2}", "example.com"},
						 {"%{d1}", "com"},
						 {"%{dr}", "com.example.email"},
						 {"%{d2r}", "example.email"},
						 {"%{l}", "strong-bad"},
						 {"%{l-}", "strong.bad"},
						 {"%{lr}", "strong-bad"},
						 {"%{lr-}", "bad.strong"},
						 {"%{l1r-}", "strong"},
						 {"%{ir}.%{v}._spf.%{d2}", "3.2.0.192.in-addr._spf.example.com"},
						 {"%{lr-}.lp._spf.%{d2}", "bad.strong.lp._spf.example.com"},
						 {"%{lr-}.lp.%{ir}.%{v}._spf.%{d2}", "bad.strong.lp.3.2.0.192.in-addr._spf.example.com"},
						 {"%{ir}.%{v}.%{l1r-}.lp._spf.%{d2}", "3.2.0.192.in-addr.strong.lp._spf.example.com"},
						 {"%{d2}.trusted-domains.example.net", "example.com.trusted-domains.example.net"},
					 },
					 rfc_values());
		check_expand({
						 {"%{ir}.%{v}._spf.%{d2}", "1.0.b.c.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2."
												   "ip6._spf.example.com"},
					 },
					 rfc_values(ip6));
	}

	TEST_CASE("macro letters")
	{
		auto values = rfc_values();
		/* As in a record that the one of the sender includes */
		values.cur_domain = "spf.example.net";
		check_expand({
						 {"%{s} %{l} %{o} %{d}", "strong-bad@email.example.com strong-bad email.example.com spf.example.net"},
						 {"%{i} %{v} %{h}", "192.0.2.3 in-addr mx.example.org"},
						 {"%{S} %{L} %{O} %{D}", "strong-bad@email.example.com strong-bad email.example.com spf.example.net"},
						 {"%{I} %{V} %{H}", "192.0.2.3 in-addr mx.example.org"},
						 {"a.%{l}.b.%{v}.c", "a.strong-bad.b.in-addr.c"},
					 },
					 values);
		check_expand({{"%{i}", "2.0.0.1.0.d.b.8.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.c.b.0.1"}, {"%{v}", "ip6"}},
					 rfc_values(ip6));
		/* A client on a unix socket */
		check_expand({{"%{i}", "127.0.0.1"}, {"%{v}", "ip6"}}, rfc_values({}));
		/* Nothing is known */
		check_expand({{"%{s} %{l} %{o} %{d} %{h}", "unknown unknown unknown unknown unknown"}}, macro_values{});

		values.helo = "user@mx.example.org";
		check_expand({{"%{h}", "mx.example.org"}}, values);
	}

	TEST_CASE("macro transformers")
	{
		auto values = rfc_values();
		values.local_part = "foo-bar+zip+quux";
		check_expand({
						 {"%{l+}", "foo-bar.zip.quux"},
						 {"%{lr+-}", "quux.zip.bar.foo"},
						 {"%{l2r+-}", "bar.foo"},
						 {"%{l2R-+}", "bar.foo"},
						 {"%{l2}", "foo-bar+zip+quux"},
						 /* In another order than that of the RFC, the last number wins */
						 {"%{lr2+-}", "bar.foo"},
						 {"%{l-r+2}", "bar.foo"},
						 {"%{l3r1-+}", "foo"},
						 /* All of the parts */
						 {"%{l0-+}", "foo.bar.zip.quux"},
						 {"%{l4-+}", "foo.bar.zip.quux"},
						 {"%{l128-+}", "foo.bar.zip.quux"},
						 {"%{l4294967297-+}", "foo.bar.zip.quux"},
						 {"%{l99999999999999999999999-+}", "foo.bar.zip.quux"},
					 },
					 values);

		values.local_part = "a.b-c+d,e/f_g=h";
		check_expand({
						 {"%{l}", "a.b-c+d,e_f_g=h"},
						 {"%{l.}", "a.b-c+d,e_f_g=h"},
						 {"%{l,}", "a.b-c+d.e_f_g=h"},
						 {"%{l/}", "a.b-c+d,e.f_g=h"},
						 {"%{l_}", "a.b-c+d,e_f.g=h"},
						 {"%{l=}", "a.b-c+d,e_f_g.h"},
						 {"%{l.-+,/_=}", "a.b.c.d.e.f.g.h"},
						 {"%{l3r.-+,/_=}", "c.b.a"},
					 },
					 values);
	}

	TEST_CASE("macro parts that are empty or many")
	{
		auto values = rfc_values();
		values.local_part = "--a--b-";
		check_expand({{"%{l-}", "a.b"}, {"%{lr-}", "b.a"}, {"%{l1-}", "b"}, {"%{l}", "--a--b-"}}, values);
		values.local_part = "--";
		check_expand({{"%{l-}", "--"}, {"%{l1r-}", "--"}}, values);
		values.local_part = "";
		check_expand({{"%{l}.x", ".x"}, {"%{l1r-}.x", ".x"}}, values);
		/* The delimiter that is not given separates nothing */
		values.local_part = "..a..";
		check_expand({{"%{l}", "..a.."}, {"%{lr}", "a"}, {"%{l-}", "..a.."}}, values);

		for (const auto nparts: {31, 32, 33, 127, 128, 500}) {
			std::string straight, reversed;

			for (int i = 0; i < nparts; i++) {
				straight += std::to_string(i) + "-";
				reversed += std::to_string(nparts - i - 1) + ".";
			}

			reversed.pop_back();
			values.local_part = straight;
			CAPTURE(nparts);
			CHECK(expand("%{lr-}", values) == reversed);
			CHECK(expand("%{l1r-}", values) == "0");
			CHECK(expand("%{l1-}", values) == std::to_string(nparts - 1));
		}
	}

	TEST_CASE("macro escapes")
	{
		check_expand({
						 {"%{v}%%%_%-.", "in-addr% %20."},
						 /* These alone are not expanded */
						 {"a%%b", "a%%b"},
						 {"a%_%-b", "a%_%-b"},
						 {"example.com", "example.com"},
						 {"", ""},
					 },
					 rfc_values());
		CHECK_FALSE(expand_macros("a%%b", rfc_values())->has_value());
		CHECK(expand_macros("%{d}", rfc_values())->has_value());

		/* A value has no slash, a text around it can have */
		auto values = rfc_values();
		values.local_part = "a/0";
		check_expand({{"a:%{l}/24", "a:a_0/24"}, {"a:%{l/}", "a:a.0"}, {"a/b.%{l}/c.%{l}", "a/b.a_0/c.a_0"}}, values);
		/* A value is not expanded once more */
		values.local_part = "%{d}%";
		check_expand({{"%{l}", "%{d}%"}}, values);
	}

	TEST_CASE("malformed macros")
	{
		const std::vector<std::tuple<std::string_view, rspamd_spf_macro_status, char>> bad{
			{"%", RSPAMD_SPF_MACRO_UNFINISHED, 0},
			{"%{", RSPAMD_SPF_MACRO_UNFINISHED, 0},
			{"%{d", RSPAMD_SPF_MACRO_UNFINISHED, 0},
			{"%{d2r-", RSPAMD_SPF_MACRO_UNFINISHED, 0},
			{"%{d}.%", RSPAMD_SPF_MACRO_UNFINISHED, 0},
			{"%{d}.%{d}.%{l", RSPAMD_SPF_MACRO_UNFINISHED, 0},
			{"%x", RSPAMD_SPF_MACRO_BAD_ESCAPE, 0},
			{"%(d)", RSPAMD_SPF_MACRO_BAD_ESCAPE, 0},
			{"%{d}.%d", RSPAMD_SPF_MACRO_BAD_ESCAPE, 0},
			{"%{}", RSPAMD_SPF_MACRO_BAD_CHAR, '}'},
			{"%{x}", RSPAMD_SPF_MACRO_BAD_CHAR, 'x'},
			{"%{2d}", RSPAMD_SPF_MACRO_BAD_CHAR, '2'},
			/* The name of a client is not looked up */
			{"%{p}", RSPAMD_SPF_MACRO_BAD_CHAR, 'p'},
			/* These are for the text of `exp` only */
			{"%{c}", RSPAMD_SPF_MACRO_BAD_CHAR, 'c'},
			{"%{r}", RSPAMD_SPF_MACRO_BAD_CHAR, 'r'},
			{"%{T}", RSPAMD_SPF_MACRO_BAD_CHAR, 'T'},
			{"%{d:}", RSPAMD_SPF_MACRO_BAD_CHAR, ':'},
			{"%{dd}", RSPAMD_SPF_MACRO_BAD_CHAR, 'd'},
			{"%{d %{l}", RSPAMD_SPF_MACRO_BAD_CHAR, ' '},
			/* The first of two errors */
			{"%{x}.%y", RSPAMD_SPF_MACRO_BAD_CHAR, 'x'},
		};

		for (const auto &c: bad) {
			const auto res = expand_macros(std::get<0>(c), rfc_values());

			CAPTURE(std::get<0>(c));
			REQUIRE_FALSE(res.has_value());
			CHECK(res.error().status == std::get<1>(c));
			CHECK(res.error().bad_char == std::get<2>(c));
		}
	}

	TEST_CASE("kinds of terms")
	{
		const std::vector<std::tuple<std::string_view, rspamd_spf_term_kind, std::string_view>> all{
			{"all", RSPAMD_SPF_TERM_ALL, ""},
			{"ALL", RSPAMD_SPF_TERM_ALL, ""},
			{"a", RSPAMD_SPF_TERM_A, ""},
			{"a:", RSPAMD_SPF_TERM_A, ""},
			{"a:example.com", RSPAMD_SPF_TERM_A, "example.com"},
			{"A:Example.Com", RSPAMD_SPF_TERM_A, "Example.Com"},
			{"mx", RSPAMD_SPF_TERM_MX, ""},
			{"mx:example.com", RSPAMD_SPF_TERM_MX, "example.com"},
			{"ptr", RSPAMD_SPF_TERM_PTR, ""},
			{"ptr:example.com", RSPAMD_SPF_TERM_PTR, "example.com"},
			{"exists:example.com", RSPAMD_SPF_TERM_EXISTS, "example.com"},
			{"exists:", RSPAMD_SPF_TERM_EXISTS, ""},
			{"include:example.com", RSPAMD_SPF_TERM_INCLUDE, "example.com"},
			{"include=example.com", RSPAMD_SPF_TERM_INCLUDE, "example.com"},
			{"include:a=b:c", RSPAMD_SPF_TERM_INCLUDE, "a=b:c"},
			{"redirect=example.com", RSPAMD_SPF_TERM_REDIRECT, "example.com"},
			{"redirect:example.com", RSPAMD_SPF_TERM_REDIRECT, "example.com"},
			{"redirect:a=b", RSPAMD_SPF_TERM_REDIRECT, "a=b"},
			{"exp=example.com", RSPAMD_SPF_TERM_EXP, "example.com"},
			{"v=spf1", RSPAMD_SPF_TERM_VERSION, "spf1"},
			/* All that starts with this letter is taken for a version */
			{"vendor=x", RSPAMD_SPF_TERM_VERSION, "x"},
			{"V", RSPAMD_SPF_TERM_VERSION, ""},
			/* A slash is a part of these domains */
			{"exists:example.com/24", RSPAMD_SPF_TERM_EXISTS, "example.com/24"},
			{"include:example.com/24", RSPAMD_SPF_TERM_INCLUDE, "example.com/24"},
			{"redirect=example.com/24", RSPAMD_SPF_TERM_REDIRECT, "example.com/24"},
		};

		for (const auto &c: all) {
			const auto term = parse_term(std::get<0>(c));

			CAPTURE(std::get<0>(c));
			CHECK(term.kind == std::get<1>(c));
			CHECK(term.error == RSPAMD_SPF_TERM_OK);
			CHECK(term.mech == SPF_PASS);
			CHECK(to_view(term.text) == std::get<0>(c));
			CHECK(to_view(term.value) == std::get<2>(c));
			CHECK(term.prefix_v4 == 32);
			CHECK(term.prefix_v6 == 128);
		}
	}

	TEST_CASE("unknown terms")
	{
		for (const std::string_view text: {"", "-", "--all", "allx", "all:", "all/24", "al", "ax", "a=example.com",
										   "mx=example.com", "mxx", "ptr/24", "ptr=example.com", "ip4", "ip4/24", "ip",
										   "ip5:1.2.3.4", "include", "include/24", "exists", "exists=example.com",
										   "redirect", "exp", "exp:example.com", " all", ":all", "unknown=1"}) {
			CAPTURE(text);
			CHECK(parse_term(text).kind == RSPAMD_SPF_TERM_UNKNOWN);
		}
	}

	TEST_CASE("qualifiers")
	{
		const std::vector<std::pair<std::string_view, spf_mech_t>> all{
			{"all", SPF_PASS},
			{"+all", SPF_PASS},
			{"-all", SPF_FAIL},
			{"~all", SPF_SOFT_FAIL},
			{"?all", SPF_NEUTRAL},
		};

		for (const auto &c: all) {
			const auto term = parse_term(c.first);

			CAPTURE(c.first);
			CHECK(term.kind == RSPAMD_SPF_TERM_ALL);
			CHECK(term.mech == c.second);
			CHECK(to_view(term.text) == "all");
			CHECK(is_all(c.first));
		}

		for (const std::string_view text: {"", "-", "a", "allx", "-all:", "--all", "all "}) {
			CAPTURE(text);
			CHECK_FALSE(is_all(text));
		}
	}

	TEST_CASE("prefix lengths of a and mx")
	{
		struct prefix_case {
			std::string_view prefix;
			unsigned int v4, v6;
		};
		const std::vector<prefix_case> good{
			{"", 32, 128},
			{"/24", 24, 128},
			{"//64", 32, 64},
			{"/24//64", 24, 64},
			{"/0//0", 0, 0},
			{"/32//128", 32, 128},
			{"/024//0064", 24, 64},
		};
		const std::vector<std::string_view> bad{
			"/", "//", "///", "/24/", "/24//", "/24/64", "///64", "//64/", "//64/24", "/33", "/129", "//129",
			"/24//129", "/33//64", "/x", "/24x", "/24//x", "/-1", "/+24", "/ 24", "/24 ", "/65536", "/4294967320",
			"//99999999999999999999999"};

		for (const std::string head: {"a", "a:", "a:example.com", "mx", "mx:", "mx:example.com"}) {
			for (const auto &c: good) {
				const auto text = head + std::string{c.prefix};
				const auto term = parse_term(text);

				CAPTURE(text);
				CHECK(term.error == RSPAMD_SPF_TERM_OK);
				CHECK(term.prefix_v4 == c.v4);
				CHECK(term.prefix_v6 == c.v6);
				CHECK(to_view(term.value) == (text.find("example") != std::string::npos ? "example.com" : ""));
			}
			for (const auto &c: bad) {
				const auto text = head + std::string{c};

				CAPTURE(text);
				CHECK(parse_term(text).error == RSPAMD_SPF_TERM_BAD_PREFIX);
			}
		}

		/* It has no length, and what looks like one is ignored */
		const auto ptr = parse_term("ptr:example.com/24");
		CHECK(ptr.error == RSPAMD_SPF_TERM_OK);
		CHECK(to_view(ptr.value) == "example.com");
		CHECK(ptr.prefix_v4 == 32);
	}

	TEST_CASE("ip4 and ip6")
	{
		for (const std::string head: {"ip4:", "ip4=", "ipv4:", "IP4:"}) {
			CAPTURE(head);
			const auto one = parse_term(head + "192.0.2.3");
			CHECK(one.kind == RSPAMD_SPF_TERM_IP4);
			CHECK(one.error == RSPAMD_SPF_TERM_OK);
			CHECK(std::equal(ip4.begin(), ip4.end(), one.addr));
			CHECK(one.prefix_v4 == 32);

			const auto text = head + "192.0.2.3/24";
			const auto net = parse_term(text);
			CHECK(net.error == RSPAMD_SPF_TERM_OK);
			CHECK(net.prefix_v4 == 24);
			CHECK(net.prefix_v6 == 128);
			CHECK(to_view(net.value) == "192.0.2.3");
		}
		for (const std::string head: {"ip6:", "ip6=", "ipv6:"}) {
			CAPTURE(head);
			const auto text = head + "2001:db8::cb01/32";
			const auto net = parse_term(text);
			CHECK(net.kind == RSPAMD_SPF_TERM_IP6);
			CHECK(net.error == RSPAMD_SPF_TERM_OK);
			CHECK(std::equal(ip6.begin(), ip6.end(), net.addr));
			CHECK(net.prefix_v4 == 32);
			CHECK(net.prefix_v6 == 32);
			CHECK(to_view(net.value) == "2001:db8::cb01");
		}

		/* The longest address */
		CHECK(parse_term("ip6:ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255").error == RSPAMD_SPF_TERM_OK);
		/* The rest after a blank is ignored */
		CHECK(parse_term("ip4:192.0.2.3/24\tx").error == RSPAMD_SPF_TERM_OK);

		for (const auto text: {"ip4:", "ip4:/24", "ip4:192.0.2", "ip4:192.0.2.256", "ip4:192.0.2.3.4", "ip4: 192.0.2.3",
							   "ip4:192.0.2.3 ", "ip4:example.com", "ip4:::1", "ip6:192.0.2.3", "ip6:", "ip6::",
							   "ip6:2001:db8::g", "ip6:fe80::1%eth0", "ip6:1:2:3:4:5:6:7:8:9",
							   "ip6:ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.2555"}) {
			CAPTURE(text);
			CHECK(parse_term(text).error == RSPAMD_SPF_TERM_BAD_ADDRESS);
		}
		for (const auto text: {"ip4:192.0.2.3/", "ip4:192.0.2.3/33", "ip4:192.0.2.3/24x", "ip4:192.0.2.3/x",
							   "ip4:192.0.2.3/-1", "ip4:192.0.2.3/+24", "ip4:192.0.2.3/ 24", "ip4:192.0.2.3//24",
							   "ip4:192.0.2.3/24/", "ip4:192.0.2.3/4294967320", "ip6:::1/129", "ip6:::1/",
							   "ip6:::1/-18446744073709551584"}) {
			CAPTURE(text);
			CHECK(parse_term(text).error == RSPAMD_SPF_TERM_BAD_PREFIX);
		}
	}

	TEST_CASE("names that are too long")
	{
		const std::string label(49, 'x');
		std::string name = "example.com"; /* 11 characters */

		while (name.size() < 211) {
			name = label + "." + name;
		}

		/* 211 and 42 more */
		const auto fits = std::string(41, 'y') + "." + name;
		REQUIRE(fits.size() == 253);
		const auto one_more = "y" + fits;

		for (const std::string head: {"a:", "mx:", "exists:", "include:", "redirect="}) {
			CAPTURE(head);
			const auto same = head + fits, cut = head + one_more, cut_twice = head + "z." + one_more;
			CHECK(to_view(parse_term(same).value) == fits);
			CHECK(to_view(parse_term(cut).value) == name);
			CHECK(to_view(parse_term(cut_twice).value) == name);
			/* The text is that of the record */
			CHECK(to_view(parse_term(cut).text) == cut);
		}

		/* A dot at the end does not count, and goes away from a name that is too long with it */
		const auto short_dot = "a:" + name + ".", fits_dot = "a:" + fits + ".", cut_dot = "a:" + one_more + ".";
		CHECK(to_view(parse_term(short_dot).value) == name + ".");
		CHECK(to_view(parse_term(fits_dot).value) == fits);
		const auto full_with_dot = "a:" + fits.substr(1) + ".";
		CHECK(to_view(parse_term(full_with_dot).value) == fits.substr(1) + ".");
		CHECK(to_view(parse_term(cut_dot).value) == name);

		/* A prefix length is not a part of the name */
		const auto with_prefix = "a:" + fits + "/24";
		CHECK(to_view(parse_term(with_prefix).value) == fits);

		/* This one is not asked for, but compared with a name */
		const auto ptr = "ptr:" + one_more;
		CHECK(to_view(parse_term(ptr).value) == one_more);

		/* There is nothing to cut at */
		const auto no_dots = "a:" + std::string(300, 'x');
		CHECK(parse_term(no_dots).value.len == 300);
	}

	TEST_CASE("versions")
	{
		for (const auto text: {"v=spf1", "v=spf1 ", "V=SPF1 a", "v=spf1 -all"}) {
			CAPTURE(text);
			CHECK(is_spf1(text));
		}
		for (const auto text: {"", "v=spf", "v=spf10", "v=spf1.0 -all", "v=spf1\t-all", " v=spf1", "v=spf2 -all", "spf2.0/pra"}) {
			CAPTURE(text);
			CHECK_FALSE(is_spf1(text));
		}

		const std::vector<std::tuple<std::string_view, std::string_view, bool>> good{
			{"v=spf1", "", false},
			{"v=spf1 -all", "-all", false},
			{"V=SPF1   a  -all", "a  -all", false},
			{"spf2.0/pra -all", "-all", false},
			{"SPF2.0/mfrom,PRA -all", "-all", false},
			{"spf2.0/mfrom", "", false},
			{"spf2.0/ -all", "-all", false},
			{"spf2.0/other -all", "other -all", false},
			{"spf2.", "", true},
			{"spf2.0 -all", "0 -all", true},
		};

		for (const auto &c: good) {
			const auto res = skip_version(std::get<0>(c));

			CAPTURE(std::get<0>(c));
			REQUIRE(res.has_value());
			CHECK(res->terms == std::get<1>(c));
			CHECK(res->bad_sender_id == std::get<2>(c));
		}
		for (const auto text: {"", "v=spf10 -all", "v=DKIM1", "spf2", "-all"}) {
			CAPTURE(text);
			CHECK_FALSE(skip_version(text).has_value());
		}
	}

	TEST_CASE("interface for C")
	{
		auto *pool = rspamd_mempool_new(rspamd_mempool_suggest_size(), "spf", 0);
		rspamd_spf_macro_values values{};
		rspamd_spf_expansion res;

		values.local_part = "user";
		values.helo = "";
		rspamd_spf_expand_macros(pool, &values, "%{l}.%{d}.%{i}.%{h}", &res);
		CHECK(res.status == RSPAMD_SPF_MACRO_EXPANDED);
		CHECK(std::string_view{res.text} == "user.unknown.127.0.0.1.");

		/* Each of the values is its own one */
		values.sender = "user@example.org";
		values.sender_domain = "example.org";
		values.cur_domain = "example.net";
		values.helo = "mx.example.com";
		rspamd_spf_expand_macros(pool, &values, "%{s} %{l} %{o} %{d} %{h}", &res);
		CHECK(std::string_view{res.text} == "user@example.org user example.org example.net mx.example.com");

		for (const auto &c: cases{
				 {"2001:db8::cb01", "2.0.0.1.0.d.b.8.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.c.b.0.1.ip6"},
				 {"192.0.2.3", "192.0.2.3.in-addr"},
				 /* As for a client that is not known */
				 {"/run/client.sock", "127.0.0.1.ip6"},
			 }) {
			const client_addr client{c.first};

			CAPTURE(c.first);
			values.addr = client.ptr;
			rspamd_spf_expand_macros(pool, &values, "%{i}.%{v}", &res);
			CHECK(std::string_view{res.text} == c.second);
		}
		values.addr = nullptr;

		rspamd_spf_expand_macros(pool, &values, "example.com", &res);
		CHECK(res.status == RSPAMD_SPF_MACRO_NONE);
		CHECK(res.text == nullptr);
		rspamd_spf_expand_macros(pool, &values, "%{l!}", &res);
		CHECK(res.status == RSPAMD_SPF_MACRO_BAD_CHAR);
		CHECK(res.bad_char == '!');
		CHECK(res.text == nullptr);

		gboolean bad_sender_id = TRUE;
		CHECK(std::string_view{rspamd_spf_skip_version("v=spf1 -all", &bad_sender_id)} == "-all");
		CHECK_FALSE(bad_sender_id);
		CHECK(rspamd_spf_skip_version("v=spf2 -all", &bad_sender_id) == nullptr);
		CHECK_FALSE(bad_sender_id);

		rspamd_mempool_delete(pool);
	}

	TEST_CASE("records with macros are not cached")
	{
		/* Never destroyed: librdns does not free the replies that it is given */
		static auto &zone = *new resolver;
		const client_addr client{"192.0.2.3"};

		zone.add_txt("plain.example.com", "v=spf1 a:host.example.com -all", 3600);
		zone.add_a("host.example.com", "192.0.2.3", 7200);
		zone.add_txt("macro.example.com", "v=spf1 exists:%{l}.host.example.com -all", 3600);
		zone.add_a("user.host.example.com", "192.0.2.3", 7200);
		zone.add_txt("included.example.com", "v=spf1 include:macro.example.com -all", 3600);
		zone.add_txt("malformed.example.com", "v=spf1 a:%{l}.%{x} a:%{l}.%l a:%{l}.%{l -all", 3600);

		const auto plain = zone.resolve("plain.example.com", client.ptr);
		CHECK(plain.ttl == 3600);
		CHECK(plain.flags == 0);
		CHECK(plain.terms == std::vector<std::string>{"a:host.example.com", "all"});

		/* The result for another sender can be different */
		const auto macro = zone.resolve("macro.example.com", client.ptr);
		CHECK(macro.ttl == 0);
		CHECK(macro.terms == std::vector<std::string>{"exists:user.host.example.com", "all"});
		CHECK(zone.resolve("included.example.com", client.ptr).ttl == 0);

		/* Malformed macros are not expanded */
		const auto malformed = zone.resolve("malformed.example.com", client.ptr);
		CHECK(malformed.ttl == 3600);
		CHECK(malformed.terms == std::vector<std::string>{"all"});

		/* Nothing is asked for without an address, and nothing matches but `all` */
		const auto unresolved = zone.resolve("macro.example.com", nullptr);
		CHECK(unresolved.ttl == 0);
		CHECK(unresolved.terms == std::vector<std::string>{"exists:%{l}.host.example.com", "all"});
	}
}

#endif
