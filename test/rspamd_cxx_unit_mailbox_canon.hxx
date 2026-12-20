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

#ifndef RSPAMD_RSPAMD_CXX_UNIT_MAILBOX_CANON_HXX
#define RSPAMD_RSPAMD_CXX_UNIT_MAILBOX_CANON_HXX

#define DOCTEST_CONFIG_IMPLEMENTATION_IN_DLL
#include "doctest/doctest.h"

#include "libserver/mailbox_canon.hxx"

#include <array>
#include <cstring>
#include <string>
#include <string_view>
#include <tuple>
#include <vector>

namespace mailbox_canon_test {

using namespace rspamd::mailbox;
using namespace std::string_view_literals;

/* Canonical form of an address string, "<none>" without a local part */
inline auto canon(std::string_view addr, const canon_options &opts = {}) -> std::string
{
	std::string out;
	canon_result res;
	const auto [local, domain] = split_address(addr);

	if (!canon_mailbox(local, domain, opts, out, res)) {
		return "<none>";
	}

	return out;
}

inline auto tags_of(std::string_view addr, const canon_options &opts = {})
	-> std::vector<std::string>
{
	std::string out;
	canon_result res;
	std::vector<std::string> tags;
	const auto [local, domain] = split_address(addr);

	if (canon_mailbox(local, domain, opts, out, res)) {
		for_each_tag(res, opts.tag_delimiters, [&](std::string_view tag) {
			tags.emplace_back(tag);
		});
	}

	return tags;
}

/* A fold for the tests: counts the calls and checks what it is given */
struct fold_state {
	int calls = 0;
	std::string seen;
};

inline auto test_fold(std::string_view domain, void *ud) -> std::string_view
{
	auto *st = static_cast<fold_state *>(ud);

	if (st != nullptr) {
		st->calls++;
		st->seen = domain;
	}

	if (domain == "googlemail.com"sv) {
		return "gmail.com"sv;
	}
	if (domain == "alias.test"sv) {
		return "Primary.Test"sv;
	}
	if (domain == "gmail.com"sv) {
		/* The result of a fold is never folded again */
		return {};
	}
	if (domain == "moved.test"sv) {
		return "gmail.com"sv;
	}
	if (domain == "short.test"sv) {
		return "a-much-longer-canonical-domain.example.test"sv;
	}
	if (domain == "same.test"sv) {
		return "SAME.test"sv;
	}

	return {};
}

inline auto c_test_fold(const char *domain, gsize len, gsize *outlen, void *ud) -> const char *
{
	const auto res = test_fold(std::string_view{domain, len}, ud);

	if (res.empty()) {
		return nullptr;
	}

	*outlen = res.size();

	return res.data();
}

inline auto c_only_example_is_dotless(const char *domain, gsize len, void *) -> gboolean
{
	return std::string_view{domain, len} == "example.com"sv;
}

}// namespace mailbox_canon_test

TEST_SUITE("mailbox_canon")
{
	using namespace mailbox_canon_test;

	TEST_CASE("split_address cuts at the last @")
	{
		std::string_view l, d;

		std::tie(l, d) = split_address("user@example.com");
		CHECK(l == "user");
		CHECK(d == "example.com");

		std::tie(l, d) = split_address("a@b@example.com");
		CHECK(l == "a@b");
		CHECK(d == "example.com");

		std::tie(l, d) = split_address("nodomain");
		CHECK(l == "nodomain");
		CHECK(d.empty());

		std::tie(l, d) = split_address("user@");
		CHECK(l == "user");
		CHECK(d.empty());

		std::tie(l, d) = split_address("@example.com");
		CHECK(l.empty());
		CHECK(d == "example.com");

		std::tie(l, d) = split_address("");
		CHECK(l.empty());
		CHECK(d.empty());
	}

	TEST_CASE("lowercase, tag and dots with the defaults")
	{
		CHECK(canon("user@example.com") == "user@example.com");
		CHECK(canon("User@Example.COM") == "user@example.com");
		CHECK(canon("user+tag@example.com") == "user@example.com");
		CHECK(canon("First.Last+Tag@Example.com") == "first.last@example.com");
		CHECK(canon("first.last@gmail.com") == "firstlast@gmail.com");
		CHECK(canon("F.i.r.s.t+x@GMail.com") == "first@gmail.com");
		CHECK(canon("first.last+a+b@googlemail.com") == "firstlast@googlemail.com");
		/* Not a registered domain of the dotless list */
		CHECK(canon("first.last@mail.gmail.com") == "first.last@mail.gmail.com");
		CHECK(canon("first.last@gmail.com.") == "first.last@gmail.com.");
	}

	TEST_CASE("the parts and the flags of a result")
	{
		std::string out;
		canon_result res;

		REQUIRE(canon_mailbox("First.Last+News", "GMail.com", {}, out, res));
		CHECK(res.canonical == "firstlast@gmail.com");
		CHECK(res.local == "firstlast");
		CHECK(res.domain == "gmail.com");
		CHECK(res.tags == "News");
		CHECK(res.tag_stripped());
		CHECK(res.dots_removed());
		CHECK_FALSE(res.domain_folded());
		CHECK((res.flags & RSPAMD_MAILBOX_CANON_LOWERCASED) != 0);
		CHECK(res.changed());
		/* The views are views of the output */
		CHECK(res.canonical.data() == out.data());
		CHECK(out == "firstlast@gmail.com");
		CHECK(out.c_str()[out.size()] == '\0');

		REQUIRE(canon_mailbox("user", "example.com", {}, out, res));
		CHECK(res.canonical == "user@example.com");
		CHECK(res.flags == 0);
		CHECK_FALSE(res.changed());
		CHECK_FALSE(res.tag_stripped());

		REQUIRE(canon_mailbox("user", "Example.com", {}, out, res));
		CHECK(res.flags == RSPAMD_MAILBOX_CANON_LOWERCASED);

		REQUIRE(canon_mailbox("user+", "example.com", {}, out, res));
		CHECK(res.canonical == "user@example.com");
		CHECK(res.flags == RSPAMD_MAILBOX_CANON_TAG_STRIPPED);
		CHECK(res.tags.empty());

		/* Case of the tag does not count as a change of case */
		REQUIRE(canon_mailbox("user+TAG", "example.com", {}, out, res));
		CHECK(res.flags == RSPAMD_MAILBOX_CANON_TAG_STRIPPED);
		CHECK(res.tags == "TAG");
	}

	TEST_CASE("tags are reported as written")
	{
		using v = std::vector<std::string>;

		CHECK(tags_of("user@example.com").empty());
		CHECK(tags_of("user+tag@example.com") == v{"tag"});
		CHECK(tags_of("user+a+b@example.com") == v{"a", "b"});
		CHECK(tags_of("user+@example.com") == v{""});
		CHECK(tags_of("user++a@example.com") == v{"", "a"});
		CHECK(tags_of("user+a+@example.com") == v{"a", ""});
		CHECK(tags_of("user+Tag.One@example.com") == v{"Tag.One"});
		/* Dots are dropped from the local part only, not from the tag */
		CHECK(tags_of("u.ser+t.ag@gmail.com") == v{"t.ag"});
		CHECK(canon("u.ser+t.ag@gmail.com") == "user@gmail.com");
	}

	TEST_CASE("a delimiter in the first position is not a tag")
	{
		CHECK(canon("+tag@example.com") == "+tag@example.com");
		CHECK(canon("+a+b@example.com") == "+a+b@example.com");
		CHECK(tags_of("+a+b@example.com").empty());
		CHECK(canon("+@example.com") == "+@example.com");
		/* The first position is taken after the dots are dropped */
		CHECK(canon(".+tag@gmail.com") == "+tag@gmail.com");
		CHECK(canon("+.@gmail.com") == "+@gmail.com");
		CHECK(canon(".+tag@example.com") == ".@example.com");
	}

	TEST_CASE("a local part is never emptied")
	{
		std::string out;
		canon_result res;

		CHECK(canon("...@gmail.com") == "...@gmail.com");
		CHECK(canon(".@googlemail.com") == ".@googlemail.com");
		REQUIRE(canon_mailbox("..", "gmail.com", {}, out, res));
		CHECK(res.flags == 0);
		CHECK(res.local == "..");
	}

	TEST_CASE("empty local part has no canonical form")
	{
		std::string out = "stale";
		canon_result res;
		char buf[64];

		CHECK(canon("@example.com") == "<none>");
		CHECK(canon("") == "<none>");
		CHECK_FALSE(canon_mailbox("", "example.com", {}, out, res));
		CHECK(out.empty());
		CHECK(canon_mailbox("", "example.com", {}, buf, sizeof(buf), res) == canon_status::no_local);
		CHECK(res.canonical.empty());
	}

	TEST_CASE("no domain")
	{
		std::string out;
		canon_result res;

		CHECK(canon("nodomain") == "nodomain@");
		CHECK(canon("NoDomain+tag") == "nodomain@");
		CHECK(canon("user@") == "user@");
		/* No domain is not a dotless domain */
		CHECK(canon("first.last") == "first.last@");

		REQUIRE(canon_mailbox("Login+x", "", {}, out, res));
		CHECK(res.local == "login");
		CHECK(res.domain.empty());
		CHECK(res.tags == "x");
	}

	TEST_CASE("quoted local parts are plain bytes")
	{
		CHECK(canon("\"John Doe\"@Example.com") == "\"john doe\"@example.com");
		CHECK(canon("\"user\"@example.com") == "\"user\"@example.com");
		CHECK(canon("\"user\"@example.com") != canon("user@example.com"));
		CHECK(canon("\"a+b\"@example.com") == "\"a@example.com");
		CHECK(canon("\"a.b\"@gmail.com") == "\"ab\"@gmail.com");
		CHECK(canon("\"a@b\"@example.com") == "\"a@b\"@example.com");
		CHECK(canon("a\\+b@example.com") == "a\\@example.com");
	}

	TEST_CASE("non-ASCII local parts: ASCII case only, bytes kept")
	{
		/* "Ünï" + "Code" */
		CHECK(canon("\xc3\x9cn\xc3\xaf"
					"Code@example.com") == "\xc3\x9cn\xc3\xaf"
										   "code@example.com");
		/* Uppercase and lowercase U-umlaut stay different keys */
		CHECK(canon("\xc3\x9c@example.com") != canon("\xc3\xbc@example.com"));
		/* Cyrillic with a tag and with dots in a dotless domain */
		CHECK(canon("\xd0\xbf\xd0\xbe\xd1\x87\xd1\x82\xd0\xb0+tag@example.com") ==
			  "\xd0\xbf\xd0\xbe\xd1\x87\xd1\x82\xd0\xb0@example.com");
		CHECK(canon("\xd0\xbf.\xd0\xbe@gmail.com") == "\xd0\xbf\xd0\xbe@gmail.com");
		/* Not valid UTF-8, a zero byte: copied, not interpreted */
		CHECK(canon("a\xff\xfe"
					"B@example.com") == "a\xff\xfe"
										"b@example.com");
		CHECK(canon(std::string_view{"A\0B@example.com", 15}) ==
			  std::string{"a\0b@example.com", 15});
	}

	TEST_CASE("IDN domains are not converted")
	{
		CHECK(canon("user@XN--Bcher-KVA.example") == "user@xn--bcher-kva.example");
		/* U-label: bytes kept, ASCII letters lowercased */
		CHECK(canon("user@B\xc3\xbc"
					"cher.Example") == "user@b\xc3\xbc"
									   "cher.example");
		CHECK(canon("user@b\xc3\xbc"
					"cher.example") != canon("user@xn--bcher-kva.example"));
	}

	TEST_CASE("tag delimiters option")
	{
		canon_options opts;

		opts.tag_delimiters = "+-";
		CHECK(canon("user-tag@example.com", opts) == "user@example.com");
		CHECK(canon("user+tag@example.com", opts) == "user@example.com");
		CHECK(canon("a-b+c@example.com", opts) == "a@example.com");
		CHECK(tags_of("a-b+c-d@example.com", opts) ==
			  std::vector<std::string>{"b", "c", "d"});
		CHECK(canon("-user@example.com", opts) == "-user@example.com");

		opts.tag_delimiters = "";
		CHECK(canon("user+tag@example.com", opts) == "user+tag@example.com");
		CHECK(canon("u.ser+tag@gmail.com", opts) == "user+tag@gmail.com");
		CHECK(tags_of("user+tag@example.com", opts).empty());

		opts.tag_delimiters = "=";
		CHECK(canon("user+tag=x@example.com", opts) == "user+tag@example.com");
	}

	TEST_CASE("dotless domains option")
	{
		static constexpr std::array<std::string_view, 2> mine{"Example.COM"sv, "dotless.test"sv};
		canon_options opts;

		opts.dotless_domains = mine;
		CHECK(canon("a.b@example.com", opts) == "ab@example.com");
		CHECK(canon("a.b@EXAMPLE.com", opts) == "ab@example.com");
		CHECK(canon("a.b@dotless.test", opts) == "ab@dotless.test");
		CHECK(canon("a.b@gmail.com", opts) == "a.b@gmail.com");

		opts.dotless_domains = {};
		CHECK(canon("a.b+c@gmail.com", opts) == "a.b@gmail.com");
	}

	TEST_CASE("equivalent domain fold")
	{
		fold_state st;
		canon_options opts;
		std::string out;
		canon_result res;

		/* No fold unless the caller gives one */
		CHECK(canon("user@googlemail.com") == "user@googlemail.com");

		opts.fold = test_fold;
		opts.fold_ud = &st;

		REQUIRE(canon_mailbox("User", "GoogleMail.com", opts, out, res));
		CHECK(out == "user@gmail.com");
		CHECK(res.domain == "gmail.com");
		CHECK(res.domain_folded());
		/* Asked once, with the lowercased domain */
		CHECK(st.calls == 1);
		CHECK(st.seen == "googlemail.com");

		/* The result of the fold is lowercased */
		CHECK(canon("user+x@Alias.Test", opts) == "user@primary.test");
		/* Dots are judged by the folded domain */
		CHECK(canon("a.b@moved.test", opts) == "ab@gmail.com");
		CHECK(canon("a.b@googlemail.com", opts) == "ab@gmail.com");

		/* A fold to the same domain is not a fold */
		REQUIRE(canon_mailbox("user", "same.test", opts, out, res));
		CHECK(out == "user@same.test");
		CHECK(res.flags == 0);

		/* No domain: nothing to ask */
		st.calls = 0;
		CHECK(canon("user", opts) == "user@");
		CHECK(st.calls == 0);
	}

	TEST_CASE("a fold that makes the domain longer")
	{
		canon_options opts;
		std::string out;
		canon_result res;
		char buf[64];
		const auto expected = "user@a-much-longer-canonical-domain.example.test"sv;

		opts.fold = test_fold;

		REQUIRE(canon_mailbox("User+tag", "Short.Test", opts, out, res));
		CHECK(out == expected);
		CHECK(res.tags == "tag");

		/* A buffer that fits the input but not the folded domain */
		char small[20];
		CHECK(canon_mailbox("User+tag", "Short.Test", opts, small, sizeof(small), res) ==
			  canon_status::no_space);
		CHECK(res.needed == "User+tag"sv.size() + 1 + expected.size() - "user@"sv.size() + 1);
		REQUIRE(res.needed <= sizeof(buf));
		CHECK(canon_mailbox("User+tag", "Short.Test", opts, buf, res.needed, res) ==
			  canon_status::ok);
		CHECK(res.canonical == expected);
	}

	TEST_CASE("buffer variant: sizes and termination")
	{
		char buf[32];
		canon_result res;
		const auto local = "First.Last+x"sv;
		const auto domain = "GMAIL.com"sv;
		const auto enough = local.size() + domain.size() + 2;

		std::memset(buf, '#', sizeof(buf));
		CHECK(canon_mailbox(local, domain, {}, buf, enough - 1, res) == canon_status::no_space);
		CHECK(res.needed == enough);
		CHECK(res.canonical.empty());
		/* Nothing is written into a buffer that is too small */
		CHECK(buf[0] == '#');

		REQUIRE(canon_mailbox(local, domain, {}, buf, enough, res) == canon_status::ok);
		CHECK(res.canonical == "firstlast@gmail.com");
		CHECK(res.canonical.data() == buf);
		CHECK(buf[res.canonical.size()] == '\0');
		/* Nothing past the size that was promised */
		CHECK(buf[enough] == '#');

		CHECK(canon_mailbox(local, domain, {}, nullptr, 0, res) == canon_status::no_space);
	}

	TEST_CASE("keep_case keeps the input case")
	{
		canon_options opts;
		std::string out;
		canon_result res;

		opts.keep_case = true;
		opts.fold = test_fold;

		REQUIRE(canon_mailbox("First.Last+Tag", "GMail.com", opts, out, res));
		CHECK(out == "FirstLast@GMail.com");
		CHECK(res.flags == (RSPAMD_MAILBOX_CANON_TAG_STRIPPED | RSPAMD_MAILBOX_CANON_DOTS_REMOVED));

		REQUIRE(canon_mailbox("User", "Example.COM", opts, out, res));
		CHECK(out == "User@Example.COM");
		CHECK(res.flags == 0);

		/* A folded domain is always the lowercased equivalent */
		REQUIRE(canon_mailbox("A.B", "GoogleMail.COM", opts, out, res));
		CHECK(out == "AB@gmail.com");
		CHECK(res.domain_folded());
	}

	TEST_CASE("memory pool variant")
	{
		auto *pool = rspamd_mempool_new(rspamd_mempool_suggest_size(), "mailbox_canon", 0);
		canon_result res;

		REQUIRE(canon_mailbox("First.Last+x", "Example.com", {}, pool, res));
		CHECK(res.canonical == "first.last@example.com");
		CHECK(std::strlen(res.canonical.data()) == res.canonical.size());
		CHECK_FALSE(canon_mailbox("", "example.com", {}, pool, res));

		rspamd_mempool_delete(pool);
	}

	TEST_CASE("canon_domain")
	{
		canon_options opts;
		std::string out;
		fold_state st;

		CHECK(canon_domain("Example.COM", opts, out) == RSPAMD_MAILBOX_CANON_LOWERCASED);
		CHECK(out == "example.com");
		CHECK(canon_domain("example.com", opts, out) == 0);
		CHECK(out == "example.com");
		CHECK(canon_domain("", opts, out) == 0);
		CHECK(out.empty());
		/* No fold by default */
		CHECK(canon_domain("googlemail.com", opts, out) == 0);
		CHECK(out == "googlemail.com");

		opts.fold = test_fold;
		opts.fold_ud = &st;
		CHECK(canon_domain("GoogleMail.COM", opts, out) == RSPAMD_MAILBOX_CANON_DOMAIN_FOLDED);
		CHECK(out == "gmail.com");
		CHECK(st.seen == "googlemail.com");
		CHECK(canon_domain("Short.test", opts, out) == RSPAMD_MAILBOX_CANON_DOMAIN_FOLDED);
		CHECK(out == "a-much-longer-canonical-domain.example.test");
		CHECK(canon_domain("alias.test", opts, out) == RSPAMD_MAILBOX_CANON_DOMAIN_FOLDED);
		CHECK(out == "primary.test");

		char buf[16];
		std::string_view view;
		std::size_t needed = 0;
		unsigned int flags = 0;

		CHECK(canon_domain("Example.COM", opts, buf, 11, view, needed, &flags) == canon_status::no_space);
		CHECK(needed == 12);
		CHECK(canon_domain("Example.COM", opts, buf, 12, view, needed, &flags) == canon_status::ok);
		CHECK(view == "example.com");
		CHECK(buf[11] == '\0');
		CHECK(flags == RSPAMD_MAILBOX_CANON_LOWERCASED);
		CHECK(canon_domain("short.test", opts, buf, sizeof(buf), view, needed) == canon_status::no_space);
		CHECK(needed == "a-much-longer-canonical-domain.example.test"sv.size() + 1);

		opts.keep_case = true;
		CHECK(canon_domain("Example.COM", opts, out) == 0);
		CHECK(out == "Example.COM");
		CHECK(canon_domain("GoogleMail.COM", opts, out) == RSPAMD_MAILBOX_CANON_DOMAIN_FOLDED);
		CHECK(out == "gmail.com");
	}

	TEST_CASE("C interface")
	{
		struct rspamd_mailbox_canon_result res;
		struct rspamd_mailbox_canon_opts opts;
		char buf[64];
		const char *local, *domain;
		gsize local_len, domain_len;

		const auto addr = "First.Last+a+B@GoogleMail.com"sv;

		rspamd_mailbox_split(addr.data(), addr.size(), &local, &local_len, &domain, &domain_len);
		CHECK(std::string_view{local, local_len} == "First.Last+a+B");
		CHECK(std::string_view{domain, domain_len} == "GoogleMail.com");

		/* Defaults */
		REQUIRE(rspamd_mailbox_canon_buf(local, local_len, domain, domain_len, nullptr,
										 buf, sizeof(buf), &res) == RSPAMD_MAILBOX_CANON_OK);
		CHECK(std::string_view{res.canon, res.canon_len} == "firstlast@googlemail.com");
		CHECK(std::strlen(res.canon) == res.canon_len);
		CHECK(std::string_view{res.local, res.local_len} == "firstlast");
		CHECK(std::string_view{res.domain, res.domain_len} == "googlemail.com");
		CHECK(std::string_view{res.tags, res.tags_len} == "a+B");
		CHECK(res.flags == (RSPAMD_MAILBOX_CANON_TAG_STRIPPED | RSPAMD_MAILBOX_CANON_DOTS_REMOVED |
							RSPAMD_MAILBOX_CANON_LOWERCASED));

		/* Tag iteration */
		std::vector<std::string> tags;
		gsize pos = 0, tag_len;
		const char *tag;

		while (rspamd_mailbox_next_tag(res.tags, res.tags_len, nullptr, &pos, &tag, &tag_len)) {
			tags.emplace_back(tag, tag_len);
		}
		CHECK(tags == std::vector<std::string>{"a", "B"});

		/* Callbacks and flags */
		std::memset(&opts, 0, sizeof(opts));
		opts.tag_delimiters = "-";
		opts.fold = c_test_fold;
		opts.is_dotless = c_only_example_is_dotless;
		opts.flags = RSPAMD_MAILBOX_CANON_KEEP_CASE;

		REQUIRE(rspamd_mailbox_canon_buf("A.b-C+d-", 8, "GoogleMail.com", 14, &opts,
										 buf, sizeof(buf), &res) == RSPAMD_MAILBOX_CANON_OK);
		/* gmail.com is not dotless for this caller */
		CHECK(std::string_view{res.canon, res.canon_len} == "A.b@gmail.com");
		tags.clear();
		pos = 0;
		while (rspamd_mailbox_next_tag(res.tags, res.tags_len, opts.tag_delimiters, &pos, &tag, &tag_len)) {
			tags.emplace_back(tag, tag_len);
		}
		CHECK(tags == std::vector<std::string>{"C+d", ""});

		REQUIRE(rspamd_mailbox_canon_buf("a.b", 3, "Example.com", 11, &opts,
										 buf, sizeof(buf), &res) == RSPAMD_MAILBOX_CANON_OK);
		CHECK(std::string_view{res.canon, res.canon_len} == "ab@Example.com");
		/* No tag: nothing to walk over */
		CHECK(res.tags == nullptr);
		pos = 0;
		CHECK_FALSE(rspamd_mailbox_next_tag(res.tags, res.tags_len, nullptr, &pos, &tag, &tag_len));

		/* Statuses */
		CHECK(rspamd_mailbox_canon_buf("", 0, "example.com", 11, nullptr,
									   buf, sizeof(buf), &res) == RSPAMD_MAILBOX_CANON_NO_LOCAL);
		CHECK(rspamd_mailbox_canon_buf("user", 4, "example.com", 11, nullptr,
									   buf, 16, &res) == RSPAMD_MAILBOX_CANON_NO_SPACE);
		CHECK(res.needed == 17);
		CHECK(rspamd_mailbox_canon_buf("user", 4, "example.com", 11, nullptr,
									   buf, 17, &res) == RSPAMD_MAILBOX_CANON_OK);

		/* Domain alone */
		const char *out;
		gsize outlen;
		unsigned int flags;

		opts.flags = 0;
		REQUIRE(rspamd_mailbox_canon_domain_buf("GoogleMail.COM", 14, &opts, buf, sizeof(buf),
												&out, &outlen, &flags) == RSPAMD_MAILBOX_CANON_OK);
		CHECK(std::string_view{out, outlen} == "gmail.com");
		CHECK(flags == RSPAMD_MAILBOX_CANON_DOMAIN_FOLDED);
		CHECK(rspamd_mailbox_canon_domain_buf("short.test", 10, &opts, buf, 20,
											  &out, &outlen, nullptr) == RSPAMD_MAILBOX_CANON_NO_SPACE);
		CHECK(out == nullptr);
		CHECK(outlen == "a-much-longer-canonical-domain.example.test"sv.size() + 1);

		/* Pool */
		auto *pool = rspamd_mempool_new(rspamd_mempool_suggest_size(), "mailbox_canon", 0);

		CHECK(rspamd_mailbox_canon_pool("User+x", 6, "Example.com", 11, nullptr, pool, &res));
		CHECK(std::string_view{res.canon, res.canon_len} == "user@example.com");
		CHECK_FALSE(rspamd_mailbox_canon_pool("", 0, "example.com", 11, nullptr, pool, &res));
		rspamd_mempool_delete(pool);
	}
}

#endif
