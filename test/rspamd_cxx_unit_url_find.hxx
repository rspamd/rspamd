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

/* URL discovery in free text: the scanned buffer is length-delimited */

#ifndef RSPAMD_RSPAMD_CXX_UNIT_URL_FIND_HXX
#define RSPAMD_RSPAMD_CXX_UNIT_URL_FIND_HXX

#define DOCTEST_CONFIG_IMPLEMENTATION_IN_DLL
#include "doctest/doctest.h"

#include "libserver/url.h"
#include "libutil/mem_pool.h"

#include <algorithm>
#include <cstring>
#include <ctime>
#include <iterator>
#include <memory>
#include <random>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

struct url_find_hit {
	std::string url;
	gsize start;
	gsize end;
};

static gboolean
url_find_collect_cb(struct rspamd_url *u, gsize start, gsize end, gpointer ud)
{
	auto *hits = static_cast<std::vector<url_find_hit> *>(ud);

	hits->push_back({std::string{u->string, u->urllen}, start, end});

	return TRUE;
}

/* rspamd_url_find_single initialises the default scanner on its first use */
static void
url_find_ensure_scanner(rspamd_mempool_t *pool)
{
	std::vector<url_find_hit> hits;

	rspamd_url_find_single(pool, " ", 1, RSPAMD_URL_FIND_ALL,
						   url_find_collect_cb, &hits);
}

}// namespace

TEST_SUITE("url_find")
{
	TEST_CASE("file scheme at the end of a non NUL-terminated text")
	{
		auto *pool = rspamd_mempool_new(rspamd_mempool_suggest_size(), "url_find", 0);
		url_find_ensure_scanner(pool);

		for (const std::string text: {"file://", "file:\\\\", "see file://", "file:///", "file:\\\\/"}) {
			CAPTURE(text);
			const auto len = text.size();
			/* An exact-size heap copy, as a text part buffer can be */
			auto buf = std::make_unique<char[]>(len);
			memcpy(buf.get(), text.data(), len);
			std::vector<url_find_hit> hits;

			rspamd_url_find_single(pool, buf.get(), len, RSPAMD_URL_FIND_ALL,
								   url_find_collect_cb, &hits);
			rspamd_url_find_multiple(pool, buf.get(), len, RSPAMD_URL_FIND_ALL,
									 nullptr, url_find_collect_cb, &hits, nullptr);

			for (const auto &h: hits) {
				CAPTURE(h.url);
				CHECK(h.start < h.end);
				CHECK(h.end <= len);
			}
		}

		rspamd_mempool_delete(pool);
	}

	TEST_CASE("file scheme does not take the byte past the text end")
	{
		auto *pool = rspamd_mempool_new(rspamd_mempool_suggest_size(), "url_find", 0);
		url_find_ensure_scanner(pool);

		for (const std::string text: {"file://", "file:\\\\", "see file://"}) {
			CAPTURE(text);
			const auto len = text.size();
			/* The bytes past the scanned length are a '/' and an opening brace */
			std::string storage{text};
			storage += "/(";
			char *url_str = nullptr;
			goffset url_pos = -1;

			if (rspamd_url_find(pool, storage.data(), len, &url_str,
								RSPAMD_URL_FIND_ALL, &url_pos, nullptr) &&
				url_str != nullptr) {
				const std::string found{url_str};
				CAPTURE(found);
				CHECK(url_pos >= 0);
				CHECK((gsize) url_pos + strlen(url_str) <= len);
			}
		}

		/* A file url that fits in the text is still found */
		const std::string text{"file:///etc/passwd"};
		char *url_str = nullptr;
		goffset url_pos = -1;

		REQUIRE(rspamd_url_find(pool, text.data(), text.size(), &url_str,
								RSPAMD_URL_FIND_ALL, &url_pos, nullptr));
		CHECK(url_pos == 0);
		CHECK(url_str != nullptr);

		rspamd_mempool_delete(pool);
	}

	TEST_CASE("port at the end of the text")
	{
		auto *pool = rspamd_mempool_new(rspamd_mempool_suggest_size(), "url_find", 0);
		url_find_ensure_scanner(pool);

		for (const std::string text: {"http://example.com:8080", "http://user@example.com:8080", "http://[::1]:8080"}) {
			CAPTURE(text);
			/* The digits past the scanned length are not a part of the port */
			const std::string storage = text + "8080";
			std::vector<url_find_hit> hits;

			rspamd_url_find_multiple(pool, storage.data(), text.size(), RSPAMD_URL_FIND_ALL,
									 nullptr, url_find_collect_cb, &hits, nullptr);
			REQUIRE(hits.size() == 1);
			CHECK(hits[0].url == text);
		}

		rspamd_mempool_delete(pool);
	}

	TEST_CASE("url at the start of a text")
	{
		auto *pool = rspamd_mempool_new(rspamd_mempool_suggest_size(), "url_find", 0);
		url_find_ensure_scanner(pool);

		/* Both functions give the same url, or nothing if the first url is not at the start */
		auto same = [&](const std::string &text, bool &found) {
			char *first = nullptr, *at_start = nullptr;
			goffset pos = -1;

			found = rspamd_url_find(pool, text.data(), text.size(), &first,
									RSPAMD_URL_FIND_ALL, &pos, nullptr) &&
					pos == 0;

			return rspamd_url_find_at_start(pool, text.data(), text.size(), &at_start) == found &&
				   (!found || std::string_view{first} == at_start);
		};

		const std::vector<std::string> pieces{
			"http://", "http:", "https://", "www.", "ftp.", "tel:1", "mailto:", "file:///", "@", "@b.com",
			"a@b.com", "a.com", "b.co.uk/x", "com", "://", ":", "/", "?", ".", "a", "1", "-", "'", "\"",
			"(", ">", " ", "\n", "\xc3\xa9", "\xc2\xa0"};
		std::mt19937 rnd{42};
		auto random = [&](std::size_t n) { return static_cast<std::size_t>(rnd() % n); };
		std::size_t nfound = 0, nlong = 0;

		for (auto i = 0; i < 2000; i++) {
			std::string text;

			for (auto n = random(8) + 1; n > 0; n--) {
				const auto &piece = pieces[random(pieces.size())];
				/* Some pieces are repeated, around the lengths that matter to the search */
				auto len = random(3) > 0 ? 1 : (random(2) > 0 ? 230 + random(320) : random(1500));

				do {
					text += piece;
					len -= std::min(len, piece.size());
				} while (len > 0);
			}

			auto found = false;
			CAPTURE(text);
			REQUIRE(same(text, found));
			nfound += found;
			nlong += found && text.find('@') != std::string::npos && text.find('@') > 600;
		}

		/* The texts are not only the ones without an url */
		CHECK(nfound > 100);
		CHECK(nlong > 5);

		rspamd_mempool_delete(pool);
	}

	TEST_CASE("many urls in one token")
	{
		auto *pool = rspamd_mempool_new(rspamd_mempool_suggest_size(), "url_find", 0);
		url_find_ensure_scanner(pool);

		auto find = [&](const std::string &text) {
			std::vector<url_find_hit> hits;
			std::vector<std::string> res;

			rspamd_url_find_multiple(pool, text.data(), text.size(), RSPAMD_URL_FIND_ALL,
									 nullptr, url_find_collect_cb, &hits, nullptr);
			std::transform(hits.begin(), hits.end(), std::back_inserter(res),
						   [](const auto &h) { return h.url; });

			return res;
		};
		using urls = std::vector<std::string>;

		/* What one candidate has read is used for the next ones: each of them has the right end */
		CHECK(find("http://a.com/http://b.com/x y") == urls{"http://a.com/http:/b.com/x"});
		CHECK(find("http:///http://b.com/x#1?2 y") == urls{"http://b.com/x#1?2"});
		CHECK(find("http://a.com:0/http://b.com:0/http://c.com/x\"") == urls{"http://c.com/x"});
		CHECK(find("http://a.com:x@b.com:0/\xc3\xa9www.c@d.com:80/p?q") == urls{"mailto:x@b.com", "http://www.c@d.com:80/p?q"});
		CHECK(find("\xc3\xa9www.a@\xc3\xa9www.b@c.com//x)") == urls{"http://www.a@\xc3\xa9www.b@c.com/x"});
		CHECK(find("\xc3\xa9www.a@\xc3\xa9www.b:p@c.com:80") == urls{"http://www.a@\xc3\xa9www.b:p@c.com:80"});

		/* Tokens with a very large number of candidates, that are all read in one pass */
		auto repeat = [](std::string what, std::size_t len) {
			while (what.size() < len) {
				what += what;
			}

			return what;
		};
		constexpr const std::size_t len = 1024 * 1024;
		const auto links = repeat("http://a/", len) + "> http://example.com/x";
		const auto users = repeat("\xc3\xa9www.k@", len) + "a> http://example.com/x";
		const auto users_path = repeat("\xc3\xa9www.k@", len) + "a" + repeat("/", len) + "> http://example.com/x";
		auto start = std::clock();

		CHECK(find(links) == urls{"http://example.com/x"});
		CHECK(find(users) == urls{"mailto:www.k@a", "http://example.com/x"});
		CHECK(find(users_path) == urls{"mailto:www.k@a", "http://example.com/x"});
		CHECK((std::clock() - start) / CLOCKS_PER_SEC < 30);

		rspamd_mempool_delete(pool);
	}

	TEST_CASE("the pool keeps only the urls that are found")
	{
		auto *pool = rspamd_mempool_new(rspamd_mempool_suggest_size(), "url_find", 0);
		url_find_ensure_scanner(pool);

		std::string text;
		std::vector<std::string> expected;
		std::vector<std::size_t> positions;

		/* Not a host that a text can have */
		for (auto i = 0; i < 20000; i++) {
			text += "http://%/x ";

			if (i % 1000 == 7) {
				auto url = "http://example.com/" + std::to_string(i);

				positions.push_back(text.size());
				text += url + " ";
				expected.push_back(url);
			}
		}

		std::vector<url_find_hit> hits;
		const auto used = rspamd_mempool_get_used_size(pool);

		rspamd_url_find_multiple(pool, text.data(), text.size(), RSPAMD_URL_FIND_ALL,
								 nullptr, url_find_collect_cb, &hits, nullptr);
		CHECK(rspamd_mempool_get_used_size(pool) - used < 64 * 1024);

		REQUIRE(hits.size() == expected.size());
		for (std::size_t i = 0; i < hits.size(); i++) {
			CHECK(hits[i].url == expected[i]);
			CHECK(hits[i].start == positions[i]);
			CHECK(hits[i].end == positions[i] + expected[i].size());
		}

		/* The first one that is found is the same as well */
		std::vector<url_find_hit> first;
		const auto pos = text.find("http://example.com/1007");

		rspamd_url_find_single(pool, text.data() + 1000, pos + 50 - 1000, RSPAMD_URL_FIND_ALL,
							   url_find_collect_cb, &first);
		REQUIRE(first.size() == 1);
		CHECK(first[0].url == expected[1]);

		rspamd_mempool_delete(pool);
	}

	TEST_CASE("an encoded url has the port and the brackets of its host")
	{
		auto *pool = rspamd_mempool_new(rspamd_mempool_suggest_size(), "url_find", 0);
		url_find_ensure_scanner(pool);

		const std::vector<std::pair<std::string, std::string>> cases{
			/* Nothing to encode */
			{"http://example.com:8443/a", "http://example.com:8443/a"},
			{"http://example.com/a%20b", "http://example.com/a%20b"},
			{"http://example.com:8443/a%20b?q#f", "http://example.com:8443/a%20b?q#f"},
			{"http://1.2.3.4:65535/a%20b", "http://1.2.3.4:65535/a%20b"},
			{"http://[2001:db8::1]/a%20b", "http://[2001:db8::1]/a%20b"},
			{"http://user@[2001:db8::1]:81/a%20b", "http://user@[2001:db8::1]:81/a%20b"},
		};

		for (const auto &[in, expected]: cases) {
			struct rspamd_url url;
			std::string buf = in;
			gsize len = 0;

			CAPTURE(in);
			REQUIRE(rspamd_url_parse(&url, buf.data(), buf.size(), pool, RSPAMD_URL_PARSE_TEXT, nullptr) == URI_ERRNO_OK);
			const auto *encoded = rspamd_url_encode(&url, &len, pool);
			CHECK(std::string_view{encoded, len} == expected);
		}

		rspamd_mempool_delete(pool);
	}
}

#endif
