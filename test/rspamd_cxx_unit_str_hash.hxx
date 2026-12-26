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

/* Tests for the hash functions of tables with string keys */

#ifndef RSPAMD_CXX_UNIT_STR_HASH_HXX
#define RSPAMD_CXX_UNIT_STR_HASH_HXX

#define DOCTEST_CONFIG_IMPLEMENTATION_IN_DLL
#include "doctest/doctest.h"

#include "libserver/http/http_message.h"
#include "libserver/http/http_private.h"
#include "libserver/milter_internal.h"
#include "libutil/str_util.h"
#include "libutil/util.h"

#include <algorithm>
#include <cstdint>
#include <string>
#include <vector>

namespace rspamd_str_hash_test {

/* Names whose hash made with `seed` has zeros in its low bits */
static inline std::vector<std::string> names_with_seed(std::size_t cnt, std::uint64_t seed)
{
	std::vector<std::string> res;

	for (unsigned int i = 0; res.size() < cnt; i++) {
		auto name = "x-name-" + std::to_string(i);

		if ((rspamd_icase_hash(name.data(), name.size(), seed) & 1023) == 0) {
			res.push_back(std::move(name));
		}
	}

	return res;
}

/*
 * Number of keys that are in the buckets where khash puts keys with zero in the
 * low bits of the hash
 */
template<class Table>
static inline unsigned int keys_in_first_sequence(const Table *tbl)
{
	unsigned int res = 0, bucket = 0;

	for (unsigned int step = 1; step <= kh_size(tbl); step++) {
		res += kh_exist(tbl, bucket) ? 1 : 0;
		bucket = (bucket + step) & (kh_n_buckets(tbl) - 1);
	}

	return res;
}

static inline rspamd_ftok_t to_ftok(const std::string &s)
{
	return rspamd_ftok_t{s.size(), s.data()};
}

}// namespace rspamd_str_hash_test

TEST_SUITE("str_hash")
{
	using namespace rspamd_str_hash_test;

	TEST_CASE("hash functions with a random seed")
	{
		const std::string lc = "content-type", mixed = "Content-TYPE";
		const auto lc_tok = to_ftok(lc), mixed_tok = to_ftok(mixed);
		const auto seed = rspamd_hash_seed_secure();

		CHECK(seed != rspamd_hash_seed());
		CHECK(seed == rspamd_hash_seed_secure());

		CHECK(rspamd_strcase_hash_secure(lc.c_str()) == rspamd_strcase_hash_secure(mixed.c_str()));
		CHECK(rspamd_strcase_hash_secure(lc.c_str()) ==
			  (unsigned int) rspamd_icase_hash(lc.data(), lc.size(), seed));
		CHECK(rspamd_ftok_icase_hash(&lc_tok) == rspamd_ftok_icase_hash(&mixed_tok));
		CHECK(rspamd_ftok_icase_hash(&lc_tok) == rspamd_strcase_hash_secure(lc.c_str()));

		auto *gstr = g_string_new(mixed.c_str());
		CHECK(rspamd_gstring_icase_hash(gstr) == rspamd_strcase_hash_secure(lc.c_str()));
		g_string_free(gstr, TRUE);

		CHECK(rspamd_str_hash_secure(lc.c_str()) == rspamd_str_hash_secure(std::string{lc}.c_str()));
		CHECK(rspamd_str_hash_secure(lc.c_str()) != rspamd_str_hash_secure(mixed.c_str()));
		CHECK(rspamd_str_hash_secure(lc.c_str()) != rspamd_str_hash(lc.c_str()));
	}

	TEST_CASE("hash functions with a constant seed")
	{
		const std::string lc = "content-type", mixed = "Content-TYPE";

		CHECK(rspamd_strcase_hash(lc.c_str()) == rspamd_strcase_hash(mixed.c_str()));
		CHECK(rspamd_strcase_hash(lc.c_str()) ==
			  (unsigned int) rspamd_icase_hash(lc.data(), lc.size(), rspamd_hash_seed()));
	}

	TEST_CASE("place of a header in a table does not follow from its name")
	{
		constexpr unsigned int cnt = 64;
		const auto names = names_with_seed(cnt, rspamd_hash_seed());

		SUBCASE("milter headers")
		{
			auto *tbl = kh_init(milter_headers_hash_t);

			for (const auto &name: names) {
				int r;
				auto k = kh_put(milter_headers_hash_t, tbl, const_cast<char *>(name.c_str()), &r);
				REQUIRE(r > 0);
				kh_value(tbl, k) = nullptr;
			}

			CHECK(kh_size(tbl) == cnt);
			CHECK(keys_in_first_sequence(tbl) < cnt);
			kh_destroy(milter_headers_hash_t, tbl);
		}
		SUBCASE("http headers")
		{
			auto *msg = rspamd_http_new_message(HTTP_REQUEST);

			for (const auto &name: names) {
				rspamd_http_message_add_header(msg, name.c_str(), "value");
			}

			CHECK(kh_size(msg->headers) == cnt);
			CHECK(keys_in_first_sequence(msg->headers) < cnt);

			for (auto name: names) {
				std::transform(name.begin(), name.end(), name.begin(), g_ascii_toupper);
				CHECK(rspamd_http_message_find_header(msg, name.c_str()) != nullptr);
			}

			rspamd_http_message_unref(msg);
		}
	}
}

#endif
