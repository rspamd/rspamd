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

#ifndef RSPAMD_RSPAMD_CXX_UNIT_BYTE_READER_HXX
#define RSPAMD_RSPAMD_CXX_UNIT_BYTE_READER_HXX

#define DOCTEST_CONFIG_IMPLEMENTATION_IN_DLL
#include "doctest/doctest.h"

#include "libutil/cxx/byte_reader.hxx"

#include <string_view>

TEST_SUITE("byte_reader")
{
	using namespace std::string_view_literals;

	TEST_CASE("numbers are little endian")
	{
		rspamd::byte_reader rd{"\xFF"
							   "\x01\x82"
							   "\x01\x02\x03\x84"
							   "\x01\x02\x03\x04\x05\x06\x07\x88"sv};

		CHECK(rd.u8() == 0xFF);
		CHECK(rd.le16() == 0x8201);
		CHECK(rd.le32() == 0x84030201U);
		CHECK(rd.remaining() == 8);
		CHECK(rd.le64() == 0x8807060504030201ULL);
		CHECK(rd.empty());
		CHECK(rd.ok());
	}

	TEST_CASE("a read past the end fails for good")
	{
		rspamd::byte_reader rd{"\x01\x02\x03"sv};

		CHECK(rd.le32() == 0);
		CHECK_FALSE(rd.ok());
		CHECK(rd.empty());
		/* The bytes that were left are not given to a shorter read */
		CHECK(rd.u8() == 0);
		CHECK(rd.bytes(0).empty());
		CHECK_FALSE(rd.ok());
	}

	TEST_CASE("sizes from the data may be anything")
	{
		for (const auto n: {std::uint64_t{4}, std::uint64_t{1} << 32, std::uint64_t{1} << 63, UINT64_MAX}) {
			rspamd::byte_reader rd{"abc"sv}, skipped{"abc"sv}, parent{"abc"sv};

			CHECK(rd.bytes(n).empty());
			CHECK_FALSE(rd.ok());
			skipped.skip(n);
			CHECK_FALSE(skipped.ok());
			CHECK_FALSE(parent.sub(n).ok());
			CHECK_FALSE(parent.ok());
		}

		rspamd::byte_reader rd{"abc"sv};
		CHECK(rd.bytes(3) == "abc"sv);
		CHECK(rd.bytes(0).empty());
		CHECK(rd.ok());
	}

	TEST_CASE("a failure of a part is not one of the whole")
	{
		rspamd::byte_reader rd{"abcd"sv};
		auto part = rd.sub(2);

		CHECK(part.remaining() == 2);
		CHECK(part.le32() == 0);
		CHECK_FALSE(part.ok());
		CHECK(rd.ok());
		CHECK(rd.bytes(2) == "cd"sv);
	}

	TEST_CASE("strings end with a zero byte")
	{
		rspamd::byte_reader rd{"ab\0\0cd"sv};

		CHECK(rd.cstring() == "ab"sv);
		CHECK(rd.cstring().empty());
		CHECK(rd.ok());
		CHECK(rd.cstring().empty());
		CHECK_FALSE(rd.ok());
	}

	static_assert(rspamd::byte_reader{"\x01\x02"sv}.le16() == 0x201);
}

#endif
