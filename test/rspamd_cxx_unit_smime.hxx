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

/* Tests for the reader of signed S/MIME structures */

#ifndef RSPAMD_CXX_UNIT_SMIME_HXX
#define RSPAMD_CXX_UNIT_SMIME_HXX

#define DOCTEST_CONFIG_IMPLEMENTATION_IN_DLL
#include "doctest/doctest.h"

#include "libmime/smime.h"

#include <optional>
#include <string>

#include <openssl/err.h>

namespace rspamd_smime_test {

using namespace std::string_literals;

/* An element with a definite length */
static inline std::string der(unsigned char tag, const std::string &content)
{
	std::string res(1, static_cast<char>(tag));

	if (content.size() < 128) {
		res.push_back(static_cast<char>(content.size()));
	}
	else {
		res.push_back(static_cast<char>(0x82));
		res.push_back(static_cast<char>(content.size() >> 8));
		res.push_back(static_cast<char>(content.size() & 0xff));
	}

	return res + content;
}

/* An element with an indefinite length */
static inline std::string ber(unsigned char tag, const std::string &content)
{
	return std::string(1, static_cast<char>(tag)) + "\x80"s + content + "\0\0"s;
}

using encoder = std::string (*)(unsigned char, const std::string &);

static const auto oid_data = "\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01"s;
static const auto oid_signed = "\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02"s;
static const auto oid_enveloped = "\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x03"s;
static const auto version = "\x02\x01\x01"s;

struct signed_data {
	encoder enc = der;
	std::string type = oid_signed;
	std::string content_type = oid_data;
	std::string content = der(0x04, "Content-Type: text/plain\r\n\r\ntext\r\n");
	std::string algorithms = der(0x31, der(0x30, "\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01"s));
	/* Certificates and CRLs with their tags */
	std::string optional = {};
	std::string signers = der(0x31, "");

	std::string encode() const
	{
		auto encap = enc(0x30, content_type + (content.empty() ? ""s : enc(0xa0, content)));

		return enc(0x30, type + enc(0xa0, enc(0x30, version + algorithms + encap + optional + signers)));
	}
};

static inline std::optional<std::string> content_of(const std::string &in)
{
	auto *pool = rspamd_mempool_new(rspamd_mempool_suggest_size(), "smime-test", 0);
	std::optional<std::string> res;
	gsize len = 0;

	ERR_clear_error();

	if (const auto *out = rspamd_smime_signed_content(pool, in.data(), in.size(), &len)) {
		res.emplace(out, len);
	}

	rspamd_mempool_delete(pool);
	/* No errors are left for the next user of OpenSSL */
	CHECK(ERR_peek_error() == 0);

	return res;
}

}// namespace rspamd_smime_test

TEST_SUITE("smime")
{
	using namespace rspamd_smime_test;
	static const auto expected = "Content-Type: text/plain\r\n\r\ntext\r\n"s;

	TEST_CASE("content of signed data in definite and indefinite form")
	{
		signed_data sd;
		CHECK(content_of(sd.encode()) == expected);
		CHECK(content_of(sd.encode() + "data after the end") == expected);

		sd.enc = ber;
		CHECK(content_of(sd.encode()) == expected);

		/* An octet string in pieces, as it is written for a stream */
		sd.content = ber(0x24, der(0x04, expected.substr(0, 10)) + der(0x04, "") +
								   ber(0x24, der(0x04, expected.substr(10, 7)) +
												 der(0x04, expected.substr(17))));
		CHECK(content_of(sd.encode()) == expected);
	}

	TEST_CASE("certificates, CRLs and signers are not decoded")
	{
		const auto elements = {
			""s,
			/* A sequence that is not a certificate, CRL or signer */
			der(0x30, version),
			ber(0x30, version),
			/* Other tags, such as those of attribute certificates */
			der(0xa1, version) + der(0xa3, oid_data + version),
			/* The length is more than there is data */
			"\x30\x82\xff\xff\x01"s,
		};

		for (const auto &e: elements) {
			signed_data sd;
			CAPTURE(e.size());

			sd.optional = der(0xa0, e);
			CHECK(content_of(sd.encode()) == expected);
			sd.optional = der(0xa1, e);
			CHECK(content_of(sd.encode()) == expected);
			sd.optional = der(0xa0, e) + der(0xa1, e);
			CHECK(content_of(sd.encode()) == expected);
			/* OpenSSL does not ask for the constructed bit of a set */
			sd.optional = der(0x80, e) + der(0x81, e);
			CHECK(content_of(sd.encode()) == expected);
			sd.optional.clear();
			sd.signers = der(0x31, e);
			CHECK(content_of(sd.encode()) == expected);
			sd.algorithms = der(0x31, e);
			CHECK(content_of(sd.encode()) == expected);
		}

		/* The end of a set in the indefinite form is found through its elements */
		signed_data sd;
		sd.enc = ber;
		sd.optional = ber(0xa0, ber(0x30, der(0x30, "\0\0"s) + ber(0x30, version)) + der(0x30, version));
		CHECK(content_of(sd.encode()) == expected);
	}

	TEST_CASE("structures without content")
	{
		/* Detached signature */
		signed_data sd;
		sd.content.clear();
		CHECK(!content_of(sd.encode()));
		/* Empty content */
		sd.content = der(0x04, "");
		CHECK(!content_of(sd.encode()));
		sd.content = ber(0x24, "");
		CHECK(!content_of(sd.encode()));
		/* Content that is not an octet string */
		sd.content = der(0x30, version);
		CHECK(!content_of(sd.encode()));

		signed_data other_content;
		other_content.content_type = oid_signed;
		CHECK(!content_of(other_content.encode()));

		signed_data other_type;
		other_type.type = oid_enveloped;
		CHECK(!content_of(other_type.encode()));
		CHECK(!content_of(der(0x30, oid_data + der(0xa0, der(0x04, expected)))));
	}

	TEST_CASE("cut structures")
	{
		const signed_data sd;
		const auto whole = sd.encode();

		for (std::size_t len = 0; len < whole.size(); len++) {
			CAPTURE(len);
			CHECK(!content_of(whole.substr(0, len)));
		}

		CHECK(!content_of("From: not a structure at all"));
	}
}

#endif
