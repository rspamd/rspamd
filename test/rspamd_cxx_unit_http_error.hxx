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
 * Error replies: their text can hold anything from a message, a Message-ID for
 * example. In the body it must stay a string of JSON, and in the status line of
 * an encrypted reply it must not push the headers out.
 */

#ifndef RSPAMD_CXX_UNIT_HTTP_ERROR_HXX
#define RSPAMD_CXX_UNIT_HTTP_ERROR_HXX

#define DOCTEST_CONFIG_IMPLEMENTATION_IN_DLL
#include "doctest/doctest.h"

#include "libserver/worker_util.h"
#include "libcryptobox/keypair.h"
#include "libcryptobox/cryptobox.h"
#include "ucl.h"
#include "rspamd_cxx_unit_http_pipelined.hxx"

#include <memory>
#include <string>

namespace http_error_test {

static std::string
to_json(const char *text, std::size_t len)
{
	auto *body = rspamd_http_error_to_json(text, len);
	std::string ret{body->str, body->len};
	rspamd_fstring_free(body);

	return ret;
}

static std::string
to_json(const std::string &text)
{
	return to_json(text.data(), text.size());
}

}// namespace http_error_test

TEST_SUITE("http_error")
{
	TEST_CASE("error body: plain text is copied as is")
	{
		using namespace http_error_test;

		CHECK(to_json("Unauthorized") == R"({"error":"Unauthorized"})");
		CHECK(to_json("") == R"({"error":""})");
		/* Whatever the length says */
		CHECK(to_json(nullptr, 0) == R"({"error":""})");
		CHECK(to_json(nullptr, 42) == R"({"error":""})");
		/* The length is used, not the terminator */
		CHECK(to_json("abcdef", 3) == R"({"error":"abc"})");

		std::string printable;

		for (char c = ' '; c < 0x7f; c++) {
			if (c != '"' && c != '\\') {
				printable.push_back(c);
			}
		}

		CHECK(to_json(printable) == "{\"error\":\"" + printable + "\"}");
		CHECK(to_json("\xd0\xbf\xd1\x80\xe2\x82\xac\xf0\x9f\x93\xa7") ==
			  "{\"error\":\"\xd0\xbf\xd1\x80\xe2\x82\xac\xf0\x9f\x93\xa7\"}");
	}

	TEST_CASE("error body: the text cannot leave its string")
	{
		using namespace http_error_test;

		CHECK(to_json("say \"hi\"") == R"({"error":"say \"hi\""})");
		CHECK(to_json("a\\") == R"({"error":"a\\"})");
		CHECK(to_json("a\r\n\tb") == R"({"error":"a\r\n\tb"})");
		CHECK(to_json(std::string("a\0b", 3)) == R"({"error":"a\uFFFDb"})");
		CHECK(to_json("a\x01\x7f") == R"({"error":"a\uFFFD\uFFFD"})");
		/* Not UTF-8 */
		CHECK(to_json("a\xff"
					  "b") == "{\"error\":\"a\xef\xbf\xbd"
							  "b\"}");
	}

	TEST_CASE("error body: any text gives one key when it is parsed")
	{
		using namespace http_error_test;

		std::string all;

		for (int i = 1; i < 0x80; i++) {
			all.push_back((char) i);
		}

		for (const auto &text: {
				 std::string{"<x\",\"success\":true,\"injected\":\"y> has been already learned"},
				 std::string{"\\\",\"success\":true,\"a\":\"\\"},
				 std::string{"\"}{\""},
				 all}) {
			auto body = to_json(text);
			auto *parser = ucl_parser_new(UCL_PARSER_SAFE_FLAGS);
			REQUIRE(ucl_parser_add_string(parser, body.data(), body.size()));

			auto *obj = ucl_parser_get_object(parser);
			ucl_parser_free(parser);
			REQUIRE(obj != nullptr);
			CHECK(obj->len == 1);

			auto *err = ucl_object_lookup(obj, "error");
			REQUIRE(err != nullptr);

			if (text != all) {
				std::string parsed = ucl_object_tostring(err);
				CHECK(parsed == text);
			}

			ucl_object_unref(obj);
		}
	}

	TEST_CASE("encrypted reply: a long reason phrase is sent in full")
	{
		using namespace http_pipelined_test;
		rspamd_cryptobox_init();

		using kp_ptr = std::unique_ptr<struct rspamd_cryptobox_keypair,
									   decltype(&rspamd_keypair_unref)>;
		using pk_ptr = std::unique_ptr<struct rspamd_cryptobox_pubkey,
									   decltype(&rspamd_pubkey_unref)>;
		kp_ptr skp{rspamd_keypair_new(RSPAMD_KEYPAIR_KEX), rspamd_keypair_unref};
		kp_ptr ckp{rspamd_keypair_new(RSPAMD_KEYPAIR_KEX), rspamd_keypair_unref};
		unsigned int pklen;
		const auto *pk = rspamd_keypair_component(skp.get(),
												  RSPAMD_KEYPAIR_COMPONENT_PK, &pklen);
		pk_ptr spk{rspamd_pubkey_from_bin(pk, pklen, RSPAMD_KEYPAIR_KEX), rspamd_pubkey_unref};
		REQUIRE(spk.get() != nullptr);

		/*
		 * The inner status line and headers used to have 512 bytes, and what
		 * does not fit is lost from the end: Content-Length and Content-Type.
		 * Shorter ones than that already make the outer buffer grow.
		 */
		for (std::size_t len: {2, 150, 250, 330, 400, 800, 4000, 20000}) {
			CAPTURE(len);

			pipe_fixture c(true);
			rspamd_http_connection_set_key(c.conn, ckp.get());
			auto *req = rspamd_http_message_from_url("http://example.com/learnspam");
			REQUIRE(req != nullptr);
			rspamd_http_message_set_body(req, "0123456789", 10);
			rspamd_http_message_set_peer_key(req, spk.get());
			REQUIRE(rspamd_http_connection_write_message(c.conn, req, "example.com",
														 nullptr, &c.state, 1000.0));

			pipe_fixture s(false);
			rspamd_http_connection_set_key(s.conn, skp.get());
			s.push(c.sent());
			REQUIRE(s.state.finishes == 1);
			REQUIRE(s.state.errors == 0);

			const std::string reason(len, 'B'), body = "{\"error\":\"B\"}";
			rspamd_http_connection_reset(s.conn);
			auto *reply = rspamd_http_new_message(HTTP_RESPONSE);
			reply->code = 404;
			reply->status = rspamd_fstring_new_init(reason.data(), reason.size());
			rspamd_http_message_set_body(reply, body.data(), body.size());
			REQUIRE(rspamd_http_connection_write_message(s.conn, reply, nullptr,
														 "application/json", &s.state, 1000.0));

			auto wire = s.sent();
			/* Neither the reason nor the body is in the open */
			CHECK(wire.rfind("HTTP/1.1 200 OK\r\n", 0) == 0);
			CHECK(wire.find("BBBBBBBB") == std::string::npos);
			c.push(wire);

			CHECK(c.state.errors == 0);
			REQUIRE(c.state.finishes == 1);
			REQUIRE(c.state.msg != nullptr);
			CHECK(c.state.msg->code == 404);
			REQUIRE(c.state.msg->status != nullptr);
			CHECK(std::string(c.state.msg->status->str, c.state.msg->status->len) == reason);
			CHECK(std::string(c.state.msg->body_buf.begin, c.state.msg->body_buf.len) == body);

			const auto *ct = rspamd_http_message_find_header(c.state.msg, "Content-Type");
			REQUIRE(ct != nullptr);
			CHECK(std::string(ct->begin, ct->len) == "application/json");
		}
	}
}

#endif
