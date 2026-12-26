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
#ifndef RSPAMD_CXX_UNIT_CLIENT_HXX
#define RSPAMD_CXX_UNIT_CLIENT_HXX

#define DOCTEST_CONFIG_IMPLEMENTATION_IN_DLL
#include "doctest/doctest.h"

#include "client/client_protocol.hxx"
#include "libserver/multipart_form.hxx"
#include "libutil/compression.h"

#include <cstdio>
#include <string>
#include <string_view>

namespace client_test {

using namespace rspamd::client;

inline auto zstd(std::string_view in) -> std::string
{
	auto out = zstd_compress(in);
	REQUIRE(out.has_value());
	return std::string{to_view(out->get())};
}

inline auto unzstd(std::string_view in) -> std::string
{
	auto *out = rspamd_zstd_decompress_complete(nullptr, in.data(), in.size(), 0, nullptr);
	REQUIRE(out != nullptr);
	std::string ret{out->str, out->len};
	rspamd_fstring_free(out);
	return ret;
}

/* A streamed frame does not tell its size, so the output buffer has to grow */
inline auto zstd_stream(std::string_view in) -> std::string
{
	auto *stream = ZSTD_createCStream();
	ZSTD_initCStream(stream, 1);
	std::string out(ZSTD_compressBound(in.size()) + 128, '\0');
	ZSTD_inBuffer zin{in.data(), in.size(), 0};
	ZSTD_outBuffer zout{out.data(), out.size(), 0};
	while (zin.pos < zin.size) {
		REQUIRE(!ZSTD_isError(ZSTD_compressStream(stream, &zout, &zin)));
	}
	REQUIRE(ZSTD_endStream(stream, &zout) == 0);
	ZSTD_freeCStream(stream);
	out.resize(zout.pos);
	return out;
}

/* What the server managed to send if it stops right after a flush: the decoder has
 * more data by then than the first output buffer can take */
inline auto zstd_unfinished(std::string_view first, std::string_view second) -> std::string
{
	auto *stream = ZSTD_createCStream();
	ZSTD_initCStream(stream, 1);
	std::string out(ZSTD_compressBound(first.size() + second.size()) + 128, '\0');
	ZSTD_outBuffer zout{out.data(), out.size(), 0};
	for (auto in: {first, second}) {
		ZSTD_inBuffer zin{in.data(), in.size(), 0};
		while (zin.pos < zin.size) {
			REQUIRE(!ZSTD_isError(ZSTD_compressStream(stream, &zout, &zin)));
		}
		REQUIRE(ZSTD_flushStream(stream, &zout) == 0);
	}
	ZSTD_freeCStream(stream);
	out.resize(zout.pos);
	return out;
}

/* A frame whose data are damaged but the header is fine */
inline auto zstd_broken() -> std::string
{
	auto out = zstd(std::string(1000, 'a') + "some more data");
	out[out.size() / 2] ^= 0xff;
	out.resize(out.size() - 2);
	out += "garbage garbage garbage";
	return out;
}

inline auto field(const reply &rep, const char *name) -> std::string
{
	REQUIRE(rep.result.has_value());
	const auto *elt = ucl_object_lookup(rep.result->get(), name);
	return elt ? ucl_object_tostring_forced(elt) : "<none>";
}

inline auto check_error(const reply &rep, int code, std::string_view message)
{
	REQUIRE(!rep.result.has_value());
	CHECK(rep.result.error().error_code == code);
	CHECK(rep.result.error().error_message.substr(0, message.size()) == message);
}

inline auto part(std::string_view name, std::string_view data, std::string_view headers = "") -> std::string
{
	return std::string{"--Bound\r\nContent-Disposition: form-data; name=\""}.append(name).append("\"\r\n").append(headers).append("\r\n").append(data).append("\r\n");
}

inline auto v3_reply(std::string_view body) -> raw_reply
{
	return {.content_type = "multipart/mixed; boundary=\"Bound\"", .body = body};
}

constexpr std::string_view json = R"({"action":"reject","score":10})";
/* {"action": "reject"} */
constexpr std::string_view msgpack = "\x81\xa6"
									 "action\xa6"
									 "reject";
constexpr std::string_view zstd_header = "Content-Encoding: zstd\r\n";
constexpr std::string_view msgpack_header = "Content-Type: application/msgpack\r\n";
constexpr std::string_view last = "--Bound--\r\n";

}// namespace client_test

TEST_SUITE("client protocol")
{
	using namespace client_test;

	TEST_CASE("v2: a plain reply")
	{
		auto rep = decode_reply_v2({.body = json});
		CHECK(field(rep, "action") == "reject");
		CHECK(!rep.body.has_value());

		rep = decode_reply_v2({.body = msgpack});
		CHECK(field(rep, "action") == "reject");

		rep = decode_reply_v2({.code = 201, .body = "action = reject;"});
		CHECK(field(rep, "action") == "reject");
	}

	TEST_CASE("v2: an HTTP error")
	{
		check_error(decode_reply_v2({.code = 403, .status = "Unauthorized", .body = "{}"}),
					403, "HTTP error: 403, Unauthorized");
		check_error(decode_reply_v2({.code = 500, .body = "{}"}), 500, "HTTP error: 500, ");
		/* Success with nothing to read is not a success */
		check_error(decode_reply_v2({.code = 200, .status = "OK"}), 200, "HTTP error: 200, OK");
	}

	TEST_CASE("v2: a message that is not learned")
	{
		const auto raw = raw_reply{.code = 422, .status = "Unprocessable Entity", .body = R"({"error": "is a duplicate"})"};

		auto rep = decode_learn_reply_v2(raw);
		CHECK(field(rep, "error") == "is a duplicate");
		/* That is a failure of any other command */
		check_error(decode_reply_v2(raw), 422, "HTTP error: 422, Unprocessable Entity");

		rep = decode_learn_reply_v2({.body = R"({"success": true, "action": "learned"})"});
		CHECK(field(rep, "action") == "learned");

		check_error(decode_learn_reply_v2({.code = 422, .status = "No text"}), 422, "HTTP error: 422, No text");
		check_error(decode_learn_reply_v2({.code = 403, .status = "Unauthorized", .body = "{}"}),
					403, "HTTP error: 403, Unauthorized");
		check_error(decode_learn_reply_v2({.code = 500, .body = "{}"}), 500, "HTTP error: 500, ");
	}

	TEST_CASE("v2: message offset")
	{
		auto body = std::string{json} + "Subject: new\r\n\r\ntext";
		auto offset = std::to_string(json.size());

		auto rep = decode_reply_v2({.message_offset = offset, .body = body});
		CHECK(field(rep, "score") == "10");
		REQUIRE(rep.body.has_value());
		CHECK(*rep.body == "Subject: new\r\n\r\ntext");

		/* An offset that is not inside of the body is ignored */
		for (std::string_view bad: {"30", "31", "", "1x", "-1", "99999999999999999999999"}) {
			CAPTURE(bad);
			REQUIRE(json.size() == 30);
			rep = decode_reply_v2({.message_offset = bad, .body = json});
			CHECK(field(rep, "action") == "reject");
			CHECK(!rep.body.has_value());
		}

		rep = decode_reply_v2({.message_offset = "0", .body = json});
		CHECK(field(rep, "action") == "<none>");
		CHECK(rep.body == json);
	}

	TEST_CASE("v2: compressed reply")
	{
		auto text = std::string{json} + "Subject: new\r\n\r\ntext";
		auto packed = zstd(text);

		auto rep = decode_reply_v2({.compression = "ZSTD", .message_offset = "30", .body = packed});
		/* The body must follow the storage it points to */
		auto moved = std::move(rep);
		CHECK(field(moved, "action") == "reject");
		CHECK(moved.body == "Subject: new\r\n\r\ntext");

		/* There is no limit: a rewritten message can be of any size */
		auto big = "{\"key\":\"" + std::string(3000000, 'x') + "\"}";
		packed = zstd_stream(big);
		rep = decode_reply_v2({.compression = "zstd", .body = packed});
		CHECK(field(rep, "key").size() == 3000000);

		check_error(decode_reply_v2({.compression = "gzip", .body = json}), 500, "Invalid compression method");
		check_error(decode_reply_v2({.compression = "", .body = json}), 500, "Invalid compression method");
		check_error(decode_reply_v2({.compression = "zstd2", .body = packed}), 500, "Invalid compression method");
		check_error(decode_reply_v2({.compression = "zstd", .body = json}), 500, "Decompression error: Unknown frame descriptor");
		packed = zstd_broken();
		check_error(decode_reply_v2({.compression = "zstd", .body = packed}), 500, "Decompression error: ");
	}

	TEST_CASE("v2: a truncated frame gives what there is")
	{
		auto packed = zstd(std::string{json} + std::string(500000, ' '));
		packed.resize(packed.size() - 3);
		auto rep = decode_reply_v2({.compression = "zstd", .body = packed});
		CHECK(field(rep, "action") == "reject");

		auto text = std::string(100000, 'a');
		packed = zstd_unfinished(std::string{json} + text, text);
		rep = decode_reply_v2({.compression = "zstd", .message_offset = "30", .body = packed});
		CHECK(field(rep, "action") == "reject");
		REQUIRE(rep.body.has_value());
		CHECK(rep.body->size() == 200000);
	}

	TEST_CASE("a server cannot use the features of a config file")
	{
		std::string_view text = "a = 10min; b = 1; b = 2; c = \"$CURDIR\"; .include \"/nonexistent\"";

		for (const auto &rep: {decode_reply_v2({.body = text}), decode_reply_v3({.body = text}),
							   decode_reply_v3(v3_reply(part("result", text) + std::string{last}))}) {
			REQUIRE(rep.result.has_value());
			const auto *top = rep.result->get();
			CHECK(ucl_object_type(ucl_object_lookup(top, "a")) == UCL_STRING);
			CHECK(field(rep, "c") == "$CURDIR");

			/* Both values are kept, in an array and not in an implicit one */
			const auto *b = ucl_object_lookup(top, "b");
			REQUIRE(ucl_object_type(b) == UCL_ARRAY);
			REQUIRE(ucl_array_size(b) == 2);
			CHECK(ucl_object_toint(ucl_array_find_index(b, 0)) == 1);
			CHECK(ucl_object_toint(ucl_array_find_index(b, 1)) == 2);
		}
	}

	TEST_CASE("v2: a result that cannot be parsed")
	{
		check_error(decode_reply_v2({.body = "{\"a\": }"}), 200, "Cannot parse UCL: ");

		/* The message is passed with the error */
		auto rep = decode_reply_v2({.code = 202, .message_offset = "7", .body = "{\"a\": }Subject: x"});
		check_error(rep, 202, "Cannot parse UCL: ");
		CHECK(rep.body == "Subject: x");
	}

	TEST_CASE("v3: result and body parts")
	{
		auto text = part("result", json) + part("body", "Subject: new\r\n\r\ntext") + std::string{last};
		auto rep = decode_reply_v3(v3_reply(text));
		CHECK(field(rep, "action") == "reject");
		CHECK(rep.body == "Subject: new\r\n\r\ntext");

		text = part("result", msgpack, msgpack_header) + part("body", "") + std::string{last};
		rep = decode_reply_v3(v3_reply(text));
		CHECK(field(rep, "action") == "reject");
		CHECK(!rep.body.has_value());

		/* The format of a part is what its header says, there is no guess */
		text = part("result", msgpack) + std::string{last};
		check_error(decode_reply_v3(v3_reply(text)), 200, "Cannot parse UCL: ");
		text = part("result", json, msgpack_header) + std::string{last};
		check_error(decode_reply_v3(v3_reply(text)), 200, "Cannot parse UCL: ");
	}

	TEST_CASE("v3: compressed parts")
	{
		auto big = std::string(300000, 'y');
		auto text = part("result", zstd(json), zstd_header) + part("body", zstd_stream(big), zstd_header) + std::string{last};
		auto rep = decode_reply_v3(v3_reply(text));
		auto moved = std::move(rep);
		CHECK(field(moved, "action") == "reject");
		REQUIRE(moved.body.has_value());
		CHECK(*moved.body == big);

		/* Compressed once more as a whole */
		auto packed = zstd(text);
		auto raw = v3_reply(packed);
		raw.compression = "zstd";
		rep = decode_reply_v3(raw);
		CHECK(field(rep, "action") == "reject");
		CHECK(rep.body == big);

		text = part("result", zstd_broken(), zstd_header) + part("body", "text") + std::string{last};
		rep = decode_reply_v3(v3_reply(text));
		check_error(rep, 500, "result decompression error: ");
		CHECK(!rep.body.has_value());

		/* Any mention of zstd will do for a part */
		text = part("result", zstd(json), "Content-Encoding: x-ZSTD\r\n") +
			   part("body", zstd("text"), "Content-Encoding: gzip, zstd\r\n") + std::string{last};
		rep = decode_reply_v3(v3_reply(text));
		CHECK(field(rep, "action") == "reject");
		CHECK(rep.body == "text");

		/* A body that is present but empty */
		text = part("result", json) + part("body", zstd(""), zstd_header) + std::string{last};
		rep = decode_reply_v3(v3_reply(text));
		REQUIRE(rep.body.has_value());
		CHECK(rep.body->empty());
	}

	TEST_CASE("v3: a broken compressed body does not spoil the result")
	{
		auto broken = zstd_broken();
		auto text = part("result", json) + part("body", broken, zstd_header) + std::string{last};
		auto rep = decode_reply_v3(v3_reply(text));
		CHECK(field(rep, "action") == "reject");
		CHECK(rep.body == broken);
	}

	TEST_CASE("v3: a whole body that is broken")
	{
		auto text = part("result", json) + std::string{last};
		auto raw = v3_reply(text);
		raw.compression = "zstd";
		check_error(decode_reply_v3(raw), 500, "Whole-body decompression error: Unknown frame descriptor");
		/* Unlike v2, an unknown method is ignored */
		raw.compression = "gzip";
		CHECK(field(decode_reply_v3(raw), "action") == "reject");
	}

	TEST_CASE("v3: malformed multipart")
	{
		auto text = part("result", json) + std::string{last};
		auto with_type = [&](std::string_view type) {
			auto raw = v3_reply(text);
			raw.content_type = type;
			return decode_reply_v3(raw);
		};

		check_error(with_type("multipart/mixed"), 500, "No boundary in multipart Content-Type");
		check_error(with_type("multipart/mixed; boundary=\"\""), 500, "No boundary in multipart Content-Type");
		/* Boundaries are case sensitive */
		check_error(with_type("multipart/mixed; boundary=bound"), 500, "Cannot parse multipart response");
		CHECK(field(with_type("Multipart/Form-Data; BOUNDARY=Bound"), "action") == "reject");

		text = part("body", "text") + std::string{last};
		auto rep = decode_reply_v3(v3_reply(text));
		check_error(rep, 500, "No 'result' part in multipart response");
		CHECK(!rep.body.has_value());

		text = part("result", "{\"a\": }") + part("body", "text") + std::string{last};
		rep = decode_reply_v3(v3_reply(text));
		check_error(rep, 200, "Cannot parse UCL: ");
		CHECK(rep.body == "text");

		auto raw = v3_reply(text);
		raw.code = 500;
		raw.status = "Oops";
		check_error(decode_reply_v3(raw), 500, "HTTP error: 500, Oops");
		check_error(decode_reply_v3(v3_reply("")), 200, "HTTP error: 200, ");
	}

	TEST_CASE("v3: a reply with a single body")
	{
		CHECK(field(decode_reply_v3({.body = json}), "action") == "reject");
		/* An offset is a header of v2 */
		auto rep = decode_reply_v3({.message_offset = "3", .content_type = "application/json", .body = json});
		CHECK(field(rep, "action") == "reject");
		CHECK(!rep.body.has_value());

		auto packed = zstd(json);
		CHECK(field(decode_reply_v3({.compression = "zstd", .body = packed}), "action") == "reject");
		check_error(decode_reply_v3({.code = 201, .body = "{"}), 201, "Cannot parse UCL: ");
		/* Only v2 guesses the format */
		check_error(decode_reply_v3({.body = msgpack}), 200, "Cannot parse UCL: ");
	}

	TEST_CASE("v3: request body")
	{
		auto parser = ucl_parser_new(UCL_PARSER_DEFAULT);
		REQUIRE(ucl_parser_add_string(parser, R"({"from": "a@b", "rcpt": ["c", "d"]})", 0));
		auto metadata = ucl_object_ptr{ucl_parser_get_object(parser)};
		ucl_parser_free(parser);

		auto body = make_request_body_v3("xyz", metadata.get(), false, "message\r\n", false);
		REQUIRE(body.has_value());
		CHECK(to_view(body->get()) == "--xyz\r\n"
									  "Content-Disposition: form-data; name=\"metadata\"\r\n"
									  "Content-Type: application/json\r\n"
									  "\r\n"
									  "{\"from\":\"a@b\",\"rcpt\":[\"c\",\"d\"]}\r\n"
									  "--xyz\r\n"
									  "Content-Disposition: form-data; name=\"message\"\r\n"
									  "Content-Type: application/octet-stream\r\n"
									  "\r\n"
									  "message\r\n\r\n"
									  "--xyz--\r\n");

		body = make_request_body_v3("xyz", metadata.get(), true, "message", true);
		REQUIRE(body.has_value());
		auto form = rspamd::http::parse_multipart_form(to_view(body->get()), "xyz");
		REQUIRE(form.has_value());
		REQUIRE(form->parts.size() == 2);
		CHECK(form->parts[0].name == "metadata");
		CHECK(form->parts[0].content_type == "application/msgpack");
		CHECK(form->parts[0].data == "\x82\xa4"
									 "from\xa3"
									 "a@b\xa4"
									 "rcpt\x92\xa1"
									 "c\xa1"
									 "d");
		CHECK(form->parts[1].name == "message");
		CHECK(form->parts[1].content_encoding == "zstd");
		CHECK(unzstd(form->parts[1].data) == "message");
	}

	TEST_CASE("v3: request body with nothing to say")
	{
		auto metadata = ucl_object_ptr{ucl_object_typed_new(UCL_OBJECT)};
		auto head = std::string{"--xyz\r\nContent-Disposition: form-data; name=\"metadata\"\r\nContent-Type: application/"};

		for (auto compressed: {false, true}) {
			auto body = make_request_body_v3("xyz", metadata.get(), false, "", compressed);
			REQUIRE(body.has_value());
			CHECK(to_view(body->get()) == head + "json\r\n\r\n{}\r\n--xyz--\r\n");

			body = make_request_body_v3("xyz", metadata.get(), true, "", compressed);
			REQUIRE(body.has_value());
			CHECK(to_view(body->get()) == head + "msgpack\r\n\r\n\x80\r\n--xyz--\r\n");
		}
	}

	TEST_CASE("zstd input")
	{
		CHECK(is_zstd_frame(zstd("text")));
		CHECK(is_zstd_frame("\x28\xb5\x2f\xfd "));
		CHECK(!is_zstd_frame("\x28\xb5\x2f\xfd"));
		CHECK(!is_zstd_frame("From: x"));
		CHECK(!is_zstd_frame(""));

		CHECK(unzstd(zstd("")) == "");

		auto text = std::string{"From: user@example.com\r\nTo: other@example.net\r\nSubject: a dictionary\r\n"};
		auto packed = zstd_compress(text, text + text);
		REQUIRE(packed.has_value());
		CHECK((*packed)->len < 20);
		CHECK(zstd(text).size() > 50);

		/* The magic of a dictionary with no tables after it */
		auto broken = zstd_compress("text", std::string("\x37\xa4\x30\xec\1\0\0\0garbage", 15));
		REQUIRE(!broken.has_value());
		CHECK(broken.error().error_message == "compression error");
	}

	TEST_CASE("reading of the input")
	{
		for (auto size: {0, 1, BUFSIZ - 1, BUFSIZ, BUFSIZ + 1, 5 * BUFSIZ + 17}) {
			CAPTURE(size);
			std::string data;
			for (auto i = 0; i < size; i++) {
				data.push_back((char) (i * 7));
			}

			auto *f = tmpfile();
			REQUIRE(f != nullptr);
			REQUIRE(fwrite(data.data(), 1, data.size(), f) == data.size());
			rewind(f);
			auto input = read_input(f);
			fclose(f);
			REQUIRE(input.has_value());
			CHECK((to_view(input->get()) == data));
		}
	}
}

#endif
