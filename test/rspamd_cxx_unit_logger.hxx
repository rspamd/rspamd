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

/* Escaping of log lines for the JSON format */

#ifndef RSPAMD_CXX_UNIT_LOGGER_HXX
#define RSPAMD_CXX_UNIT_LOGGER_HXX

#define DOCTEST_CONFIG_IMPLEMENTATION_IN_DLL
#include "doctest/doctest.h"

#include "config.h"
#include "libserver/logger.h"
#include "ucl.h"
#include <string>
#include <string_view>

extern "C" {
#include "libserver/logger/logger_private.h"
}

TEST_SUITE("logger")
{
	static auto json_escape(std::string_view in) -> std::string
	{
		/* Exactly the declared length, so sanitizers can see an extra byte */
		std::string out(rspamd_log_line_json_len(in.data(), in.size()), '\xff');
		const auto *end = rspamd_log_line_json_escape(in.data(), in.size(), out.data());
		CHECK(end == out.data() + out.size());

		return out;
	}

	/* The whole line, as the file and console loggers write it */
	static auto json_line(std::string_view message) -> std::string
	{
		struct rspamd_logger_s logger{};
		struct rspamd_logger_iov_ctx iov_ctx{};
		std::string res;

		logger.flags = RSPAMD_LOG_FLAG_JSON;
		logger.process_type = "test";
		rspamd_log_fill_iov(&iov_ctx, 1.0, "module", "id", "function", G_LOG_LEVEL_DEBUG,
							message.data(), message.size(), &logger);

		for (int i = 0; i < iov_ctx.niov; i++) {
			res.append((const char *) iov_ctx.iov[i].iov_base, iov_ctx.iov[i].iov_len);
		}

		rspamd_log_iov_free(&iov_ctx);

		return res;
	}

	TEST_CASE("json escaping of a log line")
	{
		using namespace std::string_view_literals;

		CHECK(json_escape("") == "");
		CHECK(json_escape("plain text \xd1\x82 \x7f") == "plain text \xd1\x82 \x7f");
		CHECK(json_escape("\"\\\b\f\n\r\t") == R"(\"\\\b\f\n\r\t)");
		CHECK(json_escape("\0\x01\v\x1b\x1f"sv) == R"(\u0000\u0001\u000B\u001B\u001F)");
		/* Form feeds were written as two bytes and counted as one */
		CHECK(json_escape("\"" + std::string(1000, '\f')).size() == 2002);
	}

	TEST_CASE("log lines are valid json with any character")
	{
		std::string all;

		for (int c = 1; c < 0x80; c++) {
			/* Alone, as a line with nothing to escape goes another way */
			const auto one = std::string(1, (char) c);
			all += one;

			for (const auto &message: {one, "\"" + one, std::string(100, (char) c) + "\"", all}) {
				CAPTURE(c);
				const auto line = json_line(message);
				CHECK(line.back() == '\n');
				CHECK(line.find('\n') == line.size() - 1);

				auto *parser = ucl_parser_new(UCL_PARSER_NO_FILEVARS);
				REQUIRE(ucl_parser_add_string(parser, line.data(), line.size()));
				auto *obj = ucl_parser_get_object(parser);
				size_t len = 0;
				const auto *parsed = ucl_object_tolstring(ucl_object_lookup(obj, "message"), &len);
				REQUIRE(parsed != nullptr);
				CHECK(std::string_view(parsed, len) == message);
				ucl_object_unref(obj);
				ucl_parser_free(parser);
			}
		}
	}
}

#endif// RSPAMD_CXX_UNIT_LOGGER_HXX
