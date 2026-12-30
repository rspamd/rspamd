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

#ifndef RSPAMD_SPF_PARSER_HXX
#define RSPAMD_SPF_PARSER_HXX

#include "config.h"
#include "libserver/spf_parser.h"
#include "contrib/expected/expected.hpp"

#include <optional>
#include <span>
#include <string>
#include <string_view>

/* See spf_parser.h for the meaning of the results */
namespace rspamd::spf {

struct macro_values {
	std::string_view sender = "unknown";
	std::string_view local_part = "unknown";
	std::string_view sender_domain = "unknown";
	std::string_view cur_domain = "unknown";
	std::string_view helo = "unknown";
	/* 4 or 16 bytes in network order; empty if this is not an IP address */
	std::span<const unsigned char> ip = {};
};

struct macro_error {
	rspamd_spf_macro_status status;
	char bad_char = '\0';
};

/**
 * Expand macros, RFC 7208 section 7.
 * @return nullopt if there are no macros in the text
 */
auto expand_macros(std::string_view text, const macro_values &values) noexcept
	-> tl::expected<std::optional<std::string>, macro_error>;

auto parse_term(std::string_view text) noexcept -> rspamd_spf_term;

auto is_all(std::string_view text) noexcept -> bool;

auto is_spf1(std::string_view record) noexcept -> bool;

struct record_terms {
	std::string_view terms;
	bool bad_sender_id = false;
};

auto skip_version(std::string_view record) noexcept -> std::optional<record_terms>;

}// namespace rspamd::spf

#endif
