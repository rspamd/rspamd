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

#include "config.h"
#include "ip_prefix.hxx"

#include <arpa/inet.h>

#include <algorithm>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <string>

namespace rspamd::util {

namespace {

auto strip_blanks(std::string_view text) -> std::string_view
{
	while (!text.empty() && g_ascii_isspace(text.front())) {
		text.remove_prefix(1);
	}
	while (!text.empty() && g_ascii_isspace(text.back())) {
		text.remove_suffix(1);
	}

	return text;
}

/* All that strtoul allows is allowed: blanks and a sign before a number, any text after it */
auto parse_mask(std::string_view text) -> std::optional<unsigned int>
{
	const std::string str{text};
	char *end;

	errno = 0;
	const auto mask = strtoul(str.c_str(), &end, 10);

	if (errno != 0 || end == str.c_str()) {
		return std::nullopt;
	}

	return static_cast<unsigned int>(std::min<unsigned long>(mask, max_ip_mask));
}

auto parse_addr(std::string_view text, unsigned int mask) -> tl::expected<ip_prefix, not_an_ip>
{
	const auto in_brackets = text.starts_with('[');

	if (in_brackets) {
		const auto end = text.rfind(']');

		if (end == std::string_view::npos) {
			return tl::make_unexpected(not_an_ip{text, false});
		}

		text = text.substr(1, end - 1);
	}

	/* inet_pton would not see anything after NUL */
	if (text.find('\0') != std::string_view::npos) {
		return tl::make_unexpected(not_an_ip{text, false});
	}

	const std::string str{text};
	struct in_addr in;
	struct in6_addr in6;

	if (!in_brackets && inet_pton(AF_INET, str.c_str(), &in) == 1) {
		return ip_prefix::from_ipv4(in, mask);
	}
	if (inet_pton(AF_INET6, str.c_str(), &in6) == 1) {
		return ip_prefix::from_ipv6(in6, mask);
	}

	return tl::make_unexpected(not_an_ip{text, !in_brackets});
}

}// namespace

auto ip_prefix::from_ipv4(const struct in_addr &in, unsigned int mask) -> ip_prefix
{
	ip_prefix res{{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff}, 96 + std::min(mask, 32u)};
	memcpy(res.addr.data() + 12, &in, sizeof(in));

	return res;
}

auto ip_prefix::from_ipv6(const struct in6_addr &in6, unsigned int mask) -> ip_prefix
{
	ip_prefix res{{}, std::min(mask, 128u)};
	memcpy(res.addr.data(), &in6, sizeof(in6));

	return res;
}

auto parse_ip_element(std::string_view text) -> ip_element
{
	text = strip_blanks(text);

	const auto slash = text.find('/');
	const auto addr_text = text.substr(0, slash);
	auto mask = max_ip_mask;
	std::optional<std::string_view> invalid_mask;

	if (slash != std::string_view::npos) {
		const auto mask_text = text.substr(slash + 1);

		if (const auto parsed = parse_mask(mask_text)) {
			mask = *parsed;
		}
		else {
			invalid_mask = mask_text;
		}
	}

	return {parse_addr(addr_text, mask), mask, addr_text, invalid_mask};
}

auto prefixes_from_addrinfo(const struct addrinfo *ai, unsigned int mask) -> std::vector<ip_prefix>
{
	std::vector<ip_prefix> res;

	for (; ai != nullptr; ai = ai->ai_next) {
		if (ai->ai_family == AF_INET) {
			const auto *sin = reinterpret_cast<const struct sockaddr_in *>(ai->ai_addr);
			res.push_back(ip_prefix::from_ipv4(sin->sin_addr, mask));
		}
		else if (ai->ai_family == AF_INET6) {
			const auto *sin6 = reinterpret_cast<const struct sockaddr_in6 *>(ai->ai_addr);
			res.push_back(ip_prefix::from_ipv6(sin6->sin6_addr, mask));
		}
	}

	return res;
}

}// namespace rspamd::util
