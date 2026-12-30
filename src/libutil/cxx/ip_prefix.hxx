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
#ifndef RSPAMD_IP_PREFIX_HXX
#define RSPAMD_IP_PREFIX_HXX
#pragma once

#include "contrib/expected/expected.hpp"

#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netdb.h>

#include <array>
#include <cstdint>
#include <optional>
#include <string_view>
#include <vector>

namespace rspamd::util {

/* A mask of any longer length means the same: a single address */
constexpr unsigned int max_ip_mask = 128;

/* A network, IPv4 is stored as an IPv4-mapped IPv6 address */
struct ip_prefix {
	std::array<std::uint8_t, 16> addr;
	/* In bits of `addr`, so it is at least 96 for IPv4 */
	unsigned int len;

	/* A mask is in bits of the original address, too long ones are cut */
	static auto from_ipv4(const struct in_addr &in, unsigned int mask) -> ip_prefix;
	static auto from_ipv6(const struct in6_addr &in6, unsigned int mask) -> ip_prefix;
};

struct not_an_ip {
	std::string_view text;
	/* Text in brackets can be nothing but an address */
	bool maybe_host;
};

/* All strings here are parts of the parsed text */
struct ip_element {
	tl::expected<ip_prefix, not_an_ip> prefix;
	/* To be applied to the addresses of a host name */
	unsigned int mask;
	/* The address and the mask as written, for error messages */
	std::string_view addr_text;
	std::optional<std::string_view> invalid_mask;
};

/**
 * Parse `addr`, `addr/mask` or `[ipv6]/mask`, blanks around are allowed.
 * An address with an invalid mask is a single address.
 */
auto parse_ip_element(std::string_view text) -> ip_element;

/**
 * Convert a result of getaddrinfo, applying the mask to each address.
 * Families other than IPv4 and IPv6 are skipped.
 */
auto prefixes_from_addrinfo(const struct addrinfo *ai, unsigned int mask) -> std::vector<ip_prefix>;

}// namespace rspamd::util

#endif
