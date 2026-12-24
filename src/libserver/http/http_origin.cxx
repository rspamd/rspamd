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
#include "http_origin.h"
#include "http_message.h"
#include "http_private.h"
#include "contrib/ankerl/unordered_dense.h"

#include <algorithm>
#include <arpa/inet.h>
#include <charconv>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

struct rspamd_http_origins {
	/* Both are kept in the form that the parsers below return */
	ankerl::unordered_dense::set<std::string> sites;
	ankerl::unordered_dense::set<std::string> hosts;
	bool any = false;
};

namespace {

constexpr const std::size_t max_host_len = 253;
constexpr const int no_port = -1;

struct host_port {
	/* Lower case, no dot at the end, brackets around an IPv6 address */
	std::string host;
	int port = no_port;
	bool is_ip = false;
};

struct site {
	std::string scheme;
	host_port addr;

	[[nodiscard]] auto default_port() const -> int
	{
		return scheme == "https" ? 443 : 80;
	}

	[[nodiscard]] auto is_served_as(const host_port &other) const -> bool
	{
		auto port = other.port == default_port() ? no_port : other.port;

		return addr.host == other.host && addr.port == port;
	}

	[[nodiscard]] auto to_string() const -> std::string
	{
		auto ret = scheme + "://" + addr.host;

		if (addr.port != no_port) {
			ret += ":" + std::to_string(addr.port);
		}

		return ret;
	}
};

auto strip(std::string_view in) -> std::string_view
{
	const auto first = in.find_first_not_of(" \t");

	if (first == std::string_view::npos) {
		return {};
	}

	return in.substr(first, in.find_last_not_of(" \t") - first + 1);
}

auto to_lower(std::string_view in) -> std::string
{
	std::string ret{in};
	std::transform(ret.begin(), ret.end(), ret.begin(), g_ascii_tolower);

	return ret;
}

auto parse_ipv6(std::string_view in) -> std::optional<std::string>
{
	const std::string str{in};
	struct in6_addr addr;
	char buf[INET6_ADDRSTRLEN];

	/* The same address can be written in many ways, so print it back */
	if (str.find_first_not_of("0123456789abcdefABCDEF:.") != std::string::npos ||
		inet_pton(AF_INET6, str.c_str(), &addr) != 1 ||
		inet_ntop(AF_INET6, &addr, buf, sizeof(buf)) == nullptr) {
		return std::nullopt;
	}

	return "[" + std::string{buf} + "]";
}

/*
 * Not http_parser_parse_url: it refuses an underscore, and names of containers
 * have it
 */
auto parse_name(std::string_view in) -> std::optional<std::string>
{
	if (!in.empty() && in.back() == '.') {
		in.remove_suffix(1);
	}

	if (in.empty() || in.size() > max_host_len || in.front() == '.' || in.back() == '.' ||
		in.find("..") != std::string_view::npos ||
		!std::all_of(in.begin(), in.end(), [](char c) {
			return g_ascii_isalnum(c) || c == '-' || c == '_' || c == '.';
		})) {
		return std::nullopt;
	}

	return to_lower(in);
}

/* host[:port] and nothing else */
auto parse_host_port(std::string_view in) -> std::optional<host_port>
{
	host_port ret;
	std::optional<std::string> host;
	std::string_view rest;

	if (!in.empty() && in.front() == '[') {
		const auto end = in.find(']');

		if (end == std::string_view::npos) {
			return std::nullopt;
		}

		host = parse_ipv6(in.substr(1, end - 1));
		rest = in.substr(end + 1);
		ret.is_ip = true;
	}
	else {
		const auto end = std::min(in.find(':'), in.size());

		host = parse_name(in.substr(0, end));
		rest = in.substr(end);

		if (host) {
			struct in_addr addr;
			ret.is_ip = inet_pton(AF_INET, host->c_str(), &addr) == 1;
		}
	}

	if (!host) {
		return std::nullopt;
	}

	ret.host = std::move(*host);

	if (!rest.empty()) {
		unsigned int port = 0;
		const auto *end = rest.data() + rest.size();
		const auto [ptr, ec] = std::from_chars(rest.data() + 1, end, port);

		if (rest.front() != ':' || ec != std::errc{} || ptr != end || port > G_MAXUINT16) {
			return std::nullopt;
		}

		ret.port = static_cast<int>(port);
	}

	return ret;
}

/* http(s)://host[:port] and nothing else; `null` is not a site */
auto parse_site(std::string_view in) -> std::optional<site>
{
	const auto pos = in.find("://");

	if (pos == std::string_view::npos) {
		return std::nullopt;
	}

	auto scheme = to_lower(in.substr(0, pos));
	auto addr = parse_host_port(in.substr(pos + 3));

	if (!addr || (scheme != "http" && scheme != "https")) {
		return std::nullopt;
	}

	site ret{std::move(scheme), std::move(*addr)};

	if (ret.addr.port == ret.default_port()) {
		/* Browsers do not send it */
		ret.addr.port = no_port;
	}

	return ret;
}

auto header_values(struct rspamd_http_message *msg, const char *name)
	-> std::vector<std::string_view>
{
	std::vector<std::string_view> ret;
	auto *values = rspamd_http_message_find_header_multiple(msg, name);

	if (values != nullptr) {
		for (unsigned int i = 0; i < values->len; i++) {
			const auto *tok = static_cast<const rspamd_ftok_t *>(g_ptr_array_index(values, i));
			ret.push_back(strip({tok->begin, tok->len}));
		}

		g_ptr_array_free(values, TRUE);
	}

	return ret;
}

struct host_header {
	const char *name;
	std::string_view value;
	std::optional<host_port> addr;
};

/* Proxies either append to a line of X-Forwarded-Host or add another one */
auto all_hosts(struct rspamd_http_message *msg) -> std::vector<host_header>
{
	std::vector<host_header> ret;
	const auto hosts = header_values(msg, "Host");

	for (const auto value: hosts) {
		/* Which of several lines is the real one is not known */
		ret.push_back({"Host", value, hosts.size() == 1 ? parse_host_port(value) : std::nullopt});
	}

	for (auto line: header_values(msg, "X-Forwarded-Host")) {
		while (true) {
			const auto comma = line.find(',');
			const auto elt = strip(line.substr(0, comma));

			ret.push_back({"X-Forwarded-Host", elt, parse_host_port(elt)});

			if (comma == std::string_view::npos) {
				break;
			}

			line.remove_prefix(comma + 1);
		}
	}

	return ret;
}

auto is_known(const rspamd_http_origins &origins, const std::optional<host_port> &addr) -> bool
{
	constexpr const std::string_view local_suffix{".localhost"};

	if (!addr) {
		return false;
	}

	const std::string_view host{addr->host};

	return addr->is_ip || host == "localhost" ||
		   (host.size() > local_suffix.size() &&
			host.substr(host.size() - local_suffix.size()) == local_suffix) ||
		   origins.hosts.contains(addr->host);
}

/*
 * Browsers always send Accept-Language: a page can change its value, but cannot
 * remove it. A page can neither set nor remove the Sec-Fetch-* headers, and
 * browsers send either all of them or none. So Sec-Fetch-Mode alone is a sign of
 * a program, like fetch() of Node.js, which sends Accept-Language as well.
 * User-Agent tells nothing, as many programs have Mozilla there
 */
auto has_browser_signs(struct rspamd_http_message *msg) -> bool
{
	const auto has_header = [msg](const char *name) -> bool {
		return rspamd_http_message_find_header(msg, name) != nullptr;
	};

	if (has_header("Origin") || has_header("Sec-Fetch-Site")) {
		return true;
	}

	return has_header("Accept-Language") && !has_header("Sec-Fetch-Mode");
}

struct refusal {
	enum rspamd_http_origin_reason reason;
	const char *header;
	std::string_view value;
	std::string missing;
	bool is_own_page = false;
};

auto check_request(const rspamd_http_origins &origins, struct rspamd_http_message *msg)
	-> std::optional<refusal>
{
	if (origins.any) {
		return std::nullopt;
	}

	const auto is_get = msg->method == HTTP_GET;
	const auto origin_values = header_values(msg, "Origin");
	const auto fetch_site_values = header_values(msg, "Sec-Fetch-Site");
	std::optional<site> origin;

	if (origin_values.size() == 1) {
		origin = parse_site(origin_values.front());
	}

	if (origin && origins.sites.contains(origin->to_string())) {
		return std::nullopt;
	}

	const auto other_site = [&](const char *header, std::string_view value) -> refusal {
		return {RSPAMD_HTTP_ORIGIN_OTHER_SITE, header, value,
				origin ? origin->to_string() : std::string{}};
	};

	if (!fetch_site_values.empty()) {
		/*
		 * The browser has compared the address of the page with the one that
		 * it has asked for. It knows both of them, and we do not: a proxy can
		 * change Host, and http://name is not https://name. `none` is not a
		 * proof of an action of the user, as a page can cause it, so it is
		 * good for reading only
		 */
		const auto value = fetch_site_values.front();

		if (fetch_site_values.size() == 1 &&
			(value == "same-origin" ||
			 (value == "none" && is_get && origin_values.empty()))) {
			return std::nullopt;
		}

		return origin_values.empty() ? other_site("Sec-Fetch-Site", value)
									 : other_site("Origin", origin_values.front());
	}

	if (!has_browser_signs(msg)) {
		return std::nullopt;
	}

	const auto hosts = all_hosts(msg);

	if (!origin_values.empty()) {
		if (!origin || std::none_of(hosts.begin(), hosts.end(), [&](const auto &hdr) {
				return hdr.addr && origin->is_served_as(*hdr.addr);
			})) {
			return other_site("Origin", origin_values.front());
		}
	}
	else if (!is_get) {
		return refusal{RSPAMD_HTTP_ORIGIN_REMOVED, "Origin", {}, {}};
	}

	/*
	 * For the browser a page of an attacker is of the same origin with us, if
	 * the name of its host has got our address after the page was loaded. The
	 * real name can be in any line, as such a page can add its own ones
	 */
	for (const auto &hdr: hosts) {
		if (!is_known(origins, hdr.addr)) {
			return refusal{RSPAMD_HTTP_ORIGIN_UNKNOWN_HOST, hdr.name, hdr.value,
						   hdr.addr ? hdr.addr->host : std::string{},
						   origin_values.empty()};
		}
	}

	return std::nullopt;
}

}// namespace

struct rspamd_http_origins *
rspamd_http_origins_new(const char *own_hostname)
{
	auto *origins = new rspamd_http_origins;

	if (own_hostname != nullptr) {
		if (auto name = parse_name(own_hostname)) {
			origins->hosts.insert(std::move(*name));
		}
	}

	return origins;
}

void rspamd_http_origins_free(struct rspamd_http_origins *origins)
{
	delete origins;
}

const char *
rspamd_http_origins_add(struct rspamd_http_origins *origins, const char *entry)
{
	auto value = strip(entry);

	if (value == "*") {
		origins->any = true;

		return nullptr;
	}

	if (to_lower(value) == "null") {
		return "browsers send it for pages of any site";
	}

	if (value.find("://") != std::string_view::npos) {
		if (value.back() == '/') {
			/* This is how a browser shows it */
			value.remove_suffix(1);
		}

		auto parsed = parse_site(value);

		if (!parsed) {
			return "a site is http://name[:port] or https://name[:port] with nothing else";
		}

		origins->sites.insert(parsed->to_string());
		origins->hosts.insert(std::move(parsed->addr.host));

		return nullptr;
	}

	auto parsed = parse_host_port(value);

	if (!parsed) {
		return "it is not a name of a host";
	}

	if (parsed->port != no_port) {
		return "a name has no port; for a site the scheme is needed: "
			   "http://name:port or https://name:port";
	}

	origins->hosts.insert(std::move(parsed->host));

	return nullptr;
}

gboolean
rspamd_http_origins_add_url(struct rspamd_http_origins *origins, const char *url)
{
	const std::string_view value{url};
	const auto pos = value.find("://");

	if (pos == std::string_view::npos) {
		return FALSE;
	}

	const auto start = pos + 3;
	const auto end = std::min(value.find_first_of("/?#\\", start), value.size());
	auto addr = value.substr(start, end - start);

	if (const auto at = addr.rfind('@'); at != std::string_view::npos) {
		addr.remove_prefix(at + 1);
	}

	/* A neighbour with no host has just a port here, and it is not an error */
	if (addr.empty() || (addr.front() == ':' && addr.find(':', 1) == std::string_view::npos)) {
		return TRUE;
	}

	auto parsed = parse_site(std::string{value.substr(0, start)}.append(addr));

	if (!parsed) {
		return FALSE;
	}

	origins->sites.insert(parsed->to_string());
	origins->hosts.insert(std::move(parsed->addr.host));

	return TRUE;
}

gboolean
rspamd_http_origins_is_any(const struct rspamd_http_origins *origins)
{
	return origins->any;
}

void rspamd_http_origins_check(const struct rspamd_http_origins *origins,
							   struct rspamd_http_message *msg,
							   struct rspamd_http_origin_verdict *verdict)
{
	const auto refused = check_request(*origins, msg);

	memset(verdict, 0, sizeof(*verdict));
	verdict->is_browser = has_browser_signs(msg);
	verdict->is_own_page = !refused || refused->is_own_page;

	if (refused) {
		verdict->reason = refused->reason;
		verdict->header = refused->header;
		verdict->value.begin = refused->value.empty() ? "" : refused->value.data();
		verdict->value.len = refused->value.size();
		g_strlcpy(verdict->missing, refused->missing.c_str(), sizeof(verdict->missing));
	}
}

const rspamd_ftok_t *
rspamd_http_origins_find_listed(const struct rspamd_http_origins *origins,
								struct rspamd_http_message *msg)
{
	const auto values = header_values(msg, "Origin");

	if (values.size() != 1) {
		return nullptr;
	}

	const auto parsed = parse_site(values.front());

	if (!parsed || !origins->sites.contains(parsed->to_string())) {
		return nullptr;
	}

	return rspamd_http_message_find_header(msg, "Origin");
}
