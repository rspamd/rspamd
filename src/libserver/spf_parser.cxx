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
#include "libserver/spf_parser.hxx"
#include "libutil/str_util.h"
#include "contrib/ankerl/svector.h"

#include <arpa/inet.h>

#include <algorithm>
#include <array>
#include <bitset>
#include <charconv>
#include <climits>
#include <cstring>

namespace rspamd::spf {

namespace {

auto iequals(std::string_view a, std::string_view b) -> bool
{
	return std::equal(a.begin(), a.end(), b.begin(), b.end(), [](unsigned char x, unsigned char y) {
		return lc_map[x] == lc_map[y];
	});
}

/* The take_* functions remove what they return from the start of a text */
auto take_prefix(std::string_view &text, std::string_view prefix) -> bool
{
	if (!iequals(text.substr(0, prefix.size()), prefix)) {
		return false;
	}

	text.remove_prefix(prefix.size());

	return true;
}

auto take_blanks(std::string_view &text) -> void
{
	while (!text.empty() && g_ascii_isspace(text.front())) {
		text.remove_prefix(1);
	}
}

auto take_number(std::string_view &text) -> std::optional<unsigned int>
{
	unsigned int res = 0;
	const auto parsed = std::from_chars(text.data(), text.data() + text.size(), res);

	if (parsed.ec == std::errc::invalid_argument) {
		return std::nullopt;
	}

	text.remove_prefix(parsed.ptr - text.data());

	/* A number that does not fit is still larger than any limit */
	return parsed.ec == std::errc{} ? res : UINT_MAX;
}

/* A term without a qualifier is a pass */
auto take_qualifier(std::string_view &text) -> spf_mech_t
{
	auto res = SPF_PASS;

	if (text.empty()) {
		return res;
	}

	switch (text.front()) {
	case '+':
		break;
	case '-':
		res = SPF_FAIL;
		break;
	case '~':
		res = SPF_SOFT_FAIL;
		break;
	case '?':
		res = SPF_NEUTRAL;
		break;
	default:
		return res;
	}

	text.remove_prefix(1);

	return res;
}

struct macro {
	char letter = '\0';      /* in lower case */
	unsigned int nparts = 0; /* zero means all */
	bool reversed = false;
	std::bitset<256> delimiters = {};
};

/*
 * The text starts after `%{`. Transformers are taken in any order. An upper case
 * letter asks to escape the value for a URL as well, this is not done: there are
 * no DNS requests for names with `%`
 */
auto take_macro(std::string_view &text) -> tl::expected<macro, macro_error>
{
	macro res;

	if (text.empty()) {
		return tl::make_unexpected(macro_error{RSPAMD_SPF_MACRO_UNFINISHED});
	}

	res.letter = g_ascii_tolower(text.front());

	if (std::string_view{"slodihv"}.find(res.letter) == std::string_view::npos) {
		return tl::make_unexpected(macro_error{RSPAMD_SPF_MACRO_BAD_CHAR, text.front()});
	}

	text.remove_prefix(1);

	while (!text.empty()) {
		if (const auto nparts = take_number(text)) {
			res.nparts = *nparts;
			continue;
		}

		const auto c = text.front();
		text.remove_prefix(1);

		if (c == '}') {
			if (res.delimiters.none()) {
				res.delimiters.set('.');
			}

			return res;
		}
		else if (c == 'r' || c == 'R') {
			res.reversed = true;
		}
		else if (std::string_view{".-+,/_="}.find(c) != std::string_view::npos) {
			res.delimiters.set(c);
		}
		else {
			return tl::make_unexpected(macro_error{RSPAMD_SPF_MACRO_BAD_CHAR, c});
		}
	}

	return tl::make_unexpected(macro_error{RSPAMD_SPF_MACRO_UNFINISHED});
}

/* An IPv6 address is 32 hex digits with dots between them */
auto ip_to_string(std::span<const unsigned char> ip) -> std::string
{
	std::string res;

	if (ip.size() == sizeof(struct in6_addr)) {
		constexpr std::string_view hex = "0123456789abcdef";

		res.reserve(ip.size() * 4);

		for (const auto octet: ip) {
			res += {hex[octet >> 4], '.', hex[octet & 0xf], '.'};
		}
	}
	else if (ip.size() == sizeof(struct in_addr)) {
		for (const auto octet: ip) {
			res += std::to_string(octet);
			res += '.';
		}
	}
	else {
		/* A client on a unix socket */
		return "127.0.0.1";
	}

	res.pop_back();

	return res;
}

/* An address is written to `ip_buf` */
auto value_of(char letter, const macro_values &values, std::string &ip_buf) -> std::string_view
{
	switch (letter) {
	case 's':
		return values.sender;
	case 'l':
		return values.local_part;
	case 'o':
		return values.sender_domain;
	case 'd':
		return values.cur_domain;
	case 'i':
		return ip_buf = ip_to_string(values.ip);
	case 'v':
		return values.ip.size() == sizeof(struct in_addr) ? "in-addr" : "ip6";
	default:
		/* `h`, all of it if there is no `@` */
		return values.helo.substr(values.helo.find('@') + 1);
	}
}

/* Appends the parts of a value that a macro asks for, RFC 7208 section 7.3 */
auto append_parts(std::string &out, std::string_view value, const macro &m) -> void
{
	ankerl::svector<std::string_view, 32> parts;

	/* If a value is taken as it is, its dots separate the same parts again */
	if (m.reversed || m.nparts > 0 || m.delimiters.count() > 1 || !m.delimiters['.']) {
		const auto is_delimiter = [&m](unsigned char c) { return m.delimiters[c]; };
		auto it = std::find_if_not(value.begin(), value.end(), is_delimiter);

		while (it != value.end()) {
			const auto end = std::find_if(it, value.end(), is_delimiter);

			parts.emplace_back(&*it, end - it);
			it = std::find_if_not(end, value.end(), is_delimiter);
		}
	}

	if (parts.empty()) {
		/* Nothing is asked for, or there is nothing but delimiters */
		out += value;
		return;
	}

	if (m.reversed) {
		std::reverse(parts.begin(), parts.end());
	}

	const auto first = m.nparts > 0 && m.nparts < parts.size() ? parts.size() - m.nparts : 0;

	for (auto i = first; i < parts.size(); i++) {
		if (i > first) {
			out += '.';
		}
		out += parts[i];
	}
}

struct term_syntax {
	std::string_view name;
	rspamd_spf_term_kind kind;
	std::string_view separators; /* what can follow the name */
	bool can_end;                /* the name can be the whole term */
};

/*
 * `=` in place of `:` is a mistake that records of legitimate senders have
 * (`ip4=1.2.3.4`, `include=example.com`), as well as `:` in `redirect:`, so
 * they are read as what was meant
 */
constexpr std::array<term_syntax, 12> known_terms{{
	{"all", RSPAMD_SPF_TERM_ALL, "", true},
	{"a", RSPAMD_SPF_TERM_A, ":/", true},
	{"mx", RSPAMD_SPF_TERM_MX, ":/", true},
	{"ptr", RSPAMD_SPF_TERM_PTR, ":", true},
	{"ip4", RSPAMD_SPF_TERM_IP4, ":=", false},
	{"ipv4", RSPAMD_SPF_TERM_IP4, ":=", false},
	{"ip6", RSPAMD_SPF_TERM_IP6, ":=", false},
	{"ipv6", RSPAMD_SPF_TERM_IP6, ":=", false},
	{"include", RSPAMD_SPF_TERM_INCLUDE, ":=", false},
	{"exists", RSPAMD_SPF_TERM_EXISTS, ":", false},
	{"redirect", RSPAMD_SPF_TERM_REDIRECT, ":=", false},
	{"exp", RSPAMD_SPF_TERM_EXP, "=", false},
}};

/*
 * A name has to be there in full: `allx` is not `all`. The arguments start with
 * a separator
 */
auto find_kind(std::string_view name, std::string_view args) -> rspamd_spf_term_kind
{
	for (const auto &known: known_terms) {
		if (iequals(name, known.name)) {
			const auto valid = args.empty() ? known.can_end : known.separators.find(args.front()) != std::string_view::npos;

			return valid ? known.kind : RSPAMD_SPF_TERM_UNKNOWN;
		}
	}

	return iequals(name.substr(0, 1), "v") ? RSPAMD_SPF_TERM_VERSION : RSPAMD_SPF_TERM_UNKNOWN;
}

/*
 * A name that is too long to be asked for loses labels from the left until it
 * fits (RFC 7208, 7.3): the sender can make a macro value of any length, and
 * the mechanism still has to be checked
 */
auto fit_domain(std::string_view domain) -> std::string_view
{
	constexpr std::size_t max_len = 253;

	if (domain.size() > max_len && domain.back() == '.') {
		/* The dot at the end is no part of the name, but the resolver counts it */
		domain.remove_suffix(1);
	}

	while (domain.size() > max_len && domain.find('.') != std::string_view::npos) {
		domain.remove_prefix(domain.find('.') + 1);
	}

	return domain;
}

auto parse_address(int family, std::string_view text, unsigned char *out) -> bool
{
	/* inet_pton needs a terminated string */
	std::array<char, INET6_ADDRSTRLEN> buf{};

	if (text.size() >= buf.size()) {
		return false;
	}

	std::copy(text.begin(), text.end(), buf.begin());

	return inet_pton(family, buf.data(), out) == 1;
}

auto take_prefix_len(std::string_view &text, unsigned int max, unsigned int &out) -> bool
{
	const auto len = take_number(text);

	if (!len || *len > max) {
		return false;
	}

	out = *len;

	return true;
}

/* Nothing, `/24`, `//64` or `/24//64` */
auto parse_dual_prefix(std::string_view text, rspamd_spf_term &term) -> bool
{
	if (text.starts_with('/') && !text.starts_with("//")) {
		text.remove_prefix(1);

		if (!take_prefix_len(text, 32, term.prefix_v4)) {
			return false;
		}
	}
	if (text.starts_with("//")) {
		text.remove_prefix(2);

		if (!take_prefix_len(text, 128, term.prefix_v6)) {
			return false;
		}
	}

	return text.empty();
}

/* Nothing or `/24`, anything can follow it after a blank */
auto parse_ip_prefix(std::string_view text, unsigned int max, unsigned int &out) -> bool
{
	if (text.empty()) {
		return true;
	}

	text.remove_prefix(1);

	return take_prefix_len(text, max, out) && (text.empty() || g_ascii_isspace(text.front()));
}

auto to_ftok(std::string_view text) -> rspamd_ftok_t
{
	return {text.size(), text.data()};
}

}// namespace

auto expand_macros(std::string_view text, const macro_values &values) noexcept
	-> tl::expected<std::optional<std::string>, macro_error>
{
	std::string res, ip_buf;
	auto has_macros = false;

	for (auto pos = text.find('%'); pos != std::string_view::npos; pos = text.find('%')) {
		if (pos + 1 == text.size()) {
			return tl::make_unexpected(macro_error{RSPAMD_SPF_MACRO_UNFINISHED});
		}

		res += text.substr(0, pos);
		const auto escape = text[pos + 1];
		text.remove_prefix(pos + 2);

		switch (escape) {
		case '%':
			res += '%';
			break;
		case '_':
			res += ' ';
			break;
		case '-':
			res += "%20";
			break;
		case '{': {
			const auto m = take_macro(text);

			if (!m) {
				return tl::make_unexpected(m.error());
			}

			const auto start = res.size();
			append_parts(res, value_of(m->letter, values, ip_buf), *m);

			/*
			 * The value comes from the sender: the local part, the HELO. A slash
			 * in it must not become the start of a prefix length of the term,
			 * which is parsed after the expansion; no name that can be looked up
			 * has one
			 */
			std::replace(res.begin() + start, res.end(), '/', '_');
			has_macros = true;
			break;
		}
		default:
			return tl::make_unexpected(macro_error{RSPAMD_SPF_MACRO_BAD_ESCAPE});
		}
	}

	if (!has_macros) {
		return std::nullopt;
	}

	res += text;

	return res;
}

auto parse_term(std::string_view text) noexcept -> rspamd_spf_term
{
	rspamd_spf_term term{};

	term.mech = take_qualifier(text);
	term.prefix_v4 = 32;
	term.prefix_v6 = 128;

	const auto name = text.substr(0, text.find_first_of(":=/"));
	/* All of these start with their separator, if they are not empty */
	const auto args = text.substr(name.size());
	auto value = args.substr(0, args.find('/'));
	const auto prefix = args.substr(value.size());

	term.kind = find_kind(name, args);
	value.remove_prefix(value.empty() ? 0 : 1);

	switch (term.kind) {
	case RSPAMD_SPF_TERM_A:
	case RSPAMD_SPF_TERM_MX:
		value = fit_domain(value);

		if (!parse_dual_prefix(prefix, term)) {
			term.error = RSPAMD_SPF_TERM_BAD_PREFIX;
		}
		break;
	case RSPAMD_SPF_TERM_IP4:
	case RSPAMD_SPF_TERM_IP6: {
		const auto is_v4 = term.kind == RSPAMD_SPF_TERM_IP4;

		if (!parse_address(is_v4 ? AF_INET : AF_INET6, value, term.addr)) {
			term.error = RSPAMD_SPF_TERM_BAD_ADDRESS;
		}
		else if (!parse_ip_prefix(prefix, is_v4 ? 32 : 128, is_v4 ? term.prefix_v4 : term.prefix_v6)) {
			term.error = RSPAMD_SPF_TERM_BAD_PREFIX;
		}
		break;
	}
	case RSPAMD_SPF_TERM_EXISTS:
	case RSPAMD_SPF_TERM_INCLUDE:
	case RSPAMD_SPF_TERM_REDIRECT:
		/* These have no prefix, a slash is a part of the domain */
		value = fit_domain(args.substr(1));
		break;
	default:
		break;
	}

	term.text = to_ftok(text);
	term.value = to_ftok(value);

	return term;
}

auto is_all(std::string_view text) noexcept -> bool
{
	take_qualifier(text);

	return iequals(text, "all");
}

auto is_spf1(std::string_view record) noexcept -> bool
{
	/*
	 * The version ends with a space or with the record (RFC 7208, 4.5): `v=spf10`
	 * is another version, that must not be used or counted as this one
	 */
	return take_prefix(record, "v=spf1") && (record.empty() || record.front() == ' ');
}

auto skip_version(std::string_view record) noexcept -> std::optional<record_terms>
{
	record_terms res;

	if (is_spf1(record)) {
		take_prefix(record, "v=spf1");
	}
	else if (take_prefix(record, "spf2.")) {
		/* A digit, a slash and a list of scopes */
		if (record.size() < 2 || record[1] != '/') {
			res.bad_sender_id = true;
		}
		else {
			record.remove_prefix(2);

			while (take_prefix(record, "pra") || take_prefix(record, "mfrom") || take_prefix(record, ",")) {
			}
		}
	}
	else {
		return std::nullopt;
	}

	take_blanks(record);
	res.terms = record;

	return res;
}

}// namespace rspamd::spf

void rspamd_spf_parse_term(const char *text, struct rspamd_spf_term *term)
{
	*term = rspamd::spf::parse_term(text);
}

gboolean rspamd_spf_is_all(const char *text)
{
	return rspamd::spf::is_all(text);
}

void rspamd_spf_expand_macros(rspamd_mempool_t *pool,
							  const struct rspamd_spf_macro_values *values,
							  const char *text,
							  struct rspamd_spf_expansion *res)
{
	*res = {RSPAMD_SPF_MACRO_NONE, '\0', nullptr};

	if (strchr(text, '%') == nullptr) {
		/* As in most of the terms, so the values are not needed */
		return;
	}

	rspamd::spf::macro_values known;

	const auto set_known = [](std::string_view &out, const char *value) {
		if (value != nullptr) {
			out = value;
		}
	};

	set_known(known.sender, values->sender);
	set_known(known.local_part, values->local_part);
	set_known(known.sender_domain, values->sender_domain);
	set_known(known.cur_domain, values->cur_domain);
	set_known(known.helo, values->helo);

	if (values->addr != nullptr && rspamd_inet_address_get_af(values->addr) != AF_UNIX) {
		unsigned int len;
		const auto *bytes = rspamd_inet_address_get_hash_key(values->addr, &len);

		known.ip = {bytes, len};
	}

	const auto expanded = rspamd::spf::expand_macros(text, known);

	if (!expanded) {
		res->status = expanded.error().status;
		res->bad_char = expanded.error().bad_char;
	}
	else if (*expanded) {
		res->status = RSPAMD_SPF_MACRO_EXPANDED;
		res->text = rspamd_mempool_strdup_len(pool, (*expanded)->data(), (*expanded)->size());
	}
}

gboolean rspamd_spf_is_spf1(const char *record)
{
	return rspamd::spf::is_spf1(record);
}

const char *rspamd_spf_skip_version(const char *record, gboolean *bad_sender_id)
{
	const auto res = rspamd::spf::skip_version(record);

	*bad_sender_id = res && res->bad_sender_id;

	return res ? res->terms.data() : nullptr;
}
