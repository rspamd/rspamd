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
#include "scan_identity.h"
#include "cfg_file.h"
#include "cfg_rcl.h"
#include "task.h"
#include "logger.h"
#include "mailbox_canon.h"
#include "mempool_vars_internal.h"
#include "libmime/email_addr.h"
#include "libmime/message.h"
#include "lua/lua_common.h"
#include "lua/lua_classnames.h"
#include "contrib/libev/ev.h"
#include "radix.h"
#include "maps/map.h"
#include "maps/map_helpers.h"
#include "contrib/ankerl/unordered_dense.h"
#include "libutil/cxx/hash_util.hxx"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cmath>
#include <cstdarg>
#include <cstddef>
#include <cstring>
#include <iterator>
#include <memory>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>

#define msg_debug_identity(...) rspamd_conditional_debug_fast(NULL, task->from_addr,                                        \
															  rspamd_identity_log_id, "identity", task->task_pool->tag.uid, \
															  RSPAMD_LOG_FUNC,                                              \
															  __VA_ARGS__)

INIT_LOG_MODULE(identity)

/*
 * A connector as it is configured. The C side sees it as an opaque type.
 */
struct rspamd_identity_connector {
	std::string name;
	/* Both lists are lowercased; a request is compared without case */
	std::vector<std::string> mta_tags;
	std::vector<std::string> mta_names;
	enum rspamd_identity_lane lane = RSPAMD_IDENTITY_LANE_UNKNOWN;
	unsigned int trust = 0;
	std::string tenant;
	std::string profile;
	bool auth_domain = false;
	bool per_recipient = false;
	bool auth_exact = false;
	bool implicit = false;

	/* Whether the request can refuse this connector */
	[[nodiscard]] auto narrowed() const -> bool
	{
		return !mta_tags.empty() || !mta_names.empty();
	}

	[[nodiscard]] auto accepts(std::string_view tag, std::string_view mta_name) const -> bool;
};

struct rspamd_identity_candidates {
	/* In the order they are tried */
	std::vector<const rspamd_identity_connector *> list;
};

/*
 * What a request has said about its identity, after the trust gate: only
 * honoured values get here. Allocated from the task pool, zeroed.
 */
struct rspamd_identity_claims {
	/* A valid tenant id */
	const char *tenant;
	/* In the canonical form */
	const char *account;
	/* Subject of a client certificate */
	const char *cert_subject;
	enum rspamd_identity_lane lane;
	bool has_lane;
	/* Why the assertions cannot be used, nullptr if they can */
	const char *ambiguous;
};

namespace rspamd::identity {

using namespace std::literals;

namespace {

constexpr auto default_timeout = 0.2;
constexpr auto max_timeout = 60.0;
constexpr auto default_max_rcpts = 64u;
constexpr auto max_name_len = 64u;
constexpr auto max_tenant_len = 64u;
constexpr auto n_lanes = 3u;

struct trust_name {
	std::string_view name;
	enum rspamd_identity_trust bit;
};

constexpr std::array<trust_name, 5> trust_names{{
	{"identity"sv, RSPAMD_IDENTITY_TRUST_IDENTITY},
	{"user"sv, RSPAMD_IDENTITY_TRUST_USER},
	{"ip"sv, RSPAMD_IDENTITY_TRUST_IP},
	{"deliver_to"sv, RSPAMD_IDENTITY_TRUST_DELIVER_TO},
	{"settings"sv, RSPAMD_IDENTITY_TRUST_SETTINGS},
}};

struct input_name {
	/* Lowercase */
	std::string_view name;
	enum rspamd_identity_input input;
};

/* The request headers (and query arguments) that the trust gate guards */
constexpr std::array<input_name, 13> input_names{{
	{"user"sv, RSPAMD_IDENTITY_INPUT_USER},
	{"tls-cert-subject"sv, RSPAMD_IDENTITY_INPUT_CERT_SUBJECT},
	{"ip"sv, RSPAMD_IDENTITY_INPUT_IP},
	{"deliver-to"sv, RSPAMD_IDENTITY_INPUT_DELIVER_TO},
	{"settings-id"sv, RSPAMD_IDENTITY_INPUT_SETTINGS_ID},
	{"settings-id-override"sv, RSPAMD_IDENTITY_INPUT_SETTINGS_ID_OVERRIDE},
	{"settings"sv, RSPAMD_IDENTITY_INPUT_SETTINGS},
	{"maxscore"sv, RSPAMD_IDENTITY_INPUT_MAXSCORE},
	{"softscore"sv, RSPAMD_IDENTITY_INPUT_SOFTSCORE},
	{"identity-tenant"sv, RSPAMD_IDENTITY_INPUT_TENANT},
	{"identity-account"sv, RSPAMD_IDENTITY_INPUT_ACCOUNT},
	{"identity-lane"sv, RSPAMD_IDENTITY_INPUT_LANE},
	{"identity-connector"sv, RSPAMD_IDENTITY_INPUT_CONNECTOR},
}};

/* Every name that starts with this belongs to the gate */
constexpr auto identity_prefix = "identity-"sv;

/* Seconds between two log lines about inputs dropped for one trust bit */
constexpr auto drop_log_interval = 60.0;

constexpr std::array<std::string_view, n_lanes> lane_names{
	"unknown"sv,
	"inbound"sv,
	"outbound"sv,
};

constexpr auto ascii_lower(char c) noexcept -> char
{
	return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

auto lowercase(std::string_view in) -> std::string
{
	std::string out{in};
	std::transform(out.begin(), out.end(), out.begin(), ascii_lower);

	return out;
}

/* `lowered` is lowercase already */
auto equal_nocase(std::string_view lowered, std::string_view other) noexcept -> bool
{
	return lowered.size() == other.size() &&
		   std::equal(lowered.begin(), lowered.end(), other.begin(),
					  [](char a, char b) { return a == ascii_lower(b); });
}

auto list_has(const std::vector<std::string> &lowered, std::string_view what) noexcept -> bool
{
	return std::any_of(lowered.begin(), lowered.end(),
					   [&](const auto &elt) { return equal_nocase(elt, what); });
}

auto lists_intersect(const std::vector<std::string> &a,
					 const std::vector<std::string> &b) noexcept -> bool
{
	return std::any_of(a.begin(), a.end(),
					   [&](const auto &elt) { return list_has(b, elt); });
}

/*
 * One element of `clients`: a prefix in the 128 bit space that the radix
 * uses (IPv4 is mapped to ::ffff:a.b.c.d), or the keyword `unix`.
 */
struct client_entry {
	std::array<unsigned char, 16> key{};
	/* Prefix length, 0..128 */
	unsigned int bits = 0;
	bool is_unix = false;
	/* Index in config::connectors */
	std::size_t connector = 0;
	/* As it was written, for the messages */
	std::string text;

	[[nodiscard]] auto same_prefix(const client_entry &other) const noexcept -> bool
	{
		if (is_unix || other.is_unix) {
			return is_unix && other.is_unix;
		}

		return bits == other.bits && key == other.key;
	}

	/* This prefix covers every address of the other one */
	[[nodiscard]] auto contains(const client_entry &other) const noexcept -> bool
	{
		if (is_unix || other.is_unix) {
			return is_unix && other.is_unix;
		}

		if (bits > other.bits) {
			return false;
		}

		const auto bytes = bits / 8;
		const auto rem = bits % 8;

		if (bytes > 0 && std::memcmp(key.data(), other.key.data(), bytes) != 0) {
			return false;
		}

		if (rem > 0) {
			const auto mask = static_cast<unsigned char>(0xffu << (8 - rem));

			return (key[bytes] & mask) == (other.key[bytes] & mask);
		}

		return true;
	}
};

using string_set = ankerl::unordered_dense::set<std::string,
												rspamd::smart_str_hash, rspamd::smart_str_equal>;

struct config {
	std::vector<std::unique_ptr<rspamd_identity_connector>> connectors;
	std::vector<client_entry> clients;
	/* Built by finalize() */
	std::vector<std::unique_ptr<rspamd_identity_candidates>> groups;
	const rspamd_identity_candidates *unix_group = nullptr;
	radix_compressed_t *radix = nullptr;

	double timeout = default_timeout;
	unsigned int max_rcpts = default_max_rcpts;
	std::array<enum rspamd_identity_on_error, n_lanes> on_error{
		RSPAMD_IDENTITY_ON_ERROR_NEUTRAL, /* unknown */
		RSPAMD_IDENTITY_ON_ERROR_NEUTRAL, /* inbound */
		RSPAMD_IDENTITY_ON_ERROR_DEFER,   /* outbound */
	};
	bool learn_on_error = false;
	bool verify_tenant = false;
	std::array<std::string, n_lanes> profiles;
	/* A scan has told once that its profile is not a registered settings id */
	bool profile_miss_logged = false;
	ucl_object_t *directory = nullptr;

	/* Canonicaliser settings */
	bool has_tag_delimiters = false;
	std::string tag_delimiters;
	bool has_dotless = false;
	string_set dotless;
	ankerl::unordered_dense::map<std::string, std::string,
								 rspamd::smart_str_hash, rspamd::smart_str_equal>
		equivalent;
	/* File maps of equivalent domains; the map code writes the pointers */
	std::vector<std::unique_ptr<struct rspamd_hash_map_helper *>> equivalent_maps;
	struct rspamd_mailbox_canon_opts canon_opts{};

	/* The Lua function that resolves identities, -1 if there is none */
	int resolver_cbref = -1;

	config() = default;
	config(const config &) = delete;
	auto operator=(const config &) -> config & = delete;

	~config()
	{
		if (radix != nullptr) {
			radix_destroy_compressed(radix);
		}

		if (directory != nullptr) {
			ucl_object_unref(directory);
		}
	}

	auto update_canon_opts() -> void;
};

auto get_config(const struct rspamd_config *cfg) noexcept -> config *
{
	return cfg != nullptr ? static_cast<config *>(cfg->identity_ctx) : nullptr;
}

auto get_or_create_config(struct rspamd_config *cfg) -> config *
{
	if (cfg->identity_ctx == nullptr) {
		cfg->identity_ctx = new config;
	}

	return static_cast<config *>(cfg->identity_ctx);
}

auto dotless_cb(const char *domain, gsize len, void *ud) -> gboolean
{
	const auto *conf = static_cast<const config *>(ud);

	return conf->dotless.contains(std::string_view{domain, len});
}

/*
 * Equivalent domains of the operator: the inline pairs first, then the local
 * maps in the order they are listed. No remote data can get here.
 */
auto fold_cb(const char *domain, gsize len, gsize *outlen, void *ud) -> const char *
{
	const auto *conf = static_cast<const config *>(ud);

	if (auto it = conf->equivalent.find(std::string_view{domain, len});
		it != conf->equivalent.end()) {
		*outlen = it->second.size();

		return it->second.data();
	}

	for (const auto &map: conf->equivalent_maps) {
		if (*map == nullptr) {
			/* Not loaded (yet) */
			continue;
		}

		const auto *val = static_cast<const char *>(rspamd_match_hash_map(*map, domain, len));

		if (val != nullptr && *val != '\0') {
			*outlen = std::strlen(val);

			return val;
		}
	}

	return nullptr;
}

auto config::update_canon_opts() -> void
{
	canon_opts = {};
	canon_opts.tag_delimiters = has_tag_delimiters ? tag_delimiters.c_str() : nullptr;

	if (has_dotless) {
		canon_opts.is_dotless = dotless_cb;
		canon_opts.dotless_ud = this;
	}

	if (!equivalent.empty() || !equivalent_maps.empty()) {
		canon_opts.fold = fold_cb;
		canon_opts.fold_ud = this;
	}
}

G_GNUC_PRINTF(2, 3)
auto set_error(GError **err, const char *fmt, ...) -> gboolean
{
	va_list ap;

	va_start(ap, fmt);

	if (err != nullptr && *err == nullptr) {
		*err = g_error_new_valist(CFG_RCL_ERROR, EINVAL, fmt, ap);
	}

	va_end(ap);

	return FALSE;
}

/* A domain as it is written in the configuration: lowercased, no spaces */
auto parse_domain(std::string_view in, std::string &out) -> bool
{
	if (in.empty() || in.size() > 255) {
		return false;
	}

	for (auto c: in) {
		if (static_cast<unsigned char>(c) <= 0x20 || c == '@' || c == 0x7f) {
			return false;
		}
	}

	out = lowercase(in);

	return true;
}

/*
 * A key that is written twice in one block is a chain of values in UCL
 * (`clients = [..]; clients = [..];`, or a block and its local.d addition).
 * A list option takes all of them; a scalar option takes the last one.
 */
auto last_value(const ucl_object_t *obj) noexcept -> const ucl_object_t *
{
	while (obj->next != nullptr) {
		obj = obj->next;
	}

	return obj;
}

/*
 * Calls func for every string of a string, of a list of strings and of a
 * chain of these. Returns false if anything else is found or func refuses.
 */
template<typename F>
auto for_each_string(const ucl_object_t *obj, F &&func) -> bool
{
	const auto one = [&](const ucl_object_t *elt) -> bool {
		if (ucl_object_type(elt) != UCL_STRING) {
			return false;
		}

		std::size_t len = 0;
		const auto *str = ucl_object_tolstring(elt, &len);

		return func(std::string_view{str, len});
	};

	for (const auto *part = obj; part != nullptr; part = part->next) {
		if (ucl_object_type(part) == UCL_ARRAY) {
			ucl_object_iter_t it = nullptr;
			const ucl_object_t *cur;

			while ((cur = ucl_object_iterate(part, &it, true)) != nullptr) {
				if (!one(cur)) {
					return false;
				}
			}
		}
		else if (!one(part)) {
			return false;
		}
	}

	return true;
}

auto read_bool(const ucl_object_t *obj, bool &out) -> bool
{
	if (ucl_object_type(obj) != UCL_BOOLEAN) {
		return false;
	}

	out = ucl_object_toboolean(obj);

	return true;
}

auto valid_name(std::string_view name) noexcept -> bool
{
	if (name.empty() || name.size() > max_name_len) {
		return false;
	}

	return std::all_of(name.begin(), name.end(), [](char c) {
		return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			   (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.';
	});
}

auto parse_client(std::string_view in, client_entry &out, std::string &why) -> bool
{
	out = {};
	out.text = std::string{in};

	if (equal_nocase("unix"sv, in)) {
		out.is_unix = true;

		return true;
	}

	auto addr_part = in;
	auto mask_part = std::string_view{};
	auto has_mask = false;

	if (auto slash = in.rfind('/'); slash != std::string_view::npos) {
		addr_part = in.substr(0, slash);
		mask_part = in.substr(slash + 1);
		has_mask = true;
	}

	rspamd_inet_addr_t *addr = nullptr;

	if (addr_part.empty() ||
		!rspamd_parse_inet_address(&addr, addr_part.data(), addr_part.size(),
								   static_cast<enum rspamd_inet_address_parse_flags>(
									   RSPAMD_INET_ADDRESS_PARSE_NO_UNIX |
									   RSPAMD_INET_ADDRESS_PARSE_NO_PORT)) ||
		addr == nullptr) {
		why = "not an IP address, a network or `unix`";

		return false;
	}

	unsigned int klen = 0;
	const auto *key = rspamd_inet_address_get_hash_key(addr, &klen);
	const auto af_bits = klen * 8;

	if (key == nullptr || (klen != 4 && klen != 16)) {
		rspamd_inet_address_free(addr);
		why = "not an IP address, a network or `unix`";

		return false;
	}

	auto mask = af_bits;

	if (has_mask) {
		if (mask_part.empty() || mask_part.size() > 3 ||
			!std::all_of(mask_part.begin(), mask_part.end(),
						 [](char c) { return c >= '0' && c <= '9'; })) {
			rspamd_inet_address_free(addr);
			why = "bad network mask";

			return false;
		}

		mask = 0;

		for (auto c: mask_part) {
			mask = mask * 10 + static_cast<unsigned int>(c - '0');
		}

		if (mask > af_bits) {
			rspamd_inet_address_free(addr);
			why = "network mask is too long";

			return false;
		}
	}

	if (klen == 4) {
		/* The same mapping as radix_find_compressed_addr */
		out.key[10] = 0xff;
		out.key[11] = 0xff;
		std::memcpy(out.key.data() + 12, key, 4);
		out.bits = 96 + mask;
	}
	else {
		std::memcpy(out.key.data(), key, 16);
		out.bits = mask;
	}

	rspamd_inet_address_free(addr);

	/* Clear the host bits: 10.1.2.3/8 and 10.0.0.0/8 are one prefix */
	for (auto bit = out.bits; bit < 128; bit++) {
		out.key[bit / 8] &= static_cast<unsigned char>(~(0x80u >> (bit % 8)));
	}

	return true;
}

auto parse_connector_part(rspamd_identity_connector &connector, std::size_t idx,
						  std::vector<client_entry> &clients,
						  const ucl_object_t *obj, GError **err) -> gboolean
{
	auto *conn = &connector;
	ucl_object_iter_t it = nullptr;
	const ucl_object_t *head;

	while ((head = ucl_object_iterate(obj, &it, true)) != nullptr) {
		const std::string_view key{ucl_object_key(head)};
		const auto *key_s = ucl_object_key(head);
		/* Lists take the whole chain of a repeated key, scalars the last value */
		const auto *cur = last_value(head);

		if (key == "clients"sv) {
			std::string why;
			std::string bad;

			auto ok = for_each_string(head, [&](std::string_view elt) {
				client_entry entry;

				if (!parse_client(elt, entry, why)) {
					bad = std::string{elt};

					return false;
				}

				entry.connector = idx;
				clients.push_back(std::move(entry));

				return true;
			});

			if (!ok) {
				if (why.empty()) {
					return set_error(err, "identity: connector `%s': `clients' must be "
										  "a list of strings",
									 conn->name.c_str());
				}

				return set_error(err, "identity: connector `%s': bad client `%s': %s",
								 conn->name.c_str(), bad.c_str(), why.c_str());
			}
		}
		else if (key == "mta_tags"sv || key == "mta_names"sv) {
			auto &target = (key == "mta_tags"sv) ? conn->mta_tags : conn->mta_names;

			auto ok = for_each_string(head, [&](std::string_view elt) {
				if (elt.empty()) {
					return false;
				}

				target.push_back(lowercase(elt));

				return true;
			});

			if (!ok) {
				return set_error(err, "identity: connector `%s': `%s' must be a list "
									  "of non-empty strings",
								 conn->name.c_str(), key_s);
			}
		}
		else if (key == "lane"sv) {
			std::size_t len = 0;
			const auto *str = ucl_object_type(cur) == UCL_STRING ? ucl_object_tolstring(cur, &len) : nullptr;
			auto lane = RSPAMD_IDENTITY_LANE_UNKNOWN;

			if (str == nullptr || !rspamd_identity_lane_from_string(str, len, &lane) ||
				lane == RSPAMD_IDENTITY_LANE_UNKNOWN) {
				return set_error(err, "identity: connector `%s': bad lane `%s': "
									  "`inbound' or `outbound' is expected",
								 conn->name.c_str(), str != nullptr ? str : "(not a string)");
			}

			conn->lane = lane;
		}
		else if (key == "trust"sv) {
			std::string bad;

			auto ok = for_each_string(head, [&](std::string_view elt) {
				auto bit = RSPAMD_IDENTITY_TRUST_IDENTITY;

				if (!rspamd_identity_trust_from_string(elt.data(), elt.size(), &bit)) {
					bad = std::string{elt};

					return false;
				}

				conn->trust |= bit;

				return true;
			});

			if (!ok) {
				if (bad.empty()) {
					return set_error(err, "identity: connector `%s': `trust' must be "
										  "a list of strings",
									 conn->name.c_str());
				}

				return set_error(err, "identity: connector `%s': unknown trust bit `%s': "
									  "the bits are identity, user, ip, deliver_to and settings",
								 conn->name.c_str(), bad.c_str());
			}
		}
		else if (key == "tenant"sv) {
			std::size_t len = 0;
			const auto *str = ucl_object_type(cur) == UCL_STRING ? ucl_object_tolstring(cur, &len) : nullptr;

			if (str == nullptr || !rspamd_identity_tenant_is_valid(str, len)) {
				return set_error(err, "identity: connector `%s': bad tenant id `%s': an id "
									  "matches ^[a-z0-9][a-z0-9_-]{0,63}$ and `default' is reserved",
								 conn->name.c_str(), str != nullptr ? str : "(not a string)");
			}

			conn->tenant = std::string{str, len};
		}
		else if (key == "profile"sv) {
			std::size_t len = 0;
			const auto *str = ucl_object_type(cur) == UCL_STRING ? ucl_object_tolstring(cur, &len) : nullptr;

			if (str == nullptr || len == 0) {
				return set_error(err, "identity: connector `%s': `profile' must be "
									  "a settings id name",
								 conn->name.c_str());
			}

			conn->profile = std::string{str, len};
		}
		else if (key == "auth_canon"sv) {
			const std::string_view val{ucl_object_type(cur) == UCL_STRING ? ucl_object_tostring(cur) : ""};

			if (val == "exact"sv) {
				conn->auth_exact = true;
			}
			else if (val == "lower"sv) {
				conn->auth_exact = false;
			}
			else {
				return set_error(err, "identity: connector `%s': `auth_canon' must be "
									  "`lower' or `exact'",
								 conn->name.c_str());
			}
		}
		else if (key == "auth_domain"sv || key == "per_recipient"sv) {
			auto &target = (key == "auth_domain"sv) ? conn->auth_domain : conn->per_recipient;

			if (!read_bool(cur, target)) {
				return set_error(err, "identity: connector `%s': `%s' must be a boolean",
								 conn->name.c_str(), key_s);
			}
		}
		else {
			return set_error(err, "identity: connector `%s': unknown option `%s'",
							 conn->name.c_str(), key_s);
		}
	}

	return TRUE;
}

auto parse_connector(struct rspamd_config *cfg, config &conf,
					 std::string_view name, const ucl_object_t *obj,
					 GError **err) -> gboolean
{
	const auto name_len = static_cast<int>(name.size());

	if (!valid_name(name)) {
		return set_error(err, "identity: bad connector name `%.*s': a name is 1 to %d "
							  "characters of [A-Za-z0-9_.-]",
						 name_len, name.data(), static_cast<int>(max_name_len));
	}

	for (const auto &other: conf.connectors) {
		if (other->name == name) {
			return set_error(err, "identity: connector `%.*s' is defined twice",
							 name_len, name.data());
		}
	}

	auto conn = std::make_unique<rspamd_identity_connector>();
	const auto idx = conf.connectors.size();
	std::vector<client_entry> clients;
	conn->name = std::string{name};

	/* A connector written twice in one block is a chain: the parts add up */
	for (const auto *part = obj; part != nullptr; part = part->next) {
		if (ucl_object_type(part) != UCL_OBJECT) {
			return set_error(err, "identity: connector `%.*s' must be an object",
							 name_len, name.data());
		}

		if (!parse_connector_part(*conn, idx, clients, part, err)) {
			return FALSE;
		}
	}

	if (clients.empty()) {
		/* mta_tags and mta_names narrow a match of the peer, they never make one */
		return set_error(err, "identity: connector `%s' has no `clients': a connector "
							  "is matched from the socket peer only",
						 conn->name.c_str());
	}

	msg_info_config("identity: connector %s: %d clients, lane %s, trust 0x%xd%s%s",
					conn->name.c_str(), static_cast<int>(clients.size()),
					rspamd_identity_lane_to_string(conn->lane), conn->trust,
					conn->tenant.empty() ? "" : ", tenant ",
					conn->tenant.c_str());

	conf.connectors.push_back(std::move(conn));
	std::move(clients.begin(), clients.end(), std::back_inserter(conf.clients));

	return TRUE;
}

auto parse_on_error_value(const ucl_object_t *obj, enum rspamd_identity_on_error &out) -> bool
{
	const std::string_view val{ucl_object_type(obj) == UCL_STRING ? ucl_object_tostring(obj) : ""};

	if (val == "neutral"sv) {
		out = RSPAMD_IDENTITY_ON_ERROR_NEUTRAL;
	}
	else if (val == "defer"sv) {
		out = RSPAMD_IDENTITY_ON_ERROR_DEFER;
	}
	else {
		return false;
	}

	return true;
}

auto parse_equivalent(struct rspamd_config *cfg, config &conf,
					  const ucl_object_t *obj, GError **err) -> gboolean
{
	auto add_pair = [&](std::string_view alias, std::string_view canonical) -> gboolean {
		std::string from, to;

		if (!parse_domain(alias, from) || !parse_domain(canonical, to)) {
			return set_error(err, "identity: bad equivalent domains pair `%.*s' -> `%.*s'",
							 static_cast<int>(alias.size()), alias.data(),
							 static_cast<int>(canonical.size()), canonical.data());
		}

		conf.equivalent.insert_or_assign(std::move(from), std::move(to));

		return TRUE;
	};

	const auto add_source = [&](const ucl_object_t *cur) -> gboolean {
		if (ucl_object_type(cur) != UCL_STRING) {
			return set_error(err, "identity: `equivalent_domains' must be an object, "
								  "or a list of pairs and local map files");
		}

		const std::string_view elt{ucl_object_tostring(cur)};

		if (elt.starts_with('/') || elt.starts_with("file://"sv)) {
			/* A local map: `alias canonical` per line, reloaded when it changes */
			auto target = std::make_unique<struct rspamd_hash_map_helper *>(nullptr);

			if (rspamd_map_add(cfg, ucl_object_tostring(cur),
							   "identity equivalent domains",
							   rspamd_kv_list_read,
							   rspamd_kv_list_fin,
							   rspamd_kv_list_dtor,
							   reinterpret_cast<void **>(target.get()),
							   nullptr, RSPAMD_MAP_DEFAULT) == nullptr) {
				return set_error(err, "identity: cannot add the equivalent domains map `%s'",
								 ucl_object_tostring(cur));
			}

			conf.equivalent_maps.push_back(std::move(target));

			return TRUE;
		}

		if (auto sep = elt.find_first_of(" \t"sv); sep != std::string_view::npos) {
			auto rest = elt.substr(sep);

			rest.remove_prefix(std::min(rest.find_first_not_of(" \t"sv), rest.size()));

			return add_pair(elt.substr(0, sep), rest);
		}

		/*
		 * Everything else, a remote map first of all: folding decides whose
		 * mail it is, so only the operator's own data may do it
		 */
		return set_error(err, "identity: `equivalent_domains': `%s' is neither an "
							  "`alias canonical' pair nor a local file: only "
							  "operator-local sources are allowed here",
						 ucl_object_tostring(cur));
	};

	for (const auto *part = obj; part != nullptr; part = part->next) {
		ucl_object_iter_t it = nullptr;
		const ucl_object_t *cur;

		if (ucl_object_type(part) == UCL_OBJECT) {
			/* alias = "canonical"; */
			while ((cur = ucl_object_iterate(part, &it, true)) != nullptr) {
				cur = last_value(cur);

				if (ucl_object_type(cur) != UCL_STRING) {
					return set_error(err, "identity: `equivalent_domains': the value of `%s' "
										  "must be a domain",
									 ucl_object_key(cur));
				}

				if (!add_pair(ucl_object_key(cur), ucl_object_tostring(cur))) {
					return FALSE;
				}
			}
		}
		else if (ucl_object_type(part) == UCL_ARRAY) {
			while ((cur = ucl_object_iterate(part, &it, true)) != nullptr) {
				if (!add_source(cur)) {
					return FALSE;
				}
			}
		}
		else if (!add_source(part)) {
			return FALSE;
		}
	}

	return TRUE;
}

/* A directory that is written and is not empty */
auto directory_is_set(const ucl_object_t *obj) noexcept -> bool
{
	if (obj == nullptr || ucl_object_type(obj) != UCL_OBJECT) {
		return false;
	}

	ucl_object_iter_t it = nullptr;

	return ucl_object_iterate(obj, &it, true) != nullptr;
}

constexpr auto directory_max_cache_size = 16777216;
constexpr auto directory_max_ttl = 86400.0;

/* One element of `directory.backends` */
auto check_directory_backend(const ucl_object_t *backend, unsigned int idx,
							 string_set &names, GError **err) -> bool
{
	if (ucl_object_type(backend) != UCL_OBJECT) {
		return set_error(err, "identity: `directory': backend #%u must be an object", idx);
	}

	const auto *type = ucl_object_lookup(backend, "type");

	if (type == nullptr || ucl_object_type(type) != UCL_STRING || type->len == 0) {
		return set_error(err, "identity: `directory': backend #%u has no `type' "
							  "(`map', `redis' or what a plugin has registered)",
						 idx);
	}

	const auto *name = ucl_object_lookup(backend, "name");

	if (name != nullptr && (ucl_object_type(name) != UCL_STRING || name->len == 0)) {
		return set_error(err, "identity: `directory': backend #%u: `name' must be a string", idx);
	}

	/* A backend goes by its type unless it has a name */
	std::string id{ucl_object_tostring(name != nullptr ? name : type)};

	if (!names.insert(id).second) {
		return set_error(err, "identity: `directory': two backends are named `%s': give them "
							  "different `name's",
						 id.c_str());
	}

	return true;
}

/*
 * The shape of `identity.directory`: what every backend has in common. The
 * options of a backend are its own business and are checked by the Lua code
 * that builds it, see rspamd_identity_config_post_load().
 */
auto check_directory(const ucl_object_t *head, GError **err) -> bool
{
	if (head->next != nullptr) {
		return set_error(err, "identity: `directory' is written more than once in one section");
	}

	if (ucl_object_type(head) != UCL_OBJECT) {
		return set_error(err, "identity: `directory' must be an object: "
							  "directory { backends = [ { type = \"map\"; ... } ]; }");
	}

	if (!directory_is_set(head)) {
		/* `directory { }` is no directory */
		return true;
	}

	ucl_object_iter_t it = nullptr;
	const ucl_object_t *elt;
	string_set names;
	auto nbackends = 0u;

	while ((elt = ucl_object_iterate(head, &it, true)) != nullptr) {
		const std::string_view key{ucl_object_key(elt)};
		const auto *cur = last_value(elt);

		if (key == "backends"sv) {
			/* A list, one object, or the key repeated: all the same */
			for (const auto *part = elt; part != nullptr; part = part->next) {
				if (ucl_object_type(part) == UCL_ARRAY) {
					ucl_object_iter_t bit = nullptr;
					const ucl_object_t *backend;

					while ((backend = ucl_object_iterate(part, &bit, true)) != nullptr) {
						if (!check_directory_backend(backend, ++nbackends, names, err)) {
							return false;
						}
					}
				}
				else if (!check_directory_backend(part, ++nbackends, names, err)) {
					return false;
				}
			}
		}
		else if (key == "prefix"sv) {
			if (ucl_object_type(cur) != UCL_STRING) {
				return set_error(err, "identity: `directory': `prefix' must be a string");
			}
		}
		else if (key == "cache_size"sv) {
			int64_t val = 0;

			if (ucl_object_type(cur) != UCL_INT || !ucl_object_toint_safe(cur, &val) ||
				val < 1 || val > directory_max_cache_size) {
				return set_error(err, "identity: `directory': `cache_size' must be a whole "
									  "number from 1 to %d",
								 directory_max_cache_size);
			}
		}
		else if (key == "cache_ttl"sv || key == "negative_ttl"sv) {
			auto val = 0.0;

			if (!ucl_object_todouble_safe(cur, &val) || !std::isfinite(val) ||
				val < 0 || val > directory_max_ttl) {
				return set_error(err, "identity: `directory': `%s' must be a time from 0 "
									  "to %d seconds",
								 ucl_object_key(elt), static_cast<int>(directory_max_ttl));
			}
		}
		else {
			return set_error(err, "identity: `directory': unknown option `%s'",
							 ucl_object_key(elt));
		}
	}

	if (nbackends == 0) {
		return set_error(err, "identity: `directory' has no backend: "
							  "directory { backends = [ { type = \"map\"; ... } ]; }");
	}

	return true;
}

/*
 * Two connectors on one and the same client prefix must never both accept
 * a request: either exactly one of them is narrowed (it is tried first and
 * the other one takes the rest), or both are and their `mta_tags` (or their
 * `mta_names`) have nothing in common.
 */
auto distinguishable(const rspamd_identity_connector &a,
					 const rspamd_identity_connector &b) noexcept -> bool
{
	if (a.narrowed() != b.narrowed()) {
		return true;
	}

	if (!a.narrowed()) {
		return false;
	}

	if (!a.mta_tags.empty() && !b.mta_tags.empty() &&
		!lists_intersect(a.mta_tags, b.mta_tags)) {
		return true;
	}

	return !a.mta_names.empty() && !b.mta_names.empty() &&
		   !lists_intersect(a.mta_names, b.mta_names);
}

/* The order candidates are tried in: the most specific prefix first, and on
 * one prefix the narrowed connector first */
auto build_group(const config &conf, const client_entry &for_prefix)
	-> std::unique_ptr<rspamd_identity_candidates>
{
	std::vector<const client_entry *> matching;

	for (const auto &entry: conf.clients) {
		if (entry.contains(for_prefix)) {
			matching.push_back(&entry);
		}
	}

	std::stable_sort(matching.begin(), matching.end(),
					 [&](const client_entry *a, const client_entry *b) {
						 if (a->bits != b->bits) {
							 return a->bits > b->bits;
						 }

						 const auto an = conf.connectors[a->connector]->narrowed();
						 const auto bn = conf.connectors[b->connector]->narrowed();

						 return an && !bn;
					 });

	auto group = std::make_unique<rspamd_identity_candidates>();

	for (const auto *entry: matching) {
		const auto *conn = conf.connectors[entry->connector].get();

		if (std::find(group->list.begin(), group->list.end(), conn) == group->list.end()) {
			group->list.push_back(conn);
		}
	}

	return group;
}

/* What a unix socket gets when no configured connector takes it */
auto implicit_unix_connector() -> const rspamd_identity_connector *
{
	static const auto conn = [] {
		rspamd_identity_connector c;
		c.name = "unix";
		c.trust = RSPAMD_IDENTITY_TRUST_ALL;
		c.implicit = true;

		return c;
	}();

	return &conn;
}

/*
 * The connector that makes a bound peer a hop: one with the `identity` bit
 * that a request of this peer can get. That is the connector of the request,
 * or any candidate up to the first one that takes every request (the tag of
 * a proxied request is the word of the client of the proxy, so it must not
 * lead away from the connector of the proxy). Candidates after that one are
 * never reached by this peer, whatever it sends: they make it no hop.
 * @return the connector, nullptr if the peer is no hop
 */
auto hop_connector(const struct rspamd_identity_peer *peer) -> const rspamd_identity_connector *
{
	const auto may_be_hop = [](const rspamd_identity_connector *conn) {
		return (conn->trust & RSPAMD_IDENTITY_TRUST_IDENTITY) != 0;
	};

	if (peer->connector != nullptr && may_be_hop(peer->connector)) {
		return peer->connector;
	}

	if (peer->candidates != nullptr) {
		for (const auto *conn: peer->candidates->list) {
			if (may_be_hop(conn)) {
				return conn;
			}

			if (!conn->narrowed()) {
				/* It takes every request: nothing after it is ever tried */
				return nullptr;
			}
		}
	}

	if (peer->flags & RSPAMD_IDENTITY_PEER_UNIX) {
		/* What a unix socket gets when every candidate refuses the request */
		return implicit_unix_connector();
	}

	return nullptr;
}

}// namespace

}// namespace rspamd::identity

auto rspamd_identity_connector::accepts(std::string_view tag, std::string_view mta_name) const -> bool
{
	using rspamd::identity::list_has;

	if (!mta_tags.empty() && (tag.empty() || !list_has(mta_tags, tag))) {
		return false;
	}

	if (!mta_names.empty() && (mta_name.empty() || !list_has(mta_names, mta_name))) {
		return false;
	}

	return true;
}

using namespace rspamd::identity;

gboolean
rspamd_identity_config_parse(struct rspamd_config *cfg, const ucl_object_t *obj,
							 GError **err)
{
	if (cfg == nullptr || obj == nullptr || ucl_object_type(obj) != UCL_OBJECT) {
		return set_error(err, "identity: the section must be an object");
	}

	ucl_object_iter_t it = nullptr;
	const ucl_object_t *head;
	config *conf = nullptr;

	while ((head = ucl_object_iterate(obj, &it, true)) != nullptr) {
		const std::string_view key{ucl_object_key(head)};
		const auto *key_s = ucl_object_key(head);
		/* Lists and objects take the whole chain of a repeated key, scalars
		 * the last value */
		const auto *cur = last_value(head);

		/* An empty section configures nothing and costs nothing */
		if (conf == nullptr) {
			conf = get_or_create_config(cfg);
		}

		if (key == "connectors"sv) {
			for (const auto *part = head; part != nullptr; part = part->next) {
				if (ucl_object_type(part) != UCL_OBJECT) {
					return set_error(err, "identity: `connectors' must be an object");
				}

				ucl_object_iter_t cit = nullptr;
				const ucl_object_t *conn;

				while ((conn = ucl_object_iterate(part, &cit, true)) != nullptr) {
					if (!parse_connector(cfg, *conf, ucl_object_key(conn), conn, err)) {
						return FALSE;
					}
				}
			}
		}
		else if (key == "timeout"sv) {
			auto val = 0.0;

			if (!ucl_object_todouble_safe(cur, &val) || !std::isfinite(val) ||
				val <= 0 || val > max_timeout) {
				return set_error(err, "identity: `timeout' must be a time between 0 "
									  "and %d seconds",
								 static_cast<int>(max_timeout));
			}

			conf->timeout = val;
		}
		else if (key == "max_rcpts"sv) {
			int64_t val = 0;

			if (ucl_object_type(cur) != UCL_INT || !ucl_object_toint_safe(cur, &val) ||
				val < 1 || val > 65535) {
				return set_error(err, "identity: `max_rcpts' must be a number "
									  "between 1 and 65535");
			}

			conf->max_rcpts = static_cast<unsigned int>(val);
		}
		else if (key == "on_error"sv) {
			for (const auto *part = head; part != nullptr; part = part->next) {
				if (ucl_object_type(part) != UCL_OBJECT) {
					auto val = RSPAMD_IDENTITY_ON_ERROR_NEUTRAL;

					if (!parse_on_error_value(part, val)) {
						return set_error(err, "identity: `on_error' must be `neutral', "
											  "`defer' or an object of these per lane");
					}

					conf->on_error.fill(val);

					continue;
				}

				ucl_object_iter_t lit = nullptr;
				const ucl_object_t *elt;

				while ((elt = ucl_object_iterate(part, &lit, true)) != nullptr) {
					auto lane = RSPAMD_IDENTITY_LANE_UNKNOWN;
					const auto *lane_s = ucl_object_key(elt);

					if (!rspamd_identity_lane_from_string(lane_s, strlen(lane_s), &lane)) {
						return set_error(err, "identity: `on_error': unknown lane `%s'", lane_s);
					}

					if (!parse_on_error_value(last_value(elt), conf->on_error[lane])) {
						return set_error(err, "identity: `on_error' of the lane `%s' must "
											  "be `neutral' or `defer'",
										 lane_s);
					}
				}
			}
		}
		else if (key == "learn_on_error"sv || key == "verify_tenant"sv) {
			auto &target = (key == "learn_on_error"sv) ? conf->learn_on_error : conf->verify_tenant;

			if (!read_bool(cur, target)) {
				return set_error(err, "identity: `%s' must be a boolean", key_s);
			}
		}
		else if (key == "tag_delimiters"sv) {
			std::string delims;

			auto ok = for_each_string(head, [&](std::string_view elt) {
				for (auto c: elt) {
					const auto uc = static_cast<unsigned char>(c);

					if (uc <= 0x20 || uc >= 0x7f || c == '@' ||
						g_ascii_isalnum(c)) {
						return false;
					}

					if (delims.find(c) == std::string::npos) {
						delims.push_back(c);
					}
				}

				return true;
			});

			if (!ok) {
				return set_error(err, "identity: `tag_delimiters' must be a string (or "
									  "a list of strings) of ASCII punctuation "
									  "characters other than `@'");
			}

			conf->has_tag_delimiters = true;
			conf->tag_delimiters = std::move(delims);
		}
		else if (key == "dotless_domains"sv) {
			string_set domains;

			auto ok = for_each_string(head, [&](std::string_view elt) {
				std::string dom;

				if (!parse_domain(elt, dom)) {
					return false;
				}

				domains.insert(std::move(dom));

				return true;
			});

			if (!ok) {
				return set_error(err, "identity: `dotless_domains' must be a list "
									  "of domains");
			}

			conf->has_dotless = true;
			conf->dotless = std::move(domains);
		}
		else if (key == "equivalent_domains"sv) {
			if (!parse_equivalent(cfg, *conf, head, err)) {
				return FALSE;
			}
		}
		else if (key == "profiles"sv) {
			for (const auto *part = head; part != nullptr; part = part->next) {
				if (ucl_object_type(part) != UCL_OBJECT) {
					return set_error(err, "identity: `profiles' must be an object of "
										  "settings id names per lane");
				}

				ucl_object_iter_t pit = nullptr;
				const ucl_object_t *elt;

				while ((elt = ucl_object_iterate(part, &pit, true)) != nullptr) {
					auto lane = RSPAMD_IDENTITY_LANE_UNKNOWN;
					const auto *lane_s = ucl_object_key(elt);

					elt = last_value(elt);

					if (!rspamd_identity_lane_from_string(lane_s, strlen(lane_s), &lane)) {
						return set_error(err, "identity: `profiles': unknown lane `%s'", lane_s);
					}

					if (ucl_object_type(elt) != UCL_STRING || elt->len == 0) {
						return set_error(err, "identity: `profiles': the profile of the lane "
											  "`%s' must be a settings id name",
										 lane_s);
					}

					conf->profiles[lane] = ucl_object_tostring(elt);
				}
			}
		}
		else if (key == "directory"sv) {
			if (!check_directory(head, err)) {
				return FALSE;
			}

			/* Kept as it is written: the Lua code that builds it reads it */
			if (conf->directory != nullptr) {
				ucl_object_unref(conf->directory);
			}

			conf->directory = ucl_object_ref(head);
		}
		else {
			return set_error(err, "identity: unknown option `%s'", key_s);
		}
	}

	return TRUE;
}

gboolean
rspamd_identity_config_finalize(struct rspamd_config *cfg, GError **err)
{
	auto *conf = get_config(cfg);

	if (conf == nullptr) {
		return TRUE;
	}

	conf->groups.clear();
	conf->unix_group = nullptr;

	if (conf->radix != nullptr) {
		radix_destroy_compressed(conf->radix);
		conf->radix = nullptr;
	}

	conf->update_canon_opts();

	if (cfg->task_timeout > 0 && conf->timeout >= cfg->task_timeout) {
		msg_warn_config("identity: timeout (%.3f) is not less than task_timeout (%.3f): "
						"a scan can be given up before its identity is known",
						conf->timeout, cfg->task_timeout);
	}

	if (directory_is_set(conf->directory) && conf->connectors.empty()) {
		return set_error(err, "identity: a directory is configured but no connector is. "
							  "With a directory, a `User' or `Deliver-To' request header "
							  "chooses a tenant, so these headers must not be taken from "
							  "everyone: define `identity { connectors { ... } }' for the "
							  "sources that are trusted to send them");
	}

	const auto &clients = conf->clients;

	for (std::size_t i = 0; i < clients.size(); i++) {
		for (auto j = i + 1; j < clients.size(); j++) {
			const auto &a = clients[i], &b = clients[j];

			if (a.connector == b.connector || !a.same_prefix(b)) {
				continue;
			}

			const auto &ca = *conf->connectors[a.connector];
			const auto &cb = *conf->connectors[b.connector];

			if (!distinguishable(ca, cb)) {
				return set_error(err, "identity: connectors `%s' and `%s' both list the "
									  "client `%s' and nothing tells them apart: give one of "
									  "them `mta_tags' or `mta_names', or give both lists "
									  "that have no value in common",
								 ca.name.c_str(), cb.name.c_str(), a.text.c_str());
			}
		}
	}

	/* One group per distinct prefix; a radix value is its index plus one */
	std::vector<const client_entry *> prefixes;

	for (const auto &entry: clients) {
		const auto seen = std::any_of(prefixes.begin(), prefixes.end(),
									  [&](const auto *p) { return p->same_prefix(entry); });

		if (!seen) {
			prefixes.push_back(&entry);
		}
	}

	for (const auto *prefix: prefixes) {
		conf->groups.push_back(build_group(*conf, *prefix));

		if (prefix->is_unix) {
			conf->unix_group = conf->groups.back().get();
		}
		else {
			if (conf->radix == nullptr) {
				conf->radix = radix_create_compressed("identity_clients");
			}

			radix_insert_compressed(conf->radix, prefix->key.data(), prefix->key.size(),
									128 - prefix->bits, conf->groups.size());
		}
	}

	return TRUE;
}

gboolean
rspamd_identity_config_post_load(struct rspamd_config *cfg, GError **err)
{
	const auto *conf = get_config(cfg);

	if (conf == nullptr || !directory_is_set(conf->directory) || cfg->lua_state == nullptr) {
		return TRUE;
	}

	auto *L = RSPAMD_LUA_CFG_STATE(cfg);
	const auto top = lua_gettop(L);

	lua_pushcfunction(L, rspamd_lua_traceback);
	const auto err_idx = lua_gettop(L);

	if (!rspamd_lua_require_function(L, "lua_identity", "setup")) {
		lua_settop(L, top);

		return set_error(err, "identity: a directory is configured but the code that "
							  "serves it (lua_identity) cannot be loaded");
	}

	auto **pcfg = static_cast<struct rspamd_config **>(lua_newuserdata(L, sizeof(struct rspamd_config *)));
	rspamd_lua_setclass(L, rspamd_config_classname, -1);
	*pcfg = cfg;
	ucl_object_push_lua(L, conf->directory, true);
	lua_createtable(L, 0, 1);
	lua_pushnumber(L, conf->timeout);
	lua_setfield(L, -2, "timeout");

	auto ok = true;

	if (lua_pcall(L, 3, 2, err_idx) != 0) {
		ok = set_error(err, "identity: `directory': %s", lua_tostring(L, -1));
	}
	else if (!lua_toboolean(L, -2)) {
		const auto *why = lua_tostring(L, -1);

		ok = set_error(err, "identity: `directory': %s", why != nullptr ? why : "cannot be set up");
	}

	lua_settop(L, top);

	if (!ok) {
		return FALSE;
	}

	/*
	 * A directory is of no use without somebody who asks it. The plugins and
	 * the Lua files of the configuration are loaded by now: a resolver that
	 * one of them has set is kept, otherwise the rules of lua_identity become
	 * the resolver. Whoever sets a resolver later replaces it.
	 */
	if (conf->resolver_cbref != -1) {
		msg_info_config("identity: a directory is configured and the "
						"configuration has set a resolver of its own, it is kept");

		return TRUE;
	}

	if (!rspamd_lua_require_function(L, "lua_identity", "resolve")) {
		lua_settop(L, top);

		return set_error(err, "identity: a directory is configured but "
							  "lua_identity has no resolver for it");
	}

	rspamd_identity_set_resolver(cfg, luaL_ref(L, LUA_REGISTRYINDEX));
	lua_settop(L, top);
	msg_info_config("identity: identities are resolved through the directory");

	return TRUE;
}

unsigned int
rspamd_identity_config_check_profiles(struct rspamd_config *cfg)
{
	const auto *conf = get_config(cfg);
	auto missing = 0u;

	if (conf == nullptr) {
		return missing;
	}

	const auto known = [&](const std::string &name) {
		auto *elt = rspamd_config_find_settings_name_ref(cfg, name.data(), name.size());

		if (elt == nullptr) {
			missing++;

			return false;
		}

		REF_RELEASE(elt);

		return true;
	};

	for (auto lane = 0u; lane < conf->profiles.size(); lane++) {
		const auto &name = conf->profiles[lane];

		if (!name.empty() && !known(name)) {
			msg_err_config("identity: `profiles': the profile `%s' of the lane `%s' is "
						   "not a registered settings id (a rule of the `settings' "
						   "section, by its name or its `id'): the scans of this lane "
						   "get no profile",
						   name.c_str(),
						   rspamd_identity_lane_to_string(static_cast<enum rspamd_identity_lane>(lane)));
		}
	}

	for (const auto &conn: conf->connectors) {
		if (!conn->profile.empty() && !known(conn->profile)) {
			msg_err_config("identity: connector `%s': the profile `%s' is not a "
						   "registered settings id (a rule of the `settings' section, "
						   "by its name or its `id'): the scans of this connector get "
						   "the profile of their lane, if there is one",
						   conn->name.c_str(), conn->profile.c_str());
		}
	}

	return missing;
}

void rspamd_identity_config_free(struct rspamd_config *cfg)
{
	if (cfg != nullptr && cfg->identity_ctx != nullptr) {
		auto *conf = static_cast<config *>(cfg->identity_ctx);

		if (conf->resolver_cbref != -1 && cfg->lua_state != nullptr) {
			luaL_unref(RSPAMD_LUA_CFG_STATE(cfg), LUA_REGISTRYINDEX, conf->resolver_cbref);
		}

		delete conf;
		cfg->identity_ctx = nullptr;
	}
}

void rspamd_identity_set_resolver(struct rspamd_config *cfg, int cbref)
{
	if (cbref == -1 && get_config(cfg) == nullptr) {
		return;
	}

	auto *conf = get_or_create_config(cfg);

	if (conf->resolver_cbref != -1) {
		if (cbref != -1) {
			msg_info_config("identity: the resolver is replaced by another one");
		}

		luaL_unref(RSPAMD_LUA_CFG_STATE(cfg), LUA_REGISTRYINDEX, conf->resolver_cbref);
	}

	conf->resolver_cbref = cbref;
}

gboolean
rspamd_identity_has_resolver(const struct rspamd_config *cfg)
{
	const auto *conf = get_config(cfg);

	return conf != nullptr && conf->resolver_cbref != -1;
}

gboolean
rspamd_identity_has_connectors(const struct rspamd_config *cfg)
{
	const auto *conf = get_config(cfg);

	return conf != nullptr && !conf->connectors.empty();
}

gboolean
rspamd_identity_has_directory(const struct rspamd_config *cfg)
{
	const auto *conf = get_config(cfg);

	return conf != nullptr && directory_is_set(conf->directory);
}

const ucl_object_t *
rspamd_identity_get_directory(const struct rspamd_config *cfg)
{
	const auto *conf = get_config(cfg);

	return conf != nullptr ? conf->directory : nullptr;
}

double
rspamd_identity_get_timeout(const struct rspamd_config *cfg)
{
	const auto *conf = get_config(cfg);

	return conf != nullptr ? conf->timeout : default_timeout;
}

unsigned int
rspamd_identity_get_max_rcpts(const struct rspamd_config *cfg)
{
	const auto *conf = get_config(cfg);

	return conf != nullptr ? conf->max_rcpts : default_max_rcpts;
}

enum rspamd_identity_on_error
rspamd_identity_get_on_error(const struct rspamd_config *cfg,
							 enum rspamd_identity_lane lane)
{
	const auto *conf = get_config(cfg);
	const auto idx = static_cast<unsigned int>(lane) < n_lanes ? static_cast<unsigned int>(lane) : 0u;

	if (conf != nullptr) {
		return conf->on_error[idx];
	}

	return lane == RSPAMD_IDENTITY_LANE_OUTBOUND ? RSPAMD_IDENTITY_ON_ERROR_DEFER : RSPAMD_IDENTITY_ON_ERROR_NEUTRAL;
}

gboolean
rspamd_identity_get_learn_on_error(const struct rspamd_config *cfg)
{
	const auto *conf = get_config(cfg);

	return conf != nullptr && conf->learn_on_error;
}

gboolean
rspamd_identity_get_verify_tenant(const struct rspamd_config *cfg)
{
	const auto *conf = get_config(cfg);

	return conf != nullptr && conf->verify_tenant;
}

const char *
rspamd_identity_get_profile(const struct rspamd_config *cfg,
							enum rspamd_identity_lane lane)
{
	const auto *conf = get_config(cfg);

	if (conf == nullptr || static_cast<unsigned int>(lane) >= n_lanes ||
		conf->profiles[lane].empty()) {
		return nullptr;
	}

	return conf->profiles[lane].c_str();
}

const struct rspamd_mailbox_canon_opts *
rspamd_identity_get_canon_opts(const struct rspamd_config *cfg)
{
	static const struct rspamd_mailbox_canon_opts defaults{};
	const auto *conf = get_config(cfg);

	return conf != nullptr ? &conf->canon_opts : &defaults;
}

unsigned int
rspamd_identity_connectors_count(const struct rspamd_config *cfg)
{
	const auto *conf = get_config(cfg);

	return conf != nullptr ? static_cast<unsigned int>(conf->connectors.size()) : 0u;
}

const struct rspamd_identity_connector *
rspamd_identity_find_connector(const struct rspamd_config *cfg, const char *name)
{
	const auto *conf = get_config(cfg);

	if (conf == nullptr || name == nullptr) {
		return nullptr;
	}

	for (const auto &conn: conf->connectors) {
		if (conn->name == name) {
			return conn.get();
		}
	}

	return nullptr;
}

void rspamd_identity_match_peer(const struct rspamd_config *cfg,
								const rspamd_inet_addr_t *addr,
								struct rspamd_identity_peer *peer)
{
	const auto *conf = get_config(cfg);

	*peer = {};
	peer->flags = RSPAMD_IDENTITY_PEER_SET;

	if (addr == nullptr) {
		return;
	}

	if (rspamd_inet_address_get_af(addr) == AF_UNIX) {
		peer->flags |= RSPAMD_IDENTITY_PEER_UNIX;

		if (conf != nullptr) {
			peer->candidates = conf->unix_group;
		}

		return;
	}

	if (conf != nullptr && conf->radix != nullptr) {
		const auto val = radix_find_compressed_addr(conf->radix, addr);

		if (val != RADIX_NO_VALUE && val >= 1 && val <= conf->groups.size()) {
			peer->candidates = conf->groups[val - 1].get();
		}
	}
}

const struct rspamd_identity_connector *
rspamd_identity_peer_bind(struct rspamd_identity_peer *peer,
						  const char *mta_tag, gsize tag_len,
						  const char *mta_name, gsize name_len)
{
	if (peer->flags & RSPAMD_IDENTITY_PEER_BOUND) {
		return peer->connector;
	}

	peer->flags |= RSPAMD_IDENTITY_PEER_BOUND;
	peer->connector = nullptr;

	if (!(peer->flags & RSPAMD_IDENTITY_PEER_SET)) {
		/* Not a network client: there is nothing to match */
		return nullptr;
	}

	const std::string_view tag{mta_tag != nullptr ? mta_tag : "", mta_tag != nullptr ? tag_len : 0};
	const std::string_view name{mta_name != nullptr ? mta_name : "", mta_name != nullptr ? name_len : 0};

	if (peer->candidates != nullptr) {
		for (const auto *conn: peer->candidates->list) {
			if (conn->accepts(tag, name)) {
				peer->connector = conn;

				return conn;
			}
		}
	}

	if (peer->flags & RSPAMD_IDENTITY_PEER_UNIX) {
		peer->connector = implicit_unix_connector();
	}

	return peer->connector;
}

unsigned int
rspamd_identity_peer_trust(const struct rspamd_identity_peer *peer)
{
	if (!(peer->flags & RSPAMD_IDENTITY_PEER_SET)) {
		return RSPAMD_IDENTITY_TRUST_ALL;
	}

	auto trust = peer->trust;

	if ((peer->flags & RSPAMD_IDENTITY_PEER_BOUND) && peer->connector != nullptr) {
		trust |= peer->connector->trust;
	}

	if (peer->flags & RSPAMD_IDENTITY_PEER_HOP) {
		/* A hop passes on no more than it is trusted for itself */
		trust &= peer->hop_trust;
	}

	return trust & RSPAMD_IDENTITY_TRUST_ALL;
}

gboolean
rspamd_identity_peer_trusts(const struct rspamd_config *cfg,
							const struct rspamd_identity_peer *peer,
							enum rspamd_identity_trust bit)
{
	if (!(peer->flags & RSPAMD_IDENTITY_PEER_SET)) {
		return TRUE;
	}

	if (bit != RSPAMD_IDENTITY_TRUST_IDENTITY && !rspamd_identity_has_connectors(cfg)) {
		/* Legacy mode: these headers are honoured from anyone, as before */
		return TRUE;
	}

	return (rspamd_identity_peer_trust(peer) & bit) != 0;
}

gboolean
rspamd_identity_peer_honours(const struct rspamd_config *cfg,
							 const struct rspamd_identity_peer *peer,
							 enum rspamd_identity_trust bit,
							 enum rspamd_identity_carrier carrier)
{
	if (!(peer->flags & RSPAMD_IDENTITY_PEER_SET)) {
		return TRUE;
	}

	if (carrier == RSPAMD_IDENTITY_CARRIER_HEADER && (peer->vouched & bit) != 0) {
		/* A trusted hop has let it through, or has written it itself */
		return TRUE;
	}

	return rspamd_identity_peer_trusts(cfg, peer, bit);
}

enum rspamd_identity_hop_result
rspamd_identity_peer_apply_hop(const struct rspamd_config *cfg,
							   struct rspamd_identity_peer *peer,
							   const char *name, gsize len)
{
	if (!(peer->flags & RSPAMD_IDENTITY_PEER_SET) ||
		(peer->flags & (RSPAMD_IDENTITY_PEER_HOP | RSPAMD_IDENTITY_PEER_GATED))) {
		/* No network peer to be a hop, or the hop is known already */
		return RSPAMD_IDENTITY_HOP_IGNORED;
	}

	if (!(peer->flags & RSPAMD_IDENTITY_PEER_BOUND)) {
		rspamd_identity_peer_bind(peer, nullptr, 0, nullptr, 0);
	}

	/*
	 * Only a connector makes a hop. The bits of the transport (the password
	 * of a controller request) are given to a client and do not count here.
	 */
	const auto *via = hop_connector(peer);

	if (via == nullptr) {
		return RSPAMD_IDENTITY_HOP_IGNORED;
	}

	/*
	 * From here on the request is the one of the client of the hop. Whatever
	 * the hop says, it passes on no more than it is trusted for itself:
	 * otherwise the `identity` bit alone would stand for every other bit.
	 */
	peer->flags |= RSPAMD_IDENTITY_PEER_HOP;
	peer->hop_trust = via->trust & RSPAMD_IDENTITY_TRUST_ALL;
	peer->connector = nullptr;
	peer->trust = 0;
	peer->vouched = 0;

	if (name == nullptr) {
		peer->flags |= RSPAMD_IDENTITY_PEER_HOP_UNKNOWN;

		return RSPAMD_IDENTITY_HOP_CONFLICT;
	}

	std::string_view sv{name, len};

	while (!sv.empty() && (sv.front() == ' ' || sv.front() == '\t')) {
		sv.remove_prefix(1);
	}

	while (!sv.empty() && (sv.back() == ' ' || sv.back() == '\t')) {
		sv.remove_suffix(1);
	}

	if (sv == RSPAMD_IDENTITY_HOP_LEGACY) {
		/* A hop with no connectors: only the assertions have met a gate */
		peer->vouched = RSPAMD_IDENTITY_TRUST_IDENTITY & peer->hop_trust;

		return RSPAMD_IDENTITY_HOP_NO_CONNECTOR;
	}

	if (sv.empty() || sv == RSPAMD_IDENTITY_HOP_NONE) {
		/* What a hop with connectors has let through has passed its gate */
		peer->vouched = peer->hop_trust;

		return RSPAMD_IDENTITY_HOP_NO_CONNECTOR;
	}

	if (sv == RSPAMD_IDENTITY_HOP_UNIX) {
		/*
		 * A unix socket client of the hop that no connector has taken there:
		 * it is here what it is there, as far as the hop is trusted
		 */
		peer->vouched = peer->hop_trust;
		peer->connector = implicit_unix_connector();

		return RSPAMD_IDENTITY_HOP_KNOWN;
	}

	if (const auto *conf = get_config(cfg); conf != nullptr) {
		for (const auto &conn: conf->connectors) {
			if (conn->name == sv) {
				peer->vouched = peer->hop_trust;
				peer->connector = conn.get();

				return RSPAMD_IDENTITY_HOP_KNOWN;
			}
		}
	}

	/*
	 * The two configurations differ, so nobody knows what the gate of the
	 * hop has let through: nothing is vouched for, the headers included
	 */
	peer->flags |= RSPAMD_IDENTITY_PEER_HOP_UNKNOWN;

	return RSPAMD_IDENTITY_HOP_UNKNOWN;
}

void rspamd_identity_peer_set_gated(const struct rspamd_config *cfg,
									struct rspamd_identity_peer *peer)
{
	if (!(peer->flags & RSPAMD_IDENTITY_PEER_SET)) {
		return;
	}

	if (!(peer->flags & RSPAMD_IDENTITY_PEER_BOUND)) {
		rspamd_identity_peer_bind(peer, nullptr, 0, nullptr, 0);
	}

	peer->flags |= RSPAMD_IDENTITY_PEER_GATED;

	if (rspamd_identity_has_connectors(cfg)) {
		peer->vouched = RSPAMD_IDENTITY_TRUST_ALL;
	}
	else {
		/* The other inputs are open in this mode: nothing has judged them */
		peer->vouched |= RSPAMD_IDENTITY_TRUST_IDENTITY;
	}
}

const char *
rspamd_identity_peer_hop_name(const struct rspamd_identity_peer *peer)
{
	if ((peer->vouched & RSPAMD_IDENTITY_TRUST_ALL) != RSPAMD_IDENTITY_TRUST_ALL) {
		return RSPAMD_IDENTITY_HOP_LEGACY;
	}

	if (!(peer->flags & RSPAMD_IDENTITY_PEER_BOUND) || peer->connector == nullptr) {
		return RSPAMD_IDENTITY_HOP_NONE;
	}

	if ((peer->flags & RSPAMD_IDENTITY_PEER_HOP) &&
		(peer->connector->trust & ~peer->hop_trust & RSPAMD_IDENTITY_TRUST_ALL) != 0) {
		/*
		 * The hop in front has named a connector with more bits than it has
		 * itself. Here they are cut, but the name alone would give them back
		 * behind us, for what we cannot gate (the /checkv3 metadata)
		 */
		return RSPAMD_IDENTITY_HOP_NONE;
	}

	if (peer->connector->implicit) {
		return RSPAMD_IDENTITY_HOP_UNIX;
	}

	return peer->connector->name.c_str();
}

enum rspamd_identity_input
rspamd_identity_classify_input(const char *name, gsize len)
{
	if (name == nullptr || len < 2) {
		return RSPAMD_IDENTITY_INPUT_NONE;
	}

	/* Most headers of a request are none of ours: tell by the first letter */
	switch (ascii_lower(name[0])) {
	case 'u':
	case 't':
	case 'i':
	case 'd':
	case 's':
	case 'm':
		break;
	default:
		return RSPAMD_IDENTITY_INPUT_NONE;
	}

	const std::string_view sv{name, len};

	for (const auto &elt: input_names) {
		if (equal_nocase(elt.name, sv)) {
			return elt.input;
		}
	}

	if (sv.size() > identity_prefix.size() &&
		equal_nocase(identity_prefix, sv.substr(0, identity_prefix.size()))) {
		return RSPAMD_IDENTITY_INPUT_RESERVED;
	}

	return RSPAMD_IDENTITY_INPUT_NONE;
}

unsigned int
rspamd_identity_input_bit(enum rspamd_identity_input input)
{
	switch (input) {
	case RSPAMD_IDENTITY_INPUT_USER:
	case RSPAMD_IDENTITY_INPUT_CERT_SUBJECT:
		return RSPAMD_IDENTITY_TRUST_USER;
	case RSPAMD_IDENTITY_INPUT_IP:
		return RSPAMD_IDENTITY_TRUST_IP;
	case RSPAMD_IDENTITY_INPUT_DELIVER_TO:
		return RSPAMD_IDENTITY_TRUST_DELIVER_TO;
	case RSPAMD_IDENTITY_INPUT_SETTINGS_ID:
	case RSPAMD_IDENTITY_INPUT_SETTINGS_ID_OVERRIDE:
	case RSPAMD_IDENTITY_INPUT_SETTINGS:
	case RSPAMD_IDENTITY_INPUT_MAXSCORE:
	case RSPAMD_IDENTITY_INPUT_SOFTSCORE:
		return RSPAMD_IDENTITY_TRUST_SETTINGS;
	case RSPAMD_IDENTITY_INPUT_TENANT:
	case RSPAMD_IDENTITY_INPUT_ACCOUNT:
	case RSPAMD_IDENTITY_INPUT_LANE:
	case RSPAMD_IDENTITY_INPUT_RESERVED:
	case RSPAMD_IDENTITY_INPUT_CONNECTOR:
		return RSPAMD_IDENTITY_TRUST_IDENTITY;
	case RSPAMD_IDENTITY_INPUT_NONE:
		break;
	}

	return 0;
}

gboolean
rspamd_identity_drop_log_allowed(unsigned int bit, double now,
								 unsigned int *suppressed)
{
	struct slot {
		double last = 0;
		unsigned int held = 0;
		bool used = false;
	};
	/* Per process: one slot for each trust bit and one for the hop header */
	static std::array<slot, trust_names.size() + 1> slots{};

	for (std::size_t i = 0; i <= trust_names.size(); i++) {
		if ((i < trust_names.size() ? static_cast<unsigned int>(trust_names[i].bit) : 0u) != bit) {
			continue;
		}

		auto &sl = slots[i];

		if (!sl.used || now < sl.last || now - sl.last >= drop_log_interval) {
			if (suppressed != nullptr) {
				*suppressed = sl.held;
			}

			sl.used = true;
			sl.last = now;
			sl.held = 0;

			return TRUE;
		}

		sl.held++;

		return FALSE;
	}

	return FALSE;
}

const char *
rspamd_identity_connector_name(const struct rspamd_identity_connector *c)
{
	return c != nullptr ? c->name.c_str() : nullptr;
}

enum rspamd_identity_lane
rspamd_identity_connector_lane(const struct rspamd_identity_connector *c)
{
	return c != nullptr ? c->lane : RSPAMD_IDENTITY_LANE_UNKNOWN;
}

unsigned int
rspamd_identity_connector_trust(const struct rspamd_identity_connector *c)
{
	return c != nullptr ? c->trust : 0u;
}

const char *
rspamd_identity_connector_tenant(const struct rspamd_identity_connector *c)
{
	return (c != nullptr && !c->tenant.empty()) ? c->tenant.c_str() : nullptr;
}

const char *
rspamd_identity_connector_profile(const struct rspamd_identity_connector *c)
{
	return (c != nullptr && !c->profile.empty()) ? c->profile.c_str() : nullptr;
}

gboolean
rspamd_identity_connector_auth_domain(const struct rspamd_identity_connector *c)
{
	return c != nullptr && c->auth_domain;
}

gboolean
rspamd_identity_connector_per_recipient(const struct rspamd_identity_connector *c)
{
	return c != nullptr && c->per_recipient;
}

gboolean
rspamd_identity_connector_auth_exact(const struct rspamd_identity_connector *c)
{
	return c != nullptr && c->auth_exact;
}

gboolean
rspamd_identity_connector_is_implicit(const struct rspamd_identity_connector *c)
{
	return c != nullptr && c->implicit;
}

gboolean
rspamd_identity_tenant_is_valid(const char *id, gsize len)
{
	if (id == nullptr || len == 0 || len > max_tenant_len) {
		return FALSE;
	}

	const std::string_view sv{id, len};

	if (sv == "default"sv) {
		return FALSE;
	}

	const auto alnum = [](char c) { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'); };

	if (!alnum(sv.front())) {
		return FALSE;
	}

	return std::all_of(sv.begin() + 1, sv.end(),
					   [&](char c) { return alnum(c) || c == '_' || c == '-'; });
}

const char *
rspamd_identity_lane_to_string(enum rspamd_identity_lane lane)
{
	const auto idx = static_cast<unsigned int>(lane);

	return lane_names[idx < n_lanes ? idx : 0].data();
}

gboolean
rspamd_identity_lane_from_string(const char *str, gsize len,
								 enum rspamd_identity_lane *lane)
{
	if (str == nullptr) {
		return FALSE;
	}

	const std::string_view sv{str, len};

	for (auto i = 0u; i < n_lanes; i++) {
		if (lane_names[i] == sv) {
			*lane = static_cast<enum rspamd_identity_lane>(i);

			return TRUE;
		}
	}

	return FALSE;
}

const char *
rspamd_identity_trust_to_string(enum rspamd_identity_trust bit)
{
	for (const auto &elt: trust_names) {
		if (elt.bit == bit) {
			return elt.name.data();
		}
	}

	return nullptr;
}

gboolean
rspamd_identity_trust_from_string(const char *str, gsize len,
								  enum rspamd_identity_trust *bit)
{
	if (str == nullptr) {
		return FALSE;
	}

	const std::string_view sv{str, len};

	for (const auto &elt: trust_names) {
		if (elt.name == sv) {
			*bit = elt.bit;

			return TRUE;
		}
	}

	return FALSE;
}

/*
 * The identity of a task
 */

namespace rspamd::identity {

namespace {

constexpr std::array<std::string_view, 6> status_names{
	"implicit"sv,
	"resolved"sv,
	"unresolved"sv,
	"cross"sv,
	"ambiguous"sv,
	"error"sv,
};

constexpr std::array<std::string_view, 11> source_names{
	"implicit"sv,
	"asserted"sv,
	"connector"sv,
	"cert"sv,
	"auth"sv,
	"auth_domain"sv,
	"ip_sender"sv,
	"deliver_to"sv,
	"rcpt_addr"sv,
	"rcpt_domain"sv,
	"none"sv,
};

struct flag_name {
	std::string_view name;
	enum rspamd_identity_flags flag;
};

constexpr std::array<flag_name, 5> flag_names{{
	{"authoritative"sv, RSPAMD_IDENTITY_FLAG_AUTHORITATIVE},
	{"multi_account"sv, RSPAMD_IDENTITY_FLAG_MULTI_ACCOUNT},
	{"disabled"sv, RSPAMD_IDENTITY_FLAG_DISABLED},
	{"sender_mismatch"sv, RSPAMD_IDENTITY_FLAG_SENDER_MISMATCH},
	{"sealed"sv, RSPAMD_IDENTITY_FLAG_SEALED},
}};

/*
 * What a task keeps: the public record comes first, so task->identity
 * points to both. The implicit account is stored right after the structure,
 * which makes one pool allocation per task.
 */
struct resolve_ctx;

struct task_state {
	struct rspamd_scan_identity id;
	/* What a resolver is given to start with, never changed */
	const char *implicit_account;
	/*
	 * The principal recipient. While `rcpt_pending` is set it is what the
	 * request alone names: the canonical `Deliver-To` of the request, else
	 * the canonical first envelope recipient, as they were when the identity
	 * was resolved. No answer of a resolver and no later rewrite of the
	 * recipients changes it
	 */
	const char *principal_rcpt;
	/*
	 * The request has no `Deliver-To` that its source is trusted for, so a
	 * `Delivered-To` header of the message goes first, as it always did,
	 * and the message was not looked at yet. The first question after the
	 * message is parsed and the identity is sealed fixes the principal
	 * recipient and clears this. A message that was parsed before the
	 * identity is resolved changes nothing in that: the headers are read in
	 * one place, rspamd_task_get_principal_recipient, and only for this,
	 * and never while a resolver is at work.
	 */
	bool rcpt_pending;
	/*
	 * The request had an envelope recipient when the identity was resolved:
	 * the To, Cc and Bcc headers, the last resort, are not asked then
	 */
	bool rcpt_named;
	/* The call of the Lua resolver, if there was one */
	resolve_ctx *rctx;
	/*
	 * The name of the settings id that was bound when the identity was
	 * sealed (the profile of the connector or of the lane), in the task pool
	 */
	const char *profile;
	/* Resolved by the CONNECT stage: no symbol has run yet */
	bool in_connect;

	[[nodiscard]] auto sealed() const noexcept -> bool
	{
		return (id.flags & RSPAMD_IDENTITY_FLAG_SEALED) != 0;
	}
};

/* task->identity is read as a pointer to either */
static_assert(std::is_standard_layout_v<task_state> && offsetof(task_state, id) == 0);

/*
 * What is known about a request before any lookup. Only what the source of
 * the request is trusted to tell gets here: the lane and the account are
 * decided from these facts and from nothing else.
 */
struct facts {
	const rspamd_identity_connector *connector = nullptr;
	/* Authenticated user */
	std::string_view login;
	std::string_view deliver_to;
	/* Subject of a client certificate */
	std::string_view cert_subject;
	/* Address of the SMTP client, as the request has told it */
	rspamd_inet_addr_t *client_ip = nullptr;
	/* `Identity-Lane` of a source that may assert it */
	enum rspamd_identity_lane asserted_lane = RSPAMD_IDENTITY_LANE_UNKNOWN;
	/* `Identity-Tenant` and `Identity-Account` of such a source, or nullptr */
	const char *asserted_tenant = nullptr;
	const char *asserted_account = nullptr;
	/* The assertions disagree or are not valid: nothing of them is used */
	bool ambiguous = false;

	/* A login or a client certificate */
	[[nodiscard]] auto has_credential() const noexcept -> bool
	{
		return !login.empty() || !cert_subject.empty();
	}
};

auto collect_facts(struct rspamd_task *task) -> facts
{
	facts f;

	f.connector = rspamd_task_get_connector(task);

	/*
	 * The request parser has dropped what the source is not trusted for, so
	 * what the task holds has passed the gate. A task whose fields were set
	 * in another way is judged here once more, by the bits of its source;
	 * what a trusted hop has vouched for cannot be, as the hop has decided
	 * for its headers.
	 */
	const auto believed = [&](enum rspamd_identity_trust bit) {
		return (task->identity_peer.vouched & bit) != 0 ||
			   rspamd_task_identity_trusts(task, bit);
	};

	if (task->auth_user != nullptr && task->auth_user[0] != '\0' &&
		believed(RSPAMD_IDENTITY_TRUST_USER)) {
		f.login = task->auth_user;
	}

	/*
	 * The `Deliver-To` of the request and nothing else: the parser of the
	 * message never writes a `Delivered-To` header into this field, so the
	 * gate has judged what is here, whenever the message was parsed
	 */
	if (task->deliver_to != nullptr && task->deliver_to[0] != '\0' &&
		believed(RSPAMD_IDENTITY_TRUST_DELIVER_TO)) {
		f.deliver_to = task->deliver_to;
	}

	/*
	 * Only an address that the request has carried counts: one that is read
	 * from a Received header of the message later on is what anybody writes
	 */
	if (task->from_addr != nullptr && !(task->flags & RSPAMD_TASK_FLAG_NO_IP) &&
		believed(RSPAMD_IDENTITY_TRUST_IP)) {
		f.client_ip = task->from_addr;
	}

	if (const auto *claims = task->identity_claims; claims != nullptr) {
		if (claims->cert_subject != nullptr) {
			f.cert_subject = claims->cert_subject;
		}

		if (claims->ambiguous != nullptr) {
			f.ambiguous = true;
		}
		else {
			f.asserted_tenant = claims->tenant;
			f.asserted_account = claims->account;

			if (claims->has_lane) {
				f.asserted_lane = claims->lane;
			}
		}
	}

	return f;
}

/*
 * The lane: an asserted one, else the connector's, else outbound for a
 * request with a trusted credential and inbound for everything else.
 * Addresses and the locality of an IP never take part.
 */
auto decide_lane(const facts &f) noexcept -> enum rspamd_identity_lane
{
	if (f.asserted_lane != RSPAMD_IDENTITY_LANE_UNKNOWN) {
		return f.asserted_lane;
	}

	if (const auto lane = rspamd_identity_connector_lane(f.connector);
		lane != RSPAMD_IDENTITY_LANE_UNKNOWN) {
		return lane;
	}

	return f.has_credential() ? RSPAMD_IDENTITY_LANE_OUTBOUND : RSPAMD_IDENTITY_LANE_INBOUND;
}

/*
 * The first envelope recipient as it was received: when a rewrite has kept
 * the original addresses, these are the wire ones.
 */
auto first_wire_rcpt(struct rspamd_task *task) noexcept -> const struct rspamd_email_address *
{
	if (task->rcpt_envelope == nullptr) {
		return nullptr;
	}

	const struct rspamd_email_address *first = nullptr;

	for (auto i = 0u; i < task->rcpt_envelope->len; i++) {
		const auto *addr = static_cast<const struct rspamd_email_address *>(
			g_ptr_array_index(task->rcpt_envelope, i));

		if (addr->flags & RSPAMD_EMAIL_ADDR_ORIGINAL) {
			return addr;
		}

		if (first == nullptr) {
			first = addr;
		}
	}

	return first;
}

/* What the implicit account is made of */
struct account_source {
	std::string_view local;
	std::string_view domain;
	/* A login that is not a mailbox is taken as it is */
	bool bare_login = false;
	bool exact = false;

	/* Bytes that always hold the account, 0 if there is none */
	[[nodiscard]] auto capacity() const noexcept -> std::size_t
	{
		return local.empty() ? 0 : local.size() + domain.size() + 2;
	}
};

auto split_mailbox(std::string_view addr, account_source &src) noexcept -> void
{
	const char *local, *domain;
	gsize local_len, domain_len;

	rspamd_mailbox_split(addr.data(), addr.size(), &local, &local_len,
						 &domain, &domain_len);
	src.local = {local, local_len};
	src.domain = {domain, domain_len};
}

/*
 * The recipient a scan is for, whatever its lane is: a `Deliver-To` that the
 * source of the request is believed for, else the first envelope recipient
 * as it was received. Headers of the message (`Delivered-To`, To, Cc, Bcc)
 * are never used here: the identity is not made of them. The principal
 * recipient is (see rspamd_task_get_principal_recipient), so the account of
 * an inbound scan and its principal recipient may name different mailboxes.
 */
auto recipient_source(struct rspamd_task *task, const facts &f) noexcept -> account_source
{
	account_source src;

	if (!f.deliver_to.empty()) {
		split_mailbox(f.deliver_to, src);
	}
	else if (const auto *addr = first_wire_rcpt(task); addr != nullptr) {
		/* The parts, not the string: the parser has unquoted them */
		src.local = {addr->user != nullptr ? addr->user : "", addr->user_len};
		src.domain = {addr->domain != nullptr ? addr->domain : "", addr->domain_len};
	}

	return src;
}

/*
 * The first recipient of the message headers (To, Cc, Bcc, as the message has
 * them) as it was received: when a rewrite has kept the original addresses,
 * the first of those, else the first one. An address is taken as it comes:
 * if it has no canonical form, no later one is tried.
 */
auto first_wire_mime_rcpt(struct rspamd_task *task) noexcept -> const struct rspamd_email_address *
{
	const auto *rcpts = MESSAGE_FIELD_CHECK(task, rcpt_mime);

	if (rcpts == nullptr) {
		return nullptr;
	}

	const struct rspamd_email_address *first = nullptr;

	for (auto i = 0u; i < rcpts->len; i++) {
		const auto *addr = static_cast<const struct rspamd_email_address *>(
			g_ptr_array_index(rcpts, i));

		if (addr->addr == nullptr) {
			continue;
		}

		if (addr->flags & RSPAMD_EMAIL_ADDR_ORIGINAL) {
			return addr;
		}

		if (first == nullptr) {
			first = addr;
		}
	}

	return first;
}

/*
 * What the first `Delivered-To` header of the message names: the value of the
 * first such header that has one, as it was received, without the spaces and
 * the angle brackets around it. It is a mailbox as a delivery agent writes
 * it, no address list, so it is taken whole, as the `Deliver-To` of a
 * request is. Headers of the parts inside the message are not looked at.
 */
auto first_delivered_to(struct rspamd_task *task) noexcept -> std::string_view
{
	const auto trim = [](std::string_view what) noexcept -> std::string_view {
		constexpr auto blanks = " \t\r\n"sv;
		const auto start = what.find_first_not_of(blanks);

		if (start == std::string_view::npos) {
			return {};
		}

		return what.substr(start, what.find_last_not_of(blanks) - start + 1);
	};

	/* The headers as they came: what a symbol has added or removed is not here */
	for (const auto *rh = rspamd_message_get_header_array(task, "Delivered-To", FALSE);
		 rh != nullptr; rh = rh->next) {
		if (rh->decoded == nullptr) {
			continue;
		}

		auto value = trim(rh->decoded);

		/* As the request parser reads a `Deliver-To`: `<`, the mailbox, `>` */
		if (value.size() >= 2 && value.front() == '<' && value.back() == '>') {
			value = trim(value.substr(1, value.size() - 2));
		}

		if (!value.empty()) {
			return value;
		}
	}

	return {};
}

/*
 * With no directory: the canonical Deliver-To, else the canonical first wire
 * envelope recipient on inbound; the canonical login on outbound.
 */
auto implicit_account_source(const facts &f, enum rspamd_identity_lane lane,
							 const account_source &rcpt) noexcept -> account_source
{
	account_source src;

	if (lane == RSPAMD_IDENTITY_LANE_OUTBOUND) {
		if (!f.login.empty()) {
			split_mailbox(f.login, src);

			if (src.local.empty() || src.domain.empty()) {
				src.local = f.login;
				src.domain = {};
				src.bare_login = true;
				src.exact = rspamd_identity_connector_auth_exact(f.connector);
			}
		}
	}
	else if (lane == RSPAMD_IDENTITY_LANE_INBOUND) {
		src = rcpt;
	}

	return src;
}

/*
 * Writes the account into `buf` (src.capacity() bytes).
 * @return the account or nullptr if the source has no canonical form
 */
auto write_account(struct rspamd_task *task, const account_source &src,
				   char *buf, std::size_t buflen) -> const char *
{
	if (src.local.empty() || buflen < src.capacity()) {
		return nullptr;
	}

	if (src.bare_login) {
		std::memcpy(buf, src.local.data(), src.local.size());
		buf[src.local.size()] = '\0';

		if (!src.exact) {
			std::transform(buf, buf + src.local.size(), buf, ascii_lower);
		}

		return buf;
	}

	struct rspamd_mailbox_canon_result res;
	const auto *opts = rspamd_identity_get_canon_opts(task->cfg);

	switch (rspamd_mailbox_canon_buf(src.local.data(), src.local.size(),
									 src.domain.data(), src.domain.size(),
									 opts, buf, buflen, &res)) {
	case RSPAMD_MAILBOX_CANON_OK:
		if (res.domain_len == 0) {
			/* `local@`: a mailbox with no domain is its local part */
			buf[res.local_len] = '\0';
		}

		return buf;
	case RSPAMD_MAILBOX_CANON_NO_SPACE:
		/* An equivalent domain that is longer than the one it replaces */
		if (rspamd_mailbox_canon_pool(src.local.data(), src.local.size(),
									  src.domain.data(), src.domain.size(),
									  opts, task->task_pool, &res)) {
			return res.canon;
		}

		return nullptr;
	default:
		return nullptr;
	}
}

/*
 * The static settings id of a scan: the `profile` of its connector, else the
 * one of its lane. It is bound when the CONNECT stage seals the identity, so
 * it gates the symbols from the first one, like a `Settings-ID` of the
 * request; such a header (one that has passed the gate and names a settings
 * id) comes first. Nothing here looks at the tenant or at the account.
 *
 * Unlike a `Settings-ID`, it is no choice of the request, and the settings
 * module treats the two differently: the name of what was bound here is
 * kept for rspamd_task_get_identity_profile.
 */
auto bind_profile(struct rspamd_task *task, task_state *st) -> void
{
	if (!st->in_connect || task->settings_elt != nullptr) {
		return;
	}

	auto *conf = get_config(task->cfg);

	if (conf == nullptr) {
		return;
	}

	/* The task owns a reference to its settings element */
	const auto bind = [&](const std::string &name) {
		task->settings_elt = rspamd_config_find_settings_name_ref(task->cfg,
																  name.data(), name.size());

		if (task->settings_elt != nullptr) {
			/*
			 * Whoever looks at the settings id of the task later can tell
			 * that it is no choice of the request. The element may be
			 * replaced while the task lives, its name here is not
			 */
			st->profile = rspamd_mempool_strdup(task->task_pool, task->settings_elt->name);
			msg_debug_identity("identity: the settings id `%s' is bound to the scan (lane %s)",
							   task->settings_elt->name,
							   rspamd_identity_lane_to_string(st->id.lane));

			return true;
		}

		if (!conf->profile_miss_logged) {
			/* The start of the process has said the same about every such name */
			conf->profile_miss_logged = true;
			msg_warn_task("identity: the settings id `%s' is not registered and "
						  "cannot be the profile of a scan (logged once)",
						  name.c_str());
		}

		return false;
	};

	const auto *peer = &task->identity_peer;
	const auto *conn = (peer->flags & RSPAMD_IDENTITY_PEER_BOUND) ? peer->connector : nullptr;

	if (conn != nullptr && !conn->profile.empty()) {
		if ((peer->flags & RSPAMD_IDENTITY_PEER_HOP) &&
			!(peer->hop_trust & RSPAMD_IDENTITY_TRUST_SETTINGS)) {
			/*
			 * The connector is the word of a hop, and so is its settings id
			 * then: a hop chooses settings only when it is trusted to
			 */
			msg_debug_identity("identity: the profile `%s' of the connector `%s' is not "
							   "used: the hop that has named the connector is not "
							   "trusted for settings",
							   conn->profile.c_str(), conn->name.c_str());
		}
		else if (bind(conn->profile)) {
			return;
		}
	}

	/* The lane is a fact of the transport: its profile is what is left */
	if (const auto &name = conf->profiles[st->id.lane]; !name.empty()) {
		bind(name);
	}
}

auto seal(struct rspamd_task *task, task_state *st) -> void
{
	st->id.flags |= RSPAMD_IDENTITY_FLAG_SEALED;
	bind_profile(task, st);

	msg_debug_identity("identity: status=%s, lane=%s, source=%s, tenant=%s, "
					   "account=%s, connector=%s, flags=0x%xd",
					   rspamd_identity_status_to_string(st->id.status),
					   rspamd_identity_lane_to_string(st->id.lane),
					   rspamd_identity_source_to_string(st->id.source),
					   st->id.tenant != nullptr ? st->id.tenant : "-",
					   st->id.account != nullptr ? st->id.account : "-",
					   st->id.connector != nullptr ? st->id.connector : "-",
					   st->id.flags);
}

/*
 * The identity of a scan that could not be resolved: no tenant, no account.
 * The lane and the connector are facts of the transport and stay.
 */
auto seal_error(struct rspamd_task *task, task_state *st) -> void
{
	st->id.tenant = nullptr;
	st->id.account = nullptr;
	st->id.status = RSPAMD_IDENTITY_STATUS_ERROR;
	st->id.source = RSPAMD_IDENTITY_SOURCE_NONE;
	st->id.flags = 0;
	st->id.n_tenants = 0;
	st->id.n_unowned = 0;
	seal(task, st);
}

/*
 * One call of the Lua resolver. The task, the `done` function that the
 * resolver gets and the timer all point here, so it is counted: the task can
 * go away before the resolver completes, and a completion can come when the
 * identity is sealed already. Lives on the heap only for tasks that call a
 * resolver.
 */
struct resolve_ctx {
	unsigned int refs = 1;
	/* Both are nullptr once the task is gone */
	struct rspamd_task *task = nullptr;
	task_state *st = nullptr;
	struct ev_loop *loop = nullptr;
	ev_timer timer{};
	bool timer_active = false;
	/* The session event that keeps the CONNECT stage open */
	bool has_event = false;
	/* The resolver function has not returned yet */
	bool in_call = false;

	auto retain() noexcept -> void
	{
		refs++;
	}

	auto release() noexcept -> void
	{
		if (--refs == 0) {
			delete this;
		}
	}

	auto stop_timer() noexcept -> void
	{
		if (timer_active) {
			ev_timer_stop(loop, &timer);
			timer_active = false;
		}
	}

	/*
	 * The task can be freed while its pool lives on (a controller task is
	 * allocated from the pool of its connection): the pool destructor that
	 * clears `task` comes too late then, so the registry of live tasks is
	 * asked as well. The address cannot be taken by another task meanwhile,
	 * because the memory still belongs to that pool.
	 */
	[[nodiscard]] auto alive() const noexcept -> bool
	{
		return task != nullptr && rspamd_task_is_valid(task);
	}
};

constexpr auto done_classname = "rspamd{identity_done}";
constexpr auto max_account_len = 512u;
constexpr auto max_count = 65535.0;

/*
 * What an account may be, wherever it comes from: a key of statistics, of
 * settings and of Redis is made of it
 */
auto account_is_usable(std::string_view account) noexcept -> bool
{
	return !account.empty() && account.size() <= max_account_len &&
		   std::none_of(account.begin(), account.end(), [](char c) {
			   const auto uc = static_cast<unsigned char>(c);

			   return uc < 0x20 || uc == 0x7f;
		   });
}

/* The task pool is destroyed: nothing may touch the task from now on */
auto resolve_task_gone(gpointer ud) -> void
{
	auto *rctx = static_cast<resolve_ctx *>(ud);

	rctx->stop_timer();
	rctx->task = nullptr;
	rctx->st = nullptr;
	rctx->release();
}

/*
 * The session event is removed: by us, when the identity is sealed already,
 * or by a session that drops its events (the task has timed out, or it is
 * torn down). In the second case nothing holds the scan back any more, so
 * the record is sealed here: a resolver that answers later must not change
 * what the symbols of the scan have seen already.
 */
auto resolve_event_fin(gpointer ud) -> void
{
	auto *rctx = static_cast<resolve_ctx *>(ud);

	rctx->has_event = false;
	rctx->stop_timer();

	if (rctx->alive() && !rctx->st->sealed()) {
		auto *task = rctx->task;

		msg_info_task("identity: the task does not wait for the resolver any "
					  "more, the identity is an error");
		seal_error(task, rctx->st);
	}
}

/*
 * Lets the task go on: with the event removed and no other one pending, the
 * session calls the fin callback of its entry point, which enters the CONNECT
 * stage again and finds the identity sealed. The task may be freed in there.
 */
auto resolve_release_event(resolve_ctx *rctx) -> void
{
	if (!rctx->alive() || !rctx->has_event) {
		return;
	}

	rctx->retain();
	rspamd_session_remove_event(rctx->task->s, resolve_event_fin, rctx);
	rctx->release();
}

auto resolve_continue_cb(EV_P_ ev_timer *w, int) -> void
{
	auto *rctx = static_cast<resolve_ctx *>(w->data);

	/* Fed or fired, whichever came first: the other one must not follow */
	ev_timer_stop(EV_A_ w);
	rctx->timer_active = false;
	resolve_release_event(rctx);
}

auto resolve_timeout_cb(EV_P_ ev_timer *w, int) -> void
{
	auto *rctx = static_cast<resolve_ctx *>(w->data);

	rctx->timer_active = false;

	if (!rctx->alive()) {
		return;
	}

	auto *task = rctx->task;

	if (!rctx->st->sealed()) {
		msg_warn_task("identity: the resolver has not answered in %.3f seconds, "
					  "the identity is an error",
					  rspamd_identity_get_timeout(task->cfg));
		seal_error(task, rctx->st);
	}

	resolve_release_event(rctx);
}

/*
 * Reads what a resolver has answered (a table at `idx`) into the identity of
 * the task. Everything is checked; a result that fails any check is refused
 * as a whole and `why` tells the reason.
 */
auto apply_result(lua_State *L, int idx, struct rspamd_task *task, task_state *st,
				  std::string &why) -> bool
{
	struct rspamd_scan_identity res = st->id;
	std::string_view tenant, account;
	auto has_source = false;
	auto has_status = false;

	res.tenant = nullptr;
	res.account = nullptr;
	res.flags = 0;
	res.n_tenants = 0;
	res.n_unowned = 0;

	if (idx < 0) {
		idx = lua_gettop(L) + idx + 1;
	}

	const auto read_count = [&](unsigned int &out, const char *name) -> bool {
		if (lua_type(L, -1) != LUA_TNUMBER) {
			why = std::string{name} + " is not a number";

			return false;
		}

		const auto num = lua_tonumber(L, -1);

		if (!(num >= 0) || num > max_count || num != std::floor(num)) {
			why = std::string{name} + " is not a count";

			return false;
		}

		out = static_cast<unsigned int>(num);

		return true;
	};

	const auto read_flag = [&](std::string_view name) -> bool {
		for (const auto &elt: flag_names) {
			if (elt.name == name && elt.flag != RSPAMD_IDENTITY_FLAG_SEALED) {
				res.flags |= elt.flag;

				return true;
			}
		}

		why = "unknown flag `" + std::string{name} + "'";

		return false;
	};

	/* A list of names, or names with booleans */
	const auto read_flags = [&]() -> bool {
		if (lua_type(L, -1) != LUA_TTABLE) {
			why = "flags is not a table";

			return false;
		}

		const auto flags_idx = lua_gettop(L);

		for (lua_pushnil(L); lua_next(L, flags_idx) != 0; lua_pop(L, 1)) {
			auto ok = true;

			if (lua_type(L, -2) == LUA_TSTRING) {
				if (lua_toboolean(L, -1)) {
					ok = read_flag(lua_tostring(L, -2));
				}
			}
			else if (lua_type(L, -1) == LUA_TSTRING) {
				ok = read_flag(lua_tostring(L, -1));
			}
			else {
				ok = false;
				why = "bad flags";
			}

			if (!ok) {
				/* The key and the value of the abandoned walk */
				lua_pop(L, 2);

				return false;
			}
		}

		return true;
	};

	for (lua_pushnil(L); lua_next(L, idx) != 0; lua_pop(L, 1)) {
		if (lua_type(L, -2) != LUA_TSTRING) {
			why = "a key that is not a string";
			lua_pop(L, 2);

			return false;
		}

		const std::string_view key{lua_tostring(L, -2)};
		std::size_t len = 0;
		const auto *str = lua_type(L, -1) == LUA_TSTRING ? lua_tolstring(L, -1, &len) : nullptr;
		auto ok = true;

		if (key == "status"sv) {
			ok = str != nullptr && rspamd_identity_status_from_string(str, len, &res.status);
			has_status = ok;

			if (!ok) {
				why = "unknown status";
			}
		}
		else if (key == "tenant"sv) {
			ok = str != nullptr && rspamd_identity_tenant_is_valid(str, len);

			if (ok) {
				tenant = {str, len};
			}
			else {
				why = "bad tenant id";
			}
		}
		else if (key == "account"sv) {
			ok = str != nullptr && account_is_usable({str, len});

			if (ok) {
				account = {str, len};
			}
			else {
				why = "bad account";
			}
		}
		else if (key == "lane"sv) {
			ok = str != nullptr && rspamd_identity_lane_from_string(str, len, &res.lane);

			if (!ok) {
				why = "unknown lane";
			}
		}
		else if (key == "source"sv) {
			ok = str != nullptr && rspamd_identity_source_from_string(str, len, &res.source);
			has_source = ok;

			if (!ok) {
				why = "unknown source";
			}
		}
		else if (key == "n_tenants"sv) {
			ok = read_count(res.n_tenants, "n_tenants");
		}
		else if (key == "n_unowned"sv) {
			ok = read_count(res.n_unowned, "n_unowned");
		}
		else if (key == "flags"sv) {
			ok = read_flags();
		}
		else {
			ok = false;
			why = "unknown field `" + std::string{key} + "'";
		}

		if (!ok) {
			lua_pop(L, 2);

			return false;
		}
	}

	if (!has_status) {
		why = "no status";

		return false;
	}

	/* A tenant comes with `resolved` and with nothing else */
	if ((res.status == RSPAMD_IDENTITY_STATUS_RESOLVED) != !tenant.empty()) {
		why = tenant.empty() ? "the status is resolved but there is no tenant" : "a tenant with a status that is not resolved";

		return false;
	}

	if (res.status == RSPAMD_IDENTITY_STATUS_CROSS && !account.empty()) {
		why = "an account on a cross tenant scan";

		return false;
	}

	/*
	 * These two say that the answer cannot be relied on: such a scan is
	 * nobody's, and what keys on the account must not get one
	 */
	if ((res.status == RSPAMD_IDENTITY_STATUS_AMBIGUOUS ||
		 res.status == RSPAMD_IDENTITY_STATUS_ERROR) &&
		!account.empty()) {
		why = "an account with a status that is ambiguous or an error";

		return false;
	}

	if (!has_source) {
		res.source = res.status == RSPAMD_IDENTITY_STATUS_IMPLICIT ? RSPAMD_IDENTITY_SOURCE_IMPLICIT : RSPAMD_IDENTITY_SOURCE_NONE;
	}

	const auto dup = [&](std::string_view what) -> const char * {
		if (what.empty()) {
			return nullptr;
		}

		auto *copy = static_cast<char *>(rspamd_mempool_alloc(task->task_pool, what.size() + 1));

		std::memcpy(copy, what.data(), what.size());
		copy[what.size()] = '\0';

		return copy;
	};

	res.tenant = dup(tenant);
	res.account = dup(account);
	st->id = res;

	return true;
}

/* Takes an answer of the resolver, a table or anything else, and seals */
auto take_answer(lua_State *L, int idx, struct rspamd_task *task, task_state *st) -> bool
{
	std::string why;

	if (lua_type(L, idx) != LUA_TTABLE) {
		why = std::string{"a table is expected, got "} + lua_typename(L, lua_type(L, idx));
	}
	else if (apply_result(L, idx, task, st, why)) {
		seal(task, st);

		return true;
	}

	msg_err_task("identity: the resolver has given a bad result (%s), "
				 "the identity is an error",
				 why.c_str());
	seal_error(task, st);

	return false;
}

/*
 * `done(result)`: what a resolver calls when it could not answer at once.
 * Returns true, or false and a reason when the call changed nothing or the
 * result was refused.
 */
auto lua_identity_done(lua_State *L) -> int
{
	auto **pctx = static_cast<resolve_ctx **>(lua_touserdata(L, lua_upvalueindex(1)));
	auto *rctx = pctx != nullptr ? *pctx : nullptr;

	if (rctx == nullptr || !rctx->alive()) {
		/* The scan is over: there is nobody to tell */
		lua_pushboolean(L, false);
		lua_pushstring(L, "the task is gone");

		return 2;
	}

	auto *task = rctx->task;
	auto *st = rctx->st;

	if (st->sealed()) {
		/* A second completion, or the first one after the timeout */
		msg_info_task("identity: the resolver has completed an identity that is "
					  "sealed already, ignored");
		lua_pushboolean(L, false);
		lua_pushstring(L, "the identity is sealed already");

		return 2;
	}

	const auto ok = take_answer(L, 1, task, st);

	if (!rctx->in_call && rctx->has_event) {
		/*
		 * The task goes on from the event loop, not from inside this Lua
		 * call: whoever has called us is still on the stack. The event is
		 * fed to the loop, which runs it as soon as the callback that we are
		 * in returns; the timer is there for a caller that is not inside
		 * the loop at all.
		 */
		rctx->stop_timer();
		rctx->timer.data = rctx;
		ev_timer_init(&rctx->timer, resolve_continue_cb, 0.0, 0.0);
		ev_timer_start(rctx->loop, &rctx->timer);
		rctx->timer_active = true;
		ev_feed_event(rctx->loop, &rctx->timer, EV_TIMER);
	}

	lua_pushboolean(L, ok);

	if (!ok) {
		lua_pushstring(L, "bad result");

		return 2;
	}

	return 1;
}

auto lua_identity_done_gc(lua_State *L) -> int
{
	auto **pctx = static_cast<resolve_ctx **>(lua_touserdata(L, 1));

	if (pctx != nullptr && *pctx != nullptr) {
		(*pctx)->release();
		*pctx = nullptr;
	}

	return 0;
}

auto push_trust_table(lua_State *L, unsigned int bits) -> void
{
	lua_createtable(L, 0, static_cast<int>(trust_names.size()));

	for (const auto &elt: trust_names) {
		lua_pushboolean(L, (bits & elt.bit) != 0);
		lua_setfield(L, -2, elt.name.data());
	}
}

/* What the resolver is told: the facts and what the core would decide */
auto push_resolve_context(lua_State *L, struct rspamd_task *task, const task_state *st,
						  const facts &f, bool may_wait) -> void
{
	lua_createtable(L, 0, 13);

	lua_pushstring(L, rspamd_identity_lane_to_string(st->id.lane));
	lua_setfield(L, -2, "lane");

	if (st->implicit_account != nullptr) {
		lua_pushstring(L, st->implicit_account);
		lua_setfield(L, -2, "account");
	}

	if (!f.login.empty()) {
		lua_pushlstring(L, f.login.data(), f.login.size());
		lua_setfield(L, -2, "login");
	}

	if (!f.deliver_to.empty()) {
		lua_pushlstring(L, f.deliver_to.data(), f.deliver_to.size());
		lua_setfield(L, -2, "deliver_to");
	}

	if (!f.cert_subject.empty()) {
		lua_pushlstring(L, f.cert_subject.data(), f.cert_subject.size());
		lua_setfield(L, -2, "cert_subject");
	}

	if (f.client_ip != nullptr) {
		rspamd_lua_ip_push(L, f.client_ip);
		lua_setfield(L, -2, "ip");
	}

	/* What a source that is trusted for `identity` has asserted */
	if (f.asserted_tenant != nullptr || f.asserted_account != nullptr ||
		f.asserted_lane != RSPAMD_IDENTITY_LANE_UNKNOWN) {
		lua_createtable(L, 0, 3);

		if (f.asserted_tenant != nullptr) {
			lua_pushstring(L, f.asserted_tenant);
			lua_setfield(L, -2, "tenant");
		}

		if (f.asserted_account != nullptr) {
			lua_pushstring(L, f.asserted_account);
			lua_setfield(L, -2, "account");
		}

		if (f.asserted_lane != RSPAMD_IDENTITY_LANE_UNKNOWN) {
			lua_pushstring(L, rspamd_identity_lane_to_string(f.asserted_lane));
			lua_setfield(L, -2, "lane");
		}

		lua_setfield(L, -2, "asserted");
	}

	/* What the source is trusted for, the mode taken into account */
	auto honoured = 0u;

	for (const auto &elt: trust_names) {
		if (rspamd_task_identity_trusts(task, elt.bit)) {
			honoured |= elt.bit;
		}
	}

	push_trust_table(L, honoured);
	lua_setfield(L, -2, "trust");

	if (const auto *conn = f.connector; conn != nullptr) {
		lua_createtable(L, 0, 9);
		lua_pushstring(L, conn->name.c_str());
		lua_setfield(L, -2, "name");

		if (conn->lane != RSPAMD_IDENTITY_LANE_UNKNOWN) {
			lua_pushstring(L, rspamd_identity_lane_to_string(conn->lane));
			lua_setfield(L, -2, "lane");
		}

		if (!conn->tenant.empty()) {
			lua_pushstring(L, conn->tenant.c_str());
			lua_setfield(L, -2, "tenant");
		}

		if (!conn->profile.empty()) {
			lua_pushstring(L, conn->profile.c_str());
			lua_setfield(L, -2, "profile");
		}

		push_trust_table(L, conn->trust);
		lua_setfield(L, -2, "trust");
		lua_pushboolean(L, conn->auth_domain);
		lua_setfield(L, -2, "auth_domain");
		lua_pushboolean(L, conn->per_recipient);
		lua_setfield(L, -2, "per_recipient");
		lua_pushstring(L, conn->auth_exact ? "exact" : "lower");
		lua_setfield(L, -2, "auth_canon");
		lua_pushboolean(L, conn->implicit);
		lua_setfield(L, -2, "implicit");
		lua_setfield(L, -2, "connector");
	}

	lua_pushboolean(L, !may_wait);
	lua_setfield(L, -2, "sync");

	if (task->identity_peer.flags & RSPAMD_IDENTITY_PEER_SIMULATED) {
		/* Somebody asks why: the answer is wanted with its reasons */
		lua_pushboolean(L, true);
		lua_setfield(L, -2, "explain");
	}

	lua_pushnumber(L, rspamd_identity_get_timeout(task->cfg));
	lua_setfield(L, -2, "timeout");
	lua_pushinteger(L, rspamd_identity_get_max_rcpts(task->cfg));
	lua_setfield(L, -2, "max_rcpts");
	lua_pushboolean(L, rspamd_identity_get_verify_tenant(task->cfg));
	lua_setfield(L, -2, "verify_tenant");
}

/*
 * Calls the Lua resolver of the configuration. It answers by returning a
 * table, or later by calling `done`; in the second case the task waits with
 * a session event of its own, for `identity.timeout` at most.
 */
auto call_resolver(struct rspamd_task *task, task_state *st, const config &conf,
				   const facts &f, bool may_wait) -> void
{
	auto *L = RSPAMD_LUA_CFG_STATE(task->cfg);
	auto *rctx = new resolve_ctx;

	rctx->task = task;
	rctx->st = st;
	rctx->loop = task->event_loop;
	st->rctx = rctx;
	rspamd_mempool_add_destructor(task->task_pool, resolve_task_gone, rctx);

	const auto top = lua_gettop(L);

	lua_pushcfunction(L, rspamd_lua_traceback);
	const auto err_idx = lua_gettop(L);

	lua_rawgeti(L, LUA_REGISTRYINDEX, conf.resolver_cbref);
	rspamd_lua_task_push(L, task);
	push_resolve_context(L, task, st, f, may_wait);

	/* done(): it holds the call, whatever outlives what */
	auto **pctx = static_cast<resolve_ctx **>(lua_newuserdata(L, sizeof(resolve_ctx *)));
	*pctx = rctx;
	rctx->retain();

	if (luaL_newmetatable(L, done_classname)) {
		lua_pushcfunction(L, lua_identity_done_gc);
		lua_setfield(L, -2, "__gc");
	}

	lua_setmetatable(L, -2);
	lua_pushcclosure(L, lua_identity_done, 1);

	rctx->in_call = true;
	const auto ret = lua_pcall(L, 3, 1, err_idx);
	rctx->in_call = false;

	if (ret != 0) {
		msg_err_task("identity: the resolver has failed: %s", lua_tostring(L, -1));

		if (!st->sealed()) {
			seal_error(task, st);
		}
	}
	else if (st->sealed()) {
		/* It has called done() before it returned */
		if (!lua_isnil(L, -1)) {
			msg_info_task("identity: the resolver has completed and returned a "
						  "result as well, the returned one is ignored");
		}
	}
	else if (!lua_isnil(L, -1)) {
		take_answer(L, -1, task, st);
	}
	else if (!may_wait) {
		msg_info_task("identity: the resolver has not answered at once and this "
					  "task cannot wait for it, the identity is an error");
		seal_error(task, st);
	}
	else if (rspamd_session_add_event_full(task->s, resolve_event_fin, rctx,
										   "identity", "resolver") == nullptr) {
		/* The session is being destroyed */
		seal_error(task, st);
	}
	else {
		rctx->has_event = true;
		rctx->timer.data = rctx;
		/*
		 * A timer counts from the time that the loop has cached, and that
		 * is as old as everything the worker has done since it last waited:
		 * the resolver must not pay for it with its timeout. The clock is
		 * read whatever it costs: where a loop has no coarse clock, the
		 * `_if_cheap` call does nothing and the timer starts in the past.
		 * It is one read for a scan that waits for a backend anyway.
		 */
		ev_now_update(rctx->loop);
		ev_timer_init(&rctx->timer, resolve_timeout_cb, conf.timeout, 0.0);
		ev_timer_start(rctx->loop, &rctx->timer);
		rctx->timer_active = true;
	}

	lua_settop(L, top);
}

/*
 * The canonical form of a mailbox that a header of the message names, with
 * the same bounds as for the sources that a request names.
 * @return a string in the task pool or nullptr if there is no such form
 */
auto header_mailbox(struct rspamd_task *task, const account_source &src) -> const char *
{
	const auto cap = src.capacity();

	if (cap == 0) {
		return nullptr;
	}

	auto *buf = static_cast<char *>(rspamd_mempool_alloc(task->task_pool, cap));
	const auto *rcpt = write_account(task, src, buf, cap);

	return rcpt != nullptr && account_is_usable(rcpt) ? rcpt : nullptr;
}

/*
 * The mailbox that the first `Delivered-To` header of the message names, in
 * its canonical form. For the principal recipient it goes before the
 * envelope recipient, as it always did: a message that is scanned or learned
 * from a mailbox carries the `Delivered-To` of that mailbox, whatever the
 * request says of its recipients. Only a `Deliver-To` of the request that
 * its source is trusted for goes before it.
 *
 * Whoever has written or relayed a message has written its headers, so this
 * header chooses the key of per-user statistics and limits of a scan. It
 * chooses nothing else: the account and everything else of the identity are
 * made of the request alone, so the two may name different mailboxes.
 *
 * A value that has no canonical form (no local part, too long) is skipped,
 * and so is the header: it must not erase the recipient that the request
 * names. No later `Delivered-To` header is tried then.
 * @return a string in the task pool or nullptr
 */
auto delivered_to_recipient(struct rspamd_task *task) -> const char *
{
	const auto delivered_to = first_delivered_to(task);

	if (delivered_to.empty()) {
		return nullptr;
	}

	account_source src;

	split_mailbox(delivered_to, src);

	return header_mailbox(task, src);
}

/*
 * The last resort of the principal recipient, for a request that has named
 * no recipient and a message with no `Delivered-To` header to take: the
 * canonical form of the first recipient of the To, Cc and Bcc headers, as
 * they were received. It never goes before a recipient that the request
 * names, and the identity is not made of it either.
 * @return a string in the task pool or nullptr
 */
auto mime_recipient(struct rspamd_task *task) -> const char *
{
	const auto *addr = first_wire_mime_rcpt(task);

	if (addr == nullptr) {
		return nullptr;
	}

	account_source src;

	if (addr->user_len > 0 && addr->user != nullptr) {
		/* The parts, not the string: the parser has unquoted them */
		src.local = {addr->user, addr->user_len};
		src.domain = {addr->domain != nullptr ? addr->domain : "", addr->domain_len};
	}
	else {
		/* What the parser could not take apart, e.g. a name with no domain */
		split_mailbox({addr->addr, addr->addr_len}, src);
	}

	return header_mailbox(task, src);
}

/*
 * Resolves the identity of a task that has none yet.
 *
 * With no resolver the identity is implicit: no tenant, the lane of the
 * transport, the account of the recipient or of the login; a tenant comes
 * only from a connector that has one or from an assertion. A resolver gets
 * these as its starting point and may answer anything that passes the checks.
 * @param may_wait the caller is the CONNECT stage, which can be left open
 */
auto resolve(struct rspamd_task *task, bool may_wait) -> task_state *
{
	const auto f = collect_facts(task);
	const auto lane = decide_lane(f);
	const auto rcpt = recipient_source(task, f);
	const auto src = implicit_account_source(f, lane, rcpt);
	/*
	 * On inbound the implicit account and what the request alone names as
	 * the principal recipient are one string. A `Delivered-To` header of
	 * the message may replace the latter later, never the account.
	 */
	const auto same = lane == RSPAMD_IDENTITY_LANE_INBOUND;
	const auto cap = src.capacity();
	const auto rcpt_cap = same ? 0 : rcpt.capacity();

	auto *st = static_cast<task_state *>(
		rspamd_mempool_alloc0(task->task_pool, sizeof(task_state) + cap + rcpt_cap));
	auto *buf = reinterpret_cast<char *>(st + 1);

	st->id.lane = lane;
	st->in_connect = may_wait;
	/* The name belongs to the configuration, which the task holds */
	st->id.connector = rspamd_identity_connector_name(f.connector);

	if (cap > 0) {
		st->implicit_account = write_account(task, src, buf, cap);

		/* The same bounds as for an account that a resolver gives */
		if (st->implicit_account != nullptr && !account_is_usable(st->implicit_account)) {
			st->implicit_account = nullptr;
		}
	}

	/*
	 * What the request tells of the principal recipient is a fact, like the
	 * lane: it is fixed here and no answer of a resolver and no assertion
	 * changes it
	 */
	if (same) {
		st->principal_rcpt = st->implicit_account;
	}
	else if (rcpt_cap > 0) {
		st->principal_rcpt = write_account(task, rcpt, buf + cap, rcpt_cap);

		/* Keys of statistics and of limits are made of it */
		if (st->principal_rcpt != nullptr && !account_is_usable(st->principal_rcpt)) {
			st->principal_rcpt = nullptr;
		}
	}

	/*
	 * A `Deliver-To` that the source of the request is trusted for is final,
	 * also when it has no canonical form. Without one the message has its
	 * say: a `Delivered-To` header goes before the envelope recipient, and
	 * To, Cc and Bcc stand in when the request has named nobody. The headers
	 * are not read here, not even when the message is parsed already: see
	 * rspamd_task_get_principal_recipient. Until then the answer is what
	 * the request names.
	 */
	st->rcpt_pending = f.deliver_to.empty();
	st->rcpt_named = first_wire_rcpt(task) != nullptr;

	if (f.asserted_account != nullptr) {
		/* A trusted source has told who the scan is for */
		st->implicit_account = f.asserted_account;
	}

	task->identity = &st->id;

	if (f.ambiguous) {
		/*
		 * A trusted source has asserted two different things, or something
		 * that cannot be: there is nothing to choose from, and no resolver
		 * is asked to. The lane and the connector are facts and stay.
		 */
		msg_info_task("identity: the assertions of the request cannot be used (%s), "
					  "the identity is ambiguous",
					  task->identity_claims->ambiguous);
		st->id.status = RSPAMD_IDENTITY_STATUS_AMBIGUOUS;
		st->id.source = RSPAMD_IDENTITY_SOURCE_NONE;
		seal(task, st);

		return st;
	}

	/* A connector with a tenant of its own asserts it for all its requests */
	const auto *static_tenant = rspamd_identity_connector_tenant(f.connector);

	if (static_tenant != nullptr && f.asserted_tenant != nullptr &&
		std::strcmp(static_tenant, f.asserted_tenant) != 0) {
		/*
		 * The operator says one tenant for this source and the source says
		 * another: nobody is asked to choose between them either
		 */
		msg_info_task("identity: the request asserts another tenant than its "
					  "connector `%s' has, the identity is ambiguous",
					  st->id.connector);
		st->id.status = RSPAMD_IDENTITY_STATUS_AMBIGUOUS;
		st->id.source = RSPAMD_IDENTITY_SOURCE_NONE;
		seal(task, st);

		return st;
	}

	const auto *conf = get_config(task->cfg);

	if (conf == nullptr || conf->resolver_cbref == -1) {
		if (static_tenant != nullptr) {
			/* The name belongs to the configuration, as that of the connector */
			st->id.tenant = static_tenant;
			st->id.status = RSPAMD_IDENTITY_STATUS_RESOLVED;
			st->id.source = RSPAMD_IDENTITY_SOURCE_CONNECTOR;
			st->id.flags |= RSPAMD_IDENTITY_FLAG_AUTHORITATIVE;
		}
		else if (f.asserted_tenant != nullptr) {
			/* The tenant is what the source says it is; nothing is looked up */
			st->id.tenant = f.asserted_tenant;
			st->id.status = RSPAMD_IDENTITY_STATUS_RESOLVED;
			st->id.source = RSPAMD_IDENTITY_SOURCE_ASSERTED;
			st->id.flags |= RSPAMD_IDENTITY_FLAG_AUTHORITATIVE;
		}
		else {
			st->id.status = RSPAMD_IDENTITY_STATUS_IMPLICIT;
			st->id.source = RSPAMD_IDENTITY_SOURCE_IMPLICIT;
		}

		st->id.account = st->implicit_account;
		seal(task, st);

		return st;
	}

	/*
	 * Until the resolver answers the record says nothing: whoever looks at
	 * it in the meantime (the resolver itself, first of all) must not find a
	 * tenant or an account there
	 */
	st->id.status = RSPAMD_IDENTITY_STATUS_ERROR;
	st->id.source = RSPAMD_IDENTITY_SOURCE_NONE;

	call_resolver(task, st, *conf, f,
				  may_wait && task->s != nullptr && task->event_loop != nullptr &&
					  !rspamd_session_blocked(task->s));

	return st;
}

auto get_claims(struct rspamd_task *task) -> rspamd_identity_claims *
{
	if (task->identity_claims == nullptr) {
		task->identity_claims = static_cast<rspamd_identity_claims *>(
			rspamd_mempool_alloc0(task->task_pool, sizeof(rspamd_identity_claims)));
	}

	return task->identity_claims;
}

auto pool_dup(struct rspamd_task *task, std::string_view what) -> char *
{
	auto *copy = static_cast<char *>(rspamd_mempool_alloc(task->task_pool, what.size() + 1));

	std::memcpy(copy, what.data(), what.size());
	copy[what.size()] = '\0';

	return copy;
}

auto trim(std::string_view sv) noexcept -> std::string_view
{
	const auto blank = [](char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; };

	while (!sv.empty() && blank(sv.front())) {
		sv.remove_prefix(1);
	}

	while (!sv.empty() && blank(sv.back())) {
		sv.remove_suffix(1);
	}

	return sv;
}

/*
 * The canonical form of an asserted account: the one of a mailbox, and a
 * name that is no mailbox is lowercased and kept whole, as a login is
 */
auto canonical_asserted_account(struct rspamd_task *task, std::string_view value) -> const char *
{
	if (value.size() > max_account_len ||
		std::any_of(value.begin(), value.end(), [](char c) {
			const auto uc = static_cast<unsigned char>(c);

			return uc < 0x20 || uc == 0x7f;
		})) {
		return nullptr;
	}

	account_source src;
	const char *local, *domain;
	gsize local_len, domain_len;

	rspamd_mailbox_split(value.data(), value.size(), &local, &local_len,
						 &domain, &domain_len);
	src.local = {local, local_len};
	src.domain = {domain, domain_len};

	if (src.local.empty() && !src.domain.empty()) {
		/* `@domain` is nobody */
		return nullptr;
	}

	if (src.domain.empty()) {
		src.local = value;
		src.domain = {};
		src.bare_login = true;
	}

	const auto cap = src.capacity();
	auto *buf = static_cast<char *>(rspamd_mempool_alloc(task->task_pool, cap));

	return write_account(task, src, buf, cap);
}

auto assert_identity(struct rspamd_task *task, enum rspamd_identity_input input,
					 std::string_view value) -> const char *
{
	value = trim(value);

	if (value.empty()) {
		return nullptr;
	}

	auto *claims = get_claims(task);

	const auto refuse = [&](const char *why) {
		claims->ambiguous = why;

		return why;
	};

	if (task->identity != nullptr) {
		/* Nothing changes an identity that is resolved */
		return "the identity is resolved already";
	}

	switch (input) {
	case RSPAMD_IDENTITY_INPUT_TENANT:
		if (!rspamd_identity_tenant_is_valid(value.data(), value.size())) {
			return refuse("a tenant id that is not valid");
		}

		if (claims->tenant != nullptr) {
			if (value != claims->tenant) {
				return refuse("two different tenants");
			}
		}
		else {
			claims->tenant = pool_dup(task, value);
		}
		break;
	case RSPAMD_IDENTITY_INPUT_ACCOUNT: {
		const auto *canon = canonical_asserted_account(task, value);

		if (canon == nullptr) {
			return refuse("an account that is not valid");
		}

		if (claims->account != nullptr) {
			if (std::strcmp(canon, claims->account) != 0) {
				return refuse("two different accounts");
			}
		}
		else {
			claims->account = canon;
		}
		break;
	}
	case RSPAMD_IDENTITY_INPUT_LANE: {
		auto lane = RSPAMD_IDENTITY_LANE_UNKNOWN;
		const auto lowered = lowercase(value);

		if (!rspamd_identity_lane_from_string(lowered.data(), lowered.size(), &lane)) {
			return refuse("a lane that is not known");
		}

		if (claims->has_lane) {
			if (lane != claims->lane) {
				return refuse("two different lanes");
			}
		}
		else {
			claims->has_lane = true;
			claims->lane = lane;
		}
		break;
	}
	default:
		break;
	}

	return nullptr;
}

}// namespace

}// namespace rspamd::identity

const char *
rspamd_task_assert_identity(struct rspamd_task *task,
							enum rspamd_identity_input input,
							const char *value, gsize len)
{
	if (value == nullptr) {
		return nullptr;
	}

	return assert_identity(task, input, std::string_view{value, len});
}

void rspamd_task_assert_identity_failed(struct rspamd_task *task, const char *why)
{
	if (task->identity == nullptr) {
		get_claims(task)->ambiguous = why != nullptr ? why : "an assertion that cannot be read";
	}
}

void rspamd_task_set_cert_subject(struct rspamd_task *task,
								  const char *subject, gsize len)
{
	if (subject == nullptr) {
		return;
	}

	const auto value = trim(std::string_view{subject, len});

	if (!value.empty()) {
		/* Of a repeated header the last value counts, as for `User` */
		get_claims(task)->cert_subject = pool_dup(task, value);
	}
}

const struct rspamd_scan_identity *
rspamd_task_get_identity(struct rspamd_task *task)
{
	if (task->identity != nullptr) {
		return task->identity;
	}

	/* The task never went through the CONNECT stage: it cannot wait */
	return &resolve(task, false)->id;
}

const char *
rspamd_task_get_identity_profile(struct rspamd_task *task)
{
	/* The record is the first member of what the task keeps */
	const auto *st = reinterpret_cast<const task_state *>(rspamd_task_get_identity(task));

	return st->profile;
}

const char *
rspamd_task_get_principal_recipient(struct rspamd_task *task)
{
	/* What the request names is fixed when the resolution has started */
	rspamd_task_get_identity(task);

	/* The record is the first member of what the task keeps */
	auto *st = reinterpret_cast<task_state *>(task->identity);

	if (st->rcpt_pending && st->sealed() && task->message != nullptr) {
		/*
		 * The request has no trusted `Deliver-To` and the message is parsed
		 * now: its headers are looked at once, and the answer is final from
		 * here on. The order is the one that was always there: the
		 * `Delivered-To` header of the message, else the envelope recipient
		 * (what is stored already), else, for a request that has named no
		 * recipient, the To, Cc and Bcc headers.
		 *
		 * Before that the answer is what the request alone names, the
		 * envelope recipient or nobody, and it is not final: nobody knows
		 * the header of a message that was not read. A resolver at work is
		 * before that too, also in a task that was parsed before anybody
		 * asked for its identity: it gets the answer of the request in
		 * either order, so it has no header to make an account of.
		 */
		if (const auto *delivered_to = delivered_to_recipient(task); delivered_to != nullptr) {
			st->principal_rcpt = delivered_to;
		}
		else if (!st->rcpt_named) {
			st->principal_rcpt = mime_recipient(task);
		}

		st->rcpt_pending = false;
	}

	return st->principal_rcpt;
}

void rspamd_task_resolve_identity(struct rspamd_task *task)
{
	/* Sealed, or a resolver is at work: both leave nothing to do here */
	if (task->identity == nullptr) {
		resolve(task, true);
	}
}

void rspamd_task_set_identity_peer(struct rspamd_task *task,
								   const struct rspamd_identity_peer *peer)
{
	task->identity_peer = *peer;
	/* Every request chooses its connector on its own */
	task->identity_peer.connector = nullptr;
	task->identity_peer.vouched = 0;
	task->identity_peer.hop_trust = 0;
	task->identity_peer.flags &= ~(RSPAMD_IDENTITY_PEER_BOUND |
								   RSPAMD_IDENTITY_PEER_HOP |
								   RSPAMD_IDENTITY_PEER_HOP_UNKNOWN |
								   RSPAMD_IDENTITY_PEER_GATED);
}

void rspamd_task_set_identity_gated_peer(struct rspamd_task *task,
										 const struct rspamd_identity_peer *peer)
{
	task->identity_peer = *peer;

	if (!(task->identity_peer.flags & RSPAMD_IDENTITY_PEER_GATED)) {
		rspamd_identity_peer_set_gated(task->cfg, &task->identity_peer);
	}
}

gboolean
rspamd_task_simulate_identity_peer(struct rspamd_task *task,
								   const char *connector, gsize len)
{
	const std::string_view name{connector != nullptr ? connector : "",
								connector != nullptr ? len : 0};
	const rspamd_identity_connector *conn = nullptr;

	if (task->identity != nullptr) {
		return FALSE;
	}

	if (name == RSPAMD_IDENTITY_HOP_UNIX) {
		conn = implicit_unix_connector();
	}
	else if (!name.empty()) {
		if (const auto *conf = get_config(task->cfg); conf != nullptr) {
			for (const auto &elt: conf->connectors) {
				if (elt->name == name) {
					conn = elt.get();
					break;
				}
			}
		}

		if (conn == nullptr) {
			return FALSE;
		}
	}

	/* Nothing of the real transport is left: neither its connectors nor
	 * what a password has given */
	task->identity_peer = {};
	task->identity_peer.flags = RSPAMD_IDENTITY_PEER_SET |
								RSPAMD_IDENTITY_PEER_BOUND |
								RSPAMD_IDENTITY_PEER_SIMULATED;
	task->identity_peer.connector = conn;

	if (conn != nullptr && conn->implicit) {
		task->identity_peer.flags |= RSPAMD_IDENTITY_PEER_UNIX;
	}

	return TRUE;
}

ucl_object_t *
rspamd_task_identity_reply(struct rspamd_task *task)
{
	const auto *peer = &task->identity_peer;
	const auto *id = task->identity;

	/* A task that has resolved nothing (ping, a request that failed) */
	if (id == nullptr || !(id->flags & RSPAMD_IDENTITY_FLAG_SEALED)) {
		return nullptr;
	}

	if ((peer->flags & (RSPAMD_IDENTITY_PEER_SET | RSPAMD_IDENTITY_PEER_BOUND)) !=
			(RSPAMD_IDENTITY_PEER_SET | RSPAMD_IDENTITY_PEER_BOUND) ||
		(peer->flags & RSPAMD_IDENTITY_PEER_SIMULATED)) {
		return nullptr;
	}

	/* The connector alone decides, not what the transport has added */
	const auto *conn = peer->connector;

	if (conn == nullptr || conn->implicit ||
		!(conn->trust & RSPAMD_IDENTITY_TRUST_IDENTITY)) {
		return nullptr;
	}

	if ((peer->flags & RSPAMD_IDENTITY_PEER_HOP) &&
		!(peer->hop_trust & RSPAMD_IDENTITY_TRUST_IDENTITY)) {
		/* The connector is the word of a hop that may not tell it */
		return nullptr;
	}

	auto *obj = ucl_object_typed_new(UCL_OBJECT);

	if (id->tenant != nullptr) {
		ucl_object_insert_key(obj, ucl_object_fromstring(id->tenant), "tenant", 0, false);
	}

	if (id->account != nullptr) {
		ucl_object_insert_key(obj, ucl_object_fromstring(id->account), "account", 0, false);
	}

	ucl_object_insert_key(obj, ucl_object_fromstring(rspamd_identity_lane_to_string(id->lane)),
						  "lane", 0, false);
	ucl_object_insert_key(obj, ucl_object_fromstring(rspamd_identity_status_to_string(id->status)),
						  "status", 0, false);
	ucl_object_insert_key(obj, ucl_object_fromstring(rspamd_identity_source_to_string(id->source)),
						  "source", 0, false);

	return obj;
}

const struct rspamd_identity_connector *
rspamd_task_get_connector(struct rspamd_task *task)
{
	auto *peer = &task->identity_peer;

	if (peer->flags & RSPAMD_IDENTITY_PEER_BOUND) {
		return peer->connector;
	}

	const char *tag = nullptr, *name = nullptr;

	if (peer->candidates != nullptr) {
		/* Only a peer that has a choice needs the request for it */
		tag = static_cast<const char *>(
			rspamd_mempool_get_variable(task->task_pool, RSPAMD_MEMPOOL_MTA_TAG));
		name = static_cast<const char *>(
			rspamd_mempool_get_variable(task->task_pool, RSPAMD_MEMPOOL_MTA_NAME));
	}

	return rspamd_identity_peer_bind(peer,
									 tag, tag != nullptr ? strlen(tag) : 0,
									 name, name != nullptr ? strlen(name) : 0);
}

gboolean
rspamd_task_identity_trusts(struct rspamd_task *task, enum rspamd_identity_trust bit)
{
	rspamd_task_get_connector(task);

	return rspamd_identity_peer_trusts(task->cfg, &task->identity_peer, bit);
}

gboolean
rspamd_task_identity_honours(struct rspamd_task *task,
							 enum rspamd_identity_trust bit,
							 enum rspamd_identity_carrier carrier)
{
	rspamd_task_get_connector(task);

	return rspamd_identity_peer_honours(task->cfg, &task->identity_peer, bit, carrier);
}

const char *
rspamd_identity_status_to_string(enum rspamd_identity_status status)
{
	const auto idx = static_cast<std::size_t>(status);

	return idx < status_names.size() ? status_names[idx].data() : "error";
}

gboolean
rspamd_identity_status_from_string(const char *str, gsize len,
								   enum rspamd_identity_status *status)
{
	if (str == nullptr) {
		return FALSE;
	}

	const std::string_view sv{str, len};

	for (std::size_t i = 0; i < status_names.size(); i++) {
		if (status_names[i] == sv) {
			*status = static_cast<enum rspamd_identity_status>(i);

			return TRUE;
		}
	}

	return FALSE;
}

const char *
rspamd_identity_source_to_string(enum rspamd_identity_source source)
{
	const auto idx = static_cast<std::size_t>(source);

	return idx < source_names.size() ? source_names[idx].data() : "none";
}

gboolean
rspamd_identity_source_from_string(const char *str, gsize len,
								   enum rspamd_identity_source *source)
{
	if (str == nullptr) {
		return FALSE;
	}

	const std::string_view sv{str, len};

	for (std::size_t i = 0; i < source_names.size(); i++) {
		if (source_names[i] == sv) {
			*source = static_cast<enum rspamd_identity_source>(i);

			return TRUE;
		}
	}

	return FALSE;
}

const char *
rspamd_identity_flag_to_string(enum rspamd_identity_flags flag)
{
	for (const auto &elt: flag_names) {
		if (elt.flag == flag) {
			return elt.name.data();
		}
	}

	return nullptr;
}
