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
#include "radix.h"
#include "libserver/logger.h"
#include "libutil/cxx/ip_prefix.hxx"

#include <cstring>
#include <memory>
#include <string>

#define msg_warn_radix(...) rspamd_default_log_function(G_LOG_LEVEL_WARNING,                    \
														"radix", radix_get_pool(tree)->tag.uid, \
														RSPAMD_LOG_FUNC,                        \
														__VA_ARGS__)

namespace {

struct addrinfo_deleter {
	auto operator()(struct addrinfo *ai) const -> void
	{
		freeaddrinfo(ai);
	}
};

using addrinfo_ptr = std::unique_ptr<struct addrinfo, addrinfo_deleter>;

/* An error is a code for gai_strerror */
auto resolve_host(const std::string &host) -> tl::expected<addrinfo_ptr, int>
{
	struct addrinfo hints{}, *res = nullptr;

	/* One socket type, otherwise each address is returned several times */
	hints.ai_socktype = SOCK_STREAM;
	hints.ai_flags = AI_NUMERICSERV;
	hints.ai_family = AF_UNSPEC;

	if (const auto err = getaddrinfo(host.c_str(), nullptr, &hints, &res); err != 0) {
		return tl::make_unexpected(err);
	}

	return addrinfo_ptr{res};
}

}// namespace

int rspamd_radix_add_iplist(const char *list, const char *separators,
							radix_compressed_t *tree, gconstpointer value,
							gboolean resolve, const char *tree_name)
{
	/* A value in the configuration can be of another type than string */
	if (list == nullptr) {
		msg_warn_radix("%s: list of IP addresses is not a string, ignoring it", tree_name);
		return 0;
	}

	int inserted = 0;
	const auto insert = [&](const rspamd::util::ip_prefix &prefix) {
		radix_insert_compressed(tree, prefix.addr.data(), prefix.addr.size(),
								prefix.addr.size() * NBBY - prefix.len, (uintptr_t) value);
		inserted++;
	};

	for (const auto *p = list + strspn(list, separators); *p != '\0'; p += strspn(p, separators)) {
		const std::string_view text{p, strcspn(p, separators)};
		const auto elt = rspamd::util::parse_ip_element(text);

		p += text.size();

		if (elt.invalid_mask) {
			msg_warn_radix("%s: invalid netmask '%*s' for %*s, using it as a single address",
						   tree_name,
						   (int) elt.invalid_mask->size(), elt.invalid_mask->data(),
						   (int) elt.addr_text.size(), elt.addr_text.data());
		}

		if (elt.prefix) {
			insert(*elt.prefix);
			continue;
		}

		const std::string name{elt.prefix.error().text};

		if (!resolve || !elt.prefix.error().maybe_host) {
			msg_warn_radix("invalid IP address: %s", name.c_str());
			continue;
		}

		if (const auto ai = resolve_host(name)) {
			for (const auto &prefix: rspamd::util::prefixes_from_addrinfo(ai->get(), elt.mask)) {
				insert(prefix);
			}
		}
		else {
			msg_warn_radix("getaddrinfo failed for %s: %s", name.c_str(), gai_strerror(ai.error()));
		}
	}

	return inserted;
}
