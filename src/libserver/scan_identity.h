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

#ifndef RSPAMD_SCAN_IDENTITY_H
#define RSPAMD_SCAN_IDENTITY_H

/**
 * @file scan_identity.h
 * Scan identity: who a scan is for.
 *
 * The `identity {}` configuration section, the connectors (named trusted
 * sources that are matched from the accepted socket) and the trust bits they
 * carry live here.
 */

#include "config.h"
#include "addr.h"
#include "ucl.h"

#ifdef __cplusplus
extern "C" {
#endif

struct rspamd_config;
struct rspamd_mailbox_canon_opts;

enum rspamd_identity_lane {
	RSPAMD_IDENTITY_LANE_UNKNOWN = 0,
	RSPAMD_IDENTITY_LANE_INBOUND,
	RSPAMD_IDENTITY_LANE_OUTBOUND,
};

/**
 * What a connector is trusted for
 */
enum rspamd_identity_trust {
	/* `Identity-*` assertions and the hop headers */
	RSPAMD_IDENTITY_TRUST_IDENTITY = 1u << 0,
	/* `User` */
	RSPAMD_IDENTITY_TRUST_USER = 1u << 1,
	/* `IP` */
	RSPAMD_IDENTITY_TRUST_IP = 1u << 2,
	/* `Deliver-To` */
	RSPAMD_IDENTITY_TRUST_DELIVER_TO = 1u << 3,
	/* `Settings-ID`, `Settings-ID-Override` and `Settings` */
	RSPAMD_IDENTITY_TRUST_SETTINGS = 1u << 4,
	RSPAMD_IDENTITY_TRUST_ALL = (1u << 5) - 1,
};

/**
 * What to do with a scan whose identity could not be resolved
 */
enum rspamd_identity_on_error {
	/* Go on with the base policy */
	RSPAMD_IDENTITY_ON_ERROR_NEUTRAL = 0,
	/* Ask the client to retry later */
	RSPAMD_IDENTITY_ON_ERROR_DEFER,
};

/**
 * A named trusted source from `identity { connectors { ... } }`. Owned by
 * the configuration and valid for as long as it is.
 */
struct rspamd_identity_connector;

/**
 * The connectors that list one socket peer in their `clients`, in the order
 * they are tried. Owned by the configuration.
 */
struct rspamd_identity_candidates;

enum rspamd_identity_peer_flags {
	/* The peer was matched at accept time: without this flag the task was not
	 * created from a network connection (Lua, rspamadm, tests) */
	RSPAMD_IDENTITY_PEER_SET = 1u << 0,
	/* The peer is a unix socket */
	RSPAMD_IDENTITY_PEER_UNIX = 1u << 1,
	/* The connector has been chosen, see rspamd_identity_peer_bind */
	RSPAMD_IDENTITY_PEER_BOUND = 1u << 2,
};

/**
 * What the accepted socket says about the client.
 *
 * It is filled once, at accept time, from the address of the real socket
 * peer and from nothing that the client sends. A session keeps it and copies
 * it into every task it creates; a zeroed structure means a task that no
 * network client is behind.
 */
struct rspamd_identity_peer {
	/* Connectors this peer may get, NULL if no connector lists it */
	const struct rspamd_identity_candidates *candidates;
	/* The connector of this request, valid with RSPAMD_IDENTITY_PEER_BOUND */
	const struct rspamd_identity_connector *connector;
	/* enum rspamd_identity_trust granted by the transport itself, on top of
	 * what the connector gives */
	unsigned int trust;
	/* enum rspamd_identity_peer_flags */
	unsigned int flags;
};

/**
 * Parses one `identity { }` object into the configuration. Several objects
 * add up; rspamd_identity_config_finalize() must follow the last one.
 * @return FALSE with `err` set if the section is not valid
 */
gboolean rspamd_identity_config_parse(struct rspamd_config *cfg,
									  const ucl_object_t *obj,
									  GError **err);

/**
 * Checks the connectors against each other, builds the lookup structures and
 * runs the startup checks.
 * @return FALSE with `err` set if the configuration must not be used
 */
gboolean rspamd_identity_config_finalize(struct rspamd_config *cfg,
										 GError **err);

/**
 * Frees everything the identity code keeps in the configuration
 */
void rspamd_identity_config_free(struct rspamd_config *cfg);

/**
 * TRUE if at least one connector is configured: the legacy request headers
 * are then honoured only from connectors that are trusted for them
 */
gboolean rspamd_identity_has_connectors(const struct rspamd_config *cfg);

/**
 * TRUE if `identity.directory` names any source
 */
gboolean rspamd_identity_has_directory(const struct rspamd_config *cfg);

/**
 * The `identity.directory` object as it was written, or NULL
 */
const ucl_object_t *rspamd_identity_get_directory(const struct rspamd_config *cfg);

/**
 * Seconds the resolver may take (`identity.timeout`, 0.2 by default)
 */
double rspamd_identity_get_timeout(const struct rspamd_config *cfg);

/**
 * `identity.max_rcpts` (64 by default)
 */
unsigned int rspamd_identity_get_max_rcpts(const struct rspamd_config *cfg);

/**
 * `identity.on_error` of a lane: `neutral` for inbound and unknown, `defer`
 * for outbound unless configured
 */
enum rspamd_identity_on_error rspamd_identity_get_on_error(
	const struct rspamd_config *cfg, enum rspamd_identity_lane lane);

/**
 * `identity.learn_on_error` (FALSE by default)
 */
gboolean rspamd_identity_get_learn_on_error(const struct rspamd_config *cfg);

/**
 * `identity.verify_tenant` (FALSE by default)
 */
gboolean rspamd_identity_get_verify_tenant(const struct rspamd_config *cfg);

/**
 * `identity.profiles`: the settings id name bound to a lane, or NULL
 */
const char *rspamd_identity_get_profile(const struct rspamd_config *cfg,
										enum rspamd_identity_lane lane);

/**
 * Options for the mailbox canonicaliser (see mailbox_canon.h) made of
 * `identity.tag_delimiters`, `dotless_domains` and `equivalent_domains`; the
 * defaults when nothing is configured. Never NULL, valid for as long as the
 * configuration is. The equivalent domains are the operator's own data only.
 */
const struct rspamd_mailbox_canon_opts *rspamd_identity_get_canon_opts(
	const struct rspamd_config *cfg);

/**
 * Number of configured connectors
 */
unsigned int rspamd_identity_connectors_count(const struct rspamd_config *cfg);

/**
 * Finds a configured connector by its name
 */
const struct rspamd_identity_connector *rspamd_identity_find_connector(
	const struct rspamd_config *cfg, const char *name);

/**
 * Step one of the connector match, done at accept time: finds the connectors
 * that list this socket peer. Only the address of the accepted socket may be
 * passed here, never an address that a client or an MTA reports.
 * @param addr the socket peer (NULL gives a peer that no connector lists)
 * @param peer output, overwritten
 */
void rspamd_identity_match_peer(const struct rspamd_config *cfg,
								const rspamd_inet_addr_t *addr,
								struct rspamd_identity_peer *peer);

/**
 * Step two, done once the request is known: chooses one connector among the
 * candidates of the peer. The first candidate whose `mta_tags` and
 * `mta_names` accept the request wins; a candidate with neither accepts
 * every request. The tag and the name come from the client, so they can only
 * choose among the connectors that the socket peer is listed in. A unix
 * socket that ends with no connector gets the implicit one with every trust
 * bit.
 *
 * The result is stored in the peer, and the first call decides: later calls
 * return the same connector whatever they pass.
 * @param mta_tag value of `MTA-Tag` or NULL
 * @param mta_name value of `MTA-Name` or NULL
 * @return the connector or NULL if there is none
 */
const struct rspamd_identity_connector *rspamd_identity_peer_bind(
	struct rspamd_identity_peer *peer,
	const char *mta_tag, gsize tag_len,
	const char *mta_name, gsize name_len);

/**
 * Trust bits of a bound peer: the connector's and the transport's own. A
 * peer with no RSPAMD_IDENTITY_PEER_SET (a local task) has every bit.
 */
unsigned int rspamd_identity_peer_trust(const struct rspamd_identity_peer *peer);

/**
 * Whether a request input guarded by `bit` is honoured from this peer:
 * - a local task: always;
 * - RSPAMD_IDENTITY_TRUST_IDENTITY: only with the bit, in every mode;
 * - no connectors configured (legacy mode): the other bits are open to
 *   everyone;
 * - otherwise only with the bit.
 * The peer must be bound.
 */
gboolean rspamd_identity_peer_trusts(const struct rspamd_config *cfg,
									 const struct rspamd_identity_peer *peer,
									 enum rspamd_identity_trust bit);

/* Connector properties */
const char *rspamd_identity_connector_name(const struct rspamd_identity_connector *c);
enum rspamd_identity_lane rspamd_identity_connector_lane(const struct rspamd_identity_connector *c);
unsigned int rspamd_identity_connector_trust(const struct rspamd_identity_connector *c);
/* Static tenant or NULL */
const char *rspamd_identity_connector_tenant(const struct rspamd_identity_connector *c);
/* Settings id name or NULL */
const char *rspamd_identity_connector_profile(const struct rspamd_identity_connector *c);
gboolean rspamd_identity_connector_auth_domain(const struct rspamd_identity_connector *c);
gboolean rspamd_identity_connector_per_recipient(const struct rspamd_identity_connector *c);
/* TRUE for `auth_canon = "exact"`: logins are not lowercased */
gboolean rspamd_identity_connector_auth_exact(const struct rspamd_identity_connector *c);
/* TRUE for the connector that unix sockets get when nothing else matches */
gboolean rspamd_identity_connector_is_implicit(const struct rspamd_identity_connector *c);

/**
 * Checks a tenant id: `^[a-z0-9][a-z0-9_-]{0,63}$`, and `default` is
 * reserved
 */
gboolean rspamd_identity_tenant_is_valid(const char *id, gsize len);

const char *rspamd_identity_lane_to_string(enum rspamd_identity_lane lane);
gboolean rspamd_identity_lane_from_string(const char *str, gsize len,
										  enum rspamd_identity_lane *lane);

/**
 * Name of a single trust bit or NULL
 */
const char *rspamd_identity_trust_to_string(enum rspamd_identity_trust bit);
gboolean rspamd_identity_trust_from_string(const char *str, gsize len,
										   enum rspamd_identity_trust *bit);

#ifdef __cplusplus
}
#endif

#endif /* RSPAMD_SCAN_IDENTITY_H */
