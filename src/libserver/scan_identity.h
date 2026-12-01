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
 * Every task has one identity record: a tenant (optional), an account (the
 * canonical mailbox or login the scan is for), a lane and how they were
 * found. It is resolved once, in the CONNECT stage, before any symbol runs,
 * from transport and envelope facts, and never changes after it is sealed.
 * Nothing here rewrites an address.
 *
 * The `identity {}` configuration section, the connectors (named trusted
 * sources that are matched from the accepted socket) and the trust bits they
 * carry live here as well.
 */

#include "config.h"
#include "addr.h"
#include "ucl.h"

#ifdef __cplusplus
extern "C" {
#endif

struct rspamd_config;
struct rspamd_task;
struct rspamd_mailbox_canon_opts;

enum rspamd_identity_lane {
	RSPAMD_IDENTITY_LANE_UNKNOWN = 0,
	RSPAMD_IDENTITY_LANE_INBOUND,
	RSPAMD_IDENTITY_LANE_OUTBOUND,
};

enum rspamd_identity_status {
	/* No directory is configured (a plain install) */
	RSPAMD_IDENTITY_STATUS_IMPLICIT = 0,
	/* One tenant */
	RSPAMD_IDENTITY_STATUS_RESOLVED,
	/* A directory is configured and no owner was found */
	RSPAMD_IDENTITY_STATUS_UNRESOLVED,
	/* Recipients span tenants, or mix owned and unowned */
	RSPAMD_IDENTITY_STATUS_CROSS,
	/* Contested or conflicting directory data: fail closed */
	RSPAMD_IDENTITY_STATUS_AMBIGUOUS,
	/* Backend failure or timeout */
	RSPAMD_IDENTITY_STATUS_ERROR,
};

/**
 * What decided the identity
 */
enum rspamd_identity_source {
	RSPAMD_IDENTITY_SOURCE_IMPLICIT = 0,
	RSPAMD_IDENTITY_SOURCE_ASSERTED,
	RSPAMD_IDENTITY_SOURCE_CONNECTOR,
	RSPAMD_IDENTITY_SOURCE_CERT,
	RSPAMD_IDENTITY_SOURCE_AUTH,
	RSPAMD_IDENTITY_SOURCE_AUTH_DOMAIN,
	RSPAMD_IDENTITY_SOURCE_IP_SENDER,
	RSPAMD_IDENTITY_SOURCE_DELIVER_TO,
	RSPAMD_IDENTITY_SOURCE_RCPT_ADDR,
	RSPAMD_IDENTITY_SOURCE_RCPT_DOMAIN,
	RSPAMD_IDENTITY_SOURCE_NONE,
};

enum rspamd_identity_flags {
	/* The tenant was asserted by a trusted source, not looked up */
	RSPAMD_IDENTITY_FLAG_AUTHORITATIVE = 1u << 0,
	/* The recipients resolve to more than one account */
	RSPAMD_IDENTITY_FLAG_MULTI_ACCOUNT = 1u << 1,
	/* The deciding directory entry is disabled */
	RSPAMD_IDENTITY_FLAG_DISABLED = 1u << 2,
	/* The envelope sender belongs to another tenant */
	RSPAMD_IDENTITY_FLAG_SENDER_MISMATCH = 1u << 3,
	/* The record is final */
	RSPAMD_IDENTITY_FLAG_SEALED = 1u << 4,
};

/**
 * The identity of a scan. One per task, allocated from the task pool,
 * immutable once RSPAMD_IDENTITY_FLAG_SEALED is set. In every status except
 * RSPAMD_IDENTITY_STATUS_RESOLVED the tenant is NULL.
 */
struct rspamd_scan_identity {
	/* Validated tenant id or NULL (untenanted) */
	const char *tenant;
	/* Canonical mailbox or login the scan is for; a lookup key, never an
	 * address to write back. NULL when there is no single owner */
	const char *account;
	enum rspamd_identity_lane lane;
	enum rspamd_identity_status status;
	enum rspamd_identity_source source;
	/* Name of the matched connector or NULL */
	const char *connector;
	/* enum rspamd_identity_flags */
	unsigned int flags;
	/* Cross evidence, counts only */
	unsigned int n_tenants;
	unsigned int n_unowned;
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
 * Sets the Lua function that resolves identities: a reference in the Lua
 * registry that the configuration now owns, or -1 to remove the resolver.
 *
 * The core calls `func(task, ctx, done)` in the CONNECT stage of every scan
 * and learn request. `ctx` is a table of what the core knows: `lane` and
 * `account` (what it would decide alone), `login` and `deliver_to` (only if
 * the source is trusted for them), `trust` (what is honoured from this
 * request), `connector` (a table or nil), `timeout` and `sync`. The function
 * answers with a table of `status`, `tenant`, `account`, `lane`, `source`,
 * `flags`, `n_tenants`, `n_unowned`: it either returns it, or returns nothing
 * and calls `done(result)` later. With `ctx.sync` set only a returned table
 * counts.
 *
 * Every answer is checked (the tenant grammar, the names, a tenant if and
 * only if the status is `resolved`), then the identity is sealed. A Lua
 * error, an answer that fails a check and no answer in `identity.timeout`
 * all give the status `error`. A second answer and an answer for a task that
 * is gone are ignored.
 */
void rspamd_identity_set_resolver(struct rspamd_config *cfg, int cbref);

gboolean rspamd_identity_has_resolver(const struct rspamd_config *cfg);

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

/**
 * The identity of a task. Never NULL.
 *
 * A task that went through the CONNECT stage has it sealed. For a task that
 * did not (built from Lua, unit tests) it is resolved here, from what can be
 * known without waiting, and sealed.
 *
 * The only time the record is not sealed is while a resolver is at work in
 * the CONNECT stage: it then has the lane and the connector, the status
 * `error` and neither a tenant nor an account.
 */
const struct rspamd_scan_identity *rspamd_task_get_identity(struct rspamd_task *task);

/**
 * The CONNECT stage: resolves and seals the identity of a task. When a
 * resolver needs time, a session event of the task is held until it answers
 * or `identity.timeout` passes, so the stage is not left before that. Does
 * nothing when the identity is sealed or being resolved, so the stage may be
 * entered again.
 */
void rspamd_task_resolve_identity(struct rspamd_task *task);

/**
 * Gives a task what its session has learned from the accepted socket. Every
 * network entry point calls this before the request is parsed; a task that
 * never gets it is treated as a local one.
 */
void rspamd_task_set_identity_peer(struct rspamd_task *task,
								   const struct rspamd_identity_peer *peer);

/**
 * The connector of a task or NULL. The first call binds it (see
 * rspamd_identity_peer_bind) with the `MTA-Tag` and `MTA-Name` of the
 * request, so it must not be called before these are parsed.
 */
const struct rspamd_identity_connector *rspamd_task_get_connector(struct rspamd_task *task);

/**
 * Whether a request input guarded by `bit` is honoured for this task, see
 * rspamd_identity_peer_trusts. Binds the connector.
 */
gboolean rspamd_task_identity_trusts(struct rspamd_task *task,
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

const char *rspamd_identity_status_to_string(enum rspamd_identity_status status);
gboolean rspamd_identity_status_from_string(const char *str, gsize len,
											enum rspamd_identity_status *status);

const char *rspamd_identity_source_to_string(enum rspamd_identity_source source);
gboolean rspamd_identity_source_from_string(const char *str, gsize len,
											enum rspamd_identity_source *source);

/**
 * Name of a single identity flag or NULL
 */
const char *rspamd_identity_flag_to_string(enum rspamd_identity_flags flag);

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
