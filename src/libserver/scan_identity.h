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
	/* `User` and `TLS-Cert-Subject` */
	RSPAMD_IDENTITY_TRUST_USER = 1u << 1,
	/* `IP` */
	RSPAMD_IDENTITY_TRUST_IP = 1u << 2,
	/* `Deliver-To` */
	RSPAMD_IDENTITY_TRUST_DELIVER_TO = 1u << 3,
	/* `Settings-ID`, `Settings-ID-Override`, `Settings`, `Maxscore` and
	 * `Softscore` */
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

/**
 * What a request has asserted about its identity and has been honoured for,
 * see rspamd_task_assert_identity. Owned by the task.
 */
struct rspamd_identity_claims;

enum rspamd_identity_peer_flags {
	/* The peer was matched at accept time: without this flag the task was not
	 * created from a network connection (Lua, rspamadm, tests) */
	RSPAMD_IDENTITY_PEER_SET = 1u << 0,
	/* The peer is a unix socket */
	RSPAMD_IDENTITY_PEER_UNIX = 1u << 1,
	/* The connector has been chosen, see rspamd_identity_peer_bind */
	RSPAMD_IDENTITY_PEER_BOUND = 1u << 2,
	/* The connector is the one that a trusted hop in front has named, see
	 * rspamd_identity_peer_apply_hop */
	RSPAMD_IDENTITY_PEER_HOP = 1u << 3,
	/* The hop has named no connector that is configured here */
	RSPAMD_IDENTITY_PEER_HOP_UNKNOWN = 1u << 4,
	/* The proxy of this very process has chosen the connector and gated the
	 * request, see rspamd_identity_peer_set_gated: the request parser takes
	 * no hop header and does not choose again */
	RSPAMD_IDENTITY_PEER_GATED = 1u << 5,
	/* The peer is made up, see rspamd_task_simulate_identity_peer: nobody has
	 * connected like that, somebody asks what such a client would get */
	RSPAMD_IDENTITY_PEER_SIMULATED = 1u << 6,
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
	/* enum rspamd_identity_trust: the request headers and query arguments
	 * guarded by these bits have passed the gate of a trusted hop in front
	 * (or of the proxy of this process) and are honoured as they come */
	unsigned int vouched;
	/* enum rspamd_identity_trust, valid with RSPAMD_IDENTITY_PEER_HOP: what
	 * the hop in front is trusted for itself. Nothing of a request that came
	 * through it is honoured beyond these bits */
	unsigned int hop_trust;
	/* enum rspamd_identity_peer_flags */
	unsigned int flags;
};

/**
 * How a request input has reached this process
 */
enum rspamd_identity_carrier {
	/* A request header or a query argument: what a hop in front can see,
	 * drop and write */
	RSPAMD_IDENTITY_CARRIER_HEADER = 0,
	/* A key of the /checkv3 metadata: always the words of the client, as no
	 * hop rewrites the body */
	RSPAMD_IDENTITY_CARRIER_METADATA,
};

/**
 * The request inputs that the trust gate knows, by the name of the request
 * header (a query argument has the same name)
 */
enum rspamd_identity_input {
	/* Not a gated input */
	RSPAMD_IDENTITY_INPUT_NONE = 0,
	/* `User` */
	RSPAMD_IDENTITY_INPUT_USER,
	/* `TLS-Cert-Subject` */
	RSPAMD_IDENTITY_INPUT_CERT_SUBJECT,
	/* `IP` */
	RSPAMD_IDENTITY_INPUT_IP,
	/* `Deliver-To` */
	RSPAMD_IDENTITY_INPUT_DELIVER_TO,
	/* `Settings-ID` */
	RSPAMD_IDENTITY_INPUT_SETTINGS_ID,
	/* `Settings-ID-Override` */
	RSPAMD_IDENTITY_INPUT_SETTINGS_ID_OVERRIDE,
	/* `Settings` */
	RSPAMD_IDENTITY_INPUT_SETTINGS,
	/* `Maxscore` and `Softscore`: the action thresholds of one request */
	RSPAMD_IDENTITY_INPUT_MAXSCORE,
	RSPAMD_IDENTITY_INPUT_SOFTSCORE,
	/* `Identity-Tenant`, `Identity-Account`, `Identity-Lane` */
	RSPAMD_IDENTITY_INPUT_TENANT,
	RSPAMD_IDENTITY_INPUT_ACCOUNT,
	RSPAMD_IDENTITY_INPUT_LANE,
	/* Any other `Identity-` name: the prefix is reserved as a whole */
	RSPAMD_IDENTITY_INPUT_RESERVED,
	/* `Identity-Connector`, the hop header */
	RSPAMD_IDENTITY_INPUT_CONNECTOR,
};

/*
 * `Identity-Connector: <name>` is written by a proxy for the rspamd behind
 * it and names the connector of the client as the proxy has matched it. The
 * values below are no connector names: a unix socket client that got the
 * implicit connector, a client of no connector, and any client of a proxy
 * that has no connectors configured. The last one tells that the proxy has
 * gated the identity assertions only, as that is all its mode gates.
 */
#define RSPAMD_IDENTITY_CONNECTOR_HEADER "Identity-Connector"
#define RSPAMD_IDENTITY_HOP_UNIX "(unix)"
#define RSPAMD_IDENTITY_HOP_NONE "(none)"
#define RSPAMD_IDENTITY_HOP_LEGACY "(legacy)"

/**
 * What rspamd_identity_peer_apply_hop() has made of a hop header
 */
enum rspamd_identity_hop_result {
	/* The peer is no trusted hop: the header means nothing */
	RSPAMD_IDENTITY_HOP_IGNORED = 0,
	/* The named connector is configured here, or it is the implicit one of
	 * a unix socket client of the hop */
	RSPAMD_IDENTITY_HOP_KNOWN,
	/* The hop has said that its client has no (configured) connector */
	RSPAMD_IDENTITY_HOP_NO_CONNECTOR,
	/* The name is not configured here: the client gets no connector, and
	 * nothing of the request is believed, its headers included */
	RSPAMD_IDENTITY_HOP_UNKNOWN,
	/* Several different names: nothing of the request is believed */
	RSPAMD_IDENTITY_HOP_CONFLICT,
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
 * Builds what needs the Lua plugins of the configuration to be loaded: the
 * directory (`identity.directory`), whose backends may come from plugins.
 * The Lua function `lua_identity.setup` gets the directory object and checks
 * the options of every backend. With a directory, `lua_identity.resolve`
 * becomes the resolver unless the configuration has set one by then; without
 * a directory no resolver is set and no scan calls into Lua for its identity.
 * @return FALSE with `err` set if the configuration must not be used
 */
gboolean rspamd_identity_config_post_load(struct rspamd_config *cfg,
										  GError **err);

/**
 * Looks at every settings id that the section names (`profiles` and the
 * `profile` of a connector) and logs an error for each one that is not
 * registered. Settings ids are registered by the post-init scripts of the
 * configuration, so this is called after them. A name that is not known is
 * no reason to refuse the configuration: `rspamadm configtest` runs no
 * post-init script and could never tell, and a scan with no profile is what
 * a request with an unknown `Settings-ID` gets as well.
 * @return the number of names that are not registered
 */
unsigned int rspamd_identity_config_check_profiles(struct rspamd_config *cfg);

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
 * `account` (what it would decide alone), `login`, `deliver_to` and
 * `cert_subject` (only if the source is trusted for them), `ip` (the address
 * of the SMTP client, only if the request has carried it and the source is
 * trusted for it), `asserted` (a table of the `tenant`, `account` and `lane`
 * that a source trusted for `identity` has asserted, or nil), `trust` (what
 * the source is trusted for), `connector` (a table or nil), `timeout`,
 * `max_rcpts`, `verify_tenant` and `sync`. The function answers with a table
 * of `status`, `tenant`, `account`, `lane`, `source`, `flags`, `n_tenants`,
 * `n_unowned`: it either returns it, or returns nothing and calls
 * `done(result)`, before it returns or later. With `ctx.sync` set only an
 * answer that is there when the function returns counts.
 *
 * Two things are decided before a resolver is asked, and without it: the
 * assertions of a request that contradict each other, and an asserted tenant
 * that is not the one of the connector (if it has a tenant), both make the
 * identity ambiguous.
 *
 * With no resolver the core decides alone: the tenant of the connector, else
 * an asserted one, else none (the implicit identity).
 *
 * Every answer is checked (the tenant grammar, the names, a tenant if and
 * only if the status is `resolved`, no account with the statuses `cross`,
 * `ambiguous` and `error`), then the identity is sealed. A Lua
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
 * TRUE if `identity.directory` is there and is not empty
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
 * peer with no RSPAMD_IDENTITY_PEER_SET (a local task) has every bit. For a
 * request that came through a trusted hop these are the bits of the client
 * of the hop, as far as the hop has them itself: a hop passes on no more
 * than it is trusted for.
 */
unsigned int rspamd_identity_peer_trust(const struct rspamd_identity_peer *peer);

/**
 * Whether the source of a request is trusted for `bit`:
 * - a local task: always;
 * - RSPAMD_IDENTITY_TRUST_IDENTITY: only with the bit, in every mode;
 * - no connectors configured (legacy mode): the other bits are open to
 *   everyone;
 * - otherwise only with the bit.
 * This is about the source, see rspamd_identity_peer_honours for the fate of
 * one input. The peer must be bound.
 */
gboolean rspamd_identity_peer_trusts(const struct rspamd_config *cfg,
									 const struct rspamd_identity_peer *peer,
									 enum rspamd_identity_trust bit);

/**
 * The trust gate: whether a request input guarded by `bit` that came in
 * `carrier` is honoured from this peer. An input that is not honoured must
 * be dropped before it reaches the task.
 *
 * - a task with no network client behind it: always;
 * - a header or a query argument that a trusted hop in front has gated
 *   already (the bit is in `vouched`): always. The hop has dropped what its
 *   client may not send, the rest is what it lets through and what its own
 *   configuration adds. A hop vouches only for the bits that it is trusted
 *   for itself;
 * - RSPAMD_IDENTITY_TRUST_IDENTITY: only with the bit, in every mode;
 * - no connectors configured (legacy mode): the other bits are open to
 *   everyone, as they were before connectors existed;
 * - otherwise only with the bit of the connector (the one that a trusted
 *   hop has named, if it did, and then only as far as the hop has the bit
 *   too).
 * The peer must be bound.
 */
gboolean rspamd_identity_peer_honours(const struct rspamd_config *cfg,
									  const struct rspamd_identity_peer *peer,
									  enum rspamd_identity_trust bit,
									  enum rspamd_identity_carrier carrier);

/**
 * Takes the hop header (`Identity-Connector`) of a request. It counts only
 * from a peer whose connector has the `identity` bit: the connector of the
 * request, or another one that a request of this peer can get (the tag that
 * has chosen the connector comes, on a proxied request, from the client of
 * the proxy: it must not lead away from the connector that makes the peer a
 * hop). A connector that the peer can never get does not count: one on a
 * wider network that a connector of a more specific one hides. Neither do
 * the bits of the transport (the password of a controller request): they
 * are given to a client, not to a proxy.
 *
 * When the header counts, the request is judged as one of the named
 * connector: its lane, its options and, for what the hop has not gated, its
 * trust bits. `(unix)` names the implicit connector of a unix socket. A hop
 * with connectors gates every guarded header and query argument, so only
 * the /checkv3 metadata is left; a hop with no connectors
 * (RSPAMD_IDENTITY_HOP_LEGACY) gates the identity assertions only.
 *
 * A hop passes on no more than it is trusted for itself: both what it
 * vouches for and the bits of the connector that it names are cut to the
 * bits of the connector that makes it a hop. A proxy that is to pass on
 * logins, addresses or settings needs these bits here, next to `identity`.
 * What the transport of the hop is trusted for does not pass to the client
 * behind it. A name that is not configured here gives no connector and no
 * bits, and nothing of the request is believed (fail closed).
 * @param name value of the header, NULL if the request has several
 * different ones
 * The peer must be bound.
 */
enum rspamd_identity_hop_result rspamd_identity_peer_apply_hop(
	const struct rspamd_config *cfg,
	struct rspamd_identity_peer *peer,
	const char *name, gsize len);

/**
 * Called by a proxy when it has gated a request of this (bound) peer: the
 * headers and query arguments that are left have passed the gate. With
 * connectors configured that is every guarded input, without them the
 * identity assertions only (and what a hop in front has vouched for).
 */
void rspamd_identity_peer_set_gated(const struct rspamd_config *cfg,
									struct rspamd_identity_peer *peer);

/**
 * What a proxy writes into the hop header for the rspamd behind it, after
 * rspamd_identity_peer_set_gated(): the name of the connector of the peer,
 * RSPAMD_IDENTITY_HOP_UNIX, RSPAMD_IDENTITY_HOP_NONE or, when not every
 * guarded input was gated, RSPAMD_IDENTITY_HOP_LEGACY. A connector that a
 * hop in front has named while it has fewer bits itself is not passed on:
 * RSPAMD_IDENTITY_HOP_NONE is written for it.
 */
const char *rspamd_identity_peer_hop_name(const struct rspamd_identity_peer *peer);

/**
 * Tells what request input a header (or a query argument) name is; the names
 * are compared without case
 */
enum rspamd_identity_input rspamd_identity_classify_input(const char *name, gsize len);

/**
 * The trust bit that guards an input, 0 for RSPAMD_IDENTITY_INPUT_NONE. The
 * hop header is guarded by RSPAMD_IDENTITY_TRUST_IDENTITY, but it is never
 * honoured as an input: see rspamd_identity_peer_apply_hop.
 */
unsigned int rspamd_identity_input_bit(enum rspamd_identity_input input);

/**
 * Rate limit for the log line about dropped inputs: TRUE if one may be
 * written now for this kind of input (the first one, then one in a while per
 * process).
 * @param bit the trust bit that guards the input, or 0 for the hop header of
 * a peer that is no hop
 * @param now seconds
 * @param suppressed output: lines that were held back since the last TRUE
 */
gboolean rspamd_identity_drop_log_allowed(unsigned int bit, double now,
										  unsigned int *suppressed);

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
 *
 * When the identity is sealed here, the static settings id of the scan is
 * bound as well, unless the request has chosen one itself (a `Settings-ID`
 * that its source is trusted for): the `profile` of the connector, else the
 * one that `identity.profiles` has for the lane. It is set as the settings
 * id of the task, the same as a `Settings-ID` request header does, so it
 * gates the symbols from the first one and the settings module collects its
 * `apply` as a profile layer. The profile of a connector that a hop has
 * named is used only when the hop is trusted for `settings`. A settings id
 * is bound to lanes and connectors only: never to a tenant or an account.
 * A task that is resolved outside of this stage gets no profile.
 */
void rspamd_task_resolve_identity(struct rspamd_task *task);

/**
 * The settings id that the CONNECT stage has bound to a task: the `profile`
 * of its connector or the one of its lane. Such a settings id is the choice
 * of the configuration, a `Settings-ID` is the choice of the request, and
 * this is how the two are told apart afterwards: the settings id of a task
 * says nothing about where it came from, and it may be replaced later by
 * the id of a settings rule.
 * @return the name of the bound settings id (in the task pool), or NULL when
 * the stage has bound none: no profile is configured, the request has named
 * a settings id itself, or the task did not pass the stage
 */
const char *rspamd_task_get_identity_profile(struct rspamd_task *task);

/**
 * Gives a task what its session has learned from the accepted socket. Every
 * network entry point calls this before the request is parsed; a task that
 * never gets it is treated as a local one.
 */
void rspamd_task_set_identity_peer(struct rspamd_task *task,
								   const struct rspamd_identity_peer *peer);

/**
 * The same for a request that the proxy of this process scans itself: the
 * proxy has chosen the connector and gated the headers
 * (rspamd_identity_peer_set_gated), so the peer is taken as it is and the
 * request parser neither chooses again nor looks for a hop header.
 */
void rspamd_task_set_identity_gated_peer(struct rspamd_task *task,
										 const struct rspamd_identity_peer *peer);

/**
 * Makes a task the request of a made-up network client, for whoever asks
 * "who would this scan be for" (the `/identity/resolve` command of the
 * controller, `rspamadm identity resolve`). The task is then judged by the
 * trust gate and resolved exactly as a request of that client is: what the
 * caller is trusted for itself (the enable password, being a local task)
 * plays no part.
 *
 * - no name (NULL or empty): a client that no connector lists. It is
 *   trusted for nothing when connectors are configured, and for the legacy
 *   inputs when none is (they are open to everyone then); an identity
 *   assertion of it is never honoured;
 * - a name of a configured connector: a client of that connector, with its
 *   lane, its options and its trust bits. `mta_tags` and `mta_names` are not
 *   asked: the caller has chosen the connector;
 * - RSPAMD_IDENTITY_HOP_UNIX: a unix socket client that no configured
 *   connector has taken.
 *
 * Must be called before the request is parsed and before the identity is
 * resolved. A resolver is told that an explanation is wanted (`ctx.explain`).
 * @return FALSE if the name is of no connector, or the identity of the task
 * is resolved already; the task is not changed then
 */
gboolean rspamd_task_simulate_identity_peer(struct rspamd_task *task,
											const char *connector, gsize len);

/**
 * The `identity` block of a scan reply: an object of `lane`, `status`,
 * `source` and, when they are set, `tenant` and `account`.
 *
 * It is given only to a client whose connector is configured with the
 * `identity` trust bit: whoever may tell rspamd who a scan is for may hear
 * what rspamd has made of it. The connector is the one that was matched from
 * the accepted socket (for a request that came through a trusted proxy: the
 * one that the proxy has matched for its client and named, as far as the
 * proxy has the bit itself). Nothing that a request carries takes part.
 * Every other client gets nothing: no connector, a connector without the
 * bit, the implicit connector of a unix socket (list `unix` in the `clients`
 * of a connector for that), the password of a controller request, a task
 * with no network client, a made-up client. So the reply of an installation
 * with no connectors never changes.
 * @return a new object that the caller owns, or NULL when the client is not
 * told or the identity of the task was never resolved
 */
ucl_object_t *rspamd_task_identity_reply(struct rspamd_task *task);

/**
 * rspamd_identity_peer_honours() for a task. Binds the connector.
 */
gboolean rspamd_task_identity_honours(struct rspamd_task *task,
									  enum rspamd_identity_trust bit,
									  enum rspamd_identity_carrier carrier);

/**
 * Records an identity assertion (`Identity-Tenant`, `Identity-Account`,
 * `Identity-Lane`, or the same key of the /checkv3 metadata) that has passed
 * the gate. Must be called before the identity is resolved. An empty value
 * asserts nothing. A value that is not valid, and a second value that
 * differs from the first one, make the identity of the task ambiguous.
 * @param input RSPAMD_IDENTITY_INPUT_TENANT, _ACCOUNT or _LANE
 * @return NULL, or why the assertion has made the identity ambiguous
 */
const char *rspamd_task_assert_identity(struct rspamd_task *task,
										enum rspamd_identity_input input,
										const char *value, gsize len);

/**
 * Records that the request carries an identity assertion that cannot be read
 * (the /checkv3 metadata `identity` is not an object, a field of it is not a
 * string): the identity of the task becomes ambiguous.
 * @param why a static string for the log
 */
void rspamd_task_assert_identity_failed(struct rspamd_task *task, const char *why);

/**
 * Records a client certificate subject (`TLS-Cert-Subject`) that has passed
 * the gate: a credential, as a login is
 */
void rspamd_task_set_cert_subject(struct rspamd_task *task,
								  const char *subject, gsize len);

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
