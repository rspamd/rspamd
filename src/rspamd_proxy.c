/*
 * Copyright 2025 Vsevolod Stakhov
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
#include "libutil/util.h"
#include "libserver/maps/map.h"
#include "libutil/upstream.h"
#include "libserver/http/http_connection.h"
#include "libserver/http/http_private.h"
#include "libserver/protocol.h"
#include "libserver/protocol_internal.h"
#include "libserver/cfg_file.h"
#include "libserver/url.h"
#include "libserver/dns.h"
#include "libmime/message.h"
#include "rspamd.h"
#include "libserver/worker_util.h"
#include "libserver/ssl_util.h"
#include "worker_private.h"
#include "lua/lua_common.h"
#include "keypairs_cache.h"
#include "libstat/stat_api.h"
#include "ottery.h"
#include "unix-std.h"
#include "libserver/milter.h"
#include "libserver/milter_internal.h"
#include "libmime/lang_detection.h"
#include "libmime/content_type.h"
#include "libserver/multipart_form.h"
#include "utlist.h"

#include <math.h>
#include <string.h>

#ifdef HAVE_NETINET_TCP_H
#include <netinet/tcp.h> /* for TCP_NODELAY */
#endif

#include "libutil/compression.h"

/* Rotate keys each minute by default */
#define DEFAULT_ROTATION_TIME 60.0
#define DEFAULT_RETRIES 5

#define msg_err_session(...) rspamd_default_log_function(G_LOG_LEVEL_CRITICAL,                               \
														 session->pool->tag.tagname, session->pool->tag.uid, \
														 RSPAMD_LOG_FUNC,                                    \
														 __VA_ARGS__)
#define msg_warn_session(...) rspamd_default_log_function(G_LOG_LEVEL_WARNING,                                \
														  session->pool->tag.tagname, session->pool->tag.uid, \
														  RSPAMD_LOG_FUNC,                                    \
														  __VA_ARGS__)
#define msg_info_session(...) rspamd_default_log_function(G_LOG_LEVEL_INFO,                                   \
														  session->pool->tag.tagname, session->pool->tag.uid, \
														  RSPAMD_LOG_FUNC,                                    \
														  __VA_ARGS__)

#define msg_debug_session(...) rspamd_conditional_debug_fast(NULL, session->client_addr,                           \
															 rspamd_proxy_log_id, "proxy", session->pool->tag.uid, \
															 RSPAMD_LOG_FUNC,                                      \
															 __VA_ARGS__)

INIT_LOG_MODULE(proxy)

gpointer init_rspamd_proxy(struct rspamd_config *cfg);
void start_rspamd_proxy(struct rspamd_worker *worker);

worker_t rspamd_proxy_worker = {
	"rspamd_proxy",     /* Name */
	init_rspamd_proxy,  /* Init function */
	start_rspamd_proxy, /* Start function */
	RSPAMD_WORKER_HAS_SOCKET | RSPAMD_WORKER_KILLABLE | RSPAMD_WORKER_SCANNER,
	RSPAMD_WORKER_SOCKET_TCP, /* TCP socket */
	RSPAMD_WORKER_VER};

enum rspamd_proxy_log_tag_type {
	RSPAMD_PROXY_LOG_TAG_SESSION = 0, /* Use session mempool tag (default) */
	RSPAMD_PROXY_LOG_TAG_QUEUE_ID,    /* Use Queue-ID from client message */
	RSPAMD_PROXY_LOG_TAG_NONE,        /* Skip log tag passing */
};

struct rspamd_http_upstream {
	char *name;
	char *settings_id;
	struct upstream_list *u;
	struct rspamd_cryptobox_pubkey *key;
	double timeout;
	int parser_from_ref;
	int parser_to_ref;
	gboolean local;
	gboolean self_scan;
	gboolean compress;
	gboolean ssl;
	gboolean keepalive; /* Whether to use keepalive for this upstream */
	enum rspamd_proxy_log_tag_type log_tag_type;
	ucl_object_t *extra_headers;
};

struct rspamd_http_mirror {
	char *name;
	char *settings_id;
	struct upstream_list *u;
	struct rspamd_cryptobox_pubkey *key;
	double prob;
	double timeout;
	int parser_from_ref;
	int parser_to_ref;
	gboolean local;
	gboolean compress;
	gboolean ssl;
	gboolean keepalive;     /* Whether to use keepalive for this mirror */
	gboolean follow_master; /* Tie mirror lifetime to master upstream */
	enum rspamd_proxy_log_tag_type log_tag_type;
	ucl_object_t *extra_headers;
};

static const uint64_t rspamd_rspamd_proxy_magic = 0xcdeb4fd1fc351980ULL;

struct rspamd_proxy_ctx {
	uint64_t magic;
	/* Events base */
	struct ev_loop *event_loop;
	/* DNS resolver */
	struct rspamd_dns_resolver *resolver;
	/* Config */
	struct rspamd_config *cfg;
	/* END OF COMMON PART */
	double timeout;
	/* Encryption key for clients */
	struct rspamd_cryptobox_keypair *key;
	/* HTTP context */
	struct rspamd_http_context *http_ctx;
	/* Upstreams to use */
	GHashTable *upstreams;
	/* Mirrors to send traffic to */
	GPtrArray *mirrors;
	/* Default upstream */
	struct rspamd_http_upstream *default_upstream;
	lua_State *lua_state;
	/* Array of callback functions called on end of scan to compare results */
	GArray *cmp_refs;
	/* Maximum count for retries */
	unsigned int max_retries;
	/* Maximum number of simultaneous connections, 0 means unlimited */
	unsigned int max_connections;
	/* Maximum number of simultaneous connections per source IP, 0 - unlimited */
	unsigned int max_connections_per_source;
	/* Pending connections per source address, created on demand */
	GHashTable *conns_per_source;
	gboolean encrypted_only;
	/* Whether privileged File/Path/Shm message sources are honoured over TCP */
	gboolean allow_file_and_shm_inputs;
	/* If we have self_scanning backends, we need to work as a normal worker */
	gboolean has_self_scan;
	/* It is not HTTP but milter proxy */
	gboolean milter;
	/* Discard messages instead of rejecting them */
	gboolean discard_on_reject;
	/* Quarantine messages instead of rejecting them */
	gboolean quarantine_on_reject;
	/* Milter spam header */
	char *spam_header;
	/* CA name that can be used for client certificates */
	char *client_ca_name;
	/* Extra milter macros passed as request headers (`milter_macros`):
	 * array of struct rspamd_milter_macro_header or NULL */
	GPtrArray *milter_macros;
	/* Milter messages */
	char *reject_message;
	char *quarantine_message;
	char *tempfail_message;
	/* Sessions cache */
	void *sessions_cache;
	struct rspamd_milter_context milter_ctx;
	/* Language detector */
	struct rspamd_lang_detector *lang_det;
	double task_timeout;
	/* Default log tag type for worker */
	enum rspamd_proxy_log_tag_type log_tag_type;
	struct rspamd_main *srv;
	/* SSL cert */
	char *ssl_cert;
	/* SSL private key */
	char *ssl_key;
	/* Server SSL context */
	gpointer server_ssl_ctx;
};

enum rspamd_backend_flags {
	RSPAMD_BACKEND_REPLIED = 1 << 0,
	RSPAMD_BACKEND_CLOSED = 1 << 1,
	RSPAMD_BACKEND_PARSED = 1 << 2,
	RSPAMD_BACKEND_FOLLOW_MASTER = 1 << 3,
};

struct rspamd_proxy_session;

struct rspamd_proxy_backend_connection {
	const char *name;
	struct rspamd_cryptobox_keypair *local_key;
	struct rspamd_cryptobox_pubkey *remote_key;
	struct upstream *up;
	struct rspamd_http_connection *backend_conn;
	ucl_object_t *results;
	const char *err;
	struct rspamd_proxy_session *s;
	int backend_sock;
	ev_tstamp timeout;
	enum rspamd_backend_flags flags;
	int parser_from_ref;
	int parser_to_ref;
	struct rspamd_task *task;
	gsize reserved_tokens; /* Tokens reserved for this request (token bucket) */
	const char *body_data; /* Extracted body from multipart response */
	gsize body_len;
};

enum rspamd_proxy_legacy_support {
	LEGACY_SUPPORT_NO = 0,
	LEGACY_SUPPORT_RSPAMC,
	LEGACY_SUPPORT_SPAMC
};

enum rspamd_proxy_session_flags {
	RSPAMD_PROXY_SESSION_FLAG_USE_KEEPALIVE = 1 << 0,
	RSPAMD_PROXY_SESSION_FLAG_CLIENT_SUPPORTS_COMPRESSION = 1 << 1,
};

struct rspamd_proxy_session {
	struct rspamd_worker *worker;
	rspamd_mempool_t *pool;
	struct rspamd_proxy_ctx *ctx;
	rspamd_inet_addr_t *client_addr;
	struct rspamd_http_connection *client_conn;
	/* Borrowed from the milter library; only valid until its close callback. */
	struct rspamd_milter_session *client_milter_conn;
	struct rspamd_http_upstream *backend;
	gpointer map;
	char *fname;
	gpointer shmem_ref;
	struct rspamd_proxy_backend_connection *master_conn;
	struct rspamd_http_message *client_message;
	GPtrArray *mirror_conns;
	gsize map_len;
	int client_sock;
	enum rspamd_proxy_legacy_support legacy_support;
	int retries;
	ref_entry_t ref;
	enum rspamd_proxy_session_flags flags;
	/*
	 * Both are derived from the accepted transport at accept time and never
	 * from anything that the client sends
	 */
	gboolean allow_file_shm;
	gboolean local_client;
	gboolean conn_counted;
	/*
	 * The identity connectors that list the peer of the accepted socket. In
	 * milter mode that peer is the MTA: the address it reports in the milter
	 * CONNECT command (client_milter_conn->addr, which becomes
	 * task->client_addr) is client data and must never be matched.
	 */
	struct rspamd_identity_peer identity_peer;
	/* Key in ctx->conns_per_source, owned by the session, NULL if not counted */
	char *source_key;

	/* ESMTP arguments from milter session */
	GHashTable *mail_esmtp_args;
	GPtrArray *rcpt_esmtp_args;
};

static gboolean proxy_send_master_message(struct rspamd_proxy_session *session);
static void proxy_close_follow_master_mirrors(struct rspamd_proxy_session *session);
static void proxy_strip_query_args(struct rspamd_http_message *msg,
								   const char **names, unsigned int nnames);
typedef gboolean (*proxy_query_key_pred_t)(const char *key, gsize len,
										   gpointer ud);
static void proxy_strip_query_args_pred(struct rspamd_http_message *msg,
										proxy_query_key_pred_t pred,
										gpointer ud);

/*
 * @param ip_trusted what proxy_gate_request() has returned for this copy of
 * the request: the address that the client reports for the SMTP client is
 * passed on only from a source that is trusted for `ip`
 */
static void
proxy_add_client_ip_header(struct rspamd_http_message *msg,
						   struct rspamd_proxy_session *session,
						   gboolean ip_trusted)
{
	const rspamd_ftok_t *existing_ip_hdr = NULL;

	/* Check if the client message already has an IP header (from another proxy in the chain) */
	if (session->client_message && ip_trusted) {
		existing_ip_hdr = rspamd_http_message_find_header(session->client_message, IP_ADDR_HEADER);
	}

	/* Add/overwrite IP header with the actual client IP */
	rspamd_http_message_remove_header(msg, IP_ADDR_HEADER);

	if (session->client_milter_conn && session->client_milter_conn->addr) {
		if (!ip_trusted) {
			/*
			 * The address of the milter CONNECT command is what the peer
			 * says, and the socket peer is an MTA, not an SMTP client: there
			 * is no address to pass on
			 */
			return;
		}

		/* For milter connections, use the address from the CONNECT command */
		if (rspamd_inet_address_get_af(session->client_milter_conn->addr) != AF_UNIX) {
			rspamd_http_message_add_header(msg, IP_ADDR_HEADER,
										   rspamd_inet_address_to_string_pretty(session->client_milter_conn->addr));
		}
		else {
			rspamd_http_message_add_header(msg, IP_ADDR_HEADER,
										   rspamd_inet_address_to_string(session->client_milter_conn->addr));
		}
	}
	else if (existing_ip_hdr) {
		/* Preserve IP header from upstream proxy in the chain */
		rspamd_http_message_add_header_len(msg, IP_ADDR_HEADER,
										   existing_ip_hdr->begin, existing_ip_hdr->len);
	}
	else if (session->client_addr) {
		/* For direct HTTP connections, use the client address */
		if (rspamd_inet_address_get_af(session->client_addr) != AF_UNIX) {
			rspamd_http_message_add_header(msg, IP_ADDR_HEADER,
										   rspamd_inet_address_to_string_pretty(session->client_addr));
		}
		else {
			rspamd_http_message_add_header(msg, IP_ADDR_HEADER,
										   rspamd_inet_address_to_string(session->client_addr));
		}
	}
}

/* Whether the configuration of an upstream or a mirror sets the Settings-ID */
static gboolean
proxy_upstream_sets_settings_id(const char *settings_id,
								const ucl_object_t *extra_headers)
{
	ucl_object_iter_t it = NULL;
	const ucl_object_t *cur;
	const char *key;

	if (settings_id != NULL) {
		return TRUE;
	}

	if (extra_headers == NULL) {
		return FALSE;
	}

	while ((cur = ucl_object_iterate(extra_headers, &it, true)) != NULL) {
		key = ucl_object_key(cur);

		if (key != NULL && ucl_object_tostring(cur) != NULL &&
			g_ascii_strcasecmp(key, SETTINGS_ID_HEADER) == 0) {
			return TRUE;
		}
	}

	return FALSE;
}

/*
 * Applies the request changes configured for an upstream or a mirror: its
 * settings id and its extra headers replace whatever the client sent under
 * the same names, as a header or as a query argument (a worker turns query
 * arguments into headers that come after these, and on v2 the last value of
 * a header such as Settings-ID counts). The master, mirror and self-scan
 * paths all go through here, so a request scanned by the proxy itself is
 * changed exactly as a forwarded one
 */
static void
proxy_add_upstream_headers(struct rspamd_http_message *msg,
						   const char *settings_id,
						   const ucl_object_t *extra_headers)
{
	gboolean sets_settings_id = proxy_upstream_sets_settings_id(settings_id,
																extra_headers);
	/* The names that this proxy sets, to drop from the query string */
	GPtrArray *names = g_ptr_array_new();

	if (sets_settings_id) {
		g_ptr_array_add(names, (gpointer) SETTINGS_ID_OVERRIDE_HEADER);
	}

	/*
	 * Settings-ID-Override marks the Settings-ID it comes with as one that
	 * wins over the /checkv3 metadata. When this proxy replaces the
	 * Settings-ID, a mark that came with the old one goes as well. When it
	 * passes the Settings-ID on, the mark stays with it: both the header and
	 * the metadata come from the client, or from a proxy before this one in
	 * a chain, which has already chosen between them
	 */
	if (sets_settings_id) {
		rspamd_http_message_remove_header(msg, SETTINGS_ID_OVERRIDE_HEADER);
	}

	if (settings_id != NULL) {
		rspamd_http_message_remove_header(msg, SETTINGS_ID_HEADER);
		rspamd_http_message_add_header(msg, SETTINGS_ID_HEADER, settings_id);
		g_ptr_array_add(names, (gpointer) SETTINGS_ID_HEADER);
	}

	if (extra_headers != NULL) {
		ucl_object_iter_t it = NULL;
		const ucl_object_t *cur;
		const char *key, *value;

		while ((cur = ucl_object_iterate(extra_headers, &it, true)) != NULL) {
			key = ucl_object_key(cur);
			value = ucl_object_tostring(cur);

			if (key != NULL && value != NULL) {
				rspamd_http_message_remove_header(msg, key);
				rspamd_http_message_add_header(msg, key, value);
				g_ptr_array_add(names, (gpointer) key);
			}
		}
	}

	if (names->len > 0) {
		proxy_strip_query_args(msg, (const char **) names->pdata, names->len);
	}

	g_ptr_array_free(names, TRUE);

	/*
	 * A /checkv3 client passes its settings id in the metadata, which the
	 * proxy does not rewrite, so the worker is told that this one wins
	 */
	if (sets_settings_id &&
		rspamd_http_message_find_header(msg, SETTINGS_ID_OVERRIDE_HEADER) == NULL) {
		rspamd_http_message_add_header(msg, SETTINGS_ID_OVERRIDE_HEADER, "yes");
	}
}

/* The value of a string entry of `extra_headers`, names compared without case */
static const char *
proxy_extra_header_value(const ucl_object_t *extra_headers, const char *name)
{
	ucl_object_iter_t it = NULL;
	const ucl_object_t *cur;
	const char *key, *res = NULL;

	if (extra_headers == NULL) {
		return NULL;
	}

	while ((cur = ucl_object_iterate(extra_headers, &it, true)) != NULL) {
		key = ucl_object_key(cur);

		if (key != NULL && ucl_object_tostring(cur) != NULL &&
			g_ascii_strcasecmp(key, name) == 0) {
			/* As they are applied: the last one stays */
			res = ucl_object_tostring(cur);
		}
	}

	return res;
}

/*
 * The value that a worker ends up with for a header that a request can give
 * several times and as a query argument as well: query arguments become
 * headers after the real ones, and the last value counts
 */
static gboolean
proxy_request_last_value(struct rspamd_http_message *msg, GHashTable *query_args,
						 const char *name, rspamd_ftok_t *out)
{
	rspamd_ftok_t srch, *found;
	khiter_t k;

	srch.begin = name;
	srch.len = strlen(name);

	if (query_args != NULL &&
		(found = g_hash_table_lookup(query_args, &srch)) != NULL) {
		*out = *found;

		return TRUE;
	}

	k = kh_get(rspamd_http_headers_hash, msg->headers, &srch);

	if (k != kh_end(msg->headers)) {
		/* The head of a utlist list points back to its tail */
		*out = kh_value(msg->headers, k)->prev->value;

		return TRUE;
	}

	return FALSE;
}

struct proxy_gate_cbdata {
	struct rspamd_proxy_session *session;
	const struct rspamd_identity_peer *peer;
};

static void
proxy_gate_log_dropped(struct rspamd_proxy_session *session,
					   const struct rspamd_identity_peer *peer,
					   unsigned int bit, const char *what,
					   const char *name, gsize name_len)
{
	const char *bit_name = rspamd_identity_trust_to_string((enum rspamd_identity_trust) bit);
	const char *conn = rspamd_identity_connector_name(peer->connector);
	const char *who = "the source";
	unsigned int held = 0;

	if ((peer->flags & RSPAMD_IDENTITY_PEER_HOP) && !(peer->hop_trust & bit)) {
		/* Not the client: the connector of the proxy lacks the bit here */
		who = "the proxy in front";
	}

	msg_debug_session("drop %s %*s: %s is not trusted for %s",
					  what, (int) name_len, name, who, bit_name ? bit_name : "?");

	if (rspamd_identity_drop_log_allowed(bit, rspamd_get_calendar_ticks(), &held)) {
		msg_info_session("dropped %s %*s from %s (connector %s): %s is "
						 "not trusted for `%s'; %ud more inputs of this kind "
						 "were dropped since the last such message",
						 what, (int) name_len, name,
						 rspamd_inet_address_to_string_pretty(session->client_addr),
						 conn ? conn : "none", who, bit_name ? bit_name : "?", held);
	}
}

/* TRUE if a header or a query argument of this name must not be passed on */
static gboolean
proxy_gate_drops(struct proxy_gate_cbdata *cbd, const char *what,
				 const char *name, gsize len)
{
	enum rspamd_identity_input input = rspamd_identity_classify_input(name, len);
	unsigned int bit;

	if (input == RSPAMD_IDENTITY_INPUT_NONE) {
		return FALSE;
	}

	if (input == RSPAMD_IDENTITY_INPUT_CONNECTOR) {
		/* Hop by hop: the one that goes on is written by this proxy */
		return TRUE;
	}

	bit = rspamd_identity_input_bit(input);

	if (rspamd_identity_peer_honours(cbd->session->ctx->cfg, cbd->peer,
									 (enum rspamd_identity_trust) bit,
									 RSPAMD_IDENTITY_CARRIER_HEADER)) {
		return FALSE;
	}

	proxy_gate_log_dropped(cbd->session, cbd->peer, bit, what, name, len);

	return TRUE;
}

static gboolean
proxy_gate_query_key(const char *key, gsize len, gpointer ud)
{
	return proxy_gate_drops((struct proxy_gate_cbdata *) ud, "query argument",
							key, len);
}

/*
 * The trust gate of the proxy (see scan_identity.h), run on every copy of a
 * request before it goes to an upstream, to a mirror or into a scan of our
 * own, and before the upstream configuration changes it:
 *
 * - the connector of the client is chosen among the ones that list the
 *   socket peer. MTA-Tag and MTA-Name are the ones that the request will go
 *   on with: the upstream's `extra_headers` first, then the request's own;
 * - an `Identity-Connector` header of a proxy in front is taken, if the
 *   client is one (see rspamd_identity_peer_apply_hop);
 * - every guarded header and query argument that the client is not trusted
 *   for is removed: `Identity-*` in every mode, the login, the IP,
 *   Deliver-To and what chooses settings (Settings-ID, Settings-ID-Override,
 *   Settings, Maxscore, Softscore) when connectors are configured. What a
 *   trusted proxy in front has gated already is passed on as it is.
 *
 * What the upstream configuration adds afterwards is the operator's own and
 * is not judged. The /checkv3 metadata is in the body, which the proxy does
 * not rewrite: whoever scans the request gates it, by the connector that is
 * chosen here.
 * @param peer output: the bound peer of this copy, to hand to the task
 * (self-scan) or to name in the hop header (forwarding)
 * @return whether the client is trusted for `ip`, for
 * proxy_add_client_ip_header()
 */
static gboolean
proxy_gate_request(struct rspamd_proxy_session *session,
				   struct rspamd_http_message *msg,
				   const ucl_object_t *extra_headers,
				   struct rspamd_identity_peer *peer)
{
	struct rspamd_config *cfg = session->ctx->cfg;
	struct proxy_gate_cbdata cbd = {.session = session, .peer = peer};
	GHashTable *query_args = NULL;
	struct http_parser_url u;
	rspamd_ftok_t tag = {0, NULL}, mta_name = {0, NULL}, stamp = {0, NULL};
	const char *forced;
	gboolean has_stamp = FALSE, stamp_conflict = FALSE, ip_trusted;
	unsigned int held = 0;
	struct rspamd_http_header *header, *h;
	GPtrArray *dropped = NULL;
	rspamd_ftok_t srch;
	khiter_t k;

	*peer = session->identity_peer;
	peer->connector = NULL;
	peer->vouched = 0;
	peer->hop_trust = 0;
	peer->flags &= ~(RSPAMD_IDENTITY_PEER_BOUND | RSPAMD_IDENTITY_PEER_HOP |
					 RSPAMD_IDENTITY_PEER_HOP_UNKNOWN | RSPAMD_IDENTITY_PEER_GATED);

	if (msg->url != NULL && msg->url->len > 0 &&
		http_parser_parse_url(RSPAMD_FSTRING_DATA(msg->url),
							  RSPAMD_FSTRING_LEN(msg->url), 0, &u) == 0 &&
		(u.field_set & (1 << UF_QUERY))) {
		query_args = rspamd_http_message_parse_query(msg);
	}

	if ((forced = proxy_extra_header_value(extra_headers, MTA_TAG_HEADER)) != NULL) {
		tag.begin = forced;
		tag.len = strlen(forced);
	}
	else {
		proxy_request_last_value(msg, query_args, MTA_TAG_HEADER, &tag);
	}

	if ((forced = proxy_extra_header_value(extra_headers, MTA_NAME_HEADER)) != NULL) {
		mta_name.begin = forced;
		mta_name.len = strlen(forced);
	}
	else {
		proxy_request_last_value(msg, query_args, MTA_NAME_HEADER, &mta_name);
	}

	rspamd_identity_peer_bind(peer, tag.begin, tag.len, mta_name.begin, mta_name.len);

	/* The hop header of a proxy in front, in whatever form it comes */
	RSPAMD_FTOK_ASSIGN(&srch, RSPAMD_IDENTITY_CONNECTOR_HEADER);
	k = kh_get(rspamd_http_headers_hash, msg->headers, &srch);

	if (k != kh_end(msg->headers)) {
		DL_FOREACH(kh_value(msg->headers, k), h)
		{
			if (!has_stamp) {
				stamp = h->value;
				has_stamp = TRUE;
			}
			else if (rspamd_ftok_cmp(&stamp, &h->value) != 0) {
				stamp_conflict = TRUE;
			}
		}
	}

	if (query_args != NULL) {
		rspamd_ftok_t *found = g_hash_table_lookup(query_args, &srch);

		if (found != NULL) {
			if (!has_stamp) {
				stamp = *found;
				has_stamp = TRUE;
			}
			else if (rspamd_ftok_cmp(&stamp, found) != 0) {
				stamp_conflict = TRUE;
			}
		}
	}

	if (has_stamp) {
		switch (rspamd_identity_peer_apply_hop(cfg, peer,
											   stamp_conflict ? NULL : stamp.begin,
											   stamp_conflict ? 0 : stamp.len)) {
		case RSPAMD_IDENTITY_HOP_IGNORED:
			msg_debug_session("ignore the hop header %T: the client is not "
							  "trusted for identity",
							  &stamp);
			break;
		case RSPAMD_IDENTITY_HOP_UNKNOWN:
			msg_debug_session("the proxy in front names the connector %T, "
							  "which is not configured here",
							  &stamp);

			/* A difference between two configurations: every request has it */
			if (rspamd_identity_drop_log_allowed(0, rspamd_get_calendar_ticks(),
												 &held)) {
				msg_warn_session("the proxy in front names the connector %T, "
								 "which is not configured here: its client gets "
								 "no connector and no trust; %ud more such "
								 "headers were seen since the last such message",
								 &stamp, held);
			}
			break;
		case RSPAMD_IDENTITY_HOP_CONFLICT:
			msg_warn_session("the request has several different %s headers: "
							 "nothing of it is trusted",
							 RSPAMD_IDENTITY_CONNECTOR_HEADER);
			break;
		default:
			break;
		}
	}

	/* The names are copied: removing a header frees it */
	kh_foreach_value(msg->headers, header, {
		if (proxy_gate_drops(&cbd, "request header",
							 header->name.begin, header->name.len)) {
			if (dropped == NULL) {
				dropped = g_ptr_array_new_with_free_func(g_free);
			}

			g_ptr_array_add(dropped, g_strndup(header->name.begin,
											   header->name.len));
		}
	});

	if (dropped != NULL) {
		for (unsigned int i = 0; i < dropped->len; i++) {
			rspamd_http_message_remove_header(msg, g_ptr_array_index(dropped, i));
		}

		g_ptr_array_free(dropped, TRUE);
	}

	if (query_args != NULL) {
		g_hash_table_unref(query_args);
		proxy_strip_query_args_pred(msg, proxy_gate_query_key, &cbd);
	}

	ip_trusted = rspamd_identity_peer_honours(cfg, peer, RSPAMD_IDENTITY_TRUST_IP,
											  RSPAMD_IDENTITY_CARRIER_HEADER);

	/* What is left has passed this gate */
	rspamd_identity_peer_set_gated(cfg, peer);

	return ip_trusted;
}

/*
 * Tells the rspamd behind this proxy what connector the client of the
 * request has here. Always written last: no client and no `extra_headers`
 * entry can stand in for it.
 */
static void
proxy_add_hop_header(struct rspamd_http_message *msg,
					 const struct rspamd_identity_peer *peer)
{
	rspamd_http_message_remove_header(msg, RSPAMD_IDENTITY_CONNECTOR_HEADER);
	rspamd_http_message_add_header(msg, RSPAMD_IDENTITY_CONNECTOR_HEADER,
								   rspamd_identity_peer_hop_name(peer));
}

static GQuark
rspamd_proxy_quark(void)
{
	return g_quark_from_static_string("rspamd-proxy");
}

static enum rspamd_proxy_log_tag_type
rspamd_proxy_parse_log_tag_type(const char *str)
{
	if (str == NULL) {
		return RSPAMD_PROXY_LOG_TAG_SESSION;
	}

	if (g_ascii_strcasecmp(str, "session") == 0 ||
		g_ascii_strcasecmp(str, "session_tag") == 0) {
		return RSPAMD_PROXY_LOG_TAG_SESSION;
	}
	else if (g_ascii_strcasecmp(str, "queue_id") == 0 ||
			 g_ascii_strcasecmp(str, "queue-id") == 0) {
		return RSPAMD_PROXY_LOG_TAG_QUEUE_ID;
	}
	else if (g_ascii_strcasecmp(str, "none") == 0 ||
			 g_ascii_strcasecmp(str, "skip") == 0) {
		return RSPAMD_PROXY_LOG_TAG_NONE;
	}

	/* Default to session tag for unknown values */
	return RSPAMD_PROXY_LOG_TAG_SESSION;
}

static void
rspamd_proxy_add_log_tag_header(struct rspamd_http_message *msg,
								struct rspamd_proxy_session *session,
								enum rspamd_proxy_log_tag_type log_tag_type)
{
	const rspamd_ftok_t *queue_id_hdr;

	switch (log_tag_type) {
	case RSPAMD_PROXY_LOG_TAG_SESSION:
		/* Use session mempool tag (current behavior) */
		rspamd_http_message_add_header_len(msg, LOG_TAG_HEADER, session->pool->tag.uid,
										   strnlen(session->pool->tag.uid, sizeof(session->pool->tag.uid)));
		break;

	case RSPAMD_PROXY_LOG_TAG_QUEUE_ID:
		/* Try to extract Queue-ID from client message */
		if (session->client_message) {
			queue_id_hdr = rspamd_http_message_find_header(session->client_message, QUEUE_ID_HEADER);
			if (queue_id_hdr) {
				rspamd_http_message_add_header_len(msg, LOG_TAG_HEADER,
												   queue_id_hdr->begin, queue_id_hdr->len);
			}
			/* If no Queue-ID found, fall back to session tag */
			else {
				rspamd_http_message_add_header_len(msg, LOG_TAG_HEADER, session->pool->tag.uid,
												   strnlen(session->pool->tag.uid, sizeof(session->pool->tag.uid)));
			}
		}
		else {
			/* No client message, fall back to session tag */
			rspamd_http_message_add_header_len(msg, LOG_TAG_HEADER, session->pool->tag.uid,
											   strnlen(session->pool->tag.uid, sizeof(session->pool->tag.uid)));
		}
		break;

	case RSPAMD_PROXY_LOG_TAG_NONE:
		/* Skip adding log tag header */
		break;

	default:
		/* Fall back to session tag for unknown types */
		rspamd_http_message_add_header_len(msg, LOG_TAG_HEADER, session->pool->tag.uid,
										   strnlen(session->pool->tag.uid, sizeof(session->pool->tag.uid)));
		break;
	}
}

static gboolean
rspamd_proxy_parse_lua_parser(lua_State *L, const ucl_object_t *obj,
							  int *ref_from, int *ref_to, GError **err)
{
	const char *lua_script;
	gsize slen;
	int err_idx, ref_idx, old_top;
	gboolean has_ref = FALSE;

	g_assert(obj != NULL);
	g_assert(ref_from != NULL);
	g_assert(ref_to != NULL);

	*ref_from = -1;
	*ref_to = -1;

	lua_script = ucl_object_tolstring(obj, &slen);
	old_top = lua_gettop(L);
	lua_pushcfunction(L, &rspamd_lua_traceback);
	err_idx = lua_gettop(L);

	/* Load data */
	if (luaL_loadbuffer(L, lua_script, slen, "proxy parser") != 0) {
		g_set_error(err,
					rspamd_proxy_quark(),
					EINVAL,
					"cannot load lua parser script: %s",
					lua_tostring(L, -1));
		lua_settop(L, old_top); /* Error function */

		return FALSE;
	}

	/* Now do it */
	if (lua_pcall(L, 0, 1, err_idx) != 0) {
		g_set_error(err,
					rspamd_proxy_quark(),
					EINVAL,
					"cannot init lua parser script: %s",
					lua_tostring(L, -1));
		lua_settop(L, old_top);

		return FALSE;
	}

	if (lua_istable(L, -1)) {
		/*
		 * We have a table, so we check for two keys:
		 * 'from' -> function
		 * 'to' -> function
		 *
		 * From converts parent request to a client one
		 * To converts client request to a parent one
		 */
		int tbl_idx = lua_gettop(L);

		lua_getfield(L, tbl_idx, "from");

		if (lua_isfunction(L, -1)) {
			ref_idx = luaL_ref(L, LUA_REGISTRYINDEX);
			*ref_from = ref_idx;
			has_ref = TRUE;
		}
		else {
			lua_pop(L, 1);
		}

		lua_getfield(L, tbl_idx, "to");

		if (lua_isfunction(L, -1)) {
			ref_idx = luaL_ref(L, LUA_REGISTRYINDEX);
			*ref_to = ref_idx;
			has_ref = TRUE;
		}
		else {
			lua_pop(L, 1);
		}

		lua_settop(L, old_top);
	}
	else if (!lua_isfunction(L, -1)) {
		g_set_error(err,
					rspamd_proxy_quark(),
					EINVAL,
					"cannot init lua parser script: "
					"must return function");
		lua_settop(L, old_top);

		return FALSE;
	}
	else {
		/* Just parser from protocol */
		ref_idx = luaL_ref(L, LUA_REGISTRYINDEX);
		*ref_from = ref_idx;
		lua_settop(L, old_top);
		has_ref = TRUE;
	}

	return has_ref;
}

static gboolean
rspamd_proxy_parse_upstream(rspamd_mempool_t *pool,
							const ucl_object_t *obj,
							gpointer ud,
							struct rspamd_rcl_section *section,
							GError **err)
{
	const ucl_object_t *elt;
	struct rspamd_http_upstream *up = NULL;
	struct rspamd_proxy_ctx *ctx;
	struct rspamd_rcl_struct_parser *pd = ud;
	lua_State *L;

	ctx = pd->user_struct;
	L = ctx->lua_state;

	if (ucl_object_type(obj) != UCL_OBJECT) {
		if (ucl_object_type(obj) != UCL_NULL) {
			msg_info_pool_check("upstream %s is disabled by setting it to NULL",
								ucl_object_key(obj));
			return TRUE;
		}

		g_set_error(err, rspamd_proxy_quark(), 100,
					"upstream option must be an object");

		return FALSE;
	}

	if (!rspamd_config_is_enabled_from_ucl(pool, obj)) {
		/* Upstream is valid but disabled */
		msg_info_pool_check("upstream %s is disabled",
							ucl_object_lookup(obj, "name") ? ucl_object_tostring(ucl_object_lookup(obj, "name")) : ucl_object_key(obj));
		return TRUE;
	}

	up = rspamd_mempool_alloc0(pool, sizeof(*up));

	elt = ucl_object_lookup(obj, "name");
	if (elt == NULL) {

		if (ucl_object_key(obj)) {
			if (strcmp(ucl_object_key(obj), "upstream") == 0) {
				/* Iterate over the object and find upstream elements */
				ucl_object_iter_t it = NULL;
				const ucl_object_t *cur;
				gboolean ret = TRUE;

				while ((cur = ucl_object_iterate(obj, &it, true)) != NULL) {
					if (!rspamd_proxy_parse_upstream(pool, cur, ud,
													 section, err)) {
						ret = FALSE;
					}
				}

				return ret;
			}
			else {
				/* Inside upstream */
				up->name = rspamd_mempool_strdup(pool, ucl_object_key(obj));
			}
		}
		else {
			g_set_error(err, rspamd_proxy_quark(), 100,
						"upstream option must have some name definition");

			return FALSE;
		}
	}
	else {
		up->name = rspamd_mempool_strdup(pool, ucl_object_tostring(elt));
	}

	up->parser_from_ref = -1;
	up->parser_to_ref = -1;
	up->timeout = ctx->timeout;
	up->log_tag_type = ctx->log_tag_type; /* Inherit from worker default */

	elt = ucl_object_lookup(obj, "key");
	if (elt != NULL) {
		up->key = rspamd_pubkey_from_base32(ucl_object_tostring(elt), 0,
											RSPAMD_KEYPAIR_KEX);

		if (up->key == NULL) {
			g_set_error(err, rspamd_proxy_quark(), 100,
						"cannot read upstream key");

			goto err;
		}

		rspamd_mempool_add_destructor(pool,
									  (rspamd_mempool_destruct_t) rspamd_pubkey_unref, up->key);
	}

	elt = ucl_object_lookup(obj, "self_scan");
	if (elt && ucl_object_toboolean(elt)) {
		up->self_scan = TRUE;
		ctx->has_self_scan = TRUE;
	}

	elt = ucl_object_lookup_any(obj, "compress", "compression", NULL);
	if (elt && ucl_object_toboolean(elt)) {
		up->compress = TRUE;
	}

	elt = ucl_object_lookup(obj, "ssl");
	if (elt && ucl_object_toboolean(elt)) {
		up->ssl = TRUE;
	}

	elt = ucl_object_lookup_any(obj, "keepalive", "keep_alive", NULL);
	if (elt && ucl_object_toboolean(elt)) {
		up->keepalive = TRUE;
	}

	elt = ucl_object_lookup(obj, "hosts");

	if (elt == NULL && !up->self_scan) {
		g_set_error(err, rspamd_proxy_quark(), 100,
					"upstream option must have some hosts definition");

		goto err;
	}

	if (elt) {
		up->u = rspamd_upstreams_create(ctx->cfg->ups_ctx);

		if (!rspamd_upstreams_from_ucl(up->u, elt, 11333, NULL)) {
			g_set_error(err, rspamd_proxy_quark(), 100,
						"upstream has bad hosts definition");

			goto err;
		}

		rspamd_mempool_add_destructor(pool,
									  (rspamd_mempool_destruct_t) rspamd_upstreams_destroy, up->u);
	}

	elt = ucl_object_lookup(obj, "default");
	if (elt) {
		if (ucl_object_toboolean(elt)) {
			ctx->default_upstream = up;
		}
	}
	else if (up->self_scan) {
		ctx->default_upstream = up;
	}


	elt = ucl_object_lookup(obj, "local");
	if (elt && ucl_object_toboolean(elt)) {
		up->local = TRUE;
	}

	elt = ucl_object_lookup(obj, "timeout");
	if (elt) {
		ucl_object_todouble_safe(elt, &up->timeout);
	}

	elt = ucl_object_lookup_any(obj, "settings", "settings_id", NULL);
	if (elt && ucl_object_type(elt) == UCL_STRING) {
		up->settings_id = rspamd_mempool_strdup(pool, ucl_object_tostring(elt));
	}

	elt = ucl_object_lookup(obj, "extra_headers");
	if (elt && ucl_object_type(elt) == UCL_OBJECT) {
		up->extra_headers = ucl_object_ref(elt);
		rspamd_mempool_add_destructor(pool,
									  (rspamd_mempool_destruct_t) ucl_object_unref,
									  up->extra_headers);
	}

	elt = ucl_object_lookup_any(obj, "log_tag", "log_tag_type", NULL);
	if (elt && ucl_object_type(elt) == UCL_STRING) {
		up->log_tag_type = rspamd_proxy_parse_log_tag_type(ucl_object_tostring(elt));
	}

	/* Parse token_bucket configuration for weighted load balancing */
	elt = ucl_object_lookup(obj, "token_bucket");
	if (elt != NULL && ucl_object_type(elt) == UCL_OBJECT && up->u != NULL) {
		gsize max_tokens = 10000, scale = 1024, min_tokens = 1, base_cost = 10;
		const ucl_object_t *tb_elt;

		if ((tb_elt = ucl_object_lookup(elt, "max_tokens")) != NULL) {
			max_tokens = ucl_object_toint(tb_elt);
			if (max_tokens == 0) {
				msg_warn_pool("token_bucket.max_tokens must be > 0, using default 10000");
				max_tokens = 10000;
			}
		}
		if ((tb_elt = ucl_object_lookup(elt, "scale")) != NULL) {
			scale = ucl_object_toint(tb_elt);
			if (scale == 0) {
				msg_warn_pool("token_bucket.scale cannot be 0 (division by zero), using default 1024");
				scale = 1024;
			}
		}
		if ((tb_elt = ucl_object_lookup(elt, "min_tokens")) != NULL) {
			min_tokens = ucl_object_toint(tb_elt);
		}
		if ((tb_elt = ucl_object_lookup(elt, "base_cost")) != NULL) {
			base_cost = ucl_object_toint(tb_elt);
		}

		/* Validate relationships */
		if (min_tokens > max_tokens) {
			msg_warn_pool("token_bucket.min_tokens (%zu) > max_tokens (%zu), clamping",
						  min_tokens, max_tokens);
			min_tokens = max_tokens;
		}
		if (base_cost >= max_tokens) {
			msg_warn_pool("token_bucket.base_cost (%zu) >= max_tokens (%zu), reducing to max/2",
						  base_cost, max_tokens);
			base_cost = max_tokens / 2;
		}

		/* Enable token bucket rotation and configure parameters */
		rspamd_upstreams_set_rotation(up->u, RSPAMD_UPSTREAM_TOKEN_BUCKET);
		rspamd_upstreams_set_token_bucket(up->u, max_tokens, scale, min_tokens, base_cost);

		msg_info_pool_check("upstream %s: token_bucket enabled (max=%zu, scale=%zu, min=%zu, base=%zu)",
							up->name, max_tokens, scale, min_tokens, base_cost);
	}

	/*
	 * Accept lua function here in form
	 * fun :: String -> UCL
	 */
	elt = ucl_object_lookup(obj, "parser");
	if (elt) {
		if (!rspamd_proxy_parse_lua_parser(L, elt, &up->parser_from_ref,
										   &up->parser_to_ref, err)) {
			goto err;
		}

		rspamd_lua_add_ref_dtor(L, pool, up->parser_from_ref);
		rspamd_lua_add_ref_dtor(L, pool, up->parser_to_ref);
	}

	g_hash_table_insert(ctx->upstreams, up->name, up);

	return TRUE;

err:
	return FALSE;
}

static gboolean
rspamd_proxy_parse_mirror(rspamd_mempool_t *pool,
						  const ucl_object_t *obj,
						  gpointer ud,
						  struct rspamd_rcl_section *section,
						  GError **err)
{
	const ucl_object_t *elt;
	struct rspamd_http_mirror *up = NULL;
	struct rspamd_proxy_ctx *ctx;
	struct rspamd_rcl_struct_parser *pd = ud;
	lua_State *L;

	ctx = pd->user_struct;
	L = ctx->lua_state;

	if (ucl_object_type(obj) != UCL_OBJECT) {
		if (ucl_object_type(obj) != UCL_NULL) {
			msg_info_pool_check("mirror %s is disabled by setting it to NULL",
								ucl_object_key(obj));
			return TRUE;
		}

		g_set_error(err, rspamd_proxy_quark(), 100,
					"mirror option must be an object");

		return FALSE;
	}

	if (!rspamd_config_is_enabled_from_ucl(pool, obj)) {
		/* Upstream is valid but disabled */
		msg_info_pool_check("mirror %s is disabled",
							ucl_object_lookup(obj, "name") ? ucl_object_tostring(ucl_object_lookup(obj, "name")) : ucl_object_key(obj));
		return TRUE;
	}

	up = rspamd_mempool_alloc0(pool, sizeof(*up));

	elt = ucl_object_lookup(obj, "name");
	if (elt == NULL) {

		if (ucl_object_key(obj)) {
			if (strcmp(ucl_object_key(obj), "mirror") == 0) {
				/* Iterate over the object and find upstream elements */
				ucl_object_iter_t it = NULL;
				const ucl_object_t *cur;
				gboolean ret = TRUE;

				while ((cur = ucl_object_iterate(obj, &it, true)) != NULL) {
					if (!rspamd_proxy_parse_mirror(pool, cur, ud,
												   section, err)) {
						ret = FALSE;
					}
				}

				return ret;
			}
			else {
				/* Inside upstream */
				up->name = rspamd_mempool_strdup(pool, ucl_object_key(obj));
			}
		}
		else {
			g_set_error(err, rspamd_proxy_quark(), 100,
						"mirror option must have some name definition");

			return FALSE;
		}
	}
	else {
		up->name = rspamd_mempool_strdup(pool, ucl_object_tostring(elt));
	}

	up->parser_to_ref = -1;
	up->parser_from_ref = -1;
	up->timeout = ctx->timeout;
	up->log_tag_type = ctx->log_tag_type; /* Inherit from worker default */

	elt = ucl_object_lookup(obj, "key");
	if (elt != NULL) {
		up->key = rspamd_pubkey_from_base32(ucl_object_tostring(elt), 0,
											RSPAMD_KEYPAIR_KEX);

		if (up->key == NULL) {
			g_set_error(err, rspamd_proxy_quark(), 100,
						"cannot read mirror key");

			goto err;
		}

		rspamd_mempool_add_destructor(pool,
									  (rspamd_mempool_destruct_t) rspamd_pubkey_unref, up->key);
	}

	elt = ucl_object_lookup(obj, "hosts");

	if (elt == NULL) {
		g_set_error(err, rspamd_proxy_quark(), 100,
					"mirror option must have some hosts definition");

		goto err;
	}

	up->u = rspamd_upstreams_create(ctx->cfg->ups_ctx);
	if (!rspamd_upstreams_from_ucl(up->u, elt, 11333, NULL)) {
		g_set_error(err, rspamd_proxy_quark(), 100,
					"mirror has bad hosts definition");

		goto err;
	}

	rspamd_mempool_add_destructor(pool,
								  (rspamd_mempool_destruct_t) rspamd_upstreams_destroy, up->u);

	elt = ucl_object_lookup_any(obj, "probability", "prob", NULL);
	if (elt) {
		up->prob = ucl_object_todouble(elt);
	}
	else {
		up->prob = 1.0;
	}

	elt = ucl_object_lookup(obj, "local");
	if (elt && ucl_object_toboolean(elt)) {
		up->local = TRUE;
	}

	elt = ucl_object_lookup_any(obj, "compress", "compression", NULL);
	if (elt && ucl_object_toboolean(elt)) {
		up->compress = TRUE;
	}

	elt = ucl_object_lookup(obj, "ssl");
	if (elt && ucl_object_toboolean(elt)) {
		up->ssl = TRUE;
	}

	elt = ucl_object_lookup_any(obj, "keepalive", "keep_alive", NULL);
	if (elt && ucl_object_toboolean(elt)) {
		up->keepalive = TRUE;
	}

	elt = ucl_object_lookup(obj, "timeout");
	if (elt) {
		ucl_object_todouble_safe(elt, &up->timeout);
	}

	elt = ucl_object_lookup(obj, "follow_master");
	if (elt && ucl_object_toboolean(elt)) {
		up->follow_master = TRUE;
	}

	/*
	 * Accept lua function here in form
	 * fun :: String -> UCL
	 */
	elt = ucl_object_lookup(obj, "parser");
	if (elt) {
		if (!rspamd_proxy_parse_lua_parser(L, elt, &up->parser_from_ref,
										   &up->parser_to_ref, err)) {
			goto err;
		}

		rspamd_lua_add_ref_dtor(L, pool, up->parser_from_ref);
		rspamd_lua_add_ref_dtor(L, pool, up->parser_to_ref);
	}

	elt = ucl_object_lookup_any(obj, "settings", "settings_id", NULL);
	if (elt && ucl_object_type(elt) == UCL_STRING) {
		up->settings_id = rspamd_mempool_strdup(pool, ucl_object_tostring(elt));
	}

	elt = ucl_object_lookup(obj, "extra_headers");
	if (elt && ucl_object_type(elt) == UCL_OBJECT) {
		up->extra_headers = ucl_object_ref(elt);
		rspamd_mempool_add_destructor(pool,
									  (rspamd_mempool_destruct_t) ucl_object_unref,
									  up->extra_headers);
	}

	elt = ucl_object_lookup_any(obj, "log_tag", "log_tag_type", NULL);
	if (elt && ucl_object_type(elt) == UCL_STRING) {
		up->log_tag_type = rspamd_proxy_parse_log_tag_type(ucl_object_tostring(elt));
	}

	g_ptr_array_add(ctx->mirrors, up);

	return TRUE;

err:

	return FALSE;
}

static gboolean
rspamd_proxy_parse_script(rspamd_mempool_t *pool,
						  const ucl_object_t *obj,
						  gpointer ud,
						  struct rspamd_rcl_section *section,
						  GError **err)
{
	struct rspamd_proxy_ctx *ctx;
	struct rspamd_rcl_struct_parser *pd = ud;
	lua_State *L;
	const char *lua_script;
	gsize slen;
	int err_idx, ref_idx;
	struct stat st;

	ctx = pd->user_struct;
	L = ctx->lua_state;

	if (ucl_object_type(obj) != UCL_STRING) {
		g_set_error(err, rspamd_proxy_quark(), 100,
					"script option must be a string with file or lua chunk");

		return FALSE;
	}

	lua_script = ucl_object_tolstring(obj, &slen);
	lua_pushcfunction(L, &rspamd_lua_traceback);
	err_idx = lua_gettop(L);

	if (stat(lua_script, &st) != -1) {
		/* Load file */
		if (luaL_loadfile(L, lua_script) != 0) {
			g_set_error(err,
						rspamd_proxy_quark(),
						EINVAL,
						"cannot load lua parser script: %s",
						lua_tostring(L, -1));
			lua_settop(L, 0); /* Error function */

			goto err;
		}
	}
	else {
		/* Load data directly */
		if (luaL_loadbuffer(L, lua_script, slen, "proxy parser") != 0) {
			g_set_error(err,
						rspamd_proxy_quark(),
						EINVAL,
						"cannot load lua parser script: %s",
						lua_tostring(L, -1));
			lua_settop(L, 0); /* Error function */

			goto err;
		}
	}

	/* Now do it */
	if (lua_pcall(L, 0, 1, err_idx) != 0) {
		g_set_error(err,
					rspamd_proxy_quark(),
					EINVAL,
					"cannot init lua parser script: %s",
					lua_tostring(L, -1));
		lua_settop(L, 0);

		goto err;
	}

	if (!lua_isfunction(L, -1)) {
		g_set_error(err,
					rspamd_proxy_quark(),
					EINVAL,
					"cannot init lua parser script: "
					"must return function, %s returned",
					lua_typename(L, lua_type(L, -1)));
		lua_settop(L, 0);

		goto err;
	}

	ref_idx = luaL_ref(L, LUA_REGISTRYINDEX);
	lua_settop(L, 0);
	g_array_append_val(ctx->cmp_refs, ref_idx);

	return TRUE;

err:
	return FALSE;
}

static gboolean
rspamd_proxy_parse_log_tag_worker_option(rspamd_mempool_t *pool,
										 const ucl_object_t *obj,
										 gpointer ud,
										 struct rspamd_rcl_section *section,
										 GError **err)
{
	struct rspamd_proxy_ctx *ctx;
	struct rspamd_rcl_struct_parser *pd = ud;

	ctx = pd->user_struct;

	if (ucl_object_type(obj) != UCL_STRING) {
		g_set_error(err, rspamd_proxy_quark(), 100,
					"log_tag_type option must be a string");
		return FALSE;
	}

	ctx->log_tag_type = rspamd_proxy_parse_log_tag_type(ucl_object_tostring(obj));

	return TRUE;
}

/* One header name of a `milter_macros` entry */
static gboolean
rspamd_proxy_add_milter_macro(struct rspamd_proxy_ctx *ctx,
							  rspamd_mempool_t *pool,
							  const char *macro,
							  const ucl_object_t *header,
							  GError **err)
{
	if (ucl_object_type(header) != UCL_STRING) {
		g_set_error(err, rspamd_proxy_quark(), EINVAL,
					"milter_macros: the header name for the macro %s must be "
					"a string",
					macro ? macro : "(no name)");

		return FALSE;
	}

	return rspamd_milter_macro_map_add(ctx->milter_macros, pool, macro,
									   ucl_object_tostring(header), err);
}

/*
 * milter_macros { "{macro}" = "Header-Name"; }: macros of the MTA that are
 * passed as request headers on top of the fixed table. A macro may be given
 * several headers (a list, or the same key again). Every entry is checked
 * here, so a bad one fails the configuration load.
 */
static gboolean
rspamd_proxy_parse_milter_macros(rspamd_mempool_t *pool,
								 const ucl_object_t *obj,
								 gpointer ud,
								 struct rspamd_rcl_section *section,
								 GError **err)
{
	struct rspamd_proxy_ctx *ctx;
	struct rspamd_rcl_struct_parser *pd = ud;
	ucl_object_iter_t it = NULL, vit, ait;
	const ucl_object_t *cur, *val, *elt;
	const char *macro;

	ctx = pd->user_struct;

	if (ucl_object_type(obj) != UCL_OBJECT) {
		g_set_error(err, rspamd_proxy_quark(), EINVAL,
					"milter_macros must be an object: "
					"{ \"{macro}\" = \"Header-Name\"; }");

		return FALSE;
	}

	if (ctx->milter_macros == NULL) {
		ctx->milter_macros = g_ptr_array_new();
		rspamd_mempool_add_destructor(pool,
									  (rspamd_mempool_destruct_t) rspamd_ptr_array_free_hard,
									  ctx->milter_macros);
	}

	while ((cur = ucl_object_iterate(obj, &it, true)) != NULL) {
		macro = ucl_object_key(cur);
		vit = NULL;

		/* A repeated key comes here value by value, a list as one value */
		while ((val = ucl_object_iterate(cur, &vit, false)) != NULL) {
			if (ucl_object_type(val) == UCL_ARRAY) {
				ait = NULL;

				while ((elt = ucl_object_iterate(val, &ait, true)) != NULL) {
					if (!rspamd_proxy_add_milter_macro(ctx, pool, macro, elt, err)) {
						return FALSE;
					}
				}
			}
			else if (!rspamd_proxy_add_milter_macro(ctx, pool, macro, val, err)) {
				return FALSE;
			}
		}
	}

	return TRUE;
}

gpointer
init_rspamd_proxy(struct rspamd_config *cfg)
{
	struct rspamd_proxy_ctx *ctx;
	GQuark type;

	type = g_quark_try_string("rspamd_proxy");

	ctx = rspamd_mempool_alloc0(cfg->cfg_pool,
								sizeof(struct rspamd_proxy_ctx));
	ctx->magic = rspamd_rspamd_proxy_magic;
	ctx->timeout = 120.0;
	ctx->upstreams = g_hash_table_new(rspamd_strcase_hash, rspamd_strcase_equal);
	rspamd_mempool_add_destructor(cfg->cfg_pool,
								  (rspamd_mempool_destruct_t) g_hash_table_unref, ctx->upstreams);
	ctx->mirrors = g_ptr_array_new();
	rspamd_mempool_add_destructor(cfg->cfg_pool,
								  (rspamd_mempool_destruct_t) rspamd_ptr_array_free_hard, ctx->mirrors);
	ctx->cfg = cfg;
	ctx->lua_state = cfg->lua_state;
	ctx->cmp_refs = g_array_new(FALSE, FALSE, sizeof(int));
	rspamd_mempool_add_destructor(cfg->cfg_pool,
								  (rspamd_mempool_destruct_t) rspamd_array_free_hard, ctx->cmp_refs);
	ctx->max_retries = DEFAULT_RETRIES;
	ctx->spam_header = RSPAMD_MILTER_SPAM_HEADER;
	ctx->log_tag_type = RSPAMD_PROXY_LOG_TAG_SESSION; /* Default to session tag */
	/*
	 * Permissive code default for this release to keep the existing setups
	 * working; this is going to become FALSE in the next major release
	 */
	ctx->allow_file_and_shm_inputs = TRUE;
	ctx->max_connections = 0;            /* Unlimited by default */
	ctx->max_connections_per_source = 0; /* Unlimited by default */

	rspamd_rcl_register_worker_option(cfg,
									  type,
									  "timeout",
									  rspamd_rcl_parse_struct_time,
									  ctx,
									  G_STRUCT_OFFSET(struct rspamd_proxy_ctx, timeout),
									  RSPAMD_CL_FLAG_TIME_FLOAT,
									  "IO timeout");
	rspamd_rcl_register_worker_option(cfg,
									  type,
									  "keypair",
									  rspamd_rcl_parse_struct_keypair,
									  ctx,
									  G_STRUCT_OFFSET(struct rspamd_proxy_ctx, key),
									  0,
									  "Server's keypair");
	rspamd_rcl_register_worker_option(cfg,
									  type,
									  "encrypted_only",
									  rspamd_rcl_parse_struct_boolean,
									  ctx,
									  G_STRUCT_OFFSET(struct rspamd_proxy_ctx, encrypted_only),
									  0,
									  "Allow only encrypted connections");
	rspamd_rcl_register_worker_option(cfg,
									  type,
									  "allow_file_and_shm_inputs",
									  rspamd_rcl_parse_struct_boolean,
									  ctx,
									  G_STRUCT_OFFSET(struct rspamd_proxy_ctx, allow_file_and_shm_inputs),
									  0,
									  "Honour privileged File/Path/Shm message source inputs on TCP "
									  "connections, and allow shared memory forwarding to loopback "
									  "upstreams; unix socket clients and upstreams always may use them. "
									  "Default: true, will become false in the next major release");
	rspamd_rcl_register_worker_option(cfg,
									  type,
									  "max_connections",
									  rspamd_rcl_parse_struct_integer,
									  ctx,
									  G_STRUCT_OFFSET(struct rspamd_proxy_ctx, max_connections),
									  RSPAMD_CL_FLAG_UINT,
									  "Maximum number of simultaneous connections per worker "
									  "(default: 0, meaning unlimited)");
	rspamd_rcl_register_worker_option(cfg,
									  type,
									  "max_connections_per_source",
									  rspamd_rcl_parse_struct_integer,
									  ctx,
									  G_STRUCT_OFFSET(struct rspamd_proxy_ctx, max_connections_per_source),
									  RSPAMD_CL_FLAG_UINT,
									  "Maximum number of simultaneous connections from a single source "
									  "IP per worker; unix socket clients are never counted "
									  "(default: 0, meaning unlimited)");
	rspamd_rcl_register_worker_option(cfg,
									  type,
									  "ssl_cert",
									  rspamd_rcl_parse_struct_string,
									  ctx,
									  G_STRUCT_OFFSET(struct rspamd_proxy_ctx, ssl_cert),
									  0,
									  "Path to SSL certificate chain file");
	rspamd_rcl_register_worker_option(cfg,
									  type,
									  "ssl_key",
									  rspamd_rcl_parse_struct_string,
									  ctx,
									  G_STRUCT_OFFSET(struct rspamd_proxy_ctx, ssl_key),
									  0,
									  "Path to SSL private key file");
	rspamd_rcl_register_worker_option(cfg,
									  type,
									  "upstream",
									  rspamd_proxy_parse_upstream,
									  ctx,
									  0,
									  0,
									  "List of upstreams");
	rspamd_rcl_register_worker_option(cfg,
									  type,
									  "mirror",
									  rspamd_proxy_parse_mirror,
									  ctx,
									  0,
									  RSPAMD_CL_FLAG_MULTIPLE,
									  "List of mirrors");

	rspamd_rcl_register_worker_option(cfg,
									  type,
									  "script",
									  rspamd_proxy_parse_script,
									  ctx,
									  0,
									  RSPAMD_CL_FLAG_MULTIPLE,
									  "Compare script to be executed");
	rspamd_rcl_register_worker_option(cfg,
									  type,
									  "max_retries",
									  rspamd_rcl_parse_struct_integer,
									  ctx,
									  G_STRUCT_OFFSET(struct rspamd_proxy_ctx, max_retries),
									  RSPAMD_CL_FLAG_UINT,
									  "Maximum number of retries for master connection");
	rspamd_rcl_register_worker_option(cfg,
									  type,
									  "milter",
									  rspamd_rcl_parse_struct_boolean,
									  ctx,
									  G_STRUCT_OFFSET(struct rspamd_proxy_ctx, milter),
									  0,
									  "Accept milter connections, not HTTP");
	rspamd_rcl_register_worker_option(cfg,
									  type,
									  "discard_on_reject",
									  rspamd_rcl_parse_struct_boolean,
									  ctx,
									  G_STRUCT_OFFSET(struct rspamd_proxy_ctx, discard_on_reject),
									  0,
									  "Tell MTA to discard rejected messages silently");
	rspamd_rcl_register_worker_option(cfg,
									  type,
									  "quarantine_on_reject",
									  rspamd_rcl_parse_struct_boolean,
									  ctx,
									  G_STRUCT_OFFSET(struct rspamd_proxy_ctx, quarantine_on_reject),
									  0,
									  "Tell MTA to quarantine rejected messages");
	rspamd_rcl_register_worker_option(cfg,
									  type,
									  "spam_header",
									  rspamd_rcl_parse_struct_string,
									  ctx,
									  G_STRUCT_OFFSET(struct rspamd_proxy_ctx, spam_header),
									  0,
									  "Use the specific spam header (default: X-Spam)");
	rspamd_rcl_register_worker_option(cfg,
									  type,
									  "client_ca_name",
									  rspamd_rcl_parse_struct_string,
									  ctx,
									  G_STRUCT_OFFSET(struct rspamd_proxy_ctx, client_ca_name),
									  0,
									  "Allow certificates issued by this CA to be treated as client certificates: "
									  "in milter mode their subject is passed as TLS-Cert-Subject and as User");
	rspamd_rcl_register_worker_option(cfg,
									  type,
									  "milter_macros",
									  rspamd_proxy_parse_milter_macros,
									  ctx,
									  0,
									  0,
									  "Extra milter macros to pass as request headers: "
									  "{ \"{macro}\" = \"Header-Name\"; }");
	rspamd_rcl_register_worker_option(cfg,
									  type,
									  "reject_message",
									  rspamd_rcl_parse_struct_string,
									  ctx,
									  G_STRUCT_OFFSET(struct rspamd_proxy_ctx, reject_message),
									  0,
									  "Use custom rejection message");
	rspamd_rcl_register_worker_option(cfg,
									  type,
									  "quarantine_message",
									  rspamd_rcl_parse_struct_string,
									  ctx,
									  G_STRUCT_OFFSET(struct rspamd_proxy_ctx, quarantine_message),
									  0,
									  "Use custom quarantine message");
	rspamd_rcl_register_worker_option(cfg,
									  type,
									  "tempfail_message",
									  rspamd_rcl_parse_struct_string,
									  ctx,
									  G_STRUCT_OFFSET(struct rspamd_proxy_ctx, tempfail_message),
									  0,
									  "Use custom tempfail message");

	/* We need a custom parser for log_tag_type as it's an enum */
	rspamd_rcl_register_worker_option(cfg,
									  type,
									  "log_tag_type",
									  rspamd_proxy_parse_log_tag_worker_option,
									  ctx,
									  0,
									  0,
									  "Log tag type: session (default), queue_id, or none");

	return ctx;
}

static void
proxy_backend_close_connection(struct rspamd_proxy_backend_connection *conn)
{
	if (conn && !(conn->flags & RSPAMD_BACKEND_CLOSED)) {
		/* Return any reserved tokens if not already returned (safety net) */
		if (conn->reserved_tokens > 0 && conn->up) {
			rspamd_upstream_return_tokens(conn->up, conn->reserved_tokens, FALSE);
			conn->reserved_tokens = 0;
		}

		if (conn->backend_conn) {
			rspamd_http_connection_reset(conn->backend_conn);
			rspamd_http_connection_unref(conn->backend_conn);

			if (!(conn->s && (conn->s->flags & RSPAMD_PROXY_SESSION_FLAG_USE_KEEPALIVE))) {
				/* Only close socket if we're not using keepalive */
				close(conn->backend_sock);
			}
		}

		conn->flags |= RSPAMD_BACKEND_CLOSED;
	}
}

static gboolean
proxy_backend_parse_results(struct rspamd_proxy_session *session,
							struct rspamd_proxy_backend_connection *conn,
							lua_State *L, int parser_ref,
							struct rspamd_http_message *msg,
							goffset *body_offset,
							const rspamd_ftok_t *ct)
{
	struct ucl_parser *parser;
	int err_idx;
	const char *in = msg->body_buf.begin;
	gsize inlen = msg->body_buf.len;
	const rspamd_ftok_t *offset_hdr;

	if (inlen == 0 || in == NULL) {
		return FALSE;
	}

	offset_hdr = rspamd_http_message_find_header(msg, MESSAGE_OFFSET_HEADER);

	if (offset_hdr) {
		gulong val;

		if (rspamd_strtoul(offset_hdr->begin, offset_hdr->len, &val) && val < inlen) {

			if (body_offset) {
				*body_offset = val;
			}
			inlen = val;
		}
	}

	if (parser_ref != -1) {
		/* Call parser function */
		lua_pushcfunction(L, &rspamd_lua_traceback);
		err_idx = lua_gettop(L);

		lua_rawgeti(L, LUA_REGISTRYINDEX, parser_ref);
		/* XXX: copies all data */
		lua_pushlstring(L, in, inlen);

		if (lua_pcall(L, 1, 1, err_idx) != 0) {
			msg_err_session(
				"cannot run lua parser script: %s",
				lua_tostring(L, -1));
			lua_settop(L, 0);

			return FALSE;
		}

		conn->results = ucl_object_lua_import(L, -1);
		lua_settop(L, 0);
	}
	else if (ct && rspamd_substring_search_caseless(ct->begin, ct->len,
													"multipart/mixed", sizeof("multipart/mixed") - 1) != -1) {
		/* V3 multipart/mixed response */
		struct rspamd_content_type *parsed_ct = rspamd_content_type_parse(
			ct->begin, ct->len, session->pool);

		if (!parsed_ct || parsed_ct->orig_boundary.len == 0) {
			msg_err_session("cannot extract boundary from multipart Content-Type");
			return FALSE;
		}

		/* Use the case preserving boundary as HTTP boundaries are case sensitive */
		struct rspamd_multipart_form_c *form = rspamd_multipart_form_parse(
			in, inlen, parsed_ct->orig_boundary.begin, parsed_ct->orig_boundary.len);

		if (!form) {
			msg_err_session("cannot parse multipart/mixed response");
			return FALSE;
		}

		const struct rspamd_multipart_entry_c *result_part =
			rspamd_multipart_form_find(form, "result", sizeof("result") - 1);

		if (!result_part) {
			msg_err_session("no 'result' part in multipart response");
			rspamd_multipart_form_free(form);
			return FALSE;
		}

		const char *result_data = result_part->data;
		gsize result_len = result_part->data_len;
		rspamd_fstring_t *decompressed = NULL;

		/* Check for per-part zstd compression */
		if (result_part->content_encoding &&
			result_part->content_encoding_len > 0 &&
			rspamd_substring_search_caseless(result_part->content_encoding,
											 result_part->content_encoding_len,
											 "zstd", 4) != -1) {
			GError *derr = NULL;

			decompressed = rspamd_zstd_decompress_bounded(NULL,
														  result_data, result_len,
														  session->ctx->cfg->max_message,
														  &derr);

			if (decompressed == NULL) {
				msg_err_session("result decompression error: %s",
								derr ? derr->message : "unknown error");
				g_clear_error(&derr);
				rspamd_multipart_form_free(form);
				return FALSE;
			}

			result_data = decompressed->str;
			result_len = decompressed->len;
		}

		/* Parse UCL from result part */
		parser = rspamd_ucl_parser_new_untrusted(result_len);

		if (result_part->content_type &&
			rspamd_substring_search_caseless(result_part->content_type,
											 result_part->content_type_len,
											 "msgpack", 7) != -1) {
			ucl_parser_add_chunk_full(parser, (const unsigned char *) result_data,
									  result_len,
									  ucl_parser_get_default_priority(parser),
									  UCL_DUPLICATE_APPEND, UCL_PARSE_MSGPACK);
		}
		else {
			ucl_parser_add_chunk(parser, (const unsigned char *) result_data, result_len);
		}

		rspamd_fstring_free(decompressed);

		if (ucl_parser_get_error(parser)) {
			msg_err_session("cannot parse result UCL: %s",
							ucl_parser_get_error(parser));
			ucl_parser_free(parser);
			rspamd_multipart_form_free(form);
			return FALSE;
		}

		conn->results = ucl_parser_get_object(parser);
		ucl_parser_free(parser);

		/* Extract optional body part for milter */
		const struct rspamd_multipart_entry_c *body_part_entry =
			rspamd_multipart_form_find(form, "body", sizeof("body") - 1);

		if (body_part_entry && body_part_entry->data_len > 0) {
			const char *bp_data = body_part_entry->data;
			gsize bp_len = body_part_entry->data_len;

			/* Check for per-part zstd compression on body */
			if (body_part_entry->content_encoding &&
				body_part_entry->content_encoding_len > 0 &&
				rspamd_substring_search_caseless(body_part_entry->content_encoding,
												 body_part_entry->content_encoding_len,
												 "zstd", 4) != -1) {
				GError *derr = NULL;
				rspamd_fstring_t *bp_decompressed;

				bp_decompressed = rspamd_zstd_decompress_bounded(NULL,
																 bp_data, bp_len,
																 session->ctx->cfg->max_message,
																 &derr);

				if (bp_decompressed == NULL) {
					msg_warn_session("body decompression error: %s",
									 derr ? derr->message : "unknown error");
					g_clear_error(&derr);
				}
				else {
					/* Copy to pool so it persists */
					conn->body_data = rspamd_mempool_alloc(session->pool,
														   bp_decompressed->len);
					memcpy((void *) conn->body_data, bp_decompressed->str,
						   bp_decompressed->len);
					conn->body_len = bp_decompressed->len;
					rspamd_fstring_free(bp_decompressed);
				}
			}
			else {
				/* Uncompressed body — copy to pool */
				conn->body_data = rspamd_mempool_alloc(session->pool, bp_len);
				memcpy((void *) conn->body_data, bp_data, bp_len);
				conn->body_len = bp_len;
			}
		}

		rspamd_multipart_form_free(form);
	}
	else {
		rspamd_ftok_t json_ct;
		RSPAMD_FTOK_ASSIGN(&json_ct, "application/json");

		if (ct && rspamd_ftok_casecmp(ct, &json_ct) == 0) {
			parser = rspamd_ucl_parser_new_untrusted(inlen);

			if (!ucl_parser_add_chunk(parser, in, inlen)) {
				char *encoded;

				encoded = rspamd_encode_base64(in, inlen, 0, NULL);
				msg_err_session("cannot parse input: %s", ucl_parser_get_error(
															  parser));
				msg_err_session("input encoded: %s", encoded);
				ucl_parser_free(parser);
				g_free(encoded);

				return FALSE;
			}

			conn->results = ucl_parser_get_object(parser);
			ucl_parser_free(parser);
		}
	}

	return TRUE;
}

static void
proxy_call_cmp_script(struct rspamd_proxy_session *session, int cbref)
{
	int err_idx;
	unsigned int i;
	struct rspamd_proxy_backend_connection *conn;
	lua_State *L;

	L = session->ctx->lua_state;
	lua_pushcfunction(L, &rspamd_lua_traceback);
	err_idx = lua_gettop(L);

	lua_rawgeti(L, LUA_REGISTRYINDEX, cbref);

	lua_createtable(L, 0, session->mirror_conns->len + 1);
	/* Now push master results */
	if (session->master_conn && session->master_conn->results) {
		lua_pushstring(L, "master");
		ucl_object_push_lua(L, session->master_conn->results, true);
		lua_settable(L, -3);
	}
	else {
		lua_pushstring(L, "master");
		lua_pushstring(L, "no results");
		lua_settable(L, -3);
	}

	for (i = 0; i < session->mirror_conns->len; i++) {
		conn = g_ptr_array_index(session->mirror_conns, i);

		if (conn->results) {
			lua_pushstring(L, conn->name);
			ucl_object_push_lua(L, conn->results, true);
			lua_settable(L, -3);
		}
		else {
			lua_pushstring(L, conn->name);
			lua_pushstring(L, conn->err ? conn->err : "unknown error");
			lua_settable(L, -3);
		}
	}

	char log_tag[RSPAMD_LOG_ID_LEN + 1];
	rspamd_strlcpy(log_tag, session->pool->tag.uid, sizeof(log_tag));
	lua_pushstring(L, log_tag);

	if (lua_pcall(L, 2, 0, err_idx) != 0) {
		msg_err_session(
			"cannot run lua compare script: %s",
			lua_tostring(L, -1));
	}

	lua_settop(L, err_idx - 1);
}

/*
 * Per source connection accounting.
 *
 * The key is the peer address with the port stripped, so that a single host
 * cannot occupy all of the available slots. Unix socket peers are never
 * counted: all of them would share the very same key and they are protected by
 * the filesystem permissions anyway.
 *
 * The accounting follows worker->nconns exactly: a connection is reserved in
 * proxy_accept_socket and released in proxy_conn_release, which is called from
 * the session destructor for HTTP sessions and from the milter finish/error
 * handlers for milter ones (a milter connection outlives the per message
 * sessions created by proxy_session_refresh).
 */
static char *
proxy_source_key_new(struct rspamd_proxy_ctx *ctx, rspamd_inet_addr_t *addr)
{
	if (ctx->max_connections_per_source == 0 || addr == NULL ||
		rspamd_inet_address_get_af(addr) == AF_UNIX) {
		return NULL;
	}

	return g_strdup(rspamd_inet_address_to_string(addr));
}

static gboolean
proxy_source_conn_reserve(struct rspamd_proxy_ctx *ctx, const char *key)
{
	unsigned int cnt;

	if (ctx->conns_per_source == NULL) {
		ctx->conns_per_source = g_hash_table_new_full(g_str_hash, g_str_equal,
													  g_free, NULL);
	}

	cnt = GPOINTER_TO_UINT(g_hash_table_lookup(ctx->conns_per_source, key));

	if (cnt >= ctx->max_connections_per_source) {
		return FALSE;
	}

	g_hash_table_insert(ctx->conns_per_source, g_strdup(key),
						GUINT_TO_POINTER(cnt + 1));

	return TRUE;
}

/*
 * Releases both the global and the per source connection slots. Idempotent:
 * the source key is dropped once it has been accounted for.
 */
static void
proxy_conn_release(struct rspamd_proxy_session *session)
{
	if (!session->conn_counted) {
		return;
	}
	session->conn_counted = FALSE;
	session->worker->nconns--;

	if (session->source_key) {
		if (session->ctx->conns_per_source) {
			unsigned int cnt = GPOINTER_TO_UINT(
				g_hash_table_lookup(session->ctx->conns_per_source,
									session->source_key));

			if (cnt <= 1) {
				g_hash_table_remove(session->ctx->conns_per_source,
									session->source_key);
			}
			else {
				g_hash_table_insert(session->ctx->conns_per_source,
									g_strdup(session->source_key),
									GUINT_TO_POINTER(cnt - 1));
			}
		}

		g_free(session->source_key);
		session->source_key = NULL;
	}
}

static void
proxy_session_dtor(struct rspamd_proxy_session *session)
{
	unsigned int i;
	int cbref;
	struct rspamd_proxy_backend_connection *conn;

	if (session->master_conn && session->master_conn->results) {
		for (i = 0; i < session->ctx->cmp_refs->len; i++) {
			cbref = g_array_index(session->ctx->cmp_refs, int, i);
			proxy_call_cmp_script(session, cbref);
		}
	}

	if (session->master_conn) {
		proxy_backend_close_connection(session->master_conn);
	}

	if (session->client_conn) {
		rspamd_http_connection_reset(session->client_conn);
		rspamd_http_connection_unref(session->client_conn);
	}

	if (session->map && session->map_len) {
		munmap(session->map, session->map_len);
	}

	for (i = 0; i < session->mirror_conns->len; i++) {
		conn = g_ptr_array_index(session->mirror_conns, i);

		if (!(conn->flags & RSPAMD_BACKEND_CLOSED)) {
			proxy_backend_close_connection(conn);
		}

		if (conn->results) {
			ucl_object_unref(conn->results);
		}
	}

	if (session->master_conn) {
		if (session->master_conn->results) {
			ucl_object_unref(session->master_conn->results);
		}

		if (session->master_conn->task) {
			rspamd_session_destroy(session->master_conn->task->s);
		}
	}

	g_ptr_array_free(session->mirror_conns, TRUE);
	rspamd_http_message_shmem_unref(session->shmem_ref);
	rspamd_http_message_unref(session->client_message);

	if (session->client_addr) {
		rspamd_inet_address_free(session->client_addr);
	}

	if (session->client_sock != -1) {
		close(session->client_sock);
	}

	if (session->ctx->sessions_cache) {
		rspamd_worker_session_cache_remove(session->ctx->sessions_cache,
										   session);
	}

	if (session->pool) {
		rspamd_mempool_delete(session->pool);
	}

	proxy_conn_release(session);

	g_free(session->source_key);
	g_free(session);
}

static void
proxy_request_compress(struct rspamd_http_message *msg)
{
	unsigned int flags;
	ZSTD_CCtx *zctx;
	rspamd_fstring_t *body;
	const char *in;
	gsize inlen;

	flags = rspamd_http_message_get_flags(msg);

	if (!rspamd_http_message_find_header(msg, COMPRESSION_HEADER)) {
		if ((flags & RSPAMD_HTTP_FLAG_SHMEM) ||
			!(flags & RSPAMD_HTTP_FLAG_HAS_BODY)) {
			/* Cannot compress shared or empty message */
			return;
		}

		in = rspamd_http_message_get_body(msg, &inlen);

		if (in == NULL || inlen == 0) {
			return;
		}

		body = rspamd_fstring_sized_new(ZSTD_compressBound(inlen));
		zctx = ZSTD_createCCtx();
		body->len = ZSTD_compressCCtx(zctx, body->str, body->allocated,
									  in, inlen, 1);

		if (ZSTD_isError(body->len)) {
			msg_err("compression error");
			rspamd_fstring_free(body);
			ZSTD_freeCCtx(zctx);

			return;
		}

		ZSTD_freeCCtx(zctx);
		rspamd_http_message_set_body_from_fstring_steal(msg, body);
		rspamd_http_message_add_header(msg, COMPRESSION_HEADER, "zstd");
		rspamd_http_message_add_header(msg, CONTENT_ENCODING_HEADER, "zstd");
	}
}

static void
proxy_request_decompress(struct rspamd_http_message *msg, gsize max_size)
{
	rspamd_fstring_t *body;
	const char *in;
	gsize inlen;

	if (rspamd_http_message_find_header(msg, COMPRESSION_HEADER)) {
		GError *err = NULL;

		in = rspamd_http_message_get_body(msg, &inlen);

		if (in == NULL || inlen == 0) {
			return;
		}

		body = rspamd_zstd_decompress_bounded(NULL, in, inlen, max_size, &err);

		if (body == NULL) {
			msg_err("cannot decompress body: %s",
					err ? err->message : "unknown error");
			g_clear_error(&err);

			return;
		}

		rspamd_http_message_set_body_from_fstring_steal(msg, body);
		rspamd_http_message_remove_header(msg, COMPRESSION_HEADER);
		rspamd_http_message_remove_header(msg, CONTENT_ENCODING_HEADER);
	}
}

static void
proxy_rcpt_esmtp_args_free(gpointer data)
{
	GPtrArray *arr = (GPtrArray *) data;
	unsigned int i;

	if (arr == NULL) {
		return;
	}

	for (i = 0; i < arr->len; i++) {
		GHashTable *ht = g_ptr_array_index(arr, i);

		if (ht) {
			g_hash_table_unref(ht);
		}
	}

	g_ptr_array_free(arr, TRUE);
}

static GPtrArray *
proxy_rcpt_esmtp_args_dup(GPtrArray *src)
{
	GPtrArray *dst;
	unsigned int i;

	if (src == NULL) {
		return NULL;
	}

	dst = g_ptr_array_sized_new(src->len);

	for (i = 0; i < src->len; i++) {
		GHashTable *cur = g_ptr_array_index(src, i);
		GHashTable *ref_ht = NULL;

		if (cur) {
			ref_ht = g_hash_table_ref(cur);
		}

		g_ptr_array_add(dst, ref_ht);
	}

	return dst;
}

static struct rspamd_proxy_session *
proxy_session_refresh(struct rspamd_proxy_session *session)
{
	struct rspamd_proxy_session *nsession;

	nsession = g_malloc0(sizeof(*nsession));
	nsession->client_milter_conn = session->client_milter_conn;
	session->client_milter_conn = NULL;
	rspamd_milter_update_userdata(nsession->client_milter_conn,
								  nsession);
	nsession->client_addr = session->client_addr;
	session->client_addr = NULL;
	/*
	 * The transport derived properties and the connection accounting belong to
	 * the MTA connection, not to a single message, so they are moved over
	 */
	nsession->allow_file_shm = session->allow_file_shm;
	nsession->local_client = session->local_client;
	nsession->identity_peer = session->identity_peer;
	nsession->source_key = session->source_key;
	session->source_key = NULL;
	nsession->conn_counted = session->conn_counted;
	session->conn_counted = FALSE;
	nsession->ctx = session->ctx;
	nsession->worker = session->worker;
	nsession->pool = rspamd_mempool_new_short_lived("proxy");
	nsession->client_sock = session->client_sock;
	session->client_sock = -1;
	nsession->mirror_conns = g_ptr_array_sized_new(nsession->ctx->mirrors->len);
	nsession->flags = session->flags;

	/* Deep copy ESMTP arguments to avoid use-after-free */
	if (session->mail_esmtp_args) {
		nsession->mail_esmtp_args = g_hash_table_ref(session->mail_esmtp_args);
		if (nsession->mail_esmtp_args) {
			rspamd_mempool_add_destructor(nsession->pool,
										  (rspamd_mempool_destruct_t) g_hash_table_unref,
										  nsession->mail_esmtp_args);
		}
	}

	if (session->rcpt_esmtp_args) {
		nsession->rcpt_esmtp_args = proxy_rcpt_esmtp_args_dup(session->rcpt_esmtp_args);
		if (nsession->rcpt_esmtp_args) {
			rspamd_mempool_add_destructor(nsession->pool,
										  (rspamd_mempool_destruct_t) proxy_rcpt_esmtp_args_free,
										  nsession->rcpt_esmtp_args);
		}
	}

	REF_INIT_RETAIN(nsession, proxy_session_dtor);

	if (nsession->ctx->sessions_cache) {
		rspamd_worker_session_cache_add(nsession->ctx->sessions_cache,
										nsession->pool->tag.uid, &nsession->ref.refcount, nsession);
	}

	return nsession;
}

/*
 * Message source controls that make rspamd read an object of the client's
 * choosing instead of the request body.
 *
 * `File` and `Path` are aliases of each other and they are consumed by the
 * proxy itself; `Shm*` are reserved hop-by-hop headers that only ever have a
 * meaning between the two ends of one connection and that are regenerated by
 * the HTTP layer for the upstream connection.
 *
 * Note that a query argument is turned into a request header by
 * rspamd_protocol_handle_url() at the *upstream*, so the URL has to be
 * sanitised as thoroughly as the headers are.
 */
static const char *proxy_privileged_file_args[] = {"File", "Path"};
static const char *proxy_privileged_shm_args[] = {"Shm", "Shm-Offset",
												  "Shm-Length"};

/*
 * Tells whether a query segment ("key", "key=value" or "key=") names one of
 * the arguments. The key is url-decoded and compared ignoring case, and it
 * ends at the first NUL byte: an older upstream turns each key into a header
 * name with strlen(), so `File%00x` is the header `File` there. The decoder
 * writes nothing for a malformed escape, so a raw key can be much longer
 * than the name it decodes to and has to be decoded in full.
 */
struct proxy_query_names {
	const char **names;
	unsigned int nnames;
};

/* The predicate for a list of names */
static gboolean
proxy_query_key_is_named(const char *key, gsize len, gpointer ud)
{
	const struct proxy_query_names *qn = ud;
	unsigned int i;

	for (i = 0; i < qn->nnames; i++) {
		if (strlen(qn->names[i]) == len &&
			g_ascii_strncasecmp(key, qn->names[i], len) == 0) {
			return TRUE;
		}
	}

	return FALSE;
}

/*
 * The same for any predicate over the decoded key
 */
static gboolean
proxy_query_segment_matches(const char *seg, gsize seg_len,
							proxy_query_key_pred_t pred, gpointer ud)
{
	/* A key never starts with '=' here, as in the query parser */
	const char *eq = seg_len > 1 ? memchr(seg + 1, '=', seg_len - 1) : NULL;
	gsize klen = eq ? (gsize) (eq - seg) : seg_len;
	char kbuf[64], *key = kbuf;
	gboolean found;
	const char *nul;
	gsize dlen;

	if (seg_len == 0) {
		return FALSE;
	}

	if (klen > sizeof(kbuf)) {
		/* The decoder never makes the key longer */
		key = g_malloc(klen);
	}

	dlen = rspamd_url_decode(key, seg, klen);
	nul = memchr(key, '\0', dlen);

	if (nul != NULL) {
		dlen = nul - key;
	}

	found = pred(key, dlen, ud);

	if (key != kbuf) {
		g_free(key);
	}

	return found;
}

/* Same matching as above over a whole query string */
static gboolean
proxy_query_has_arg(const char *seg, const char *end,
					const char **names, unsigned int nnames)
{
	struct proxy_query_names qn = {.names = names, .nnames = nnames};

	while (seg < end) {
		const char *amp = memchr(seg, '&', end - seg);
		const char *seg_end = amp ? amp : end;

		if (proxy_query_segment_matches(seg, seg_end - seg,
										proxy_query_key_is_named, &qn)) {
			return TRUE;
		}

		seg = amp ? amp + 1 : end;
	}

	return FALSE;
}

/*
 * Removes the named query arguments from msg->url. Names are matched by
 * proxy_query_segment_matches(): the key is url-decoded, cut at the first NUL
 * and compared ignoring case. Everything that stays is copied byte for byte
 * from the original URL. The decoded values must never be written back: a
 * decoded '&',
 * '=', space or CR/LF would turn into a new argument, or into a new header
 * line, at the upstream. Does nothing at all unless one of the arguments is
 * really there. The URL has to be parsed by the caller (with is_connect = 0).
 */
static void
proxy_drop_query_args_pred(struct rspamd_http_message *msg,
						   const struct http_parser_url *u,
						   proxy_query_key_pred_t pred, gpointer ud)
{
	const char *url, *seg, *end;
	rspamd_fstring_t *new_url;
	gboolean dropped = FALSE, kept = FALSE;

	if (!(u->field_set & (1 << UF_QUERY)) || u->field_data[UF_QUERY].off == 0) {
		return;
	}

	url = RSPAMD_FSTRING_DATA(msg->url);
	seg = url + u->field_data[UF_QUERY].off;
	end = seg + u->field_data[UF_QUERY].len;

	/*
	 * UF_QUERY.off addresses the first byte *after* the '?', so the prefix has
	 * to stop one byte short of it: copying up to `off` would keep the original
	 * delimiter and the one appended below would produce a second one.
	 */
	new_url = rspamd_fstring_new_init(url, u->field_data[UF_QUERY].off - 1);
	new_url = rspamd_fstring_append(new_url, "?", 1);

	while (seg < end) {
		const char *amp = memchr(seg, '&', end - seg);
		const char *seg_end = amp ? amp : end;
		gsize seg_len = seg_end - seg;
		gboolean skip = FALSE;

		if (seg_len > 0) {
			skip = proxy_query_segment_matches(seg, seg_len, pred, ud);

			if (skip) {
				dropped = TRUE;
			}
			else {
				if (kept) {
					new_url = rspamd_fstring_append(new_url, "&", 1);
				}

				new_url = rspamd_fstring_append(new_url, seg, seg_len);
				kept = TRUE;
			}
		}

		seg = amp ? amp + 1 : end;
	}

	if (!dropped) {
		rspamd_fstring_free(new_url);

		return;
	}

	if (!kept) {
		/* Nothing is left, so the '?' goes as well */
		rspamd_fstring_erase(new_url, new_url->len - 1, 1);
	}

	rspamd_fstring_free(msg->url);
	msg->url = new_url;
}

static void
proxy_drop_query_args(struct rspamd_http_message *msg,
					  const struct http_parser_url *u,
					  const char **names, unsigned int nnames)
{
	struct proxy_query_names qn = {.names = names, .nnames = nnames};

	proxy_drop_query_args_pred(msg, u, proxy_query_key_is_named, &qn);
}

static void
proxy_strip_query_args_pred(struct rspamd_http_message *msg,
							proxy_query_key_pred_t pred, gpointer ud)
{
	struct http_parser_url u;

	if (msg->url == NULL || msg->url->len == 0) {
		return;
	}

	if (http_parser_parse_url(RSPAMD_FSTRING_DATA(msg->url),
							  RSPAMD_FSTRING_LEN(msg->url), 0, &u) != 0) {
		return;
	}

	proxy_drop_query_args_pred(msg, &u, pred, ud);
}

static void
proxy_strip_query_args(struct rspamd_http_message *msg,
					   const char **names, unsigned int nnames)
{
	struct proxy_query_names qn = {.names = names, .nnames = nnames};

	proxy_strip_query_args_pred(msg, proxy_query_key_is_named, &qn);
}

/*
 * Ingress sanitiser for the privileged message source controls.
 *
 * Called on the client message before anything is forwarded or scanned, and
 * before proxy_check_file() may open anything at all.
 *
 * Query arguments never carry a privileged control, whatever the transport: a
 * query string is all that a forged or redirected GET can set, so File/Path
 * there are a hard error (400) and the reserved Shm* ones are dropped.
 *
 * When this connection is not permitted to use privileged inputs:
 *
 *  - a File/Path header is a hard error (400), the named object is never
 *    opened, mapped nor stat'ed;
 *  - the reserved Shm* headers are removed, so that a client can never
 *    override the values that the proxy generates itself.
 *
 * The decision comes from the accepted transport only, never from the request.
 */
static gboolean
proxy_sanitize_privileged_inputs(struct rspamd_http_message *msg,
								 struct rspamd_proxy_session *session,
								 int *err_code, const char **err_status)
{
	unsigned int i;
	struct http_parser_url u;
	gboolean has_file_arg = FALSE;

	proxy_strip_query_args(msg, proxy_privileged_shm_args,
						   G_N_ELEMENTS(proxy_privileged_shm_args));

	if (msg->url != NULL && msg->url->len > 0 &&
		http_parser_parse_url(RSPAMD_FSTRING_DATA(msg->url),
							  RSPAMD_FSTRING_LEN(msg->url), 0, &u) == 0 &&
		(u.field_set & (1 << UF_QUERY))) {
		const char *query = RSPAMD_FSTRING_DATA(msg->url) +
							u.field_data[UF_QUERY].off;

		if (proxy_query_has_arg(query, query + u.field_data[UF_QUERY].len,
								proxy_privileged_file_args,
								G_N_ELEMENTS(proxy_privileged_file_args))) {
			msg_info_session("deny file message source query argument from "
							 "%s: file inputs must be passed as request headers",
							 rspamd_inet_address_to_string_pretty(session->client_addr));
			*err_code = 400;
			*err_status = "File and shm message sources are not allowed "
						  "as query arguments";

			return FALSE;
		}
	}

	if (session->allow_file_shm) {
		return TRUE;
	}

	/*
	 * rspamd_http_message_remove_header() drops every instance of a header at
	 * once (all of the duplicates live in a single list), but loop anyway so
	 * that a client supplied duplicate can never survive here
	 */
	for (i = 0; i < G_N_ELEMENTS(proxy_privileged_shm_args); i++) {
		while (rspamd_http_message_remove_header(msg,
												 proxy_privileged_shm_args[i])) {
			/* Keep removing */
		}
	}

	for (i = 0; i < G_N_ELEMENTS(proxy_privileged_file_args); i++) {
		if (rspamd_http_message_find_header(msg,
											proxy_privileged_file_args[i])) {
			has_file_arg = TRUE;
			break;
		}
	}

	if (has_file_arg) {
		msg_info_session("deny file message source from %s: this connection is "
						 "not permitted to use privileged inputs; set "
						 "`allow_file_and_shm_inputs = true` for this worker if "
						 "all of its clients are trusted",
						 rspamd_inet_address_to_string_pretty(session->client_addr));
		*err_code = 400;
		*err_status = "File and shm message sources are not allowed";

		return FALSE;
	}

	return TRUE;
}

static gboolean
proxy_check_file(struct rspamd_http_message *msg,
				 struct rspamd_proxy_session *session)
{
	const rspamd_ftok_t *tok;
	char *file_str;

	if (!session->allow_file_shm) {
		/*
		 * Privileged inputs have already been refused by
		 * proxy_sanitize_privileged_inputs(), so there is nothing left to map
		 * here. Guard it once more so that no path can ever reach
		 * rspamd_file_xmap() without the capability.
		 */
		return TRUE;
	}

	/*
	 * Only the header form exists: a `File` query argument has been refused by
	 * proxy_sanitize_privileged_inputs() on every transport
	 */
	tok = rspamd_http_message_find_header(msg, "File");

	if (tok) {
		file_str = rspamd_mempool_ftokdup(session->pool, tok);
		session->map = rspamd_file_xmap(file_str, PROT_READ, &session->map_len,
										TRUE);

		if (session->map == NULL) {
			if (session->map_len != 0) {
				msg_err_session("cannot map %s: %s", file_str,
								strerror(errno));

				return FALSE;
			}
		}
		/* Remove header after processing */
		rspamd_http_message_remove_header(msg, "File");
		session->fname = file_str;
	}

	return TRUE;
}

/*
 * Shared memory forwarding (and the `File` handover that goes with it) hands
 * the upstream a name that it will open on its own, so it may only be used
 * when the upstream transport itself is protected:
 *
 *  - a unix socket, which is guarded by the filesystem permissions, as long as
 *    the backend is declared `local` or privileged inputs are enabled;
 *  - a strict loopback peer, as long as privileged inputs are enabled.
 *
 * Note that `local` alone is deliberately not sufficient for a TCP upstream any
 * more: it used to let the proxy hand a shared memory name (or a file name of
 * the client's choosing) to an arbitrary remote host, and
 * rspamd_inet_address_is_local() was not a loopback test at all as it also
 * accepted link local and site local addresses.
 *
 * The very same rule applies to encrypted and to unencrypted upstreams: an
 * encrypted message never carries a shared body anyway (the HTTP layer detaches
 * it), so this only ever removes the `File` header there.
 */
static gboolean
rspamd_proxy_upstream_allows_shm(struct rspamd_proxy_session *session,
								 gboolean backend_local,
								 const rspamd_inet_addr_t *addr)
{
	if (addr == NULL) {
		return FALSE;
	}

	if (rspamd_inet_address_get_af(addr) == AF_UNIX) {
		return backend_local || session->ctx->allow_file_and_shm_inputs;
	}

	return rspamd_worker_addr_is_loopback(addr) &&
		   session->ctx->allow_file_and_shm_inputs;
}

/*
 * An inline body is read into memory by the upstream, so it must obey the
 * configured message size limit. A body that came from the request itself is
 * already bounded by rspamd_http_connection_set_max_size(), a mapped file is
 * not bounded by anything, hence this check.
 */
static gboolean
proxy_inline_body_fits(struct rspamd_proxy_session *session, gsize len)
{
	gsize max_message = session->ctx->cfg ? session->ctx->cfg->max_message : 0;

	if (max_message > 0 && len > max_message) {
		return FALSE;
	}

	return TRUE;
}

static void
proxy_backend_mirror_error_handler(struct rspamd_http_connection *conn, GError *err)
{
	struct rspamd_proxy_backend_connection *bk_conn = conn->ud;
	struct rspamd_proxy_session *session;

	session = bk_conn->s;
	msg_info_session("abnormally closing connection from backend: %s:%s, "
					 "error: %e",
					 bk_conn->name,
					 rspamd_inet_address_to_string_pretty(
						 rspamd_upstream_addr_cur(bk_conn->up)),
					 err);

	if (err) {
		bk_conn->err = rspamd_mempool_strdup(session->pool, err->message);
	}

	rspamd_upstream_fail(bk_conn->up, FALSE, err ? err->message : "unknown");

	proxy_backend_close_connection(bk_conn);
	REF_RELEASE(bk_conn->s);
}

static int
proxy_backend_mirror_finish_handler(struct rspamd_http_connection *conn,
									struct rspamd_http_message *msg)
{
	struct rspamd_proxy_backend_connection *bk_conn = conn->ud;
	struct rspamd_proxy_session *session;
	const rspamd_ftok_t *orig_ct;
	const rspamd_ftok_t *conn_hdr;
	gboolean is_keepalive = FALSE;

	session = bk_conn->s;

	proxy_request_decompress(msg, session->ctx->cfg->max_message);
	orig_ct = rspamd_http_message_find_header(msg, "Content-Type");

	if (!proxy_backend_parse_results(session, bk_conn, session->ctx->lua_state,
									 bk_conn->parser_from_ref, msg, NULL, orig_ct)) {
		msg_warn_session("cannot parse results from the mirror backend %s:%s",
						 bk_conn->name,
						 rspamd_inet_address_to_string(
							 rspamd_upstream_addr_cur(bk_conn->up)));
		bk_conn->err = "cannot parse ucl";
	}

	msg_info_session("finished mirror connection to %s; HTTP code: %d",
					 bk_conn->name, msg->code);
	rspamd_upstream_ok(bk_conn->up);

	/* Check if we can use keepalive */
	conn_hdr = rspamd_http_message_find_header(msg, "Connection");
	if (conn_hdr) {
		if (rspamd_substring_search_caseless(conn_hdr->begin, conn_hdr->len,
											 "keep-alive", 10) != -1) {
			is_keepalive = TRUE;
		}
	}

	if (is_keepalive && (session->flags & RSPAMD_PROXY_SESSION_FLAG_USE_KEEPALIVE) &&
		bk_conn->up && session->ctx->http_ctx) {
		/* Store connection in keepalive pool */
		const char *up_name = rspamd_upstream_name(bk_conn->up);
		if (up_name) {
			rspamd_http_context_prepare_keepalive(session->ctx->http_ctx,
												  conn, rspamd_upstream_addr_cur(bk_conn->up),
												  up_name, FALSE);
			rspamd_http_context_push_keepalive(session->ctx->http_ctx,
											   conn, msg, session->ctx->event_loop);

			msg_debug_session("pushed mirror connection to %s to keepalive pool",
							  bk_conn->name);

			/* Mark connection as closed without actually closing it */
			bk_conn->flags |= RSPAMD_BACKEND_CLOSED;
			REF_RELEASE(bk_conn->s);
			return 0;
		}
	}

	proxy_backend_close_connection(bk_conn);
	REF_RELEASE(bk_conn->s);

	return 0;
}

static void
proxy_open_mirror_connections(struct rspamd_proxy_session *session)
{
	double coin;
	struct rspamd_http_mirror *m;
	unsigned int i;
	struct rspamd_proxy_backend_connection *bk_conn;
	struct rspamd_http_message *msg;
	GError *err = NULL;
	const rspamd_inet_addr_t *keepalive_addr;

	coin = rspamd_random_double();

	for (i = 0; i < session->ctx->mirrors->len; i++) {
		m = g_ptr_array_index(session->ctx->mirrors, i);

		if (m->prob < coin) {
			/* No luck */
			continue;
		}

		/* Check if we can use keepalive for this mirror */
		if (m->keepalive && session->ctx->http_ctx) {
			const char *up_name = NULL;
			unsigned int port = 0;

			/* Try to find a keepalive connection */
			if (m->u) {
				struct upstream *up = rspamd_upstream_get(m->u,
														  RSPAMD_UPSTREAM_ROUND_ROBIN, NULL, 0);
				if (up) {
					up_name = rspamd_upstream_name(up);
					port = rspamd_inet_address_get_port(rspamd_upstream_addr_cur(up));
				}
			}

			if (up_name) {
				keepalive_addr = rspamd_http_context_has_keepalive(
					session->ctx->http_ctx, up_name, port, m->ssl);

				if (keepalive_addr) {
					/* We found a keepalive connection, use it */
					struct rspamd_http_connection *conn;

					/*
					 * If this upstream may not receive a shared body then the
					 * mapped file has to be forwarded inline, which is only
					 * possible within the configured message size limit.
					 * Checked before anything is checked out of the keepalive
					 * pool, so that skipping the mirror is free.
					 */
					if (session->fname &&
						!rspamd_proxy_upstream_allows_shm(session, m->local,
														  keepalive_addr) &&
						!proxy_inline_body_fits(session, session->map_len)) {
						msg_warn_session("skip mirror %s: cannot forward a %uz "
										 "bytes file inline, the limit is %uz bytes",
										 m->name, session->map_len,
										 session->ctx->cfg->max_message);

						continue;
					}

					conn = rspamd_http_context_check_keepalive(
						session->ctx->http_ctx,
						(rspamd_inet_addr_t *) keepalive_addr,
						up_name,
						m->ssl);

					if (conn) {
						/* We have a keepalive connection, set it up */
						bk_conn = rspamd_mempool_alloc0(session->pool, sizeof(*bk_conn));
						bk_conn->s = session;
						bk_conn->name = m->name;
						bk_conn->timeout = m->timeout;

						if (m->follow_master) {
							bk_conn->flags |= RSPAMD_BACKEND_FOLLOW_MASTER;
							bk_conn->timeout = session->ctx->timeout;
						}

						bk_conn->parser_from_ref = m->parser_from_ref;
						bk_conn->parser_to_ref = m->parser_to_ref;
						bk_conn->backend_conn = conn;
						bk_conn->backend_sock = conn->fd;

						msg = rspamd_http_connection_copy_msg(session->client_message, &err);

						if (msg == NULL) {
							msg_err_session("cannot copy message to send to a mirror %s: %e",
											m->name, err);
							if (err) {
								g_error_free(err);
							}
							/* Taken from the pool for nothing: it is ours to close */
							rspamd_http_connection_unref(conn);
							bk_conn->backend_conn = NULL;
							continue;
						}

						if (up_name) {
							rspamd_http_message_remove_header(msg, "Host");
							rspamd_http_message_add_header(msg, "Host", up_name);
						}
						rspamd_http_message_remove_header(msg, "Connection");
						rspamd_http_message_add_header(msg, "Connection", "keep-alive");

						if (msg->url->len == 0) {
							msg->url = rspamd_fstring_append(msg->url, "/check", strlen("/check"));
						}

						struct rspamd_identity_peer id_peer;
						gboolean ip_trusted;

						/* The same gate as on the way to the master */
						ip_trusted = proxy_gate_request(session, msg,
														m->extra_headers,
														&id_peer);
						proxy_add_upstream_headers(msg, m->settings_id,
												   m->extra_headers);
						proxy_add_hop_header(msg, &id_peer);

						/* Add log tag header based on mirror's configuration */
						rspamd_proxy_add_log_tag_header(msg, session, m->log_tag_type);

						/* Add/overwrite IP header with the actual client IP */
						proxy_add_client_ip_header(msg, session, ip_trusted);

						/* Set handlers for the connection */
						conn->error_handler = proxy_backend_mirror_error_handler;
						conn->finish_handler = proxy_backend_mirror_finish_handler;
						conn->ud = bk_conn;

						if (m->key) {
							msg->peer_key = rspamd_pubkey_ref(m->key);
						}

						if (rspamd_proxy_upstream_allows_shm(session, m->local,
															 keepalive_addr)) {
							if (session->fname) {
								rspamd_http_message_add_header(msg, "File", session->fname);
							}

							rspamd_http_connection_write_message_shared(conn,
																		msg, up_name,
																		NULL, bk_conn,
																		bk_conn->timeout);
						}
						else {
							if (session->fname) {
								rspamd_http_message_drop_shared_body(msg);
								rspamd_http_message_set_body(msg, session->map, session->map_len);
							}

							if (m->compress) {
								proxy_request_compress(msg);

								if (session->client_milter_conn) {
									rspamd_http_message_add_header(msg, "Content-Type",
																   "application/octet-stream");
								}
							}
							else {
								if (session->client_milter_conn) {
									rspamd_http_message_add_header(msg, "Content-Type",
																   "text/plain");
								}
							}

							rspamd_http_connection_write_message(conn,
																 msg, up_name, NULL, bk_conn,
																 bk_conn->timeout);
						}

						g_ptr_array_add(session->mirror_conns, bk_conn);
						REF_RETAIN(session);
						msg_info_session("send request to %s (using keepalive)", m->name);

						/*
						 * We have found the existing keepalive connection, so we can
						 * process another mirror
						 */
						continue;
					}
				}
			}
		}

		/* Non-keepalive connection */

		bk_conn = rspamd_mempool_alloc0(session->pool,
										sizeof(*bk_conn));
		bk_conn->s = session;
		bk_conn->name = m->name;
		bk_conn->timeout = m->timeout;

		if (m->follow_master) {
			bk_conn->flags |= RSPAMD_BACKEND_FOLLOW_MASTER;
			bk_conn->timeout = session->ctx->timeout;
		}

		bk_conn->up = rspamd_upstream_get(m->u,
										  RSPAMD_UPSTREAM_ROUND_ROBIN, NULL, 0);
		bk_conn->parser_from_ref = m->parser_from_ref;
		bk_conn->parser_to_ref = m->parser_to_ref;

		if (bk_conn->up == NULL) {
			msg_err_session("cannot select upstream for %s", m->name);
			continue;
		}

		const rspamd_inet_addr_t *up_addr = rspamd_upstream_addr_next(bk_conn->up);
		gboolean mirror_allows_shm = rspamd_proxy_upstream_allows_shm(session,
																	  m->local,
																	  up_addr);

		/*
		 * A mapped file that cannot be handed over as a shared body has to be
		 * forwarded inline, which is only possible within the configured
		 * message size limit. Checked before connecting, so that skipping the
		 * mirror costs nothing.
		 */
		if (session->fname && !mirror_allows_shm &&
			!proxy_inline_body_fits(session, session->map_len)) {
			msg_warn_session("skip mirror %s: cannot forward a %uz bytes file "
							 "inline, the limit is %uz bytes",
							 m->name, session->map_len,
							 session->ctx->cfg->max_message);
			rspamd_upstream_release(bk_conn->up);

			continue;
		}

		bk_conn->backend_sock = rspamd_inet_address_connect(up_addr,
															SOCK_STREAM, TRUE);

		if (bk_conn->backend_sock == -1) {
			msg_err_session("cannot connect upstream for %s", m->name);
			rspamd_upstream_fail(bk_conn->up, TRUE, strerror(errno));
			continue;
		}

		msg = rspamd_http_connection_copy_msg(session->client_message, &err);

		if (msg == NULL) {
			msg_err_session("cannot copy message to send to a mirror %s: %e",
							m->name, err);
			if (err) {
				g_error_free(err);
			}
			/* Selection happened but no request will be sent: retire the
			 * inflight counter so P2C scoring isn't skewed by abandoned
			 * picks. */
			rspamd_upstream_release(bk_conn->up);
			continue;
		}

		const char *up_name = rspamd_upstream_name(bk_conn->up);

		if (up_name) {
			rspamd_http_message_remove_header(msg, "Host");
			rspamd_http_message_add_header(msg, "Host", up_name);
		}
		rspamd_http_message_remove_header(msg, "Connection");
		rspamd_http_message_add_header(msg, "Connection",
									   m->keepalive ? "keep-alive" : "close");

		if (msg->url->len == 0) {
			msg->url = rspamd_fstring_append(msg->url, "/check", strlen("/check"));
		}

		struct rspamd_identity_peer id_peer;
		gboolean ip_trusted;

		/* The same gate as on the way to the master */
		ip_trusted = proxy_gate_request(session, msg, m->extra_headers, &id_peer);
		proxy_add_upstream_headers(msg, m->settings_id, m->extra_headers);
		proxy_add_hop_header(msg, &id_peer);

		/* Add log tag header based on mirror's configuration */
		rspamd_proxy_add_log_tag_header(msg, session, m->log_tag_type);

		/* Add/overwrite IP header with the actual client IP */
		proxy_add_client_ip_header(msg, session, ip_trusted);

		unsigned int http_opts = RSPAMD_HTTP_CLIENT_SIMPLE;

		if (m->ssl) {
			http_opts |= RSPAMD_HTTP_CLIENT_SSL;
		}

		bk_conn->backend_conn = rspamd_http_connection_new_client_socket(
			session->ctx->http_ctx,
			NULL,
			proxy_backend_mirror_error_handler,
			proxy_backend_mirror_finish_handler,
			http_opts,
			bk_conn->backend_sock);

		if (bk_conn->backend_conn &&
			(session->flags & RSPAMD_PROXY_SESSION_FLAG_USE_KEEPALIVE)) {
			/*
			 * With keepalive nobody closes the socket by hand: the
			 * connection may be in the pool, which only drops its
			 * reference. The connection closes it when it is freed
			 */
			rspamd_http_connection_own_socket(bk_conn->backend_conn);
		}

		if (m->key) {
			msg->peer_key = rspamd_pubkey_ref(m->key);
		}

		if (mirror_allows_shm) {

			if (session->fname) {
				rspamd_http_message_add_header(msg, "File", session->fname);
			}

			rspamd_http_connection_write_message_shared(bk_conn->backend_conn,
														msg, rspamd_upstream_name(bk_conn->up), NULL, bk_conn,
														bk_conn->timeout);
		}
		else {
			if (session->fname) {
				rspamd_http_message_drop_shared_body(msg);
				rspamd_http_message_set_body(msg, session->map, session->map_len);
			}

			if (m->compress) {
				proxy_request_compress(msg);

				if (session->client_milter_conn) {
					rspamd_http_message_add_header(msg, "Content-Type",
												   "application/octet-stream");
				}
			}
			else {
				if (session->client_milter_conn) {
					rspamd_http_message_add_header(msg, "Content-Type",
												   "text/plain");
				}
			}

			rspamd_http_connection_write_message(bk_conn->backend_conn,
												 msg, rspamd_upstream_name(bk_conn->up), NULL, bk_conn,
												 bk_conn->timeout);
		}

		g_ptr_array_add(session->mirror_conns, bk_conn);
		REF_RETAIN(session);
		msg_info_session("send request to %s", m->name);
	}
}

static void
proxy_client_write_error(struct rspamd_proxy_session *session, int code,
						 const char *status)
{
	struct rspamd_http_message *reply;

	if (session->client_milter_conn) {
		/* Complete this message just like a successful scan: move the transport
		 * to a fresh session before retiring this message and its mirrors. */
		struct rspamd_proxy_session *nsession = proxy_session_refresh(session);
		rspamd_milter_send_tempfail(nsession->client_milter_conn);
		proxy_close_follow_master_mirrors(session);
		REF_RELEASE(session);
	}
	else {
		reply = rspamd_http_new_message(HTTP_RESPONSE);

		switch (code) {
		case ETIMEDOUT:
			reply->code = 504;
			reply->status = RSPAMD_FSTRING_LIT("Gateway timeout");
			break;
		case ECONNRESET:
		case ECONNABORTED:
			reply->code = 502;
			reply->status = RSPAMD_FSTRING_LIT("Gateway connection reset");
			break;
		case ECONNREFUSED:
			reply->code = 502;
			reply->status = RSPAMD_FSTRING_LIT("Gateway connection refused");
			break;
		default:
			if (code >= 300) {
				/* Likely HTTP error */
				reply->code = code;
				reply->status = rspamd_fstring_new_init(status, strlen(status));
			}
			else {
				reply->code = 502;
				reply->status = RSPAMD_FSTRING_LIT("Unknown gateway error: ");
				reply->status = rspamd_fstring_append(reply->status,
													  status, strlen(status));
			}
			break;
		}

		rspamd_http_connection_write_message(session->client_conn,
											 reply, NULL, NULL, session,
											 session->ctx->timeout);
	}
}

static void
proxy_close_follow_master_mirrors(struct rspamd_proxy_session *session)
{
	if (session->mirror_conns == NULL) {
		return;
	}

	for (unsigned int i = 0; i < session->mirror_conns->len; i++) {
		struct rspamd_proxy_backend_connection *bk_conn =
			g_ptr_array_index(session->mirror_conns, i);

		if (bk_conn && (bk_conn->flags & RSPAMD_BACKEND_FOLLOW_MASTER) &&
			!(bk_conn->flags & RSPAMD_BACKEND_CLOSED)) {
			msg_debug_session("closing follow_master mirror %s", bk_conn->name);
			proxy_backend_close_connection(bk_conn);
			REF_RELEASE(session);
		}
	}
}

static void
proxy_backend_master_error_handler(struct rspamd_http_connection *conn, GError *err)
{
	struct rspamd_proxy_backend_connection *bk_conn = conn->ud;
	struct rspamd_proxy_session *session;

	session = bk_conn->s;
	session->retries++;
	msg_info_session("abnormally closing connection from backend: %s, error: %e,"
					 " retries left: %d",
					 session->master_conn->up ? rspamd_inet_address_to_string_pretty(
													rspamd_upstream_addr_cur(session->master_conn->up))
											  : "self-scan",
					 err,
					 session->ctx->max_retries - session->retries);

	/* Return reserved tokens on error (token bucket load balancing) */
	if (bk_conn->reserved_tokens > 0 && bk_conn->up) {
		rspamd_upstream_return_tokens(bk_conn->up, bk_conn->reserved_tokens, FALSE);
		bk_conn->reserved_tokens = 0;
	}

	rspamd_upstream_fail(bk_conn->up, FALSE, err ? err->message : "unknown");
	proxy_backend_close_connection(session->master_conn);

	if (session->ctx->max_retries > 0 &&
		session->retries >= session->ctx->max_retries) {
		msg_err_session("cannot connect to upstream, maximum retries "
						"has been reached: %d",
						session->retries);
		/* Close follow_master mirrors since master is done */
		proxy_close_follow_master_mirrors(session);
		/* Terminate session immediately */
		if (err) {
			proxy_client_write_error(session, err->code, err->message);
		}
		else {
			proxy_client_write_error(session, 503, "Unknown error after no retries left");
		}
	}
	else {
		/* proxy_send_master_message owns terminal error completion. It can
		 * retire session, so do not touch it again when it returns FALSE. */
		if (proxy_send_master_message(session)) {
			msg_info_session("retry connection to: %s"
							 " retries left: %d",
							 session->master_conn->up ? rspamd_inet_address_to_string(
															rspamd_upstream_addr_cur(session->master_conn->up))
													  : "self-scan",
							 session->ctx->max_retries - session->retries);
		}
	}
}

static int
proxy_backend_master_finish_handler(struct rspamd_http_connection *conn,
									struct rspamd_http_message *msg)
{
	struct rspamd_proxy_backend_connection *bk_conn = conn->ud;
	struct rspamd_proxy_session *session, *nsession;
	rspamd_fstring_t *reply;
	const rspamd_ftok_t *orig_ct;
	const rspamd_ftok_t *conn_hdr;
	goffset body_offset = -1;
	gboolean is_keepalive = FALSE;

	session = bk_conn->s;
	rspamd_http_connection_steal_msg(session->master_conn->backend_conn);
	proxy_request_decompress(msg, session->ctx->cfg->max_message);

	/*
	 * These are likely set by an http library, so we will double these headers
	 * if they are not removed
	 */
	rspamd_http_message_remove_header(msg, "Content-Length");
	rspamd_http_message_remove_header(msg, "Connection");
	rspamd_http_message_remove_header(msg, "Date");
	rspamd_http_message_remove_header(msg, "Server");
	rspamd_http_message_remove_header(msg, "Key");
	/* The body is already de-chunked and the framing is ours */
	rspamd_http_message_remove_header(msg, "Transfer-Encoding");
	rspamd_http_message_remove_header(msg, "Trailer");
	rspamd_http_message_remove_header(msg, "TE");
	rspamd_http_message_remove_header(msg, "Upgrade");
	rspamd_http_message_remove_header(msg, "HTTP2-Settings");
	rspamd_http_message_remove_header(msg, "Proxy-Connection");
	orig_ct = rspamd_http_message_find_header(msg, "Content-Type");

	/* Check if we can use keepalive */
	conn_hdr = rspamd_http_message_find_header(msg, "Connection");
	if (conn_hdr) {
		if (rspamd_substring_search_caseless(conn_hdr->begin, conn_hdr->len,
											 "keep-alive", 10) != -1) {
			is_keepalive = TRUE;
		}
	}

	rspamd_http_connection_reset(session->master_conn->backend_conn);

	if (!proxy_backend_parse_results(session, bk_conn, session->ctx->lua_state,
									 bk_conn->parser_from_ref, msg, &body_offset, orig_ct)) {
		msg_warn_session("cannot parse results from the master backend");
	}


	if (session->legacy_support > LEGACY_SUPPORT_NO) {
		/* We need to reformat ucl to fit with legacy spamc protocol */
		if (bk_conn->results) {
			reply = rspamd_fstring_new();

			if (session->legacy_support == LEGACY_SUPPORT_SPAMC) {
				rspamd_ucl_tospamc_output(bk_conn->results, &reply);
				msg->flags |= RSPAMD_HTTP_FLAG_SPAMC;
			}
			else {
				rspamd_ucl_torspamc_output(bk_conn->results, &reply);
			}

			rspamd_http_message_set_body_from_fstring_steal(msg, reply);
			msg->method = HTTP_SYMBOLS;
		}
		else {
			msg_warn_session("cannot parse results from the master backend, "
							 "return them as is");
		}
	}

	/* Return reserved tokens on success (token bucket load balancing) */
	if (bk_conn->reserved_tokens > 0 && bk_conn->up) {
		rspamd_upstream_return_tokens(bk_conn->up, bk_conn->reserved_tokens, TRUE);
		bk_conn->reserved_tokens = 0;
	}

	rspamd_upstream_ok(bk_conn->up);

	/* Handle keepalive for master connection */
	if (is_keepalive && (session->flags & RSPAMD_PROXY_SESSION_FLAG_USE_KEEPALIVE) &&
		bk_conn->up && session->ctx->http_ctx) {
		/* Store connection in keepalive pool */
		const char *up_name = rspamd_upstream_name(bk_conn->up);
		if (up_name) {
			rspamd_http_context_prepare_keepalive(session->ctx->http_ctx,
												  conn, rspamd_upstream_addr_cur(bk_conn->up),
												  up_name, FALSE);

			/* We'll push to keepalive pool after we're done with the response */
			msg_debug_session("will push master connection to %s to keepalive pool",
							  up_name);
		}
	}

	if (session->client_milter_conn) {
		nsession = proxy_session_refresh(session);

		if (bk_conn->body_data && bk_conn->body_len > 0) {
			/* Body extracted from multipart response (v3) */
			rspamd_milter_send_task_results(nsession->client_milter_conn,
											session->master_conn->results,
											bk_conn->body_data,
											bk_conn->body_len);
		}
		else if (body_offset > 0) {
			rspamd_milter_send_task_results(nsession->client_milter_conn,
											session->master_conn->results,
											msg->body_buf.begin + body_offset,
											msg->body_buf.len - body_offset);
		}
		else {
			rspamd_milter_send_task_results(nsession->client_milter_conn,
											session->master_conn->results, NULL, 0);
		}

		/* Push to keepalive if needed */
		if (is_keepalive && (session->flags & RSPAMD_PROXY_SESSION_FLAG_USE_KEEPALIVE) &&
			bk_conn->up && session->ctx->http_ctx) {
			const char *up_name = rspamd_upstream_name(bk_conn->up);
			if (up_name) {
				rspamd_http_context_push_keepalive(session->ctx->http_ctx,
												   conn, msg, session->ctx->event_loop);

				/* Mark connection as closed without actually closing it */
				bk_conn->flags |= RSPAMD_BACKEND_CLOSED;
			}
		}

		proxy_close_follow_master_mirrors(session);
		REF_RELEASE(session);
		rspamd_http_message_free(msg);
	}
	else {
		const char *passed_ct = NULL;

		if (orig_ct) {
			passed_ct = rspamd_mempool_ftokdup(session->pool, orig_ct);
			/* Remove original */
			rspamd_http_message_remove_header(msg, "Content-Type");
		}

		/* Clear any compression headers from backend response */
		rspamd_http_message_remove_header(msg, COMPRESSION_HEADER);
		rspamd_http_message_remove_header(msg, CONTENT_ENCODING_HEADER);

		/* Compress response only if client supports compression and it's not a milter session */
		if (!session->client_milter_conn &&
			(session->flags & RSPAMD_PROXY_SESSION_FLAG_CLIENT_SUPPORTS_COMPRESSION)) {
			proxy_request_compress(msg);
		}

		proxy_close_follow_master_mirrors(session);
		rspamd_http_connection_write_message(session->client_conn,
											 msg, NULL, passed_ct, session,
											 bk_conn->timeout);

		/* Push to keepalive if needed */
		if (is_keepalive && (session->flags & RSPAMD_PROXY_SESSION_FLAG_USE_KEEPALIVE) &&
			bk_conn->up && session->ctx->http_ctx) {
			const char *up_name = rspamd_upstream_name(bk_conn->up);
			if (up_name) {
				rspamd_http_context_push_keepalive(session->ctx->http_ctx,
												   conn, msg, session->ctx->event_loop);

				/* Mark connection as closed without actually closing it */
				bk_conn->flags |= RSPAMD_BACKEND_CLOSED;
			}
		}
	}

	return 0;
}

static void
rspamd_proxy_scan_self_reply(struct rspamd_task *task)
{
	struct rspamd_http_message *msg;
	struct rspamd_proxy_session *session = task->fin_arg, *nsession;
	ucl_object_t *rep = NULL;
	int out_type = UCL_EMIT_JSON_COMPACT;
	const char *ctype = "application/json";
	const rspamd_ftok_t *accept_hdr = rspamd_task_get_request_header(task, "Accept");
	rspamd_fstring_t *output;
	struct rspamd_stat stat_copy;

	if (session->ctx->milter && session->client_milter_conn == NULL) {
		return;
	}

	if (accept_hdr && rspamd_substring_search(accept_hdr->begin, accept_hdr->len,
											  "application/msgpack", sizeof("application/msgpack") - 1) != -1) {
		ctype = "application/msgpack";
		out_type = UCL_EMIT_MSGPACK;
	}

	msg = rspamd_http_new_message(HTTP_RESPONSE);
	msg->date = time(NULL);
	msg->code = 200;

	switch (task->cmd) {
	case CMD_CHECK:
	case CMD_SKIP:
	case CMD_CHECK_RSPAMC:
	case CMD_CHECK_SPAMC:
	case CMD_CHECK_V2:
		rspamd_task_set_finish_time(task);
		rspamd_protocol_http_reply(msg, task, &rep, out_type);
		rspamd_protocol_write_log_pipe(task);
		break;
	case CMD_CHECK_V3:
		rspamd_task_set_finish_time(task);
		rep = rspamd_protocol_write_ucl(task, RSPAMD_PROTOCOL_DEFAULT | RSPAMD_PROTOCOL_URLS);
		ctype = rspamd_protocol_http_reply_v3(msg, task);
		rspamd_protocol_write_log_pipe(task);
		break;
	case CMD_PING:
		rspamd_http_message_set_body(msg, "pong" CRLF, 6);
		ctype = "text/plain";
		break;
	case CMD_METRICS:
		memcpy(&stat_copy, session->ctx->srv->stat, sizeof(stat_copy));
		output = rspamd_metrics_to_prometheus_string(
			rspamd_worker_metrics_object(task->cfg, &stat_copy, ev_time() - session->ctx->srv->start_time));
		rspamd_printf_fstring(&output, "# EOF\n");
		rspamd_http_message_set_body_from_fstring_steal(msg, output);
		ctype = "application/openmetrics-text; version=1.0.0; charset=utf-8";
		break;
	default:
		msg_err_task("BROKEN");
		break;
	}

	session->master_conn->flags |= RSPAMD_BACKEND_CLOSED;

	if (rep) {
		session->master_conn->results = ucl_object_ref(rep);
	}

	if (session->client_milter_conn) {
		nsession = proxy_session_refresh(session);

		if (task->flags & RSPAMD_TASK_FLAG_MESSAGE_REWRITE) {
			const char *start;
			goffset len, hdr_off;

			start = task->msg.begin;
			len = task->msg.len;

			hdr_off = MESSAGE_FIELD(task, raw_headers_content).len;

			if (hdr_off < len) {
				start += hdr_off;
				len -= hdr_off;

				/* The problem here is that we need not end of headers, we need
				 * start of body.
				 *
				 * Hence, we need to skip one \r\n till there is anything else in
				 * a line.
				 */

				if (*start == '\r' && len > 0) {
					start++;
					len--;
				}

				if (*start == '\n' && len > 0) {
					start++;
					len--;
				}

				rspamd_milter_send_task_results(nsession->client_milter_conn,
												session->master_conn->results, start, len);
			}
			else {
				/* XXX: should never happen! */
				rspamd_milter_send_task_results(nsession->client_milter_conn,
												session->master_conn->results, NULL, 0);
			}
		}
		else {
			rspamd_milter_send_task_results(nsession->client_milter_conn,
											session->master_conn->results, NULL, 0);
		}
		rspamd_http_message_free(msg);
		REF_RELEASE(session);
	}
	else {
		rspamd_http_connection_reset(session->client_conn);
		rspamd_http_connection_write_message(session->client_conn,
											 msg,
											 NULL,
											 ctype,
											 session,
											 session->ctx->timeout / 10.0);
	}
}

static gboolean
rspamd_proxy_task_fin(void *ud)
{
	struct rspamd_task *task = ud;

	msg_debug_task("finish task");

	if (RSPAMD_TASK_IS_PROCESSED(task)) {
		rspamd_proxy_scan_self_reply(task);
		return TRUE;
	}

	if (!rspamd_task_process(task, RSPAMD_TASK_PROCESS_ALL)) {
		rspamd_proxy_scan_self_reply(task);
		return TRUE;
	}

	if (RSPAMD_TASK_IS_PROCESSED(task)) {
		rspamd_proxy_scan_self_reply(task);
		return TRUE;
	}

	/* One more iteration */
	return FALSE;
}

static gboolean
rspamd_proxy_self_scan(struct rspamd_proxy_session *session)
{
	struct rspamd_task *task;
	struct rspamd_http_message *msg;
	struct rspamd_identity_peer id_peer;
	const char *data;
	gsize len;

	msg = session->client_message;
	task = rspamd_task_new(session->worker, session->ctx->cfg,
						   session->pool, session->ctx->lang_det,
						   session->ctx->event_loop, FALSE);
	task->flags |= RSPAMD_TASK_FLAG_MIME;

	if (session->ctx->milter) {
		task->protocol_flags |= RSPAMD_TASK_PROTOCOL_FLAG_MILTER |
								RSPAMD_TASK_PROTOCOL_FLAG_BODY_BLOCK;

		/* Transfer ESMTP arguments from session to task */
		if (session->mail_esmtp_args) {
			rspamd_task_set_mail_esmtp_args(task, session->mail_esmtp_args);
		}
		if (session->rcpt_esmtp_args) {
			rspamd_task_set_rcpt_esmtp_args(task, session->rcpt_esmtp_args);
		}
	}
	else {
		/* Always request body block for rewriting support */
		task->protocol_flags |= RSPAMD_TASK_PROTOCOL_FLAG_BODY_BLOCK;
	}

	/*
	 * Both properties come from the transport that has been accepted, never
	 * from anything that the client sends (a User-Agent, a forwarded header or
	 * a query argument are all trivially spoofable)
	 */
	if (!session->allow_file_shm) {
		task->protocol_flags &= ~RSPAMD_TASK_PROTOCOL_FLAG_ALLOW_FILE_SHM_INPUT;
	}

	if (session->local_client) {
		task->protocol_flags |= RSPAMD_TASK_PROTOCOL_FLAG_LOCAL_CLIENT;
	}
	else {
		task->protocol_flags &= ~RSPAMD_TASK_PROTOCOL_FLAG_LOCAL_CLIENT;
	}

	task->sock = -1;

	if (session->client_milter_conn) {
		task->client_addr = rspamd_inet_address_copy(
			session->client_milter_conn->addr, NULL);
	}
	else {
		task->client_addr = rspamd_inet_address_copy(session->client_addr, NULL);
	}

	task->fin_arg = session;
	task->resolver = session->ctx->resolver;
	task->s = rspamd_task_create_session(task, task->task_pool, rspamd_proxy_task_fin,
										 NULL, (event_finalizer_t) rspamd_task_free);
	data = rspamd_http_message_get_body(msg, &len);

	/*
	 * The same gate as for a request that is passed on: what the client may
	 * not send is removed before the upstream configuration adds its own.
	 * The connector is handed over in the task itself, never in a request
	 * header that a client could have written. It comes from the socket that
	 * the proxy has accepted, also for a milter session; the task takes it
	 * as chosen and does not choose again.
	 */
	proxy_gate_request(session, msg, session->backend->extra_headers, &id_peer);
	rspamd_task_set_identity_gated_peer(task, &id_peer);
	proxy_add_upstream_headers(msg, session->backend->settings_id,
							   session->backend->extra_headers);
	/* No hop header is believed here, the operator's own included */
	rspamd_http_message_remove_header(msg, RSPAMD_IDENTITY_CONNECTOR_HEADER);

	/* Process message */
	if (!rspamd_protocol_handle_request(task, msg)) {
		msg_err_task("cannot handle request: %e", task->err);
		task->flags |= RSPAMD_TASK_FLAG_SKIP;
	}
	else {
		if (task->cmd == CMD_PING || task->cmd == CMD_METRICS) {
			task->flags |= RSPAMD_TASK_FLAG_SKIP;
		}
		else if (task->cmd == CMD_CHECK_V3) {
			if (!rspamd_protocol_handle_v3_request(task, msg, data, len)) {
				msg_err_task("cannot handle v3 request: %e", task->err);
				task->flags |= RSPAMD_TASK_FLAG_SKIP;
			}
		}
		else {
			if (!rspamd_task_load_message(task, msg, data, len)) {
				msg_err_task("cannot load message: %e", task->err);
				task->flags |= RSPAMD_TASK_FLAG_SKIP;
			}
		}
	}

	/* Set global timeout for the task: use task_timeout (derived from
	 * cfg->task_timeout) rather than default_upstream->timeout, which is the
	 * milter/HTTP wire timeout and can be much larger (e.g. 120s) than the
	 * intended task processing limit. */
	if (!isnan(session->ctx->task_timeout) && session->ctx->task_timeout > 0.0) {
		task->timeout_ev.data = task;
		ev_timer_init(&task->timeout_ev, rspamd_task_timeout,
					  session->ctx->task_timeout,
					  session->ctx->task_timeout);
		ev_timer_start(task->event_loop, &task->timeout_ev);
	}

	session->master_conn->task = task;
	rspamd_task_process(task, RSPAMD_TASK_PROCESS_ALL);

	rspamd_session_pending(task->s);

	return TRUE;
}

static gboolean
proxy_send_master_message(struct rspamd_proxy_session *session)
{
	struct rspamd_http_message *msg;
	struct rspamd_http_upstream *backend = NULL;
	const rspamd_ftok_t *host;
	GError *err = NULL;
	char hostbuf[512];
	int err_code = 404;
	const char *err_status = "Backend not found";

	host = rspamd_http_message_find_header(session->client_message, "Host");

	if (host == NULL) {
		backend = session->ctx->default_upstream;
	}
	else {
		rspamd_strlcpy(hostbuf, host->begin, MIN(host->len + 1, sizeof(hostbuf)));
		backend = g_hash_table_lookup(session->ctx->upstreams, hostbuf);

		if (backend == NULL) {
			backend = session->ctx->default_upstream;
		}

		/* Remove the original Host header */
		rspamd_http_message_remove_header(session->client_message, "Host");
	}

	/* Remove the original `Connection` header */
	rspamd_http_message_remove_header(session->client_message, "Connection");

	/* Set keepalive flag based on backend configuration */
	if (backend && backend->keepalive) {
		session->flags |= RSPAMD_PROXY_SESSION_FLAG_USE_KEEPALIVE;
	}
	else {
		session->flags &= ~RSPAMD_PROXY_SESSION_FLAG_USE_KEEPALIVE;
	}

	if (backend == NULL) {
		/* No backend */
		msg_err_session("cannot find upstream for %s", host ? hostbuf : "default");
		goto err;
	}
	else {
		session->backend = backend;

		if (backend->self_scan) {
			return rspamd_proxy_self_scan(session);
		}
	retry:
		if (session->ctx->max_retries &&
			session->retries > session->ctx->max_retries) {
			msg_err_session("cannot connect to upstream, maximum retries "
							"has been reached: %d",
							session->retries);
			goto err;
		}

		/* Provide hash key if hashing based on source address is desired */
		unsigned int hash_len;
		gpointer hash_key = rspamd_inet_address_get_hash_key(session->client_addr,
															 &hash_len);

		/* Initialize reserved_tokens to 0 */
		session->master_conn->reserved_tokens = 0;

		/* Check if token bucket algorithm is configured */
		if (rspamd_upstreams_get_rotation(backend->u) == RSPAMD_UPSTREAM_TOKEN_BUCKET) {
			/* Calculate message size for token bucket */
			gsize message_size = 0;

			if (session->map && session->map_len) {
				message_size = session->map_len;
			}
			else if (session->client_message && session->client_message->body_buf.len > 0) {
				message_size = session->client_message->body_buf.len;
			}

			/* Use token bucket selection */
			session->master_conn->up = rspamd_upstream_get_token_bucket(
				backend->u,
				(session->retries > 0) ? session->master_conn->up : NULL,
				message_size,
				&session->master_conn->reserved_tokens);
		}
		else if (session->ctx->max_retries > 1 &&
				 session->retries == session->ctx->max_retries) {

			session->master_conn->up = rspamd_upstream_get_except(backend->u,
																  session->master_conn->up,
																  RSPAMD_UPSTREAM_ROUND_ROBIN,
																  hash_key, hash_len);
		}
		else {
			session->master_conn->up = rspamd_upstream_get(backend->u,
														   RSPAMD_UPSTREAM_ROUND_ROBIN,
														   hash_key, hash_len);
		}

		session->master_conn->timeout = backend->timeout;

		if (session->master_conn->up == NULL) {
			msg_err_session("cannot select upstream for %s",
							host ? hostbuf : "default");
			goto err;
		}

		const rspamd_inet_addr_t *up_addr =
			rspamd_upstream_addr_next(session->master_conn->up);
		gboolean master_allows_shm = rspamd_proxy_upstream_allows_shm(
			session, backend->local, up_addr);

		/*
		 * When this upstream may not receive a shared body the mapped file has
		 * to be forwarded inline, and an inline body must obey the configured
		 * message size limit. Fail cleanly instead of truncating, and do it
		 * before connecting so that nothing has to be unwound.
		 */
		if (session->fname && !master_allows_shm &&
			!proxy_inline_body_fits(session, session->map_len)) {
			msg_err_session("cannot forward a %uz bytes file inline to %s, the "
							"limit is %uz bytes",
							session->map_len, host ? hostbuf : "default",
							session->ctx->cfg->max_message);
			rspamd_upstream_release(session->master_conn->up);
			err_code = 413;
			err_status = "Message too large to forward";

			goto err;
		}

		session->master_conn->backend_sock = rspamd_inet_address_connect(
			up_addr, SOCK_STREAM, TRUE);

		if (session->master_conn->backend_sock == -1) {
			msg_err_session("cannot connect upstream: %s(%s)",
							host ? hostbuf : "default",
							rspamd_inet_address_to_string_pretty(
								rspamd_upstream_addr_cur(
									session->master_conn->up)));
			rspamd_upstream_fail(session->master_conn->up, TRUE,
								 strerror(errno));
			session->retries++;
			goto retry;
		}

		msg = rspamd_http_connection_copy_msg(session->client_message, &err);
		if (msg == NULL) {
			msg_err_session("cannot copy message to send it to the upstream: %e",
							err);

			if (err) {
				g_error_free(err);
			}

			/* Selection succeeded but no request will be sent: retire the
			 * inflight counter so P2C scoring isn't skewed by abandoned
			 * picks. */
			rspamd_upstream_release(session->master_conn->up);
			goto err; /* No fallback here */
		}

		/* Add new Host header */
		const char *up_name = rspamd_upstream_name(session->master_conn->up);

		if (up_name) {
			rspamd_http_message_add_header(msg, "Host", up_name);
		}
		rspamd_http_message_add_header(msg, "Connection",
									   backend->keepalive ? "keep-alive" : "close");

		unsigned int http_opts = RSPAMD_HTTP_CLIENT_SIMPLE;

		if (backend->ssl) {
			http_opts |= RSPAMD_HTTP_CLIENT_SSL;
		}

		session->master_conn->backend_conn = rspamd_http_connection_new_client_socket(
			session->ctx->http_ctx,
			NULL,
			proxy_backend_master_error_handler,
			proxy_backend_master_finish_handler,
			http_opts,
			session->master_conn->backend_sock);

		if (session->master_conn->backend_conn &&
			(session->flags & RSPAMD_PROXY_SESSION_FLAG_USE_KEEPALIVE)) {
			/* See the mirror connections: nobody else closes this socket */
			rspamd_http_connection_own_socket(session->master_conn->backend_conn);
		}

		session->master_conn->flags &= ~RSPAMD_BACKEND_CLOSED;
		session->master_conn->parser_from_ref = backend->parser_from_ref;
		session->master_conn->parser_to_ref = backend->parser_to_ref;

		if (backend->key) {
			msg->peer_key = rspamd_pubkey_ref(backend->key);
		}

		struct rspamd_identity_peer id_peer;
		gboolean ip_trusted;

		/*
		 * The trust gate first: what the client may not send is gone before
		 * the upstream configuration adds its own, and the upstream is told
		 * what connector the client has here
		 */
		ip_trusted = proxy_gate_request(session, msg, backend->extra_headers,
										&id_peer);
		proxy_add_upstream_headers(msg, backend->settings_id,
								   backend->extra_headers);
		proxy_add_hop_header(msg, &id_peer);

		/* Add log tag header based on backend's configuration */
		rspamd_proxy_add_log_tag_header(msg, session, backend->log_tag_type);

		/* Add/overwrite IP header with the actual client IP */
		proxy_add_client_ip_header(msg, session, ip_trusted);

		if (master_allows_shm) {

			if (session->fname) {
				rspamd_http_message_add_header(msg, "File", session->fname);
			}

			rspamd_http_connection_write_message_shared(
				session->master_conn->backend_conn,
				msg, rspamd_upstream_name(session->master_conn->up),
				NULL, session->master_conn,
				session->master_conn->timeout);
		}
		else {
			if (session->fname) {
				rspamd_http_message_drop_shared_body(msg);
				rspamd_http_message_set_body(msg,
											 session->map, session->map_len);
			}

			if (backend->compress) {
				proxy_request_compress(msg);
				if (session->client_milter_conn) {
					rspamd_http_message_add_header(msg, "Content-Type",
												   "application/octet-stream");
				}
			}
			else {
				if (session->client_milter_conn) {
					rspamd_http_message_add_header(msg, "Content-Type",
												   "text/plain");
				}
			}

			rspamd_http_connection_write_message(
				session->master_conn->backend_conn,
				msg, rspamd_upstream_name(session->master_conn->up),
				NULL, session->master_conn,
				session->master_conn->timeout);
		}
	}

	return TRUE;

err:
	if (session->client_milter_conn) {
		proxy_client_write_error(session, err_code, err_status);
	}
	else {
		rspamd_http_connection_steal_msg(session->client_conn);
		rspamd_http_connection_reset(session->client_conn);
		proxy_client_write_error(session, err_code, err_status);
	}

	return FALSE;
}

static void
proxy_client_error_handler(struct rspamd_http_connection *conn, GError *err)
{
	struct rspamd_proxy_session *session = conn->ud;

	msg_info_session("abnormally closing connection from: %s, error: %s",
					 rspamd_inet_address_to_string(session->client_addr), err->message);
	/* Terminate session immediately */
	proxy_backend_close_connection(session->master_conn);
	REF_RELEASE(session);
}

static int
proxy_client_finish_handler(struct rspamd_http_connection *conn,
							struct rspamd_http_message *msg)
{
	struct rspamd_proxy_session *session = conn->ud;
	int err_code = 404;
	const char *err_status = "Backend not found";
	struct rspamd_http_message *req;

	if (!session->master_conn) {
		session->master_conn = rspamd_mempool_alloc0(session->pool,
													 sizeof(*session->master_conn));
		session->master_conn->s = session;
		session->master_conn->name = "master";

		/* Reset spamc legacy */
		if (msg->method >= HTTP_SYMBOLS) {
			msg->method = HTTP_POST;

			if (msg->flags & RSPAMD_HTTP_FLAG_SPAMC) {
				session->legacy_support = LEGACY_SUPPORT_SPAMC;
				msg_info_session("enabling legacy spamc mode for session");
			}
			else {
				session->legacy_support = LEGACY_SUPPORT_RSPAMC;
				msg_info_session("enabling legacy rspamc mode for session");
			}
		}

		if (msg->url->len == 0) {
			msg->url = rspamd_fstring_append(msg->url,
											 "/" MSG_CMD_CHECK_V2, strlen("/" MSG_CMD_CHECK_V2));
		}

		/*
		 * A backend of another version may parse a URL that this proxy
		 * cannot, so a URL the privileged-input filter could not check is
		 * never forwarded
		 */
		struct http_parser_url url_parsed;

		if (http_parser_parse_url(RSPAMD_FSTRING_DATA(msg->url),
								  RSPAMD_FSTRING_LEN(msg->url), 0, &url_parsed) != 0) {
			msg_info_session("cannot parse the request URL, refusing the request");
			err_code = 400;
			err_status = "Request URL cannot be parsed";
			goto err;
		}

		/*
		 * Ingress sanitising: this happens before proxy_check_file() may open
		 * anything and before the message is forwarded or self scanned, so a
		 * client supplied File/Path/Shm* can neither be acted upon nor be
		 * passed through to an upstream that trusts this proxy
		 */
		if (!proxy_sanitize_privileged_inputs(msg, session, &err_code,
											  &err_status)) {
			goto err;
		}

		if (!proxy_check_file(msg, session)) {
			goto err;
		}

		/* Whatever was rebuilt above has to be a URL that can be parsed */
		if (http_parser_parse_url(RSPAMD_FSTRING_DATA(msg->url),
								  RSPAMD_FSTRING_LEN(msg->url), 0, &url_parsed) != 0) {
			msg_info_session("cannot parse the sanitised request URL, "
							 "refusing the request");
			err_code = 400;
			err_status = "Request URL cannot be parsed";
			goto err;
		}

		session->client_message = rspamd_http_connection_steal_msg(
			session->client_conn);
		session->shmem_ref = rspamd_http_message_shmem_ref(session->client_message);

		/* Check if client supports compression */
		const rspamd_ftok_t *compression_hdr = rspamd_http_message_find_header(session->client_message, COMPRESSION_HEADER);
		const rspamd_ftok_t *accept_encoding = rspamd_http_message_find_header(session->client_message, "Accept-Encoding");
		gboolean client_supports_compression = FALSE;

		/* Rule 1: If request had Compression: zstd header, client supports compression */
		if (compression_hdr) {
			rspamd_ftok_t zstd_tok;
			zstd_tok.begin = "zstd";
			zstd_tok.len = 4;

			if (rspamd_ftok_casecmp(compression_hdr, &zstd_tok) == 0) {
				client_supports_compression = TRUE;
			}
		}

		/* Rule 2: If client has Accept-Encoding: zstd header, client supports compression */
		if (!client_supports_compression && accept_encoding &&
			rspamd_substring_search_caseless(accept_encoding->begin, accept_encoding->len, "zstd", 4) != -1) {
			client_supports_compression = TRUE;
		}

		if (client_supports_compression) {
			session->flags |= RSPAMD_PROXY_SESSION_FLAG_CLIENT_SUPPORTS_COMPRESSION;
		}
		else {
			session->flags &= ~RSPAMD_PROXY_SESSION_FLAG_CLIENT_SUPPORTS_COMPRESSION;
		}
		rspamd_http_message_remove_header(msg, "Content-Length");
		rspamd_http_message_remove_header(msg, "Transfer-Encoding");
		rspamd_http_message_remove_header(msg, "Keep-Alive");
		rspamd_http_message_remove_header(msg, "Connection");
		rspamd_http_message_remove_header(msg, "Upgrade");
		rspamd_http_message_remove_header(msg, "HTTP2-Settings");
		rspamd_http_message_remove_header(msg, "Proxy-Connection");
		rspamd_http_message_remove_header(msg, "TE");
		rspamd_http_message_remove_header(msg, "Trailer");
		rspamd_http_message_remove_header(msg, "Key");

		proxy_open_mirror_connections(session);
		rspamd_http_connection_reset(session->client_conn);

		proxy_send_master_message(session);
	}
	else {
		msg_info_session("finished master connection to %s; HTTP code: %d",
						 session->master_conn->up ? rspamd_inet_address_to_string_pretty(
														rspamd_upstream_addr_cur(session->master_conn->up))
												  : "self-scan",
						 msg->code);
		proxy_backend_close_connection(session->master_conn);
		REF_RELEASE(session);
	}

	return 0;

err:
	/* The request is not handed over to the session, so it is ours to free */
	req = rspamd_http_connection_steal_msg(session->client_conn);
	rspamd_http_message_remove_header(msg, "Content-Length");
	rspamd_http_message_remove_header(msg, "Key");
	rspamd_http_message_remove_header(msg, "Transfer-Encoding");
	rspamd_http_message_remove_header(msg, "Keep-Alive");
	rspamd_http_message_remove_header(msg, "Connection");
	rspamd_http_connection_reset(session->client_conn);
	proxy_client_write_error(session, err_code, err_status);

	if (req) {
		rspamd_http_message_unref(req);
	}

	return 0;
}

static void
proxy_milter_finish_handler(int fd,
							struct rspamd_milter_session *rms,
							void *ud)
{
	struct rspamd_proxy_session *session = ud;
	struct rspamd_http_message *msg;

	session->client_milter_conn = rms;

	if (!session->master_conn) {
		session->master_conn = rspamd_mempool_alloc0(session->pool,
													 sizeof(*session->master_conn));
	}

	msg = rspamd_milter_to_http(rms);
	session->master_conn->s = session;
	session->master_conn->name = "master";
	session->client_message = msg;

	/*
	 * Store ESMTP arguments from milter session. The milter session frees
	 * them on abort or on the next MAIL, possibly before this message is
	 * done, so keep references; arguments of a previous message must not
	 * be kept either.
	 */
	session->mail_esmtp_args = NULL;
	session->rcpt_esmtp_args = NULL;

	if (rms->mail_esmtp_args) {
		session->mail_esmtp_args = g_hash_table_ref(rms->mail_esmtp_args);
		rspamd_mempool_add_destructor(session->pool,
									  (rspamd_mempool_destruct_t) g_hash_table_unref,
									  session->mail_esmtp_args);
	}
	if (rms->rcpt_esmtp_args) {
		session->rcpt_esmtp_args = proxy_rcpt_esmtp_args_dup(rms->rcpt_esmtp_args);
		rspamd_mempool_add_destructor(session->pool,
									  (rspamd_mempool_destruct_t) proxy_rcpt_esmtp_args_free,
									  session->rcpt_esmtp_args);
	}

	proxy_open_mirror_connections(session);
	proxy_send_master_message(session);
}

static void
proxy_milter_error_handler(int fd,
						   struct rspamd_milter_session *rms, /* unused */
						   void *ud, GError *err)
{
	struct rspamd_proxy_session *session = ud;

	/* All transport exits, including QUIT, arrive here exactly once. Keep the
	 * connection's base reference until backend and mirror work is cancelled. */
	session->client_milter_conn = NULL;

	if (err && err->code != 0) {
		msg_info_session("abnormally closing milter connection from: %s, "
						 "error: %e",
						 rspamd_inet_address_to_string_pretty(session->client_addr),
						 err);
	}
	else {
		msg_info_session("normally closing milter connection from: %s",
						 rspamd_inet_address_to_string_pretty(session->client_addr));
	}

	proxy_backend_close_connection(session->master_conn);
	if (session->master_conn && session->master_conn->task) {
		struct rspamd_task *task = session->master_conn->task;
		session->master_conn->task = NULL;
		rspamd_session_destroy(task->s);
	}
	for (unsigned int i = 0; i < session->mirror_conns->len; i++) {
		struct rspamd_proxy_backend_connection *conn =
			g_ptr_array_index(session->mirror_conns, i);
		if (!(conn->flags & RSPAMD_BACKEND_CLOSED)) {
			proxy_backend_close_connection(conn);
			REF_RELEASE(session);
		}
	}
	proxy_conn_release(session);
	REF_RELEASE(session);
}

static void
proxy_accept_socket(EV_P_ ev_io *w, int revents)
{
	struct rspamd_worker *worker = (struct rspamd_worker *) w->data;
	struct rspamd_proxy_ctx *ctx;
	rspamd_inet_addr_t *addr = NULL;
	struct rspamd_proxy_session *session;
	char *source_key;
	int nfd;

	ctx = worker->ctx;

	if ((nfd =
			 rspamd_accept_from_socket(w->fd, &addr,
									   rspamd_worker_throttle_accept_events, worker->accept_events)) == -1) {
		msg_warn("accept failed: %s", strerror(errno));
		return;
	}
	/* Check for EAGAIN */
	if (nfd == 0) {
		rspamd_inet_address_free(addr);
		return;
	}

	/*
	 * Admission control happens here, before a pool, a session, any keypair
	 * work, a file mapping or a shared body allocation is made for this
	 * connection. The connection is accepted and closed right away rather than
	 * left in the backlog, so that a level triggered listener does not spin.
	 */
	if (ctx->max_connections > 0 && worker->nconns >= ctx->max_connections) {
		msg_info("drop connection from %s: the limit of %ud simultaneous "
				 "connections has been reached",
				 rspamd_inet_address_to_string(addr), ctx->max_connections);
		rspamd_inet_address_free(addr);
		close(nfd);

		return;
	}

	source_key = proxy_source_key_new(ctx, addr);

	if (source_key != NULL && !proxy_source_conn_reserve(ctx, source_key)) {
		msg_info("drop connection from %s: the limit of %ud simultaneous "
				 "connections per source has been reached",
				 source_key, ctx->max_connections_per_source);
		g_free(source_key);
		rspamd_inet_address_free(addr);
		close(nfd);

		return;
	}

	worker->nconns++;

	session = g_malloc0(sizeof(*session));
	REF_INIT_RETAIN(session, proxy_session_dtor);
	session->conn_counted = TRUE;
	session->client_sock = nfd;
	session->client_addr = addr;
	session->source_key = source_key;
	session->mirror_conns = g_ptr_array_sized_new(ctx->mirrors->len);

	session->pool = rspamd_mempool_new_short_lived("proxy");
	session->ctx = ctx;
	session->worker = worker;
	/*
	 * Privileged message sources are decided from the accepted transport only:
	 * a unix socket is always trusted, everything else needs the option to be
	 * enabled explicitly
	 */
	session->allow_file_shm = (rspamd_inet_address_get_af(addr) == AF_UNIX) ||
							  ctx->allow_file_and_shm_inputs;
	session->local_client = (rspamd_inet_address_get_af(addr) == AF_UNIX) ||
							rspamd_worker_addr_is_loopback(addr);
	/* Identity connectors: by the peer of this socket, HTTP and milter alike */
	rspamd_identity_match_peer(ctx->cfg, addr, &session->identity_peer);

	if (ctx->sessions_cache) {
		rspamd_worker_session_cache_add(ctx->sessions_cache,
										session->pool->tag.uid, &session->ref.refcount, session);
	}

	if (!ctx->milter) {
		int http_opts = 0;

		/*
		 * Only a genuinely local peer is exempt from `encrypted_only`.
		 * rspamd_inet_address_is_local() used to be accepted here, but it also
		 * matches IPv6 link local and site local addresses, which are other
		 * hosts on the network and hence must not skip the encryption
		 * requirement.
		 */
		if (ctx->encrypted_only && !session->local_client) {
			http_opts |= RSPAMD_HTTP_REQUIRE_ENCRYPTION;
		}
		session->client_conn = rspamd_http_connection_new_server(
			ctx->http_ctx,
			nfd,
			NULL,
			proxy_client_error_handler,
			proxy_client_finish_handler,
			http_opts);

		rspamd_http_connection_set_max_size(session->client_conn,
											ctx->cfg->max_message);

		if (ctx->key) {
			rspamd_http_connection_set_key(session->client_conn, ctx->key);
		}

		msg_info_session("accepted http connection from %s port %d",
						 rspamd_inet_address_to_string(addr),
						 rspamd_inet_address_get_port(addr));

		if (ctx->server_ssl_ctx && rspamd_worker_is_ssl_socket(worker, w->fd)) {
			rspamd_http_connection_accept_ssl_shared(session->client_conn,
													 ctx->server_ssl_ctx,
													 session,
													 session->ctx->timeout);
		}
		else {
			rspamd_http_connection_read_message_shared(session->client_conn,
													   session,
													   session->ctx->timeout);
		}
	}
	else {
		msg_info_session("accepted milter connection from %s port %d",
						 rspamd_inet_address_to_string(addr),
						 rspamd_inet_address_get_port(addr));

#ifdef TCP_NODELAY

#ifndef SOL_TCP
#define SOL_TCP IPPROTO_TCP
#endif

		if (rspamd_inet_address_get_af(addr) != AF_UNIX) {
			int sopt = 1;

			if (setsockopt(nfd, SOL_TCP, TCP_NODELAY, &sopt, sizeof(sopt)) ==
				-1) {
				msg_warn_session("cannot set TCP_NODELAY: %s",
								 strerror(errno));
			}
		}
#endif

		/* The milter library dups the fd internally, so the original nfd
		 * stays owned by the proxy session (via client_sock).
		 * proxy_session_dtor will close client_sock when the session is
		 * destroyed; the milter dtor closes its dup'd copy separately. */
		rspamd_milter_handle_socket(nfd, 0.0,
									session->pool,
									ctx->event_loop,
									proxy_milter_finish_handler,
									proxy_milter_error_handler,
									session);
	}
}

static void
adjust_upstreams_limits(struct rspamd_proxy_ctx *ctx)
{
	struct rspamd_http_upstream *backend;
	gpointer k, v;
	GHashTableIter it;

	/*
	 * We set error time equal to max_retries * backend_timeout and max_errors
	 * to max_retries - 1
	 *
	 * So if we failed to scan a message on a backend for some reasons, we
	 * will try to re-resolve it faster
	 */

	g_hash_table_iter_init(&it, ctx->upstreams);

	while (g_hash_table_iter_next(&it, &k, &v)) {
		backend = (struct rspamd_http_upstream *) v;

		if (!backend->self_scan && backend->u) {
			rspamd_upstreams_set_limits(backend->u,
										NAN, NAN, ctx->max_retries * backend->timeout, NAN,
										ctx->max_retries - 1, 0);
		}
	}
}

/*
 * A milter connection (the MTA keeps one per SMTP session) would hold a
 * terminating worker until its shutdown timeout (2 * task_timeout), and new
 * MTA connections wait in the listen queue until it exits. So close the
 * connections right away, those waiting for a scan once it has been answered.
 */
static void
proxy_milter_close(EV_P_ ev_timer *w, int revents)
{
	unsigned int nclosed = rspamd_milter_close_sessions();

	if (nclosed > 0) {
		msg_info("closed %ud milter connections on termination", nclosed);
	}
}

static gboolean
proxy_milter_term_handler(struct rspamd_worker_signal_handler *sigh, void *ud)
{
	static ev_timer close_ev;

	ev_timer_init(&close_ev, proxy_milter_close, 0.0, 0.5);
	ev_timer_start(sigh->event_loop, &close_ev);

	return FALSE;
}

__attribute__((noreturn)) void
start_rspamd_proxy(struct rspamd_worker *worker)
{
	struct rspamd_proxy_ctx *ctx = worker->ctx;
	gboolean is_controller = FALSE;

	g_assert(rspamd_worker_check_context(worker->ctx, rspamd_rspamd_proxy_magic));
	ctx->cfg = worker->srv->cfg;
	CFG_REF_RETAIN(ctx->cfg);
	ctx->srv = worker->srv;
	ctx->event_loop = rspamd_prepare_worker(worker, "rspamd_proxy",
											proxy_accept_socket);
	rspamd_worker_warn_file_shm_inputs(worker, "rspamd_proxy",
									   ctx->allow_file_and_shm_inputs);

	if (ctx->milter) {
		/* After rspamd_worker_term_handler, registered by rspamd_prepare_worker */
		rspamd_worker_set_signal_handler(SIGTERM, worker, ctx->event_loop,
										 proxy_milter_term_handler, NULL);
	}

	if (ctx->max_connections_per_source > 0 && ctx->conns_per_source == NULL) {
		ctx->conns_per_source = g_hash_table_new_full(g_str_hash, g_str_equal,
													  g_free, NULL);
		rspamd_mempool_add_destructor(ctx->cfg->cfg_pool,
									  (rspamd_mempool_destruct_t) g_hash_table_unref,
									  ctx->conns_per_source);
	}

	ctx->resolver = rspamd_dns_resolver_init(worker->srv->logger,
											 ctx->event_loop,
											 worker->srv->cfg);

	rspamd_upstreams_library_config(worker->srv->cfg, ctx->cfg->ups_ctx,
									ctx->event_loop, ctx->resolver->r);

	ctx->http_ctx = rspamd_http_context_create(ctx->cfg, ctx->event_loop,
											   ctx->cfg->ups_ctx);
	rspamd_mempool_add_destructor(ctx->cfg->cfg_pool,
								  (rspamd_mempool_destruct_t) rspamd_http_context_free,
								  ctx->http_ctx);

	if (rspamd_worker_has_ssl_socket(worker)) {
		if (ctx->ssl_cert && ctx->ssl_key) {
			ctx->server_ssl_ctx = rspamd_init_ssl_ctx_server(ctx->ssl_cert, ctx->ssl_key);

			if (ctx->server_ssl_ctx) {
				rspamd_ssl_ctx_config(ctx->cfg, ctx->server_ssl_ctx);
				msg_info("enabled SSL for proxy worker");
			}
			else {
				msg_err("failed to create SSL context for proxy worker");
			}
		}
		else {
			msg_err("ssl bind socket configured but ssl_cert or ssl_key is missing");
		}
	}

	if (ctx->has_self_scan) {
		/* Additional initialisation needed */
		rspamd_worker_init_scanner(worker, ctx->event_loop, ctx->resolver,
								   &ctx->lang_det);
		ctx->task_timeout = rspamd_worker_check_and_adjust_timeout(ctx->cfg, NAN);

		is_controller = rspamd_worker_check_controller_presence(worker);
	}
	else {
		worker->flags &= ~RSPAMD_WORKER_SCANNER;
	}

	if (worker->srv->cfg->enable_sessions_cache) {
		ctx->sessions_cache = rspamd_worker_session_cache_new(worker,
															  ctx->event_loop);
	}

	ctx->milter_ctx.spam_header = ctx->spam_header;
	ctx->milter_ctx.discard_on_reject = ctx->discard_on_reject;
	ctx->milter_ctx.quarantine_on_reject = ctx->quarantine_on_reject;
	ctx->milter_ctx.sessions_cache = ctx->sessions_cache;
	ctx->milter_ctx.client_ca_name = ctx->client_ca_name;
	ctx->milter_ctx.macro_headers = ctx->milter_macros;

	if (!ctx->milter && ctx->milter_macros && ctx->milter_macros->len > 0) {
		msg_warn("milter_macros is set for a proxy that is not in the milter "
				 "mode: the option does nothing there");
	}
	ctx->milter_ctx.reject_message = ctx->reject_message;
	ctx->milter_ctx.quarantine_message = ctx->quarantine_message;
	ctx->milter_ctx.tempfail_message = ctx->tempfail_message;
	ctx->milter_ctx.cfg = ctx->cfg;
	rspamd_milter_init_library(&ctx->milter_ctx);

	if (is_controller) {
		rspamd_worker_init_controller(worker, NULL);
	}
	else {
		if (ctx->has_self_scan) {
			rspamd_map_watch(worker->srv->cfg, ctx->event_loop, ctx->resolver,
							 worker, RSPAMD_MAP_WATCH_SCANNER);
		}
		else {
			rspamd_map_watch(worker->srv->cfg, ctx->event_loop, ctx->resolver,
							 worker, RSPAMD_MAP_WATCH_WORKER);
		}
	}

	rspamd_lua_run_postloads(ctx->cfg->lua_state, ctx->cfg, ctx->event_loop,
							 worker);
	adjust_upstreams_limits(ctx);

	ev_loop(ctx->event_loop, 0);
	rspamd_worker_block_signals();

	if (ctx->has_self_scan) {
		rspamd_stat_close();
	}

	if (is_controller) {
		rspamd_controller_on_terminate(worker, NULL);
	}

	/*
	 * Keep DNS available to config unload hooks and destructors. Save the
	 * worker-owned pointer before releasing cfg, which can also free ctx.
	 * The loop and logger remain alive for resolver cleanup below.
	 */
	struct rspamd_dns_resolver *resolver = ctx->resolver;

	CFG_REF_RELEASE(ctx->cfg);
	CFG_REF_RELEASE(ctx->cfg);
	rspamd_dns_resolver_deinit(resolver);
	rspamd_log_close(worker->srv->logger);
	rspamd_unset_crash_handler(worker->srv);

	exit(EXIT_SUCCESS);
}
