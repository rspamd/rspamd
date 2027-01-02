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
#ifndef SRC_LIBUTIL_MAP_PRIVATE_H_
#define SRC_LIBUTIL_MAP_PRIVATE_H_

#include "config.h"
#include "mem_pool.h"
#include "keypair.h"
#include "unix-std.h"
#include "map.h"
#include "ref.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef void (*rspamd_map_tmp_dtor)(gpointer p);

extern unsigned int rspamd_map_log_id;
#define msg_err_map(...) rspamd_default_log_function(G_LOG_LEVEL_CRITICAL, \
													 "map", map->tag,      \
													 RSPAMD_LOG_FUNC,      \
													 __VA_ARGS__)
#define msg_warn_map(...) rspamd_default_log_function(G_LOG_LEVEL_WARNING, \
													  "map", map->tag,     \
													  RSPAMD_LOG_FUNC,     \
													  __VA_ARGS__)
#define msg_info_map(...) rspamd_default_log_function(G_LOG_LEVEL_INFO, \
													  "map", map->tag,  \
													  RSPAMD_LOG_FUNC,  \
													  __VA_ARGS__)
#define msg_debug_map(...) rspamd_conditional_debug_fast(NULL, NULL,                         \
														 rspamd_map_log_id, "map", map->tag, \
														 RSPAMD_LOG_FUNC,                    \
														 __VA_ARGS__)

enum fetch_proto {
	MAP_PROTO_FILE,
	MAP_PROTO_HTTP,
	MAP_PROTO_HTTPS,
	MAP_PROTO_STATIC
};

static const char *
rspamd_map_fetch_protocol_name(enum fetch_proto proto)
{
	switch (proto) {
	case MAP_PROTO_FILE:
		return "file";
	case MAP_PROTO_HTTP:
		return "http";
	case MAP_PROTO_HTTPS:
		return "https";
	case MAP_PROTO_STATIC:
		return "static";
	default:
		return "unknown";
	}
}

/**
 * Data specific to file maps
 */
struct file_map_data {
	char *filename;
	gboolean need_modify;
	ev_stat st_ev;
	struct stat read_st; /* State of the file when it was read last */
};


struct http_map_data;

struct rspamd_http_map_cached_cbdata {
	ev_timer timeout;
	struct ev_loop *event_loop;
	struct rspamd_storage_shmem *shm;
	struct rspamd_map *map;
	struct http_map_data *data;
	uint64_t gen;
	time_t last_checked;
};

struct rspamd_http_map_cache {
	int available;
	gsize len;
	time_t last_modified;
	char shmem_name[256];
};

/**
 * Data specific to HTTP maps
 */
struct http_map_data {
	/* Shared cache data */
	struct rspamd_http_map_cache *cache;
	/* Non-shared for cache owner, used to cleanup cache */
	struct rspamd_http_map_cached_cbdata *cur_cache_cbd;
	char *userinfo;
	char *path;
	char *host;
	char *rest;
	rspamd_fstring_t *etag;
	time_t last_modified;
	time_t last_checked;
	time_t next_check;
	gboolean request_sent;
	uint64_t gen;
	uint16_t port;
	/* Optional per-map HTTP staged timeouts */
	ev_tstamp connect_timeout;
	ev_tstamp ssl_timeout;
	ev_tstamp write_timeout;
	ev_tstamp read_timeout;
	/* Optional keepalive tuning */
	double connection_ttl;
	double idle_timeout;
	unsigned int max_reuse;
	/* Optional per-map size limit; 0 means use cfg->max_map_size */
	gsize max_size;
};

struct static_map_data {
	unsigned char *data;
	gsize len;
	gboolean processed;
};

union rspamd_map_backend_data {
	struct file_map_data *fd;
	struct http_map_data *hd;
	struct static_map_data *sd;
};


struct rspamd_map;

struct rspamd_map_backend {
	enum fetch_proto protocol;
	gboolean is_signed;
	gboolean is_compressed;
	/* Symmetric encryption (Secretbox) */
	gboolean is_encrypted;
	gboolean has_secretbox_key;
	unsigned char secretbox_key[32]; /* crypto_secretbox_KEYBYTES */
	gboolean is_fallback;
	struct rspamd_map *map;
	struct ev_loop *event_loop;
	uint64_t id;
	struct rspamd_cryptobox_pubkey *trusted_pubkey;
	union rspamd_map_backend_data data;
	char *uri;
	char *uri_log; /* uri with HTTP userinfo redacted; safe for logging */
	ref_entry_t ref;
};

struct map_periodic_cbdata;

enum rspamd_map_periodic_opts {
	RSPAMD_MAP_SCHEDULE_NORMAL = 0,
	RSPAMD_MAP_SCHEDULE_ERROR = (1u << 0u),
	RSPAMD_MAP_SCHEDULE_LOCKED = (1u << 1u),
	RSPAMD_MAP_SCHEDULE_INIT = (1u << 2u),
	/* The map file has just been truncated: an editor is likely rewriting it */
	RSPAMD_MAP_SCHEDULE_TRUNCATED = (1u << 3u),
};

/*
 * Why a map update has failed; it decides how soon we try again
 */
enum rspamd_map_error_class {
	RSPAMD_MAP_ERROR_NONE = 0,
	/* The source can recover by itself: DNS, connect, IO, HTTP 5xx */
	RSPAMD_MAP_ERROR_TRANSIENT,
	/* The source has answered with something unusable: HTTP 4xx, bad content */
	RSPAMD_MAP_ERROR_PERMANENT,
};

/*
 * Shared between workers
 */
struct rspamd_map_shared_data {
	int loaded;
	int cached;
};

struct rspamd_map {
	struct rspamd_dns_resolver *r;
	struct rspamd_config *cfg;
	GPtrArray *backends;
	struct rspamd_map_backend *fallback_backend;
	map_cb_t read_callback;
	map_fin_cb_t fin_callback;
	map_dtor_t dtor;
	void **user_data;
	struct ev_loop *event_loop;
	struct rspamd_worker *wrk;
	char *description;
	char *name;     /* a key; often the uri of the first backend with its HTTP userinfo */
	char *name_log; /* name with HTTP userinfo redacted; safe for logging */
	uint32_t id;
	struct map_periodic_cbdata *scheduled_check;
	rspamd_map_tmp_dtor tmp_dtor;
	gpointer tmp_dtor_data;
	rspamd_map_traverse_function traverse_function;
	rspamd_map_on_load_function on_load_function;
	gpointer on_load_ud;
	GDestroyNotify on_load_ud_dtor;
	gpointer lua_map;
	gsize nelts;
	uint64_t digest;
	/* Should we check HTTP or just load cached data */
	ev_tstamp timeout;
	double poll_timeout;
	time_t next_check;
	/* Consecutive failed updates of the same class, reset by a successful one */
	enum rspamd_map_error_class error_class;
	unsigned int error_streak;
	/* Retry-After of the last failure; zero is a valid value */
	bool error_has_retry_after;
	double error_retry_after;
	bool active_http;
	bool non_trivial;          /* E.g. has http backends in active mode */
	bool file_only;            /* No HTTP backends found */
	bool static_only;          /* No need to check */
	bool no_file_read;         /* Do not read files, pass filename to consumer */
	bool seen;                 /* This map has already been watched or pre-loaded */
	bool has_data;             /* Map data has been delivered to the consumer in this process */
	bool rebuild_pending;      /* A backend has changed but the reread has failed: reread when the check passes */
	gsize no_file_read_offset; /* Payload offset when consumer mmaps the file (0 for file, 4096 for HTTP cache) */
	/* Shared lock for temporary disabling of map reading (e.g. when this map is written by UI) */
	struct rspamd_map_shared_data *shared;
	char tag[MEMPOOL_UID_LEN];
};

enum rspamd_map_http_stage {
	http_map_resolve_host2 = 0, /* 2 requests sent */
	http_map_resolve_host1,     /* 1 requests sent */
	http_map_http_conn,         /* http connection */
	http_map_terminated         /* terminated when doing resolving */
};

struct map_periodic_cbdata {
	struct rspamd_map *map;
	struct map_cb_data cbdata;
	ev_timer ev;
	/* Some backend has reported new data while the backends are checked */
	gboolean changed;
	/* All backends are checked, now they are being read */
	gboolean need_modify;
	enum rspamd_map_error_class errored;
	bool has_retry_after;
	double retry_after;
	unsigned int cur_backend;
	ref_entry_t ref;
};

static const char rspamd_http_file_magic_old[] =
	{'r', 'm', 'c', 'd', '2', '0', '0', '0'};
static const char rspamd_http_file_magic[] =
	{'r', 'm', 'c', 'd', '2', '0', '0', '1'};

/*
 * Page-aligned cache file header.
 * The data payload always starts at RSPAMD_MAP_CACHE_HEADER_SIZE offset,
 * so no_file_read consumers can mmap the file at that fixed offset.
 * Etag (variable-length) is stored within the header page after the
 * fixed fields; max etag length is RSPAMD_MAP_CACHE_HEADER_SIZE - sizeof(this struct).
 * Size is 16K to satisfy mmap alignment on all common architectures
 * (4K on x86_64, 16K on Apple Silicon aarch64).
 */
#define RSPAMD_MAP_CACHE_HEADER_SIZE 16384

struct rspamd_http_file_data {
	unsigned char magic[sizeof(rspamd_http_file_magic)];
	goffset data_off;
	gulong mtime;
	gulong next_check;
	gulong etag_len;
};

struct http_callback_data {
	struct ev_loop *event_loop;
	struct rspamd_http_connection *conn;
	GPtrArray *addrs;
	rspamd_inet_addr_t *addr;
	struct rspamd_map *map;
	struct rspamd_map_backend *bk;
	struct http_map_data *data;
	struct map_periodic_cbdata *periodic;
	struct rspamd_cryptobox_pubkey *pk;
	struct rspamd_storage_shmem *shmem_data;
	gsize data_len;
	gboolean check;
	enum rspamd_map_http_stage stage;
	ev_tstamp timeout;

	ref_entry_t ref;
};

/**
 * Classifies a failed HTTP reply of a map source
 * @param code HTTP status code
 * @param has_retry_after whether the reply carries a usable Retry-After
 */
enum rspamd_map_error_class rspamd_map_http_error_class(int code,
														bool has_retry_after);

/**
 * Returns the delay before the next try of a map that has failed to update
 * @param poll_timeout normal poll interval of the map
 * @param cls class of the failure
 * @param streak number of consecutive failures of this class, this one included
 * @param has_data whether the map has any data to serve meanwhile
 * @param has_retry_after whether the source has requested a delay
 * @param retry_after delay requested by the source, zero meaning at once
 */
double rspamd_map_error_delay(double poll_timeout,
							  enum rspamd_map_error_class cls,
							  unsigned int streak,
							  bool has_data,
							  bool has_retry_after,
							  double retry_after);

/**
 * Parses a Retry-After header value (delta-seconds or an HTTP-date)
 * @param hdr header value, NULL if there is no header
 * @param now time the delay is counted from
 * @param delay output: delay in seconds, zero meaning at once
 * @return FALSE if the header is missing or malformed
 */
gboolean rspamd_map_parse_retry_after(const rspamd_ftok_t *hdr, time_t now,
									  double *delay);

/**
 * Arms the timer of the next update check of a map
 * @param how a combination of `enum rspamd_map_periodic_opts`
 */
void rspamd_map_schedule_periodic(struct rspamd_map *map, int how);

#ifdef __cplusplus
}
#endif

#endif /* SRC_LIBUTIL_MAP_PRIVATE_H_ */
