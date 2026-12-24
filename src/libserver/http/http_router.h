/*-
 * Copyright 2019 Vsevolod Stakhov
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
#ifndef RSPAMD_HTTP_ROUTER_H
#define RSPAMD_HTTP_ROUTER_H

#include "config.h"
#include "http_connection.h"

#ifdef __cplusplus
extern "C" {
#endif

struct rspamd_http_connection_router;
struct rspamd_http_connection_entry;

typedef int (*rspamd_http_router_handler_t)(struct rspamd_http_connection_entry
												*conn_ent,
											struct rspamd_http_message *msg);

typedef void (*rspamd_http_router_error_handler_t)(struct rspamd_http_connection_entry *conn_ent,
												   GError *err);

typedef void (*rspamd_http_router_finish_handler_t)(struct rspamd_http_connection_entry *conn_ent);

/**
 * Called for each request before anything else.
 * @return value of `Access-Control-Allow-Origin` for all replies to this request
 * (the router frees it), or NULL to omit this header
 */
typedef char *(*rspamd_http_router_origin_handler_t)(struct rspamd_http_connection_entry *conn_ent,
													 struct rspamd_http_message *msg);

struct rspamd_http_connection_entry {
	struct rspamd_http_connection_router *rt;
	struct rspamd_http_connection *conn;
	gpointer ud;
	gboolean is_reply;
	gboolean support_gzip;
	unsigned int compression_flags; /* Bitmask of rspamd_http_compression */
	/* The request is gone when a reply is written, so this is stored here */
	char *allowed_origin;
	struct rspamd_http_connection_entry *prev, *next;
};

struct rspamd_http_connection_router {
	struct rspamd_http_connection_entry *conns;
	GHashTable *paths;
	GHashTable *response_headers;
	GHashTable *html_headers;
	GPtrArray *regexps;
	ev_tstamp timeout;
	struct ev_loop *event_loop;
	struct rspamd_http_context *ctx;
	char *default_fs_path;
	rspamd_http_router_handler_t unknown_method_handler;
	rspamd_http_router_origin_handler_t origin_handler;
	struct rspamd_cryptobox_keypair *key;
	rspamd_http_router_error_handler_t error_handler;
	rspamd_http_router_finish_handler_t finish_handler;
	gpointer server_ssl_ctx;
	gsize max_size;
};

/**
 * Create new http connection router and the associated HTTP connection
 * @param eh error handler callback
 * @param fh finish handler callback
 * @param default_fs_path if not NULL try to serve static files from
 * the specified directory
 * @return
 */
struct rspamd_http_connection_router *rspamd_http_router_new(
	rspamd_http_router_error_handler_t eh,
	rspamd_http_router_finish_handler_t fh,
	ev_tstamp timeout,
	const char *default_fs_path,
	struct rspamd_http_context *ctx);

/**
 * Set encryption key for the HTTP router
 * @param router router structure
 * @param key opaque key structure
 */
void rspamd_http_router_set_key(struct rspamd_http_connection_router *router,
								struct rspamd_cryptobox_keypair *key);

/**
 * Add new path to the router
 */
void rspamd_http_router_add_path(struct rspamd_http_connection_router *router,
								 const char *path, rspamd_http_router_handler_t handler);

/**
 * Add custom header to append to router replies
 * @param router
 * @param name
 * @param value
 */
void rspamd_http_router_add_header(struct rspamd_http_connection_router *router,
								   const char *name, const char *value);

/**
 * The same as `rspamd_http_router_add_header` but for static HTML files only
 * @param router
 * @param name
 * @param value
 */
void rspamd_http_router_add_html_header(struct rspamd_http_connection_router *router,
										const char *name, const char *value);

/**
 * Sets method to handle unknown request methods
 * @param router
 * @param handler
 */
void rspamd_http_router_set_unknown_handler(struct rspamd_http_connection_router *router,
											rspamd_http_router_handler_t handler);

/**
 * Sets method that decides which web pages can read replies
 * @param router
 * @param handler
 */
void rspamd_http_router_set_origin_handler(struct rspamd_http_connection_router *router,
										   rspamd_http_router_origin_handler_t handler);

/**
 * Inserts router headers to the reply to a request
 * @param entry
 * @param msg
 */
void rspamd_http_router_insert_headers(struct rspamd_http_connection_entry *entry,
									   struct rspamd_http_message *msg);

struct rspamd_regexp_s;

/**
 * Adds new pattern to router, regexp object is refcounted by this function
 * @param router
 * @param re
 * @param handler
 */
void rspamd_http_router_add_regexp(struct rspamd_http_connection_router *router,
								   struct rspamd_regexp_s *re, rspamd_http_router_handler_t handler);

/**
 * Set server SSL context for the router
 * @param router router object
 * @param ssl_ctx server SSL context (from rspamd_init_ssl_ctx_server)
 */
void rspamd_http_router_set_ssl(struct rspamd_http_connection_router *router,
								gpointer ssl_ctx);

/**
 * Set the maximum size of a request body accepted by the router
 * (0 means no limit)
 * @param router router object
 * @param sz maximum body size in bytes
 */
void rspamd_http_router_set_max_size(struct rspamd_http_connection_router *router,
									 gsize sz);

/**
 * Handle new accepted socket
 * @param router router object
 * @param fd server socket
 * @param ud opaque userdata
 */
void rspamd_http_router_handle_socket(
	struct rspamd_http_connection_router *router,
	int fd,
	gpointer ud);

/**
 * Handle new accepted socket with optional SSL
 * @param router router object
 * @param fd server socket
 * @param ud opaque userdata
 * @param ssl whether to use SSL on this socket
 */
void rspamd_http_router_handle_socket_ssl(
	struct rspamd_http_connection_router *router,
	int fd,
	gpointer ud,
	gboolean ssl);

/**
 * Free router and all connections associated
 * @param router
 */
void rspamd_http_router_free(struct rspamd_http_connection_router *router);

#ifdef __cplusplus
}
#endif

#endif
