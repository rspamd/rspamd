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

#ifndef RSPAMD_HTTP_ORIGIN_H
#define RSPAMD_HTTP_ORIGIN_H

#include "config.h"
#include "fstring.h"

#ifdef __cplusplus
extern "C" {
#endif

struct rspamd_http_message;

/**
 * The names of a server and the sites that may use it from a web browser.
 *
 * A browser sends requests on behalf of any page that its user opens, so an
 * access that needs no password must tell the own pages of a server from the
 * other ones.
 */
struct rspamd_http_origins;

enum rspamd_http_origin_reason {
	RSPAMD_HTTP_ORIGIN_OK = 0,
	/** A page of another site has sent the request */
	RSPAMD_HTTP_ORIGIN_OTHER_SITE,
	/**
	 * A browser sends Origin with this method, so either it has been removed on
	 * the way, or a program sends headers of a browser
	 */
	RSPAMD_HTTP_ORIGIN_REMOVED,
	/** The page has a name that is not known: it can be a name of an attacker (DNS rebinding) */
	RSPAMD_HTTP_ORIGIN_UNKNOWN_HOST,
};

/* scheme://host:port, a host has at most 253 characters */
#define RSPAMD_HTTP_ORIGIN_MAX_LEN 288

struct rspamd_http_origin_verdict {
	enum rspamd_http_origin_reason reason;
	/** The request has headers that browsers always send and programs usually do not */
	gboolean is_browser;
	/** Another site has not sent the request, though the host can still be unknown */
	gboolean is_own_page;
	/** The header that is the reason, a static string */
	const char *header;
	/** Its value, it belongs to the message */
	rspamd_ftok_t value;
	/** What `rspamd_http_origins_add` needs to accept such a request, empty if nothing helps */
	char missing[RSPAMD_HTTP_ORIGIN_MAX_LEN];
};

/**
 * @param own_hostname name of this machine, can be NULL
 */
struct rspamd_http_origins *rspamd_http_origins_new(const char *own_hostname);

void rspamd_http_origins_free(struct rspamd_http_origins *origins);

/**
 * Adds one of:
 * - `name`: a name of this server, with any scheme and port;
 * - `http(s)://name[:port]`: a site that may use this server;
 * - `*`: all requests are accepted
 * @return NULL or a static string that tells why the entry is ignored
 */
const char *rspamd_http_origins_add(struct rspamd_http_origins *origins, const char *entry);

/**
 * Adds the site of an url, its path and credentials do not matter
 * @return FALSE if the url cannot be parsed; an url with no host is skipped
 */
gboolean rspamd_http_origins_add_url(struct rspamd_http_origins *origins, const char *url);

/**
 * Whether there was `*` among the entries
 */
gboolean rspamd_http_origins_is_any(const struct rspamd_http_origins *origins);

/**
 * Whether a request can use an access that needs no password. The result
 * depends on the method and on the headers of the message only
 */
void rspamd_http_origins_check(const struct rspamd_http_origins *origins,
							   struct rspamd_http_message *msg,
							   struct rspamd_http_origin_verdict *verdict);

/**
 * @return value of the Origin header if that is a site from the list, or NULL
 */
const rspamd_ftok_t *rspamd_http_origins_find_listed(const struct rspamd_http_origins *origins,
													 struct rspamd_http_message *msg);

#ifdef __cplusplus
}
#endif

#endif
