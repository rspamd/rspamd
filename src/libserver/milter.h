/*
 * Copyright 2024 Vsevolod Stakhov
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
#ifndef RSPAMD_MILTER_H
#define RSPAMD_MILTER_H

#include "config.h"
#include "fstring.h"
#include "addr.h"
#include "contrib/libucl/ucl.h"
#include "contrib/libev/ev.h"
#include "ref.h"

#ifdef __cplusplus
extern "C" {
#endif

enum rspamd_milter_reply {
	RSPAMD_MILTER_ADDRCPT = '+',
	RSPAMD_MILTER_DELRCPT = '-',
	RSPAMD_MILTER_ACCEPT = 'a',
	RSPAMD_MILTER_CONTINUE = 'c',
	RSPAMD_MILTER_DISCARD = 'd',
	RSPAMD_MILTER_CHGFROM = 'e',
	RSPAMD_MILTER_ADDHEADER = 'h',
	RSPAMD_MILTER_CHGHEADER = 'm',
	RSPAMD_MILTER_INSHEADER = 'i',
	RSPAMD_MILTER_REPLBODY = 'b',
	RSPAMD_MILTER_REJECT = 'r',
	RSPAMD_MILTER_TEMPFAIL = 't',
	RSPAMD_MILTER_REPLYCODE = 'y',
	RSPAMD_MILTER_OPTNEG = 'O',
	RSPAMD_MILTER_PROGRESS = 'p',
	RSPAMD_MILTER_QUARANTINE = 'q',
};

struct rspamd_email_address;
struct ev_loop;
struct rspamd_http_message;
struct rspamd_config;
/* Forward declaration to avoid heavy includes */
struct rspamd_task;

/**
 * One entry of the `milter_macros` option of a proxy: a macro of the MTA
 * whose value is passed on as a request header
 */
struct rspamd_milter_macro_header {
	/* The macro as an MTA sends it: `{name}`, or one character */
	const char *macro;
	/* The other spelling of a one character macro (`i` and `{i}`) or NULL */
	const char *alt_macro;
	/* The request header that gets the value */
	const char *header;
};

struct rspamd_milter_context {
	const char *spam_header;
	const char *client_ca_name;
	/* `milter_macros`: array of struct rspamd_milter_macro_header, applied
	 * after the fixed table of macros in the order of the array; NULL if
	 * nothing is configured */
	GPtrArray *macro_headers;
	const char *reject_message;
	const char *quarantine_message;
	const char *tempfail_message;
	void *sessions_cache;
	struct rspamd_config *cfg;
	gboolean discard_on_reject;
	gboolean quarantine_on_reject;
};

struct rspamd_milter_session {
	/* Macros of the connection: the ones that came with CONNECT and HELO */
	GHashTable *macros;
	/* Macros of the current transaction; they hide the ones above */
	GHashTable *txn_macros;
	rspamd_inet_addr_t *addr;
	struct rspamd_email_address *from;
	GPtrArray *rcpts;
	rspamd_fstring_t *helo;
	rspamd_fstring_t *hostname;
	rspamd_fstring_t *message;
	GHashTable *mail_esmtp_args; /* ESMTP arguments from MAIL FROM command */
	GPtrArray *rcpt_esmtp_args;  /* Array of GHashTable, one per recipient with ESMTP arguments */
	void *priv;
	ref_entry_t ref;
};

/* Called for each complete message. The session is borrowed by the callback. */
typedef void (*rspamd_milter_finish)(int fd,
									 struct rspamd_milter_session *session, void *ud);

/* Called exactly once when the connection closes; err is NULL for QUIT.
 * The library releases the connection's reference after this callback. */
typedef void (*rspamd_milter_error)(int fd,
									struct rspamd_milter_session *session,
									void *ud, GError *err);

/**
 * Handles socket with milter protocol
 * @param fd
 * @param finish_cb
 * @param error_cb
 * @param ud
 * @return
 */
gboolean rspamd_milter_handle_socket(int fd, ev_tstamp timeout,
									 rspamd_mempool_t *pool,
									 struct ev_loop *ev_base, rspamd_milter_finish finish_cb,
									 rspamd_milter_error error_cb, void *ud);

/**
 * Closes the sessions that don't wait for the result of a scan, for a
 * terminating worker: an MTA keeps its milter connection for the whole SMTP
 * session and applies its default action to the rest of it
 * @return number of closed sessions
 */
unsigned int rspamd_milter_close_sessions(void);

/**
 * Updates userdata for a session, returns previous userdata
 * @param session
 * @param ud
 * @return
 */
void *rspamd_milter_update_userdata(struct rspamd_milter_session *session,
									void *ud);

/**
 * Sets SMTP reply string
 * @param session
 * @param rcode
 * @param xcode
 * @param reply
 * @return
 */
gboolean rspamd_milter_set_reply(struct rspamd_milter_session *session,
								 rspamd_fstring_t *rcode,
								 rspamd_fstring_t *xcode,
								 rspamd_fstring_t *reply);

/**
 * Send some action to the MTA
 * @param fd
 * @param session
 * @param act
 * @return
 */
gboolean rspamd_milter_send_action(struct rspamd_milter_session *session,
								   enum rspamd_milter_reply act, ...);

/* Complete the current message with TEMPFAIL and clear its transaction state. */
void rspamd_milter_send_tempfail(struct rspamd_milter_session *session);

/**
 * Adds some header
 * @param session
 * @param name
 * @param value
 * @return
 */
gboolean rspamd_milter_add_header(struct rspamd_milter_session *session,
								  GString *name, GString *value);

/**
 * Removes some header
 * @param session
 * @param name
 * @return
 */
gboolean rspamd_milter_del_header(struct rspamd_milter_session *session,
								  GString *name);

void rspamd_milter_session_unref(struct rspamd_milter_session *session);

struct rspamd_milter_session *rspamd_milter_session_ref(
	struct rspamd_milter_session *session);

/**
 * Converts milter session to HTTP session that is suitable for Rspamd
 * @param session
 * @return
 */
struct rspamd_http_message *rspamd_milter_to_http(
	struct rspamd_milter_session *session);

/**
 * Convert milter session to HTTP message and store ESMTP args in task
 * @param session milter session
 * @param task task to store ESMTP arguments in
 * @return HTTP message
 */
struct rspamd_http_message *rspamd_milter_to_http_with_task(
	struct rspamd_milter_session *session,
	struct rspamd_task *task);

/**
 * Sends task results to the
 * @param session
 * @param results
 */
void rspamd_milter_send_task_results(struct rspamd_milter_session *session,
									 const ucl_object_t *results,
									 const char *new_body,
									 gsize bodylen);

/**
 * Checks one entry of the `milter_macros` option and adds it to the map.
 *
 * A macro is written as an MTA sends it: `{name}` (1 to 64 characters of
 * letters, digits, `_`, `-` and `.`) or one letter, digit or `_`. A header
 * name is 1 to 64 characters of letters, digits, `-` and `_` and starts with
 * a letter or a digit. Refused are the headers that a milter session sets
 * itself (a macro must not stand in for the envelope, the client address or
 * the fixed table of macros), the ones of the HTTP transport, the ones that
 * name another source of the message, and the hop header of a proxy.
 * `Identity-*` and other guarded headers are allowed: the operator writes
 * the option, and the proxy gates what the session ends up with by the
 * connector of the milter peer, as it gates any request.
 * @param map array of struct rspamd_milter_macro_header
 * @param pool the entry and its strings are allocated here
 * @return FALSE with `err` set if the entry is not valid
 */
gboolean rspamd_milter_macro_map_add(GPtrArray *map, rspamd_mempool_t *pool,
									 const char *macro, const char *header,
									 GError **err);

/**
 * Init internal milter context
 * @param spam_header spam header name (must NOT be NULL)
 */
void rspamd_milter_init_library(const struct rspamd_milter_context *ctx);

/**
 * Returns pool for a session
 * @param session
 * @return
 */
rspamd_mempool_t *rspamd_milter_get_session_pool(
	struct rspamd_milter_session *session);

#ifdef __cplusplus
}
#endif

#endif
