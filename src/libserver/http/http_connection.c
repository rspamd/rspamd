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
#include "http_connection.h"
#include "http_private.h"
#include "http_message.h"
#include "utlist.h"
#include "util.h"
#include "printf.h"
#include "logger.h"
#include "ref.h"
#include "ottery.h"
#include "keypair_private.h"
#include "cryptobox.h"
#include "libutil/libev_helper.h"
#include "libserver/ssl_util.h"
#include "libserver/url.h"

#include "contrib/mumhash/mum.h"
#include "contrib/http-parser/http_parser.h"
#include "unix-std.h"

#include <openssl/err.h>

#define ENCRYPTED_VERSION " HTTP/1.0"

struct _rspamd_http_privbuf {
	rspamd_fstring_t *data;
	const char *zc_buf;
	gsize zc_remain;
	ref_entry_t ref;
};

enum rspamd_http_priv_flags {
	RSPAMD_HTTP_CONN_FLAG_ENCRYPTED = 1u << 0u,
	RSPAMD_HTTP_CONN_FLAG_NEW_HEADER = 1u << 1u,
	RSPAMD_HTTP_CONN_FLAG_RESETED = 1u << 2u,
	RSPAMD_HTTP_CONN_FLAG_TOO_LARGE = 1u << 3u,
	RSPAMD_HTTP_CONN_FLAG_ENCRYPTION_NEEDED = 1u << 4u,
	RSPAMD_HTTP_CONN_FLAG_PROXY = 1u << 5u,
	RSPAMD_HTTP_CONN_FLAG_PROXY_REQUEST = 1u << 6u,
	RSPAMD_HTTP_CONN_OWN_SOCKET = 1u << 7u,
	RSPAMD_HTTP_CONN_FLAG_EARLY_RESPONSE = 1u << 8u, /* Server sent early response during write */
	RSPAMD_HTTP_CONN_FLAG_INNER_COMPLETE = 1u << 9u, /* Decrypted inner message was completed */
	/* Bytes of a message arrived when no message was expected: after a reply */
	RSPAMD_HTTP_CONN_FLAG_UNSOLICITED = 1u << 10u,
	/* An interim (1xx) reply is being read: the final one follows it */
	RSPAMD_HTTP_CONN_FLAG_INTERIM = 1u << 11u,
};

#define IS_CONN_ENCRYPTED(c) ((c)->flags & RSPAMD_HTTP_CONN_FLAG_ENCRYPTED)
#define IS_CONN_RESETED(c) ((c)->flags & RSPAMD_HTTP_CONN_FLAG_RESETED)

static gssize rspamd_http_try_read(int fd,
								   struct rspamd_http_connection *conn,
								   struct rspamd_http_connection_private *priv,
								   struct _rspamd_http_privbuf *pbuf,
								   const char **buf_ptr);

struct rspamd_http_connection_private {
	struct rspamd_http_context *ctx;
	struct rspamd_ssl_connection *ssl;
	struct _rspamd_http_privbuf *buf;
	struct rspamd_keypair_cache *cache;
	struct rspamd_cryptobox_pubkey *peer_key;
	struct rspamd_cryptobox_keypair *local_key;
	struct rspamd_http_header *header;
	struct http_parser parser;
	struct http_parser_settings parser_cb;
	struct rspamd_io_ev ev;
	ev_tstamp timeout; /* legacy/global timeout (fallback) */
	/* Staged timeouts (seconds); 0 means use ctx/defaults */
	ev_tstamp connect_timeout;
	ev_tstamp ssl_timeout;
	ev_tstamp write_timeout;
	ev_tstamp read_timeout;
	struct rspamd_http_message *msg;
	/* How many messages were given to the finish handler on this connection */
	unsigned int completed;
	struct iovec *out;
	unsigned int outlen;
	enum rspamd_http_priv_flags flags;
	gsize wr_pos;
	gsize wr_total;
	/* Keepalive tuning and telemetry */
	double created_ts;                  /* when connection object was created */
	double last_used_ts;                /* last time returned to pool */
	unsigned int reuse_count;           /* number of reuses from keepalive */
	double ka_ttl_override;             /* per-request TTL */
	double ka_idle_override;            /* per-request idle timeout */
	unsigned int ka_max_reuse_override; /* per-request max reuse */
	/* Internal state */
	bool first_write_done;
};

static const rspamd_ftok_t key_header = {
	.begin = "Key",
	.len = 3};
static const rspamd_ftok_t date_header = {
	.begin = "Date",
	.len = 4};
static const rspamd_ftok_t last_modified_header = {
	.begin = "Last-Modified",
	.len = 13};

static void rspamd_http_event_handler(int fd, short what, gpointer ud);
static void rspamd_http_ssl_err_handler(gpointer ud, GError *err);


#define HTTP_ERROR http_error_quark()
GQuark
http_error_quark(void)
{
	return g_quark_from_static_string("http-error-quark");
}

static void
rspamd_http_privbuf_dtor(gpointer ud)
{
	struct _rspamd_http_privbuf *p = (struct _rspamd_http_privbuf *) ud;

	if (p->data) {
		rspamd_fstring_free(p->data);
	}

	g_free(p);
}

static const char *
rspamd_http_code_to_str(int code)
{
	if (code == 200) {
		return "OK";
	}
	else if (code == 404) {
		return "Not found";
	}
	else if (code == 403 || code == 401) {
		return "Not authorized";
	}
	else if (code >= 400 && code < 500) {
		return "Bad request";
	}
	else if (code >= 300 && code < 400) {
		return "See Other";
	}
	else if (code >= 500 && code < 600) {
		return "Internal server error";
	}

	return "Unknown error";
}

static void
rspamd_http_parse_key(rspamd_ftok_t *data, struct rspamd_http_connection *conn,
					  struct rspamd_http_connection_private *priv)
{
	unsigned char *decoded_id;
	const char *eq_pos;
	gsize id_len, pk_len;
	struct rspamd_cryptobox_pubkey *pk;

	if (priv->local_key == NULL) {
		/* In this case we cannot do anything, e.g. we cannot decrypt payload */
		priv->flags &= ~RSPAMD_HTTP_CONN_FLAG_ENCRYPTED;
	}
	else {
		/* Check sanity of what we have */
		eq_pos = memchr(data->begin, '=', data->len);
		if (eq_pos != NULL) {
			decoded_id = rspamd_decode_base32(data->begin, eq_pos - data->begin,
											  &id_len, RSPAMD_BASE32_DEFAULT);

			/*
			 * The key is the rest of the value, and an empty one must not reach
			 * rspamd_pubkey_from_base32: it takes a length of 0 for a
			 * NUL-terminated string, which a header value is not.
			 */
			pk_len = data->begin + data->len - eq_pos - 1;

			if (decoded_id != NULL && id_len >= RSPAMD_KEYPAIR_SHORT_ID_LEN &&
				pk_len > 0) {
				pk = rspamd_pubkey_from_base32(eq_pos + 1, pk_len,
											   RSPAMD_KEYPAIR_KEX);
				if (pk != NULL) {
					/*
					 * Keep a peer key that is already set: a client has
					 * its server key moved in before the reply is read,
					 * and an unauthenticated header must not replace it.
					 * A repeated Key header is ignored the same way.
					 */
					if (priv->msg->peer_key == NULL &&
						memcmp(rspamd_keypair_get_id(priv->local_key),
							   decoded_id,
							   RSPAMD_KEYPAIR_SHORT_ID_LEN) == 0) {
						priv->msg->peer_key = pk;

						if (priv->cache && priv->msg->peer_key) {
							rspamd_keypair_cache_process(priv->cache,
														 priv->local_key,
														 priv->msg->peer_key);
						}
					}
					else {
						rspamd_pubkey_unref(pk);
					}
				}
			}

			priv->flags |= RSPAMD_HTTP_CONN_FLAG_ENCRYPTED;
			g_free(decoded_id);
		}
	}
}

static inline void
rspamd_http_check_special_header(struct rspamd_http_connection *conn,
								 struct rspamd_http_connection_private *priv)
{
	if (rspamd_ftok_casecmp(&priv->header->name, &date_header) == 0) {
		priv->msg->date = rspamd_http_parse_date(priv->header->value.begin,
												 priv->header->value.len);
	}
	else if (rspamd_ftok_casecmp(&priv->header->name, &key_header) == 0) {
		rspamd_http_parse_key(&priv->header->value, conn, priv);
	}
	else if (rspamd_ftok_casecmp(&priv->header->name, &last_modified_header) == 0) {
		priv->msg->last_modified = rspamd_http_parse_date(
			priv->header->value.begin,
			priv->header->value.len);
	}
}

/*
 * Whether the parser delivers bytes that belong to no message in progress.
 * Completing a message runs application code, and the parser goes on over the
 * rest of the same read: with keepalive it is ready for another message, and
 * a synchronous reply re-arms it through rspamd_http_connection_reset. Such
 * bytes must never reach the message that was handed over, or the reply being
 * written, so they are ignored and the connection is not kept alive.
 */
static inline gboolean
rspamd_http_input_after_message(struct rspamd_http_connection *conn)
{
	if (conn->priv->msg == NULL || conn->finished) {
		conn->priv->flags |= RSPAMD_HTTP_CONN_FLAG_UNSOLICITED;
		return TRUE;
	}

	return FALSE;
}

static int
rspamd_http_on_url(http_parser *parser, const char *at, size_t length)
{
	struct rspamd_http_connection *conn =
		(struct rspamd_http_connection *) parser->data;
	struct rspamd_http_connection_private *priv;

	priv = conn->priv;

	if (rspamd_http_input_after_message(conn)) {
		return 0;
	}

	priv->msg->url = rspamd_fstring_append(priv->msg->url, at, length);

	return 0;
}

static int
rspamd_http_on_status(http_parser *parser, const char *at, size_t length)
{
	struct rspamd_http_connection *conn =
		(struct rspamd_http_connection *) parser->data;
	struct rspamd_http_connection_private *priv;

	priv = conn->priv;

	if (rspamd_http_input_after_message(conn)) {
		return 0;
	}

	if (parser->status_code != 200) {
		if (priv->msg->status == NULL) {
			priv->msg->status = rspamd_fstring_new();
		}

		priv->msg->status = rspamd_fstring_append(priv->msg->status, at, length);
	}

	return 0;
}

static void rspamd_http_drop_header(struct rspamd_http_connection_private *priv);

static void
rspamd_http_finish_header(struct rspamd_http_connection *conn,
						  struct rspamd_http_connection_private *priv)
{
	struct rspamd_http_header *hdr;
	khiter_t k;
	int r;

	if (!(priv->flags & RSPAMD_HTTP_CONN_FLAG_NEW_HEADER)) {
		/*
		 * The field never got a value. The parser refuses a line without
		 * ':', but should a field still end this way, it is not a header,
		 * and without the ": " separator the value length below would wrap
		 */
		rspamd_http_drop_header(priv);

		return;
	}

	priv->header->combined = rspamd_fstring_append(priv->header->combined,
												   "\r\n", 2);
	priv->header->value.len = priv->header->combined->len -
							  priv->header->name.len - 4;
	priv->header->value.begin = priv->header->combined->str +
								priv->header->name.len + 2;
	priv->header->name.begin = priv->header->combined->str;

	k = kh_put(rspamd_http_headers_hash, priv->msg->headers, &priv->header->name,
			   &r);

	if (r != 0) {
		kh_value(priv->msg->headers, k) = priv->header;
		hdr = NULL;
	}
	else {
		hdr = kh_value(priv->msg->headers, k);
	}

	DL_APPEND(hdr, priv->header);

	rspamd_http_check_special_header(conn, priv);
}

static void
rspamd_http_init_header(struct rspamd_http_connection_private *priv)
{
	priv->header = g_malloc0(sizeof(struct rspamd_http_header));
	priv->header->combined = rspamd_fstring_new();
}

static int
rspamd_http_on_header_field(http_parser *parser,
							const char *at,
							size_t length)
{
	struct rspamd_http_connection *conn =
		(struct rspamd_http_connection *) parser->data;
	struct rspamd_http_connection_private *priv;

	priv = conn->priv;

	if (rspamd_http_input_after_message(conn)) {
		return 0;
	}

	if (priv->header == NULL) {
		rspamd_http_init_header(priv);
	}
	else if (priv->flags & RSPAMD_HTTP_CONN_FLAG_NEW_HEADER) {
		rspamd_http_finish_header(conn, priv);
		rspamd_http_init_header(priv);
	}

	priv->flags &= ~RSPAMD_HTTP_CONN_FLAG_NEW_HEADER;
	priv->header->combined = rspamd_fstring_append(priv->header->combined,
												   at, length);

	return 0;
}

static int
rspamd_http_on_header_value(http_parser *parser,
							const char *at,
							size_t length)
{
	struct rspamd_http_connection *conn =
		(struct rspamd_http_connection *) parser->data;
	struct rspamd_http_connection_private *priv;

	priv = conn->priv;

	if (rspamd_http_input_after_message(conn)) {
		return 0;
	}

	if (priv->header == NULL) {
		/* Should not happen */
		return -1;
	}

	if (!(priv->flags & RSPAMD_HTTP_CONN_FLAG_NEW_HEADER)) {
		priv->flags |= RSPAMD_HTTP_CONN_FLAG_NEW_HEADER;
		priv->header->combined = rspamd_fstring_append(priv->header->combined,
													   ": ", 2);
		priv->header->name.len = priv->header->combined->len - 2;
	}

	priv->header->combined = rspamd_fstring_append(priv->header->combined,
												   at, length);

	return 0;
}

/*
 * Cap on the body storage that a peer's own declaration may pre-allocate when
 * no message limit is configured to bound it. The declared length is only ever
 * a hint for the initial size and the storage grows geometrically afterwards,
 * so a low cap costs at most a few reallocations on a genuinely large body.
 */
#define RSPAMD_HTTP_BODY_PREALLOC_MAX ((uint64_t) 1024 * 1024)

/*
 * How much body the peer has announced but not sent yet: what is left of
 * `Content-Length` for identity encoding, and what is left of the *current
 * chunk* for chunked encoding. Nothing has been received to back it up, so it
 * may only be used as a hint. ULLONG_MAX is the parser's "not announced" value.
 */
static inline uint64_t
rspamd_http_body_announced(http_parser *parser)
{
	if (parser->content_length == ULLONG_MAX) {
		return 0;
	}

	return parser->content_length;
}

/*
 * Enforces `max_size` over what has been received plus what is still announced.
 * Counting the announcement refuses an oversized body as early as its first
 * fragment, before anything has been read or allocated for it, which is what
 * `on_headers_complete` already does when the length is known up front.
 */
static gboolean
rspamd_http_body_within_limit(struct rspamd_http_connection *conn,
							  struct rspamd_http_message *msg,
							  http_parser *parser,
							  size_t length)
{
	uint64_t received;

	if (conn->max_size == 0) {
		return TRUE;
	}

	received = (uint64_t) msg->body_buf.len + length;

	if (received > conn->max_size) {
		return FALSE;
	}

	if (rspamd_http_body_announced(parser) > conn->max_size - received) {
		return FALSE;
	}

	return TRUE;
}

/*
 * Initial size for the body storage. Deliberately not the announced length on
 * its own: with chunked encoding that is a chunk size the peer picked, so using
 * it unbounded lets a peer of its choosing size an allocation here.
 */
static gsize
rspamd_http_body_prealloc(struct rspamd_http_connection *conn,
						  http_parser *parser,
						  size_t length)
{
	uint64_t hint = rspamd_http_body_announced(parser);

	if (conn->max_size > 0 && hint > conn->max_size) {
		hint = conn->max_size;
	}

	if (hint > RSPAMD_HTTP_BODY_PREALLOC_MAX) {
		hint = RSPAMD_HTTP_BODY_PREALLOC_MAX;
	}

	/* Whatever is already in hand has to fit regardless of the cap */
	if (hint < length) {
		hint = length;
	}

	return (gsize) hint;
}

/*
 * Releases a header that is still being parsed. Ownership of a header moves to
 * the message only in `rspamd_http_finish_header`, so one that never got there
 * -- an unterminated trailer, a connection torn down mid-header -- is ours to
 * free and would otherwise be leaked per message.
 */
static void
rspamd_http_drop_header(struct rspamd_http_connection_private *priv)
{
	if (priv->header != NULL) {
		rspamd_fstring_free(priv->header->combined);
		g_free(priv->header);
		priv->header = NULL;
	}
}

/*
 * If a reply comes before the whole request is sent, the rest of the request is
 * not sent at all. The server still waits for it and would take the next
 * request for the end of the body
 */
static gboolean
rspamd_http_connection_may_be_kept(const struct rspamd_http_connection *conn)
{
	const struct rspamd_http_connection_private *priv = conn->priv;

	return (conn->opts & RSPAMD_HTTP_CLIENT_KEEP_ALIVE) &&
		   !(priv->flags & RSPAMD_HTTP_CONN_FLAG_EARLY_RESPONSE) &&
		   priv->wr_pos >= priv->wr_total;
}

/*
 * If a message was completed since `completed` was noted, it was given to its
 * owner, who is done with this exchange. So what follows the message, valid or
 * not, is not an error of that request. Such a connection is not one to reuse
 */
static gboolean
rspamd_http_connection_drop_leftover(struct rspamd_http_connection *conn,
									 unsigned int completed,
									 gboolean parsed)
{
	struct rspamd_http_connection_private *priv = conn->priv;

	if (priv->completed == completed ||
		(parsed && !(priv->flags & RSPAMD_HTTP_CONN_FLAG_UNSOLICITED))) {
		return FALSE;
	}

	msg_info("got %s after the end of a message, close the connection",
			 parsed ? "data" : "garbage");
	rspamd_http_context_drop_keepalive(priv->ctx, conn);

	return TRUE;
}

static int
rspamd_http_on_headers_complete(http_parser *parser)
{
	struct rspamd_http_connection *conn =
		(struct rspamd_http_connection *) parser->data;
	struct rspamd_http_connection_private *priv;
	struct rspamd_http_message *msg;
	int ret;

	priv = conn->priv;
	msg = priv->msg;

	if (rspamd_http_input_after_message(conn)) {
		return 0;
	}

	if (priv->header != NULL) {
		rspamd_http_finish_header(conn, priv);

		priv->header = NULL;
		priv->flags &= ~RSPAMD_HTTP_CONN_FLAG_NEW_HEADER;
	}

	if (conn->type == RSPAMD_HTTP_CLIENT && parser->type == HTTP_RESPONSE &&
		parser->status_code >= 100 && parser->status_code < 200 &&
		parser->status_code != 101) {
		/*
		 * An interim reply (100 Continue, 103 Early Hints): it is not the
		 * answer to the request, which follows it on this connection
		 */
		priv->flags |= RSPAMD_HTTP_CONN_FLAG_INTERIM;

		return 0;
	}

	if (msg->method == HTTP_HEAD) {
		/* We don't care about the rest */
		rspamd_ev_watcher_stop(priv->ctx->event_loop, &priv->ev);

		msg->code = parser->status_code;
		rspamd_http_connection_ref(conn);
		priv->completed++;
		ret = conn->finish_handler(conn, msg);

		if (rspamd_http_connection_may_be_kept(conn)) {
			rspamd_http_context_push_keepalive(conn->priv->ctx, conn,
											   msg, conn->priv->ctx->event_loop);

			/* push_keepalive() may decline pooling and leave conn->finished == TRUE */
			if (!conn->finished) {
				rspamd_http_connection_reset(conn);
			}
		}
		else {
			conn->finished = TRUE;
		}

		rspamd_http_connection_unref(conn);

		return ret;
	}

	/*
	 * HTTP parser sets content length to (-1) when it doesn't know the real
	 * length, for example, in case of chunked encoding.
	 *
	 * Hence, we skip body setup here
	 */
	if (parser->content_length != ULLONG_MAX && parser->content_length != 0 &&
		msg->method != HTTP_HEAD &&
		!(parser->type == HTTP_RESPONSE &&
		  (parser->status_code / 100 == 1 || parser->status_code == 304))) {
		/*
		 * Not for 1xx and 304: the parser completes them at the end of the
		 * headers, whatever Content-Length says, so there is no body to size
		 */
		if (conn->max_size > 0 &&
			parser->content_length > conn->max_size) {
			/* Too large message */
			priv->flags |= RSPAMD_HTTP_CONN_FLAG_TOO_LARGE;
			return -1;
		}

		/*
		 * The announced length is bounded here exactly as it is in the body
		 * callback: nothing of the body has arrived yet, so this is still only
		 * the peer's word for how much room to make.
		 */
		if (!rspamd_http_message_set_body(msg, NULL,
										  rspamd_http_body_prealloc(conn, parser,
																	0))) {
			return -1;
		}
	}

	if (parser->flags & F_SPAMC) {
		msg->flags |= RSPAMD_HTTP_FLAG_SPAMC;
	}


	msg->method = parser->method;
	msg->code = parser->status_code;

	return 0;
}

static void
rspamd_http_switch_zc(struct _rspamd_http_privbuf *pbuf,
					  struct rspamd_http_message *msg,
					  http_parser *parser)
{
	gsize window;

	if (msg->body_buf.begin == NULL ||
		msg->body_buf.allocated_len <= msg->body_buf.len) {
		/*
		 * There is no mapping to write into (e.g. growing it has just failed),
		 * so stay with the private buffer instead of pointing at nothing
		 */
		pbuf->zc_buf = NULL;
		pbuf->zc_remain = 0;

		return;
	}

	window = msg->body_buf.allocated_len - msg->body_buf.len;

	/*
	 * A zero-copy read lands inside the message's own body storage, which means
	 * the parser is then handed memory the message owns. That is only safe
	 * while every byte in the window is still body: a callback that completes
	 * the message may replace its body, freeing exactly this storage, and the
	 * parser would walk into the bytes that followed the message inside it.
	 *
	 * So the window never reaches past what the peer has announced is still to
	 * come -- the rest of the current chunk under chunked framing, the rest of
	 * Content-Length otherwise. The parser then has nothing left to look at by
	 * the time a message completes, so it does not matter what the callback
	 * does with the storage. With nothing announced there is nothing safe to
	 * read into here, and reads go back to the private buffer, which the event
	 * handler holds across the parse. ULLONG_MAX means the body runs to EOF, so
	 * nothing can follow it and the whole window is body.
	 *
	 * Holding the message instead would not do: it is not reliably refcounted,
	 * rspamd_proxy frees one outright from its finish handler.
	 */
	if (parser->content_length != ULLONG_MAX) {
		if (parser->content_length == 0) {
			pbuf->zc_buf = NULL;
			pbuf->zc_remain = 0;

			return;
		}

		if (parser->content_length < window) {
			window = parser->content_length;
		}
	}

	pbuf->zc_buf = msg->body_buf.begin + msg->body_buf.len;
	pbuf->zc_remain = window;
}

static int
rspamd_http_on_body(http_parser *parser, const char *at, size_t length)
{
	struct rspamd_http_connection *conn =
		(struct rspamd_http_connection *) parser->data;
	struct rspamd_http_connection_private *priv;
	struct rspamd_http_message *msg;
	struct _rspamd_http_privbuf *pbuf;
	const char *p;

	priv = conn->priv;
	msg = priv->msg;
	pbuf = priv->buf;
	p = at;

	if (rspamd_http_input_after_message(conn)) {
		return 0;
	}

	if (!rspamd_http_body_within_limit(conn, msg, parser, length)) {
		/* Body length overflow */
		priv->flags |= RSPAMD_HTTP_CONN_FLAG_TOO_LARGE;
		return -1;
	}

	if (!(msg->flags & RSPAMD_HTTP_FLAG_HAS_BODY)) {
		if (!rspamd_http_message_set_body(msg, NULL,
										  rspamd_http_body_prealloc(conn, parser,
																	length))) {
			return -1;
		}
	}

	if (!pbuf->zc_buf) {
		if (!rspamd_http_message_append_body(msg, at, length)) {
			return -1;
		}

		/* We might have some leftover in our private buffer */
		if (pbuf->data->len == length) {
			/* Switch to zero-copy mode */
			rspamd_http_switch_zc(pbuf, msg, parser);
		}
	}
	else {
		if (msg->body_buf.begin == NULL ||
			msg->body_buf.allocated_len < msg->body_buf.len ||
			msg->body_buf.allocated_len - msg->body_buf.len < length) {
			/*
			 * The parser cannot have read more than the mapping we handed to
			 * it, so this is not expected to happen; bail out rather than write
			 * past the end of the body storage
			 */
			return -1;
		}

		if (msg->body_buf.begin + msg->body_buf.len != at) {
			/* Likely chunked encoding */
			memmove((char *) msg->body_buf.begin + msg->body_buf.len, at, length);
			p = msg->body_buf.begin + msg->body_buf.len;
		}

		/* Adjust zero-copy buf */
		msg->body_buf.len += length;

		if (!(msg->flags & RSPAMD_HTTP_FLAG_SHMEM)) {
			msg->body_buf.c.normal->len += length;
		}

		/*
		 * Re-armed through the same bound as the initial switch, so that the
		 * window cannot creep past the end of the body as the body grows
		 */
		rspamd_http_switch_zc(pbuf, msg, parser);
	}

	if ((conn->opts & RSPAMD_HTTP_BODY_PARTIAL) && !IS_CONN_ENCRYPTED(priv)) {
		/* Incremental update is impossible for encrypted requests so far */
		return (conn->body_handler(conn, msg, p, length));
	}

	return 0;
}

static int
rspamd_http_on_body_decrypted(http_parser *parser, const char *at, size_t length)
{
	struct rspamd_http_connection *conn =
		(struct rspamd_http_connection *) parser->data;
	struct rspamd_http_connection_private *priv;

	priv = conn->priv;

	if (priv->header != NULL) {
		rspamd_http_finish_header(conn, priv);
		priv->header = NULL;
	}

	if (conn->finished) {
		return 0;
	}

	if (priv->msg->body_buf.len == 0) {

		priv->msg->body_buf.begin = at;
		priv->msg->method = parser->method;
		priv->msg->code = parser->status_code;
	}
	else if (priv->msg->body_buf.begin + priv->msg->body_buf.len != at) {
		/*
		 * Chunked encoding inside the encrypted message: the fragments are
		 * separated by the chunk framing, so the body is not contiguous as it
		 * lies. Only `begin` and `len` are reported to the caller, hence the
		 * fragments are packed together here, exactly as the plaintext path
		 * does. The plaintext buffer is ours and the destination is always
		 * behind the fragment being moved.
		 */
		memmove((char *) priv->msg->body_buf.begin + priv->msg->body_buf.len,
				at, length);
	}

	priv->msg->body_buf.len += length;

	return 0;
}

/*
 * The inner message needs an explicit completion callback: without one, an
 * inner body that stops in the middle of its framing consumes every byte of
 * the plaintext without the parser ever reporting an error, and would pass
 * for a complete message.
 *
 * The parser is stopped here as well, so that the caller can tell where the
 * inner message ended. One encrypted envelope carries exactly one message;
 * without the stop, a second message in the same plaintext would keep parsing
 * into the very same `priv->msg`, and an incomplete one would consume the rest
 * of the plaintext while the completion of the first still vouched for it. The
 * parser is a local one, used for this plaintext only, so stopping it affects
 * nothing else.
 */
static int
rspamd_http_on_message_complete_decrypted(http_parser *parser)
{
	struct rspamd_http_connection *conn =
		(struct rspamd_http_connection *) parser->data;
	struct rspamd_http_connection_private *priv = conn->priv;

	if (priv->msg == NULL) {
		/* Arrived after the message was released, see rspamd_http_on_url */
		conn->priv->flags |= RSPAMD_HTTP_CONN_FLAG_UNSOLICITED;
		return 0;
	}

	if (priv->header != NULL) {
		rspamd_http_finish_header(conn, priv);
		priv->header = NULL;
	}

	priv->flags |= RSPAMD_HTTP_CONN_FLAG_INNER_COMPLETE;
	http_parser_pause(parser, 1);

	return 0;
}

static int
rspamd_http_on_headers_complete_decrypted(http_parser *parser)
{
	struct rspamd_http_connection *conn =
		(struct rspamd_http_connection *) parser->data;
	struct rspamd_http_connection_private *priv;
	struct rspamd_http_message *msg;

	priv = conn->priv;
	msg = priv->msg;

	if (msg == NULL) {
		/* Arrived after the message was released, see rspamd_http_on_url */
		conn->priv->flags |= RSPAMD_HTTP_CONN_FLAG_UNSOLICITED;
		return 0;
	}

	if (priv->header != NULL) {
		rspamd_http_finish_header(conn, priv);

		priv->header = NULL;
		priv->flags &= ~RSPAMD_HTTP_CONN_FLAG_NEW_HEADER;
	}

	if (parser->flags & F_SPAMC) {
		priv->msg->flags |= RSPAMD_HTTP_FLAG_SPAMC;
	}

	/*
	 * No HEAD shortcut here: this runs inside the decryption of a message
	 * that is not finished yet, and the method of the outer request line,
	 * which is not authenticated, would decide whether to finish it. The
	 * outer headers handler has already dealt with a HEAD reply of a client.
	 */
	priv->msg->method = parser->method;
	priv->msg->code = parser->status_code;

	return 0;
}

static int
rspamd_http_decrypt_message(struct rspamd_http_connection *conn,
							struct rspamd_http_connection_private *priv,
							struct rspamd_cryptobox_pubkey *peer_key)
{
	unsigned char *nonce, *m;
	const unsigned char *nm;
	gsize dec_len;
	struct rspamd_http_message *msg = priv->msg;
	struct http_parser decrypted_parser;
	struct http_parser_settings decrypted_cb;
	size_t nparsed;

	nonce = msg->body_buf.str;
	m = msg->body_buf.str + crypto_box_noncebytes() +
		crypto_box_macbytes();
	dec_len = msg->body_buf.len - crypto_box_noncebytes() - crypto_box_macbytes();

	if ((nm = rspamd_pubkey_get_nm(peer_key, priv->local_key)) == NULL) {
		nm = rspamd_pubkey_calculate_nm(peer_key, priv->local_key);
	}

	if (!rspamd_cryptobox_decrypt_nm_inplace(m, dec_len, nonce,
											 nm, m - crypto_box_macbytes())) {
		msg_err("cannot verify encrypted message, first bytes of the input: %*xs",
				(int) MIN(msg->body_buf.len, 64), msg->body_buf.begin);
		return -1;
	}

	/* Cleanup message */
	rspamd_http_message_clear_headers(msg);

	if (msg->url != NULL) {
		msg->url = rspamd_fstring_assign(msg->url, "", 0);
	}

msg->body_buf.len = 0;

memset(&decrypted_parser, 0, sizeof(decrypted_parser));
http_parser_init(&decrypted_parser,
				 conn->type == RSPAMD_HTTP_SERVER ? HTTP_REQUEST : HTTP_RESPONSE);

memset(&decrypted_cb, 0, sizeof(decrypted_cb));
decrypted_cb.on_url = rspamd_http_on_url;
decrypted_cb.on_status = rspamd_http_on_status;
decrypted_cb.on_header_field = rspamd_http_on_header_field;
decrypted_cb.on_header_value = rspamd_http_on_header_value;
decrypted_cb.on_headers_complete = rspamd_http_on_headers_complete_decrypted;
decrypted_cb.on_body = rspamd_http_on_body_decrypted;
decrypted_cb.on_message_complete = rspamd_http_on_message_complete_decrypted;
decrypted_parser.data = conn;
decrypted_parser.content_length = dec_len;
priv->flags &= ~RSPAMD_HTTP_CONN_FLAG_INNER_COMPLETE;

nparsed = http_parser_execute(&decrypted_parser, &decrypted_cb, m, dec_len);

if (decrypted_parser.http_errno == HPE_PAUSED) {
	/* Stopped by us at the end of the inner message, not an error */
	http_parser_pause(&decrypted_parser, 0);
}

if (decrypted_parser.http_errno != HPE_OK) {
	msg_err("HTTP parser error: %s when parsing encrypted request",
			http_errno_description(decrypted_parser.http_errno));
	return -1;
}

if (!(priv->flags & RSPAMD_HTTP_CONN_FLAG_INNER_COMPLETE)) {
	msg_err("incomplete encrypted request: the inner message ends in the "
			"middle of its framing");
	return -1;
}

/*
 * The parser stops on the last byte of the inner message, so this is also
 * what says that the message ended exactly where the plaintext does, with
 * no second message behind it
 */
if (nparsed != (size_t) dec_len) {
	msg_err("encrypted request has %z trailing bytes after the inner message",
			(size_t) (dec_len - nparsed));
	return -1;
}

return 0;
}

static int
rspamd_http_on_message_complete(http_parser *parser)
{
	struct rspamd_http_connection *conn =
		(struct rspamd_http_connection *) parser->data;
	struct rspamd_http_connection_private *priv;
	int ret = 0;

	if (conn->finished) {
		return 0;
	}

	priv = conn->priv;

	if (priv->msg == NULL) {
		/* Arrived after the message was released, see rspamd_http_on_url */
		conn->priv->flags |= RSPAMD_HTTP_CONN_FLAG_UNSOLICITED;
		return 0;
	}

	/*
	 * Trailers use the ordinary header callbacks, but the end of the trailer
	 * section arrives here instead of at `on_headers_complete`: the last
	 * trailer has to be finished explicitly or it is both lost and leaked.
	 */
	if (priv->header != NULL) {
		rspamd_http_finish_header(conn, priv);
		priv->header = NULL;
	}

	if (priv->flags & RSPAMD_HTTP_CONN_FLAG_INTERIM) {
		/*
		 * The end of an interim reply: go on reading the final one. The
		 * parser is started anew: it takes a reply with no keep-alive in it
		 * for the last message of its connection, and an interim one says
		 * nothing of that
		 */
		priv->flags &= ~RSPAMD_HTTP_CONN_FLAG_INTERIM;

		/* The final reply has its own reason phrase and headers */
		if (priv->msg->status != NULL) {
			rspamd_fstring_free(priv->msg->status);
			priv->msg->status = NULL;
		}

		rspamd_http_message_clear_headers(priv->msg);
		priv->msg->date = 0;
		priv->msg->last_modified = 0;

		http_parser_init(parser, HTTP_RESPONSE);

		return 0;
	}

	if ((conn->opts & RSPAMD_HTTP_REQUIRE_ENCRYPTION) && !IS_CONN_ENCRYPTED(priv)) {
		priv->flags |= RSPAMD_HTTP_CONN_FLAG_ENCRYPTION_NEEDED;
		msg_err("unencrypted connection when encryption has been requested");
		return -1;
	}

	if ((conn->opts & RSPAMD_HTTP_BODY_PARTIAL) == 0 && IS_CONN_ENCRYPTED(priv)) {

		if (priv->local_key == NULL || priv->msg->peer_key == NULL ||
			priv->msg->body_buf.len < crypto_box_noncebytes() +
										  crypto_box_macbytes()) {
			msg_err("cannot decrypt message");
			return -1;
		}

		/* We have keys, so we can decrypt message */
		ret = rspamd_http_decrypt_message(conn, priv, priv->msg->peer_key);

		if (ret != 0) {
			return ret;
		}

		/* A message that was handed over already is not handed over twice */
		if (conn->finished || priv->msg == NULL) {
			return 0;
		}

		if (conn->body_handler != NULL) {
			rspamd_http_connection_ref(conn);
			ret = conn->body_handler(conn,
									 priv->msg,
									 priv->msg->body_buf.begin,
									 priv->msg->body_buf.len);
			rspamd_http_connection_unref(conn);
		}
	}
	else if ((conn->opts & RSPAMD_HTTP_BODY_PARTIAL) == 0 && conn->body_handler) {
		g_assert(conn->body_handler != NULL);
		rspamd_http_connection_ref(conn);
		ret = conn->body_handler(conn,
								 priv->msg,
								 priv->msg->body_buf.begin,
								 priv->msg->body_buf.len);
		rspamd_http_connection_unref(conn);
	}

	if (ret == 0) {
		rspamd_ev_watcher_stop(priv->ctx->event_loop, &priv->ev);
		rspamd_http_connection_ref(conn);
		priv->completed++;
		ret = conn->finish_handler(conn, priv->msg);

		if (rspamd_http_connection_may_be_kept(conn)) {
			rspamd_http_context_push_keepalive(conn->priv->ctx, conn,
											   priv->msg, conn->priv->ctx->event_loop);

			/* push_keepalive() may decline pooling and leave conn->finished == TRUE */
			if (!conn->finished) {
				rspamd_http_connection_reset(conn);
			}
		}
		else {
			conn->finished = TRUE;
		}

		rspamd_http_connection_unref(conn);
	}

	return ret;
}

static void
rspamd_http_simple_client_helper(struct rspamd_http_connection *conn)
{
	struct rspamd_http_connection_private *priv;
	gpointer ssl;
	int request_method;
	GString *prev_host = NULL;

	priv = conn->priv;
	ssl = priv->ssl;
	priv->ssl = NULL;

	/* Preserve data */
	if (priv->msg) {
		request_method = priv->msg->method;
		/* Preserve host for keepalive */
		prev_host = priv->msg->host;
		priv->msg->host = NULL;
	}

	rspamd_http_connection_reset(conn);
	priv->ssl = ssl;

	/* Plan read message */

	if (conn->opts & RSPAMD_HTTP_CLIENT_SHARED) {
		rspamd_http_connection_read_message_shared(conn, conn->ud,
												   (priv->read_timeout > 0 ? priv->read_timeout : conn->priv->timeout));
	}
	else {
		rspamd_http_connection_read_message(conn, conn->ud,
											(priv->read_timeout > 0 ? priv->read_timeout : conn->priv->timeout));
	}

	if (priv->msg) {
		priv->msg->method = request_method;
		priv->msg->host = prev_host;
	}
	else {
		if (prev_host) {
			g_string_free(prev_host, TRUE);
		}
	}
}

static inline void
rspamd_http_connection_stop_watcher(struct rspamd_http_connection_private *priv);

static void
rspamd_http_write_helper(struct rspamd_http_connection *conn)
{
	struct rspamd_http_connection_private *priv;
	struct iovec *start;
	unsigned int niov, i;
	int flags = 0;
	gsize remain;
	gssize r;
	GError *err;
	struct iovec *cur_iov;
	struct msghdr msg;

	priv = conn->priv;

	if (priv->wr_pos == priv->wr_total) {
		goto call_finish_handler;
	}

	start = &priv->out[0];
	niov = priv->outlen;
	remain = priv->wr_pos;
	/* We know that niov is small enough for that */
	if (priv->ssl) {
		/* Might be recursive! */
		cur_iov = g_malloc(niov * sizeof(struct iovec));
	}
	else {
		cur_iov = alloca(niov * sizeof(struct iovec));
	}
	memcpy(cur_iov, priv->out, niov * sizeof(struct iovec));
	for (i = 0; i < priv->outlen && remain > 0; i++) {
		/* Find out the first iov required */
		start = &cur_iov[i];
		if (start->iov_len <= remain) {
			remain -= start->iov_len;
			start = &cur_iov[i + 1];
			niov--;
		}
		else {
			start->iov_base = (void *) ((char *) start->iov_base + remain);
			start->iov_len -= remain;
			remain = 0;
		}
	}

	memset(&msg, 0, sizeof(msg));
	msg.msg_iov = start;
	msg.msg_iovlen = MIN(IOV_MAX, niov);
	g_assert(niov > 0);
#ifdef MSG_NOSIGNAL
	flags = MSG_NOSIGNAL;
#endif

	if (priv->ssl) {
		r = rspamd_ssl_writev(priv->ssl, msg.msg_iov, msg.msg_iovlen);
		g_free(cur_iov);
	}
	else {
		r = sendmsg(conn->fd, &msg, flags);
	}

	if (r == -1) {
		int saved_errno = errno;

		if (!priv->ssl) {
			/* Check if server sent an early response (e.g., 413) */
			if (saved_errno == EPIPE || saved_errno == ECONNRESET ||
				saved_errno == ENOTCONN) {
				struct _rspamd_http_privbuf *pbuf = priv->buf;
				const char *d;
				gssize read_res;

				REF_RETAIN(pbuf);
				read_res = rspamd_http_try_read(conn->fd, conn, priv, pbuf, &d);

				if (read_res > 0) {
					const unsigned int completed = priv->completed;

					msg_debug("got early server response (%z bytes) during write, processing",
							  read_res);
					priv->flags &= ~RSPAMD_HTTP_CONN_FLAG_UNSOLICITED;

					gboolean parsed = http_parser_execute(&priv->parser, &priv->parser_cb,
														  d, read_res) == (size_t) read_res &&
									  priv->parser.http_errno == 0;

					if (!rspamd_http_connection_drop_leftover(conn, completed, parsed) &&
						!parsed) {
						err = g_error_new(HTTP_ERROR, 400,
										  "HTTP parser error on early response: %s",
										  http_errno_description(priv->parser.http_errno));
						rspamd_http_connection_stop_watcher(priv);
						rspamd_http_connection_ref(conn);
						conn->error_handler(conn, err);
						rspamd_http_connection_unref(conn);
						g_error_free(err);
					}

					REF_RELEASE(pbuf);
					return;
				}

				REF_RELEASE(pbuf);
			}

			err = g_error_new(HTTP_ERROR, 500, "IO write error: %s", strerror(saved_errno));
			rspamd_http_connection_stop_watcher(priv);
			rspamd_http_connection_ref(conn);
			conn->error_handler(conn, err);
			rspamd_http_connection_unref(conn);
			g_error_free(err);
		}

		return;
	}
	else {
		priv->wr_pos += r;
	}

	if (priv->wr_pos >= priv->wr_total) {
		goto call_finish_handler;
	}
	else {
		/* Want to write more */
		priv->flags &= ~RSPAMD_HTTP_CONN_FLAG_RESETED;

		if (priv->ssl && r > 0) {
			/* We can write more data... */
			rspamd_http_write_helper(conn);
			return;
		}
	}

	return;

call_finish_handler:
	rspamd_ev_watcher_stop(priv->ctx->event_loop, &priv->ev);

	if ((conn->opts & RSPAMD_HTTP_CLIENT_SIMPLE) == 0) {
		rspamd_http_connection_ref(conn);
		conn->finished = TRUE;
		conn->finish_handler(conn, priv->msg);
		rspamd_http_connection_unref(conn);
	}
	else {
		if (priv->flags & RSPAMD_HTTP_CONN_FLAG_EARLY_RESPONSE) {
			/* Early response already being processed */
			rspamd_ev_watcher_reschedule(priv->ctx->event_loop, &priv->ev, EV_READ);
		}
		else {
			/* Plan read message */
			priv->first_write_done = true;
			rspamd_http_simple_client_helper(conn);
		}
	}
}

static gssize
rspamd_http_try_read(int fd,
					 struct rspamd_http_connection *conn,
					 struct rspamd_http_connection_private *priv,
					 struct _rspamd_http_privbuf *pbuf,
					 const char **buf_ptr)
{
	gssize r;
	char *data;
	gsize len;
	struct rspamd_http_message *msg;

	msg = priv->msg;

	if (pbuf->zc_buf == NULL) {
		data = priv->buf->data->str;
		len = priv->buf->data->allocated;
	}
	else {
		data = (char *) pbuf->zc_buf;
		len = pbuf->zc_remain;

		if (len == 0) {
			if (rspamd_http_message_grow_body(priv->msg,
											  priv->buf->data->allocated)) {
				rspamd_http_switch_zc(pbuf, msg, &priv->parser);
				data = (char *) pbuf->zc_buf;
				len = pbuf->zc_remain;
			}

			if (pbuf->zc_buf == NULL || len == 0) {
				/*
				 * There is no room left in the body storage and no way to get
				 * any (growing it has just failed). Read into the private
				 * buffer instead: appending it to the body then fails in the
				 * parser callback and the error is reported through the usual
				 * path, whereas here we would have written past the mapping.
				 */
				pbuf->zc_buf = NULL;
				pbuf->zc_remain = 0;
				data = priv->buf->data->str;
				len = priv->buf->data->allocated;
			}
		}
	}

	if (priv->ssl) {
		r = rspamd_ssl_read(priv->ssl, data, len);
	}
	else {
		r = read(fd, data, len);
	}

	if (r <= 0) {
		return r;
	}
	else {
		if (pbuf->zc_buf == NULL) {
			priv->buf->data->len = r;
		}
		else {
			pbuf->zc_remain -= r;
			pbuf->zc_buf += r;
		}
	}

	if (buf_ptr) {
		*buf_ptr = data;
	}

	return r;
}

static void
rspamd_http_ssl_err_handler(gpointer ud, GError *err)
{
	struct rspamd_http_connection *conn = (struct rspamd_http_connection *) ud;
	struct rspamd_http_connection_private *priv = conn->priv;

	/* Error is terminal, stop watcher before delegating to user handler */
	rspamd_http_connection_stop_watcher(priv);

	rspamd_http_connection_ref(conn);
	conn->error_handler(conn, err);
	rspamd_http_connection_unref(conn);
}

static inline void
rspamd_http_connection_stop_watcher(struct rspamd_http_connection_private *priv)
{
	rspamd_ev_watcher_stop(priv->ctx->event_loop, &priv->ev);
}

static void
rspamd_http_event_handler(int fd, short what, gpointer ud)
{
	struct rspamd_http_connection *conn = (struct rspamd_http_connection *) ud;
	struct rspamd_http_connection_private *priv;
	struct _rspamd_http_privbuf *pbuf;
	const char *d;
	gssize r;
	GError *err;

	priv = conn->priv;
	pbuf = priv->buf;
	REF_RETAIN(pbuf);
	rspamd_http_connection_ref(conn);
	/* To tell if a message is completed by what is read here */
	const unsigned int completed = priv->completed;

	if (what & EV_READ) {
		/* Check for early response while still sending request (client only) */
		if (conn->type == RSPAMD_HTTP_CLIENT &&
			priv->wr_pos < priv->wr_total && priv->wr_total > 0) {
			/* Check for connection errors (io_uring reports POLLERR as EV_READ) */
			if (!priv->first_write_done) {
				int sock_err = 0;
				socklen_t sock_err_len = sizeof(sock_err);

				if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &sock_err, &sock_err_len) == 0 &&
					sock_err != 0) {
					err = g_error_new(HTTP_ERROR, 500,
									  "Connection failed: %s", strerror(sock_err));
					rspamd_http_connection_stop_watcher(priv);
					conn->error_handler(conn, err);
					g_error_free(err);

					REF_RELEASE(pbuf);
					rspamd_http_connection_unref(conn);

					return;
				}
			}

			msg_debug("received early server response while still writing request "
					  "(sent %uz of %uz bytes)",
					  priv->wr_pos, priv->wr_total);
			priv->wr_pos = priv->wr_total;
			priv->flags |= RSPAMD_HTTP_CONN_FLAG_EARLY_RESPONSE;
		}

	read_again:
		r = rspamd_http_try_read(fd, conn, priv, pbuf, &d);

		if (r > 0) {
			priv->flags &= ~RSPAMD_HTTP_CONN_FLAG_UNSOLICITED;

			if (http_parser_execute(&priv->parser, &priv->parser_cb,
									d, r) != (size_t) r ||
				priv->parser.http_errno != 0) {
				if (rspamd_http_connection_drop_leftover(conn, completed, FALSE)) {
					REF_RELEASE(pbuf);
					rspamd_http_connection_unref(conn);

					return;
				}

				if (priv->flags & RSPAMD_HTTP_CONN_FLAG_TOO_LARGE) {
					err = g_error_new(HTTP_ERROR, 413,
									  "Request entity too large: %zu",
									  (size_t) priv->parser.content_length);
				}
				else if (priv->flags & RSPAMD_HTTP_CONN_FLAG_ENCRYPTION_NEEDED) {
					err = g_error_new(HTTP_ERROR, 400,
									  "Encryption required");
				}
				else if (priv->parser.http_errno == HPE_CLOSED_CONNECTION) {
					msg_err("got garbage after end of the message, ignore it");

					REF_RELEASE(pbuf);
					rspamd_http_connection_unref(conn);

					return;
				}
				else {
					if (priv->parser.http_errno > HPE_CB_status) {
						err = g_error_new(HTTP_ERROR, 400,
										  "HTTP parser error: %s",
										  http_errno_description(priv->parser.http_errno));
					}
					else {
						err = g_error_new(HTTP_ERROR, 500,
										  "HTTP parser internal error: %s",
										  http_errno_description(priv->parser.http_errno));
					}
				}

				if (!conn->finished) {
					rspamd_http_connection_stop_watcher(priv);
					conn->error_handler(conn, err);
				}
				else {
					msg_err("got error after HTTP request is finished: %e", err);
				}

				g_error_free(err);

				REF_RELEASE(pbuf);
				rspamd_http_connection_unref(conn);

				return;
			}

			if (rspamd_http_connection_drop_leftover(conn, completed, TRUE)) {
				REF_RELEASE(pbuf);
				rspamd_http_connection_unref(conn);

				return;
			}

			/*
			 * SSL_read returns at most the room left in our buffer and keeps
			 * the rest of the TLS record decrypted inside OpenSSL: the socket
			 * will not become readable for it again, so drain it now. Parser
			 * callbacks can finish or reset the connection and replace its
			 * read buffer, stop then.
			 */
			if (priv->ssl && !conn->finished && !IS_CONN_RESETED(priv) &&
				priv->buf == pbuf && priv->msg != NULL &&
				rspamd_ssl_pending(priv->ssl) > 0) {
				goto read_again;
			}
		}
		else if (r == 0) {
			/* We can still call http parser */
			http_parser_execute(&priv->parser, &priv->parser_cb, d, r);

			if (priv->completed != completed) {
				/*
				 * A message that ends where the stream ends is complete, and
				 * its owner has it. The connection is over, whatever its
				 * headers said about keeping it
				 */
				rspamd_http_context_drop_keepalive(priv->ctx, conn);
				REF_RELEASE(pbuf);
				rspamd_http_connection_unref(conn);

				return;
			}

			if (!conn->finished) {
				err = g_error_new(HTTP_ERROR,
								  400,
								  "IO read error: unexpected EOF");
				rspamd_http_connection_stop_watcher(priv);
				conn->error_handler(conn, err);
				g_error_free(err);
			}
			REF_RELEASE(pbuf);
			rspamd_http_connection_unref(conn);

			return;
		}
		else {
			if (!priv->ssl) {
				if (!conn->finished) {
					err = g_error_new(HTTP_ERROR,
									  500,
									  "HTTP IO read error: %s",
									  strerror(errno));
					rspamd_http_connection_stop_watcher(priv);
					conn->error_handler(conn, err);
					g_error_free(err);
				}
				else {
					msg_err("got error after HTTP request is finished: %s",
							strerror(errno));
				}
			}

			REF_RELEASE(pbuf);
			rspamd_http_connection_unref(conn);

			return;
		}
	}
	else if (what & EV_TIMEOUT) {
		if (!priv->ssl) {
			/* Let's try to read from the socket first */
			r = rspamd_http_try_read(fd, conn, priv, pbuf, &d);

			if (r > 0) {
				priv->flags &= ~RSPAMD_HTTP_CONN_FLAG_UNSOLICITED;

				gboolean parsed = http_parser_execute(&priv->parser, &priv->parser_cb,
													  d, r) == (size_t) r &&
								  priv->parser.http_errno == 0;

				if (rspamd_http_connection_drop_leftover(conn, completed, parsed)) {
					REF_RELEASE(pbuf);
					rspamd_http_connection_unref(conn);

					return;
				}

				if (!parsed) {
					err = g_error_new(HTTP_ERROR, 400,
									  "HTTP parser error: %s",
									  http_errno_description(priv->parser.http_errno));

					if (!conn->finished) {
						rspamd_http_connection_stop_watcher(priv);
						conn->error_handler(conn, err);
					}
					else {
						msg_err("got error after HTTP request is finished: %e", err);
					}

					g_error_free(err);

					REF_RELEASE(pbuf);
					rspamd_http_connection_unref(conn);

					return;
				}

				/*
				 * The one-shot timer has already expired, so if the drained
				 * data did not complete the message, the connection would be
				 * left with no deadline at all: report a timeout instead
				 */
				if (!conn->finished && !IS_CONN_RESETED(priv)) {
					err = g_error_new(HTTP_ERROR, 408,
									  "IO timeout: incomplete message at deadline");
					rspamd_http_connection_stop_watcher(priv);
					conn->error_handler(conn, err);
					g_error_free(err);
				}

				REF_RELEASE(pbuf);
				rspamd_http_connection_unref(conn);

				return;
			}
			else {
				err = g_error_new(HTTP_ERROR, 408,
								  "IO timeout");
				rspamd_http_connection_stop_watcher(priv);
				conn->error_handler(conn, err);
				g_error_free(err);

				REF_RELEASE(pbuf);
				rspamd_http_connection_unref(conn);

				return;
			}
		}
		else {
			/* In case of SSL we disable this logic as we already came from SSL handler */
			REF_RELEASE(pbuf);
			rspamd_http_connection_unref(conn);

			return;
		}
	}
	else if (what & EV_WRITE) {
		/* The socket is connected (and TLS handshaking has finished). Switch
		 * to the write deadline once, without extending it on later writes.
		 * Keep the existing deadline when only a single timeout is used. */
		if (priv->ev.timeout != priv->timeout) {
			rspamd_ev_watcher_stop(priv->ctx->event_loop, &priv->ev);
			rspamd_ev_watcher_start(priv->ctx->event_loop, &priv->ev, priv->timeout);
		}
		rspamd_http_write_helper(conn);
	}

	REF_RELEASE(pbuf);
	rspamd_http_connection_unref(conn);
}

static void
rspamd_http_parser_reset(struct rspamd_http_connection *conn)
{
	struct rspamd_http_connection_private *priv = conn->priv;

	http_parser_init(&priv->parser,
					 conn->type == RSPAMD_HTTP_SERVER ? HTTP_REQUEST : HTTP_RESPONSE);

	priv->parser_cb.on_url = rspamd_http_on_url;
	priv->parser_cb.on_status = rspamd_http_on_status;
	priv->parser_cb.on_header_field = rspamd_http_on_header_field;
	priv->parser_cb.on_header_value = rspamd_http_on_header_value;
	priv->parser_cb.on_headers_complete = rspamd_http_on_headers_complete;
	priv->parser_cb.on_body = rspamd_http_on_body;
	priv->parser_cb.on_message_complete = rspamd_http_on_message_complete;
}

/* What a request may set for itself and must not leave for the next one */
static void
rspamd_http_connection_set_defaults(struct rspamd_http_connection *conn)
{
	struct rspamd_http_connection_private *priv = conn->priv;
	const struct rspamd_http_context *ctx = priv->ctx;

	priv->connect_timeout = ctx->config.connect_timeout;
	priv->ssl_timeout = ctx->config.ssl_timeout;
	priv->write_timeout = ctx->config.write_timeout;
	priv->read_timeout = ctx->config.read_timeout;
	priv->ka_ttl_override = 0;
	priv->ka_idle_override = 0;
	priv->ka_max_reuse_override = 0;
	conn->max_size = 0;

	if (priv->peer_key) {
		rspamd_pubkey_unref(priv->peer_key);
		priv->peer_key = NULL;
	}

	if (priv->local_key) {
		rspamd_keypair_unref(priv->local_key);
		priv->local_key = NULL;
	}

	if (conn->type == RSPAMD_HTTP_CLIENT && ctx->client_kp) {
		priv->local_key = rspamd_keypair_ref(ctx->client_kp);
	}

	priv->flags &= ~(RSPAMD_HTTP_CONN_FLAG_UNSOLICITED | RSPAMD_HTTP_CONN_FLAG_INTERIM |
					 RSPAMD_HTTP_CONN_FLAG_ENCRYPTED);
}

static struct rspamd_http_connection *
rspamd_http_connection_new_common(struct rspamd_http_context *ctx,
								  int fd,
								  rspamd_http_body_handler_t body_handler,
								  rspamd_http_error_handler_t error_handler,
								  rspamd_http_finish_handler_t finish_handler,
								  unsigned opts,
								  enum rspamd_http_connection_type type,
								  enum rspamd_http_priv_flags priv_flags,
								  struct upstream *proxy_upstream)
{
	struct rspamd_http_connection *conn;
	struct rspamd_http_connection_private *priv;

	g_assert(error_handler != NULL && finish_handler != NULL);

	if (ctx == NULL) {
		ctx = rspamd_http_context_default();
	}

	conn = g_malloc0(sizeof(struct rspamd_http_connection));
	conn->opts = opts;
	conn->type = type;
	conn->body_handler = body_handler;
	conn->error_handler = error_handler;
	conn->finish_handler = finish_handler;
	conn->fd = fd;
	conn->ref = 1;
	conn->finished = FALSE;

	/* Init priv */
	priv = g_malloc0(sizeof(struct rspamd_http_connection_private));
	conn->priv = priv;
	priv->ctx = ctx;
	/* Initialize keepalive telemetry */
	priv->created_ts = (ctx->event_loop ? ev_now(ctx->event_loop) : rspamd_get_ticks(FALSE));
	priv->last_used_ts = 0;
	priv->reuse_count = 0;
	priv->first_write_done = false;
	priv->flags = priv_flags;

	if (type == RSPAMD_HTTP_SERVER) {
		priv->cache = ctx->server_kp_cache;
	}
	else {
		priv->cache = ctx->client_kp_cache;
	}

	rspamd_http_connection_set_defaults(conn);
	rspamd_http_parser_reset(conn);
	priv->parser.data = conn;

	return conn;
}

struct rspamd_http_connection *
rspamd_http_connection_new_server(struct rspamd_http_context *ctx,
								  int fd,
								  rspamd_http_body_handler_t body_handler,
								  rspamd_http_error_handler_t error_handler,
								  rspamd_http_finish_handler_t finish_handler,
								  unsigned opts)
{
	return rspamd_http_connection_new_common(ctx, fd, body_handler,
											 error_handler, finish_handler, opts, RSPAMD_HTTP_SERVER, 0, NULL);
}

struct rspamd_http_connection *
rspamd_http_connection_new_client_socket(struct rspamd_http_context *ctx,
										 rspamd_http_body_handler_t body_handler,
										 rspamd_http_error_handler_t error_handler,
										 rspamd_http_finish_handler_t finish_handler,
										 unsigned opts,
										 int fd)
{
	return rspamd_http_connection_new_common(ctx, fd, body_handler,
											 error_handler, finish_handler, opts, RSPAMD_HTTP_CLIENT, 0, NULL);
}

struct rspamd_http_connection *
rspamd_http_connection_new_client(struct rspamd_http_context *ctx,
								  rspamd_http_body_handler_t body_handler,
								  rspamd_http_error_handler_t error_handler,
								  rspamd_http_finish_handler_t finish_handler,
								  unsigned opts,
								  rspamd_inet_addr_t *addr)
{
	int fd;

	if (ctx == NULL) {
		ctx = rspamd_http_context_default();
	}

	if (ctx->http_proxies) {
		struct upstream *up = rspamd_upstream_get(ctx->http_proxies,
												  RSPAMD_UPSTREAM_ROUND_ROBIN, NULL, 0);

		if (up) {
			rspamd_inet_addr_t *proxy_addr = rspamd_upstream_addr_next(up);

			fd = rspamd_inet_address_connect(proxy_addr, SOCK_STREAM, TRUE);

			if (fd == -1) {
				msg_info("cannot connect to http proxy %s: %s",
						 rspamd_inet_address_to_string_pretty(proxy_addr),
						 strerror(errno));
				rspamd_upstream_fail(up, TRUE, strerror(errno));

				return NULL;
			}

			/* The selected proxy upstream is handed off to new_common but
			 * never tracked through the request lifecycle here; retire the
			 * inflight counter at connect-success time so P2C scoring stays
			 * accurate. Wiring per-request success/failure is left for a
			 * follow-up. */
			rspamd_upstream_release(up);

			return rspamd_http_connection_new_common(ctx, fd, body_handler,
													 error_handler, finish_handler, opts,
													 RSPAMD_HTTP_CLIENT,
													 RSPAMD_HTTP_CONN_OWN_SOCKET | RSPAMD_HTTP_CONN_FLAG_PROXY,
													 up);
		}
		else {
			/*
			 * Proxies are configured but none usable right now (all dead or
			 * pending DNS resolution). Surface this so the admin knows
			 * traffic is going direct instead of silently bypassing the
			 * configured proxy chain.
			 */
			msg_info("no http proxy upstream available "
					 "(all dead or pending DNS); falling back to direct connect");
		}
	}

	/* Unproxied version */
	fd = rspamd_inet_address_connect(addr, SOCK_STREAM, TRUE);

	if (fd == -1) {
		msg_info("cannot connect make http connection to %s: %s",
				 rspamd_inet_address_to_string_pretty(addr),
				 strerror(errno));

		return NULL;
	}

	return rspamd_http_connection_new_common(ctx, fd, body_handler,
											 error_handler, finish_handler, opts,
											 RSPAMD_HTTP_CLIENT,
											 RSPAMD_HTTP_CONN_OWN_SOCKET,
											 NULL);
}

struct rspamd_http_connection *
rspamd_http_connection_reuse_keepalive(struct rspamd_http_context *ctx,
									   rspamd_http_body_handler_t body_handler,
									   rspamd_http_error_handler_t error_handler,
									   rspamd_http_finish_handler_t finish_handler,
									   const rspamd_inet_addr_t *addr,
									   const char *host,
									   unsigned int ssl_flags)
{
	struct rspamd_http_connection *conn;

	conn = rspamd_http_context_check_keepalive(ctx, addr, host, ssl_flags);

	if (conn == NULL) {
		return NULL;
	}

	/* The pool is shared, so the user before may be of another kind */
	conn->body_handler = body_handler;
	conn->error_handler = error_handler;
	conn->finish_handler = finish_handler;

	rspamd_http_connection_set_defaults(conn);

	return conn;
}

struct rspamd_http_connection *
rspamd_http_connection_new_client_keepalive(struct rspamd_http_context *ctx,
											rspamd_http_body_handler_t body_handler,
											rspamd_http_error_handler_t error_handler,
											rspamd_http_finish_handler_t finish_handler,
											unsigned opts,
											rspamd_inet_addr_t *addr,
											const char *host)
{
	struct rspamd_http_connection *conn;

	if (ctx == NULL) {
		ctx = rspamd_http_context_default();
	}

	unsigned int ssl_flags = 0;

	if (opts & RSPAMD_HTTP_CLIENT_SSL) {
		ssl_flags |= RSPAMD_HTTP_KEEPALIVE_SSL;

		if (opts & RSPAMD_HTTP_CLIENT_SSL_NOVERIFY) {
			ssl_flags |= RSPAMD_HTTP_KEEPALIVE_SSL_NOVERIFY;
		}
	}

	conn = rspamd_http_connection_reuse_keepalive(ctx, body_handler,
												  error_handler, finish_handler,
												  addr, host, ssl_flags);

	if (conn) {
		return conn;
	}

	conn = rspamd_http_connection_new_client(ctx,
											 body_handler, error_handler, finish_handler,
											 opts | RSPAMD_HTTP_CLIENT_SIMPLE | RSPAMD_HTTP_CLIENT_KEEP_ALIVE,
											 addr);

	if (conn) {
		rspamd_http_context_prepare_keepalive(ctx, conn, addr, host, ssl_flags);
	}

	return conn;
}

void rspamd_http_connection_reset(struct rspamd_http_connection *conn)
{
	struct rspamd_http_connection_private *priv;
	struct rspamd_http_message *msg;

	priv = conn->priv;
	msg = priv->msg;

	/* Clear request */
	if (msg != NULL) {
		if (msg->peer_key) {
			priv->peer_key = msg->peer_key;
			msg->peer_key = NULL;
		}
		rspamd_http_message_unref(msg);
		priv->msg = NULL;
	}

	conn->finished = FALSE;
	/* Clear priv */
	rspamd_http_drop_header(priv);
	rspamd_ev_watcher_stop(priv->ctx->event_loop, &priv->ev);

	if (!(priv->flags & RSPAMD_HTTP_CONN_FLAG_RESETED)) {
		rspamd_http_parser_reset(conn);
	}

	if (priv->buf != NULL) {
		REF_RELEASE(priv->buf);
		priv->buf = NULL;
	}

	if (priv->out != NULL) {
		g_free(priv->out);
		priv->out = NULL;
	}

	priv->flags |= RSPAMD_HTTP_CONN_FLAG_RESETED;
}

struct rspamd_http_message *
rspamd_http_connection_steal_msg(struct rspamd_http_connection *conn)
{
	struct rspamd_http_connection_private *priv;
	struct rspamd_http_message *msg;

	priv = conn->priv;
	msg = priv->msg;

	/* Clear request */
	if (msg != NULL) {
		if (msg->peer_key) {
			priv->peer_key = msg->peer_key;
			msg->peer_key = NULL;
		}
		priv->msg = NULL;
	}

	return msg;
}

struct rspamd_http_message *
rspamd_http_connection_copy_msg(struct rspamd_http_message *msg, GError **err)
{
	struct rspamd_http_message *new_msg;
	struct rspamd_http_header *hdr, *nhdr, *nhdrs, *hcur;
	const char *old_body;
	gsize old_len;
	struct stat st;
	union _rspamd_storage_u *storage;

	new_msg = rspamd_http_new_message(msg->type);
	new_msg->flags = msg->flags;

	if (msg->body_buf.len > 0) {

		if (msg->flags & RSPAMD_HTTP_FLAG_SHMEM) {
			gsize body_off = 0;

			/* Avoid copying by just mapping a shared segment */
			new_msg->flags |= RSPAMD_HTTP_FLAG_SHMEM_IMMUTABLE;

			storage = &new_msg->body_buf.c;
			storage->shared.name = NULL;
			storage->shared.shm_fd = dup(msg->body_buf.c.shared.shm_fd);
			new_msg->body_buf.str = MAP_FAILED;

			if (storage->shared.shm_fd == -1) {
				rspamd_http_message_unref(new_msg);
				g_set_error(err, http_error_quark(), errno,
							"cannot dup shmem fd: %d: %s",
							msg->body_buf.c.shared.shm_fd, strerror(errno));

				return NULL;
			}

			if (fstat(storage->shared.shm_fd, &st) == -1) {
				g_set_error(err, http_error_quark(), errno,
							"cannot stat shmem fd: %d: %s",
							storage->shared.shm_fd, strerror(errno));
				rspamd_http_message_unref(new_msg);

				return NULL;
			}

			if (RSPAMD_HTTP_BODY_IS_MAPPED(msg) &&
				msg->body_buf.begin >= msg->body_buf.str) {
				body_off = msg->body_buf.begin - msg->body_buf.str;
			}

			if (st.st_size <= 0 ||
				(gsize) st.st_size < body_off ||
				msg->body_buf.len > (gsize) st.st_size - body_off) {
				g_set_error(err, http_error_quark(), EINVAL,
							"shmem fd %d does not fit the body: %zu bytes at "
							"offset %zu of %lld",
							storage->shared.shm_fd, msg->body_buf.len,
							body_off, (long long) st.st_size);
				rspamd_http_message_unref(new_msg);

				return NULL;
			}

			/* We don't own segment, so do not try to touch it */

			if (msg->body_buf.c.shared.name) {
				storage->shared.name = msg->body_buf.c.shared.name;
				REF_RETAIN(storage->shared.name);
			}

			/*
			 * The segment belongs to the original message and stays mutable:
			 * it can be both resized and rewritten whilst this copy keeps it
			 * mapped. `allocated_len` therefore records the length passed to
			 * mmap below (the only length that may ever be unmapped) and
			 * consumers of this body must snapshot the bytes they need rather
			 * than parsing them in place.
			 */
			new_msg->body_buf.str = mmap(NULL, st.st_size,
										 PROT_READ, MAP_SHARED,
										 storage->shared.shm_fd, 0);

			if (new_msg->body_buf.str == MAP_FAILED) {
				g_set_error(err, http_error_quark(), errno,
							"cannot mmap shmem fd: %d: %s",
							storage->shared.shm_fd, strerror(errno));
				rspamd_http_message_unref(new_msg);

				return NULL;
			}

			new_msg->body_buf.begin = new_msg->body_buf.str + body_off;
			new_msg->body_buf.len = msg->body_buf.len;
			new_msg->body_buf.allocated_len = st.st_size;
		}
		else {
			old_body = rspamd_http_message_get_body(msg, &old_len);

			if (!rspamd_http_message_set_body(new_msg, old_body, old_len)) {
				g_set_error(err, http_error_quark(), errno,
							"cannot set body for message, length: %zd",
							old_len);
				rspamd_http_message_unref(new_msg);

				return NULL;
			}
		}
	}

	if (msg->url) {
		if (new_msg->url) {
			new_msg->url = rspamd_fstring_append(new_msg->url, msg->url->str,
												 msg->url->len);
		}
		else {
			new_msg->url = rspamd_fstring_new_init(msg->url->str,
												   msg->url->len);
		}
	}

	if (msg->host) {
		new_msg->host = g_string_new_len(msg->host->str, msg->host->len);
	}

	new_msg->method = msg->method;
	new_msg->port = msg->port;
	new_msg->date = msg->date;
	new_msg->last_modified = msg->last_modified;
	new_msg->header_cnt = msg->header_cnt;

	kh_foreach_value(msg->headers, hdr, {
		nhdrs = NULL;

		DL_FOREACH(hdr, hcur)
		{
			nhdr = g_malloc(sizeof(struct rspamd_http_header));

			nhdr->combined = rspamd_fstring_new_init(hcur->combined->str,
													 hcur->combined->len);
			nhdr->name.begin = nhdr->combined->str +
							   (hcur->name.begin - hcur->combined->str);
			nhdr->name.len = hcur->name.len;
			nhdr->value.begin = nhdr->combined->str +
								(hcur->value.begin - hcur->combined->str);
			nhdr->value.len = hcur->value.len;
			nhdr->order = hcur->order;
			DL_APPEND(nhdrs, nhdr);
		}

		int r;
		khiter_t k = kh_put(rspamd_http_headers_hash, new_msg->headers,
							&nhdrs->name, &r);

		if (r != 0) {
			kh_value(new_msg->headers, k) = nhdrs;
		}
		else {
			DL_CONCAT(kh_value(new_msg->headers, k), nhdrs);
		}
	});

	return new_msg;
}

void rspamd_http_connection_free(struct rspamd_http_connection *conn)
{
	struct rspamd_http_connection_private *priv;

	priv = conn->priv;

	if (priv != NULL) {
		rspamd_http_connection_reset(conn);

		if (priv->ssl) {
			rspamd_ssl_connection_free(priv->ssl);
			priv->ssl = NULL;
		}

		if (priv->local_key) {
			rspamd_keypair_unref(priv->local_key);
		}
		if (priv->peer_key) {
			rspamd_pubkey_unref(priv->peer_key);
		}

		if (priv->flags & RSPAMD_HTTP_CONN_OWN_SOCKET) {
			/* Fd is owned by a connection */
			close(conn->fd);
		}

		if (conn->keepalive_addr) {
			rspamd_inet_address_free(conn->keepalive_addr);
			conn->keepalive_addr = NULL;
		}

		g_free(priv);
	}

	g_free(conn);
}

static void
rspamd_http_connection_read_message_common(struct rspamd_http_connection *conn,
										   gpointer ud, ev_tstamp timeout,
										   int flags)
{
	struct rspamd_http_connection_private *priv = conn->priv;
	struct rspamd_http_message *req;

	conn->ud = ud;
	req = rspamd_http_new_message(
		conn->type == RSPAMD_HTTP_SERVER ? HTTP_REQUEST : HTTP_RESPONSE);
	priv->msg = req;
	req->flags = flags;

	if (flags & RSPAMD_HTTP_FLAG_SHMEM) {
		req->body_buf.c.shared.shm_fd = -1;

		if (conn->opts & RSPAMD_HTTP_SHARED_ANONYMOUS) {
			req->flags |= RSPAMD_HTTP_FLAG_SHMEM_ANONYMOUS;
		}
	}

	if (priv->peer_key) {
		priv->msg->peer_key = priv->peer_key;
		priv->peer_key = NULL;
		priv->flags |= RSPAMD_HTTP_CONN_FLAG_ENCRYPTED;
	}

	/* Use read-stage timeout override if set; else fallback */
	priv->timeout = (priv->read_timeout > 0 ? priv->read_timeout : timeout);
	rspamd_http_drop_header(priv);
	priv->buf = g_malloc0(sizeof(*priv->buf));
	REF_INIT_RETAIN(priv->buf, rspamd_http_privbuf_dtor);
	priv->buf->data = rspamd_fstring_sized_new(8192);
	priv->flags |= RSPAMD_HTTP_CONN_FLAG_NEW_HEADER;

	if (!priv->ssl) {
		rspamd_ev_watcher_init(&priv->ev, conn->fd, EV_READ,
							   rspamd_http_event_handler, conn);
		rspamd_ev_watcher_start(priv->ctx->event_loop, &priv->ev, priv->timeout);
	}
	else {
		rspamd_ssl_connection_restore_handlers(priv->ssl,
											   rspamd_http_event_handler,
											   rspamd_http_ssl_err_handler,
											   conn,
											   EV_READ, priv->timeout);
	}

	priv->flags &= ~RSPAMD_HTTP_CONN_FLAG_RESETED;
}

void rspamd_http_connection_read_message(struct rspamd_http_connection *conn,
										 gpointer ud, ev_tstamp timeout)
{
	rspamd_http_connection_read_message_common(conn, ud, timeout, 0);
}

void rspamd_http_connection_read_message_shared(struct rspamd_http_connection *conn,
												gpointer ud, ev_tstamp timeout)
{
	rspamd_http_connection_read_message_common(conn, ud, timeout,
											   RSPAMD_HTTP_FLAG_SHMEM);
}

/*
 * Comparator for sorting header nodes by their insertion order. Used when
 * RSPAMD_HTTP_FLAG_ORDERED_HEADERS is set so headers leave on the wire in the
 * exact order the caller added them, instead of hash bucket order. Each header
 * gets a unique `order` value, so qsort's instability never bites here.
 */
static int
rspamd_http_header_cmp_order(const void *a, const void *b)
{
	const struct rspamd_http_header *ha = *(struct rspamd_http_header *const *) a;
	const struct rspamd_http_header *hb = *(struct rspamd_http_header *const *) b;

	if (ha->order < hb->order) {
		return -1;
	}
	else if (ha->order > hb->order) {
		return 1;
	}

	return 0;
}

static void
rspamd_http_connection_encrypt_message(
	struct rspamd_http_connection *conn,
	struct rspamd_http_message *msg,
	struct rspamd_http_connection_private *priv,
	unsigned char *pbody,
	unsigned int bodylen,
	unsigned char *pmethod,
	unsigned int methodlen,
	unsigned int preludelen,
	int hdrcount,
	unsigned char *np,
	unsigned char *mp,
	struct rspamd_cryptobox_pubkey *peer_key)
{
	struct rspamd_cryptobox_segment *segments;
	unsigned char *crlfp;
	const unsigned char *nm;
	int i, cnt;
	unsigned int outlen;
	struct rspamd_http_header *hdr, *hcur;

	crlfp = mp + crypto_box_macbytes();

	outlen = priv->out[0].iov_len + priv->out[1].iov_len;
	/*
	 * Create segments from the following:
	 * Method, [URL], CRLF, nheaders, CRLF, body segment(s)
	 */
	gsize body_seg_count = (msg->body_iov_count > 0) ? msg->body_iov_count : (pbody ? 1 : 0);
	segments = g_new(struct rspamd_cryptobox_segment, hdrcount + 4 + body_seg_count);

	segments[0].data = pmethod;
	segments[0].len = methodlen;

	if (conn->type != RSPAMD_HTTP_SERVER) {
		segments[1].data = msg->url->str;
		segments[1].len = msg->url->len;
		/* space + HTTP version + crlf */
		segments[2].data = crlfp;
		segments[2].len = preludelen - 2;
		crlfp += segments[2].len;
		i = 3;
	}
	else {
		/* Here we send just CRLF */
		segments[1].data = crlfp;
		segments[1].len = 2;
		crlfp += segments[1].len;

		i = 2;
	}


	if (msg->flags & RSPAMD_HTTP_FLAG_ORDERED_HEADERS) {
		struct rspamd_http_header **hdrs_sorted;
		unsigned int nhdrs = 0;

		hdrs_sorted = g_malloc(sizeof(*hdrs_sorted) * (hdrcount + 1));

		kh_foreach_value (msg->headers, hdr, {
			DL_FOREACH (hdr, hcur) {
				hdrs_sorted[nhdrs++] = hcur;
	}
});

qsort(hdrs_sorted, nhdrs, sizeof(*hdrs_sorted),
	  rspamd_http_header_cmp_order);

for (unsigned int j = 0; j < nhdrs; j++) {
	segments[i].data = hdrs_sorted[j]->combined->str;
	segments[i++].len = hdrs_sorted[j]->combined->len;
}

g_free(hdrs_sorted);
}
else
{
		kh_foreach_value (msg->headers, hdr, {
			DL_FOREACH (hdr, hcur) {
				segments[i].data = hcur->combined->str;
				segments[i++].len = hcur->combined->len;
}
});
}

/* crlfp should point now at the second crlf */
segments[i].data = crlfp;
segments[i++].len = 2;

if (msg->body_iov_count > 0) {
	for (gsize j = 0; j < msg->body_iov_count; j++) {
		segments[i].data = msg->body_iov[j].iov_base;
		segments[i++].len = msg->body_iov[j].iov_len;
	}
}
else if (pbody) {
	segments[i].data = pbody;
	segments[i++].len = bodylen;
}

cnt = i;

if ((nm = rspamd_pubkey_get_nm(peer_key, priv->local_key)) == NULL) {
	nm = rspamd_pubkey_calculate_nm(peer_key, priv->local_key);
}

rspamd_cryptobox_encryptv_nm_inplace(segments, cnt, np, nm, mp);

/*
	 * iov[0] = base HTTP request
	 * iov[1] = CRLF
	 * iov[2] = nonce
	 * iov[3] = mac
	 * iov[4..i] = encrypted HTTP request/reply
	 */
priv->out[2].iov_base = np;
priv->out[2].iov_len = crypto_box_noncebytes();
priv->out[3].iov_base = mp;
priv->out[3].iov_len = crypto_box_macbytes();

outlen += crypto_box_noncebytes() +
		  crypto_box_macbytes();

for (i = 0; i < cnt; i++) {
	priv->out[i + 4].iov_base = segments[i].data;
	priv->out[i + 4].iov_len = segments[i].len;
	outlen += segments[i].len;
}

priv->wr_total = outlen;

g_free(segments);
}

static void
rspamd_http_detach_shared(struct rspamd_http_message *msg)
{
	rspamd_fstring_t *cpy_str;

	if (msg->body_buf.begin != NULL && msg->body_buf.len > 0) {
		cpy_str = rspamd_fstring_new_init(msg->body_buf.begin,
										  msg->body_buf.len);
	}
	else {
		cpy_str = rspamd_fstring_new();
	}

	rspamd_http_message_set_body_from_fstring_steal(msg, cpy_str);
}

/*
 * RFC 9110 8.6: a user agent should not send Content-Length when a request has
 * no content and its method does not anticipate any
 */
static inline gboolean
rspamd_http_request_needs_content_length(const struct rspamd_http_message *msg,
										 gsize bodylen)
{
	return bodylen > 0 || msg->method == HTTP_POST ||
		   msg->method == HTTP_PUT || msg->method == HTTP_PATCH ||
		   msg->method == HTTP_QUERY;
}

/*
 * A Host set by the caller on a plain HTTP/1.1 request: the prelude writes it,
 * so that it is the first field (RFC 9112 3.2), and the header loops skip it
 */
static struct rspamd_http_header *
rspamd_http_request_prelude_host(struct rspamd_http_connection *conn,
								 struct rspamd_http_message *msg,
								 const char *host,
								 gboolean encrypted)
{
	rspamd_ftok_t srch;
	khiter_t k;

	if (conn->type != RSPAMD_HTTP_CLIENT || encrypted ||
		msg->method >= HTTP_SYMBOLS ||
		!(msg->flags & RSPAMD_HTTP_FLAG_HAS_HOST_HEADER) ||
		(host == NULL && msg->host == NULL)) {
		return NULL;
	}

	RSPAMD_FTOK_ASSIGN(&srch, "Host");
	k = kh_get(rspamd_http_headers_hash, msg->headers, &srch);

	return k != kh_end(msg->headers) ? kh_value(msg->headers, k) : NULL;
}

int rspamd_http_message_write_header(const char *mime_type, gboolean encrypted,
									 rspamd_fstring_t **repbuf, gsize bodylen, gsize enclen, const char *host,
									 struct rspamd_http_connection *conn, struct rspamd_http_message *msg,
									 rspamd_fstring_t **buf,
									 struct rspamd_http_connection_private *priv,
									 struct rspamd_cryptobox_pubkey *peer_key)
{
	char datebuf[64];
	int meth_len = 0;
	const char *server_conn_header, *client_conn_header;
	struct rspamd_http_header *host_hdr;

	/* Set up connection header strings based on flags and connection type */
	if (msg->flags & RSPAMD_HTTP_FLAG_HAS_CONNECTION_HEADER) {
		server_conn_header = "";
		client_conn_header = "";
	}
	else {
		server_conn_header = "Connection: close\r\n";
		if (conn->opts & RSPAMD_HTTP_CLIENT_KEEP_ALIVE) {
			client_conn_header = "Connection: keep-alive\r\n";
		}
		else {
			client_conn_header = "Connection: close\r\n";
		}
	}

	if (conn->type == RSPAMD_HTTP_SERVER) {
		/* Format reply */
		if (msg->method < HTTP_SYMBOLS) {
			rspamd_ftok_t status;

			rspamd_http_date_format(datebuf, sizeof(datebuf), msg->date);

			if (mime_type == NULL) {
				mime_type =
					encrypted ? "application/octet-stream" : "text/plain";
			}

			if (msg->status == NULL || msg->status->len == 0) {
				if (msg->code == 200) {
					RSPAMD_FTOK_ASSIGN(&status, "OK");
				}
				else if (msg->code == 404) {
					RSPAMD_FTOK_ASSIGN(&status, "Not Found");
				}
				else if (msg->code == 403) {
					RSPAMD_FTOK_ASSIGN(&status, "Forbidden");
				}
				else if (msg->code >= 500 && msg->code < 600) {
					RSPAMD_FTOK_ASSIGN(&status, "Internal Server Error");
				}
				else {
					RSPAMD_FTOK_ASSIGN(&status, "Undefined Error");
				}
			}
			else {
				/*
				 * The reader refuses control bytes in a reason phrase, other
				 * than HT, which it accepts
				 */
				for (gsize i = 0; i < msg->status->len; i++) {
					unsigned char c = (unsigned char) msg->status->str[i];

					if ((c < 0x20 && c != '\t') || c == 0x7f) {
						msg->status->str[i] = ' ';
					}
				}

				status.begin = msg->status->str;
				status.len = msg->status->len;
			}

			if (encrypted) {
				/* Internal reply (encrypted) */
				if (mime_type) {
					meth_len =
						rspamd_printf_fstring(repbuf,
											  "HTTP/1.1 %d %T\r\n"
											  "%s"
											  "Server: %s\r\n"
											  "Date: %s\r\n"
											  "Content-Length: %z\r\n"
											  "Content-Type: %s", /* NO \r\n at the end ! */
											  msg->code, &status,
											  server_conn_header,
											  priv->ctx->config.server_hdr,
											  datebuf,
											  bodylen, mime_type);
				}
				else {
					meth_len =
						rspamd_printf_fstring(repbuf,
											  "HTTP/1.1 %d %T\r\n"
											  "%s"
											  "Server: %s\r\n"
											  "Date: %s\r\n"
											  "Content-Length: %z", /* NO \r\n at the end ! */
											  msg->code, &status,
											  server_conn_header,
											  priv->ctx->config.server_hdr,
											  datebuf,
											  bodylen);
				}
				enclen += meth_len;
				/* External reply */
				rspamd_printf_fstring(buf,
									  "HTTP/1.1 200 OK\r\n"
									  "%s"
									  "Server: %s\r\n"
									  "Date: %s\r\n"
									  "Content-Length: %z\r\n"
									  "Content-Type: application/octet-stream\r\n",
									  server_conn_header,
									  priv->ctx->config.server_hdr,
									  datebuf, enclen);
			}
			else {
				if (mime_type) {
					meth_len =
						rspamd_printf_fstring(buf,
											  "HTTP/1.1 %d %T\r\n"
											  "%s"
											  "Server: %s\r\n"
											  "Date: %s\r\n"
											  "Content-Length: %z\r\n"
											  "Content-Type: %s\r\n",
											  msg->code, &status,
											  server_conn_header,
											  priv->ctx->config.server_hdr,
											  datebuf,
											  bodylen, mime_type);
				}
				else {
					meth_len =
						rspamd_printf_fstring(buf,
											  "HTTP/1.1 %d %T\r\n"
											  "%s"
											  "Server: %s\r\n"
											  "Date: %s\r\n"
											  "Content-Length: %z\r\n",
											  msg->code, &status,
											  server_conn_header,
											  priv->ctx->config.server_hdr,
											  datebuf,
											  bodylen);
				}
			}
		}
		else {
			/* Legacy spamd reply */
			if (msg->flags & RSPAMD_HTTP_FLAG_SPAMC) {
				gsize real_bodylen;
				goffset eoh_pos;
				GString tmp;

				/* Unfortunately, spamc protocol is deadly brain damaged */
				tmp.str = (char *) msg->body_buf.begin;
				tmp.len = msg->body_buf.len;

				if (rspamd_string_find_eoh(&tmp, &eoh_pos) != -1 &&
					bodylen > eoh_pos) {
					real_bodylen = bodylen - eoh_pos;
				}
				else {
					real_bodylen = bodylen;
				}

				rspamd_printf_fstring(buf, "SPAMD/1.1 0 EX_OK\r\n"
										   "Content-length: %z\r\n",
									  real_bodylen);
			}
			else {
				rspamd_printf_fstring(buf, "RSPAMD/1.3 0 EX_OK\r\n");
			}
		}
	}
	else {

		/* Client request */
		/* Format request */
		enclen += RSPAMD_FSTRING_LEN(msg->url) +
				  strlen(http_method_str(msg->method)) + 1;

		if (host == NULL && msg->host == NULL) {
			/* Fallback to HTTP/1.0 */
			if (encrypted) {
				rspamd_printf_fstring(buf,
									  "%s %s HTTP/1.0\r\n"
									  "Content-Length: %z\r\n"
									  "Content-Type: application/octet-stream\r\n"
									  "%s",
									  "POST",
									  "/post",
									  enclen,
									  client_conn_header);
			}
			else {
				rspamd_printf_fstring(buf,
									  "%s %V HTTP/1.0\r\n"
									  "%s",
									  http_method_str(msg->method),
									  msg->url,
									  client_conn_header);

				if (rspamd_http_request_needs_content_length(msg, bodylen)) {
					rspamd_printf_fstring(buf, "Content-Length: %z\r\n", bodylen);
				}

				if (bodylen > 0) {
					if (mime_type == NULL) {
						mime_type = "text/plain";
					}

					rspamd_printf_fstring(buf,
										  "Content-Type: %s\r\n",
										  mime_type);
				}
			}
		}
		else {
			/* Normal HTTP/1.1 with Host */
			if (host == NULL) {
				host = msg->host->str;
			}

			if (encrypted) {
				/* TODO: Add proxy support to HTTPCrypt */
				if (rspamd_http_message_is_standard_port(msg)) {
					rspamd_printf_fstring(buf,
										  "%s %s HTTP/1.1\r\n"
										  "Host: %s\r\n"
										  "%s"
										  "Content-Length: %z\r\n"
										  "Content-Type: application/octet-stream\r\n",
										  "POST",
										  "/post",
										  host,
										  client_conn_header,
										  enclen);
				}
				else {
					rspamd_printf_fstring(buf,
										  "%s %s HTTP/1.1\r\n"
										  "Host: %s:%d\r\n"
										  "%s"
										  "Content-Length: %z\r\n"
										  "Content-Type: application/octet-stream\r\n",
										  "POST",
										  "/post",
										  host,
										  msg->port,
										  client_conn_header,
										  enclen);
				}
			}
			else {
				if (conn->priv->flags & RSPAMD_HTTP_CONN_FLAG_PROXY) {
					rspamd_printf_fstring(buf,
										  "%s %s://%s:%d/%V HTTP/1.1\r\n",
										  http_method_str(msg->method),
										  (conn->opts & RSPAMD_HTTP_CLIENT_SSL) ? "https" : "http",
										  host,
										  msg->port,
										  msg->url);
				}
				else {
					rspamd_printf_fstring(buf,
										  "%s %V HTTP/1.1\r\n",
										  http_method_str(msg->method),
										  msg->url);
				}

				/* RFC 9112 3.2: Host goes first after the request line */
				host_hdr = rspamd_http_request_prelude_host(conn, msg, host, encrypted);

				if (host_hdr != NULL) {
					rspamd_printf_fstring(buf, "Host: %T\r\n", &host_hdr->value);
				}
				else if (rspamd_http_message_is_standard_port(msg)) {
					rspamd_printf_fstring(buf, "Host: %s\r\n", host);
				}
				else {
					rspamd_printf_fstring(buf, "Host: %s:%d\r\n", host, msg->port);
				}

				rspamd_printf_fstring(buf, "%s", client_conn_header);

				if (rspamd_http_request_needs_content_length(msg, bodylen)) {
					rspamd_printf_fstring(buf, "Content-Length: %z\r\n", bodylen);
				}

				if (bodylen > 0) {
					if (mime_type != NULL) {
						rspamd_printf_fstring(buf,
											  "Content-Type: %s\r\n",
											  mime_type);
					}
				}
			}
		}

		if (encrypted) {
			GString *b32_key, *b32_id;

			b32_key = rspamd_keypair_print(priv->local_key,
										   RSPAMD_KEYPAIR_ENCODING_DEFAULT,
										   RSPAMD_KEYPAIR_PUBKEY);
			b32_id = rspamd_pubkey_print(peer_key,
										 RSPAMD_KEYPAIR_ENCODING_DEFAULT,
										 RSPAMD_KEYPAIR_ID_SHORT);
			/* XXX: add some fuzz here */
			rspamd_printf_fstring(&*buf, "Key: %v=%v\r\n", b32_id, b32_key);
			g_string_free(b32_key, TRUE);
			g_string_free(b32_id, TRUE);
		}
	}

	return meth_len;
}

static gboolean
rspamd_http_connection_write_message_common(struct rspamd_http_connection *conn,
											struct rspamd_http_message *msg,
											const char *host,
											const char *mime_type,
											gpointer ud,
											ev_tstamp timeout,
											gboolean allow_shared)
{
	struct rspamd_http_connection_private *priv = conn->priv;
	struct rspamd_http_header *hdr, *hcur, *host_hdr;
	char *pbody;
	int i, hdrcount, meth_len = 0, preludelen = 0;
	gsize bodylen, enclen = 0;
	rspamd_fstring_t *buf, *repbuf = NULL;
	gboolean encrypted = FALSE;
	unsigned char nonce[rspamd_cryptobox_MAX_NONCEBYTES], mac[rspamd_cryptobox_MAX_MACBYTES];
	unsigned char *np = NULL, *mp = NULL, *meth_pos = NULL;
	struct rspamd_cryptobox_pubkey *peer_key = NULL;
	GError *err;

	conn->ud = ud;
	priv->msg = msg;
	/* Use write-stage timeout override if set */
	priv->timeout = (priv->write_timeout > 0 ? priv->write_timeout : timeout);

	rspamd_http_drop_header(priv);
	priv->buf = g_malloc0(sizeof(*priv->buf));
	REF_INIT_RETAIN(priv->buf, rspamd_http_privbuf_dtor);
	priv->buf->data = rspamd_fstring_sized_new(512);
	buf = priv->buf->data;

	if ((msg->flags & RSPAMD_HTTP_FLAG_WANT_SSL) && !(conn->opts & RSPAMD_HTTP_CLIENT_SSL)) {
		err = g_error_new(HTTP_ERROR, 400,
						  "SSL connection requested but not created properly, internal error");
		rspamd_http_connection_ref(conn);
		conn->error_handler(conn, err);
		rspamd_http_connection_unref(conn);
		g_error_free(err);
		return FALSE;
	}

	if (priv->peer_key && priv->local_key) {
		if (priv->msg->peer_key != NULL) {
			/* The message has a key of its own: that is the one to use */
			rspamd_pubkey_unref(priv->peer_key);
		}
		else {
			priv->msg->peer_key = priv->peer_key;
		}

		priv->peer_key = NULL;
		priv->flags |= RSPAMD_HTTP_CONN_FLAG_ENCRYPTED;
	}

	if (msg->peer_key != NULL) {
		if (priv->local_key == NULL) {
			/* Automatically generate a temporary keypair */
			priv->local_key = rspamd_keypair_new(RSPAMD_KEYPAIR_KEX);
		}

		encrypted = TRUE;
		/*
		 * The reply to an encrypted request must be encrypted as well. The
		 * read path sets this for a reply read after the request is sent, but
		 * a client also parses a reply that comes while it is still writing
		 */
		priv->flags |= RSPAMD_HTTP_CONN_FLAG_ENCRYPTED;

		if (priv->cache) {
			rspamd_keypair_cache_process(priv->cache,
										 priv->local_key, priv->msg->peer_key);
		}
	}

	if (encrypted && (msg->flags &
					  (RSPAMD_HTTP_FLAG_SHMEM_IMMUTABLE | RSPAMD_HTTP_FLAG_SHMEM))) {
		/* We cannot use immutable body to encrypt message in place */
		allow_shared = FALSE;
		rspamd_http_detach_shared(msg);
	}

	/*
	 * `Shm`, `Shm-Offset` and `Shm-Length` describe our own segment and are
	 * generated internally, so they are a reserved triplet: any instance that
	 * came from a peer is dropped here. Otherwise the internally generated
	 * values would be appended behind the peer supplied ones and a receiver
	 * reading the first instance of each header would open a segment and an
	 * offset of somebody else's choice.
	 */
	rspamd_http_message_remove_header(msg, "Shm");
	rspamd_http_message_remove_header(msg, "Shm-Offset");
	rspamd_http_message_remove_header(msg, "Shm-Length");

	if (allow_shared) {
		char tmpbuf[64];

		if (!(msg->flags & RSPAMD_HTTP_FLAG_SHMEM) ||
			msg->body_buf.c.shared.name == NULL) {
			allow_shared = FALSE;
		}
		else {
			gsize shm_offset = 0;

			if (RSPAMD_HTTP_BODY_IS_MAPPED(msg) &&
				msg->body_buf.begin >= msg->body_buf.str) {
				shm_offset = msg->body_buf.begin - msg->body_buf.str;
			}

			/* Insert exactly one internally generated triplet */
			rspamd_http_message_add_header(msg, "Shm",
										   msg->body_buf.c.shared.name->shm_name);
			rspamd_snprintf(tmpbuf, sizeof(tmpbuf), "%uz", shm_offset);
			rspamd_http_message_add_header(msg, "Shm-Offset",
										   tmpbuf);
			rspamd_snprintf(tmpbuf, sizeof(tmpbuf), "%uz",
							msg->body_buf.len);
			rspamd_http_message_add_header(msg, "Shm-Length",
										   tmpbuf);
		}
	}

	if (priv->ctx->config.user_agent && conn->type == RSPAMD_HTTP_CLIENT) {
		rspamd_ftok_t srch;
		khiter_t k;
		int r;

		RSPAMD_FTOK_ASSIGN(&srch, "User-Agent");

		k = kh_put(rspamd_http_headers_hash, msg->headers, &srch, &r);

		if (r != 0) {
			hdr = g_malloc0(sizeof(struct rspamd_http_header));
			unsigned int vlen = strlen(priv->ctx->config.user_agent);
			hdr->combined = rspamd_fstring_sized_new(srch.len + vlen + 4);
			rspamd_printf_fstring(&hdr->combined, "%T: %*s\r\n", &srch, vlen,
								  priv->ctx->config.user_agent);
			hdr->name.begin = hdr->combined->str;
			hdr->name.len = srch.len;
			hdr->value.begin = hdr->combined->str + srch.len + 2;
			hdr->value.len = vlen;
			hdr->order = msg->header_cnt++;
			hdr->prev = hdr; /* for utlists */

			kh_value(msg->headers, k) = hdr;
			/* as we searched using static buffer */
			kh_key(msg->headers, k) = &hdr->name;
		}
	}

	if (encrypted) {
		/* A request keeps its method, one without a method gets the default */
		gboolean keep_method = conn->type == RSPAMD_HTTP_CLIENT &&
							   msg->method != HTTP_INVALID;

		/*
		 * The inner status line (or the rest of the request line) and the first
		 * headers. Neither the reason phrase nor the content type is bounded
		 */
		repbuf = rspamd_fstring_sized_new(512);

		if (msg->body_iov_count > 0) {
			pbody = NULL;
			bodylen = msg->body_buf.len;

			if (!keep_method) {
				msg->method = HTTP_POST;
			}
		}
		else if (msg->body_buf.len == 0) {
			pbody = NULL;
			bodylen = 0;

			if (!keep_method) {
				msg->method = HTTP_GET;
			}
		}
		else {
			pbody = (char *) msg->body_buf.begin;
			bodylen = msg->body_buf.len;

			if (!keep_method) {
				msg->method = HTTP_POST;
			}
		}

		if (conn->type == RSPAMD_HTTP_SERVER) {
			/*
			 * iov[0] = base reply
			 * iov[1] = CRLF
			 * iov[2] = nonce
			 * iov[3] = mac
			 * iov[4] = encrypted reply
			 * iov[6] = encrypted crlf
			 * iov[7..n] = encrypted headers
			 * iov[n + 1] = encrypted crlf
			 * [iov[n + 2..] = encrypted body segment(s)]
			 */
			priv->outlen = 7;
			enclen = crypto_box_noncebytes() +
					 crypto_box_macbytes() +
					 4 + /* 2 * CRLF */
					 bodylen;
		}
		else {
			/*
			 * iov[0] = base request
			 * iov[1] = CRLF
			 * iov[2] = nonce
			 * iov[3] = mac
			 * iov[4] = encrypted method + space
			 * iov[5] = encrypted url
			 * iov[7] = encrypted prelude
			 * iov[8..n] = encrypted headers
			 * iov[n + 1] = encrypted crlf
			 * [iov[n + 2..] = encrypted body segment(s)]
			 */
			priv->outlen = 8;

			if (bodylen > 0) {
				if (mime_type != NULL) {
					preludelen = rspamd_printf_fstring(&repbuf, "%s\r\n"
																"Content-Length: %z\r\n"
																"Content-Type: %s\r\n"
																"\r\n",
													   ENCRYPTED_VERSION, bodylen,
													   mime_type);
				}
				else {
					preludelen = rspamd_printf_fstring(&repbuf, "%s\r\n"
																"Content-Length: %z\r\n"
																""
																"\r\n",
													   ENCRYPTED_VERSION, bodylen);
				}
			}
			else {
				preludelen = rspamd_printf_fstring(&repbuf,
												   "%s\r\n\r\n",
												   ENCRYPTED_VERSION);
			}

			enclen = crypto_box_noncebytes() +
					 crypto_box_macbytes() +
					 preludelen + /* version [content-length] + 2 * CRLF */
					 bodylen;
		}

		if (bodylen > 0) {
			if (msg->body_iov_count > 0) {
				priv->outlen += msg->body_iov_count;
			}
			else {
				priv->outlen++;
			}
		}
	}
	else {
		if (msg->method < HTTP_SYMBOLS) {
			if (msg->body_iov_count > 0) {
				pbody = NULL;
				bodylen = msg->body_buf.len;
				priv->outlen = 2 + msg->body_iov_count;

				if (msg->method == HTTP_INVALID) {
					msg->method = HTTP_POST;
				}
			}
			else if (msg->body_buf.len == 0 || allow_shared) {
				pbody = NULL;
				bodylen = 0;
				priv->outlen = 2;

				if (msg->method == HTTP_INVALID) {
					msg->method = HTTP_GET;
				}
			}
			else {
				pbody = (char *) msg->body_buf.begin;
				bodylen = msg->body_buf.len;
				priv->outlen = 3;

				if (msg->method == HTTP_INVALID) {
					msg->method = HTTP_POST;
				}
			}
		}
		else if (msg->body_buf.len > 0) {
			allow_shared = FALSE;
			pbody = (char *) msg->body_buf.begin;
			bodylen = msg->body_buf.len;
			priv->outlen = 2;
		}
		else {
			/* Invalid body for spamc method */
			abort();
		}
	}

	peer_key = msg->peer_key;

	priv->wr_total = bodylen + 2;

	hdrcount = 0;
	host_hdr = rspamd_http_request_prelude_host(conn, msg, host, encrypted);

	if (msg->method < HTTP_SYMBOLS) {
		kh_foreach_value (msg->headers, hdr, {
			DL_FOREACH (hdr, hcur) {
				if (hcur == host_hdr) {
					continue;
				}
				/* <name: value\r\n> */
				priv->wr_total += hcur->combined->len;
				enclen += hcur->combined->len;
				priv->outlen ++;
				hdrcount ++;
	}
});
}

/* Allocate iov */
priv->out = g_malloc0(sizeof(struct iovec) * priv->outlen);
priv->wr_pos = 0;

meth_len = rspamd_http_message_write_header(mime_type, encrypted,
											&repbuf, bodylen, enclen,
											host, conn, msg,
											&buf, priv, peer_key);
priv->wr_total += buf->len;

/* Setup external request body, its address is known when buf is complete */
priv->out[0].iov_len = buf->len;

/* Buf will be used eventually for encryption */
if (encrypted) {
	int meth_offset, nonce_offset, mac_offset;

	ottery_rand_bytes(nonce, crypto_box_noncebytes());
	memset(mac, 0, crypto_box_macbytes());
	meth_offset = buf->len;

	if (conn->type == RSPAMD_HTTP_SERVER) {
		buf = rspamd_fstring_append(buf, repbuf->str, meth_len);
	}
	else {
		meth_len = strlen(http_method_str(msg->method)) + 1; /* + space */
		buf = rspamd_fstring_append(buf, http_method_str(msg->method),
									meth_len - 1);
		buf = rspamd_fstring_append(buf, " ", 1);
	}

	nonce_offset = buf->len;
	buf = rspamd_fstring_append(buf, nonce, crypto_box_noncebytes());
	mac_offset = buf->len;
	buf = rspamd_fstring_append(buf, mac, crypto_box_macbytes());

	/* Need to be encrypted */
	if (conn->type == RSPAMD_HTTP_SERVER) {
		buf = rspamd_fstring_append(buf, "\r\n\r\n", 4);
	}
	else {
		buf = rspamd_fstring_append(buf, repbuf->str, preludelen);
	}

	/* It is copied to buf, which lives as long as the write needs it */
	rspamd_fstring_free(repbuf);

	meth_pos = buf->str + meth_offset;
	np = buf->str + nonce_offset;
	mp = buf->str + mac_offset;
}

/* During previous writes, buf might be reallocated and changed */
priv->buf->data = buf;
priv->out[0].iov_base = buf->str;

if (encrypted) {
	/* Finish external HTTP request */
	priv->out[1].iov_base = "\r\n";
	priv->out[1].iov_len = 2;
	/* Encrypt the real request */
	rspamd_http_connection_encrypt_message(conn, msg, priv, pbody, bodylen,
										   meth_pos, meth_len, preludelen, hdrcount, np, mp, peer_key);
}
else {
	i = 1;
	if (msg->method < HTTP_SYMBOLS) {
		if (msg->flags & RSPAMD_HTTP_FLAG_ORDERED_HEADERS) {
			struct rspamd_http_header **hdrs_sorted;
			unsigned int nhdrs = 0;

			hdrs_sorted = g_malloc(sizeof(*hdrs_sorted) * (hdrcount + 1));

			kh_foreach_value (msg->headers, hdr, {
				DL_FOREACH (hdr, hcur) {
					if (hcur != host_hdr) {
						hdrs_sorted[nhdrs++] = hcur;
					}
		}
	});

	qsort(hdrs_sorted, nhdrs, sizeof(*hdrs_sorted),
		  rspamd_http_header_cmp_order);

	for (unsigned int j = 0; j < nhdrs; j++) {
		priv->out[i].iov_base = hdrs_sorted[j]->combined->str;
		priv->out[i++].iov_len = hdrs_sorted[j]->combined->len;
	}

	g_free(hdrs_sorted);
}
else
{
			kh_foreach_value (msg->headers, hdr, {
				DL_FOREACH (hdr, hcur) {
					if (hcur == host_hdr) {
						continue;
					}
					priv->out[i].iov_base = hcur->combined->str;
					priv->out[i++].iov_len = hcur->combined->len;
}
});
}

priv->out[i].iov_base = "\r\n";
priv->out[i++].iov_len = 2;
}
else
{
	/* No CRLF for compatibility reply */
	priv->wr_total -= 2;
}

if (msg->body_iov_count > 0) {
	for (gsize j = 0; j < msg->body_iov_count; j++) {
		priv->out[i].iov_base = msg->body_iov[j].iov_base;
		priv->out[i++].iov_len = msg->body_iov[j].iov_len;
	}
}
else if (pbody != NULL) {
	priv->out[i].iov_base = pbody;
	priv->out[i++].iov_len = bodylen;
}
}

priv->flags &= ~RSPAMD_HTTP_CONN_FLAG_RESETED;

if ((priv->flags & RSPAMD_HTTP_CONN_FLAG_PROXY) && (conn->opts & RSPAMD_HTTP_CLIENT_SSL)) {
	/* We need to disable SSL flag! */
	err = g_error_new(HTTP_ERROR, 400, "cannot use proxy for SSL connections");
	rspamd_http_connection_ref(conn);
	conn->error_handler(conn, err);
	rspamd_http_connection_unref(conn);
	g_error_free(err);
	return FALSE;
}

rspamd_ev_watcher_stop(priv->ctx->event_loop, &priv->ev);

if (conn->opts & RSPAMD_HTTP_CLIENT_SSL) {
	gpointer ssl_ctx = (msg->flags & RSPAMD_HTTP_FLAG_SSL_NOVERIFY) ? priv->ctx->ssl_ctx_noverify : priv->ctx->ssl_ctx;

	if (!ssl_ctx) {
		err = g_error_new(HTTP_ERROR, 400, "ssl message requested "
										   "with no ssl ctx");
		rspamd_http_connection_ref(conn);
		conn->error_handler(conn, err);
		rspamd_http_connection_unref(conn);
		g_error_free(err);
		return FALSE;
	}
	else {
		if (!priv->ssl) {
			priv->ssl = rspamd_ssl_connection_new(ssl_ctx, priv->ctx->event_loop,
												  !(msg->flags & RSPAMD_HTTP_FLAG_SSL_NOVERIFY),
												  conn->log_tag);
			g_assert(priv->ssl != NULL);

			/* Use ssl_timeout for handshake if provided */
			ev_tstamp ssl_to = (priv->ssl_timeout > 0 ? priv->ssl_timeout : (priv->connect_timeout > 0 ? priv->connect_timeout : priv->timeout));
			if (!rspamd_ssl_connect_fd(priv->ssl, conn->fd, host, &priv->ev,
									   ssl_to, rspamd_http_event_handler,
									   rspamd_http_ssl_err_handler, conn)) {

				err = g_error_new(HTTP_ERROR, 400,
								  "ssl connection error: ssl error=%s, errno=%s",
								  ERR_error_string(ERR_get_error(), NULL),
								  strerror(errno));
				rspamd_http_connection_ref(conn);
				conn->error_handler(conn, err);
				rspamd_http_connection_unref(conn);
				g_error_free(err);
				return FALSE;
			}
		}
		else {
			/* Just restore SSL handlers */
			rspamd_ssl_connection_restore_handlers(priv->ssl,
												   rspamd_http_event_handler,
												   rspamd_http_ssl_err_handler,
												   conn,
												   EV_WRITE | EV_READ, priv->timeout);
		}
	}
}
else if (priv->ssl) {
	/* Server-side SSL: connection already established, restore handlers */
	rspamd_ssl_connection_restore_handlers(priv->ssl,
										   rspamd_http_event_handler,
										   rspamd_http_ssl_err_handler,
										   conn,
										   EV_WRITE, priv->timeout);
}
else {
	/* Watch for READ too on client to detect early server responses */
	short ev_flags = (conn->type == RSPAMD_HTTP_CLIENT) ? (EV_WRITE | EV_READ) : EV_WRITE;
	rspamd_ev_watcher_init(&priv->ev, conn->fd, ev_flags,
						   rspamd_http_event_handler, conn);
	/* Use connect_timeout on initial EV_WRITE stage if provided */
	ev_tstamp start_to = (priv->connect_timeout > 0 ? priv->connect_timeout : priv->timeout);
	rspamd_ev_watcher_start(priv->ctx->event_loop, &priv->ev, start_to);
}

return TRUE;
}

gboolean
rspamd_http_connection_write_message(struct rspamd_http_connection *conn,
									 struct rspamd_http_message *msg,
									 const char *host,
									 const char *mime_type,
									 gpointer ud,
									 ev_tstamp timeout)
{
	return rspamd_http_connection_write_message_common(conn, msg, host, mime_type,
													   ud, timeout, FALSE);
}

gboolean
rspamd_http_connection_write_message_shared(struct rspamd_http_connection *conn,
											struct rspamd_http_message *msg,
											const char *host,
											const char *mime_type,
											gpointer ud,
											ev_tstamp timeout)
{
	return rspamd_http_connection_write_message_common(conn, msg, host, mime_type,
													   ud, timeout, TRUE);
}


void rspamd_http_connection_set_max_size(struct rspamd_http_connection *conn,
										 gsize sz)
{
	conn->max_size = sz;
}

void rspamd_http_connection_set_key(struct rspamd_http_connection *conn,
									struct rspamd_cryptobox_keypair *key)
{
	struct rspamd_http_connection_private *priv = conn->priv;

	g_assert(key != NULL);
	key = rspamd_keypair_ref(key);

	if (priv->local_key) {
		rspamd_keypair_unref(priv->local_key);
	}

	priv->local_key = key;
}

void rspamd_http_connection_own_socket(struct rspamd_http_connection *conn)
{
	struct rspamd_http_connection_private *priv = conn->priv;

	priv->flags |= RSPAMD_HTTP_CONN_OWN_SOCKET;
}

const struct rspamd_cryptobox_pubkey *
rspamd_http_connection_get_peer_key(struct rspamd_http_connection *conn)
{
	struct rspamd_http_connection_private *priv = conn->priv;

	if (priv->peer_key) {
		return priv->peer_key;
	}
	else if (priv->msg) {
		return priv->msg->peer_key;
	}

	return NULL;
}

gboolean
rspamd_http_connection_is_encrypted(struct rspamd_http_connection *conn)
{
	struct rspamd_http_connection_private *priv = conn->priv;

	if (priv->peer_key != NULL) {
		return TRUE;
	}
	else if (priv->msg) {
		return priv->msg->peer_key != NULL;
	}

	return FALSE;
}

GHashTable *
rspamd_http_message_parse_query(struct rspamd_http_message *msg)
{
	GHashTable *res;
	rspamd_fstring_t *key = NULL, *value = NULL;
	rspamd_ftok_t *key_tok = NULL, *value_tok = NULL;
	const char *p, *c, *end;
	struct http_parser_url u;
	enum {
		parse_key,
		parse_eqsign,
		parse_value,
		parse_ampersand
	} state = parse_key;

	res = g_hash_table_new_full(rspamd_ftok_icase_hash,
								rspamd_ftok_icase_equal,
								rspamd_fstring_mapped_ftok_free,
								rspamd_fstring_mapped_ftok_free);

	if (msg->url && msg->url->len > 0) {
		http_parser_parse_url(msg->url->str, msg->url->len, TRUE, &u);

		if (u.field_set & (1 << UF_QUERY)) {
			p = msg->url->str + u.field_data[UF_QUERY].off;
			c = p;
			end = p + u.field_data[UF_QUERY].len;

			while (p <= end) {
				switch (state) {
				case parse_key:
					if ((p == end || *p == '&') && p > c) {
						/* We have a single parameter without a value */
						key = rspamd_fstring_new_init(c, p - c);
						key_tok = rspamd_ftok_map(key);
						key_tok->len = rspamd_url_decode(key->str, key->str,
														 key->len);

						value = rspamd_fstring_new_init("", 0);
						value_tok = rspamd_ftok_map(value);

						g_hash_table_replace(res, key_tok, value_tok);
						state = parse_ampersand;
					}
					else if (p > c && *p == '=') {
						/* We have something like key=value */
						key = rspamd_fstring_new_init(c, p - c);
						key_tok = rspamd_ftok_map(key);
						key_tok->len = rspamd_url_decode(key->str, key->str,
														 key->len);

						state = parse_eqsign;
					}
					else {
						p++;
					}
					break;

				case parse_eqsign:
					if (p == end || *p != '=') {
						c = p;
						state = parse_value;
					}
					else {
						p++;
					}
					break;

				case parse_value:
					if ((p == end || *p == '&') && p >= c) {
						g_assert(key != NULL);
						if (p > c) {
							value = rspamd_fstring_new_init(c, p - c);
							value_tok = rspamd_ftok_map(value);
							value_tok->len = rspamd_url_decode(value->str,
															   value->str,
															   value->len);
							/* Detect quotes for value, it can be empty now */
							if (value_tok->len > 0 && value_tok->begin[0] == '"') {
								memmove(value->str, value->str + 1,
										value_tok->len - 1);
								value_tok->len--;
							}
							if (value_tok->len > 0 &&
								value_tok->begin[value_tok->len - 1] == '"') {
								value_tok->len--;
							}
						}
						else {
							value = rspamd_fstring_new_init("", 0);
							value_tok = rspamd_ftok_map(value);
						}

						g_hash_table_replace(res, key_tok, value_tok);
						key = value = NULL;
						key_tok = value_tok = NULL;
						state = parse_ampersand;
					}
					else {
						p++;
					}
					break;

				case parse_ampersand:
					if (p != end && *p != '&') {
						c = p;
						state = parse_key;
					}
					else {
						p++;
					}
					break;
				}
			}
		}

		if (state != parse_ampersand && key != NULL) {
			rspamd_fstring_free(key);
		}
	}

	return res;
}


struct rspamd_http_message *
rspamd_http_message_ref(struct rspamd_http_message *msg)
{
	REF_RETAIN(msg);

	return msg;
}

void rspamd_http_message_unref(struct rspamd_http_message *msg)
{
	REF_RELEASE(msg);
}

void rspamd_http_connection_disable_encryption(struct rspamd_http_connection *conn)
{
	struct rspamd_http_connection_private *priv;

	priv = conn->priv;

	if (priv) {
		if (priv->local_key) {
			rspamd_keypair_unref(priv->local_key);
		}
		if (priv->peer_key) {
			rspamd_pubkey_unref(priv->peer_key);
		}

		priv->local_key = NULL;
		priv->peer_key = NULL;
		priv->flags &= ~RSPAMD_HTTP_CONN_FLAG_ENCRYPTED;
	}
}

void rspamd_http_connection_set_timeouts(struct rspamd_http_connection *conn,
										 ev_tstamp connect_timeout,
										 ev_tstamp ssl_timeout,
										 ev_tstamp write_timeout,
										 ev_tstamp read_timeout)
{
	struct rspamd_http_connection_private *priv = conn->priv;

	if (connect_timeout > 0) {
		priv->connect_timeout = connect_timeout;
	}
	if (ssl_timeout > 0) {
		priv->ssl_timeout = ssl_timeout;
	}
	if (write_timeout > 0) {
		priv->write_timeout = write_timeout;
	}
	if (read_timeout > 0) {
		priv->read_timeout = read_timeout;
	}
}

void rspamd_http_connection_set_keepalive_tuning(struct rspamd_http_connection *conn,
												 double connection_ttl,
												 double idle_timeout,
												 unsigned int max_reuse)
{
	struct rspamd_http_connection_private *priv = conn->priv;

	if (connection_ttl > 0) {
		priv->ka_ttl_override = connection_ttl;
	}
	if (idle_timeout > 0) {
		priv->ka_idle_override = idle_timeout;
	}
	if (max_reuse > 0) {
		priv->ka_max_reuse_override = max_reuse;
	}
}

void rspamd_http_connection_keepalive_note_put(struct rspamd_http_connection *conn,
											   double now_ts)
{
	struct rspamd_http_connection_private *priv = conn->priv;
	priv->last_used_ts = now_ts;
}

void rspamd_http_connection_keepalive_note_reuse(struct rspamd_http_connection *conn)
{
	struct rspamd_http_connection_private *priv = conn->priv;
	priv->reuse_count++;
}

gboolean rspamd_http_connection_keepalive_is_valid(struct rspamd_http_connection *conn,
												   double now_ts,
												   double default_ttl,
												   unsigned int default_max_reuse)
{
	struct rspamd_http_connection_private *priv = conn->priv;
	double ttl = (priv->ka_ttl_override > 0 ? priv->ka_ttl_override : default_ttl);
	unsigned int max_reuse = (priv->ka_max_reuse_override > 0 ? priv->ka_max_reuse_override : default_max_reuse);

	if (priv->ssl && rspamd_ssl_pending(priv->ssl) > 0) {
		/* Something after the last reply, it is not in the socket any more */
		return FALSE;
	}
	if (ttl > 0 && now_ts - priv->created_ts > ttl) {
		return FALSE;
	}
	if (max_reuse > 0 && priv->reuse_count >= max_reuse) {
		return FALSE;
	}
	return TRUE;
}

double rspamd_http_connection_keepalive_idle_timeout(struct rspamd_http_connection *conn,
													 double default_idle)
{
	struct rspamd_http_connection_private *priv = conn->priv;
	return (priv->ka_idle_override > 0 ? priv->ka_idle_override : default_idle);
}

static void
rspamd_http_ssl_accept_handler(int fd, short what, gpointer ud)
{
	struct rspamd_http_connection *conn = (struct rspamd_http_connection *) ud;
	struct rspamd_http_connection_private *priv = conn->priv;

	/* SSL handshake complete, start reading HTTP message */
	rspamd_http_connection_read_message_common(conn, conn->ud, priv->timeout, 0);
}

static void
rspamd_http_ssl_accept_shared_handler(int fd, short what, gpointer ud)
{
	struct rspamd_http_connection *conn = (struct rspamd_http_connection *) ud;
	struct rspamd_http_connection_private *priv = conn->priv;

	/* SSL handshake complete, start reading HTTP message with shared body */
	rspamd_http_connection_read_message_common(conn, conn->ud, priv->timeout,
											   RSPAMD_HTTP_FLAG_SHMEM);
}

static gboolean
rspamd_http_connection_accept_ssl_common(struct rspamd_http_connection *conn,
										 gpointer ssl_ctx,
										 gpointer ud,
										 ev_tstamp timeout,
										 rspamd_ssl_handler_t accept_handler)
{
	struct rspamd_http_connection_private *priv = conn->priv;
	GError *err;

	g_assert(conn != NULL);
	g_assert(ssl_ctx != NULL);

	conn->ud = ud;
	priv->timeout = timeout;

	priv->ssl = rspamd_ssl_connection_new(ssl_ctx, priv->ctx->event_loop,
										  FALSE, conn->log_tag);

	if (priv->ssl == NULL) {
		err = g_error_new(HTTP_ERROR, 400, "cannot create SSL connection");
		rspamd_http_connection_ref(conn);
		conn->error_handler(conn, err);
		rspamd_http_connection_unref(conn);
		g_error_free(err);
		return FALSE;
	}

	if (!rspamd_ssl_accept_fd(priv->ssl, conn->fd, &priv->ev,
							  timeout, accept_handler,
							  rspamd_http_ssl_err_handler, conn)) {

		err = g_error_new(HTTP_ERROR, 400,
						  "ssl accept error: ssl error=%s, errno=%s",
						  ERR_error_string(ERR_get_error(), NULL),
						  strerror(errno));
		rspamd_http_connection_ref(conn);
		conn->error_handler(conn, err);
		rspamd_http_connection_unref(conn);
		g_error_free(err);
		return FALSE;
	}

	return TRUE;
}

gboolean
rspamd_http_connection_accept_ssl(struct rspamd_http_connection *conn,
								  gpointer ssl_ctx,
								  gpointer ud,
								  ev_tstamp timeout)
{
	return rspamd_http_connection_accept_ssl_common(conn, ssl_ctx, ud, timeout,
													rspamd_http_ssl_accept_handler);
}

gboolean
rspamd_http_connection_accept_ssl_shared(struct rspamd_http_connection *conn,
										 gpointer ssl_ctx,
										 gpointer ud,
										 ev_tstamp timeout)
{
	return rspamd_http_connection_accept_ssl_common(conn, ssl_ctx, ud, timeout,
													rspamd_http_ssl_accept_shared_handler);
}
