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
#ifndef TASK_H_
#define TASK_H_

#include "config.h"
#include "libserver/http/http_connection.h"
#include "async_session.h"
#include "util.h"
#include "mem_pool.h"
#include "dns.h"
#include "re_cache.h"
#include "khash.h"
#include "libserver/word.h"
#include "libserver/scan_identity.h"

#ifdef __cplusplus
extern "C" {
#endif

enum rspamd_command {
	CMD_SKIP = 0,
	CMD_PING,
	CMD_CHECK_SPAMC,  /* Legacy spamassassin format */
	CMD_CHECK_RSPAMC, /* Legacy rspamc format (like SA one) */
	CMD_CHECK,        /* Legacy check - metric json reply */
	CMD_CHECK_V2,     /* Modern check - symbols in json reply  */
	CMD_CHECK_V3,     /* Multipart check - structured metadata + multipart response */
	CMD_METRICS,
};

enum rspamd_task_stage {
	RSPAMD_TASK_STAGE_CONNECT = (1u << 0u),
	RSPAMD_TASK_STAGE_CONNFILTERS = (1u << 1u),
	RSPAMD_TASK_STAGE_READ_MESSAGE = (1u << 2u),
	RSPAMD_TASK_STAGE_PROCESS_MESSAGE = (1u << 3u),
	RSPAMD_TASK_STAGE_PRE_FILTERS = (1u << 4u),
	RSPAMD_TASK_STAGE_FILTERS = (1u << 5u),
	RSPAMD_TASK_STAGE_CLASSIFIERS_PRE = (1u << 6u),
	RSPAMD_TASK_STAGE_CLASSIFIERS = (1u << 7u),
	RSPAMD_TASK_STAGE_CLASSIFIERS_POST = (1u << 8u),
	RSPAMD_TASK_STAGE_COMPOSITES = (1u << 9u),
	RSPAMD_TASK_STAGE_POST_FILTERS = (1u << 10u),
	RSPAMD_TASK_STAGE_LEARN_PRE = (1u << 11u),
	RSPAMD_TASK_STAGE_LEARN = (1u << 12u),
	RSPAMD_TASK_STAGE_LEARN_POST = (1u << 13u),
	RSPAMD_TASK_STAGE_COMPOSITES_POST = (1u << 14u),
	RSPAMD_TASK_STAGE_IDEMPOTENT = (1u << 15u),
	RSPAMD_TASK_STAGE_DONE = (1u << 16u),
	RSPAMD_TASK_STAGE_REPLIED = (1u << 17u)
};

#define RSPAMD_TASK_PROCESS_ALL (RSPAMD_TASK_STAGE_CONNECT |          \
								 RSPAMD_TASK_STAGE_CONNFILTERS |      \
								 RSPAMD_TASK_STAGE_READ_MESSAGE |     \
								 RSPAMD_TASK_STAGE_PRE_FILTERS |      \
								 RSPAMD_TASK_STAGE_PROCESS_MESSAGE |  \
								 RSPAMD_TASK_STAGE_FILTERS |          \
								 RSPAMD_TASK_STAGE_CLASSIFIERS_PRE |  \
								 RSPAMD_TASK_STAGE_CLASSIFIERS |      \
								 RSPAMD_TASK_STAGE_CLASSIFIERS_POST | \
								 RSPAMD_TASK_STAGE_COMPOSITES |       \
								 RSPAMD_TASK_STAGE_POST_FILTERS |     \
								 RSPAMD_TASK_STAGE_LEARN_PRE |        \
								 RSPAMD_TASK_STAGE_LEARN |            \
								 RSPAMD_TASK_STAGE_LEARN_POST |       \
								 RSPAMD_TASK_STAGE_COMPOSITES_POST |  \
								 RSPAMD_TASK_STAGE_IDEMPOTENT |       \
								 RSPAMD_TASK_STAGE_DONE)
#define RSPAMD_TASK_PROCESS_LEARN (RSPAMD_TASK_STAGE_CONNECT |          \
								   RSPAMD_TASK_STAGE_READ_MESSAGE |     \
								   RSPAMD_TASK_STAGE_PROCESS_MESSAGE |  \
								   RSPAMD_TASK_STAGE_CLASSIFIERS_PRE |  \
								   RSPAMD_TASK_STAGE_CLASSIFIERS |      \
								   RSPAMD_TASK_STAGE_CLASSIFIERS_POST | \
								   RSPAMD_TASK_STAGE_LEARN_PRE |        \
								   RSPAMD_TASK_STAGE_LEARN |            \
								   RSPAMD_TASK_STAGE_LEARN_POST |       \
								   RSPAMD_TASK_STAGE_DONE)
/*
 * A request that only asks who a scan would be for: the identity is resolved
 * and nothing else is done. No message is read, no symbol runs, nothing is
 * classified or learned. Whoever runs such a task needs a fin callback of
 * its own that enters rspamd_task_process again with this very mask: the
 * callbacks of the scan and learn commands would go on with their stages.
 */
#define RSPAMD_TASK_PROCESS_IDENTITY (RSPAMD_TASK_STAGE_CONNECT | \
									  RSPAMD_TASK_STAGE_DONE)

#define RSPAMD_TASK_FLAG_MIME (1u << 0u)
#define RSPAMD_TASK_FLAG_SKIP_PROCESS (1u << 1u)
#define RSPAMD_TASK_FLAG_SKIP (1u << 2u)
#define RSPAMD_TASK_FLAG_PASS_ALL (1u << 3u)
#define RSPAMD_TASK_FLAG_NO_LOG (1u << 4u)
#define RSPAMD_TASK_FLAG_NO_IP (1u << 5u)
#define RSPAMD_TASK_FLAG_PROCESSING (1u << 6u)
#define RSPAMD_TASK_FLAG_GTUBE (1u << 7u)
#define RSPAMD_TASK_FLAG_FILE (1u << 8u)
#define RSPAMD_TASK_FLAG_NO_STAT (1u << 9u)
#define RSPAMD_TASK_FLAG_UNLEARN (1u << 10u)
#define RSPAMD_TASK_FLAG_ALREADY_LEARNED (1u << 11u)
#define RSPAMD_TASK_FLAG_LEARN_SPAM (1u << 12u)
#define RSPAMD_TASK_FLAG_LEARN_HAM (1u << 13u)
#define RSPAMD_TASK_FLAG_LEARN_AUTO (1u << 14u)
#define RSPAMD_TASK_FLAG_LEARN_CLASS (1u << 25u)
#define RSPAMD_TASK_FLAG_BROKEN_HEADERS (1u << 15u)
/* Removed RSPAMD_TASK_FLAG_HAS_SPAM_TOKENS and RSPAMD_TASK_FLAG_HAS_HAM_TOKENS - not needed in multi-class */
#define RSPAMD_TASK_FLAG_EMPTY (1u << 18u)
#define RSPAMD_TASK_FLAG_PROFILE (1u << 19u)
#define RSPAMD_TASK_FLAG_GREYLISTED (1u << 20u)
#define RSPAMD_TASK_FLAG_OWN_POOL (1u << 21u)
#define RSPAMD_TASK_FLAG_SSL (1u << 22u)
#define RSPAMD_TASK_FLAG_BAD_UNICODE (1u << 23u)
#define RSPAMD_TASK_FLAG_MESSAGE_REWRITE (1u << 24u)
#define RSPAMD_TASK_FLAG_MAX_SHIFT (25u)

/*
 * Request has been done by a local client.
 *
 * This flag is purely informational and it MUST be derived from the actual
 * accepted transport and the peer identity (e.g. an AF_UNIX socket or a
 * loopback peer address), NEVER from `User-Agent` or any other value that the
 * client itself controls: otherwise any remote client can simply claim to be
 * local. Consequently it MUST NOT be used to grant file, shm, authentication
 * or any write privileges; use
 * RSPAMD_TASK_PROTOCOL_FLAG_ALLOW_FILE_SHM_INPUT for privileged inputs.
 */
#define RSPAMD_TASK_PROTOCOL_FLAG_LOCAL_CLIENT (1u << 1u)
/* Request has been sent via milter */
#define RSPAMD_TASK_PROTOCOL_FLAG_MILTER (1u << 2u)
/* Compress protocol reply */
#define RSPAMD_TASK_PROTOCOL_FLAG_COMPRESSED (1u << 3u)
/* Include all URLs */
#define RSPAMD_TASK_PROTOCOL_FLAG_EXT_URLS (1u << 4u)
/* Client allows body block (including headers in no FLAG_MILTER) */
#define RSPAMD_TASK_PROTOCOL_FLAG_BODY_BLOCK (1u << 5u)
/* Emit groups information */
#define RSPAMD_TASK_PROTOCOL_FLAG_GROUPS (1u << 6u)
/* Request is multipart/form-data v3 protocol */
#define RSPAMD_TASK_PROTOCOL_FLAG_MULTIPART_V3 (1u << 7u)
/* v3 request metadata part was msgpack-serialized (mirror it in the reply) */
#define RSPAMD_TASK_PROTOCOL_FLAG_V3_MSGPACK (1u << 8u)
/*
 * Set when the transport this task was accepted on is permitted to carry
 * privileged message source controls (File/Path/Shm*). Derived solely from
 * the accepted socket and the worker's allow_file_and_shm_inputs option;
 * NEVER from client supplied headers or request metadata.
 *
 * The tasks of the controller `/lua` and plugin endpoints never have it over
 * TCP, whatever the option says.
 */
#define RSPAMD_TASK_PROTOCOL_FLAG_ALLOW_FILE_SHM_INPUT (1u << 9u)
/*
 * Emit `task->err->code` verbatim as the HTTP status of the error reply.
 *
 * By default rspamd_protocol_write_reply() folds an error code into the 5xx
 * range (`500 + code % 100`), which turns a client error such as 400 into a
 * misleading `500 Internal Server Error`. Rejections that are genuinely the
 * client's fault set this flag so that the real status reaches the client.
 * Only codes in the valid HTTP range are honoured.
 */
#define RSPAMD_TASK_PROTOCOL_FLAG_VERBATIM_ERR_CODE (1u << 10u)
#define RSPAMD_TASK_PROTOCOL_FLAG_MAX_SHIFT (10u)

#define RSPAMD_TASK_IS_SKIPPED(task) (G_UNLIKELY((task)->flags & RSPAMD_TASK_FLAG_SKIP))
#define RSPAMD_TASK_IS_SPAMC(task) (G_UNLIKELY((task)->cmd == CMD_CHECK_SPAMC))
#define RSPAMD_TASK_IS_PROCESSED(task) (G_UNLIKELY((task)->processed_stages & RSPAMD_TASK_STAGE_DONE))
#define RSPAMD_TASK_IS_CLASSIFIED(task) (((task)->processed_stages & RSPAMD_TASK_STAGE_CLASSIFIERS))
#define RSPAMD_TASK_IS_EMPTY(task) (G_UNLIKELY((task)->flags & RSPAMD_TASK_FLAG_EMPTY))
#define RSPAMD_TASK_IS_PROFILING(task) (G_UNLIKELY((task)->flags & RSPAMD_TASK_FLAG_PROFILE))
#define RSPAMD_TASK_IS_MIME(task) (G_LIKELY((task)->flags & RSPAMD_TASK_FLAG_MIME))

struct rspamd_email_address;
struct rspamd_lang_detector;
enum rspamd_newlines_type;
struct rspamd_message;
struct rspamd_settings_merge_ctx;

struct rspamd_task_data_storage {
	const char *begin;
	gsize len;
	char *fpath;
};

struct rspamd_request_header_chain {
	rspamd_ftok_t *hdr;
	struct rspamd_request_header_chain *next;
	struct rspamd_request_header_chain *tail; /* valid in the first element only */
};

__KHASH_TYPE(rspamd_req_headers_hash, rspamd_ftok_t *, struct rspamd_request_header_chain *);

struct rspamd_lua_cached_entry {
	int ref;
	unsigned int id;
};

KHASH_INIT(rspamd_task_lua_cache, char *, struct rspamd_lua_cached_entry, 1, kh_str_hash_func, kh_str_hash_equal);

/**
 * Worker task structure
 */
struct rspamd_task {
	struct rspamd_worker *worker; /**< pointer to worker object						*/
	enum rspamd_command cmd;      /**< command										*/
	int sock;                     /**< socket descriptor								*/
	uint32_t dns_requests;        /**< number of DNS requests per this task			*/
	uint32_t flags;               /**< Bit flags										*/
	uint32_t protocol_flags;
	uint32_t processed_stages;                          /**< bits of stages that are processed			*/
	char *helo;                                         /**< helo header value								*/
	char *queue_id;                                     /**< queue id if specified							*/
	rspamd_inet_addr_t *from_addr;                      /**< from addr for a task							*/
	rspamd_inet_addr_t *client_addr;                    /**< address of connected socket					*/
	char *deliver_to;                                   /**< Deliver-To of the request, never a header		*/
	char *auth_user;                                    /**< SMTP authenticated user								*/
	const char *hostname;                               /**< hostname reported by MTA						*/
	khash_t(rspamd_req_headers_hash) * request_headers; /**< HTTP headers in a request						*/
	struct rspamd_task_data_storage msg;                /**< message buffer									*/
	struct rspamd_http_connection *http_conn;           /**< HTTP server connection							*/
	struct rspamd_async_session *s;                     /**< async session object							*/
	struct rspamd_scan_result *result;                  /**< Metric result									*/
	khash_t(rspamd_task_lua_cache) lua_cache;           /**< cache of lua objects							*/
	GPtrArray *tokens;                                  /**< statistics tokens */
	rspamd_words_t meta_words;                          /**< rspamd_word_t produced from meta headers
														(e.g. Subject) */

	GPtrArray *rcpt_envelope; /**< array of rspamd_email_address					*/
	struct rspamd_email_address *from_envelope;
	struct rspamd_email_address *from_envelope_orig;

	ucl_object_t *messages;          /**< list of messages that would be reported		*/
	struct rspamd_re_runtime *re_rt; /**< regexp runtime									*/
	GPtrArray *stat_runtimes;        /**< backend runtime							*/
	struct rspamd_config *cfg;       /**< pointer to config object						*/
	GError *err;
	rspamd_mempool_t *task_pool; /**< memory pool for task							*/
	double time_real_finish;
	ev_tstamp task_timestamp;
	uint64_t msg_fingerprint; /**< fingerprint of the raw message (see worker_activity.h), 0 if not computed */
	gboolean hang_checked;    /**< the message was fingerprinted and checked against the hang blacklist */
	gboolean hang_scan;       /**< a scan command, as decided when the hang blacklist was checked */
	gboolean hang_probe;      /**< blacklisted message let through as a probe of the hang blacklist */
	gboolean hang_bypass;     /**< client asked to ignore the hang blacklist (`ignore_hang_blacklist` flag) */
	gboolean hang_timed_out;  /**< the task timeout fired: a completion does not prove the message is fine */
	gboolean hang_blocked;    /**< soft rejected by the hang blacklist without being parsed (symbols with the `hang_blocked` flag still run at the idempotent stage) */
	char task_uuid[37];       /**< UUID v7 for cross-system correlation */

	gboolean (*fin_callback)(struct rspamd_task *task, void *arg);
	/**< callback for filters finalizing					*/
	void *fin_arg; /**< argument for fin callback						*/

	struct rspamd_dns_resolver *resolver; /**< DNS resolver									*/
	struct ev_loop *event_loop;           /**< Event base										*/
	struct ev_timer timeout_ev;           /**< Global task timeout							*/
	struct ev_io guard_ev;                /**< Event for input sanity guard 					*/

	gpointer symcache_runtime;                         /**< Opaque checkpoint data							*/
	ucl_object_t *settings;                            /**< Settings applied to task						*/
	struct rspamd_config_settings_elt *settings_elt;   /**< preprocessed settings id elt				*/
	struct rspamd_settings_merge_ctx *settings_layers; /**< collected settings layers (or NULL)		*/

	struct rspamd_identity_peer identity_peer; /**< what the accepted socket says about the client	*/
	struct rspamd_scan_identity *identity;     /**< who the scan is for; use rspamd_task_get_identity()	*/
	struct rspamd_identity_claims *identity_claims; /**< honoured identity assertions and credentials	*/

	const char *classifier;                /**< Classifier to learn (if needed)				*/
	struct rspamd_lang_detector *lang_det; /**< Languages detector								*/
	struct rspamd_message *message;
	ucl_object_t *meta; /**< custom metadata object from a checkv3 request (or NULL) */

	/* ESMTP arguments from milter protocol */
	GHashTable *mail_esmtp_args; /**< ESMTP arguments from MAIL FROM command */
	GPtrArray *rcpt_esmtp_args;  /**< Array of GHashTable, one per recipient with ESMTP arguments */
};

/**
 * Construct new task for worker
 */
struct rspamd_task *rspamd_task_new(struct rspamd_worker *worker,
									struct rspamd_config *cfg,
									rspamd_mempool_t *pool,
									struct rspamd_lang_detector *lang_det,
									struct ev_loop *event_loop,
									gboolean debug_mem);

/**
 * Destroy task object and remove its IO dispatcher if it exists
 */
void rspamd_task_free(struct rspamd_task *task);

/**
 * Called if all filters are processed
 * @return TRUE if session should be terminated
 */
gboolean rspamd_task_fin(void *arg);

/**
 * Load HTTP message with body in `msg` to an rspamd_task
 * @param task
 * @param msg
 * @param start
 * @param len
 * @return
 */
gboolean rspamd_task_load_message(struct rspamd_task *task,
								  struct rspamd_http_message *msg,
								  const char *start, gsize len);

/**
 * Returns TRUE if this task may use privileged message source controls
 * (File/Path/Shm/Shm-Offset/Shm-Length and their V3 metadata equivalents).
 *
 * The answer depends only on RSPAMD_TASK_PROTOCOL_FLAG_ALLOW_FILE_SHM_INPUT,
 * which the accepting worker derives from the transport, never from anything
 * that the client sends.
 * @param task
 * @return TRUE if privileged message sources are permitted for this task
 */
gboolean rspamd_task_allow_file_shm_input(struct rspamd_task *task);

/**
 * Returns TRUE if the task carries any privileged message source control
 * in its request headers. Cheap header presence test, performs no I/O.
 * @param task
 * @return TRUE if any of `file`, `path`, `shm`, `shm-offset` or `shm-length`
 * request headers is present
 */
gboolean rspamd_task_has_file_shm_input(struct rspamd_task *task);

/**
 * A shared memory segment passed by a local client instead of the message body
 *
 * `data` always points to a private snapshot allocated from the pool, so it
 * stays valid (and stable) even if the client mutates or truncates the backing
 * object afterwards. The `map`, `map_len` and `fd` fields are kept for
 * introspection only: the segment owns neither a mapping nor a descriptor once
 * it has been returned, so they are always NULL, 0 and -1 respectively.
 */
struct rspamd_shmem_segment {
	const char *name; /**< decoded segment name (allocated from the pool)   */
	const char *data; /**< payload snapshot (allocated from the pool)       */
	gsize data_len;   /**< payload length                                   */
	gpointer map;     /**< unused, always NULL                              */
	gsize map_len;    /**< unused, always 0                                 */
	gsize offset;     /**< payload offset within the backing object         */
	int fd;           /**< unused, always -1                                */
};

/**
 * Open and read a shared memory segment described by the `Shm`, `Shm-Offset` and
 * `Shm-Length` values of a request.
 *
 * All inputs come from a (trusted, but not necessarily sane) client, so they are
 * fully validated here: the resulting payload is always guaranteed to lie within
 * the backing object. Only the requested window is mapped (rounded down to a
 * page boundary), it is copied into `pool` and unmapped straight away, so no
 * mapping and no descriptor outlive this call.
 *
 * @param pool pool to allocate the result and the payload snapshot from
 * @param name_tok value of the `Shm` header (url encoded, optionally quoted)
 * @param offset_tok value of the `Shm-Offset` header or NULL
 * @param length_tok value of the `Shm-Length` header or NULL
 * @param max_size reject payloads larger than this value (0 disables the check)
 * @param err error to set on failure
 * @return segment holding a snapshot of the payload or NULL on any error
 */
struct rspamd_shmem_segment *rspamd_shmem_segment_map(rspamd_mempool_t *pool,
													  const rspamd_ftok_t *name_tok,
													  const rspamd_ftok_t *offset_tok,
													  const rspamd_ftok_t *length_tok,
													  gsize max_size,
													  GError **err);

/**
 * Process task
 * @param task task to process
 * @return task has been successfully parsed and processed
 */
gboolean rspamd_task_process(struct rspamd_task *task, unsigned int stages);

/**
 * Return address of sender or NULL
 * @param task
 * @return
 */
struct rspamd_email_address *rspamd_task_get_sender(struct rspamd_task *task);

/**
 * Return the original (pre-rewrite) envelope sender if the envelope from has
 * been modified (e.g. by aliases resolution), or the current sender otherwise
 * @param task
 * @return
 */
struct rspamd_email_address *rspamd_task_get_original_sender(struct rspamd_task *task);

/**
 * The principal recipient of a task: the recipient that per-user statistics
 * and limits are kept for. It is the canonical form (the canonicaliser of
 * mailbox_canon.h with the options of the `identity` section) of
 * - the `Deliver-To` of the request, when its source is trusted for it,
 * - else what the first `Delivered-To` header of the message names,
 * - else the first envelope recipient as it was received,
 * - else, for a request that names no recipient at all, the first recipient
 *   of the message headers (To, Cc, Bcc) as it was received.
 * So a `Delivered-To` header goes before the envelope recipient, as it
 * always did. A header whose value has no canonical form is skipped.
 *
 * The identity step owns the value (see scan_identity.h). What the request
 * names is fixed when the identity of the task is resolved, in the CONNECT
 * stage of a scan and of a learn request alike, and a trusted `Deliver-To`
 * is final at once. Without one the headers are read once, when the message
 * is parsed and the identity is sealed: right after the parsing for a task
 * that goes through the stages and at the first call for any other. Until
 * then the answer is what the request alone names, the envelope recipient
 * or nobody, and it is not kept: after the parsing a `Delivered-To` header
 * replaces it. From then on the value is fixed, and a later rewrite of the
 * recipients or of the headers changes nothing. The final answer does not
 * depend on whether the message was parsed before the identity was resolved
 * or after it, and an identity resolver at work gets no header in either
 * order.
 *
 * The scan identity (tenant, account, lane) is never made of a header: the
 * account of an inbound scan is the `Deliver-To` of the request, else the
 * envelope recipient. So for a message with a `Delivered-To` header the
 * principal recipient and the account may name different mailboxes.
 * @param task
 * @return a string in the task pool or NULL if the task has no such recipient
 */
const char *rspamd_task_get_principal_recipient(struct rspamd_task *task);

/**
 * Add a recipient for a task
 * @param task task object
 * @param rcpt string representation of recipient address
 * @return TRUE if an address has been parsed and added
 */
gboolean rspamd_task_add_recipient(struct rspamd_task *task, const char *rcpt);

/**
 * Set ESMTP arguments for MAIL FROM command
 * @param task task object
 * @param args hash table with ESMTP arguments
 */
void rspamd_task_set_mail_esmtp_args(struct rspamd_task *task, GHashTable *args);

/**
 * Set ESMTP arguments for RCPT TO commands
 * @param task task object
 * @param args array of hash tables with ESMTP arguments (one per recipient)
 */
void rspamd_task_set_rcpt_esmtp_args(struct rspamd_task *task, GPtrArray *args);

/**
 * Get ESMTP arguments for MAIL FROM command
 * @param task task object
 * @return hash table with ESMTP arguments or NULL
 */
GHashTable *rspamd_task_get_mail_esmtp_args(struct rspamd_task *task);

/**
 * Get ESMTP arguments for RCPT TO commands
 * @param task task object
 * @return array of hash tables with ESMTP arguments or NULL
 */
GPtrArray *rspamd_task_get_rcpt_esmtp_args(struct rspamd_task *task);

/**
 * Learn specified statfile with message in a task
 * @param task worker's task object
 * @param classifier classifier to learn (or NULL to learn all)
 * @param err pointer to GError
 * @return true if learn succeed
 */
gboolean rspamd_learn_task_spam(struct rspamd_task *task,
								gboolean is_spam,
								const char *classifier,
								GError **err);

/**
 * Returns required score for a message (usually reject score)
 * @param task
 * @param m
 * @return
 */
struct rspamd_scan_result;

double rspamd_task_get_required_score(struct rspamd_task *task,
									  struct rspamd_scan_result *m);

/**
 * Returns the first header as value for a header
 * @param task
 * @param name
 * @return
 */
rspamd_ftok_t *rspamd_task_get_request_header(struct rspamd_task *task,
											  const char *name);

/**
 * Returns all headers with the specific name
 * @param task
 * @param name
 * @return
 */
struct rspamd_request_header_chain *rspamd_task_get_request_header_multiple(
	struct rspamd_task *task,
	const char *name);

/**
 * Adds a new request header to task (name and value should be mapped to fstring)
 * @param task
 * @param name
 * @param value
 */
void rspamd_task_add_request_header(struct rspamd_task *task,
									rspamd_ftok_t *name, rspamd_ftok_t *value);

/**
 * Write log line about the specified task if needed
 */
void rspamd_task_write_log(struct rspamd_task *task);

/**
 * Sets finishing time for a task if not yet set
 * @param task
 * @return
 */
gboolean rspamd_task_set_finish_time(struct rspamd_task *task);

/**
 * Returns task processing stage name
 * @param stg
 * @return
 */
const char *rspamd_task_stage_name(enum rspamd_task_stage stg);

/*
 * Called on forced timeout
 */
void rspamd_task_timeout(EV_P_ ev_timer *w, int revents);

/**
 * Creates an async session owned by @task and wires up the default task
 * diagnostics resolver (used to snapshot the currently-executing symbol name
 * on every rspamd_session_add_event). All task-scoped sessions should be
 * created through this helper instead of calling rspamd_session_create
 * directly, otherwise timeout logs will be missing symbol context.
 * @param task owning task; must be non-NULL
 * @param pool memory pool for the session
 * @param fin session-fin callback
 * @param restore session-restore callback (or NULL)
 * @param cleanup session-cleanup callback (or NULL)
 */
struct rspamd_async_session *
rspamd_task_create_session(struct rspamd_task *task,
						   rspamd_mempool_t *pool,
						   session_finalizer_t fin,
						   event_finalizer_t restore,
						   event_finalizer_t cleanup);

/*
 * Called on unexpected IO error (e.g. ECONNRESET)
 */
void rspamd_worker_guard_handler(EV_P_ ev_io *w, int revents);

/*
 * Task validity set for safe Lua task references
 */
void rspamd_task_registry_init(void);
void rspamd_task_registry_destroy(void);
gboolean rspamd_task_is_valid(struct rspamd_task *task);

#ifdef __cplusplus
}
#endif

#endif /* TASK_H_ */
