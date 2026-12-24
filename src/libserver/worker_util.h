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
#ifndef WORKER_UTIL_H_
#define WORKER_UTIL_H_

#include "config.h"
#include "util.h"
#include "libserver/http/http_connection.h"
#include "libserver/http_content_negotiation.h"
#include "rspamd.h"

#ifdef __cplusplus
extern "C" {
#endif

#ifndef HAVE_SA_SIGINFO
typedef void (*rspamd_sig_handler_t)(int);
#else

typedef void (*rspamd_sig_handler_t)(int, siginfo_t *, void *);

#endif

struct rspamd_worker;
struct rspamd_worker_signal_handler;

extern struct rspamd_worker *rspamd_current_worker;

/**
 * Init basic signals for a worker
 * @param worker
 * @param event_loop
 */
void rspamd_worker_init_signals(struct rspamd_worker *worker, struct ev_loop *event_loop);

typedef void (*rspamd_accept_handler)(struct ev_loop *loop, ev_io *w, int revents);

/**
 * Prepare worker's startup
 * @param worker worker structure
 * @param name name of the worker
 * @param sig_handler handler of main signals
 * @param accept_handler handler of accept event for listen sockets
 * @return event base suitable for a worker
 */
struct ev_loop *
rspamd_prepare_worker(struct rspamd_worker *worker, const char *name,
					  rspamd_accept_handler hdl);

/**
 * Should be used to validate context for a worker as in assert like invocation
 * @param ctx
 * @param magic
 * @return
 */
gboolean rspamd_worker_check_context(gpointer ctx, uint64_t magic);

/**
 * Set special signal handler for a worker
 */
void rspamd_worker_set_signal_handler(int signo,
									  struct rspamd_worker *worker,
									  struct ev_loop *event_loop,
									  rspamd_worker_signal_cb_t handler,
									  void *handler_data);

/**
 * Stop accepting new connections for a worker
 * @param worker
 */
void rspamd_worker_stop_accept(struct rspamd_worker *worker);

typedef int (*rspamd_controller_func_t)(
	struct rspamd_http_connection_entry *conn_ent,
	struct rspamd_http_message *msg,
	struct module_ctx *ctx);

struct rspamd_custom_controller_command {
	const char *command;
	struct module_ctx *ctx;
	gboolean privileged;
	gboolean require_message;
	rspamd_controller_func_t handler;
};

struct rspamd_controller_worker_ctx;
struct rspamd_lang_detector;

struct rspamd_controller_session {
	struct rspamd_controller_worker_ctx *ctx;
	struct rspamd_worker *wrk;
	rspamd_mempool_t *pool;
	struct rspamd_task *task;
	char *classifier;
	rspamd_inet_addr_t *from_addr;
	struct rspamd_config *cfg;
	struct rspamd_lang_detector *lang_det;
	gboolean is_spam;
	gboolean is_read_only;
	/*
	 * Whether this connection may use the privileged File/Path/Shm message
	 * source inputs. Derived once, at accept time, from the transport the
	 * connection arrived on and the worker's `allow_file_and_shm_inputs`
	 * option; never from anything the client sends. Handlers outside
	 * controller.c (which cannot see the private worker context) must consult
	 * this before creating a task that can reach rspamd_task_load_message.
	 */
	gboolean allow_file_shm_input;
};

/**
 * Build the body of an HTTP error reply: {"error":"<text>"}. The text can come
 * from a message or from a request, so it is escaped and made valid UTF-8
 * @param text error text, can be NULL
 * @param len length of the text
 * @return new string
 */
rspamd_fstring_t *rspamd_http_error_to_json(const char *text, gsize len);

/**
 * The same with one more text: {"error":"<text>","hint":"<hint>"}
 * @param hint what the user can do about the error, can be NULL
 */
rspamd_fstring_t *rspamd_http_error_hint_to_json(const char *text, gsize len,
												 const char *hint);

/**
 * Send error using HTTP and JSON output
 * @param entry router entry
 * @param code error code, anything that is not an HTTP one is replaced with 500
 * @param error_msg error message
 */
void rspamd_controller_send_error(struct rspamd_http_connection_entry *entry,
								  int code, const char *error_msg, ...);

/**
 * Send error with an explanation, that is in the body only
 * @param entry router entry
 * @param code error code, as in `rspamd_controller_send_error`
 * @param error_msg error message
 * @param hint what the user can do about the error, can be NULL
 */
void rspamd_controller_send_error_hint(struct rspamd_http_connection_entry *entry,
									   int code, const char *error_msg,
									   const char *hint);

/**
 * Tell that a command cannot be used with the method of the request
 * @param entry router entry
 * @param error_msg error message
 */
void rspamd_controller_send_post_required(struct rspamd_http_connection_entry *entry,
										  const char *error_msg);

/**
 * Send openmetrics-formatted strings using HTTP
 * @param entry router entry
 * @param str rspamd fstring buffer, ownership is transferred
 */
void rspamd_controller_send_openmetrics(struct rspamd_http_connection_entry *entry,
										rspamd_fstring_t *str);

/**
 * Send a custom string using HTTP
 * @param entry router entry
 * @param str string to send
 */
void rspamd_controller_send_string(struct rspamd_http_connection_entry *entry,
								   const char *str);

/**
 * Send UCL using HTTP and JSON serialization
 * @param entry router entry
 * @param obj object to send
 */
void rspamd_controller_send_ucl(struct rspamd_http_connection_entry *entry,
								ucl_object_t *obj);

/**
 * Send openmetrics-formatted strings using HTTP with content negotiation
 * @param entry router entry
 * @param msg original HTTP request message (for Accept header parsing)
 * @param str rspamd fstring buffer, ownership is transferred
 */
void rspamd_controller_send_openmetrics_negotiated(
	struct rspamd_http_connection_entry *entry,
	struct rspamd_http_message *msg,
	rspamd_fstring_t *str);

/**
 * Send UCL using HTTP with content negotiation (supports JSON and msgpack)
 * @param entry router entry
 * @param msg original HTTP request message (for Accept header parsing)
 * @param obj object to send
 */
void rspamd_controller_send_ucl_negotiated(
	struct rspamd_http_connection_entry *entry,
	struct rspamd_http_message *msg,
	ucl_object_t *obj);

/**
 * Return worker's control structure by its type
 * @param type
 * @return worker's control structure or NULL
 */
worker_t *rspamd_get_worker_by_type(struct rspamd_config *cfg, GQuark type);

/**
 * Block signals before terminations
 */
void rspamd_worker_block_signals(void);

/**
 * Unblock signals
 */
void rspamd_worker_unblock_signals(void);

/**
 * Kill rspamd main and all workers
 * @param rspamd_main
 */
void rspamd_hard_terminate(struct rspamd_main *rspamd_main) G_GNUC_NORETURN;

/**
 * Forgets all hang blacklisting (shared table and main's strikes), e.g. on a config reload
 */
void rspamd_main_hang_reset(struct rspamd_main *rspamd_main);

/**
 * Returns TRUE if a specific worker is a scanner worker
 * @param w
 * @return
 */
gboolean rspamd_worker_is_scanner(struct rspamd_worker *w);

/**
 * Checks
 * @param cfg
 * @param timeout
 * @return
 */
double rspamd_worker_check_and_adjust_timeout(struct rspamd_config *cfg,
											  double timeout);

/**
 * Returns TRUE if a specific worker is a primary controller
 * @param w
 * @return
 */
gboolean rspamd_worker_is_primary_controller(struct rspamd_worker *w);

/**
 * Returns TRUE if a specific worker should take a role of a controller
 */
gboolean rspamd_worker_check_controller_presence(struct rspamd_worker *w);

/**
 * Creates new session cache
 * @param w
 * @return
 */
void *rspamd_worker_session_cache_new(struct rspamd_worker *w,
									  struct ev_loop *ev_base);

/**
 * Adds a new session identified by pointer
 * @param cache
 * @param tag
 * @param pref
 * @param ptr
 */
void rspamd_worker_session_cache_add(void *cache, const char *tag,
									 unsigned int *pref, void *ptr);

/**
 * Removes session from cache
 * @param cache
 * @param ptr
 */
void rspamd_worker_session_cache_remove(void *cache, void *ptr);

/**
 * Fork new worker with the specified configuration
 */
struct rspamd_worker *rspamd_fork_worker(struct rspamd_main *,
										 struct rspamd_worker_conf *, unsigned int idx,
										 struct ev_loop *ev_base,
										 rspamd_worker_term_cb term_handler,
										 GHashTable *listen_sockets);

/**
 * Sets crash signals handlers if compiled with libunwind
 */
RSPAMD_NO_SANITIZE void rspamd_set_crash_handler(struct rspamd_main *);

struct lua_State;

/**
 * Caches the Lua state and the thread pool of the config for the crash handler of
 * an aborted worker (called by rspamd_prepare_worker)
 */
void rspamd_worker_crash_lua_register(struct rspamd_config *cfg);

/**
 * Forgets the cached state if it is lua_state: called before the config closes it
 */
void rspamd_worker_crash_lua_unregister(void *lua_state);

/**
 * Installs the abort traceback hook on the state of the running coroutine
 * (may be NULL) and on the main state. Used by the crash handler and by tests
 */
void rspamd_worker_crash_lua_arm(struct lua_State *main_state, struct lua_State *co);

/**
 * Tests only: log lines go to sink and the hook raises a Lua error instead of
 * terminating the process. NULL restores the normal behaviour
 */
void rspamd_worker_crash_lua_set_test_sink(void (*sink)(const char *line));

/**
 * Restore memory for crash signals
 */
RSPAMD_NO_SANITIZE void rspamd_unset_crash_handler(struct rspamd_main *);

/**
 * Initialise the main monitoring worker
 * @param worker
 * @param ev_base
 * @param resolver
 */
void rspamd_worker_init_monitored(struct rspamd_worker *worker,
								  struct ev_loop *ev_base,
								  struct rspamd_dns_resolver *resolver);

/**
 * Performs throttling for accept events
 * @param sock
 * @param data struct rspamd_worker_accept_event * list
 */
void rspamd_worker_throttle_accept_events(int sock, void *data);

/**
 * Checks (and logs) the worker's termination status. Returns TRUE if a worker
 * should be restarted.
 * @param rspamd_main
 * @param wrk
 * @param status waitpid res
 * @return TRUE if refork is desired
 */
gboolean rspamd_check_termination_clause(struct rspamd_main *rspamd_main,
										 struct rspamd_worker *wrk, int status);

/**
 * Call for final scripts for a worker
 * @param worker
 * @return
 */
gboolean rspamd_worker_call_finish_handlers(struct rspamd_worker *worker);

struct rspamd_rrd_file;
/**
 * Terminate controller worker
 * @param worker
 */
void rspamd_controller_on_terminate(struct rspamd_worker *worker,
									struct rspamd_rrd_file *rrd);

/**
 * Inits controller worker
 * @param worker
 * @param ev_base
 * @param prrd
 */
void rspamd_worker_init_controller(struct rspamd_worker *worker,
								   struct rspamd_rrd_file **prrd);

/**
 * Saves stats
 * @param rspamd_main
 * @param cfg
 */
void rspamd_controller_store_saved_stats(struct rspamd_main *rspamd_main,
										 struct rspamd_config *cfg);

/**
 * Get metrics object for a worker
 */
ucl_object_t *rspamd_worker_metrics_object(struct rspamd_config *cfg, struct rspamd_stat *stat, ev_tstamp uptime);


static inline void
rspamd_metrics_add_integer(rspamd_fstring_t **output,
						   const ucl_object_t *top,
						   const char *name,
						   const char *type,
						   const char *description,
						   const char *ucl_key)
{
	/*
	 * OpenMetrics requires counters to have _total suffix on the metric value,
	 * but the TYPE declaration uses the base name (without _total).
	 * E.g.: # TYPE rspamd_scanned counter
	 *       rspamd_scanned_total 123
	 */
	size_t name_len = strlen(name);
	const char *total_suffix = "_total";
	size_t suffix_len = 6;
	gboolean is_counter_with_total = (strcmp(type, "counter") == 0 &&
									  name_len > suffix_len &&
									  strcmp(name + name_len - suffix_len, total_suffix) == 0);

	if (is_counter_with_total) {
		/* Strip _total for HELP and TYPE lines */
		size_t base_len = name_len - suffix_len;
		rspamd_printf_fstring(output, "# HELP %.*s %s\n", (int) base_len, name, description);
		rspamd_printf_fstring(output, "# TYPE %.*s %s\n", (int) base_len, name, type);
	}
	else {
		rspamd_printf_fstring(output, "# HELP %s %s\n", name, description);
		rspamd_printf_fstring(output, "# TYPE %s %s\n", name, type);
	}
	rspamd_printf_fstring(output, "%s %L\n", name,
						  ucl_object_toint(ucl_object_lookup(top, ucl_key)));
}

static inline void
rspamd_metrics_add_double(rspamd_fstring_t **output,
						  const ucl_object_t *top,
						  const char *name,
						  const char *type,
						  const char *description,
						  const char *ucl_key)
{
	rspamd_printf_fstring(output, "# HELP %s %s\n", name, description);
	rspamd_printf_fstring(output, "# TYPE %s %s\n", name, type);
	rspamd_printf_fstring(output, "%s %f\n", name,
						  ucl_object_todouble(ucl_object_lookup(top, ucl_key)));
}
/**
 * Convert metrics to the prometheus format
 * @param top
 * @return
 */
rspamd_fstring_t *rspamd_metrics_to_prometheus_string(const ucl_object_t *top);

/**
 * Check if the given listen fd is an SSL socket for this worker
 * @param worker
 * @param fd listen fd from accept event
 * @return TRUE if the socket is SSL
 */
gboolean rspamd_worker_is_ssl_socket(struct rspamd_worker *worker, int fd);

/**
 * Check if any bind socket for this worker has SSL enabled
 * @param worker
 * @return TRUE if any socket is SSL
 */
gboolean rspamd_worker_has_ssl_socket(struct rspamd_worker *worker);

/**
 * Check if the given listen fd is a unix domain socket for this worker.
 * The answer is derived from the worker listen sockets configuration and
 * never from any client supplied data (e.g. headers), so it is safe to use
 * it for privilege decisions.
 * @param worker
 * @param fd listen fd from accept event
 * @return TRUE if the listening socket is AF_UNIX
 */
gboolean rspamd_worker_is_unix_socket(struct rspamd_worker *worker, int fd);

/**
 * Strict loopback test for an accepted peer address.
 * Unlike `rspamd_inet_address_is_local` this function returns TRUE **only**
 * for AF_UNIX, IPv4 127/8 and IPv6 ::1; link-local and site-local addresses
 * are explicitly rejected as those are reachable from other hosts.
 * @param addr peer address as returned by `rspamd_accept_from_socket`
 * @return TRUE if the peer is strictly loopback
 */
gboolean rspamd_worker_addr_is_loopback(const rspamd_inet_addr_t *addr);

/**
 * Emit a startup warning for each TCP listener of `worker` when privileged
 * File/Path/Shm message source inputs are enabled. The message is escalated
 * to an error level for listeners that are not strictly loopback.
 * @param worker worker being started
 * @param worker_name name used in the log line ("normal", "controller", ...)
 * @param enabled when FALSE the function is a no-op
 */
void rspamd_worker_warn_file_shm_inputs(struct rspamd_worker *worker,
										const char *worker_name,
										gboolean enabled);

#ifdef WITH_HYPERSCAN
struct rspamd_control_command;

gboolean rspamd_worker_hyperscan_ready(struct rspamd_main *rspamd_main,
									   struct rspamd_worker *worker, int fd,
									   int attached_fd,
									   struct rspamd_control_command *cmd,
									   gpointer ud);

#endif

#define msg_err_main(...) rspamd_default_log_function(G_LOG_LEVEL_CRITICAL,                                                     \
													  rspamd_main->server_pool->tag.tagname, rspamd_main->server_pool->tag.uid, \
													  RSPAMD_LOG_FUNC,                                                          \
													  __VA_ARGS__)
#define msg_warn_main(...) rspamd_default_log_function(G_LOG_LEVEL_WARNING,                                                      \
													   rspamd_main->server_pool->tag.tagname, rspamd_main->server_pool->tag.uid, \
													   RSPAMD_LOG_FUNC,                                                          \
													   __VA_ARGS__)
#define msg_notice_main(...) rspamd_default_log_function(G_LOG_LEVEL_MESSAGE,                                                      \
														 rspamd_main->server_pool->tag.tagname, rspamd_main->server_pool->tag.uid, \
														 RSPAMD_LOG_FUNC,                                                          \
														 __VA_ARGS__)
#define msg_info_main(...) rspamd_default_log_function(G_LOG_LEVEL_INFO,                                                         \
													   rspamd_main->server_pool->tag.tagname, rspamd_main->server_pool->tag.uid, \
													   RSPAMD_LOG_FUNC,                                                          \
													   __VA_ARGS__)

#ifdef __cplusplus
}
#endif

#endif /* WORKER_UTIL_H_ */
