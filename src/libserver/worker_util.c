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
#include "rspamd.h"
#include "lua/lua_common.h"
#include "worker_util.h"
#include "unix-std.h"
#include "utlist.h"
#include "ottery.h"
#include "rspamd_control.h"
#include "hs_cache_backend.h"
#include "hyperscan_tools.h"
#include "re_cache.h"
#include "lua/lua_thread_pool.h"
#include "libserver/maps/map.h"
#include "libserver/maps/map_private.h"
#include "libserver/maps/map_helpers.h"
#include "libserver/http/http_private.h"
#include "libserver/http/http_router.h"
#include "libserver/http_content_negotiation.h"
#include "libutil/rrd.h"

/* sys/resource.h */
#ifdef HAVE_SYS_RESOURCE_H
#include <pthread.h>
#include <sys/resource.h>
#include <sys/time.h>
#endif
/* pwd and grp */
#ifdef HAVE_PWD_H
#include <pwd.h>
#endif
#ifdef HAVE_GRP_H
#include <grp.h>
#endif
#ifdef HAVE_LIBUTIL_H
#include <libutil.h>
#endif
#include "zlib.h"
#ifdef SYS_ZSTD
#include "zstd.h"
#else
#include "contrib/zstd/zstd.h"
#endif

#ifdef HAVE_UCONTEXT_H
#include <ucontext.h>
#elif defined(HAVE_SYS_UCONTEXT_H)
#include <sys/ucontext.h>
#endif

#ifdef HAVE_SYS_WAIT_H
#include <sys/wait.h>
#include <math.h>

#endif

#include "contrib/libev/ev.h"
#include "libstat/stat_api.h"
#include "libserver/protocol_internal.h"
#include "libutil/multipattern.h"

struct rspamd_worker *rspamd_current_worker = NULL;

/* Forward declaration */
static void rspamd_worker_heartbeat_start(struct rspamd_worker *,
										  struct ev_loop *);

static void rspamd_worker_ignore_signal(struct rspamd_worker_signal_handler *);
/**
 * Return worker's control structure by its type
 * @param type
 * @return worker's control structure or NULL
 */
worker_t *
rspamd_get_worker_by_type(struct rspamd_config *cfg, GQuark type)
{
	worker_t **pwrk;

	pwrk = cfg->compiled_workers;
	while (pwrk && *pwrk) {
		if (rspamd_check_worker(cfg, *pwrk)) {
			if (g_quark_from_string((*pwrk)->name) == type) {
				return *pwrk;
			}
		}

		pwrk++;
	}

	return NULL;
}

static void
rspamd_worker_check_finished(EV_P_ ev_timer *w, int revents)
{
	int *pnchecks = (int *) w->data;

	if (*pnchecks > SOFT_SHUTDOWN_TIME * 10) {
		msg_warn("terminating worker before finishing of terminate handlers");
		ev_break(EV_A_ EVBREAK_ONE);
	}
	else {
		int refcount = ev_active_cnt(EV_A);

		if (refcount == 1) {
			ev_break(EV_A_ EVBREAK_ONE);
		}
		else {
			ev_timer_again(EV_A_ w);
		}
	}
}

static gboolean
rspamd_worker_finalize(gpointer user_data)
{
	struct rspamd_task *task = user_data;

	if (!(task->flags & RSPAMD_TASK_FLAG_PROCESSING)) {
		msg_info_task("finishing actions has been processed, terminating");
		/* ev_break (task->event_loop, EVBREAK_ALL); */
		task->worker->state = rspamd_worker_wanna_die;
		rspamd_session_destroy(task->s);

		return TRUE;
	}

	return FALSE;
}

gboolean
rspamd_worker_call_finish_handlers(struct rspamd_worker *worker)
{
	struct rspamd_task *task;
	struct rspamd_config *cfg = worker->srv->cfg;
	struct rspamd_abstract_worker_ctx *ctx;
	struct rspamd_config_cfg_lua_script *sc;

	if (cfg->on_term_scripts) {
		ctx = (struct rspamd_abstract_worker_ctx *) worker->ctx;
		/* Create a fake task object for async events */
		task = rspamd_task_new(worker, cfg, NULL, NULL, ctx->event_loop, FALSE);
		task->resolver = ctx->resolver;
		task->flags |= RSPAMD_TASK_FLAG_PROCESSING;
		task->s = rspamd_task_create_session(task, task->task_pool,
											 rspamd_worker_finalize,
											 NULL,
											 (event_finalizer_t) rspamd_task_free);

		DL_FOREACH(cfg->on_term_scripts, sc)
		{
			lua_call_finish_script(sc, task);
		}

		task->flags &= ~RSPAMD_TASK_FLAG_PROCESSING;

		if (rspamd_session_pending(task->s)) {
			return TRUE;
		}
	}

	return FALSE;
}

static void
rspamd_worker_terminate_handlers(struct rspamd_worker *w)
{
	if (w->nconns == 0 &&
		(!(w->flags & (RSPAMD_WORKER_SCANNER | RSPAMD_WORKER_FUZZY)) || w->srv->cfg->on_term_scripts == NULL)) {
		/*
		 * We are here either:
		 * - No active connections are represented
		 * - No term scripts are registered
		 * - Worker is not a scanner, so it can die safely
		 */
		w->state = rspamd_worker_wanna_die;
	}
	else {
		if (w->nconns > 0) {
			/*
			 * Wait until all connections are terminated
			 */
			w->state = rspamd_worker_wait_connections;
		}
		else {
			/*
			 * Start finish scripts
			 */
			if (w->state != rspamd_worker_wait_final_scripts) {
				w->state = rspamd_worker_wait_final_scripts;

				if ((w->flags & (RSPAMD_WORKER_SCANNER | RSPAMD_WORKER_FUZZY)) &&
					rspamd_worker_call_finish_handlers(w)) {
					msg_info("performing async finishing actions");
					w->state = rspamd_worker_wait_final_scripts;
				}
				else {
					/*
					 * We are done now
					 */
					msg_info("no async finishing actions, terminating");
					w->state = rspamd_worker_wanna_die;
				}
			}
		}
	}
}

static void
rspamd_worker_on_delayed_shutdown(EV_P_ ev_timer *w, int revents)
{
	struct rspamd_worker *worker = (struct rspamd_worker *) w->data;

	worker->state = rspamd_worker_wanna_die;
	ev_timer_stop(EV_A_ w);
	ev_break(loop, EVBREAK_ALL);
}

static void
rspamd_worker_shutdown_check(EV_P_ ev_timer *w, int revents)
{
	struct rspamd_worker *worker = (struct rspamd_worker *) w->data;

	if (worker->state != rspamd_worker_wanna_die) {
		rspamd_worker_terminate_handlers(worker);

		if (worker->state == rspamd_worker_wanna_die) {
			/* We are done, kill event loop */
			ev_timer_stop(EV_A_ w);
			ev_break(EV_A_ EVBREAK_ALL);
		}
		else {
			/* Try again later */
			ev_timer_again(EV_A_ w);
		}
	}
	else {
		ev_timer_stop(EV_A_ w);
		ev_break(EV_A_ EVBREAK_ALL);
	}
}

static void
rspamd_worker_shutdown_check_nconns(EV_P_ ev_timer *w, int revents)
{
	struct rspamd_worker *worker = (struct rspamd_worker *) w->data;

	if (worker->state != rspamd_worker_wanna_die) {
		if (worker->state != rspamd_worker_wait_connections) {
			rspamd_worker_terminate_handlers(worker);
		}

		/* Check again, as rspamd_worker_terminate_handlers could change the worker's state */
		if (worker->state == rspamd_worker_wanna_die) {
			/* We are done, kill event loop */
			ev_timer_stop(EV_A_ w);
			ev_break(EV_A_ EVBREAK_ALL);
		}
		else {
			/* Try again later */

			if (worker->nconns > 0) {
				ev_timer_again(EV_A_ w);
			}
			else {
				/* No connections left, can close everything */
				ev_timer_stop(EV_A_ w);
				ev_break(EV_A_ EVBREAK_ALL);
			}
		}
	}
	else {
		ev_timer_stop(EV_A_ w);
		ev_break(EV_A_ EVBREAK_ALL);
	}
}

/*
 * Config reload is designed by sending sigusr2 to active workers and pending shutdown of them
 */
static gboolean
rspamd_worker_usr2_handler(struct rspamd_worker_signal_handler *sigh, void *arg)
{
	/* Do not accept new connections, preparing to end worker's process */
	if (sigh->worker->state == rspamd_worker_state_running) {
		static ev_timer shutdown_ev, shutdown_check_ev;
		ev_tstamp shutdown_ts;

		if (sigh->worker->flags & RSPAMD_WORKER_NO_TERMINATE_DELAY) {
			shutdown_ts = 0.0;
		}
		else {
			shutdown_ts = MAX(SOFT_SHUTDOWN_TIME,
							  sigh->worker->srv->cfg->task_timeout * 2.0);
		}

		rspamd_worker_ignore_signal(sigh);
		sigh->worker->state = rspamd_worker_state_terminating;

		rspamd_default_log_function(G_LOG_LEVEL_INFO,
									sigh->worker->srv->server_pool->tag.tagname,
									sigh->worker->srv->server_pool->tag.uid,
									G_STRFUNC,
									"worker's shutdown is pending in %.2f sec",
									shutdown_ts);

		/* Soft shutdown timer */
		shutdown_ev.data = sigh->worker;
		ev_timer_init(&shutdown_ev, rspamd_worker_on_delayed_shutdown,
					  shutdown_ts, 0.0);
		ev_timer_start(sigh->event_loop, &shutdown_ev);

		if (!(sigh->worker->flags & RSPAMD_WORKER_NO_TERMINATE_DELAY)) {
			/* This timer checks if we are ready to die and is called frequently */
			shutdown_check_ev.data = sigh->worker;
			ev_timer_init(&shutdown_check_ev, rspamd_worker_shutdown_check,
						  0.5, 0.5);
			ev_timer_start(sigh->event_loop, &shutdown_check_ev);
		}

		rspamd_worker_stop_accept(sigh->worker);
	}

	/* No more signals */
	return FALSE;
}

/*
 * Reopen log is designed by sending sigusr1 to active workers and pending shutdown of them
 */
static gboolean
rspamd_worker_usr1_handler(struct rspamd_worker_signal_handler *sigh, void *arg)
{
	struct rspamd_main *rspamd_main = sigh->worker->srv;

	rspamd_log_reopen(sigh->worker->srv->logger, rspamd_main->cfg, -1, -1);
	msg_info_main("logging reinitialised");

	/* Get more signals */
	return TRUE;
}

static gboolean
rspamd_worker_term_handler(struct rspamd_worker_signal_handler *sigh, void *arg)
{
	if (sigh->worker->state == rspamd_worker_state_running) {
		static ev_timer shutdown_ev, shutdown_check_ev;
		ev_tstamp shutdown_ts;

		if (sigh->worker->flags & RSPAMD_WORKER_NO_TERMINATE_DELAY) {
			shutdown_ts = 0.0;
		}
		else {
			shutdown_ts = MAX(SOFT_SHUTDOWN_TIME,
							  sigh->worker->srv->cfg->task_timeout * 2.0);
		}

		rspamd_worker_ignore_signal(sigh);
		sigh->worker->state = rspamd_worker_state_terminating;
		rspamd_default_log_function(G_LOG_LEVEL_INFO,
									sigh->worker->srv->server_pool->tag.tagname,
									sigh->worker->srv->server_pool->tag.uid,
									G_STRFUNC,
									"terminating in up to %.0f second after receiving signal %s",
									shutdown_ts,
									g_strsignal(sigh->signo));

		rspamd_worker_stop_accept(sigh->worker);
		rspamd_worker_terminate_handlers(sigh->worker);

		/* Check if we are ready to die */
		if (sigh->worker->state != rspamd_worker_wanna_die) {
			/* This timer is called when we have no choices but to die */
			shutdown_ev.data = sigh->worker;
			ev_timer_init(&shutdown_ev, rspamd_worker_on_delayed_shutdown,
						  shutdown_ts, 0.0);
			ev_timer_start(sigh->event_loop, &shutdown_ev);

			if (!(sigh->worker->flags & RSPAMD_WORKER_NO_TERMINATE_DELAY)) {
				/* This timer checks if we are ready to die and is called frequently */
				shutdown_check_ev.data = sigh->worker;
				ev_timer_init(&shutdown_check_ev, rspamd_worker_shutdown_check,
							  0.5, 0.5);
				ev_timer_start(sigh->event_loop, &shutdown_check_ev);
			}
			else {
				/* This timer checks if we have no active connections pending and terminates once all conns are done */
				shutdown_check_ev.data = sigh->worker;
				ev_timer_init(&shutdown_check_ev, rspamd_worker_shutdown_check_nconns,
							  0.5, 0.5);
				ev_timer_start(sigh->event_loop, &shutdown_check_ev);
			}
		}
		else {
			/* Flag to die has been already set */
			ev_break(sigh->event_loop, EVBREAK_ALL);
		}
	}

	/* Stop reacting on signals */
	return FALSE;
}

static void
rspamd_worker_signal_handle(EV_P_ ev_signal *w, int revents)
{
	struct rspamd_worker_signal_handler *sigh =
		(struct rspamd_worker_signal_handler *) w->data;
	struct rspamd_worker_signal_handler_elt *cb, *cbtmp;

	/* Call all signal handlers registered */
	DL_FOREACH_SAFE(sigh->cb, cb, cbtmp)
	{
		if (!cb->handler(sigh, cb->handler_data)) {
			DL_DELETE(sigh->cb, cb);
			g_free(cb);
		}
	}
}

static void
rspamd_worker_ignore_signal(struct rspamd_worker_signal_handler *sigh)
{
	sigset_t set;

	ev_signal_stop(sigh->event_loop, &sigh->ev_sig);
	sigemptyset(&set);
	sigaddset(&set, sigh->signo);
	sigprocmask(SIG_BLOCK, &set, NULL);
}

static void
rspamd_worker_default_signal(int signo)
{
	struct sigaction sig;

	sigemptyset(&sig.sa_mask);
	sigaddset(&sig.sa_mask, signo);
	sig.sa_handler = SIG_DFL;
	sig.sa_flags = 0;
	sigaction(signo, &sig, NULL);
}

static void
rspamd_sigh_free(void *p)
{
	struct rspamd_worker_signal_handler *sigh = p;
	struct rspamd_worker_signal_handler_elt *cb, *tmp;

	DL_FOREACH_SAFE(sigh->cb, cb, tmp)
	{
		DL_DELETE(sigh->cb, cb);
		g_free(cb);
	}

	ev_signal_stop(sigh->event_loop, &sigh->ev_sig);
	rspamd_worker_default_signal(sigh->signo);
	g_free(sigh);
}

void rspamd_worker_set_signal_handler(int signo, struct rspamd_worker *worker,
									  struct ev_loop *event_loop,
									  rspamd_worker_signal_cb_t handler,
									  void *handler_data)
{
	struct rspamd_worker_signal_handler *sigh;
	struct rspamd_worker_signal_handler_elt *cb;

	sigh = g_hash_table_lookup(worker->signal_events, GINT_TO_POINTER(signo));

	if (sigh == NULL) {
		sigh = g_malloc0(sizeof(*sigh));
		sigh->signo = signo;
		sigh->worker = worker;
		sigh->event_loop = event_loop;
		sigh->enabled = TRUE;

		sigh->ev_sig.data = sigh;
		ev_signal_init(&sigh->ev_sig, rspamd_worker_signal_handle, signo);
		ev_signal_start(event_loop, &sigh->ev_sig);

		g_hash_table_insert(worker->signal_events,
							GINT_TO_POINTER(signo),
							sigh);
	}

	cb = g_malloc0(sizeof(*cb));
	cb->handler = handler;
	cb->handler_data = handler_data;
	DL_APPEND(sigh->cb, cb);
}

void rspamd_worker_init_signals(struct rspamd_worker *worker,
								struct ev_loop *event_loop)
{
	/* A set of terminating signals */
	rspamd_worker_set_signal_handler(SIGTERM, worker, event_loop,
									 rspamd_worker_term_handler, NULL);
	rspamd_worker_set_signal_handler(SIGINT, worker, event_loop,
									 rspamd_worker_term_handler, NULL);
	rspamd_worker_set_signal_handler(SIGHUP, worker, event_loop,
									 rspamd_worker_term_handler, NULL);

	/* Special purpose signals */
	rspamd_worker_set_signal_handler(SIGUSR1, worker, event_loop,
									 rspamd_worker_usr1_handler, NULL);
	rspamd_worker_set_signal_handler(SIGUSR2, worker, event_loop,
									 rspamd_worker_usr2_handler, NULL);
}


struct ev_loop *
rspamd_prepare_worker(struct rspamd_worker *worker, const char *name,
					  rspamd_accept_handler hdl)
{
	struct ev_loop *event_loop;
	GList *cur;
	struct rspamd_worker_listen_socket *ls;
	struct rspamd_worker_accept_event *accept_ev;

	worker->signal_events = g_hash_table_new_full(g_direct_hash, g_direct_equal,
												  NULL, rspamd_sigh_free);

	event_loop = ev_loop_new(rspamd_config_ev_backend_get(worker->srv->cfg));

	worker->srv->event_loop = event_loop;
	rspamd_worker_crash_lua_register(worker->srv->cfg);

	rspamd_worker_init_signals(worker, event_loop);
	rspamd_control_worker_add_default_cmd_handlers(worker, event_loop);
	rspamd_worker_heartbeat_start(worker, event_loop);
	rspamd_redis_pool_config(worker->srv->cfg->redis_pool,
							 worker->srv->cfg, event_loop);

#ifdef WITH_HYPERSCAN
	/* Ensure HS cache Lua backend is configured in this worker if hs_helper uses it */
	rspamd_hs_cache_try_init_lua_backend(worker->srv->cfg, event_loop);

	/*
	 * Proactively try to load hyperscan on worker startup.
	 * This handles the race condition where a worker starts after hs_helper
	 * has already broadcast HYPERSCAN_LOADED - such workers would otherwise
	 * never receive the notification and run without hyperscan.
	 *
	 * This is best-effort: loads what's available and valid, falls back to
	 * PCRE for missing/stale patterns. Async notifications still handle updates.
	 */
	if (rspamd_hs_cache_has_lua_backend() && worker->srv->cfg->re_cache) {
		const char *cache_dir = worker->srv->cfg->hs_cache_dir ? worker->srv->cfg->hs_cache_dir : RSPAMD_DBDIR;

		if (!rspamd_hs_cache_backend_is_file()) {
			/*
			 * Remote backends (redis, http) can only be queried asynchronously,
			 * there are no local files to read here
			 */
			msg_debug("worker startup: loading hyperscan from '%s' cache backend",
					  rspamd_hs_cache_backend_name());
			rspamd_re_cache_load_hyperscan_scoped_async(worker->srv->cfg->re_cache,
														event_loop, cache_dir, true);
		}
		else {
			enum rspamd_hyperscan_status hs_status;

			hs_status = rspamd_re_cache_load_hyperscan_scoped(worker->srv->cfg->re_cache,
															  cache_dir, true);
			if (hs_status == RSPAMD_HYPERSCAN_LOADED_FULL) {
				msg_info("worker startup: hyperscan fully loaded from cache");
			}
			else if (hs_status == RSPAMD_HYPERSCAN_LOADED_PARTIAL) {
				msg_info("worker startup: hyperscan partially loaded, waiting for hs_helper");
			}
			else {
				msg_debug("worker startup: no hyperscan available yet, waiting for hs_helper");
			}
		}
	}
#endif

	/* Accept all sockets */
	if (hdl) {
		cur = worker->cf->listen_socks;

		while (cur) {
			ls = cur->data;

			if (ls->fd != -1) {
				accept_ev = g_malloc0(sizeof(*accept_ev));
				accept_ev->event_loop = event_loop;
				accept_ev->accept_ev.data = worker;
				ev_io_init(&accept_ev->accept_ev, hdl, ls->fd, EV_READ);
				ev_io_start(event_loop, &accept_ev->accept_ev);

				DL_APPEND(worker->accept_events, accept_ev);
			}

			cur = g_list_next(cur);
		}
	}

	return event_loop;
}

void rspamd_worker_stop_accept(struct rspamd_worker *worker)
{
	struct rspamd_worker_accept_event *cur, *tmp;

	/* Remove all events */
	DL_FOREACH_SAFE(worker->accept_events, cur, tmp)
	{

		if (ev_can_stop(&cur->accept_ev)) {
			ev_io_stop(cur->event_loop, &cur->accept_ev);
		}


		if (ev_can_stop(&cur->throttling_ev)) {
			ev_timer_stop(cur->event_loop, &cur->throttling_ev);
		}

		g_free(cur);
	}

	/* XXX: we need to do it much later */
#if 0
	g_hash_table_iter_init (&it, worker->signal_events);

	while (g_hash_table_iter_next (&it, &k, &v)) {
		sigh = (struct rspamd_worker_signal_handler *)v;
		g_hash_table_iter_steal (&it);

		if (sigh->enabled) {
			event_del (&sigh->ev);
		}

		g_free (sigh);
	}

	g_hash_table_unref (worker->signal_events);
#endif

	/* Clean up srv_pipe context to prevent memory leaks */
	rspamd_srv_pipe_cleanup();
}

static rspamd_fstring_t *
rspamd_controller_maybe_compress(struct rspamd_http_connection_entry *entry,
								 rspamd_fstring_t *buf, struct rspamd_http_message *msg)
{
	/* Prefer zstd over gzip if client supports it */
	if (entry->compression_flags & RSPAMD_HTTP_COMPRESS_ZSTD) {
		gsize compressed_size = ZSTD_compressBound(buf->len);
		rspamd_fstring_t *compressed = rspamd_fstring_sized_new(compressed_size);

		compressed->len = ZSTD_compress(compressed->str, compressed->allocated,
										buf->str, buf->len, 1);

		if (!ZSTD_isError(compressed->len) && compressed->len < buf->len) {
			rspamd_fstring_free(buf);
			rspamd_http_message_add_header(msg, CONTENT_ENCODING_HEADER, "zstd");
			return compressed;
		}

		rspamd_fstring_free(compressed);
	}
	else if (entry->support_gzip) {
		if (rspamd_fstring_gzip(&buf)) {
			rspamd_http_message_add_header(msg, CONTENT_ENCODING_HEADER, "gzip");
		}
	}

	return buf;
}

rspamd_fstring_t *
rspamd_http_error_to_json(const char *text, gsize len)
{
	return rspamd_http_error_hint_to_json(text, len, NULL);
}

rspamd_fstring_t *
rspamd_http_error_hint_to_json(const char *text, gsize len, const char *hint)
{
	rspamd_fstring_t *reply;
	ucl_object_t *obj;
	char *valid;

	if (text == NULL) {
		text = "";
		len = 0;
	}

	/* Libucl passes everything above ASCII as is, but JSON must be valid UTF-8 */
	valid = rspamd_str_make_utf_valid((const unsigned char *) text, len, &len, NULL);
	obj = ucl_object_typed_new(UCL_OBJECT);
	ucl_object_insert_key(obj, ucl_object_fromlstring(valid, len), "error", 0, false);
	g_free(valid);

	if (hint != NULL) {
		valid = rspamd_str_make_utf_valid((const unsigned char *) hint, strlen(hint), &len, NULL);
		ucl_object_insert_key(obj, ucl_object_fromlstring(valid, len), "hint", 0, false);
		g_free(valid);
	}

	reply = rspamd_fstring_sized_new(len + 16);
	rspamd_ucl_emit_fstring(obj, UCL_EMIT_JSON_COMPACT, &reply);
	ucl_object_unref(obj);

	return reply;
}

/* Takes the ownership of the status */
static void
rspamd_controller_write_error(struct rspamd_http_connection_entry *entry,
							  int code, rspamd_fstring_t *status,
							  const char *hint, const char *allowed_method)
{
	static const gsize max_reason_len = 1024;
	struct rspamd_http_message *msg;
	rspamd_fstring_t *reply;

	if (code < 200 || code > 599) {
		/* Not an HTTP code: it comes from a GError or from Lua as is */
		code = 500;
	}

	msg = rspamd_http_new_message(HTTP_RESPONSE);
	msg->status = status;
	msg->date = time(NULL);
	msg->code = code;

	if (allowed_method != NULL) {
		rspamd_http_message_add_header(msg, "Allow", allowed_method);
	}

	reply = rspamd_http_error_hint_to_json(status->str, status->len, hint);
	/*
	 * The body has the full text. Clients limit the size of the head, and an
	 * error can have a Message-ID of any length in it
	 */
	status->len = MIN(status->len, max_reason_len);
	rspamd_http_message_set_body_from_fstring_steal(msg,
													rspamd_controller_maybe_compress(entry, reply, msg));
	rspamd_http_connection_reset(entry->conn);
	rspamd_http_router_insert_headers(entry, msg);
	rspamd_http_connection_write_message(entry->conn,
										 msg,
										 NULL,
										 "application/json",
										 entry,
										 entry->rt->timeout);
	entry->is_reply = TRUE;
}

void rspamd_controller_send_error(struct rspamd_http_connection_entry *entry,
								  int code, const char *error_msg, ...)
{
	va_list args;
	rspamd_fstring_t *status;

	va_start(args, error_msg);
	status = rspamd_fstring_new();
	rspamd_vprintf_fstring(&status, error_msg, args);
	va_end(args);

	rspamd_controller_write_error(entry, code, status, NULL, NULL);
}

void rspamd_controller_send_error_hint(struct rspamd_http_connection_entry *entry,
									   int code, const char *error_msg,
									   const char *hint)
{
	rspamd_controller_write_error(entry, code,
								  rspamd_fstring_new_init(error_msg, strlen(error_msg)),
								  hint, NULL);
}

void rspamd_controller_send_post_required(struct rspamd_http_connection_entry *entry,
										  const char *error_msg)
{
	rspamd_controller_write_error(entry, 405,
								  rspamd_fstring_new_init(error_msg, strlen(error_msg)),
								  NULL, "POST");
}

void rspamd_controller_send_openmetrics(struct rspamd_http_connection_entry *entry,
										rspamd_fstring_t *str)
{
	struct rspamd_http_message *msg;

	msg = rspamd_http_new_message(HTTP_RESPONSE);
	msg->date = time(NULL);
	msg->code = 200;
	msg->status = rspamd_fstring_new_init("OK", 2);

	rspamd_http_message_set_body_from_fstring_steal(msg,
													rspamd_controller_maybe_compress(entry, str, msg));
	rspamd_http_connection_reset(entry->conn);
	rspamd_http_router_insert_headers(entry, msg);
	rspamd_http_connection_write_message(entry->conn,
										 msg,
										 NULL,
										 "application/openmetrics-text; version=1.0.0; charset=utf-8",
										 entry,
										 entry->rt->timeout);
	entry->is_reply = TRUE;
}

void rspamd_controller_send_string(struct rspamd_http_connection_entry *entry,
								   const char *str)
{
	struct rspamd_http_message *msg;
	rspamd_fstring_t *reply;

	msg = rspamd_http_new_message(HTTP_RESPONSE);
	msg->date = time(NULL);
	msg->code = 200;
	msg->status = rspamd_fstring_new_init("OK", 2);

	if (str) {
		reply = rspamd_fstring_new_init(str, strlen(str));
	}
	else {
		reply = rspamd_fstring_new_init("null", 4);
	}

	rspamd_http_message_set_body_from_fstring_steal(msg,
													rspamd_controller_maybe_compress(entry, reply, msg));
	rspamd_http_connection_reset(entry->conn);
	rspamd_http_router_insert_headers(entry, msg);
	rspamd_http_connection_write_message(entry->conn,
										 msg,
										 NULL,
										 "application/json",
										 entry,
										 entry->rt->timeout);
	entry->is_reply = TRUE;
}

void rspamd_controller_send_ucl(struct rspamd_http_connection_entry *entry,
								ucl_object_t *obj)
{
	struct rspamd_http_message *msg;
	rspamd_fstring_t *reply;

	msg = rspamd_http_new_message(HTTP_RESPONSE);
	msg->date = time(NULL);
	msg->code = 200;
	msg->status = rspamd_fstring_new_init("OK", 2);
	reply = rspamd_fstring_sized_new(BUFSIZ);
	rspamd_ucl_emit_fstring(obj, UCL_EMIT_JSON_COMPACT, &reply);
	rspamd_http_message_set_body_from_fstring_steal(msg,
													rspamd_controller_maybe_compress(entry, reply, msg));
	rspamd_http_connection_reset(entry->conn);
	rspamd_http_router_insert_headers(entry, msg);
	rspamd_http_connection_write_message(entry->conn,
										 msg,
										 NULL,
										 "application/json",
										 entry,
										 entry->rt->timeout);
	entry->is_reply = TRUE;
}

void rspamd_controller_send_openmetrics_negotiated(
	struct rspamd_http_connection_entry *entry,
	struct rspamd_http_message *req_msg,
	rspamd_fstring_t *str)
{
	struct rspamd_http_message *msg;
	struct rspamd_content_negotiation_result neg_result;

	/* Desired content types for metrics: OpenMetrics preferred, text/plain fallback */
	static const enum rspamd_http_content_type metrics_types[] = {
		RSPAMD_HTTP_CTYPE_OPENMETRICS,
		RSPAMD_HTTP_CTYPE_TEXT_PLAIN,
		RSPAMD_HTTP_CTYPE_UNKNOWN,
	};

	/* Negotiate content type */
	rspamd_http_negotiate_content(req_msg, metrics_types,
								  RSPAMD_HTTP_CTYPE_TEXT_PLAIN, &neg_result);

	msg = rspamd_http_new_message(HTTP_RESPONSE);
	msg->date = time(NULL);
	msg->code = 200;
	msg->status = rspamd_fstring_new_init("OK", 2);

	rspamd_http_message_set_body_from_fstring_steal(msg,
													rspamd_controller_maybe_compress(entry, str, msg));
	rspamd_http_connection_reset(entry->conn);
	rspamd_http_router_insert_headers(entry, msg);
	rspamd_http_connection_write_message(entry->conn,
										 msg,
										 NULL,
										 neg_result.content_type_str,
										 entry,
										 entry->rt->timeout);
	entry->is_reply = TRUE;
}

void rspamd_controller_send_ucl_negotiated(
	struct rspamd_http_connection_entry *entry,
	struct rspamd_http_message *req_msg,
	ucl_object_t *obj)
{
	struct rspamd_http_message *msg;
	struct rspamd_content_negotiation_result neg_result;
	rspamd_fstring_t *reply;

	/* Desired content types for UCL: JSON preferred, msgpack if requested */
	static const enum rspamd_http_content_type ucl_types[] = {
		RSPAMD_HTTP_CTYPE_JSON,
		RSPAMD_HTTP_CTYPE_MSGPACK,
		RSPAMD_HTTP_CTYPE_UNKNOWN,
	};

	/* Negotiate content type */
	rspamd_http_negotiate_content(req_msg, ucl_types,
								  RSPAMD_HTTP_CTYPE_JSON, &neg_result);

	msg = rspamd_http_new_message(HTTP_RESPONSE);
	msg->date = time(NULL);
	msg->code = 200;
	msg->status = rspamd_fstring_new_init("OK", 2);
	reply = rspamd_fstring_sized_new(BUFSIZ);

	/* Use negotiated UCL emit type */
	if (neg_result.ucl_emit_type >= 0) {
		rspamd_ucl_emit_fstring(obj, neg_result.ucl_emit_type, &reply);
	}
	else {
		rspamd_ucl_emit_fstring(obj, UCL_EMIT_JSON_COMPACT, &reply);
	}

	rspamd_http_message_set_body_from_fstring_steal(msg,
													rspamd_controller_maybe_compress(entry, reply, msg));
	rspamd_http_connection_reset(entry->conn);
	rspamd_http_router_insert_headers(entry, msg);
	rspamd_http_connection_write_message(entry->conn,
										 msg,
										 NULL,
										 neg_result.content_type_str,
										 entry,
										 entry->rt->timeout);
	entry->is_reply = TRUE;
}

static void
rspamd_worker_drop_priv(struct rspamd_main *rspamd_main)
{
	if (rspamd_main->is_privileged) {
		if (setgid(rspamd_main->workers_gid) == -1) {
			msg_err_main("cannot setgid to %d (%s), aborting",
						 (int) rspamd_main->workers_gid,
						 strerror(errno));
			exit(-errno);
		}

		if (rspamd_main->cfg->rspamd_user &&
			initgroups(rspamd_main->cfg->rspamd_user,
					   rspamd_main->workers_gid) == -1) {
			msg_err_main("initgroups failed (%s), aborting", strerror(errno));
			exit(-errno);
		}

		if (setuid(rspamd_main->workers_uid) == -1) {
			msg_err_main("cannot setuid to %d (%s), aborting",
						 (int) rspamd_main->workers_uid,
						 strerror(errno));
			exit(-errno);
		}
	}
}

static void
rspamd_worker_set_limits(struct rspamd_main *rspamd_main,
						 struct rspamd_worker_conf *cf)
{
	struct rlimit rlmt;

	if (cf->rlimit_nofile != 0) {
		rlmt.rlim_cur = (rlim_t) cf->rlimit_nofile;
		rlmt.rlim_max = (rlim_t) cf->rlimit_nofile;

		if (setrlimit(RLIMIT_NOFILE, &rlmt) == -1) {
			msg_warn_main("cannot set files rlimit: %L, %s",
						  cf->rlimit_nofile,
						  strerror(errno));
		}

		memset(&rlmt, 0, sizeof(rlmt));

		if (getrlimit(RLIMIT_NOFILE, &rlmt) == -1) {
			msg_warn_main("cannot get max files rlimit: %HL, %s",
						  cf->rlimit_maxcore,
						  strerror(errno));
		}
		else {
			msg_info_main("set max file descriptors limit: %HL cur and %HL max",
						  (uint64_t) rlmt.rlim_cur,
						  (uint64_t) rlmt.rlim_max);
		}
	}
	else {
		/* Just report */
		if (getrlimit(RLIMIT_NOFILE, &rlmt) == -1) {
			msg_warn_main("cannot get max files rlimit: %HL, %s",
						  cf->rlimit_maxcore,
						  strerror(errno));
		}
		else {
			msg_info_main("use system max file descriptors limit: %HL cur and %HL max",
						  (uint64_t) rlmt.rlim_cur,
						  (uint64_t) rlmt.rlim_max);
		}
	}

	if (rspamd_main->cores_throttling) {
		msg_info_main("disable core files for the new worker as limits are reached");
		rlmt.rlim_cur = 0;
		rlmt.rlim_max = 0;

		if (setrlimit(RLIMIT_CORE, &rlmt) == -1) {
			msg_warn_main("cannot disable core dumps: error when setting limits: %s",
						  strerror(errno));
		}
	}
	else {
		if (cf->rlimit_maxcore != 0) {
			rlmt.rlim_cur = (rlim_t) cf->rlimit_maxcore;
			rlmt.rlim_max = (rlim_t) cf->rlimit_maxcore;

			if (setrlimit(RLIMIT_CORE, &rlmt) == -1) {
				msg_warn_main("cannot set max core size limit: %HL, %s",
							  cf->rlimit_maxcore,
							  strerror(errno));
			}

			/* Ensure that we did it */
			memset(&rlmt, 0, sizeof(rlmt));

			if (getrlimit(RLIMIT_CORE, &rlmt) == -1) {
				msg_warn_main("cannot get max core size rlimit: %HL, %s",
							  cf->rlimit_maxcore,
							  strerror(errno));
			}
			else {
				if (rlmt.rlim_cur != cf->rlimit_maxcore ||
					rlmt.rlim_max != cf->rlimit_maxcore) {
					msg_warn_main("setting of core file limits was unsuccessful: "
								  "%HL was wanted, "
								  "but we have %HL cur and %HL max",
								  cf->rlimit_maxcore,
								  (uint64_t) rlmt.rlim_cur,
								  (uint64_t) rlmt.rlim_max);
				}
				else {
					msg_info_main("set max core size limit: %HL cur and %HL max",
								  (uint64_t) rlmt.rlim_cur,
								  (uint64_t) rlmt.rlim_max);
				}
			}
		}
		else {
			/* Just report */
			if (getrlimit(RLIMIT_CORE, &rlmt) == -1) {
				msg_warn_main("cannot get max core size limit: %HL, %s",
							  cf->rlimit_maxcore,
							  strerror(errno));
			}
			else {
				msg_info_main("use system max core size limit: %HL cur and %HL max",
							  (uint64_t) rlmt.rlim_cur,
							  (uint64_t) rlmt.rlim_max);
			}
		}
	}
}

static void
rspamd_worker_on_term(EV_P_ ev_child *w, int revents)
{
	struct rspamd_worker *wrk = (struct rspamd_worker *) w->data;

	if (wrk->ppid == getpid()) {
		if (wrk->term_handler) {
			wrk->term_handler(EV_A_ w, wrk->srv, wrk);
		}
		else {
			rspamd_check_termination_clause(wrk->srv, wrk, w->rstatus);
		}
	}
	else {
		/* Ignore SIGCHLD for not our children... */
	}
}

static void
rspamd_worker_heartbeat_cb(EV_P_ ev_timer *w, int revents)
{
	struct rspamd_worker *wrk = (struct rspamd_worker *) w->data;
	struct rspamd_srv_command cmd;

	memset(&cmd, 0, sizeof(cmd));
	cmd.type = RSPAMD_SRV_HEARTBEAT;
	rspamd_srv_send_command(wrk, EV_A, &cmd, -1, NULL, NULL);
}

static void
rspamd_worker_heartbeat_start(struct rspamd_worker *wrk, struct ev_loop *event_loop)
{
	wrk->hb.heartbeat_ev.data = (void *) wrk;
	ev_timer_init(&wrk->hb.heartbeat_ev, rspamd_worker_heartbeat_cb,
				  0.0, wrk->srv->cfg->heartbeat_interval);
	ev_timer_start(event_loop, &wrk->hb.heartbeat_ev);
}

/*
 * Strikes of messages that got workers killed live in the shared state next
 * to the blacklist (main writes them, a worker may remove the record of a
 * message whose scan completed)
 */
void rspamd_main_hang_reset(struct rspamd_main *rspamd_main)
{
	unsigned int nbl = rspamd_hang_blacklist_flush(rspamd_hang_blacklist_shared);
	unsigned int nstrikes = rspamd_hang_strikes_flush(rspamd_hang_blacklist_shared);

	msg_info_main("hang blacklist reset on config reload: dropped %ud blacklisted "
				  "messages and %ud strike records%s",
				  nbl, nstrikes,
				  rspamd_main->cfg->hang_blacklist_strikes <= 0 ? " (disabled by the config)" : "");
}

/*
 * Other workers that lost their heartbeats and are not busy: if they are
 * stalled in some other state, the stall is probably not caused by a message
 */
static bool
rspamd_main_hang_stall_is_environmental(struct rspamd_main *rspamd_main,
										const struct rspamd_worker *self, uint64_t fingerprint)
{
	struct rspamd_hang_peer peers[64];
	size_t npeers = 0;
	GHashTableIter it;
	gpointer k, v;

	g_hash_table_iter_init(&it, rspamd_main->workers);

	while (g_hash_table_iter_next(&it, &k, &v) && npeers < G_N_ELEMENTS(peers)) {
		struct rspamd_worker *peer = (struct rspamd_worker *) v;
		struct rspamd_worker_activity_copy snap;

		if (peer == self || peer->hb.nbeats >= 0 || peer->hb.is_busy || peer->activity == NULL) {
			continue;
		}

		peers[npeers].consistent = rspamd_worker_activity_read(peer->activity, &snap);
		peers[npeers].phase = snap.phase;
		peers[npeers].fingerprint = snap.fingerprint;
		npeers++;
	}

	return rspamd_hang_stall_is_environmental(fingerprint, peers, npeers);
}

static void
rspamd_main_hang_strike(struct rspamd_main *rspamd_main, const struct rspamd_worker *wrk,
						const struct rspamd_worker_activity_copy *snap,
						bool consistent, const char *act_desc)
{
	struct rspamd_config *cfg = rspamd_main->cfg;
	unsigned int strikes = 0;
	double now = ev_time();
	uint64_t probe_interval = rspamd_hang_probe_interval(cfg->hang_blacklist_probe_interval);
	char fp_hex[RSPAMD_MESSAGE_FINGERPRINT_HEX_LEN];

	if (cfg->hang_blacklist_strikes <= 0 || !consistent || snap->fingerprint == 0 ||
		!rspamd_worker_phase_is_task_bound(snap->phase)) {
		return;
	}

	rspamd_message_fingerprint_hex(snap->fingerprint, fp_hex);

	if (rspamd_hang_blacklist_shared == NULL) {
		/* Strikes live in the shared state as well: nothing can be counted */
		msg_warn_main("no strike for message fingerprint %s of worker %P: "
					  "the shared hang blacklist state is not available (%s)",
					  fp_hex, wrk->pid, act_desc);
		return;
	}

	if (rspamd_main_hang_stall_is_environmental(rspamd_main, wrk, snap->fingerprint)) {
		msg_info_main("no strike for message fingerprint %s of worker %P: other workers "
					  "lost heartbeats in a different state, the stall looks environmental (%s)",
					  fp_hex, wrk->pid, act_desc);
		return;
	}

	/*
	 * One line per event for operators and tools: a fixed prefix, then
	 * key=value pairs separated by "; ". They are errors on purpose: only the
	 * error level reaches the error ring buffer served by the controller.
	 */
	char where[RSPAMD_HANG_WHERE_LEN];
	char task_tag[sizeof(snap->tag) + 1];

	rspamd_worker_activity_where(snap, where, sizeof(where));

	/* The tag is untrusted and not NUL terminated */
	memset(task_tag, 0, sizeof(task_tag));

	for (size_t i = 0; i < sizeof(snap->tag) && snap->tag[i] != '\0'; i++) {
		unsigned char c = (unsigned char) snap->tag[i];

		task_tag[i] = (c > 0x20 && c < 0x7f && c != '"' && c != ';') ? (char) c : '?';
	}

	if (task_tag[0] == '\0') {
		task_tag[0] = '-';
	}

	{
		uint64_t next_probe = 0;
		unsigned int probes = 0;

		/*
		 * A message that is already blacklisted hung again (a probe, a scan
		 * that was in flight, or a bypass): no new strike series, just keep it
		 * blacklisted for another ttl. The probe schedule stays, so the
		 * backoff keeps growing.
		 */
		if (rspamd_hang_blacklist_refresh_where(rspamd_hang_blacklist_shared, snap->fingerprint,
												(uint64_t) (now + cfg->hang_blacklist_ttl), (uint64_t) now,
												&next_probe, &probes, where)) {
			if (next_probe == RSPAMD_HANG_NO_PROBE || probe_interval == 0) {
				msg_err_main("hang event: kind=hung_again; fingerprint=%s; pid=%P; task=%s; "
							 "where=\"%s\"; probes=%ud; probing=off",
							 fp_hex, wrk->pid, task_tag, where, probes);
			}
			else {
				msg_err_main("hang event: kind=hung_again; fingerprint=%s; pid=%P; task=%s; "
							 "where=\"%s\"; probes=%ud; next_probe_in=%L",
							 fp_hex, wrk->pid, task_tag, where, probes,
							 next_probe > (uint64_t) now ? (int64_t) (next_probe - (uint64_t) now) : (int64_t) 0);
			}

			return;
		}
	}

	if (rspamd_hang_strikes_record_where(rspamd_hang_blacklist_shared, snap->fingerprint, now,
										 cfg->hang_blacklist_strikes, cfg->hang_blacklist_window,
										 &strikes, where)) {
		rspamd_hang_blacklist_add_where(rspamd_hang_blacklist_shared, snap->fingerprint,
										(uint64_t) (now + cfg->hang_blacklist_ttl), (uint64_t) now,
										probe_interval > 0 ? (uint64_t) now + probe_interval : RSPAMD_HANG_NO_PROBE,
										where);
		msg_err_main("hang event: kind=blacklisted; fingerprint=%s; strikes=%ud/%d; pid=%P; "
					 "task=%s; where=\"%s\"; ttl=%.0f",
					 fp_hex, strikes, cfg->hang_blacklist_strikes, wrk->pid, task_tag, where,
					 cfg->hang_blacklist_ttl);
	}
	else {
		msg_err_main("hang event: kind=strike; fingerprint=%s; strikes=%ud/%d; pid=%P; "
					 "task=%s; where=\"%s\"",
					 fp_hex, strikes, cfg->hang_blacklist_strikes, wrk->pid, task_tag, where);
	}
}

static void
rspamd_main_heartbeat_cb(EV_P_ ev_timer *w, int revents)
{
	struct rspamd_worker *wrk = (struct rspamd_worker *) w->data;
	double time_from_last = ev_time();
	struct rspamd_main *rspamd_main;
	static struct rspamd_control_command cmd;
	struct tm tm;
	char timebuf[64];
	char usec_buf[16];
	char act_buf[160];
	struct rspamd_worker_activity_copy act_snap;
	bool act_consistent = false;
	int r;

	time_from_last -= wrk->hb.last_event;
	rspamd_main = wrk->srv;

	if (wrk->hb.is_busy || rspamd_main->wanna_die) {
		return;
	}

	/* Expired blacklist entries and old strikes go away, so the empty state hint of workers recovers */
	rspamd_hang_state_sweep(rspamd_hang_blacklist_shared, (uint64_t) ev_time(),
							rspamd_main->cfg->hang_blacklist_window);

	if (wrk->hb.last_event > 0 &&
		time_from_last > 0 &&
		time_from_last >= rspamd_main->cfg->heartbeat_interval * 2) {

		rspamd_localtime(wrk->hb.last_event, &tm);
		r = strftime(timebuf, sizeof(timebuf), "%F %H:%M:%S", &tm);
		rspamd_snprintf(usec_buf, sizeof(usec_buf), "%.5f",
						wrk->hb.last_event - (double) (time_t) wrk->hb.last_event);
		rspamd_snprintf(timebuf + r, sizeof(timebuf) - r,
						"%s", usec_buf + 1);

		/* What the worker is doing now, at check time (untrusted bytes) */
		if (wrk->activity != NULL) {
			act_consistent = rspamd_worker_activity_read_describe(wrk->activity, act_buf,
																  sizeof(act_buf), &act_snap);
		}
		else {
			rspamd_strlcpy(act_buf, "unknown (no activity slot)", sizeof(act_buf));
		}

		if (wrk->hb.nbeats > 0) {
			/* First time lost event */
			cmd.type = RSPAMD_CONTROL_CHILD_CHANGE;
			cmd.cmd.child_change.what = rspamd_child_offline;
			cmd.cmd.child_change.pid = wrk->pid;
			rspamd_control_broadcast_srv_cmd(rspamd_main, &cmd, wrk->pid);
			msg_warn_main("lost heartbeat from worker type %s with pid %P, "
						  "last beat on: %s (%L beats received previously); "
						  "worker is in: %s",
						  g_quark_to_string(wrk->type), wrk->pid,
						  timebuf,
						  wrk->hb.nbeats,
						  act_buf);
			wrk->hb.nbeats = -1;
			/* TODO: send notify about worker problem */
		}
		else {
			wrk->hb.nbeats--;
			msg_warn_main("lost %L heartbeat from worker type %s with pid %P, "
						  "last beat on: %s; worker is in: %s",
						  -(wrk->hb.nbeats),
						  g_quark_to_string(wrk->type),
						  wrk->pid,
						  timebuf,
						  act_buf);

			if (rspamd_main->cfg->heartbeats_loss_max > 0 &&
				-(wrk->hb.nbeats) >= rspamd_main->cfg->heartbeats_loss_max) {

				if (!wrk->hb.received_heartbeat &&
					(wrk->activity == NULL || act_snap.phase == RSPAMD_WORKER_PHASE_IDLE)) {
					/*
					 * A worker that has never beaten and is idle per its slot
					 * is probably still starting: keep logging, but do not
					 * signal it, and hold the count at the threshold so that
					 * the escalation starts from SIGTERM once it is stuck
					 */
					wrk->hb.nbeats = -(rspamd_main->cfg->heartbeats_loss_max - 1);
				}
				else if (-(wrk->hb.nbeats) > rspamd_main->cfg->heartbeats_loss_max + 1) {
					/*
					 * SIGTERM has not helped: the event loop is not alive.
					 * SIGABRT first: the crash handler prints a backtrace and
					 * the activity slot, then re-raises for a core. If the
					 * worker is still here on the next tick, SIGKILL it.
					 */
					if (-(wrk->hb.nbeats) > rspamd_main->cfg->heartbeats_loss_max + 2) {
						msg_err_main("force kill worker type %s with pid %P, "
									 "last beat on: %s; %L heartbeat lost; "
									 "worker is in: %s",
									 g_quark_to_string(wrk->type),
									 wrk->pid,
									 timebuf,
									 -(wrk->hb.nbeats),
									 act_buf);
						wrk->hb.term_requested = TRUE;
						kill(wrk->pid, SIGKILL);
					}
					else {
						msg_err_main("abort worker type %s with pid %P to get a backtrace, "
									 "last beat on: %s; %L heartbeat lost; "
									 "worker is in: %s",
									 g_quark_to_string(wrk->type),
									 wrk->pid,
									 timebuf,
									 -(wrk->hb.nbeats),
									 act_buf);
						if (!wrk->hb.abort_strike_done) {
							/* Once per killed worker: not on the earlier ticks nor on the SIGKILL one */
							wrk->hb.abort_strike_done = TRUE;
							rspamd_main_hang_strike(rspamd_main, wrk, &act_snap, act_consistent, act_buf);
						}

						rspamd_worker_activity_request_abort(wrk->activity);
						wrk->hb.term_requested = TRUE;
						kill(wrk->pid, SIGABRT);
					}
				}
				else {
					msg_err_main("terminate worker type %s with pid %P, "
								 "last beat on: %s; %L heartbeat lost; "
								 "worker is in: %s",
								 g_quark_to_string(wrk->type),
								 wrk->pid,
								 timebuf,
								 -(wrk->hb.nbeats),
								 act_buf);
					wrk->hb.term_requested = TRUE;
					kill(wrk->pid, SIGTERM);
				}
			}
		}
	}
	else if (wrk->hb.nbeats < 0) {
		rspamd_localtime(wrk->hb.last_event, &tm);
		r = strftime(timebuf, sizeof(timebuf), "%F %H:%M:%S", &tm);
		rspamd_snprintf(usec_buf, sizeof(usec_buf), "%.5f",
						wrk->hb.last_event - (double) (time_t) wrk->hb.last_event);
		rspamd_snprintf(timebuf + r, sizeof(timebuf) - r,
						"%s", usec_buf + 1);

		cmd.type = RSPAMD_CONTROL_CHILD_CHANGE;
		cmd.cmd.child_change.what = rspamd_child_online;
		cmd.cmd.child_change.pid = wrk->pid;
		rspamd_control_broadcast_srv_cmd(rspamd_main, &cmd, wrk->pid);
		msg_info_main("received heartbeat from worker type %s with pid %P, "
					  "last beat on: %s (%L beats lost previously)",
					  g_quark_to_string(wrk->type), wrk->pid,
					  timebuf,
					  -(wrk->hb.nbeats));
		wrk->hb.nbeats = 1;
		/* TODO: send notify about worker restoration */
	}
}

static void
rspamd_main_heartbeat_start(struct rspamd_worker *wrk, struct ev_loop *event_loop)
{
	wrk->hb.heartbeat_ev.data = (void *) wrk;
	/*
	 * Count a worker that never beats from its start: the callback ignores
	 * workers with last_event == 0, so one that hangs before its first
	 * heartbeat (e.g. on a message accepted right after a respawn) would
	 * otherwise never be detected
	 */
	wrk->hb.last_event = ev_time();
	ev_timer_init(&wrk->hb.heartbeat_ev, rspamd_main_heartbeat_cb,
				  0.0, wrk->srv->cfg->heartbeat_interval * 2);
	ev_timer_start(event_loop, &wrk->hb.heartbeat_ev);
}

static bool
rspamd_maybe_reuseport_socket(struct rspamd_worker_listen_socket *ls)
{
	if (ls->is_systemd) {
		/* No need to reuseport */
		return true;
	}

	if (ls->fd != -1 && rspamd_inet_address_get_af(ls->addr) == AF_UNIX) {
		/* Just try listen */

		if (listen(ls->fd, -1) == -1) {
			return false;
		}

		return true;
	}

#if defined(SO_REUSEPORT) && defined(SO_REUSEADDR) && defined(LINUX)
	int nfd = -1;

	if (ls->type == RSPAMD_WORKER_SOCKET_UDP) {
		nfd = rspamd_inet_address_listen(ls->addr,
										 (ls->type == RSPAMD_WORKER_SOCKET_UDP ? SOCK_DGRAM : SOCK_STREAM),
										 RSPAMD_INET_ADDRESS_LISTEN_ASYNC | RSPAMD_INET_ADDRESS_LISTEN_REUSEPORT,
										 -1);

		if (nfd == -1) {
			msg_warn("cannot create reuseport listen socket for %d: %s",
					 ls->fd, strerror(errno));
			nfd = ls->fd;
		}
		else {
			if (ls->fd != -1) {
				close(ls->fd);
			}
			ls->fd = nfd;
			nfd = -1;
		}
	}
	else {
		/*
		 * Reuseport is broken with the current architecture, so it is easier not
		 * to use it at all
		 */
		nfd = ls->fd;
	}
#endif

#if 0
	/* This needed merely if we have reuseport for tcp, but for now it is disabled */
	/* This means that we have an fd with no listening enabled */
	if (nfd != -1) {
		if (ls->type == RSPAMD_WORKER_SOCKET_TCP) {
			if (listen (nfd, -1) == -1) {
				return false;
			}
		}
	}
#endif

	return true;
}

/**
 * Handles worker after fork returned zero
 * @param wrk
 * @param rspamd_main
 * @param cf
 * @param listen_sockets
 */
static void __attribute__((noreturn))
rspamd_handle_child_fork(struct rspamd_worker *wrk,
						 struct rspamd_main *rspamd_main,
						 struct rspamd_worker_conf *cf,
						 GHashTable *listen_sockets)
{
	int rc;
	struct rlimit rlim;

	/* Update pid for logging */
	rspamd_log_on_fork(cf->type, rspamd_main->cfg, rspamd_main->logger);
	wrk->pid = getpid();

	/* Init PRNG after fork */
	rc = ottery_init(rspamd_main->cfg->libs_ctx->ottery_cfg);
	if (rc != OTTERY_ERR_NONE) {
		msg_err_main("cannot initialize PRNG: %d", rc);
		abort();
	}

	rspamd_random_seed_fast();
	/* The worker goes on with the Lua state of the main process config */
	if (rspamd_main->cfg->lua_state) {
		rspamd_lua_seed_random(RSPAMD_LUA_CFG_STATE(rspamd_main->cfg));
	}
#ifdef HAVE_EVUTIL_RNG_INIT
	evutil_secure_rng_init();
#endif

	/*
	 * Libev stores all signals in a global table, so
	 * previous handlers must be explicitly detached and forgotten
	 * before starting a new loop
	 */
	ev_signal_stop(rspamd_main->event_loop, &rspamd_main->int_ev);
	ev_signal_stop(rspamd_main->event_loop, &rspamd_main->term_ev);
	ev_signal_stop(rspamd_main->event_loop, &rspamd_main->hup_ev);
	ev_signal_stop(rspamd_main->event_loop, &rspamd_main->usr1_ev);
	/* Remove the inherited event base */
	ev_loop_destroy(rspamd_main->event_loop);
	rspamd_main->event_loop = NULL;

	/* Close unused sockets */
	GHashTableIter it;
	gpointer k, v;


	g_hash_table_iter_init(&it, listen_sockets);

	/*
	 * Close listen sockets of not our process (inherited from other forks)
	 */
	while (g_hash_table_iter_next(&it, &k, &v)) {
		GList *elt = (GList *) v;
		GList *our = cf->listen_socks;

		if (g_list_position(our, elt) == -1) {
			GList *cur = elt;

			while (cur) {
				struct rspamd_worker_listen_socket *ls =
					(struct rspamd_worker_listen_socket *) cur->data;

				if (ls->fd != -1 && close(ls->fd) == -1) {
					msg_err("cannot close fd %d (addr = %s): %s",
							ls->fd,
							rspamd_inet_address_to_string_pretty(ls->addr),
							strerror(errno));
				}

				ls->fd = -1;

				cur = g_list_next(cur);
			}
		}
	}

	/* Reuseport before dropping privs */
	GList *cur = cf->listen_socks;

	while (cur) {
		struct rspamd_worker_listen_socket *ls =
			(struct rspamd_worker_listen_socket *) cur->data;

		if (!rspamd_maybe_reuseport_socket(ls)) {
			msg_err("cannot listen on socket %s: %s",
					rspamd_inet_address_to_string_pretty(ls->addr),
					strerror(errno));
		}

		cur = g_list_next(cur);
	}

	/* Drop privileges */
	rspamd_worker_drop_priv(rspamd_main);
	/* Set limits */
	rspamd_worker_set_limits(rspamd_main, cf);
	/* Re-set stack limit */
	getrlimit(RLIMIT_STACK, &rlim);
	rlim.rlim_cur = 100 * 1024 * 1024;
	rlim.rlim_max = rlim.rlim_cur;
	setrlimit(RLIMIT_STACK, &rlim);

	if (cf->bind_conf) {
		rspamd_setproctitle("%s process (%s)", cf->worker->name,
							cf->bind_conf->bind_line);
	}
	else {
		rspamd_setproctitle("%s process", cf->worker->name);
	}

	if (rspamd_main->pfh) {
		rspamd_pidfile_close(rspamd_main->pfh);
	}

	if (rspamd_main->cfg->log_silent_workers) {
		rspamd_log_set_log_level(rspamd_main->logger, G_LOG_LEVEL_MESSAGE);
	}

	wrk->start_time = rspamd_get_calendar_ticks();

	if (cf->bind_conf) {
		GString *listen_conf_stringified = g_string_new(NULL);
		struct rspamd_worker_bind_conf *cur_conf;

		LL_FOREACH(cf->bind_conf, cur_conf)
		{
			if (cur_conf->next) {
				rspamd_printf_gstring(listen_conf_stringified, "%s, ",
									  cur_conf->bind_line);
			}
			else {
				rspamd_printf_gstring(listen_conf_stringified, "%s",
									  cur_conf->bind_line);
			}
		}

		msg_info_main("starting %s process %P (%d); listen on: %v",
					  cf->worker->name,
					  getpid(), wrk->index, listen_conf_stringified);
		g_string_free(listen_conf_stringified, TRUE);
	}
	else {
		msg_info_main("starting %s process %P (%d); no listen",
					  cf->worker->name,
					  getpid(), wrk->index);
	}
	/* Close parent part of socketpair */
	close(wrk->control_pipe[0]);
	close(wrk->srv_pipe[0]);
	/*
	 * Read comments in `rspamd_handle_main_fork` for details why these channel
	 * is blocking.
	 */
	rspamd_socket_nonblocking(wrk->control_pipe[1]);
	/*
	 * srv_pipe must be non-blocking on the worker side to avoid deadlocks
	 * when multiple rspamd_srv_send_command calls create multiple ev_io
	 * watchers on the same fd. With a blocking socket, if multiple watchers
	 * wait for replies and only one reply arrives, the second watcher's
	 * recvmsg() would block forever.
	 */
	rspamd_socket_nonblocking(wrk->srv_pipe[1]);
	rspamd_main->cfg->cur_worker = wrk;
	/* Execute worker (this function should not return normally!) */
	cf->worker->worker_start_func(wrk);
	/* To distinguish from normal termination */
	exit(EXIT_FAILURE);
}

static void
rspamd_handle_main_fork(struct rspamd_worker *wrk,
						struct rspamd_main *rspamd_main,
						struct rspamd_worker_conf *cf,
						struct ev_loop *ev_base)
{
	/* Close worker part of socketpair */
	close(wrk->control_pipe[1]);
	close(wrk->srv_pipe[1]);

	/*
	 * Both control and srv pipes are non-blocking. This is necessary because
	 * multiple commands can be queued (e.g., during hyperscan compilation with
	 * rspamd_worker_set_busy calls), creating multiple ev_io watchers on the
	 * same fd. With blocking sockets, if multiple watchers wait for replies
	 * and only one arrives, other watchers' recvmsg() would block forever.
	 * EAGAIN is handled properly in the event handlers.
	 */
	rspamd_socket_nonblocking(wrk->srv_pipe[0]);
	rspamd_socket_nonblocking(wrk->control_pipe[0]);

	rspamd_srv_start_watching(rspamd_main, wrk, ev_base);
	/* Child event */
	wrk->cld_ev.data = wrk;
	ev_child_init(&wrk->cld_ev, rspamd_worker_on_term, wrk->pid, 0);
	ev_child_start(rspamd_main->event_loop, &wrk->cld_ev);
	/* Heartbeats */
	rspamd_main_heartbeat_start(wrk, rspamd_main->event_loop);
	/* Insert worker into worker's table, pid is index */
	g_hash_table_insert(rspamd_main->workers,
						GSIZE_TO_POINTER(wrk->pid), wrk);

#if defined(SO_REUSEPORT) && defined(SO_REUSEADDR) && defined(LINUX)
	/*
	 * Close listen sockets in the main process once a child is handling them,
	 * if we have reuseport
	 */
	GList *cur = cf->listen_socks;

	while (cur) {
		struct rspamd_worker_listen_socket *ls =
			(struct rspamd_worker_listen_socket *) cur->data;

		if (ls->fd != -1 && ls->type == RSPAMD_WORKER_SOCKET_UDP) {
			close(ls->fd);
			ls->fd = -1;
		}

		cur = g_list_next(cur);
	}
#endif
}

#ifndef SOCK_SEQPACKET
#define SOCK_SEQPACKET SOCK_DGRAM
#endif
struct rspamd_worker *
rspamd_fork_worker(struct rspamd_main *rspamd_main,
				   struct rspamd_worker_conf *cf,
				   unsigned int index,
				   struct ev_loop *ev_base,
				   rspamd_worker_term_cb term_handler,
				   GHashTable *listen_sockets)
{
	struct rspamd_worker *wrk;

	/* Starting worker process */
	wrk = (struct rspamd_worker *) g_malloc0(sizeof(struct rspamd_worker));

	if (!rspamd_socketpair(wrk->control_pipe, SOCK_SEQPACKET)) {
		msg_err("socketpair failure: %s", strerror(errno));
		rspamd_hard_terminate(rspamd_main);
	}

	if (!rspamd_socketpair(wrk->srv_pipe, SOCK_SEQPACKET)) {
		msg_err("socketpair failure: %s", strerror(errno));
		rspamd_hard_terminate(rspamd_main);
	}

	if (cf->bind_conf) {
		msg_info_main("prepare to fork process %s (%d); listen on: %s",
					  cf->worker->name,
					  index, cf->bind_conf->name);
	}
	else {
		msg_info_main("prepare to fork process %s (%d), no bind socket",
					  cf->worker->name,
					  index);
	}

	/* Shared slot must exist before fork: both sides see the same page */
	wrk->activity = rspamd_worker_activity_alloc();

	if (wrk->activity == NULL) {
		msg_warn_main("cannot allocate worker activity slot: %s", strerror(errno));
	}

	wrk->srv = rspamd_main;
	wrk->type = cf->type;
	wrk->cf = cf;
	wrk->flags = cf->worker->flags;
	REF_RETAIN(cf);
	wrk->index = index;
	wrk->ctx = cf->ctx;
	wrk->ppid = getpid();
	wrk->pid = fork();
	wrk->cores_throttled = rspamd_main->cores_throttling;
	wrk->term_handler = term_handler;
	wrk->control_events_pending = rspamd_control_pending_new();

	switch (wrk->pid) {
	case 0:
		rspamd_current_worker = wrk;
		/* The child stamps its own slot; no slot means stamps are no-ops */
		rspamd_worker_activity_slot = wrk->activity;
		rspamd_handle_child_fork(wrk, rspamd_main, cf, listen_sockets);
		break;
	case -1:
		msg_err_main("cannot fork main process: %s", strerror(errno));

		if (rspamd_main->pfh) {
			rspamd_pidfile_remove(rspamd_main->pfh);
		}

		rspamd_hard_terminate(rspamd_main);
		break;
	default:
		rspamd_handle_main_fork(wrk, rspamd_main, cf, ev_base);
		break;
	}

	return wrk;
}

void rspamd_worker_block_signals(void)
{
	sigset_t set;

	sigemptyset(&set);
	sigaddset(&set, SIGTERM);
	sigaddset(&set, SIGINT);
	sigaddset(&set, SIGHUP);
	sigaddset(&set, SIGUSR1);
	sigaddset(&set, SIGUSR2);
	sigprocmask(SIG_BLOCK, &set, NULL);
}

void rspamd_worker_unblock_signals(void)
{
	sigset_t set;

	sigemptyset(&set);
	sigaddset(&set, SIGTERM);
	sigaddset(&set, SIGINT);
	sigaddset(&set, SIGHUP);
	sigaddset(&set, SIGUSR1);
	sigaddset(&set, SIGUSR2);
	sigprocmask(SIG_UNBLOCK, &set, NULL);
}

void rspamd_hard_terminate(struct rspamd_main *rspamd_main)
{
	GHashTableIter it;
	gpointer k, v;
	struct rspamd_worker *w;
	sigset_t set;

	/* Block all signals */
	sigemptyset(&set);
	sigaddset(&set, SIGTERM);
	sigaddset(&set, SIGINT);
	sigaddset(&set, SIGHUP);
	sigaddset(&set, SIGUSR1);
	sigaddset(&set, SIGUSR2);
	sigaddset(&set, SIGCHLD);
	sigprocmask(SIG_BLOCK, &set, NULL);

	/* We need to terminate all workers that might be already spawned */
	rspamd_worker_block_signals();
	g_hash_table_iter_init(&it, rspamd_main->workers);

	while (g_hash_table_iter_next(&it, &k, &v)) {
		w = v;
		msg_err_main("kill worker %P as Rspamd is terminating due to "
					 "an unrecoverable error",
					 w->pid);
		kill(w->pid, SIGKILL);
	}

	msg_err_main("shutting down Rspamd due to fatal error");

	rspamd_log_close(rspamd_main->logger);
	exit(EXIT_FAILURE);
}

gboolean
rspamd_worker_is_scanner(struct rspamd_worker *w)
{

	if (w) {
		return !!(w->flags & RSPAMD_WORKER_SCANNER);
	}

	return FALSE;
}

gboolean
rspamd_worker_is_primary_controller(struct rspamd_worker *w)
{

	if (w) {
		return !!(w->flags & RSPAMD_WORKER_CONTROLLER) && w->index == 0;
	}

	return FALSE;
}

gboolean
rspamd_worker_check_controller_presence(struct rspamd_worker *w)
{
	if (w->index == 0) {
		GQuark our_type = w->type;
		gboolean controller_seen = FALSE;
		GList *cur;

		enum {
			low_priority_worker,
			high_priority_worker
		} our_priority;

		if (our_type == g_quark_from_static_string("rspamd_proxy")) {
			our_priority = low_priority_worker;
		}
		else if (our_type == g_quark_from_static_string("normal")) {
			our_priority = high_priority_worker;
		}
		else {
			msg_err("function is called for a wrong worker type: %s", g_quark_to_string(our_type));
			return FALSE;
		}

		cur = w->srv->cfg->workers;

		while (cur) {
			struct rspamd_worker_conf *cf;

			cf = (struct rspamd_worker_conf *) cur->data;

			if (our_priority == low_priority_worker) {
				if ((cf->type == g_quark_from_static_string("controller")) ||
					(cf->type == g_quark_from_static_string("normal"))) {

					if (cf->enabled && cf->count >= 0) {
						controller_seen = TRUE;
						break;
					}
				}
			}
			else {
				if (cf->type == g_quark_from_static_string("controller")) {
					if (cf->enabled && cf->count >= 0) {
						controller_seen = TRUE;
						break;
					}
				}
			}

			cur = g_list_next(cur);
		}

		if (!controller_seen) {
			msg_info("no controller or normal workers defined, execute "
					 "controller periodics in this worker");
			w->flags |= RSPAMD_WORKER_CONTROLLER;
			return TRUE;
		}
	}

	return FALSE;
}

struct rspamd_worker_session_elt {
	void *ptr;
	unsigned int *pref;
	const char *tag;
	time_t when;
};

struct rspamd_worker_session_cache {
	struct ev_loop *ev_base;
	GHashTable *cache;
	struct rspamd_config *cfg;
	struct ev_timer periodic;
};

static int
rspamd_session_cache_sort_cmp(gconstpointer pa, gconstpointer pb)
{
	const struct rspamd_worker_session_elt
		*e1 = *(const struct rspamd_worker_session_elt **) pa,
		*e2 = *(const struct rspamd_worker_session_elt **) pb;

	return e2->when < e1->when;
}

static void
rspamd_sessions_cache_periodic(EV_P_ ev_timer *w, int revents)
{
	struct rspamd_worker_session_cache *c =
		(struct rspamd_worker_session_cache *) w->data;
	GHashTableIter it;
	char timebuf[32];
	gpointer k, v;
	struct rspamd_worker_session_elt *elt;
	struct tm tms;
	GPtrArray *res;
	unsigned int i;

	if (g_hash_table_size(c->cache) > c->cfg->max_sessions_cache) {
		res = g_ptr_array_sized_new(g_hash_table_size(c->cache));
		g_hash_table_iter_init(&it, c->cache);

		while (g_hash_table_iter_next(&it, &k, &v)) {
			g_ptr_array_add(res, v);
		}

		msg_err("sessions cache is overflowed %d elements where %d is limit",
				(int) res->len, (int) c->cfg->max_sessions_cache);
		g_ptr_array_sort(res, rspamd_session_cache_sort_cmp);

		PTR_ARRAY_FOREACH(res, i, elt)
		{
			rspamd_localtime(elt->when, &tms);
			strftime(timebuf, sizeof(timebuf), "%F %H:%M:%S", &tms);

			msg_warn("redundant session; ptr: %p, "
					 "tag: %s, refcount: %d, time: %s",
					 elt->ptr, elt->tag ? elt->tag : "unknown",
					 elt->pref ? *elt->pref : 0,
					 timebuf);
		}
	}

	ev_timer_again(EV_A_ w);
}

void *
rspamd_worker_session_cache_new(struct rspamd_worker *w,
								struct ev_loop *ev_base)
{
	struct rspamd_worker_session_cache *c;
	static const double periodic_interval = 60.0;

	c = g_malloc0(sizeof(*c));
	c->ev_base = ev_base;
	c->cache = g_hash_table_new_full(g_direct_hash, g_direct_equal,
									 NULL, g_free);
	c->cfg = w->srv->cfg;
	c->periodic.data = c;
	ev_timer_init(&c->periodic, rspamd_sessions_cache_periodic, periodic_interval,
				  periodic_interval);
	ev_timer_start(ev_base, &c->periodic);

	return c;
}


void rspamd_worker_session_cache_add(void *cache, const char *tag,
									 unsigned int *pref, void *ptr)
{
	struct rspamd_worker_session_cache *c = cache;
	struct rspamd_worker_session_elt *elt;

	elt = g_malloc0(sizeof(*elt));
	elt->pref = pref;
	elt->ptr = ptr;
	elt->tag = tag;
	elt->when = time(NULL);

	g_hash_table_insert(c->cache, elt->ptr, elt);
}


void rspamd_worker_session_cache_remove(void *cache, void *ptr)
{
	struct rspamd_worker_session_cache *c = cache;

	g_hash_table_remove(c->cache, ptr);
}

static void
rspamd_worker_monitored_on_change(struct rspamd_monitored_ctx *ctx,
								  struct rspamd_monitored *m, gboolean alive,
								  void *ud)
{
	struct rspamd_worker *worker = ud;
	struct rspamd_config *cfg = worker->srv->cfg;
	struct ev_loop *ev_base;
	unsigned char tag[RSPAMD_MONITORED_TAG_LEN];
	static struct rspamd_srv_command srv_cmd;

	rspamd_monitored_get_tag(m, tag);
	ev_base = rspamd_monitored_ctx_get_ev_base(ctx);
	memset(&srv_cmd, 0, sizeof(srv_cmd));
	srv_cmd.type = RSPAMD_SRV_MONITORED_CHANGE;
	rspamd_strlcpy(srv_cmd.cmd.monitored_change.tag, tag,
				   sizeof(srv_cmd.cmd.monitored_change.tag));
	srv_cmd.cmd.monitored_change.alive = alive;
	srv_cmd.cmd.monitored_change.sender = getpid();
	msg_info_config("broadcast monitored update for %s: %s",
					srv_cmd.cmd.monitored_change.tag, alive ? "alive" : "dead");

	rspamd_srv_send_command(worker, ev_base, &srv_cmd, -1, NULL, NULL);
}

void rspamd_worker_init_monitored(struct rspamd_worker *worker,
								  struct ev_loop *ev_base,
								  struct rspamd_dns_resolver *resolver)
{
	rspamd_monitored_ctx_config(worker->srv->cfg->monitored_ctx,
								worker->srv->cfg, ev_base, resolver->r,
								rspamd_worker_monitored_on_change, worker);
}

#ifdef HAVE_SA_SIGINFO

static struct rspamd_main *saved_main = NULL;
static gboolean
rspamd_crash_propagate(gpointer key, gpointer value, gpointer unused)
{
	struct rspamd_worker *w = value;

	/* Kill children softly */
	kill(w->pid, SIGTERM);

	return TRUE;
}

#ifdef BACKWARD_ENABLE
/* See backtrace.cxx */
extern void rspamd_print_crash(void);
#endif

/*
 * Lua traceback of a worker that main aborted after lost heartbeats.
 *
 * The signal handler must not walk the Lua stack itself: the VM was
 * interrupted at an arbitrary point (LuaJIT keeps L->base stale while
 * interpreted code runs after a C function returned), so lua_getinfo may fault.
 * Instead the handler installs a debug hook and returns: the hook runs at the
 * next VM safe point, in normal context, with the state that is really
 * executing. If the hook does not run before the alarm (a hang in C code, or
 * in a JIT compiled loop, where LuaJIT does not run hooks) the SIGALRM handler
 * walks the stack directly, best effort. Both paths end with SIGABRT at the
 * default action, so the worker dies as an aborted one (core where allowed).
 */

/* Cached while the config that owns the state is alive (see cfg_utils.cxx) */
static lua_State *volatile crash_lua_main = NULL;
static struct lua_thread_pool *volatile crash_lua_pool = NULL;
/* Seconds to wait for a VM safe point, and to finish the report after that */
static volatile double crash_lua_wait = 2.0;
static volatile double crash_lua_finish = 1.0;
/* 0: idle, 1: hook armed and waiting for a safe point, 2: report is being produced */
static volatile sig_atomic_t crash_lua_phase = 0;
/* Only compared to tell the main state from a coroutine in the header, never used */
static lua_State *volatile crash_lua_label_main = NULL;
/* Tests: lines go here, and the hook raises a Lua error instead of terminating */
static void (*volatile crash_lua_test_sink)(const char *line) = NULL;

/* Plain copy of the slot taken in the SIGABRT handler, printed at report time */
static struct rspamd_worker_activity_copy crash_act_snapshot;
static volatile sig_atomic_t crash_act_valid = 0;
static volatile sig_atomic_t crash_act_consistent = 0;

#define CRASH_LUA_TB_MAX_FRAMES 20
#define CRASH_LUA_HOOK_MASK (LUA_MASKCALL | LUA_MASKRET | LUA_MASKLINE | LUA_MASKCOUNT)

static pthread_once_t crash_lua_atfork_once = PTHREAD_ONCE_INIT;

static void
rspamd_crash_lua_atfork_child(void)
{
	/* A process forked by the worker is not the hung worker: its inherited hook is a no-op now */
	crash_lua_phase = 0;
}

static void
rspamd_crash_lua_register_atfork(void)
{
	(void) pthread_atfork(NULL, NULL, rspamd_crash_lua_atfork_child);
}

void rspamd_worker_crash_lua_register(struct rspamd_config *cfg)
{
	double hb = cfg->heartbeat_interval;

	/*
	 * Main escalates to SIGKILL at its next check, heartbeat_interval * 2 after
	 * the SIGABRT: the wait plus the time to finish the report must be shorter
	 */
	crash_lua_wait = hb < 2.0 ? hb : 2.0;
	if (crash_lua_wait < 0.2) {
		crash_lua_wait = 0.2;
	}
	crash_lua_finish = hb / 2.0 < 1.0 ? hb / 2.0 : 1.0;
	if (crash_lua_finish < 0.1) {
		crash_lua_finish = 0.1;
	}

	pthread_once(&crash_lua_atfork_once, rspamd_crash_lua_register_atfork);
	crash_lua_pool = (struct lua_thread_pool *) cfg->lua_thread_pool;
	crash_lua_main = (lua_State *) cfg->lua_state;
}

void rspamd_worker_crash_lua_set_test_sink(void (*sink)(const char *line))
{
	crash_lua_test_sink = sink;
}

static void
rspamd_crash_timer(double secs)
{
	struct itimerval it;

	memset(&it, 0, sizeof(it));

	if (secs > 0) {
		it.it_value.tv_sec = (time_t) secs;
		it.it_value.tv_usec = (suseconds_t) ((secs - (double) it.it_value.tv_sec) * 1e6);

		if (it.it_value.tv_sec == 0 && it.it_value.tv_usec == 0) {
			it.it_value.tv_usec = 1000;
		}
	}

	setitimer(ITIMER_REAL, &it, NULL);
}

/* Bounds the next part of the report: whatever hangs there still ends in SIGABRT */
static void
rspamd_crash_rearm(void)
{
	if (!crash_lua_test_sink) {
		rspamd_crash_timer(crash_lua_finish);
	}
}

/* Dies by SIGABRT with the default action (core dump where allowed), never returns */
static void G_GNUC_NORETURN
rspamd_crash_lua_terminate(void)
{
	struct sigaction sa;
	sigset_t set;

	rspamd_crash_timer(0);
	sigemptyset(&sa.sa_mask);
	sa.sa_handler = SIG_DFL;
	sa.sa_flags = 0;
	sigaction(SIGABRT, &sa, NULL);
	sigemptyset(&set);
	sigaddset(&set, SIGABRT);
	sigprocmask(SIG_UNBLOCK, &set, NULL);
	kill(getpid(), SIGABRT);
	_exit(128 + SIGABRT);
}

static void
rspamd_crash_lua_emit(const char *line)
{
	void (*sink)(const char *) = crash_lua_test_sink;

	if (sink) {
		sink(line);
	}
	else {
		msg_err("%s", line);
	}
}

/* The line about the abort and the activity slot of the moment it arrived */
static void
rspamd_crash_print_saved(void)
{
	char line[320], act[160];

	rspamd_snprintf(line, sizeof(line),
					"worker was aborted by the main process (SIGABRT) after lost heartbeats, "
					"pid: %d; the trace below shows where it was stuck",
					(int) getpid());
	rspamd_crash_lua_emit(line);

	if (crash_act_valid) {
		rspamd_worker_activity_describe(&crash_act_snapshot, act, sizeof(act));
		rspamd_snprintf(line, sizeof(line), "worker activity at the time of the signal: %s%s", act,
						crash_act_consistent ? "" : " (inconsistent snapshot)");
		rspamd_crash_lua_emit(line);
	}
}

/* The C backtrace of the context that runs now (hook or alarm handler) */
static void
rspamd_crash_print_c_trace(void)
{
	if (crash_lua_test_sink == NULL) {
#ifdef BACKWARD_ENABLE
		rspamd_print_crash();
#endif
	}
}

/* Not async-signal-safe (logging); called from the hook or from the alarm handler */
static void
rspamd_crash_lua_report(lua_State *L, const char *header)
{
	char frame[256], line[300];

	rspamd_crash_lua_emit(header);

	for (int level = 0; level < CRASH_LUA_TB_MAX_FRAMES; level++) {
		if (!rspamd_lua_describe_frame(L, level, frame, sizeof(frame))) {
			if (level == 0) {
				rspamd_crash_lua_emit("lua frame: <empty stack>");
			}
			break;
		}

		rspamd_snprintf(line, sizeof(line), "lua frame %s", frame);
		rspamd_crash_lua_emit(line);
	}
}

/*
 * Fills the header of the Lua stack of the hook. The slot is compared to the
 * snapshot: the worker may have moved on before the VM reached a safe point
 */
static void
rspamd_crash_hook_header(char *header, size_t hlen, const char *what)
{
	struct rspamd_worker_activity_copy now;
	char was[160], cur[160];

	if (crash_act_valid && crash_act_consistent && rspamd_worker_activity_slot != NULL &&
		rspamd_worker_activity_read(rspamd_worker_activity_slot, &now) &&
		!(now.phase == crash_act_snapshot.phase &&
		  now.symbol_id == crash_act_snapshot.symbol_id &&
		  memcmp(now.tag, crash_act_snapshot.tag, sizeof(now.tag)) == 0 &&
		  strncmp(now.name, crash_act_snapshot.name, sizeof(now.name)) == 0)) {
		rspamd_worker_activity_describe(&crash_act_snapshot, was, sizeof(was));
		rspamd_worker_activity_describe(&now, cur, sizeof(cur));

		if (now.tag[0] != '\0' && memcmp(now.tag, crash_act_snapshot.tag, sizeof(now.tag)) == 0) {
			rspamd_snprintf(header, hlen,
							"Lua stack of the %s at the next VM safe point after the abort: the worker "
							"moved on within the same task from \"%s\" to \"%s\", the stack below is of "
							"the latter (most recent call first):",
							what, was, cur);
		}
		else {
			rspamd_snprintf(header, hlen,
							"Lua stack of the %s at the next VM safe point after the abort: the stuck "
							"activity finished before the Lua VM reached a safe point, the stack below "
							"belongs to \"%s\" and not to the stuck one (most recent call first):",
							what, cur);
		}
	}
	else {
		rspamd_snprintf(header, hlen,
						"Lua stack of the %s at the next VM safe point after the abort "
						"(most recent call first):",
						what);
	}
}

static void
rspamd_crash_lua_hook(lua_State *L, lua_Debug *ar)
{
	char header[640];

	(void) ar;

	/* Only the state this ran on: the process is terminating anyway */
	lua_sethook(L, NULL, 0, 0);

	if (crash_lua_phase != 1) {
		/* Not the hung worker (a forked child, or the report is done) */
		return;
	}

	crash_lua_phase = 2;
	rspamd_crash_rearm();

	rspamd_crash_print_saved();
	rspamd_crash_hook_header(header, sizeof(header),
							 L == crash_lua_label_main ? "main Lua state" : "running coroutine");
	rspamd_crash_lua_report(L, header);

	if (crash_lua_test_sink) {
		crash_lua_phase = 0;
		luaL_error(L, "abort hook reported");
	}

	rspamd_crash_rearm();
	rspamd_crash_print_c_trace();
	rspamd_crash_lua_terminate();
}

static void
rspamd_crash_lua_alarm(int sig)
{
	lua_State *m = crash_lua_main, *co = NULL;
	int is_coroutine = 0;
	char frame[8];

	(void) sig;

	if (crash_lua_phase == 2) {
		/* The report itself did not finish in time */
		rspamd_crash_lua_terminate();
	}

	crash_lua_phase = 2;
	rspamd_crash_rearm();

	rspamd_crash_print_saved();

	if (m != NULL) {
		if (crash_lua_pool != NULL) {
			lua_State *cl = lua_thread_pool_get_crash_state((struct lua_thread_pool *) crash_lua_pool,
															&is_coroutine);

			if (is_coroutine) {
				co = cl;
			}
		}

		if (co != NULL) {
			rspamd_crash_lua_report(co,
									"Lua stack of the running coroutine: the VM did not reach a safe point "
									"(hang in C code or in a JIT compiled loop), frames are best effort "
									"(most recent call first):");
		}

		/* C code under a coroutine calls into the main state (lua_magic, lua_content...) */
		if (m != co && rspamd_lua_describe_frame(m, 0, frame, sizeof(frame))) {
			rspamd_crash_lua_report(m,
									co != NULL ? "Lua stack of the main Lua state (C code under the coroutine may "
												 "call it): the VM did not reach a safe point, frames are best "
												 "effort (most recent call first):"
											   : "Lua stack of the main Lua state: the VM did not reach a safe "
												 "point (hang in C code or in a JIT compiled loop), frames are "
												 "best effort (most recent call first):");
		}
		else if (co == NULL) {
			rspamd_crash_lua_emit("lua frame: <empty stack>");
		}
	}

	rspamd_crash_rearm();
	rspamd_crash_print_c_trace();
	rspamd_crash_lua_terminate();
}

/* Installs the hook on the running coroutine (if any) and on the main state */
void rspamd_worker_crash_lua_arm(lua_State *main_state, lua_State *co)
{
	crash_act_valid = 0;
	if (rspamd_worker_activity_slot != NULL) {
		crash_act_consistent = rspamd_worker_activity_read(rspamd_worker_activity_slot, &crash_act_snapshot);
		crash_act_valid = 1;
	}

	crash_lua_label_main = main_state;
	crash_lua_phase = 1;

	if (co != NULL && co != main_state) {
		lua_sethook(co, rspamd_crash_lua_hook, CRASH_LUA_HOOK_MASK, 1);
	}
	if (main_state) {
		lua_sethook(main_state, rspamd_crash_lua_hook, CRASH_LUA_HOOK_MASK, 1);
	}
}

void rspamd_worker_crash_lua_unregister(void *lua_state)
{
	if (lua_state != (void *) crash_lua_main) {
		return;
	}

	if (crash_lua_phase == 1) {
		/*
		 * The worker is shutting down before the hook ran (the hang ended
		 * inside the window): report what was saved, do not abort it
		 */
		rspamd_crash_timer(0);
		crash_lua_phase = 0;
		lua_sethook((lua_State *) lua_state, NULL, 0, 0);
		rspamd_crash_print_saved();
		rspamd_crash_lua_emit("the stuck activity ended and the worker was shutting down before the "
							  "Lua VM reached a safe point, no Lua stack is available");
	}

	crash_lua_main = NULL;
	crash_lua_pool = NULL;
}

/*
 * From the first SIGABRT of main: arms the timer first, then copies the slot
 * and installs the hook. Nothing is logged, allocated or unwound here: the
 * signal may have landed anywhere, in malloc or in the JIT. FALSE (nothing
 * done) if there is no Lua state
 */
static gboolean
rspamd_crash_lua_start(void)
{
	lua_State *m = crash_lua_main, *co = NULL;
	struct lua_thread_pool *pool = crash_lua_pool;
	struct sigaction sa;
	int is_coroutine = 0;

	if (m == NULL) {
		return FALSE;
	}

	sigemptyset(&sa.sa_mask);
	sa.sa_handler = rspamd_crash_lua_alarm;
	/* NODEFER: the alarm handler re-arms the timer to bound its own work */
	sa.sa_flags = SA_ONSTACK | SA_NODEFER;
	sigaction(SIGALRM, &sa, NULL);
	rspamd_crash_timer(crash_lua_wait);

	/* Main sends it once: a later SIGABRT is a genuine abort() */
	rspamd_worker_activity_clear_abort(rspamd_worker_activity_slot);

	if (pool != NULL) {
		lua_State *cl = lua_thread_pool_get_crash_state(pool, &is_coroutine);

		if (is_coroutine) {
			co = cl;
		}
	}

	rspamd_worker_crash_lua_arm(m, co);

	return TRUE;
}

/*
 * The report of a crash may crash as well, e.g. abort() in malloc() of a broken
 * heap, and that enters the handler again. A step that has been started is not
 * repeated, so there are two more entries at most
 */
static volatile sig_atomic_t crash_stage = 0;
#define CRASH_STAGE_REPORT 1
#define CRASH_STAGE_PROPAGATE 2

static void
rspamd_crash_sig_handler(int sig, siginfo_t *info, void *ctx)
{
	struct sigaction sa;
	ucontext_t *uap = ctx;
	pid_t pid;

	(void) uap;
	pid = getpid();
	/* SIGABRT sent by the main process after lost heartbeats is not a crash */
	/* siginfo is not reliable for kill() on every OS: main leaves a flag in our slot */
	gboolean aborted_by_main = (sig == SIGABRT &&
								rspamd_worker_activity_abort_requested(rspamd_worker_activity_slot));

	if (crash_lua_phase == 2) {
		/* A fault or an abort while the Lua stack was being read: still an abort of the hang */
		if (sig != SIGABRT) {
			msg_err("the Lua stack could not be read (fatal signal %d(%s) while producing it), "
					"worker is aborted anyway",
					sig, strsignal(sig));
		}
		rspamd_crash_lua_terminate();
	}

	if (crash_lua_phase == 1) {
		/*
		 * A crash or a genuine abort while the hook was pending: bound the
		 * report first, print what was saved for the hang, then go the normal
		 * crash way below
		 */
		crash_lua_phase = 2;
		rspamd_crash_rearm();
		rspamd_crash_print_saved();
	}
	else if (aborted_by_main && rspamd_crash_lua_start()) {
		/* Nothing else is done here: the hook (or the timer) reports and aborts */
		return;
	}

	if (crash_stage >= CRASH_STAGE_REPORT) {
		goto propagate;
	}

	crash_stage = CRASH_STAGE_REPORT;

	/*
	 * This signal is blocked now, and a fault with a blocked signal kills at
	 * once: let it come here again, the workers must be stopped in any case
	 */
	sigset_t set;

	sigemptyset(&set);
	sigaddset(&set, sig);
	sigprocmask(SIG_UNBLOCK, &set, NULL);

	if (aborted_by_main) {
		msg_err("worker was aborted by the main process (SIGABRT) after lost heartbeats, "
				"pid: %P; the trace below shows where it was stuck",
				pid);
	}
	else {
		msg_err("caught fatal signal %d(%s), "
				"pid: %P, trace: ",
				sig, strsignal(sig), pid);
	}

	if (rspamd_worker_activity_slot != NULL) {
		/* Our own slot: the faulting code is the one stamped last */
		char act_buf[160];

		rspamd_worker_activity_read_describe(rspamd_worker_activity_slot, act_buf, sizeof(act_buf), NULL);
		msg_err("worker activity at the time of the signal: %s", act_buf);
	}
#ifdef BACKWARD_ENABLE
	rspamd_print_crash();
#endif

	if (!aborted_by_main) {
		msg_err("please see Rspamd FAQ to learn how to dump core files and how to "
				"fill a bug report");
	}

propagate:
	if (saved_main && crash_stage < CRASH_STAGE_PROPAGATE) {
		crash_stage = CRASH_STAGE_PROPAGATE;

		if (pid == saved_main->pid) {
			/*
			 * Main process has crashed, propagate crash further to trigger
			 * monitoring alerts and mass panic
			 */
			g_hash_table_foreach_remove(saved_main->workers,
										rspamd_crash_propagate, NULL);
		}
	}

	/*
	 * Invoke signal with the default handler
	 */
	sigemptyset(&sa.sa_mask);
	sa.sa_handler = SIG_DFL;
	sa.sa_flags = 0;
	sigaction(sig, &sa, NULL);
	kill(pid, sig);
}
#else

void rspamd_worker_crash_lua_register(struct rspamd_config *cfg)
{
	(void) cfg;
}

void rspamd_worker_crash_lua_unregister(void *lua_state)
{
	(void) lua_state;
}

void rspamd_worker_crash_lua_arm(lua_State *main_state, lua_State *co)
{
	(void) main_state;
	(void) co;
}

void rspamd_worker_crash_lua_set_test_sink(void (*sink)(const char *line))
{
	(void) sink;
}
#endif

RSPAMD_NO_SANITIZE void
rspamd_set_crash_handler(struct rspamd_main *rspamd_main)
{
#ifdef HAVE_SA_SIGINFO
	struct sigaction sa;

#ifdef HAVE_SIGALTSTACK
	void *stack_mem;
	stack_t ss;
	memset(&ss, 0, sizeof ss);

	ss.ss_size = MAX(SIGSTKSZ, 8192 * 4);
	stack_mem = g_malloc0(ss.ss_size);
	ss.ss_sp = stack_mem;
	sigaltstack(&ss, NULL);
#endif
	saved_main = rspamd_main;
	sigemptyset(&sa.sa_mask);
	sa.sa_sigaction = &rspamd_crash_sig_handler;
	sa.sa_flags = SA_RESTART | SA_SIGINFO | SA_ONSTACK;
	sigaction(SIGSEGV, &sa, NULL);
	sigaction(SIGBUS, &sa, NULL);
	sigaction(SIGABRT, &sa, NULL);
	sigaction(SIGFPE, &sa, NULL);
	sigaction(SIGSYS, &sa, NULL);
#endif
}

RSPAMD_NO_SANITIZE void rspamd_unset_crash_handler(struct rspamd_main *unused_)
{
#ifdef HAVE_SIGALTSTACK
	int ret;
	stack_t ss;
	ret = sigaltstack(NULL, &ss);

	if (ret != -1) {
		if (ss.ss_size > 0 && ss.ss_sp) {
			g_free(ss.ss_sp);
		}

		ss.ss_size = 0;
		ss.ss_sp = NULL;
#ifdef SS_DISABLE
		ss.ss_flags |= SS_DISABLE;
#endif
		sigaltstack(&ss, NULL);
	}
#endif
}

static void
rspamd_enable_accept_event(EV_P_ ev_timer *w, int revents)
{
	struct rspamd_worker_accept_event *ac_ev =
		(struct rspamd_worker_accept_event *) w->data;

	ev_timer_stop(EV_A_ w);
	ev_io_start(EV_A_ & ac_ev->accept_ev);
}

void rspamd_worker_throttle_accept_events(int sock, void *data)
{
	struct rspamd_worker_accept_event *head, *cur;
	const double throttling = 0.5;

	head = (struct rspamd_worker_accept_event *) data;

	DL_FOREACH(head, cur)
	{

		ev_io_stop(cur->event_loop, &cur->accept_ev);
		cur->throttling_ev.data = cur;
		ev_timer_init(&cur->throttling_ev, rspamd_enable_accept_event,
					  throttling, 0.0);
		ev_timer_start(cur->event_loop, &cur->throttling_ev);
	}
}

gboolean
rspamd_check_termination_clause(struct rspamd_main *rspamd_main,
								struct rspamd_worker *wrk,
								int res)
{
	gboolean need_refork = TRUE;

	if (wrk->state != rspamd_worker_state_running || rspamd_main->wanna_die ||
		(wrk->flags & RSPAMD_WORKER_OLD_CONFIG)) {
		/* Do not refork workers that are intended to be terminated */
		need_refork = FALSE;
	}

	if (WIFEXITED(res) && WEXITSTATUS(res) == 0) {
		/* Normal worker termination, do not fork one more */

		if (wrk->flags & RSPAMD_WORKER_OLD_CONFIG) {
			/* Never re-fork old workers */
			msg_info_main("%s process %P terminated normally",
						  g_quark_to_string(wrk->type),
						  wrk->pid);
			need_refork = FALSE;
		}
		else {
			if (wrk->hb.term_requested) {
				/*
				 * The worker recovered after main had told it to terminate:
				 * it exits cleanly and its heartbeat counter may be positive
				 * again by now, but nothing replaces it unless it is reforked
				 */
				msg_info_main("%s process %P terminated normally after it was told to "
							  "terminate for lost heartbeats, refork it",
							  g_quark_to_string(wrk->type),
							  wrk->pid);
				need_refork = TRUE;
			}
			else if (wrk->hb.nbeats < 0 && rspamd_main->cfg->heartbeats_loss_max > 0 &&
					 -(wrk->hb.nbeats) >= rspamd_main->cfg->heartbeats_loss_max) {
				msg_info_main("%s process %P terminated normally, but lost %L "
							  "heartbeats, refork it",
							  g_quark_to_string(wrk->type),
							  wrk->pid,
							  -(wrk->hb.nbeats));
				need_refork = TRUE;
			}
			else {
				msg_info_main("%s process %P terminated normally",
							  g_quark_to_string(wrk->type),
							  wrk->pid);
				need_refork = FALSE;
			}
		}
	}
	else {
		if (WIFSIGNALED(res)) {
#ifdef WCOREDUMP
			if (WCOREDUMP(res)) {
				msg_warn_main(
					"%s process %P terminated abnormally by signal: %s"
					" and created core file; please see Rspamd FAQ "
					"to learn how to extract data from core file and "
					"fill a bug report",
					g_quark_to_string(wrk->type),
					wrk->pid,
					g_strsignal(WTERMSIG(res)));
			}
			else {
#ifdef HAVE_SYS_RESOURCE_H
				struct rlimit rlmt;
				(void) getrlimit(RLIMIT_CORE, &rlmt);

				msg_warn_main(
					"%s process %P terminated abnormally with exit code %d by "
					"signal: %s"
					" but NOT created core file (throttled=%s); "
					"core file limits: %L current, %L max",
					g_quark_to_string(wrk->type),
					wrk->pid,
					WEXITSTATUS(res),
					g_strsignal(WTERMSIG(res)),
					wrk->cores_throttled ? "yes" : "no",
					(int64_t) rlmt.rlim_cur,
					(int64_t) rlmt.rlim_max);
#else
				msg_warn_main(
					"%s process %P terminated abnormally with exit code %d by signal: %s"
					" but NOT created core file (throttled=%s); ",
					g_quark_to_string(wrk->type),
					wrk->pid, WEXITSTATUS(res),
					g_strsignal(WTERMSIG(res)),
					wrk->cores_throttled ? "yes" : "no");
#endif
			}
#else
			msg_warn_main(
				"%s process %P terminated abnormally with exit code %d by signal: %s",
				g_quark_to_string(wrk->type),
				wrk->pid, WEXITSTATUS(res),
				g_strsignal(WTERMSIG(res)));
#endif
			if (WTERMSIG(res) == SIGUSR2) {
				/*
				 * It is actually race condition when not started process
				 * has been requested to be reloaded.
				 *
				 * We shouldn't refork on this
				 */
				need_refork = FALSE;
			}
		}
		else {
			msg_warn_main("%s process %P terminated abnormally "
						  "(but it was not killed by a signal) "
						  "with exit code %d",
						  g_quark_to_string(wrk->type),
						  wrk->pid,
						  WEXITSTATUS(res));
		}
	}

	return need_refork;
}

#ifdef WITH_HYPERSCAN
struct rspamd_worker_mp_async_cbdata {
	char *name;
	char *cache_dir;
	struct rspamd_multipattern *mp;
};

static void
rspamd_worker_multipattern_async_loaded(gboolean success, void *ud)
{
	struct rspamd_worker_mp_async_cbdata *cbd = (struct rspamd_worker_mp_async_cbdata *) ud;

	if (success) {
		msg_debug_hyperscan("multipattern '%s' hot-swapped to hyperscan (backend)", cbd->name);
	}
	else {
		/*
		 * Try file fallback, but merely for the file backend: with redis or http
		 * backends databases are never stored in `hs_cache_dir`, so reading it
		 * would just fail with a misleading `No such file or directory` error
		 */
		if (rspamd_hs_cache_backend_is_file() && cbd->mp && cbd->cache_dir &&
			rspamd_multipattern_load_from_cache(cbd->mp, cbd->cache_dir)) {
			msg_debug_hyperscan("multipattern '%s' hot-swapped to hyperscan (file fallback)", cbd->name);
		}
		else {
			msg_warn("failed to hot-swap multipattern '%s' to hyperscan using '%s' cache backend, "
					 "continuing with ACISM fallback",
					 cbd->name, rspamd_hs_cache_backend_name());
		}
	}

	g_free(cbd->name);
	g_free(cbd->cache_dir);
	g_free(cbd);
}

gboolean
rspamd_worker_hyperscan_ready(struct rspamd_main *rspamd_main,
							  struct rspamd_worker *worker, int fd,
							  int attached_fd,
							  struct rspamd_control_command *cmd,
							  gpointer ud)
{
	struct rspamd_control_reply rep;
	struct rspamd_re_cache *cache = worker->srv->cfg->re_cache;
	const char *cache_dir = worker->srv->cfg->hs_cache_dir;

	memset(&rep, 0, sizeof(rep));
	rep.type = RSPAMD_CONTROL_HYPERSCAN_LOADED;
	rep.id = cmd->id;

	msg_info("received hyperscan loaded notification, forced=%d, scope=%s",
			 cmd->cmd.hs_loaded.forced,
			 cmd->cmd.hs_loaded.scope[0] ? cmd->cmd.hs_loaded.scope : "(all)");

	/* All file operations go through Lua backend */
	g_assert(rspamd_hs_cache_has_lua_backend());

	if (cmd->cmd.hs_loaded.scope[0] != '\0') {
		/* Per-scope notification: only load the specific scope that was compiled */
		rspamd_re_cache_load_hyperscan_single_scope_async(cache,
														  cmd->cmd.hs_loaded.scope,
														  worker->srv->event_loop,
														  cache_dir, false);
	}
	else {
		/* Final notification: load all scopes */
		rspamd_re_cache_load_hyperscan_scoped_async(cache, worker->srv->event_loop,
													cache_dir, false);
	}
	rep.reply.hs_loaded.status = 0;

	if (write(fd, &rep, sizeof(rep)) != sizeof(rep)) {
		msg_err("cannot write reply to the control socket: %s",
				strerror(errno));
	}

	if (attached_fd >= 0) {
		close(attached_fd);
	}

	return TRUE;
}

static gboolean
rspamd_worker_multipattern_ready(struct rspamd_main *rspamd_main,
								 struct rspamd_worker *worker, int fd,
								 int attached_fd,
								 struct rspamd_control_command *cmd,
								 gpointer ud)
{
	struct rspamd_control_reply rep;
	struct rspamd_multipattern *mp;
	const char *name = cmd->cmd.mp_loaded.name;
	const char *cache_dir = worker->srv->cfg->hs_cache_dir;

	memset(&rep, 0, sizeof(rep));
	rep.type = RSPAMD_CONTROL_MULTIPATTERN_LOADED;
	rep.id = cmd->id;

	msg_debug_hyperscan("received multipattern loaded notification for '%s'", name);

	mp = rspamd_multipattern_find_pending(name);

	if (mp != NULL) {
		/* All file operations go through Lua backend */
		g_assert(rspamd_hs_cache_has_lua_backend());
		msg_debug_hyperscan("using async backend-based multipattern loading for '%s'", name);
		struct rspamd_worker_mp_async_cbdata *cbd = g_malloc0(sizeof(*cbd));
		cbd->name = g_strdup(name);
		cbd->cache_dir = g_strdup(cache_dir);
		cbd->mp = mp;
		rspamd_multipattern_load_from_cache_async(mp, cache_dir, worker->srv->event_loop,
												  rspamd_worker_multipattern_async_loaded, cbd);
		rep.reply.hs_loaded.status = 0;
	}
	else {
		msg_warn("received multipattern notification for unknown '%s'", name);
		rep.reply.hs_loaded.status = ENOENT;
	}

	if (write(fd, &rep, sizeof(rep)) != sizeof(rep)) {
		msg_err("cannot write reply to the control socket: %s",
				strerror(errno));
	}

	if (attached_fd >= 0) {
		close(attached_fd);
	}

	return TRUE;
}

struct rspamd_worker_remap_async_cbdata {
	char *name;
	char *cache_dir;
	struct rspamd_regexp_map_helper *re_map;
};

static void
rspamd_worker_regexp_map_async_loaded(gboolean success, void *ud)
{
	struct rspamd_worker_remap_async_cbdata *cbd = ud;

	if (success) {
		msg_debug_hyperscan("regexp map '%s' hot-swapped to hyperscan (async)", cbd->name);
	}
	else {
		msg_warn("failed to load regexp map '%s' from cache backend, continuing with PCRE fallback",
				 cbd->name);
	}

	g_free(cbd->name);
	g_free(cbd->cache_dir);
	g_free(cbd);
}

static gboolean
rspamd_worker_regexp_map_ready(struct rspamd_main *rspamd_main,
							   struct rspamd_worker *worker, int fd,
							   int attached_fd,
							   struct rspamd_control_command *cmd,
							   gpointer ud)
{
	struct rspamd_control_reply rep;
	struct rspamd_regexp_map_helper *re_map;
	const char *name = cmd->cmd.re_map_loaded.name;
	const char *cache_dir = worker->srv->cfg->hs_cache_dir ? worker->srv->cfg->hs_cache_dir : RSPAMD_DBDIR;

	memset(&rep, 0, sizeof(rep));
	rep.type = RSPAMD_CONTROL_REGEXP_MAP_LOADED;
	rep.id = cmd->id;

	msg_debug_hyperscan("received regexp map loaded notification for '%s'", name);

	/*
	 * Look the map up by the digest of the content that has been compiled: our
	 * own copy of that map might be of another version, and then there is
	 * nothing to install here
	 */
	re_map = rspamd_regexp_map_find_pending_by_hash(cmd->cmd.re_map_loaded.digest);

	if (re_map != NULL) {
		/* All file operations go through Lua backend */
		g_assert(rspamd_hs_cache_has_lua_backend());
		msg_debug_hyperscan("using async backend-based regexp map loading for '%s'", name);
		struct rspamd_worker_remap_async_cbdata *cbd = g_malloc0(sizeof(*cbd));
		cbd->name = g_strdup(name);
		cbd->cache_dir = g_strdup(cache_dir);
		cbd->re_map = re_map;
		rspamd_regexp_map_load_from_cache_async(re_map, cache_dir, worker->srv->event_loop,
												rspamd_worker_regexp_map_async_loaded, cbd);
		rep.reply.hs_loaded.status = 0;
	}
	else {
		/*
		 * Normal whenever our copy of that map is of another version: it gets
		 * its own database as soon as it is queued
		 */
		msg_info("no copy of regexp map '%s' with the compiled content here",
				 name);
		rep.reply.hs_loaded.status = ENOENT;
	}

	if (write(fd, &rep, sizeof(rep)) != sizeof(rep)) {
		msg_err("cannot write reply to the control socket: %s",
				strerror(errno));
	}

	if (attached_fd >= 0) {
		close(attached_fd);
	}

	return TRUE;
}
#endif /* With Hyperscan */

gboolean
rspamd_worker_check_context(gpointer ctx, uint64_t magic)
{
	struct rspamd_abstract_worker_ctx *actx = (struct rspamd_abstract_worker_ctx *) ctx;

	return actx->magic == magic;
}

static gboolean
rspamd_worker_log_pipe_handler(struct rspamd_main *rspamd_main,
							   struct rspamd_worker *worker, int fd,
							   int attached_fd,
							   struct rspamd_control_command *cmd,
							   gpointer ud)
{
	struct rspamd_config *cfg = ud;
	struct rspamd_worker_log_pipe *lp;
	struct rspamd_control_reply rep;

	memset(&rep, 0, sizeof(rep));
	rep.type = RSPAMD_CONTROL_LOG_PIPE;
	rep.id = cmd->id;

	if (attached_fd != -1) {
		lp = g_malloc0(sizeof(*lp));
		lp->fd = attached_fd;
		lp->type = cmd->cmd.log_pipe.type;

		DL_APPEND(cfg->log_pipes, lp);
		msg_info("added new log pipe");
	}
	else {
		rep.reply.log_pipe.status = ENOENT;
		msg_err("cannot attach log pipe: invalid fd");
	}

	if (write(fd, &rep, sizeof(rep)) != sizeof(rep)) {
		msg_err("cannot write reply to the control socket: %s",
				strerror(errno));
	}

	return TRUE;
}

static gboolean
rspamd_worker_monitored_handler(struct rspamd_main *rspamd_main,
								struct rspamd_worker *worker, int fd,
								int attached_fd,
								struct rspamd_control_command *cmd,
								gpointer ud)
{
	struct rspamd_control_reply rep;
	struct rspamd_monitored *m;
	struct rspamd_monitored_ctx *mctx = worker->srv->cfg->monitored_ctx;
	struct rspamd_config *cfg = ud;

	memset(&rep, 0, sizeof(rep));
	rep.type = RSPAMD_CONTROL_MONITORED_CHANGE;
	rep.id = cmd->id;

	if (cmd->cmd.monitored_change.sender != getpid()) {
		m = rspamd_monitored_by_tag(mctx, cmd->cmd.monitored_change.tag);

		if (m != NULL) {
			rspamd_monitored_set_alive(m, cmd->cmd.monitored_change.alive);
			rep.reply.monitored_change.status = 1;
			msg_info_config("updated monitored status for %s: %s",
							cmd->cmd.monitored_change.tag,
							cmd->cmd.monitored_change.alive ? "alive" : "dead");
		}
		else {
			msg_err("cannot find monitored by tag: %*s", 32,
					cmd->cmd.monitored_change.tag);
			rep.reply.monitored_change.status = 0;
		}
	}

	if (write(fd, &rep, sizeof(rep)) != sizeof(rep)) {
		msg_err("cannot write reply to the control socket: %s",
				strerror(errno));
	}

	return TRUE;
}

void rspamd_worker_init_scanner(struct rspamd_worker *worker,
								struct ev_loop *ev_base,
								struct rspamd_dns_resolver *resolver,
								struct rspamd_lang_detector **plang_det)
{
	rspamd_stat_init(worker->srv->cfg, ev_base);
#ifdef WITH_HYPERSCAN
	rspamd_control_worker_add_cmd_handler(worker,
										  RSPAMD_CONTROL_HYPERSCAN_LOADED,
										  rspamd_worker_hyperscan_ready,
										  NULL);
	rspamd_control_worker_add_cmd_handler(worker,
										  RSPAMD_CONTROL_MULTIPATTERN_LOADED,
										  rspamd_worker_multipattern_ready,
										  NULL);
	rspamd_control_worker_add_cmd_handler(worker,
										  RSPAMD_CONTROL_REGEXP_MAP_LOADED,
										  rspamd_worker_regexp_map_ready,
										  NULL);
#endif
	rspamd_control_worker_add_cmd_handler(worker,
										  RSPAMD_CONTROL_LOG_PIPE,
										  rspamd_worker_log_pipe_handler,
										  worker->srv->cfg);
	rspamd_control_worker_add_cmd_handler(worker,
										  RSPAMD_CONTROL_MONITORED_CHANGE,
										  rspamd_worker_monitored_handler,
										  worker->srv->cfg);

	*plang_det = worker->srv->cfg->lang_det;
}

void rspamd_controller_store_saved_stats(struct rspamd_main *rspamd_main,
										 struct rspamd_config *cfg)
{
	struct rspamd_stat *stat;
	ucl_object_t *top, *sub;
	struct ucl_emitter_functions *efuncs;
	int i, fd;
	FILE *fp;
	char fpath[PATH_MAX];

	if (cfg->stats_file == NULL) {
		return;
	}

	rspamd_snprintf(fpath, sizeof(fpath), "%s.XXXXXXXX", cfg->stats_file);
	fd = g_mkstemp_full(fpath, O_WRONLY | O_TRUNC, 00644);

	if (fd == -1) {
		msg_err_config("cannot open for writing controller stats from %s: %s",
					   fpath, strerror(errno));
		return;
	}

	fp = fdopen(fd, "w");
	stat = rspamd_main->stat;

	top = ucl_object_typed_new(UCL_OBJECT);
	ucl_object_insert_key(top, ucl_object_fromint(stat->messages_scanned), "scanned", 0, false);
	ucl_object_insert_key(top, ucl_object_fromint(stat->messages_learned), "learned", 0, false);

	if (stat->messages_scanned > 0) {
		sub = ucl_object_typed_new(UCL_OBJECT);
		for (i = METRIC_ACTION_REJECT; i <= METRIC_ACTION_NOACTION; i++) {
			ucl_object_insert_key(sub,
								  ucl_object_fromint(stat->actions_stat[i]),
								  rspamd_action_to_str(i), 0, false);
		}
		ucl_object_insert_key(top, sub, "actions", 0, false);
	}

	ucl_object_insert_key(top,
						  ucl_object_fromint(stat->connections_count),
						  "connections", 0, false);
	ucl_object_insert_key(top,
						  ucl_object_fromint(stat->control_connections_count),
						  "control_connections", 0, false);

	efuncs = ucl_object_emit_file_funcs(fp);
	if (!ucl_object_emit_full(top, UCL_EMIT_JSON_COMPACT,
							  efuncs, NULL)) {
		msg_err_config("cannot write stats to %s: %s",
					   fpath, strerror(errno));

		unlink(fpath);
	}
	else {
		if (rename(fpath, cfg->stats_file) == -1) {
			msg_err_config("cannot rename stats from %s to %s: %s",
						   fpath, cfg->stats_file, strerror(errno));
		}
	}

	ucl_object_unref(top);
	fclose(fp);
	ucl_object_emit_funcs_free(efuncs);
}

static ev_timer rrd_timer;

void rspamd_controller_on_terminate(struct rspamd_worker *worker,
									struct rspamd_rrd_file *rrd)
{
	struct rspamd_abstract_worker_ctx *ctx;

	ctx = (struct rspamd_abstract_worker_ctx *) worker->ctx;
	rspamd_controller_store_saved_stats(worker->srv, worker->srv->cfg);

	if (rrd) {
		ev_timer_stop(ctx->event_loop, &rrd_timer);
		msg_info("closing rrd file: %s", rrd->filename);
		rspamd_rrd_close(rrd);
	}
}

static void
rspamd_controller_load_saved_stats(struct rspamd_main *rspamd_main,
								   struct rspamd_config *cfg)
{
	struct ucl_parser *parser;
	ucl_object_t *obj;
	const ucl_object_t *elt, *subelt;
	struct rspamd_stat *stat, stat_copy;
	int i;

	if (cfg->stats_file == NULL) {
		return;
	}

	if (access(cfg->stats_file, R_OK) == -1) {
		msg_err_config("cannot load controller stats from %s: %s",
					   cfg->stats_file, strerror(errno));
		return;
	}

	parser = ucl_parser_new(UCL_PARSER_SAFE_FLAGS);

	if (!ucl_parser_add_file(parser, cfg->stats_file)) {
		msg_err_config("cannot parse controller stats from %s: %s",
					   cfg->stats_file, ucl_parser_get_error(parser));
		ucl_parser_free(parser);

		return;
	}

	obj = ucl_parser_get_object(parser);
	ucl_parser_free(parser);

	stat = rspamd_main->stat;
	memcpy(&stat_copy, stat, sizeof(stat_copy));

	elt = ucl_object_lookup(obj, "scanned");

	if (elt != NULL && ucl_object_type(elt) == UCL_INT) {
		stat_copy.messages_scanned = ucl_object_toint(elt);
	}

	elt = ucl_object_lookup(obj, "learned");

	if (elt != NULL && ucl_object_type(elt) == UCL_INT) {
		stat_copy.messages_learned = ucl_object_toint(elt);
	}

	elt = ucl_object_lookup(obj, "actions");

	if (elt != NULL) {
		for (i = METRIC_ACTION_REJECT; i <= METRIC_ACTION_NOACTION; i++) {
			subelt = ucl_object_lookup(elt, rspamd_action_to_str(i));

			if (subelt && ucl_object_type(subelt) == UCL_INT) {
				stat_copy.actions_stat[i] = ucl_object_toint(subelt);
			}
		}
	}

	elt = ucl_object_lookup(obj, "connections_count");

	if (elt != NULL && ucl_object_type(elt) == UCL_INT) {
		stat_copy.connections_count = ucl_object_toint(elt);
	}

	elt = ucl_object_lookup(obj, "control_connections_count");

	if (elt != NULL && ucl_object_type(elt) == UCL_INT) {
		stat_copy.control_connections_count = ucl_object_toint(elt);
	}

	ucl_object_unref(obj);
	memcpy(stat, &stat_copy, sizeof(stat_copy));
}

struct rspamd_controller_periodics_cbdata {
	struct rspamd_worker *worker;
	struct rspamd_rrd_file *rrd;
	struct rspamd_stat *stat;
	ev_timer save_stats_event;
};

static void
rspamd_controller_rrd_update(EV_P_ ev_timer *w, int revents)
{
	struct rspamd_controller_periodics_cbdata *cbd =
		(struct rspamd_controller_periodics_cbdata *) w->data;
	struct rspamd_stat *stat;
	GArray ar;
	double points[METRIC_ACTION_MAX];
	GError *err = NULL;
	unsigned int i;

	g_assert(cbd->rrd != NULL);
	stat = cbd->stat;

	for (i = METRIC_ACTION_REJECT; i < METRIC_ACTION_MAX; i++) {
		points[i] = stat->actions_stat[i];
	}

	ar.data = (char *) points;
	ar.len = sizeof(points);

	if (!rspamd_rrd_add_record(cbd->rrd, &ar, rspamd_get_calendar_ticks(),
							   &err)) {
		msg_err("cannot update rrd file: %e", err);
		g_error_free(err);
	}

	/* Plan new event */
	ev_timer_again(EV_A_ w);
}

static void
rspamd_controller_stats_save_periodic(EV_P_ ev_timer *w, int revents)
{
	struct rspamd_controller_periodics_cbdata *cbd =
		(struct rspamd_controller_periodics_cbdata *) w->data;

	rspamd_controller_store_saved_stats(cbd->worker->srv, cbd->worker->srv->cfg);
	ev_timer_again(EV_A_ w);
}

void rspamd_worker_init_controller(struct rspamd_worker *worker,
								   struct rspamd_rrd_file **prrd)
{
	struct rspamd_abstract_worker_ctx *ctx;
	static const ev_tstamp rrd_update_time = 1.0;

	ctx = (struct rspamd_abstract_worker_ctx *) worker->ctx;
	rspamd_controller_load_saved_stats(worker->srv, worker->srv->cfg);

#ifdef WITH_HYPERSCAN
	/* Controller also needs hyperscan handlers for hot-swap support */
	rspamd_control_worker_add_cmd_handler(worker,
										  RSPAMD_CONTROL_HYPERSCAN_LOADED,
										  rspamd_worker_hyperscan_ready,
										  NULL);
	rspamd_control_worker_add_cmd_handler(worker,
										  RSPAMD_CONTROL_MULTIPATTERN_LOADED,
										  rspamd_worker_multipattern_ready,
										  NULL);
	rspamd_control_worker_add_cmd_handler(worker,
										  RSPAMD_CONTROL_REGEXP_MAP_LOADED,
										  rspamd_worker_regexp_map_ready,
										  NULL);
#endif

	if (worker->index == 0) {
		/* Enable periodics and other stuff */
		static struct rspamd_controller_periodics_cbdata cbd;
		const ev_tstamp save_stats_interval = 60; /* 1 minute */

		memset(&cbd, 0, sizeof(cbd));
		cbd.save_stats_event.data = &cbd;
		cbd.worker = worker;
		cbd.stat = worker->srv->stat;

		ev_timer_init(&cbd.save_stats_event,
					  rspamd_controller_stats_save_periodic,
					  save_stats_interval, save_stats_interval);
		ev_timer_start(ctx->event_loop, &cbd.save_stats_event);

		rspamd_map_watch(worker->srv->cfg, ctx->event_loop,
						 ctx->resolver, worker,
						 RSPAMD_MAP_WATCH_PRIMARY_CONTROLLER);

		if (prrd != NULL) {
			if (ctx->cfg->rrd_file && worker->index == 0) {
				GError *rrd_err = NULL;

				*prrd = rspamd_rrd_file_default(ctx->cfg->rrd_file, &rrd_err);

				if (*prrd) {
					cbd.rrd = *prrd;
					rrd_timer.data = &cbd;
					ev_timer_init(&rrd_timer, rspamd_controller_rrd_update,
								  rrd_update_time, rrd_update_time);
					ev_timer_start(ctx->event_loop, &rrd_timer);
				}
				else if (rrd_err) {
					msg_err("cannot load rrd from %s: %e", ctx->cfg->rrd_file,
							rrd_err);
					g_error_free(rrd_err);
				}
				else {
					msg_err("cannot load rrd from %s: unknown error",
							ctx->cfg->rrd_file);
				}
			}
			else {
				*prrd = NULL;
			}
		}

		if (!ctx->cfg->disable_monitored) {
			rspamd_worker_init_monitored(worker,
										 ctx->event_loop, ctx->resolver);
		}
	}
	else {
		rspamd_map_watch(worker->srv->cfg, ctx->event_loop,
						 ctx->resolver, worker, RSPAMD_MAP_WATCH_SCANNER);
	}
}

double
rspamd_worker_check_and_adjust_timeout(struct rspamd_config *cfg, double timeout)
{
	if (isnan(timeout)) {
		/* Use implicit timeout from cfg->task_timeout */
		timeout = cfg->task_timeout;
	}

	if (isnan(timeout)) {
		return timeout;
	}

	struct rspamd_symcache_timeout_result *tres = rspamd_symcache_get_max_timeout(cfg->cache);
	g_assert(tres != 0);

	if (tres->max_timeout > timeout) {
		msg_warn_config("configured task_timeout %.2f is less than maximum symbols cache timeout %.2f; "
						"some symbols can be terminated before checks",
						timeout, tres->max_timeout);
		GString *buf = g_string_sized_new(512);
		static const int max_displayed_items = 12;

		for (int i = 0; i < MIN(tres->nitems, max_displayed_items); i++) {
			if (i == 0) {
				rspamd_printf_gstring(buf, "%s(%.2f)",
									  rspamd_symcache_item_name((struct rspamd_symcache_item *) tres->items[i].item),
									  tres->items[i].timeout);
			}
			else {
				rspamd_printf_gstring(buf, "; %s(%.2f)",
									  rspamd_symcache_item_name((struct rspamd_symcache_item *) tres->items[i].item),
									  tres->items[i].timeout);
			}
		}
		msg_warn_config("list of top %d symbols by execution time: %v",
						(int) MIN(tres->nitems, max_displayed_items),
						buf);

		g_string_free(buf, TRUE);
	}

	rspamd_symcache_timeout_result_free(tres);

	/* TODO: maybe adjust timeout */
	return timeout;
}

ucl_object_t *
rspamd_worker_metrics_object(struct rspamd_config *cfg, struct rspamd_stat *stat, ev_tstamp uptime)
{
	rspamd_mempool_stat_t mem_st;
	memset(&mem_st, 0, sizeof(mem_st));
	rspamd_mempool_stat(&mem_st);

	ucl_object_t *top = ucl_object_typed_new(UCL_OBJECT);

	ucl_object_insert_key(top, ucl_object_fromstring(RVERSION), "version", 0, false);
	ucl_object_insert_key(top, ucl_object_fromstring(cfg->checksum), "config_id", 0, false);
	ucl_object_insert_key(top, ucl_object_fromdouble(uptime), "uptime", 0, false);
	ucl_object_insert_key(top, ucl_object_fromint(stat->messages_scanned), "scanned", 0, false);
	ucl_object_insert_key(top, ucl_object_fromint(stat->messages_learned), "learned", 0, false);

	gsize cnt = MAX_AVG_TIME_SLOTS;
	float sum = rspamd_sum_floats(stat->avg_time.avg_time, &cnt);

	ucl_object_insert_key(top,
						  ucl_object_fromdouble(cnt > 0 ? (double) sum / cnt : 0.0), "avg_scan_time", 0, false);

	unsigned spam = 0, ham = 0;

	if (stat->messages_scanned > 0) {
		ucl_object_t *sub = ucl_object_typed_new(UCL_OBJECT);
		for (int i = METRIC_ACTION_REJECT; i <= METRIC_ACTION_NOACTION; i++) {
			ucl_object_insert_key(sub,
								  ucl_object_fromint(stat->actions_stat[i]),
								  rspamd_action_to_str(i), 0, false);
			if (i < METRIC_ACTION_GREYLIST) {
				spam += stat->actions_stat[i];
			}
			else {
				ham += stat->actions_stat[i];
			}
		}
		ucl_object_insert_key(top, sub, "actions", 0, false);
	}

	ucl_object_insert_key(top, ucl_object_fromint(spam), "spam_count", 0, false);
	ucl_object_insert_key(top, ucl_object_fromint(ham), "ham_count", 0, false);
	ucl_object_insert_key(top,
						  ucl_object_fromint(stat->connections_count), "connections", 0, false);
	ucl_object_insert_key(top,
						  ucl_object_fromint(stat->control_connections_count),
						  "control_connections", 0, false);

	ucl_object_insert_key(top,
						  ucl_object_fromint(mem_st.pools_allocated), "pools_allocated", 0,
						  false);
	ucl_object_insert_key(top,
						  ucl_object_fromint(mem_st.pools_freed), "pools_freed", 0, false);
	ucl_object_insert_key(top,
						  ucl_object_fromint(mem_st.bytes_allocated), "bytes_allocated", 0,
						  false);
	ucl_object_insert_key(top,
						  ucl_object_fromint(
							  mem_st.chunks_allocated),
						  "chunks_allocated", 0, false);
	ucl_object_insert_key(top,
						  ucl_object_fromint(mem_st.shared_chunks_allocated),
						  "shared_chunks_allocated", 0, false);
	ucl_object_insert_key(top,
						  ucl_object_fromint(mem_st.chunks_freed), "chunks_freed", 0, false);
	ucl_object_insert_key(top,
						  ucl_object_fromint(
							  mem_st.oversized_chunks),
						  "chunks_oversized", 0, false);
	ucl_object_insert_key(top,
						  ucl_object_fromint(mem_st.fragmented_size), "fragmented", 0, false);

	return top;
}

rspamd_fstring_t *
rspamd_metrics_to_prometheus_string(const ucl_object_t *top)
{
	rspamd_fstring_t *output = rspamd_fstring_sized_new(1024);

	rspamd_printf_fstring(&output, "# HELP rspamd_build_info A metric with a constant '1' value "
								   "labeled by version from which rspamd was built.\n");
	rspamd_printf_fstring(&output, "# TYPE rspamd_build_info gauge\n");
	rspamd_printf_fstring(&output, "rspamd_build_info{version=\"%s\"} 1\n",
						  ucl_object_tostring(ucl_object_lookup(top, "version")));
	rspamd_printf_fstring(&output, "# HELP rspamd_config A metric with a constant '1' value "
								   "labeled by id of the current config.\n");
	rspamd_printf_fstring(&output, "# TYPE rspamd_config gauge\n");
	rspamd_printf_fstring(&output, "rspamd_config{id=\"%s\"} 1\n",
						  ucl_object_tostring(ucl_object_lookup(top, "config_id")));


	rspamd_metrics_add_double(&output, top,
							  "rspamd_scan_time_average",
							  "gauge",
							  "Average messages scan time.",
							  "avg_scan_time");
	rspamd_metrics_add_integer(&output, top,
							   "process_start_time_seconds",
							   "gauge",
							   "Start time of the process since unix epoch in seconds.",
							   "start_time");
	rspamd_metrics_add_integer(&output, top,
							   "rspamd_read_only",
							   "gauge",
							   "Whether the rspamd instance is read-only.",
							   "read_only");
	rspamd_metrics_add_integer(&output, top,
							   "rspamd_scanned_total",
							   "counter",
							   "Scanned messages.",
							   "scanned");
	rspamd_metrics_add_integer(&output, top,
							   "rspamd_learned_total",
							   "counter",
							   "Learned messages.",
							   "learned");
	rspamd_metrics_add_integer(&output, top,
							   "rspamd_spam_total",
							   "counter",
							   "Messages classified as spam.",
							   "spam_count");
	rspamd_metrics_add_integer(&output, top,
							   "rspamd_ham_total",
							   "counter",
							   "Messages classified as ham.",
							   "ham_count");
	rspamd_metrics_add_integer(&output, top,
							   "rspamd_connections",
							   "gauge",
							   "Active connections.",
							   "connections");
	rspamd_metrics_add_integer(&output, top,
							   "rspamd_control_connections_total",
							   "gauge",
							   "Control connections.",
							   "control_connections");
	rspamd_metrics_add_integer(&output, top,
							   "rspamd_pools_allocated",
							   "gauge",
							   "Pools allocated.",
							   "pools_allocated");
	rspamd_metrics_add_integer(&output, top,
							   "rspamd_pools_freed",
							   "gauge",
							   "Pools freed.",
							   "pools_freed");
	rspamd_metrics_add_integer(&output, top,
							   "rspamd_allocated_bytes",
							   "gauge",
							   "Bytes allocated.",
							   "bytes_allocated");
	rspamd_metrics_add_integer(&output, top,
							   "rspamd_chunks_allocated",
							   "gauge",
							   "Memory pools: current chunks allocated.",
							   "chunks_allocated");
	rspamd_metrics_add_integer(&output, top,
							   "rspamd_shared_chunks_allocated",
							   "gauge",
							   "Memory pools: current shared chunks allocated.",
							   "shared_chunks_allocated");
	rspamd_metrics_add_integer(&output, top,
							   "rspamd_chunks_freed",
							   "gauge",
							   "Memory pools: current chunks freed.",
							   "chunks_freed");
	rspamd_metrics_add_integer(&output, top,
							   "rspamd_chunks_oversized",
							   "gauge",
							   "Memory pools: current chunks oversized (needs extra allocation/fragmentation).",
							   "chunks_oversized");
	rspamd_metrics_add_integer(&output, top,
							   "rspamd_fragmented",
							   "gauge",
							   "Memory pools: fragmented memory waste.",
							   "fragmented");

	const ucl_object_t *acts_obj = ucl_object_lookup(top, "actions");

	if (acts_obj) {
		rspamd_printf_fstring(&output, "# HELP rspamd_actions_total Actions labelled by action type.\n");
		rspamd_printf_fstring(&output, "# TYPE rspamd_actions_total counter\n");
		for (int i = METRIC_ACTION_REJECT; i <= METRIC_ACTION_NOACTION; i++) {
			const char *str_act = rspamd_action_to_str(i);
			const ucl_object_t *act = ucl_object_lookup(acts_obj, str_act);

			if (act) {
				rspamd_printf_fstring(&output, "rspamd_actions_total{type=\"%s\"} %L\n",
									  str_act,
									  ucl_object_toint(act));
			}
			else {
				rspamd_printf_fstring(&output, "rspamd_actions_total{type=\"%s\"} 0\n",
									  str_act);
			}
		}
	}

	/* Must be finalized and freed by caller */
	return output;
}

gboolean
rspamd_worker_is_ssl_socket(struct rspamd_worker *worker, int fd)
{
	GList *cur;
	struct rspamd_worker_listen_socket *ls;

	if (worker == NULL || worker->cf == NULL) {
		return FALSE;
	}

	cur = worker->cf->listen_socks;

	while (cur) {
		ls = (struct rspamd_worker_listen_socket *) cur->data;

		if (ls->fd == fd) {
			return ls->is_ssl;
		}

		cur = g_list_next(cur);
	}

	return FALSE;
}

gboolean
rspamd_worker_has_ssl_socket(struct rspamd_worker *worker)
{
	struct rspamd_worker_bind_conf *bcf;

	if (worker == NULL || worker->cf == NULL) {
		return FALSE;
	}

	LL_FOREACH(worker->cf->bind_conf, bcf)
	{
		if (bcf->is_ssl) {
			return TRUE;
		}
	}

	return FALSE;
}

gboolean
rspamd_worker_is_unix_socket(struct rspamd_worker *worker, int fd)
{
	GList *cur;
	struct rspamd_worker_listen_socket *ls;

	if (worker == NULL || worker->cf == NULL) {
		return FALSE;
	}

	cur = worker->cf->listen_socks;

	while (cur) {
		ls = (struct rspamd_worker_listen_socket *) cur->data;

		if (ls->fd == fd) {
			return ls->addr != NULL &&
				   rspamd_inet_address_get_af(ls->addr) == AF_UNIX;
		}

		cur = g_list_next(cur);
	}

	return FALSE;
}

gboolean
rspamd_worker_addr_is_loopback(const rspamd_inet_addr_t *addr)
{
	int af;
	socklen_t slen;
	const struct sockaddr *sa;

	if (addr == NULL) {
		return FALSE;
	}

	af = rspamd_inet_address_get_af(addr);

	if (af == AF_UNIX) {
		/* Unix sockets are always local by definition */
		return TRUE;
	}

	sa = rspamd_inet_address_get_sa(addr, &slen);

	if (sa == NULL) {
		return FALSE;
	}

	if (af == AF_INET) {
		const struct sockaddr_in *sin = (const struct sockaddr_in *) sa;

		return (ntohl(sin->sin_addr.s_addr) & 0xff000000U) == 0x7f000000U;
	}
	else if (af == AF_INET6) {
		const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *) sa;

		if (IN6_IS_ADDR_LOOPBACK(&sin6->sin6_addr)) {
			return TRUE;
		}

		/*
		 * The accept path normally unwraps v4-mapped addresses, but be
		 * defensive and treat ::ffff:127.0.0.0/104 as loopback as well.
		 */
		if (IN6_IS_ADDR_V4MAPPED(&sin6->sin6_addr)) {
			uint32_t v4;

			memcpy(&v4, &sin6->sin6_addr.s6_addr[12], sizeof(v4));

			return (ntohl(v4) & 0xff000000U) == 0x7f000000U;
		}
	}

	/*
	 * Everything else, including link-local and site-local addresses, is
	 * reachable from other hosts and hence is NOT loopback.
	 */
	return FALSE;
}

/*
 * Try to find a human readable bind line that produced the given listen
 * address, so that the operator can grep for it in the configuration.
 */
static const char *
rspamd_worker_listen_bind_line(struct rspamd_worker *worker,
							   const rspamd_inet_addr_t *addr)
{
	struct rspamd_worker_bind_conf *bcf;
	unsigned int i;

	LL_FOREACH(worker->cf->bind_conf, bcf)
	{
		if (bcf->addrs == NULL) {
			continue;
		}

		for (i = 0; i < bcf->addrs->len; i++) {
			const rspamd_inet_addr_t *cur = g_ptr_array_index(bcf->addrs, i);

			if (rspamd_inet_address_port_equal(cur, addr)) {
				return bcf->bind_line ? bcf->bind_line : bcf->name;
			}
		}
	}

	return NULL;
}

void rspamd_worker_warn_file_shm_inputs(struct rspamd_worker *worker,
										const char *worker_name,
										gboolean enabled)
{
	GList *cur;
	GHashTable *seen;
	struct rspamd_worker_listen_socket *ls;
	const char *bind_line;
	char listener[512];

	if (!enabled || worker == NULL || worker->cf == NULL) {
		return;
	}

	if (worker_name == NULL) {
		worker_name = "unknown";
	}

	/* A wildcard bind resolves to both address families, warn once per line */
	seen = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);

	for (cur = worker->cf->listen_socks; cur != NULL; cur = g_list_next(cur)) {
		ls = (struct rspamd_worker_listen_socket *) cur->data;

		if (ls == NULL || ls->addr == NULL) {
			continue;
		}

		if (rspamd_inet_address_get_af(ls->addr) == AF_UNIX) {
			/* Access is limited by the filesystem permissions, that is fine */
			continue;
		}

		bind_line = rspamd_worker_listen_bind_line(worker, ls->addr);

		if (bind_line != NULL) {
			rspamd_snprintf(listener, sizeof(listener), "%s (bind_socket = \"%s\")",
							rspamd_inet_address_to_string_pretty(ls->addr),
							bind_line);
		}
		else {
			rspamd_snprintf(listener, sizeof(listener), "%s",
							rspamd_inet_address_to_string_pretty(ls->addr));
		}

		if (g_hash_table_contains(seen, listener)) {
			continue;
		}

		g_hash_table_insert(seen, g_strdup(listener), GINT_TO_POINTER(1));

		if (rspamd_worker_addr_is_loopback(ls->addr)) {
			msg_warn("SECURITY: worker %s accepts privileged File/Path/Shm "
					 "message source inputs on the TCP listener '%s'; any client "
					 "that can reach this port can make rspamd read arbitrary "
					 "files readable by the rspamd user. Prefer a unix socket "
					 "protected by filesystem permissions, or set "
					 "'allow_file_and_shm_inputs = false' in the worker section. "
					 "This option will default to false in the next major release",
					 worker_name, listener);
		}
		else {
			msg_err("SECURITY: worker %s accepts privileged File/Path/Shm "
					"message source inputs on the NON-LOOPBACK TCP listener '%s'; "
					"any client that can reach this port can make rspamd read "
					"arbitrary files readable by the rspamd user and disclose "
					"their content. Bind to a unix socket protected by filesystem "
					"permissions, or set 'allow_file_and_shm_inputs = false' in "
					"the worker section. This option will default to false in the "
					"next major release",
					worker_name, listener);
		}
	}

	g_hash_table_destroy(seen);
}
