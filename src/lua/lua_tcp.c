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
#include "lua_common.h"
#include "lua_thread_pool.h"
#include "libserver/ssl_util.h"
#include "utlist.h"
#include "unix-std.h"
#include <math.h>

static const char *M = "rspamd lua tcp";

/***
 * @module rspamd_tcp
 * Rspamd TCP module represents generic TCP asynchronous client available from LUA code.
 * This module hides all complexity: DNS resolving, sessions management, zero-copy
 * text transfers and so on under the hood. A read can work in the following modes:
 *
 * - partial mode (`partial = true`) calls the callback each time a chunk of data is available for read
 * - stop pattern mode (`stop_pattern` is a string) calls the callback once, as soon as the pattern is found in the data
 *   read so far; the callback gets the data in front of the pattern, the pattern itself is stripped, and the bytes
 *   after it stay buffered for the next read handler. The pattern must be a (non empty) string
 * - otherwise the callback is called once with the first chunk that has been read (NOT with all the data the peer
 *   sends: use a stop pattern or the partial mode if the reply can be longer than one read)
 *
 * The default timeout of IO operations is 5 seconds.
 *
 * Callbacks contract:
 *
 * - read callbacks (`callback` of a request that reads, `add_read`) are called as `callback(err, data, conn)`.
 *   On success `err` is nil and `data` is an `rspamd_text` that is valid **only during the callback**: copy it
 *   (e.g. with `tostring`) if it is needed later. On a failure `err` is a string, `data` is nil
 * - write callbacks (`callback` of a request with `read = false`, `add_write`) are called as `callback(nil, conn)`
 *   when the data has been written and as `callback(err, nil, conn)` on a failure (note the different number of arguments)
 * - `on_connect` is called as `on_connect(conn)` once the connection is established
 * - `on_error` is called as `on_error(err, conn)` for connect-phase failures only
 * - a callback may call any method of `conn`, e.g. add more handlers or `close`. Once a connection has been
 *   closed, handlers still queued are dropped and never called. On a fatal error every handler queued at that
 *   moment gets the error, handlers that the callbacks add meanwhile are dropped without being called
 * - `conn` is a weak handle: it does not keep the connection alive. When the connection is over (closed or
 *   finished), a handle that Lua code has kept is dead: `close` does nothing, `add_read` and `add_write`
 *   return `false, "connection is closed"`, `shift_callback` and `starttls` raise an error
 * - `conn:close()` called from outside the callbacks of the connection (e.g. from a timer) finishes the
 *   connection at once
 * @example
local logger = require "rspamd_logger"
local tcp = require "rspamd_tcp"

rspamd_config.SYM = function(task)

    local function cb(err, data)
        logger.infox('err: %1, data: %2', err, tostring(data))
    end

    tcp.request({
    	task = task,
    	host = "google.com",
    	port = 80,
    	data = {"GET / HTTP/1.0\r\n", "Host: google.com\r\n", "\r\n"},
    	callback = cb})
end

-- New TCP syntax test
rspamd_config:register_symbol({
  name = 'TCP_TEST',
  type = "normal",
  callback = function(task)
    local logger = require "rspamd_logger"
    local function rcpt_done_cb(err, data, conn)
      logger.errx(task, 'RCPT: got reply: %s, error: %s', data, err)
      conn:close()
    end
    local function rcpt_cb(err, conn)
      logger.errx(task, 'written rcpt, error: %s', err)
      conn:add_read(rcpt_done_cb, '\r\n')
    end
    local function from_done_cb(err, data, conn)
      logger.errx(task, 'FROM: got reply: %s, error: %s', data, err)
      conn:add_write(rcpt_cb, 'RCPT TO: <test@yandex.ru>\r\n')
    end
    local function from_cb(err, conn)
      logger.errx(task, 'written from, error: %s', err)
      conn:add_read(from_done_cb, '\r\n')
    end
    local function hello_done_cb(err, data, conn)
      logger.errx(task, 'HELO: got reply: %s, error: %s', data, err)
      conn:add_write(from_cb, 'MAIL FROM: <>\r\n')
    end
    local function hello_cb(err, conn)
      logger.errx(task, 'written hello, error: %s', err)
      conn:add_read(hello_done_cb, '\r\n')
    end
    local function init_cb(err, data, conn)
      logger.errx(task, 'got reply: %s, error: %s', data, err)
      conn:add_write(hello_cb, 'HELO example.com\r\n')
    end
    tcp.request{
      task = task,
      callback = init_cb,
      stop_pattern = '\r\n',
      host = 'mx.yandex.ru',
      port = 25
    }
  end,
  priority = 10,
})
 */

LUA_FUNCTION_DEF(tcp, request);

/***
 * @function rspamd_tcp.connect_sync()
 *
 * Creates pseudo-synchronous TCP connection.
 * Each method of the connection requiring IO, becomes a yielding point,
 * i.e. current thread Lua thread is get suspended and resumes as soon as IO is done
 *
 * This class represents low-level API, using of "lua_tcp_sync" module is recommended.
 *
 * @example

local rspamd_tcp = require "rspamd_tcp"
local logger = require "rspamd_logger"

local function http_simple_tcp_symbol(task)

    local err
    local is_ok, connection = rspamd_tcp.connect_sync {
      task = task,
      host = '127.0.0.1',
      timeout = 20,
      port = 18080,
    }

    is_ok, err = connection:write('GET /request_sync HTTP/1.1\r\nConnection: keep-alive\r\n\r\n')

    logger.errx(task, 'write %1, %2', is_ok, err)
    if not is_ok then
      logger.errx(task, 'write error: %1', err)
    end

    local data
    is_ok, data = connection:read_once();

    logger.errx(task, 'read_once: is_ok: %1, data: %2', is_ok, data)

    is_ok, err = connection:write("POST /request2 HTTP/1.1\r\n\r\n")
    logger.errx(task, 'write[2] %1, %2', is_ok, err)

    is_ok, data = connection:read_once();
    logger.errx(task, 'read_once[2]: is_ok %1, data: %2', is_ok, data)

    connection:close()
end

rspamd_config:register_symbol({
  name = 'SIMPLE_TCP_TEST',
  score = 1.0,
  callback = http_simple_tcp_symbol,
  -- connect_sync and the connection methods yield: they need a coroutine
  flags = 'coro',
})
 *
 */
LUA_FUNCTION_DEF(tcp, connect_sync);

/***
 * @method tcp:close()
 *
 * Closes TCP connection; queued handlers are dropped, it is safe to call it from anywhere
 * and on a dead handle (no-op)
 */
LUA_FUNCTION_DEF(tcp, close);

/***
 * @method tcp:add_read(callback, [pattern])
 *
 * Adds new read event to the tcp connection
 * @param {function} callback `function(err, data, conn)` to be called when data is read; `data` (rspamd_text) is valid during the callback only
 * @param {string} pattern optional stop pattern (stripped from the data passed to the callback)
 * @return {boolean} false and an error message if the connection is closed (nothing is queued then)
 */
LUA_FUNCTION_DEF(tcp, add_read);

/***
 * @method tcp:add_write(callback, data)
 *
 * Adds new write event to the tcp connection
 * @param {function} optional callback `function(err, conn)` (`function(err, nil, conn)` on a failure) to be called when data is completely written
 * @param {table/string/text} data to send to a remote server; an empty string or table is legal (nothing is sent,
 * the callback is called), data of another type is rejected
 * A text passed as data is kept alive by the connection until it is closed. A text that is a
 * view of other memory (`text:sub()`, `text:span()`, `rspamd_text.fromstring(s, true)`) does not
 * keep its parent alive: the parent must outlive the request (views into the data of the task
 * are fine for requests bound to that task).
 * @return {boolean} false if the data has been rejected or the connection is closed, (the error message is
 * returned in the latter case); nothing is queued then
 */
LUA_FUNCTION_DEF(tcp, add_write);

/***
 * @method tcp:shift_callback()
 *
 * Shifts the current callback and go to the next one (if any). When called from a callback, the handler
 * being served is the one that gets shifted, and the next one is processed after the callback returns.
 * Raises an error on a dead handle
 */
LUA_FUNCTION_DEF(tcp, shift_callback);

/***
 * @method tcp:starttls([no_verify])
 *
 * Starts tls connection on an established plain connection (e.g. after the peer has agreed to STARTTLS).
 * The handshake runs in the background (under the connect timeout); handlers queued after this call are served
 * once it is done, and a failed handshake is reported to them as an `ssl error: ...`.
 *
 * A handshake that fails is reported as `ssl error: ...` to the handlers queued when the running callback
 * returns (the one added right after this call is among them), and the connection is closed then, whether the
 * failure is found at once or later by the event loop. Without any handler queued the connection is just
 * closed. The callback that calls `starttls` is not called from inside this method; a `partial` read handler,
 * which stays queued, gets the error after it has returned, like the other handlers.
 *
 * Two cases differ. If the method is called from outside of the callbacks of this connection (a stored
 * handle used from a timer), the queued handlers get the error before the method returns, and the connection
 * is closed when it returns. If it is called from a callback that reports a fatal error of this connection,
 * the connection is being torn down already: no handler gets the error and only the result tells it.
 *
 * It raises an error (and does nothing) only on misuse: if the connection is closed or not established yet, if
 * TLS is already started or has failed, and if the connection has plaintext that has been received but not
 * delivered to a read handler yet (e.g. the peer has sent more data right after the "ready" line: that is a
 * protocol violation, and the data would otherwise be taken for protected data). Note that data delivered to a
 * `partial` read callback is not buffered, so it cannot be told apart.
 * @param {boolean} no_verify true to skip the verification of the peer certificate (also implied by the
 * `ssl_noverify` flag of the request)
 * @return {boolean, string} `true` if the handshake has been started; `false` and the error (`ssl error: ...`)
 * if it has failed at once (the same error is reported to the queued handlers, so callers that do not look at
 * the result are still told by their next handler)
 */
LUA_FUNCTION_DEF(tcp, starttls);

static int lua_tcp_gc(lua_State *L);

static const struct luaL_reg tcp_libf[] = {
	LUA_INTERFACE_DEF(tcp, request),
	{"new", lua_tcp_request},
	{"connect", lua_tcp_request},
	{"connect_sync", lua_tcp_connect_sync},
	{NULL, NULL}};

static const struct luaL_reg tcp_libm[] = {
	LUA_INTERFACE_DEF(tcp, close),
	LUA_INTERFACE_DEF(tcp, add_read),
	LUA_INTERFACE_DEF(tcp, add_write),
	LUA_INTERFACE_DEF(tcp, shift_callback),
	LUA_INTERFACE_DEF(tcp, starttls),
	{"__gc", lua_tcp_gc},
	{"__tostring", rspamd_lua_class_tostring},
	{NULL, NULL}};

/***
 * @method tcp:close()
 *
 * Closes TCP connection. An operation that another coroutine is waiting for
 * returns `false, "connection is closed"`, on the next iteration of the event
 * loop
 */
LUA_FUNCTION_DEF(tcp_sync, close);

/***
 * @method read_once()
 *
 * Performs one read operation. If syscall returned with EAGAIN/EINT,
 * restarts the operation, so it always returns either data or error.
 * Returns `true, data` or `false, error`; `false, "connection is closed"`
 * after `close`.
 */
LUA_FUNCTION_DEF(tcp_sync, read_once);

/***
 * @method eof()
 *
 * True if last IO operation ended with EOF, i.e. endpoint closed connection
 */
LUA_FUNCTION_DEF(tcp_sync, eof);

/***
 * @method shutdown()
 *
 * Half-shutdown TCP connection: returns `true` or `false, error`
 */
LUA_FUNCTION_DEF(tcp_sync, shutdown);

/***
 * @method write()
 *
 * Writes data into the stream. If syscall returned with EAGAIN/EINT
 * restarts the operation. If performs write() until all the passed
 * data is written completely. Returns `true` or `false, error`.
 * Data is a string, `rspamd_text` or a table of them (anything else raises
 * an error); empty data is written at once, with no IO.
 * A text passed as data is kept alive by the connection until it is closed. A text that is a
 * view of other memory (`text:sub()`, `text:span()`, `rspamd_text.fromstring(s, true)`) does not
 * keep its parent alive: the parent must outlive the request (views into the data of the task
 * are fine for requests bound to that task).
 */
LUA_FUNCTION_DEF(tcp_sync, write);

LUA_FUNCTION_DEF(tcp_sync, gc);

static void lua_tcp_sync_session_dtor(gpointer ud);

static const struct luaL_reg tcp_sync_libm[] = {
	LUA_INTERFACE_DEF(tcp_sync, close),
	LUA_INTERFACE_DEF(tcp_sync, read_once),
	LUA_INTERFACE_DEF(tcp_sync, write),
	LUA_INTERFACE_DEF(tcp_sync, eof),
	LUA_INTERFACE_DEF(tcp_sync, shutdown),
	{"__gc", lua_tcp_sync_gc},
	{"__tostring", rspamd_lua_class_tostring},
	{NULL, NULL}};

struct lua_tcp_read_handler {
	char *stop_pattern;
	unsigned int plen;
	int cbref;
	/* Buffered bytes already searched for the stop pattern */
	gsize scanned;
};

/*
 * Data buffered while waiting for a stop pattern: a peer that never sends
 * it must not grow the buffer until the timeout
 */
#define LUA_TCP_MAX_READ_BUFFER (16 * 1024 * 1024)

struct lua_tcp_write_handler {
	struct iovec *iov;
	unsigned int iovlen;
	int cbref;
	gsize pos;
	gsize total_bytes;
};

enum lua_tcp_handler_type {
	LUA_WANT_WRITE = 0,
	LUA_WANT_READ,
	LUA_WANT_CONNECT
};

struct lua_tcp_handler {
	union {
		struct lua_tcp_read_handler r;
		struct lua_tcp_write_handler w;
	} h;
	enum lua_tcp_handler_type type;
};

/*
 * Something a request must release when it is done: either a buffer to free
 * through `dtor`, or (lua_ref != 0) a registry reference that keeps a Lua
 * object, whose memory the request sends, alive
 */
struct lua_tcp_dtor {
	rspamd_mempool_destruct_t dtor;
	void *data;
	struct lua_tcp_dtor *next;
	int lua_ref;
};

#define LUA_TCP_FLAG_PARTIAL (1u << 0u)
#define LUA_TCP_FLAG_SHUTDOWN (1u << 2u)
#define LUA_TCP_FLAG_CONNECTED (1u << 3u)
#define LUA_TCP_FLAG_FINISHED (1u << 4u)
#define LUA_TCP_FLAG_SYNC (1u << 5u)
#define LUA_TCP_FLAG_RESOLVED (1u << 6u)
#define LUA_TCP_FLAG_SSL (1u << 7u)
#define LUA_TCP_FLAG_SSL_NOVERIFY (1u << 8u)
#define LUA_TCP_FLAG_FIN_RELEASED (1u << 9u)
/* A Lua handle (tcp_sync userdata) owns the connection object */
#define LUA_TCP_FLAG_HANDLE (1u << 10u)
/* The upstream has already been charged with a failure for this connection */
#define LUA_TCP_FLAG_UP_FAILED (1u << 11u)
/* A TLS handshake has failed in `starttls`: the plain stream is not usable */
#define LUA_TCP_FLAG_TLS_FAILED (1u << 12u)

/* Empty write handlers completed inline in a row before deferring to the loop */
#define LUA_TCP_MAX_INLINE_PLAN_DEPTH 32

#undef TCP_DEBUG_REFS
#ifdef TCP_DEBUG_REFS
#define TCP_RETAIN(x)                                                    \
	do {                                                                 \
		msg_info("retain ref %p, refcount: %d", (x), (x)->ref.refcount); \
		REF_RETAIN(x);                                                   \
	} while (0)

#define TCP_RELEASE(x)                                                    \
	do {                                                                  \
		msg_info("release ref %p, refcount: %d", (x), (x)->ref.refcount); \
		REF_RELEASE(x);                                                   \
	} while (0)
#else
#define TCP_RETAIN(x) REF_RETAIN(x)
#define TCP_RELEASE(x) REF_RELEASE(x)
#endif

/*
 * The `rspamd{tcp}` userdata handed to the callbacks. It does NOT own the
 * connection: the pointer is reset to NULL when the connection is destroyed
 * (lua_tcp_fin), so a handle kept by Lua code beyond the lifetime of the
 * connection is just a dead handle. The pointer MUST stay the first member:
 * `*(struct lua_tcp_cbdata **) ud` is how the handle is accessed.
 */
struct lua_tcp_handle {
	struct lua_tcp_cbdata *cbd;
	struct lua_tcp_handle *prev, *next;
};

struct lua_tcp_cbdata {
	struct rspamd_async_session *session;
	struct rspamd_async_event *async_ev;
	struct ev_loop *event_loop;
	rspamd_inet_addr_t *addr;
	GByteArray *in;
	GQueue *handlers;
	int fd;
	int connect_cb;
	int error_cbref;
	unsigned int port;
	unsigned int flags;
	char tag[MEMPOOL_UID_LEN + 1];
	struct rspamd_io_ev ev;
	/* Sync mode: fails the operation that `close` has found pending */
	ev_timer close_ev;
	struct lua_tcp_dtor *dtors;
	ref_entry_t ref;
	struct rspamd_task *task;
	struct rspamd_symcache_dynamic_item *item;
	struct thread_entry *thread;
	guint64 thread_generation;
	struct rspamd_config *cfg;
	struct rspamd_ssl_connection *ssl_conn;
	char *hostname;
	struct upstream *up;
	double connect_timeout;
	double read_timeout;
	double write_timeout;
	gboolean use_deduction;
	/* Set only when the peer has really closed the stream (read returned 0) */
	gboolean eof;
	/* Bumped by lua_tcp_shift_handler: lets dispatchers see a callback shifting */
	unsigned int shift_gen;
	/* Nesting of lua_tcp_plan_handler_event, bounds inline completions */
	unsigned int plan_depth;
	/* Lua callbacks being run now: shift_callback must not plan inside them */
	unsigned int cb_depth;
	/*
	 * Bytes at the beginning of `in` that are being delivered to a read
	 * callback right now (stop pattern mode keeps them in the buffer until the
	 * callback returns); everything after them is unread plaintext
	 */
	gsize in_delivered;
	/* Live `rspamd{tcp}` handles of this connection (intrusive list) */
	struct lua_tcp_handle *handles;
	/*
	 * Failure of the TLS handshake detected synchronously by `starttls`, not
	 * delivered yet: the queued handlers get it when the running callback
	 * returns (lua_tcp_plan_handler_event)
	 */
	char *pending_err;
};

#define IS_SYNC(c) (((c)->flags & LUA_TCP_FLAG_SYNC) != 0)

#define msg_debug_tcp(...) rspamd_conditional_debug_fast(NULL, cbd->addr,                            \
														 rspamd_lua_tcp_log_id, "lua_tcp", cbd->tag, \
														 G_STRFUNC,                                  \
														 __VA_ARGS__)

INIT_LOG_MODULE(lua_tcp)

static void lua_tcp_handler(int fd, short what, gpointer ud);
static void lua_tcp_deliver_pending_error(struct lua_tcp_cbdata *cbd);
static void lua_tcp_plan_handler_event(struct lua_tcp_cbdata *cbd,
									   gboolean can_read, gboolean can_write);
static gboolean lua_tcp_shift_handler(struct lua_tcp_cbdata *cbd);
static void lua_tcp_release_item(struct lua_tcp_cbdata *cbd);

/*
 * Finaliser of the session event of a sync connection. The event is gone and
 * must be forgotten; the object itself belongs to its Lua handle.
 *
 * The connection removes the event itself once it is idle (lua_tcp_maybe_free,
 * on a session that is not blocked), so nothing waits on it then. A cleanup of
 * the session (the task has timed out or is being destroyed) calls it with the
 * session blocked, and then an operation can be pending: the session does not
 * wait for it any more, so it is cancelled. Its coroutine is terminated, as it
 * would be when its task is destroyed, and what the operation holds is
 * dropped. The connection is closed, as the stream is left in an unknown state
 */
static void
lua_tcp_sync_event_finalyser(gpointer arg)
{
	struct lua_tcp_cbdata *cbd = (struct lua_tcp_cbdata *) arg;
	struct thread_entry *thread = cbd->thread;
	guint64 generation = cbd->thread_generation;

	cbd->async_ev = NULL;

	if (thread == NULL || !rspamd_session_blocked(cbd->session)) {
		return;
	}

	msg_debug_tcp("session cleanup cancels the pending sync operation");

	/* Nothing fires for the operation any more, and no other one can start */
	cbd->thread = NULL;
	cbd->flags |= LUA_TCP_FLAG_FINISHED;

	if (cbd->fd != -1) {
		rspamd_ev_watcher_stop(cbd->event_loop, &cbd->ev);
		close(cbd->fd);
		cbd->fd = -1;
	}

	/* Armed by `close` called while the operation is pending */
	ev_timer_stop(cbd->event_loop, &cbd->close_ev);

	while (lua_tcp_shift_handler(cbd)) {}

	/*
	 * The counter held while a host name is resolved and connected to. The
	 * session is blocked: no dependent symbol is started from here
	 */
	lua_tcp_release_item(cbd);

	/*
	 * A dead entry is done with, a recycled one serves somebody else. The
	 * termination can run Lua code (a coroutine of another task gives the
	 * counter of its symbol back, which can start its dependent symbols): that
	 * code finds the connection closed through a stored handle, and the
	 * reference of the operation keeps it alive until the release below
	 */
	if (thread->state == LUA_THREAD_YIELDED && thread->generation == generation) {
		lua_thread_pool_terminate_entry_full(thread->pool, thread, G_STRLOC, true);
	}

	/* Balances the retain taken at the yield */
	lua_thread_pool_release_entry(thread);
	/* The reference of the operation: this may free the connection */
	TCP_RELEASE(cbd);
}

/* Runs the destructors/unrefs of a request, `L` is any thread of the main state */
static void
lua_tcp_free_dtors(lua_State *L, struct lua_tcp_dtor *dtors)
{
	struct lua_tcp_dtor *dtor, *dttmp;

	LL_FOREACH_SAFE(dtors, dtor, dttmp)
	{
		if (dtor->lua_ref != 0) {
			if (L) {
				luaL_unref(L, LUA_REGISTRYINDEX, dtor->lua_ref);
			}
		}
		else {
			dtor->dtor(dtor->data);
		}

		g_free(dtor);
	}
}

static const double default_tcp_timeout = 5.0;

static struct rspamd_dns_resolver *
lua_tcp_global_resolver(struct ev_loop *ev_base,
						struct rspamd_config *cfg)
{
	static struct rspamd_dns_resolver *global_resolver;

	if (cfg && cfg->dns_resolver) {
		return cfg->dns_resolver;
	}

	if (global_resolver == NULL) {
		global_resolver = rspamd_dns_resolver_init(NULL, ev_base, cfg);
	}

	return global_resolver;
}

/* Releases everything a (detached) handler owns and frees it */
static void
lua_tcp_free_handler(struct lua_tcp_cbdata *cbd, struct lua_tcp_handler *hdl)
{
	if (hdl->type == LUA_WANT_READ) {
		msg_debug_tcp("switch from read handler %d", hdl->h.r.cbref);
		if (hdl->h.r.cbref && hdl->h.r.cbref != -1) {
			luaL_unref(cbd->cfg->lua_state, LUA_REGISTRYINDEX, hdl->h.r.cbref);
		}

		if (hdl->h.r.stop_pattern) {
			g_free(hdl->h.r.stop_pattern);
		}
	}
	else if (hdl->type == LUA_WANT_WRITE) {
		msg_debug_tcp("switch from write handler %d", hdl->h.w.cbref);
		if (hdl->h.w.cbref && hdl->h.w.cbref != -1) {
			luaL_unref(cbd->cfg->lua_state, LUA_REGISTRYINDEX, hdl->h.w.cbref);
		}

		if (hdl->h.w.iov) {
			g_free(hdl->h.w.iov);
		}
	}
	else {
		msg_debug_tcp("removing connect handler");
		/* LUA_WANT_CONNECT: it doesn't allocate anything, nothing to do here */
	}

	g_free(hdl);
}

static gboolean
lua_tcp_shift_handler(struct lua_tcp_cbdata *cbd)
{
	struct lua_tcp_handler *hdl;

	hdl = g_queue_pop_head(cbd->handlers);

	if (hdl == NULL) {
		/* We are done */
		return FALSE;
	}

	cbd->shift_gen++;
	lua_tcp_free_handler(cbd, hdl);

	return TRUE;
}

/* Makes the `rspamd{tcp}` handles that Lua code still keeps dead */
static void
lua_tcp_detach_handles(struct lua_tcp_cbdata *cbd)
{
	while (cbd->handles) {
		struct lua_tcp_handle *h = cbd->handles;

		DL_DELETE(cbd->handles, h);
		h->cbd = NULL;
		h->prev = h->next = NULL;
	}
}

static void
lua_tcp_fin(gpointer arg)
{
	struct lua_tcp_cbdata *cbd = (struct lua_tcp_cbdata *) arg;
	struct rspamd_task *task = cbd->task;
	/*
	 * The connection still holds the async counter of the symbol only when a
	 * session cleanup cancels an async connection: lua_tcp_maybe_free gives
	 * it back before it finishes the connection
	 */
	struct rspamd_symcache_dynamic_item *item = cbd->item;

	cbd->item = NULL;

	if (IS_SYNC(cbd) && cbd->task) {
		/*
		pointer is now becoming invalid, we should remove registered destructor,
		all the necessary steps are done here
		*/
		rspamd_mempool_replace_destructor(cbd->task->task_pool,
										  lua_tcp_sync_session_dtor, cbd, NULL);
	}

	msg_debug_tcp("finishing TCP %s connection", IS_SYNC(cbd) ? "sync" : "async");

	/* Handles that Lua code still keeps must not point to the freed object */
	lua_tcp_detach_handles(cbd);

	if (cbd->connect_cb != -1) {
		luaL_unref(cbd->cfg->lua_state, LUA_REGISTRYINDEX, cbd->connect_cb);
	}

	if (cbd->error_cbref != -1) {
		luaL_unref(cbd->cfg->lua_state, LUA_REGISTRYINDEX, cbd->error_cbref);
		cbd->error_cbref = -1;
	}

	if (cbd->ssl_conn) {
		/* TODO: postpone close in case ssl is used ! */
		rspamd_ssl_connection_free(cbd->ssl_conn);
	}

	/*
	 * Stop the watchers whether or not the descriptor is still open: a
	 * connection closed from a callback may have been rearmed afterwards
	 */
	if (cbd->event_loop) {
		rspamd_ev_watcher_stop(cbd->event_loop, &cbd->ev);
		/* Armed by `close` of a sync connection; a no-op on a zeroed watcher */
		ev_timer_stop(cbd->event_loop, &cbd->close_ev);
	}

	if (cbd->fd != -1) {
		close(cbd->fd);
		cbd->fd = -1;
	}

	if (cbd->addr) {
		rspamd_inet_address_free(cbd->addr);
	}

	if (cbd->up) {
		rspamd_upstream_unref(cbd->up);
	}

	while (lua_tcp_shift_handler(cbd)) {}
	g_queue_free(cbd->handlers);

	lua_tcp_free_dtors(cbd->cfg ? cbd->cfg->lua_state : NULL, cbd->dtors);
	cbd->dtors = NULL;

	g_byte_array_unref(cbd->in);
	g_free(cbd->hostname);
	g_free(cbd->pending_err);
	g_free(cbd);

	if (item) {
		/*
		 * Given back once nothing can reach the connection. The task is alive
		 * while its session is cleaned up, and the symbol cache starts no
		 * dependent symbol from a session that is being cleaned up
		 */
		rspamd_symcache_item_async_dec_check(task, item, M);
	}
}

/*
 * Returns the connection of a `rspamd{tcp}` handle, or NULL if the handle is
 * dead, i.e. the connection has been destroyed (a wrong argument type raises
 * an error). Every method must handle NULL.
 */
static struct lua_tcp_cbdata *
lua_check_tcp(lua_State *L, int pos)
{
	void *ud = rspamd_lua_check_udata(L, pos, rspamd_tcp_classname);
	luaL_argcheck(L, ud != NULL, pos, "'tcp' expected");
	return ud ? *((struct lua_tcp_cbdata **) ud) : NULL;
}

/* Pushes a new weak `rspamd{tcp}` handle of the connection */
static void
lua_tcp_push_handle(lua_State *L, struct lua_tcp_cbdata *cbd)
{
	struct lua_tcp_handle *h;

	h = lua_newuserdata(L, sizeof(*h));
	h->cbd = cbd;
	h->prev = h->next = NULL;
	rspamd_lua_setclass(L, rspamd_tcp_classname, -1);
	DL_PREPEND(cbd->handles, h);
}

static int
lua_tcp_gc(lua_State *L)
{
	struct lua_tcp_handle *h = rspamd_lua_check_udata_maybe(L, 1, rspamd_tcp_classname);

	if (h && h->cbd) {
		DL_DELETE(h->cbd->handles, h);
		h->cbd = NULL;
		h->prev = h->next = NULL;
	}

	return 0;
}

/*
 * Releases the symcache item of the connection. Dependent symbols may run
 * synchronously from the call and use the connection (through a handle that
 * Lua code has stored), so the pointer is cleared before the call.
 */
static void
lua_tcp_release_item(struct lua_tcp_cbdata *cbd)
{
	struct rspamd_symcache_dynamic_item *item = cbd->item;

	if (item) {
		cbd->item = NULL;
		rspamd_symcache_item_async_dec_check(cbd->task, item, M);
	}
}

static void
lua_tcp_maybe_free(struct lua_tcp_cbdata *cbd)
{
	if (IS_SYNC(cbd)) {
		/*
		 * in this mode, we don't remove object, we only remove the event
		 * Object is owned by lua and will be destroyed on __gc()
		 */
		gboolean dying = !(cbd->flags & LUA_TCP_FLAG_HANDLE);

		if (dying) {
			/*
			 * The connection has failed before the Lua handle was created,
			 * or the handle is already collected: nobody is going to call
			 * __gc for it. Nothing must reach the object from now on, as
			 * releasing the item may run other symbols
			 */
			cbd->flags |= LUA_TCP_FLAG_FINISHED;
			lua_tcp_detach_handles(cbd);
		}

		if (!dying) {
			/*
			 * The handle is alive, so the object must survive, but the calls
			 * below run other code (dependent symbols, the finalisation of the
			 * task, postfilters) that may collect the handle if it is no
			 * longer reachable: __gc frees the object when it sees no
			 * references. Hold one across the calls (a raw counter, as a
			 * release would enter this function again)
			 */
			cbd->ref.refcount++;
		}

		lua_tcp_release_item(cbd);

		/*
		 * The connection is idle: its event goes, the next operation registers
		 * another one (lua_tcp_sync_op_start). An operation started by the
		 * code run above, through a handle stored by Lua code, keeps it. The
		 * removal itself may run more code (the task goes on when this was its
		 * last event), which may start an operation and register a new event:
		 * only the event removed here is forgotten
		 */
		if (cbd->async_ev && cbd->thread == NULL) {
			struct rspamd_async_event *ev = cbd->async_ev;

			rspamd_session_remove_event(cbd->session, lua_tcp_sync_event_finalyser, cbd);

			if (cbd->async_ev == ev) {
				/* A session that is being cleaned up or destroyed ignores the removal */
				cbd->async_ev = NULL;
			}
		}

		if (dying) {
			lua_tcp_fin(cbd);
		}
		else if (--cbd->ref.refcount == 0 && !(cbd->flags & LUA_TCP_FLAG_HANDLE)) {
			/* The handle was collected in a call above and deferred to us */
			cbd->flags |= LUA_TCP_FLAG_FINISHED;
			lua_tcp_detach_handles(cbd);
			lua_tcp_fin(cbd);
		}
	}
	else {
		/* The object is going away: see above */
		cbd->flags |= LUA_TCP_FLAG_FINISHED;
		lua_tcp_detach_handles(cbd);
		lua_tcp_release_item(cbd);

		if (cbd->async_ev) {
			rspamd_session_remove_event(cbd->session, lua_tcp_fin, cbd);
		}
		else {
			lua_tcp_fin(cbd);
		}
	}
}

/*
 * Drop the connection ownership reference (created by REF_INIT_RETAIN in the
 * request constructor) exactly once. Termination is detected via sticky flags
 * (LUA_TCP_FLAG_FINISHED set by the `close` method or by draining the
 * handlers queue), so several call sites can observe the same termination:
 * e.g. the check inside lua_tcp_push_data and the one in lua_tcp_handler
 * after the write helper returns. Without this guard the reference is
 * released twice, leading to a premature free and use-after-free on the
 * remaining releases.
 */
static void
lua_tcp_release_conn(struct lua_tcp_cbdata *cbd)
{
	if (IS_SYNC(cbd)) {
		/*
		 * A sync connection has no ownership reference to drop: every
		 * operation holds its own reference, which is released when the
		 * waiting coroutine is resumed
		 */
		return;
	}

	if (cbd->flags & LUA_TCP_FLAG_FIN_RELEASED) {
		msg_debug_tcp("connection reference is already released");

		return;
	}

	cbd->flags |= LUA_TCP_FLAG_FIN_RELEASED;
	TCP_RELEASE(cbd);
}

/* Charges the upstream (if any) with at most one failure per connection */
static void
lua_tcp_upstream_fail(struct lua_tcp_cbdata *cbd, gboolean addr_failure,
					  const char *reason)
{
	if (cbd->up && !(cbd->flags & LUA_TCP_FLAG_UP_FAILED)) {
		cbd->flags |= LUA_TCP_FLAG_UP_FAILED;
		rspamd_upstream_fail(cbd->up, addr_failure, reason);
	}
}

#ifdef __GNUC__
static void
lua_tcp_push_error(struct lua_tcp_cbdata *cbd, gboolean is_fatal,
				   const char *err, ...) __attribute__((format(printf, 3, 4)));
#endif

static void lua_tcp_resume_thread_error_argp(struct lua_tcp_cbdata *cbd, const char *error, va_list argp);

/*
 * Lua callback of a queued handler, -1 if it has none. A connect marker is
 * neither a read nor a write handler: its union is not initialised
 */
static inline int
lua_tcp_handler_cbref(const struct lua_tcp_handler *hdl)
{
	switch (hdl->type) {
	case LUA_WANT_READ:
		return hdl->h.r.cbref;
	case LUA_WANT_WRITE:
		return hdl->h.w.cbref;
	default:
		return -1;
	}
}

static void
lua_tcp_push_error(struct lua_tcp_cbdata *cbd, gboolean is_fatal,
				   const char *err, ...)
{
	va_list ap, ap_copy;
	struct lua_tcp_handler *hdl;
	int cbref, top;
	struct lua_callback_state cbs;
	lua_State *L;
	unsigned int shifts;

	if (is_fatal && cbd->up) {
		char reason[256];

		va_start(ap, err);
		rspamd_vsnprintf(reason, sizeof(reason), err, ap);
		va_end(ap);
		lua_tcp_upstream_fail(cbd, false, reason);
	}

	if (cbd->thread) {
		/*
		 * The reference taken for the pending sync operation is released
		 * by the resume, no guard is needed
		 */
		va_start(ap, err);
		lua_tcp_resume_thread_error_argp(cbd, err, ap);
		va_end(ap);

		return;
	}

	/*
	 * Callbacks may close the connection, which can drop the last reference
	 * to it: keep one for the whole body, so cbd stays valid until we return.
	 * The caller must not touch cbd after this function if it has not got its
	 * own reference.
	 */
	TCP_RETAIN(cbd);

	/*
	 * Connect-phase error routing. If the caller registered on_error and we
	 * have not yet entered the connected state, route the error there
	 * exclusively (no queue-walking fanout). Once LUA_TCP_FLAG_CONNECTED is
	 * set (after TCP connect, and for SSL after the handshake completes),
	 * errors flow through the queued read/write handler as before.
	 */
	if (cbd->error_cbref != -1 && !(cbd->flags & LUA_TCP_FLAG_CONNECTED)) {
		lua_thread_pool_prepare_callback(cbd->cfg->lua_thread_pool, &cbs);
		L = cbs.L;

		top = lua_gettop(L);
		lua_rawgeti(L, LUA_REGISTRYINDEX, cbd->error_cbref);

		va_start(ap, err);
		lua_pushvfstring(L, err, ap);
		va_end(ap);

		lua_tcp_push_handle(L, cbd);
		TCP_RETAIN(cbd);

		struct rspamd_worker_activity_scope act_scope;
		rspamd_worker_activity_scope_init(&act_scope);

		if (cbd->item) {
			rspamd_symcache_set_cur_item_scoped(cbd->task, cbd->item, &act_scope);
		}

		cbd->cb_depth++;
		if (lua_pcall(L, 2, 0, 0) != 0) {
			msg_info("on_error callback call failed: %s", lua_tostring(L, -1));
		}
		cbd->cb_depth--;
		rspamd_worker_activity_leave(&act_scope);

		lua_settop(L, top);
		TCP_RELEASE(cbd);

		/* One-shot: drop the ref so subsequent errors fall through to the
		 * regular handler-queue fanout (and we don't double-call). */
		luaL_unref(cbd->cfg->lua_state, LUA_REGISTRYINDEX, cbd->error_cbref);
		cbd->error_cbref = -1;

		if ((cbd->flags & (LUA_TCP_FLAG_FINISHED | LUA_TCP_FLAG_CONNECTED)) ==
			(LUA_TCP_FLAG_FINISHED | LUA_TCP_FLAG_CONNECTED)) {
			lua_tcp_release_conn(cbd);
		}

		lua_thread_pool_restore_callback(&cbs);
		TCP_RELEASE(cbd);

		return;
	}

	lua_thread_pool_prepare_callback(cbd->cfg->lua_thread_pool, &cbs);
	L = cbs.L;

	if (is_fatal) {
		GQueue pending = G_QUEUE_INIT;

		msg_debug_tcp("fatal error rollback all handlers");

		/*
		 * Detach the handlers that exist now: callbacks may queue new ones,
		 * and those must neither be called with this (stale) error nor keep
		 * the fan-out going
		 */
		while ((hdl = g_queue_pop_head(cbd->handlers)) != NULL) {
			g_queue_push_tail(&pending, hdl);
		}

		while ((hdl = g_queue_pop_head(&pending)) != NULL) {
			cbref = lua_tcp_handler_cbref(hdl);

			/* After `close` no more callbacks are called, handlers are just dropped */
			if (cbref != -1 && !(cbd->flags & LUA_TCP_FLAG_FINISHED)) {
				top = lua_gettop(L);
				lua_rawgeti(L, LUA_REGISTRYINDEX, cbref);

				/* Error message */
				va_start(ap, err);
				lua_pushvfstring(L, err, ap);
				va_end(ap);

				/* Body */
				lua_pushnil(L);
				/* Connection */
				lua_tcp_push_handle(L, cbd);
				TCP_RETAIN(cbd);

				struct rspamd_worker_activity_scope act_scope;
				rspamd_worker_activity_scope_init(&act_scope);

				if (cbd->item) {
					rspamd_symcache_set_cur_item_scoped(cbd->task, cbd->item, &act_scope);
				}

				cbd->cb_depth++;
				if (lua_pcall(L, 3, 0, 0) != 0) {
					msg_info("callback call failed: %s", lua_tostring(L, -1));
				}
				cbd->cb_depth--;
				rspamd_worker_activity_leave(&act_scope);

				lua_settop(L, top);
				TCP_RELEASE(cbd);
			}

			lua_tcp_free_handler(cbd, hdl);
		}

		/* Whatever the callbacks have added is dropped uncalled */
		while (lua_tcp_shift_handler(cbd)) {}
	}
	else {
		for (;;) {
			hdl = g_queue_peek_head(cbd->handlers);

			if (hdl == NULL) {
				break;
			}

			cbref = lua_tcp_handler_cbref(hdl);

			if (cbref != -1 && !(cbd->flags & LUA_TCP_FLAG_FINISHED)) {
				top = lua_gettop(L);
				lua_rawgeti(L, LUA_REGISTRYINDEX, cbref);

				/* Error message */
				va_start(ap, err);
				va_copy(ap_copy, ap);
				lua_pushvfstring(L, err, ap_copy);
				va_end(ap_copy);
				va_end(ap);

				/* Body */
				lua_pushnil(L);
				/* Connection */
				lua_tcp_push_handle(L, cbd);
				TCP_RETAIN(cbd);

				struct rspamd_worker_activity_scope act_scope;
				rspamd_worker_activity_scope_init(&act_scope);

				if (cbd->item) {
					rspamd_symcache_set_cur_item_scoped(cbd->task, cbd->item, &act_scope);
				}

				shifts = cbd->shift_gen;

				cbd->cb_depth++;
				if (lua_pcall(L, 3, 0, 0) != 0) {
					msg_info("callback call failed: %s", lua_tostring(L, -1));
				}
				cbd->cb_depth--;
				rspamd_worker_activity_leave(&act_scope);

				lua_settop(L, top);
				TCP_RELEASE(cbd);

				/*
				 * Stop on the first callback found; it is consumed here,
				 * unless it has shifted itself
				 */
				if (cbd->shift_gen == shifts) {
					lua_tcp_shift_handler(cbd);
				}

				break;
			}

			/* Shift to another callback to inform about non fatal error */
			msg_debug_tcp("non fatal error find matching callback");
			lua_tcp_shift_handler(cbd);
		}
	}

	if ((cbd->flags & (LUA_TCP_FLAG_FINISHED | LUA_TCP_FLAG_CONNECTED)) ==
		(LUA_TCP_FLAG_FINISHED | LUA_TCP_FLAG_CONNECTED)) {
		/* A callback has called `close` method, so we need to release a refcount */
		lua_tcp_release_conn(cbd);
	}

	lua_thread_pool_restore_callback(&cbs);
	TCP_RELEASE(cbd);
}

static void lua_tcp_resume_thread(struct lua_tcp_cbdata *cbd, const uint8_t *str, gsize len);

static void
lua_tcp_push_data(struct lua_tcp_cbdata *cbd, const uint8_t *str, gsize len)
{
	struct rspamd_lua_text *t;
	struct lua_tcp_handler *hdl;
	int cbref, arg_cnt, top;
	struct lua_callback_state cbs;
	lua_State *L;

	if (cbd->thread) {
		lua_tcp_resume_thread(cbd, str, len);
		return;
	}

	hdl = g_queue_peek_head(cbd->handlers);

	if (hdl == NULL) {
		return;
	}

	cbref = lua_tcp_handler_cbref(hdl);

	if (cbref != -1) {
		lua_thread_pool_prepare_callback(cbd->cfg->lua_thread_pool, &cbs);
		L = cbs.L;

		top = lua_gettop(L);
		lua_rawgeti(L, LUA_REGISTRYINDEX, cbref);
		/* Error */
		lua_pushnil(L);
		/* Body */

		if (hdl->type == LUA_WANT_READ) {
			t = lua_newuserdata(L, sizeof(*t));
			rspamd_lua_setclass(L, rspamd_text_classname, -1);
			t->start = (const char *) str;
			t->len = len;
			t->flags = 0;
			arg_cnt = 3;
		}
		else {
			arg_cnt = 2;
		}
		/* Connection */
		lua_tcp_push_handle(L, cbd);

		TCP_RETAIN(cbd);

		struct rspamd_worker_activity_scope act_scope;
		rspamd_worker_activity_scope_init(&act_scope);

		if (cbd->item) {
			rspamd_symcache_set_cur_item_scoped(cbd->task, cbd->item, &act_scope);
		}

		cbd->cb_depth++;
		if (lua_pcall(L, arg_cnt, 0, 0) != 0) {
			msg_info("callback call failed: %s", lua_tostring(L, -1));
		}
		cbd->cb_depth--;
		rspamd_worker_activity_leave(&act_scope);

		lua_settop(L, top);
		TCP_RELEASE(cbd);

		if ((cbd->flags & (LUA_TCP_FLAG_FINISHED | LUA_TCP_FLAG_CONNECTED)) ==
			(LUA_TCP_FLAG_FINISHED | LUA_TCP_FLAG_CONNECTED)) {
			/* A callback has called `close` method, so we need to release a refcount */
			lua_tcp_release_conn(cbd);
		}

		lua_thread_pool_restore_callback(&cbs);
	}
}

static void
lua_tcp_resume_thread_error_argp(struct lua_tcp_cbdata *cbd, const char *error, va_list argp)
{
	struct thread_entry *thread = cbd->thread;
	guint64 generation = cbd->thread_generation;
	lua_State *L = thread->lua_state;
	int top = lua_gettop(L);

	/* The operation is over: the next one records its own coroutine */
	cbd->thread = NULL;

	lua_pushboolean(L, FALSE);
	lua_pushvfstring(L, error, argp);

	lua_tcp_shift_handler(cbd);
	// lua_tcp_unregister_event (cbd);
	if (!lua_thread_resume_checked(thread, generation, 2)) {
		/* The entry is dead or serves another coroutine: its stack stays as it was */
		lua_settop(L, top);
	}
	/* Balances the retain taken at the matching yield */
	lua_thread_pool_release_entry(thread);
	TCP_RELEASE(cbd);
}

static void
lua_tcp_resume_thread(struct lua_tcp_cbdata *cbd, const uint8_t *str, gsize len)
{
	/*
	 * typical call returns:
	 *
	 * read:
	 *  error:
	 *    (nil, error message)
	 *  got data:
	 *    (true, data)
	 * write/connect:
	 *   error:
	 *     (nil, error message)
	 *   wrote
	 *     (true)
	 */

	struct thread_entry *thread = cbd->thread;
	guint64 generation = cbd->thread_generation;
	lua_State *L = thread->lua_state;
	int top = lua_gettop(L);
	struct lua_tcp_handler *hdl;

	hdl = g_queue_peek_head(cbd->handlers);

	/* The operation is over: the next one records its own coroutine */
	cbd->thread = NULL;

	lua_pushboolean(L, TRUE);
	if (hdl && hdl->type == LUA_WANT_READ) {
		lua_pushlstring(L, str, len);
	}
	else {
		lua_pushnil(L);
	}

	lua_tcp_shift_handler(cbd);

	if (cbd->item) {
		rspamd_symcache_set_cur_item(cbd->task, cbd->item);
	}

	if (!lua_thread_resume_checked(thread, generation, 2)) {
		/* The entry is dead or serves another coroutine: its stack stays as it was */
		lua_settop(L, top);
	}
	/* Balances the retain taken at the matching yield */
	lua_thread_pool_release_entry(thread);

	TCP_RELEASE(cbd);
}

/* A finished or closed connection must never be armed again */
static inline gboolean
lua_tcp_conn_closed(const struct lua_tcp_cbdata *cbd)
{
	return (cbd->flags & LUA_TCP_FLAG_FINISHED) || cbd->fd == -1;
}

static void
lua_tcp_plan_read(struct lua_tcp_cbdata *cbd)
{
	if (lua_tcp_conn_closed(cbd) || cbd->pending_err) {
		msg_debug_tcp("connection is closed, do not plan read");
		return;
	}

	rspamd_ev_watcher_reschedule(cbd->event_loop, &cbd->ev, EV_READ);
}

static void
lua_tcp_connect_helper(struct lua_tcp_cbdata *cbd)
{
	struct lua_tcp_cbdata **pcbd;
	struct lua_tcp_handler *hdl;
	struct thread_entry *thread;
	guint64 generation;
	lua_State *L;
	int top;

	if (cbd->thread == NULL) {
		/*
		 * Async path: the LUA_WANT_CONNECT marker was queued either as a
		 * pure-connect probe (queue empty after shift -> FINISHED tear-down)
		 * or ahead of a LUA_WANT_READ for connect-phase detection on a
		 * read-without-write request (queue head is now the read handler).
		 * The on_connect callback (if any) was already fired in
		 * lua_tcp_handler when LUA_TCP_FLAG_CONNECTED got set; shift the
		 * marker and re-plan with can_read/can_write enabled so any remaining
		 * handler gets armed correctly.
		 */
		msg_debug_tcp("tcp connected (async probe)");

		/* on_connect may have shifted the marker itself */
		hdl = g_queue_peek_head(cbd->handlers);

		if (hdl && hdl->type == LUA_WANT_CONNECT) {
			lua_tcp_shift_handler(cbd);
		}

		lua_tcp_plan_handler_event(cbd, TRUE, TRUE);
		return;
	}

	/* Sync mode: resume the waiting Lua thread with the tcp_sync userdata. */
	thread = cbd->thread;
	generation = cbd->thread_generation;
	L = thread->lua_state;
	top = lua_gettop(L);

	/* The operation is over: the next one records its own coroutine */
	cbd->thread = NULL;

	lua_pushboolean(L, TRUE);

	pcbd = lua_newuserdata(L, sizeof(*pcbd));
	*pcbd = cbd;
	rspamd_lua_setclass(L, rspamd_tcp_sync_classname, -1);
	/* From now on the handle owns the object, __gc destroys it */
	cbd->flags |= LUA_TCP_FLAG_HANDLE;
	msg_debug_tcp("tcp connected");

	hdl = g_queue_peek_head(cbd->handlers);

	if (hdl && hdl->type == LUA_WANT_CONNECT) {
		lua_tcp_shift_handler(cbd);
	}

	// lua_tcp_unregister_event (cbd);
	if (!lua_thread_resume_checked(thread, generation, 2)) {
		/*
		 * The entry is dead or serves another coroutine: its stack stays as it
		 * was, and the handle that nobody gets does not own the connection,
		 * which is destroyed when its last reference is released
		 */
		*pcbd = NULL;
		cbd->flags &= ~LUA_TCP_FLAG_HANDLE;
		lua_settop(L, top);
	}
	/* Balances the retain taken at the matching yield */
	lua_thread_pool_release_entry(thread);
	TCP_RELEASE(cbd);
}

/*
 * The current write handler is complete (or empty): call its callback and
 * remove it, unless the callback has already shifted the queue itself.
 * Planning of the next handler is up to the caller.
 */
static void
lua_tcp_write_finish(struct lua_tcp_cbdata *cbd)
{
	unsigned int shifts;

	msg_debug_tcp("finishing TCP write, calling TCP handler");

	if ((cbd->flags & LUA_TCP_FLAG_SHUTDOWN)) {
		/* Half close the connection */
		if (cbd->fd != -1) {
			shutdown(cbd->fd, SHUT_WR);
		}
		cbd->flags &= ~LUA_TCP_FLAG_SHUTDOWN;
	}

	if (cbd->up) {
		rspamd_upstream_ok(cbd->up);
	}

	shifts = cbd->shift_gen;
	lua_tcp_push_data(cbd, NULL, 0);

	if (!IS_SYNC(cbd) && cbd->shift_gen == shifts) {
		lua_tcp_shift_handler(cbd);
	}
}

static void
lua_tcp_write_helper(struct lua_tcp_cbdata *cbd)
{
	struct iovec *start;
	unsigned int niov, i;
	int flags = 0;
	bool allocated_iov = false;
	gsize remain, left;
	gssize r;
	struct iovec *cur_iov;
	struct lua_tcp_handler *hdl;
	struct lua_tcp_write_handler *wh;
	struct msghdr msg;

	hdl = g_queue_peek_head(cbd->handlers);

	if (hdl == NULL || hdl->type != LUA_WANT_WRITE || cbd->pending_err) {
		/*
		 * The queue has been changed under us, serve what is really there (a
		 * failed `starttls` leaves no stream to write to: the planner reports it)
		 */
		lua_tcp_plan_handler_event(cbd, TRUE, TRUE);
		return;
	}

	wh = &hdl->h.w;

	if (wh->pos == wh->total_bytes) {
		goto call_finish_handler;
	}

	start = &wh->iov[0];
	niov = wh->iovlen;
	remain = wh->pos;
	left = wh->total_bytes - wh->pos;
	/* We know that niov is small enough for that */

	if (niov < 1024) {
		cur_iov = g_alloca(niov * sizeof(struct iovec));
	}
	else {
		cur_iov = g_malloc0(niov * sizeof(struct iovec));
		allocated_iov = true;
	}

	memcpy(cur_iov, wh->iov, niov * sizeof(struct iovec));

	for (i = 0; i < wh->iovlen && remain > 0; i++) {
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

	msg_debug_tcp("want write %d io vectors of %d", (int) msg.msg_iovlen,
				  (int) niov);

	if (cbd->ssl_conn) {
		r = rspamd_ssl_writev(cbd->ssl_conn, msg.msg_iov, msg.msg_iovlen);
	}
	else {
		r = sendmsg(cbd->fd, &msg, flags);
	}

	if (allocated_iov) {
		g_free(cur_iov);
	}

	if (r == -1) {
		if (!(cbd->ssl_conn)) {
			if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
				msg_debug_tcp("got temporary failure, retry write");
				lua_tcp_plan_handler_event(cbd, TRUE, TRUE);
				return;
			}
			else {
				lua_tcp_push_error(cbd, TRUE,
								   "IO write error while trying to write %d bytes: %s",
								   (int) left, strerror(errno));

				msg_debug_tcp("write error, terminate connection");
				lua_tcp_release_conn(cbd);
			}
		}

		return;
	}
	else {
		wh->pos += r;
	}

	msg_debug_tcp("written %z bytes: %z/%z", r,
				  wh->pos, wh->total_bytes);

	if (wh->pos >= wh->total_bytes) {
		goto call_finish_handler;
	}
	else {
		/* Want to write more */
		if (r > 0) {
			/* XXX: special case: we know that we want to write more data
			 * than it is available in iov function.
			 *
			 * Hence, we need to check if we can write more at some point...
			 */
			lua_tcp_write_helper(cbd);
		}
		else {
			/* Nothing has been written but there is no error: wait for the next chance */
			lua_tcp_plan_handler_event(cbd, TRUE, TRUE);
		}
	}

	return;

call_finish_handler:

	lua_tcp_write_finish(cbd);

	if (!IS_SYNC(cbd)) {
		lua_tcp_plan_handler_event(cbd, TRUE, TRUE);
	}
}

static gboolean
lua_tcp_process_read_handler(struct lua_tcp_cbdata *cbd,
							 struct lua_tcp_read_handler *rh, gboolean eof)
{
	unsigned int slen;
	unsigned int shifts;
	goffset pos;

	if (rh->stop_pattern) {
		slen = rh->plen;
		pos = -1;

		if (cbd->in->len >= slen) {
			/*
			 * Search only the data that could not hold a match before: the
			 * new bytes and the tail a match could start in
			 */
			gsize from = rh->scanned >= slen ? rh->scanned - (slen - 1) : 0;

			pos = rspamd_substring_search(cbd->in->data + from, cbd->in->len - from,
										  rh->stop_pattern, slen);

			if (pos != -1) {
				pos += from;
			}
			else {
				rh->scanned = cbd->in->len;
			}
		}

		if (pos != -1) {
			msg_debug_tcp("found TCP stop pattern");
			rh->scanned = 0;
			shifts = cbd->shift_gen;
			/* The callback sees the data and the pattern, the rest is unread */
			cbd->in_delivered = pos + slen;
			lua_tcp_push_data(cbd, cbd->in->data, pos);
			cbd->in_delivered = 0;

			if (!IS_SYNC(cbd) && cbd->shift_gen == shifts) {
				lua_tcp_shift_handler(cbd);
			}
			if (pos + slen < cbd->in->len) {
				/* We have a leftover */
				memmove(cbd->in->data, cbd->in->data + pos + slen,
						cbd->in->len - (pos + slen));
				cbd->in->len = cbd->in->len - (pos + slen);
			}
			else {
				cbd->in->len = 0;
			}

			return TRUE;
		}
		else {
			/* Plan new read, also when there is less data than the pattern */
			msg_debug_tcp("NOT found TCP stop pattern");

			if (!eof) {
				lua_tcp_plan_read(cbd);
			}
			else {
				/* Got session finished but no stop pattern */
				lua_tcp_push_error(cbd, TRUE,
								   "IO read error: connection terminated");
			}
		}
	}
	else {
		msg_debug_tcp("read TCP partial data %d bytes", cbd->in->len);
		slen = cbd->in->len;

		/* we have eaten all the data, handler should not know that there is something */
		cbd->in->len = 0;
		shifts = cbd->shift_gen;
		lua_tcp_push_data(cbd, cbd->in->data, slen);
		if (!IS_SYNC(cbd) && cbd->shift_gen == shifts) {
			lua_tcp_shift_handler(cbd);
		}

		return TRUE;
	}

	return FALSE;
}

static void
lua_tcp_process_read(struct lua_tcp_cbdata *cbd,
					 unsigned char *in, gssize r)
{
	struct lua_tcp_handler *hdl;
	struct lua_tcp_read_handler *rh;
	unsigned int shifts;

	hdl = g_queue_peek_head(cbd->handlers);

	if (hdl == NULL || hdl->type != LUA_WANT_READ) {
		/* The queue has been changed under us, serve what is really there */
		lua_tcp_plan_handler_event(cbd, TRUE, TRUE);
		return;
	}

	rh = &hdl->h.r;

	if (r > 0) {
		if (cbd->flags & LUA_TCP_FLAG_PARTIAL) {
			shifts = cbd->shift_gen;
			lua_tcp_push_data(cbd, in, r);

			/* Plan next event, unless the callback has closed the connection */
			if (!lua_tcp_conn_closed(cbd)) {
				if (cbd->shift_gen != shifts || cbd->pending_err) {
					/* The callback has changed the queue, look at the real head */
					lua_tcp_plan_handler_event(cbd, TRUE, TRUE);
				}
				else {
					lua_tcp_plan_read(cbd);
				}
			}
		}
		else {
			g_byte_array_append(cbd->in, in, r);

			if (rh->stop_pattern && cbd->in->len > LUA_TCP_MAX_READ_BUFFER) {
				lua_tcp_push_error(cbd, TRUE,
								   "IO read error: %d bytes read without the stop pattern",
								   (int) cbd->in->len);
				lua_tcp_release_conn(cbd);

				return;
			}

			if (!lua_tcp_process_read_handler(cbd, rh, FALSE)) {
				/* Plan more read */
				lua_tcp_plan_read(cbd);
			}
			else {
				/* Go towards the next handler */
				if (!IS_SYNC(cbd)) {
					lua_tcp_plan_handler_event(cbd, TRUE, TRUE);
				}
			}
		}
	}
	else if (r == 0) {
		/* EOF */
		cbd->eof = TRUE;
		if (cbd->in->len > 0) {
			/* We have some data to process */
			lua_tcp_process_read_handler(cbd, rh, TRUE);
		}
		else {
			lua_tcp_push_error(cbd, TRUE, "IO read error: connection terminated");

			if ((cbd->flags & LUA_TCP_FLAG_FINISHED)) {
				/* A callback has called `close` method, so we need to release a refcount */
				lua_tcp_release_conn(cbd);
			}
		}

		lua_tcp_plan_handler_event(cbd, FALSE, FALSE);
	}
	else {
		/* An error occurred */
		if (errno == EAGAIN || errno == EINTR) {
			/* Restart call */
			lua_tcp_plan_read(cbd);

			return;
		}

		/*
		 * Fatal error: this is not a clean end of the stream, so `eof` stays
		 * unset, but nothing more will be read either
		 */
		if (cbd->in->len > 0) {
			/* We have some data to process */
			lua_tcp_process_read_handler(cbd, rh, TRUE);
		}
		else {
			lua_tcp_push_error(cbd, TRUE,
							   "IO read error while trying to read data: %s",
							   strerror(errno));

			if ((cbd->flags & LUA_TCP_FLAG_FINISHED)) {
				/* A callback has called `close` method, so we need to release a refcount */
				lua_tcp_release_conn(cbd);
			}
		}

		lua_tcp_plan_handler_event(cbd, FALSE, FALSE);
	}
}

static void
lua_tcp_handler(int fd, short what, gpointer ud)
{
	struct lua_tcp_cbdata *cbd = ud;
	unsigned char inbuf[8192];
	gssize r;
	int so_error = 0;
	socklen_t so_len = sizeof(so_error);
	struct lua_callback_state cbs;
	lua_State *L;
	struct lua_tcp_handler *hdl;
	ev_tstamp elapsed;

	TCP_RETAIN(cbd);

	msg_debug_tcp("processed TCP event: %d", what);

	elapsed = rspamd_ev_watcher_stop(cbd->event_loop, &cbd->ev);

	/*
	 * Legacy single-budget mode: deduct elapsed wall-clock from the remaining
	 * budget. In phased mode (any of connect/read/write_timeout set by the
	 * caller) ev.timeout is (re)armed per phase in lua_tcp_plan_handler_event.
	 */
	if (cbd->use_deduction) {
		if (elapsed > 0 && elapsed < cbd->ev.timeout) {
			cbd->ev.timeout -= elapsed;
		}
	}
	(void) elapsed;

	hdl = g_queue_peek_head(cbd->handlers);

	if (hdl == NULL) {
		/* Nothing is waiting for this event any more: stop here */
		msg_debug_tcp("event %d with no handlers queued", what);
		lua_tcp_plan_handler_event(cbd, FALSE, FALSE);
		goto out;
	}

	if (what == EV_READ) {
		if (hdl->type != LUA_WANT_READ) {
			/* Not the event the head is waiting for, arm the right one */
			lua_tcp_plan_handler_event(cbd, TRUE, TRUE);
			goto out;
		}

		for (;;) {
			if (cbd->ssl_conn) {
				r = rspamd_ssl_read(cbd->ssl_conn, inbuf, sizeof(inbuf));

				if (r == -1 && errno != EAGAIN) {
					/*
					 * The TLS layer has already reported the error through
					 * lua_tcp_ssl_on_error, which drained the handlers and
					 * released the connection: nothing is left to read into
					 */
					goto out;
				}
			}
			else {
				r = read(cbd->fd, inbuf, sizeof(inbuf));
			}

			/*
			 * Read-only requests never receive an EV_WRITE for connect-complete
			 * detection, so CONNECTED would otherwise stay unset and the
			 * downstream FINISHED|CONNECTED gates on conn:close() leak refcounts.
			 * Gating on r > 0 keeps pre-byte errors routed to on_error.
			 */
			if (r > 0 && !(cbd->flags & LUA_TCP_FLAG_CONNECTED)) {
				cbd->flags |= LUA_TCP_FLAG_CONNECTED;
			}

			lua_tcp_process_read(cbd, inbuf, r);

			/*
			 * OpenSSL may hold more decrypted bytes of the record it has just
			 * read from: the socket does not become readable for them, so keep
			 * reading while there is something, as long as a read handler is
			 * waiting (otherwise lua_tcp_plan_handler_event does that when one
			 * gets armed). The state is re-checked every round: a callback may
			 * have closed the connection or changed the queue.
			 */
			if (r <= 0 || cbd->ssl_conn == NULL || lua_tcp_conn_closed(cbd) ||
				rspamd_ssl_pending(cbd->ssl_conn) == 0) {
				break;
			}

			hdl = g_queue_peek_head(cbd->handlers);

			if (hdl == NULL || hdl->type != LUA_WANT_READ) {
				break;
			}

			msg_debug_tcp("TLS has %z more bytes pending, read again",
						  rspamd_ssl_pending(cbd->ssl_conn));
		}
	}
	else if (what == EV_WRITE) {

		if (!(cbd->flags & LUA_TCP_FLAG_CONNECTED)) {
			if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_error, &so_len) == -1) {
				lua_tcp_push_error(cbd, TRUE, "Cannot get socket error: %s",
								   strerror(errno));
				lua_tcp_release_conn(cbd);
				goto out;
			}
			else if (so_error != 0) {
				lua_tcp_push_error(cbd, TRUE, "Socket error detected: %s",
								   strerror(so_error));
				lua_tcp_release_conn(cbd);
				goto out;
			}
			else {
				cbd->flags |= LUA_TCP_FLAG_CONNECTED;

				if (cbd->connect_cb != -1) {
					int top;

					lua_thread_pool_prepare_callback(cbd->cfg->lua_thread_pool, &cbs);
					L = cbs.L;

					top = lua_gettop(L);
					lua_rawgeti(L, LUA_REGISTRYINDEX, cbd->connect_cb);
					lua_tcp_push_handle(L, cbd);
					TCP_RETAIN(cbd);

					struct rspamd_worker_activity_scope act_scope;
					rspamd_worker_activity_scope_init(&act_scope);

					if (cbd->item) {
						rspamd_symcache_set_cur_item_scoped(cbd->task, cbd->item, &act_scope);
					}

					cbd->cb_depth++;

					if (lua_pcall(L, 1, 0, 0) != 0) {
						msg_info("callback call failed: %s", lua_tostring(L, -1));
					}

					cbd->cb_depth--;
					rspamd_worker_activity_leave(&act_scope);
					lua_settop(L, top);
					TCP_RELEASE(cbd);
					lua_thread_pool_restore_callback(&cbs);

					if ((cbd->flags & (LUA_TCP_FLAG_FINISHED | LUA_TCP_FLAG_CONNECTED)) ==
						(LUA_TCP_FLAG_FINISHED | LUA_TCP_FLAG_CONNECTED)) {
						/* A callback has called `close` method, so we need to release a refcount */
						lua_tcp_release_conn(cbd);
					}
				}
			}
		}

		/*
		 * Dispatch on what is really at the head now: the on_connect callback
		 * may have changed the queue or closed the connection, and the TLS
		 * layer reports a finished handshake as EV_WRITE whatever is queued
		 */
		if (!lua_tcp_conn_closed(cbd)) {
			hdl = g_queue_peek_head(cbd->handlers);

			if (hdl != NULL && hdl->type == LUA_WANT_WRITE) {
				lua_tcp_write_helper(cbd);
			}
			else if (hdl != NULL && hdl->type == LUA_WANT_CONNECT) {
				lua_tcp_connect_helper(cbd);
			}
			else {
				lua_tcp_plan_handler_event(cbd, TRUE, TRUE);
			}
		}

		if ((cbd->flags & (LUA_TCP_FLAG_FINISHED | LUA_TCP_FLAG_CONNECTED)) ==
			(LUA_TCP_FLAG_FINISHED | LUA_TCP_FLAG_CONNECTED)) {
			/* A callback has called `close` method, so we need to release a refcount */
			lua_tcp_release_conn(cbd);
		}
	}
	else {
		lua_tcp_push_error(cbd, TRUE, "IO timeout");
		lua_tcp_release_conn(cbd);
	}

out:
	TCP_RELEASE(cbd);
}

static void
lua_tcp_plan_handler_event_do(struct lua_tcp_cbdata *cbd, gboolean can_read,
							  gboolean can_write)
{
	struct lua_tcp_handler *hdl;

	if (cbd->pending_err) {
		/*
		 * `starttls` has failed synchronously: nothing is planned on the dead
		 * stream, the error goes to the handlers queued now. Inside a callback
		 * the dispatcher that runs it comes back here when it returns
		 */
		if (cbd->cb_depth == 0) {
			lua_tcp_deliver_pending_error(cbd);
		}

		return;
	}

	hdl = g_queue_peek_head(cbd->handlers);

	if (hdl == NULL) {
		/* A sync connection simply has no operation pending */
		if (!IS_SYNC(cbd) && !(cbd->flags & LUA_TCP_FLAG_FINISHED)) {
			/* We are finished with a connection */
			msg_debug_tcp("no handlers left, finish session");
			cbd->flags |= LUA_TCP_FLAG_FINISHED;
			lua_tcp_release_conn(cbd);
		}

		return;
	}

	if (lua_tcp_conn_closed(cbd)) {
		/* Never arm a watcher for a descriptor that is gone */
		msg_debug_tcp("connection is closed, do not plan handlers");

		return;
	}

	if (hdl->type == LUA_WANT_READ) {
		rspamd_session_event_update_label(cbd->async_ev, "tcp read");

		/* We need to check if we have some leftover in the buffer */
		if (cbd->in->len > 0) {
			msg_debug_tcp("process read buffer leftover");

			if (!cbd->use_deduction) {
				cbd->ev.timeout = cbd->read_timeout;
			}

			if (lua_tcp_process_read_handler(cbd, &hdl->h.r, cbd->eof)) {
				if (!IS_SYNC(cbd)) {
					/* We can go to the next handler */
					lua_tcp_plan_handler_event(cbd, can_read, can_write);
				}
			}
		}
		else {
			if (can_read) {
				/* We need to plan a new event */
				msg_debug_tcp("plan new read");
				if (!cbd->use_deduction) {
					cbd->ev.timeout = cbd->read_timeout;
				}
				rspamd_ev_watcher_reschedule(cbd->event_loop, &cbd->ev,
											 EV_READ);

				if (cbd->ssl_conn && rspamd_ssl_pending(cbd->ssl_conn) > 0) {
					/*
					 * Decrypted bytes are waiting inside the TLS layer, the
					 * socket is not going to signal them: wake up the loop
					 */
					ev_feed_event(cbd->event_loop, &cbd->ev.io, EV_READ);
				}
			}
			else {
				/* Cannot read more */
				msg_debug_tcp("cannot read more");
				/* Consumes the handler that gets the error */
				lua_tcp_push_error(cbd, FALSE, "EOF, cannot read more data");
				if (!IS_SYNC(cbd)) {
					lua_tcp_plan_handler_event(cbd, can_read, can_write);
				}
			}
		}
	}
	else if (hdl->type == LUA_WANT_WRITE) {
		rspamd_session_event_update_label(cbd->async_ev, "tcp write");
		/*
		 * We need to plan write event if there is something in the
		 * write request
		 */

		if (hdl->h.w.pos < hdl->h.w.total_bytes) {
			msg_debug_tcp("plan new write");
			if (can_write) {
				if (!cbd->use_deduction) {
					cbd->ev.timeout = cbd->write_timeout;
				}
				rspamd_ev_watcher_reschedule(cbd->event_loop, &cbd->ev,
											 EV_WRITE);
			}
			else {
				/* Cannot write more */
				lua_tcp_push_error(cbd, FALSE, "EOF, cannot write more data");
				if (!IS_SYNC(cbd)) {
					lua_tcp_plan_handler_event(cbd, can_read, can_write);
				}
			}
		}
		else if (cbd->plan_depth <= LUA_TCP_MAX_INLINE_PLAN_DEPTH) {
			/*
			 * An empty write handler has nothing to send: complete it the
			 * way a finished write is completed (callback, shift, next one)
			 */
			msg_debug_tcp("complete empty write handler");
			lua_tcp_write_finish(cbd);

			if (!IS_SYNC(cbd)) {
				lua_tcp_plan_handler_event(cbd, can_read, can_write);
			}
		}
		else {
			/*
			 * A long chain of empty handlers: do not nest any deeper, let
			 * the event loop come back to it (the write helper completes it)
			 */
			msg_debug_tcp("defer empty write handler to the event loop");
			if (!cbd->use_deduction) {
				cbd->ev.timeout = cbd->write_timeout;
			}
			rspamd_ev_watcher_reschedule(cbd->event_loop, &cbd->ev, EV_WRITE);
		}
	}
	else { /* LUA_WANT_CONNECT */
		rspamd_session_event_update_label(cbd->async_ev, "tcp connect");
		msg_debug_tcp("plan new connect");
		if (!cbd->use_deduction) {
			cbd->ev.timeout = cbd->connect_timeout;
		}
		rspamd_ev_watcher_reschedule(cbd->event_loop, &cbd->ev,
									 EV_WRITE);
	}
}

static void
lua_tcp_plan_handler_event(struct lua_tcp_cbdata *cbd, gboolean can_read,
						   gboolean can_write)
{
	/*
	 * Callbacks run from here may close the connection: keep it alive until
	 * the whole planning is done
	 */
	TCP_RETAIN(cbd);
	cbd->plan_depth++;
	lua_tcp_plan_handler_event_do(cbd, can_read, can_write);
	cbd->plan_depth--;
	TCP_RELEASE(cbd);
}

static gboolean
lua_tcp_register_event(struct lua_tcp_cbdata *cbd)
{
	if (cbd->session) {
		event_finalizer_t fin = IS_SYNC(cbd) ? lua_tcp_sync_event_finalyser : lua_tcp_fin;

		cbd->async_ev = rspamd_session_add_event(cbd->session, fin, cbd, M);

		if (!cbd->async_ev) {
			return FALSE;
		}
	}

	return TRUE;
}

static void
lua_tcp_register_watcher(struct lua_tcp_cbdata *cbd)
{
	if (cbd->item && cbd->task) {
		rspamd_symcache_item_async_inc(cbd->task, cbd->item, M);
	}
}

static void
lua_tcp_ssl_on_error(gpointer ud, GError *err)
{
	struct lua_tcp_cbdata *cbd = (struct lua_tcp_cbdata *) ud;

	/*
	 * Reached straight from the TLS layer, nobody holds a reference for us,
	 * and a callback may close the connection: keep it for the whole body
	 */
	TCP_RETAIN(cbd);

	if (err) {
		lua_tcp_push_error(cbd, TRUE, "ssl error: %s", err->message);
	}
	else {
		lua_tcp_push_error(cbd, TRUE, "ssl error: unknown error");
	}

	lua_tcp_release_conn(cbd);
	/* cbd may be gone now */
	TCP_RELEASE(cbd);
}

static void lua_tcp_close_conn(struct lua_tcp_cbdata *cbd);

/*
 * Delivers the failure of the handshake that `starttls` has recorded: as one
 * fatal "ssl error" to the handlers queued now, like lua_tcp_ssl_on_error does
 * for a failure found later. The caller must hold a reference of its own, cbd
 * may be gone after the call.
 */
static void
lua_tcp_deliver_pending_error(struct lua_tcp_cbdata *cbd)
{
	char *msg = cbd->pending_err;

	/* Taken first: the callbacks must never see it twice */
	cbd->pending_err = NULL;
	TCP_RETAIN(cbd);

	lua_tcp_push_error(cbd, TRUE, "%s", msg);
	g_free(msg);

	/* Nothing is read or written any more, and a callback may not retry */
	lua_tcp_close_conn(cbd);
	lua_tcp_release_conn(cbd);
	TCP_RELEASE(cbd);
}

/*
 * Reports a failure by the return value only: every caller pushes exactly one
 * error (or returns a message) itself
 */
static gboolean
lua_tcp_make_connection(struct lua_tcp_cbdata *cbd)
{
	int fd;

	rspamd_inet_address_set_port(cbd->addr, cbd->port);
	fd = rspamd_inet_address_connect(cbd->addr, SOCK_STREAM, TRUE);

	if (fd == -1) {
		if (cbd->session) {
			rspamd_mempool_t *pool = rspamd_session_mempool(cbd->session);
			msg_info_pool("cannot connect to %s (%s): %s",
						  rspamd_inet_address_to_string(cbd->addr),
						  cbd->hostname,
						  strerror(errno));
		}
		else {
			msg_info("cannot connect to %s (%s): %s",
					 rspamd_inet_address_to_string(cbd->addr),
					 cbd->hostname,
					 strerror(errno));
		}

		return FALSE;
	}

	cbd->fd = fd;

#if 0
	if (!(cbd->flags & LUA_TCP_FLAG_RESOLVED)) {
		/* We come here without resolving, so we need to add a watcher */
		lua_tcp_register_watcher (cbd);
	}
	else {
		cbd->flags |= LUA_TCP_FLAG_RESOLVED;
	}
#endif

	if (cbd->flags & LUA_TCP_FLAG_SSL) {
		gpointer ssl_ctx;
		gboolean verify_peer;

		if (cbd->flags & LUA_TCP_FLAG_SSL_NOVERIFY) {
			ssl_ctx = cbd->cfg->libs_ctx->ssl_ctx_noverify;
			verify_peer = FALSE;
		}
		else {
			ssl_ctx = cbd->cfg->libs_ctx->ssl_ctx;
			verify_peer = TRUE;
		}

		cbd->ssl_conn = rspamd_ssl_connection_new(ssl_ctx,
												  cbd->event_loop,
												  verify_peer,
												  cbd->tag);

		if (!rspamd_ssl_connect_fd(cbd->ssl_conn, fd, cbd->hostname, &cbd->ev,
								   cbd->ev.timeout, lua_tcp_handler, lua_tcp_ssl_on_error, cbd)) {
			msg_info("ssl connection to %s failed: %s", cbd->hostname,
					 strerror(errno));

			return FALSE;
		}
		else {
			lua_tcp_register_event(cbd);
		}
	}
	else {
		rspamd_ev_watcher_init(&cbd->ev, cbd->fd, EV_WRITE,
							   lua_tcp_handler, cbd);
		lua_tcp_register_event(cbd);
		lua_tcp_plan_handler_event(cbd, TRUE, TRUE);
	}


	return TRUE;
}

static void
lua_tcp_dns_handler(struct rdns_reply *reply, gpointer ud)
{
	struct lua_tcp_cbdata *cbd = (struct lua_tcp_cbdata *) ud;
	const struct rdns_request_name *rn;

	/*
	 * Nobody holds a reference for the resolver callback, and error callbacks
	 * may close the connection: keep it for the whole body
	 */
	TCP_RETAIN(cbd);

	if (reply->code != RDNS_RC_NOERROR) {
		rn = rdns_request_get_name(reply->request, NULL);
		lua_tcp_push_error(cbd, TRUE, "unable to resolve host: %s",
						   rn->name);
		lua_tcp_release_conn(cbd);
	}
	else {
		/*
		 * We set this flag as it means that we have already registered the watcher
		 * when started DNS query
		 */
		struct rdns_reply_entry *entry;

		DL_FOREACH(reply->entries, entry)
		{
			if (entry->type == RDNS_REQUEST_A) {
				cbd->addr = rspamd_inet_address_new(AF_INET,
													&entry->content.a.addr);
				break;
			}
			else if (entry->type == RDNS_REQUEST_AAAA) {
				cbd->addr = rspamd_inet_address_new(AF_INET6,
													&entry->content.aaa.addr);
				break;
			}
		}

		if (cbd->addr == NULL) {
			rn = rdns_request_get_name(reply->request, NULL);
			lua_tcp_push_error(cbd, TRUE, "unable to resolve host: %s; no records with this name",
							   rn->name);
			lua_tcp_release_conn(cbd);
		}
		else {
			cbd->flags |= LUA_TCP_FLAG_RESOLVED;
			rspamd_inet_address_set_port(cbd->addr, cbd->port);

			if (!lua_tcp_make_connection(cbd)) {
				lua_tcp_push_error(cbd, TRUE, "unable to make connection to the host %s",
								   rspamd_inet_address_to_string(cbd->addr));
				lua_tcp_release_conn(cbd);
			}
		}
	}

	/* cbd may be gone now */
	TCP_RELEASE(cbd);
}

static gboolean
lua_tcp_arg_toiovec(lua_State *L, int pos, struct lua_tcp_cbdata *cbd,
					struct iovec *vec)
{
	struct rspamd_lua_text *t;
	gsize len;
	const char *str;
	struct lua_tcp_dtor *dtor;

	if (lua_type(L, pos) == LUA_TUSERDATA) {
		/* The strict checker raises an error, which would leak the caller's state */
		t = rspamd_lua_check_udata_maybe(L, pos, rspamd_text_classname);

		if (t) {
			vec->iov_base = (void *) t->start;
			vec->iov_len = t->len;

			/*
			 * The data stays owned by the text: keep the text object alive
			 * until the request is over, so neither the owner nor the
			 * garbage collector can free the memory that is being sent
			 */
			lua_pushvalue(L, pos);
			dtor = g_malloc0(sizeof(*dtor));
			dtor->lua_ref = luaL_ref(L, LUA_REGISTRYINDEX);
			LL_PREPEND(cbd->dtors, dtor);
		}
		else {
			msg_err("bad userdata argument at position %d", pos);
			return FALSE;
		}
	}
	else if (lua_type(L, pos) == LUA_TSTRING) {
		str = luaL_checklstring(L, pos, &len);
		vec->iov_base = g_malloc(len);
		dtor = g_malloc0(sizeof(*dtor));
		dtor->dtor = g_free;
		dtor->data = vec->iov_base;
		LL_PREPEND(cbd->dtors, dtor);
		memcpy(vec->iov_base, str, len);
		vec->iov_len = len;
	}
	else {
		msg_err("bad argument at position %d", pos);
		return FALSE;
	}

	return TRUE;
}

/*
 * Releases everything lua_tcp_request has acquired before the connection
 * object got its own lifecycle (ref counting): Lua references, the stop pattern
 * copy, buffers owned by the destructors list and the object itself.
 * It must be called before raising a Lua error (which does a longjmp).
 */
static void
lua_tcp_request_discard(lua_State *L, struct lua_tcp_cbdata *cbd, int cbref,
						int conn_cbref, int error_cbref, char *stop_pattern,
						struct iovec *iov)
{
	if (cbref != -1) {
		luaL_unref(L, LUA_REGISTRYINDEX, cbref);
	}

	if (conn_cbref != -1) {
		luaL_unref(L, LUA_REGISTRYINDEX, conn_cbref);
	}

	if (error_cbref != -1) {
		luaL_unref(L, LUA_REGISTRYINDEX, error_cbref);
	}

	g_free(stop_pattern);
	g_free(iov);

	if (cbd) {
		lua_tcp_free_dtors(L, cbd->dtors);
		g_free(cbd);
	}
}

/***
 * @function rspamd_tcp.request({params})
 * This function creates and sends TCP request to the specified host and port,
 * resolves hostname (if needed) and invokes continuation callback upon data received
 * from the remote peer. This function accepts table of arguments with the following
 * attributes
 *
 * - `task`: rspamd task objects (implies `pool`, `session`, `ev_base`, `config` and `resolver` arguments)
 * - `ev_base`: event base (if no task specified)
 * - `config`: config (required if no task is specified)
 * - `resolver`: DNS resolver (no task)
 * - `session`: events session (no task)
 * - `host`: IP or name of the peer (required)
 * - `port`: remote port to use (0..65535, anything else is an error)
 * - `data`: a table of strings or `rspamd_text` objects that contains data pieces. A text is kept alive by the
 *   connection until it is closed, but a text that is a view of other memory (`text:sub()`, `text:span()`,
 *   `rspamd_text.fromstring(s, true)`) does not keep its parent alive: the parent must outlive the request
 *   (views into the data of the task are fine for requests bound to that task)
 * - `callback`: continuation function (required)
 * - `on_connect`: callback called on connection success (success-only)
 * - `on_error`: callback fired for connect-phase errors only (DNS, socket, connect refused/timeout, SSL handshake). Once the connection is established, errors flow through the regular read/write callback.
 * - `timeout`: floating point value that specifies timeout for IO operations in **seconds** (single deducted budget across all phases — legacy behaviour)
 * - `connect_timeout`: per-phase timeout for the dial. Setting any of `connect_timeout`/`read_timeout`/`write_timeout` opts the request into phased timeouts; unset phase fields fall back to `timeout`.
 * - `read_timeout`: per-phase timeout, armed on each read.
 * - `write_timeout`: per-phase timeout, armed on each write.
 * - `partial`: boolean flag that specifies that callback should be called on any data portion received
 * - `stop_pattern`: stop reading on finding a certain pattern (e.g. \r\n.\r\n for smtp); a string, stripped from the data passed to the callback
 * - `shutdown`: half-close socket after writing (boolean: default false)
 * - `read`: read response after sending request (boolean: default true)
 * - `upstream`: optional upstream object that would be used to get an address
 * @return {boolean} true if request has been sent
 */
static int
lua_tcp_request(lua_State *L)
{
	LUA_TRACE_POINT;
	const char *host;
	char *stop_pattern = NULL;
	unsigned int port;
	int cbref, tp, conn_cbref = -1, error_cbref = -1;
	gsize plen = 0;
	struct ev_loop *event_loop = NULL;
	struct lua_tcp_cbdata *cbd;
	struct rspamd_dns_resolver *resolver = NULL;
	struct rspamd_async_session *session = NULL;
	struct rspamd_task *task = NULL;
	struct rspamd_config *cfg = NULL;
	struct iovec *iov = NULL;
	struct upstream *up = NULL;
	unsigned int niov = 0, total_out;
	uint64_t h;
	double timeout = default_tcp_timeout;
	double connect_timeout = 0.0, read_timeout = 0.0, write_timeout = 0.0;
	gboolean partial = FALSE, do_shutdown = FALSE, do_read = TRUE,
			 ssl = FALSE, ssl_noverify = FALSE, cbref_used = FALSE;

	if (lua_type(L, 1) == LUA_TTABLE) {
		lua_pushstring(L, "host");
		lua_gettable(L, -2);
		host = luaL_checkstring(L, -1);
		lua_pop(L, 1);

		lua_pushstring(L, "port");
		lua_gettable(L, -2);
		if (lua_type(L, -1) == LUA_TNUMBER) {
			lua_Number pn = lua_tonumber(L, -1);

			if (!(pn >= 0 && pn <= 65535)) {
				/* Nothing is allocated yet */
				return luaL_error(L, "invalid port given (correct values: 0..65535)");
			}

			port = (unsigned int) pn;
		}
		else {
			/* We assume that it is a unix socket */
			port = 0;
		}

		lua_pop(L, 1);

		lua_pushstring(L, "callback");
		lua_gettable(L, -2);
		if (host == NULL || lua_type(L, -1) != LUA_TFUNCTION) {
			lua_pop(L, 1);
			msg_err("tcp request has bad params");
			lua_pushboolean(L, FALSE);
			return 1;
		}
		cbref = luaL_ref(L, LUA_REGISTRYINDEX);

		cbd = g_malloc0(sizeof(*cbd));

		lua_pushstring(L, "task");
		lua_gettable(L, -2);
		if (lua_type(L, -1) == LUA_TUSERDATA) {
			/* The strict checker raises an error, so do not use it here */
			task = lua_check_task_maybe(L, -1);

			if (task) {
				event_loop = task->event_loop;
				resolver = task->resolver;
				session = task->s;
				cfg = task->cfg;
			}
		}
		lua_pop(L, 1);

		if (task == NULL) {
			lua_pushstring(L, "ev_base");
			lua_gettable(L, -2);
			if (rspamd_lua_check_udata_maybe(L, -1, rspamd_ev_base_classname)) {
				event_loop = *(struct ev_loop **) lua_touserdata(L, -1);
			}
			else {
				lua_tcp_request_discard(L, cbd, cbref, -1, -1, NULL, NULL);

				return luaL_error(L, "event loop is required");
			}
			lua_pop(L, 1);

			lua_pushstring(L, "session");
			lua_gettable(L, -2);
			if (rspamd_lua_check_udata_maybe(L, -1, rspamd_session_classname)) {
				session = *(struct rspamd_async_session **) lua_touserdata(L, -1);
			}
			else {
				session = NULL;
			}
			lua_pop(L, 1);

			lua_pushstring(L, "config");
			lua_gettable(L, -2);
			if (rspamd_lua_check_udata_maybe(L, -1, rspamd_config_classname)) {
				cfg = *(struct rspamd_config **) lua_touserdata(L, -1);
			}
			else {
				cfg = NULL;
			}
			lua_pop(L, 1);

			if (cfg == NULL) {
				/* Everything below (timers, Lua state, resolver) needs it */
				lua_tcp_request_discard(L, cbd, cbref, -1, -1, NULL, NULL);

				return luaL_error(L, "tcp request has bad params: either task "
									 "or config (together with ev_base) is required");
			}

			lua_pushstring(L, "resolver");
			lua_gettable(L, -2);
			if (rspamd_lua_check_udata_maybe(L, -1, rspamd_resolver_classname)) {
				resolver = *(struct rspamd_dns_resolver **) lua_touserdata(L, -1);
			}
			else {
				resolver = lua_tcp_global_resolver(event_loop, cfg);
			}
			lua_pop(L, 1);
		}

		lua_pushstring(L, "timeout");
		lua_gettable(L, -2);
		if (lua_type(L, -1) == LUA_TNUMBER) {
			timeout = lua_tonumber(L, -1);
		}
		lua_pop(L, 1);

		lua_pushstring(L, "connect_timeout");
		lua_gettable(L, -2);
		if (lua_type(L, -1) == LUA_TNUMBER) {
			connect_timeout = lua_tonumber(L, -1);
		}
		lua_pop(L, 1);

		lua_pushstring(L, "read_timeout");
		lua_gettable(L, -2);
		if (lua_type(L, -1) == LUA_TNUMBER) {
			read_timeout = lua_tonumber(L, -1);
		}
		lua_pop(L, 1);

		lua_pushstring(L, "write_timeout");
		lua_gettable(L, -2);
		if (lua_type(L, -1) == LUA_TNUMBER) {
			write_timeout = lua_tonumber(L, -1);
		}
		lua_pop(L, 1);

		lua_pushstring(L, "stop_pattern");
		lua_gettable(L, -2);
		if (lua_type(L, -1) == LUA_TSTRING) {
			const char *p;

			p = lua_tolstring(L, -1, &plen);

			if (p && plen > 0) {
				stop_pattern = g_malloc(plen);
				memcpy(stop_pattern, p, plen);
			}
		}
		lua_pop(L, 1);

		lua_pushstring(L, "partial");
		lua_gettable(L, -2);
		if (lua_type(L, -1) == LUA_TBOOLEAN) {
			partial = lua_toboolean(L, -1);
		}
		lua_pop(L, 1);

		lua_pushstring(L, "shutdown");
		lua_gettable(L, -2);
		if (lua_type(L, -1) == LUA_TBOOLEAN) {
			do_shutdown = lua_toboolean(L, -1);
		}
		lua_pop(L, 1);

		lua_pushstring(L, "read");
		lua_gettable(L, -2);
		if (lua_type(L, -1) == LUA_TBOOLEAN) {
			do_read = lua_toboolean(L, -1);
		}
		lua_pop(L, 1);

		lua_pushstring(L, "ssl");
		lua_gettable(L, -2);
		if (lua_type(L, -1) == LUA_TBOOLEAN) {
			ssl = lua_toboolean(L, -1);
		}
		lua_pop(L, 1);

		lua_pushstring(L, "ssl_noverify");
		lua_gettable(L, -2);
		if (lua_type(L, -1) == LUA_TBOOLEAN) {
			ssl_noverify = lua_toboolean(L, -1);
			lua_pop(L, 1);
		}
		else {
			lua_pop(L, 1); /* Previous nil... */
			/* Similar to lua http, meh... */
			lua_pushstring(L, "no_ssl_verify");
			lua_gettable(L, -2);

			if (lua_type(L, -1) == LUA_TBOOLEAN) {
				ssl_noverify = lua_toboolean(L, -1);
			}

			lua_pop(L, 1);
		}

		lua_pushstring(L, "on_connect");
		lua_gettable(L, -2);

		if (lua_type(L, -1) == LUA_TFUNCTION) {
			conn_cbref = luaL_ref(L, LUA_REGISTRYINDEX);
		}
		else {
			lua_pop(L, 1);
		}

		lua_pushstring(L, "on_error");
		lua_gettable(L, -2);

		if (lua_type(L, -1) == LUA_TFUNCTION) {
			error_cbref = luaL_ref(L, LUA_REGISTRYINDEX);
		}
		else {
			lua_pop(L, 1);
		}

		lua_pushstring(L, "upstream");
		lua_gettable(L, -2);

		if (lua_type(L, -1) == LUA_TUSERDATA) {
			/* The strict checker raises an error, so do not use it here */
			struct rspamd_lua_upstream *lup =
				rspamd_lua_check_udata_maybe(L, -1, rspamd_upstream_classname);

			if (lup) {
				/* Preserve pointer in case if lup is destructed */
				up = lup->up;
			}
		}

		lua_pop(L, 1);

		lua_pushstring(L, "data");
		lua_gettable(L, -2);
		total_out = 0;

		tp = lua_type(L, -1);
		if (tp == LUA_TSTRING || tp == LUA_TUSERDATA) {
			iov = g_malloc(sizeof(*iov));
			niov = 1;

			if (!lua_tcp_arg_toiovec(L, -1, cbd, iov)) {
				lua_pop(L, 1);
				msg_err("tcp request has bad data argument");
				lua_tcp_request_discard(L, cbd, cbref, conn_cbref, error_cbref,
										stop_pattern, iov);
				lua_pushboolean(L, FALSE);

				return 1;
			}

			total_out = iov[0].iov_len;
		}
		else if (tp == LUA_TTABLE) {
			/* Count parts */
			lua_pushnil(L);
			while (lua_next(L, -2) != 0) {
				niov++;
				lua_pop(L, 1);
			}

			iov = g_malloc(sizeof(*iov) * niov);
			lua_pushnil(L);
			niov = 0;

			while (lua_next(L, -2) != 0) {
				if (!lua_tcp_arg_toiovec(L, -1, cbd, &iov[niov])) {
					lua_pop(L, 2);
					msg_err("tcp request has bad data argument at pos %d", niov);
					lua_tcp_request_discard(L, cbd, cbref, conn_cbref, error_cbref,
											stop_pattern, iov);
					lua_pushboolean(L, FALSE);

					return 1;
				}

				total_out += iov[niov].iov_len;
				niov++;

				lua_pop(L, 1);
			}
		}

		lua_pop(L, 1);
	}
	else {
		return luaL_error(L, "tcp request has bad params");
	}

	cbd->task = task;

	if (task) {
		cbd->item = rspamd_symcache_get_cur_item(task);
	}

	cbd->cfg = cfg;
	h = rspamd_random_uint64_fast();
	rspamd_snprintf(cbd->tag, sizeof(cbd->tag), "%uxL", h);
	cbd->handlers = g_queue_new();
	cbd->hostname = g_strdup(host);

	if (total_out > 0) {
		struct lua_tcp_handler *wh;

		wh = g_malloc0(sizeof(*wh));
		wh->type = LUA_WANT_WRITE;
		wh->h.w.iov = iov;
		wh->h.w.iovlen = niov;
		wh->h.w.total_bytes = total_out;
		wh->h.w.pos = 0;
		/* Cannot set write handler here */
		wh->h.w.cbref = -1;

		if (cbref != -1 && !do_read) {
			/* We have write only callback */
			wh->h.w.cbref = cbref;
			cbref_used = TRUE;
		}
		else {
			/* We have simple client callback */
			wh->h.w.cbref = -1;
		}

		g_queue_push_tail(cbd->handlers, wh);
	}
	else {
		/* Nothing to send: the vector array is of no use */
		g_free(iov);
		iov = NULL;
	}

	cbd->event_loop = event_loop;
	cbd->fd = -1;
	cbd->port = port;

	/*
	 * Phased vs legacy timeout selection. If the caller set ANY of the per-
	 * phase fields, switch to phased mode: each phase gets its own budget,
	 * unset phase fields fall back to `timeout`. Otherwise, preserve the
	 * existing single-deducted-budget contract for callers that pass only
	 * `timeout`.
	 */
	if (connect_timeout > 0 || read_timeout > 0 || write_timeout > 0) {
		cbd->connect_timeout = connect_timeout > 0 ? connect_timeout : timeout;
		cbd->read_timeout = read_timeout > 0 ? read_timeout : timeout;
		cbd->write_timeout = write_timeout > 0 ? write_timeout : timeout;
		cbd->use_deduction = FALSE;
	}
	else {
		cbd->connect_timeout = timeout;
		cbd->read_timeout = timeout;
		cbd->write_timeout = timeout;
		cbd->use_deduction = TRUE;
	}
	cbd->ev.timeout = cbd->connect_timeout;

	if (ssl) {
		cbd->flags |= LUA_TCP_FLAG_SSL;

		if (ssl_noverify) {
			cbd->flags |= LUA_TCP_FLAG_SSL_NOVERIFY;
		}
	}

	if (do_read) {
		cbd->in = g_byte_array_sized_new(8192);
	}
	else {
		/* Save some space... */
		cbd->in = g_byte_array_new();
	}

	if (partial) {
		cbd->flags |= LUA_TCP_FLAG_PARTIAL;
	}

	if (do_shutdown) {
		cbd->flags |= LUA_TCP_FLAG_SHUTDOWN;
	}

	if (do_read) {
		struct lua_tcp_handler *rh;

		rh = g_malloc0(sizeof(*rh));
		rh->type = LUA_WANT_READ;
		rh->h.r.cbref = cbref;
		cbref_used = TRUE;
		rh->h.r.stop_pattern = stop_pattern;
		rh->h.r.plen = plen;
		g_queue_push_tail(cbd->handlers, rh);
	}
	else {
		/* No read handler is going to use the pattern */
		g_free(stop_pattern);
		stop_pattern = NULL;
	}

	if (!cbref_used) {
		/* The main callback is attached to no handler, so it would never be called */
		luaL_unref(L, LUA_REGISTRYINDEX, cbref);
		cbref = -1;
	}

	/*
	 * Always seat an explicit LUA_WANT_CONNECT marker at the queue head so
	 * the dial gets its own EV_WRITE arming under `connect_timeout`, and
	 * LUA_TCP_FLAG_CONNECTED is set in the proper connect-phase path. Three
	 * shapes need this:
	 *
	 *   1. Pure probe (empty queue, only on_connect/on_error registered):
	 *      without the marker plan_handler_event would tear the session
	 *      down before the dial completes.
	 *
	 *   2. Read-without-prior-write (queue head LUA_WANT_READ): without
	 *      the marker plan_handler_event arms EV_READ with read_timeout
	 *      straight away, the socket-writable connect signal is never
	 *      consumed, LUA_TCP_FLAG_CONNECTED stays unset, and any pre-byte
	 *      error/timeout misroutes to on_error (looking like a connect
	 *      failure) -- plus FINISHED|CONNECTED gates on conn:close() leak
	 *      refcounts.
	 *
	 *   3. Write-first (queue head LUA_WANT_WRITE): EV_WRITE is naturally
	 *      armed (writes require socket-writable), so connect-error
	 *      *routing* already worked. But the timer was armed with
	 *      `write_timeout`, not `connect_timeout` -- so a black-holed SYN
	 *      sat under the write budget and the caller's `connect_timeout`
	 *      setting was silently ignored. The marker re-arms the timer
	 *      under `connect_timeout`; after the dial resolves,
	 *      plan_handler_event re-arms EV_WRITE under `write_timeout` for
	 *      the actual write.
	 *
	 * In every shape the marker is shifted in lua_tcp_connect_helper once
	 * the connect resolves.
	 */
	if (g_queue_get_length(cbd->handlers) == 0) {
		if (conn_cbref != -1 || error_cbref != -1) {
			struct lua_tcp_handler *ch = g_malloc0(sizeof(*ch));
			ch->type = LUA_WANT_CONNECT;
			g_queue_push_tail(cbd->handlers, ch);
		}
	}
	else {
		struct lua_tcp_handler *ch = g_malloc0(sizeof(*ch));
		ch->type = LUA_WANT_CONNECT;
		g_queue_push_head(cbd->handlers, ch);
	}

	cbd->connect_cb = conn_cbref;
	cbd->error_cbref = error_cbref;
	REF_INIT_RETAIN(cbd, lua_tcp_maybe_free);

	if (up) {
		cbd->up = rspamd_upstream_ref(up);
	}

	if (session) {
		cbd->session = session;

		if (rspamd_session_blocked(session)) {
			/* Nothing has been registered with the item yet */
			cbd->item = NULL;
			lua_tcp_push_error(cbd, TRUE, "async session is the blocked state");
			/* cbd may be freed by this call, do not touch it afterwards */
			lua_tcp_release_conn(cbd);
			lua_pushboolean(L, FALSE);

			return 1;
		}
	}

	if (cbd->up) {
		/* Use upstream to get addr */
		cbd->addr = rspamd_inet_address_copy(rspamd_upstream_addr_next(cbd->up), NULL);

		/* Host is numeric IP, no need to resolve */
		lua_tcp_register_watcher(cbd);

		if (!lua_tcp_make_connection(cbd)) {
			/* The only failure charged to the upstream for this connection */
			lua_tcp_upstream_fail(cbd, true, "failed to connect");
			lua_tcp_push_error(cbd, TRUE, "cannot connect to the host: %s", host);
			lua_pushboolean(L, FALSE);

			/* No reset of the item as watcher has been registered */
			lua_tcp_release_conn(cbd);

			return 1;
		}
	}
	else if (rspamd_parse_inet_address(&cbd->addr,
									   host, strlen(host), RSPAMD_INET_ADDRESS_PARSE_DEFAULT)) {
		rspamd_inet_address_set_port(cbd->addr, port);
		/* Host is numeric IP, no need to resolve */
		lua_tcp_register_watcher(cbd);

		if (!lua_tcp_make_connection(cbd)) {
			lua_tcp_push_error(cbd, TRUE, "cannot connect to the host: %s", host);
			lua_pushboolean(L, FALSE);

			/* No reset of the item as watcher has been registered */
			lua_tcp_release_conn(cbd);

			return 1;
		}
	}
	else {
		if (task == NULL) {
			if (!rspamd_dns_resolver_request(resolver, session, NULL, lua_tcp_dns_handler, cbd,
											 RDNS_REQUEST_A, host)) {
				lua_tcp_push_error(cbd, TRUE, "cannot resolve host: %s", host);
				lua_pushboolean(L, FALSE);
				cbd->item = NULL; /* To avoid decrease with no watcher */
				lua_tcp_release_conn(cbd);

				return 1;
			}
			else {
				lua_tcp_register_watcher(cbd);
			}
		}
		else {
			if (!rspamd_dns_resolver_request_task(task, lua_tcp_dns_handler, cbd,
												  RDNS_REQUEST_A, host)) {
				lua_tcp_push_error(cbd, TRUE, "cannot resolve host: %s", host);
				lua_pushboolean(L, FALSE);
				cbd->item = NULL; /* To avoid decrease with no watcher */

				lua_tcp_release_conn(cbd);

				return 1;
			}
			else {
				lua_tcp_register_watcher(cbd);
			}
		}
	}

	lua_pushboolean(L, TRUE);
	return 1;
}

/***
 * @function rspamd_tcp.connect_sync({params})
 * Creates new pseudo-synchronous connection to the specific address:port
 *
 * - `task`: rspamd task objects (implies `pool`, `session`, `ev_base` and `resolver` arguments)
 * - `ev_base`: event base (if no task specified)
 * - `resolver`: DNS resolver (no task)
 * - `session`: events session (no task)
 * - `config`: config (no task)
 * - `host`: IP or name of the peer (required)
 * - `port`: remote port to use (0..65535)
 * - `timeout`: floating point value that specifies timeout for IO operations in **seconds** (default 5)
 *
 * TLS is NOT supported by the synchronous API: passing `ssl = true` raises an error (use
 * `rspamd_tcp.request`, which supports `ssl` and `starttls`).
 *
 * It yields: the calling coroutine is resumed when the connection is established (or has failed).
 * @return {boolean, connection|error} resumes with `true, connection` or `false, error message`
 */
static int
lua_tcp_connect_sync(lua_State *L)
{
	LUA_TRACE_POINT;
	GError *err = NULL;

	int64_t port = -1;
	double timeout = default_tcp_timeout;
	const char *host = NULL;
	uint64_t h;

	struct rspamd_task *task = NULL;
	struct rspamd_async_session *session = NULL;
	struct rspamd_dns_resolver *resolver = NULL;
	struct rspamd_config *cfg = NULL;
	struct ev_loop *ev_base = NULL;
	struct lua_tcp_cbdata *cbd;
	struct thread_entry *thread;

	if (lua_type(L, 1) == LUA_TTABLE) {
		gboolean want_ssl;

		/* The argument parser below ignores unknown fields, check it by hand */
		lua_pushstring(L, "ssl");
		lua_gettable(L, 1);
		want_ssl = lua_toboolean(L, -1);
		lua_pop(L, 1);

		if (want_ssl) {
			return luaL_error(L, "connect_sync does not support TLS (ssl = true): "
								 "use rspamd_tcp.request with `ssl` or `starttls` instead");
		}
	}

	int arguments_validated = rspamd_lua_parse_table_arguments(L, 1, &err,
															   RSPAMD_LUA_PARSE_ARGUMENTS_DEFAULT,
															   "task=U{task};session=U{session};resolver=U{resolver};ev_base=U{ev_base};"
															   "*host=S;*port=I;timeout=D;config=U{config}",
															   &task, &session, &resolver, &ev_base,
															   &host, &port, &timeout, &cfg);

	if (!arguments_validated) {
		if (err) {
			/* lua_error() does not return: the message is copied first */
			lua_pushfstring(L, "invalid arguments: %s", err->message);
			g_error_free(err);

			return lua_error(L);
		}

		return luaL_error(L, "invalid arguments");
	}

	if (0 > port || port > 65535) {
		return luaL_error(L, "invalid port given (correct values: 0..65535)");
	}

	if (task == NULL && (cfg == NULL || ev_base == NULL || session == NULL)) {
		return luaL_error(L, "invalid arguments: either task or config+ev_base+session should be set");
	}

	if (isnan(timeout)) {
		/* rspamd_lua_parse_table_arguments() sets missing N field to zero */
		timeout = default_tcp_timeout;
	}

	if (task) {
		cfg = task->cfg;
	}

	/*
	 * The caller is suspended until the connection is established: nothing
	 * may be started unless it is a pooled coroutine that can yield right now.
	 * A config made without Lua (e.g. by rspamd_util.config_from_ucl) has no
	 * thread pool at all.
	 */
	thread = cfg->lua_thread_pool ? lua_thread_pool_get_yieldable_entry(cfg->lua_thread_pool, L) : NULL;

	if (thread == NULL) {
		return luaL_error(L, "connect_sync must be called from a coroutine that can yield "
							 "(a symbol registered with flags = 'coro', not an async callback)");
	}

	cbd = g_new0(struct lua_tcp_cbdata, 1);

	if (task) {
		static const char hexdigests[] = "0123456789abcdef";

		ev_base = task->event_loop;
		session = task->s;
		/* Make a readable tag */
		int tag_len = rspamd_log_process_id(rspamd_log_default_logger(),
											task->task_pool->tag.uid, cbd->tag);

		/* The last visible character tells connections of a task apart */
		if (tag_len > 0) {
			cbd->tag[tag_len - 1] = hexdigests[GPOINTER_TO_INT(cbd) & 0xf];
		}

		cbd->tag[tag_len] = '\0';
	}
	else {
		h = rspamd_random_uint64_fast();
		rspamd_snprintf(cbd->tag, sizeof(cbd->tag), "%uxL", h);
	}

	if (resolver == NULL) {
		if (task) {
			resolver = task->resolver;
		}
		else {
			resolver = lua_tcp_global_resolver(ev_base, cfg);
		}
	}

	cbd->task = task;
	cbd->cfg = cfg;
	cbd->thread = thread;
	cbd->thread_generation = thread->generation;

	cbd->handlers = g_queue_new();

	cbd->event_loop = ev_base;
	cbd->flags |= LUA_TCP_FLAG_SYNC;
	cbd->fd = -1;
	cbd->port = (uint16_t) port;

	cbd->in = g_byte_array_new();

	cbd->connect_cb = -1;
	cbd->error_cbref = -1;
	cbd->connect_timeout = timeout;
	cbd->read_timeout = timeout;
	cbd->write_timeout = timeout;
	/*
	 * Every operation (connect, each read and each write) has its own full
	 * timeout: a connection may live much longer than a single budget
	 */
	cbd->use_deduction = FALSE;
	cbd->ev.timeout = cbd->connect_timeout;

	REF_INIT_RETAIN(cbd, lua_tcp_maybe_free);

	if (task) {
		rspamd_mempool_add_destructor(task->task_pool, lua_tcp_sync_session_dtor, cbd);
	}

	struct lua_tcp_handler *wh;

	wh = g_malloc0(sizeof(*wh));
	wh->type = LUA_WANT_CONNECT;

	g_queue_push_tail(cbd->handlers, wh);

	if (session) {
		cbd->session = session;

		if (rspamd_session_blocked(session)) {
			TCP_RELEASE(cbd);
			lua_pushboolean(L, FALSE);
			lua_pushliteral(L, "Session is being destroyed, requests are not allowed");

			return 2;
		}
	}

	if (rspamd_parse_inet_address(&cbd->addr,
								  host, strlen(host), RSPAMD_INET_ADDRESS_PARSE_DEFAULT)) {
		rspamd_inet_address_set_port(cbd->addr, (uint16_t) port);
		/* Host is numeric IP, no need to resolve */
		if (!lua_tcp_make_connection(cbd)) {
			lua_pushboolean(L, FALSE);
			lua_pushliteral(L, "Failed to initiate connection");

			TCP_RELEASE(cbd);

			return 2;
		}
	}
	else {
		if (task == NULL) {
			if (!rspamd_dns_resolver_request(resolver, session, NULL, lua_tcp_dns_handler, cbd,
											 RDNS_REQUEST_A, host)) {
				lua_pushboolean(L, FALSE);
				lua_pushliteral(L, "Failed to initiate dns request");

				TCP_RELEASE(cbd);

				return 2;
			}
			else {
				lua_tcp_register_watcher(cbd);
			}
		}
		else {
			cbd->item = rspamd_symcache_get_cur_item(task);

			if (!rspamd_dns_resolver_request_task(task, lua_tcp_dns_handler, cbd,
												  RDNS_REQUEST_A, host)) {
				cbd->item = NULL; /* We have not registered watcher */
				lua_pushboolean(L, FALSE);
				lua_pushliteral(L, "Failed to initiate dns request");
				TCP_RELEASE(cbd);

				return 2;
			}
			else {
				lua_tcp_register_watcher(cbd);
			}
		}
	}

	/* Keep the coroutine alive until the matching resume; see resume sites */
	lua_thread_pool_retain_entry(cbd->thread);

	return lua_thread_yield(cbd->thread, 0);
}

/*
 * Closes the descriptor and the TLS session, and drops everything that is only
 * needed for IO. The object itself (and the handlers queued) is destroyed when
 * the connection reference is released
 */
static void
lua_tcp_close_conn(struct lua_tcp_cbdata *cbd)
{
	cbd->flags |= LUA_TCP_FLAG_FINISHED;

	/* A closed connection reports nothing more */
	g_free(cbd->pending_err);
	cbd->pending_err = NULL;

	if (cbd->ssl_conn) {
		/* TODO: postpone close in case ssl is used ! */
		rspamd_ssl_connection_free(cbd->ssl_conn);
		cbd->ssl_conn = NULL;
	}

	if (cbd->fd != -1) {
		rspamd_ev_watcher_stop(cbd->event_loop, &cbd->ev);
		close(cbd->fd);
		cbd->fd = -1;
	}

	if (cbd->addr) {
		rspamd_inet_address_free(cbd->addr);
		cbd->addr = NULL;
	}

	if (cbd->up) {
		rspamd_upstream_unref(cbd->up);
		cbd->up = NULL;
	}
}

/*
 * Closes the connection; the ownership reference is dropped here unless a
 * callback of this connection is running: then the dispatcher that has called
 * it releases the reference when the callback returns. The connection may be
 * destroyed by this call, so cbd must not be touched afterwards.
 */
static void
lua_tcp_close_and_release(struct lua_tcp_cbdata *cbd)
{
	lua_tcp_close_conn(cbd);

	if (cbd->cb_depth == 0) {
		lua_tcp_release_conn(cbd);
	}
}

/***
 * @method tcp:close()
 *
 * Closes TCP connection. The handlers that are still queued are dropped without
 * being called. It is safe to call it from any callback of the connection and
 * from anywhere else (e.g. a timer), and on a handle of a connection that is
 * already gone (then it does nothing)
 */
static int
lua_tcp_close(lua_State *L)
{
	LUA_TRACE_POINT;
	struct lua_tcp_cbdata *cbd = lua_check_tcp(L, 1);

	if (cbd == NULL) {
		/* The connection is already destroyed */
		return 0;
	}

	lua_tcp_close_and_release(cbd);

	return 0;
}

static int
lua_tcp_add_read(lua_State *L)
{
	LUA_TRACE_POINT;
	struct lua_tcp_cbdata *cbd = lua_check_tcp(L, 1);
	struct lua_tcp_handler *rh;
	char *stop_pattern = NULL;
	const char *p;
	gsize plen = 0;
	int cbref = -1;

	if (cbd == NULL || lua_tcp_conn_closed(cbd)) {
		/* Nothing would ever be called: do not queue it */
		lua_pushboolean(L, FALSE);
		lua_pushliteral(L, "connection is closed");

		return 2;
	}

	if (lua_type(L, 2) == LUA_TFUNCTION) {
		lua_pushvalue(L, 2);
		cbref = luaL_ref(L, LUA_REGISTRYINDEX);
	}

	if (lua_type(L, 3) == LUA_TSTRING) {
		p = lua_tolstring(L, 3, &plen);

		if (p && plen > 0) {
			stop_pattern = g_malloc(plen);
			memcpy(stop_pattern, p, plen);
		}
	}

	rh = g_malloc0(sizeof(*rh));
	rh->type = LUA_WANT_READ;
	rh->h.r.cbref = cbref;
	rh->h.r.stop_pattern = stop_pattern;
	rh->h.r.plen = plen;
	msg_debug_tcp("added read event, cbref: %d", cbref);

	g_queue_push_tail(cbd->handlers, rh);
	lua_pushboolean(L, TRUE);

	return 1;
}

static int
lua_tcp_add_write(lua_State *L)
{
	LUA_TRACE_POINT;
	struct lua_tcp_cbdata *cbd = lua_check_tcp(L, 1);
	struct lua_tcp_handler *wh;
	int cbref = -1, tp;
	struct iovec *iov = NULL;
	unsigned int niov = 0;
	gsize total_out = 0;

	if (cbd == NULL || lua_tcp_conn_closed(cbd)) {
		/* Nothing would ever be called: do not queue it */
		lua_pushboolean(L, FALSE);
		lua_pushliteral(L, "connection is closed");

		return 2;
	}

	tp = lua_type(L, 3);

	if (tp != LUA_TSTRING && tp != LUA_TUSERDATA && tp != LUA_TTABLE) {
		/* Nothing is acquired yet */
		msg_err("tcp add_write: data must be a string, rspamd{text} or a table of them");
		lua_pushboolean(L, FALSE);

		return 1;
	}

	if (lua_type(L, 2) == LUA_TFUNCTION) {
		lua_pushvalue(L, 2);
		cbref = luaL_ref(L, LUA_REGISTRYINDEX);
	}

	if (tp == LUA_TSTRING || tp == LUA_TUSERDATA) {
		iov = g_malloc(sizeof(*iov));
		niov = 1;

		if (!lua_tcp_arg_toiovec(L, 3, cbd, iov)) {
			msg_err("tcp request has bad data argument");
			if (cbref != -1) {
				luaL_unref(L, LUA_REGISTRYINDEX, cbref);
			}
			lua_pushboolean(L, FALSE);
			g_free(iov);

			return 1;
		}

		total_out = iov[0].iov_len;
	}
	else {
		/* Count parts */
		lua_pushvalue(L, 3);

		lua_pushnil(L);
		while (lua_next(L, -2) != 0) {
			niov++;
			lua_pop(L, 1);
		}

		iov = g_malloc(sizeof(*iov) * niov);
		lua_pushnil(L);
		niov = 0;

		while (lua_next(L, -2) != 0) {
			if (!lua_tcp_arg_toiovec(L, -1, cbd, &iov[niov])) {
				lua_pop(L, 2);
				msg_err("tcp request has bad data argument at pos %d", niov);
				if (cbref != -1) {
					luaL_unref(L, LUA_REGISTRYINDEX, cbref);
				}
				lua_pushboolean(L, FALSE);
				/* cbd is the live connection owned by the Lua object */
				g_free(iov);

				return 1;
			}

			total_out += iov[niov].iov_len;
			niov++;

			lua_pop(L, 1);
		}

		lua_pop(L, 1);
	}

	if (total_out == 0) {
		/*
		 * An empty write is legal: the handler still has to be completed
		 * (its callback called), but there is nothing to send
		 */
		g_free(iov);
		iov = NULL;
		niov = 0;
	}

	wh = g_malloc0(sizeof(*wh));
	wh->type = LUA_WANT_WRITE;
	wh->h.w.iov = iov;
	wh->h.w.iovlen = niov;
	wh->h.w.total_bytes = total_out;
	wh->h.w.pos = 0;
	/* Cannot set write handler here */
	wh->h.w.cbref = cbref;
	msg_debug_tcp("added write event, cbref: %d", cbref);

	g_queue_push_tail(cbd->handlers, wh);
	lua_pushboolean(L, TRUE);

	return 1;
}

static int
lua_tcp_shift_callback(lua_State *L)
{
	LUA_TRACE_POINT;
	struct lua_tcp_cbdata *cbd = lua_check_tcp(L, 1);

	if (cbd == NULL) {
		return luaL_error(L, "connection is closed");
	}

	lua_tcp_shift_handler(cbd);

	/*
	 * Inside a callback the dispatcher looks at the real head itself once
	 * the callback returns; planning here could process buffered data that
	 * the dispatcher has not consumed yet
	 */
	if (cbd->cb_depth == 0) {
		lua_tcp_plan_handler_event(cbd, TRUE, TRUE);
	}

	return 0;
}

static struct lua_tcp_cbdata *
lua_check_sync_tcp(lua_State *L, int pos)
{
	void *ud = rspamd_lua_check_udata(L, pos, rspamd_tcp_sync_classname);
	luaL_argcheck(L, ud != NULL, pos, "'tcp' expected");
	return ud ? *((struct lua_tcp_cbdata **) ud) : NULL;
}

/*
 * Fails the operation that `close` has found pending. It runs from the event
 * loop and not from `close`: the coroutine of the operation must not run
 * inside the caller of `close`, and the removal of the session event that may
 * follow must not finish the task under that caller
 */
static void
lua_tcp_sync_close_cb(struct ev_loop *loop, ev_timer *w, int revents)
{
	struct lua_tcp_cbdata *cbd = (struct lua_tcp_cbdata *) w->data;

	/* The task can be destroyed meanwhile, and then the operation is dropped */
	if (cbd->thread != NULL) {
		/* Drops the reference of the operation: cbd can be freed by this call */
		lua_tcp_push_error(cbd, FALSE, "connection is closed");
	}
}

static int
lua_tcp_sync_close(lua_State *L)
{
	LUA_TRACE_POINT;
	struct lua_tcp_cbdata *cbd = lua_check_sync_tcp(L, 1);

	if (cbd == NULL) {
		return luaL_error(L, "invalid arguments [self is not rspamd{tcp_sync}]");
	}
	cbd->flags |= LUA_TCP_FLAG_FINISHED;

	if (cbd->fd != -1) {
		rspamd_ev_watcher_stop(cbd->event_loop, &cbd->ev);
		close(cbd->fd);
		cbd->fd = -1;
	}

	if (cbd->thread != NULL && !ev_is_active(&cbd->close_ev)) {
		/*
		 * Another coroutine waits for an operation, which cannot complete on
		 * a closed descriptor: it gets an error instead
		 */
		ev_timer_init(&cbd->close_ev, lua_tcp_sync_close_cb, 0.0, 0.0);
		cbd->close_ev.data = cbd;
		ev_timer_start(cbd->event_loop, &cbd->close_ev);
	}

	return 0;
}

static void
lua_tcp_sync_session_dtor(gpointer ud)
{
	struct lua_tcp_cbdata *cbd = ud;
	struct thread_entry *thread = cbd->thread;
	guint64 generation = cbd->thread_generation;
	struct rspamd_task *task = cbd->task;

	cbd->flags |= LUA_TCP_FLAG_FINISHED;

	if (cbd->fd != -1) {
		msg_debug("closing sync TCP connection");
		rspamd_ev_watcher_stop(cbd->event_loop, &cbd->ev);
		close(cbd->fd);
		cbd->fd = -1;
	}

	/* Task is gone, we should not try use it anymore */
	cbd->task = NULL;
	/* The symcache item belongs to the task as well */
	cbd->item = NULL;

	/* All events are removed when task is done, we should not refer them */
	cbd->async_ev = NULL;

	if (thread != NULL) {
		/*
		 * An operation is pending: its coroutine would never be resumed, as no
		 * event is going to fire any more. Drop what the operation holds: the
		 * entry reference taken at the yield and the connection reference.
		 *
		 * A coroutine of this very task is terminated by the task itself (the
		 * guard of lua_thread_pool_get_for_task, run by this pool cleanup
		 * before or after us) without the thread pool, which can be gone with
		 * the config for a task that runs on a pool of its caller. If the guard
		 * has run, the entry is dead and the pool holds no reference to it any
		 * more, so it must not be terminated again.
		 * A coroutine of anything else (another task, the config) is
		 * terminated here, but only if it is still the very coroutine suspended
		 * by us: a dead entry is done with, a recycled one belongs to somebody
		 * else
		 */
		cbd->thread = NULL;

		if (thread->state == LUA_THREAD_YIELDED && thread->generation == generation &&
			thread->task != task) {
			lua_thread_pool_terminate_entry_full(cbd->cfg->lua_thread_pool,
												 thread, G_STRLOC, true);
		}

		lua_thread_pool_release_entry(thread);
		/* This may free the connection (if no handle owns it): the last access */
		TCP_RELEASE(cbd);
	}
}

/* Common checks of the sync operations: sets *thread to the running coroutine */
static int
lua_tcp_sync_op_check(lua_State *L, struct lua_tcp_cbdata *cbd,
					  struct thread_entry **thread)
{
	if (lua_tcp_conn_closed(cbd)) {
		lua_pushboolean(L, FALSE);
		lua_pushliteral(L, "connection is closed");

		return 2;
	}

	if (cbd->thread != NULL) {
		lua_pushboolean(L, FALSE);
		lua_pushliteral(L, "another operation is in progress on this connection");

		return 2;
	}

	/* Checked before anything is queued: the caller must be able to wait */
	*thread = lua_thread_pool_get_yieldable_entry(cbd->cfg->lua_thread_pool, L);

	if (*thread == NULL) {
		return luaL_error(L, "tcp_sync methods must be called from a coroutine that can yield "
							 "(a symbol registered with flags = 'coro', not an async callback)");
	}

	return 0;
}

/*
 * Queues the handler of an operation and starts it: the coroutine that is
 * going to yield is the one to be resumed for it, and the references taken
 * here are dropped when that resume happens. The session waits for the
 * operation: the event of the connection is removed whenever it becomes idle
 * (lua_tcp_maybe_free), so the operation registers one unless it is there.
 * Takes the handler over, also when it fails
 */
static int
lua_tcp_sync_op_start(lua_State *L, struct lua_tcp_cbdata *cbd,
					  struct thread_entry *thread, struct lua_tcp_handler *hdl)
{
	if (cbd->async_ev == NULL && !lua_tcp_register_event(cbd)) {
		lua_tcp_free_handler(cbd, hdl);
		lua_pushboolean(L, FALSE);
		lua_pushliteral(L, "Session is being destroyed, requests are not allowed");

		return 2;
	}

	g_queue_push_tail(cbd->handlers, hdl);
	TCP_RETAIN(cbd);
	cbd->thread = thread;
	cbd->thread_generation = thread->generation;

	/* Keep the coroutine alive until the matching resume; see resume sites */
	lua_thread_pool_retain_entry(thread);

	lua_tcp_plan_handler_event(cbd, TRUE, TRUE);

	return lua_thread_yield(thread, 0);
}

static int
lua_tcp_sync_read_once(lua_State *L)
{
	LUA_TRACE_POINT;
	struct lua_tcp_cbdata *cbd = lua_check_sync_tcp(L, 1);
	struct lua_tcp_handler *rh;
	struct thread_entry *thread = NULL;
	int ret;

	if (cbd == NULL) {
		return luaL_error(L, "invalid arguments [self is not rspamd{tcp_sync}]");
	}

	ret = lua_tcp_sync_op_check(L, cbd, &thread);

	if (ret != 0) {
		return ret;
	}

	rh = g_malloc0(sizeof(*rh));
	rh->type = LUA_WANT_READ;
	rh->h.r.cbref = -1;

	msg_debug_tcp("added read sync event, thread: %p", thread);

	return lua_tcp_sync_op_start(L, cbd, thread, rh);
}

static int
lua_tcp_sync_write(lua_State *L)
{
	LUA_TRACE_POINT;
	struct lua_tcp_cbdata *cbd = lua_check_sync_tcp(L, 1);
	struct lua_tcp_handler *wh;
	int tp, ret;
	struct iovec *iov = NULL;
	unsigned int niov = 0;
	gsize total_out = 0;
	struct thread_entry *thread = NULL;

	if (cbd == NULL) {
		return luaL_error(L, "invalid arguments [self is not rspamd{tcp_sync}]");
	}

	tp = lua_type(L, 2);

	if (tp != LUA_TSTRING && tp != LUA_TUSERDATA && tp != LUA_TTABLE) {
		return luaL_error(L, "invalid arguments second parameter (data) is expected to be either string, rspamd{text} or a table of them");
	}

	ret = lua_tcp_sync_op_check(L, cbd, &thread);

	if (ret != 0) {
		return ret;
	}

	if (tp == LUA_TSTRING || tp == LUA_TUSERDATA) {
		iov = g_malloc(sizeof(*iov));
		niov = 1;

		if (!lua_tcp_arg_toiovec(L, 2, cbd, iov)) {
			msg_err("tcp request has bad data argument");
			g_free(iov);

			return luaL_error(L, "invalid arguments second parameter (data) is expected to be either string or rspamd{text}");
		}

		total_out = iov[0].iov_len;
	}
	else {
		/* Count parts */
		lua_pushvalue(L, 2);

		lua_pushnil(L);
		while (lua_next(L, -2) != 0) {
			niov++;
			lua_pop(L, 1);
		}

		iov = g_malloc(sizeof(*iov) * niov);
		lua_pushnil(L);
		niov = 0;

		while (lua_next(L, -2) != 0) {
			if (!lua_tcp_arg_toiovec(L, -1, cbd, &iov[niov])) {
				msg_err("tcp request has bad data argument at pos %d", niov);
				/*
				 * Buffers of already converted elements are owned by cbd->dtors,
				 * only the iov array itself must be released here
				 */
				g_free(iov);

				return luaL_error(L, "invalid arguments second parameter (data) is expected to be either string or rspamd{text}");
			}

			total_out += iov[niov].iov_len;
			niov++;

			lua_pop(L, 1);
		}

		lua_pop(L, 1);
	}

	if (total_out == 0) {
		/* Nothing to send: done without queueing or yielding */
		g_free(iov);
		lua_pushboolean(L, TRUE);

		return 1;
	}

	wh = g_malloc0(sizeof(*wh));
	wh->type = LUA_WANT_WRITE;
	wh->h.w.iov = iov;
	wh->h.w.iovlen = niov;
	wh->h.w.total_bytes = total_out;
	wh->h.w.pos = 0;
	wh->h.w.cbref = -1;
	msg_debug_tcp("added sync write event, thread: %p", thread);

	return lua_tcp_sync_op_start(L, cbd, thread, wh);
}

static int
lua_tcp_sync_eof(lua_State *L)
{
	LUA_TRACE_POINT;
	struct lua_tcp_cbdata *cbd = lua_check_sync_tcp(L, 1);
	if (cbd == NULL) {
		return luaL_error(L, "invalid arguments [self is not rspamd{tcp_sync}]");
	}

	lua_pushboolean(L, cbd->eof);

	return 1;
}

static int
lua_tcp_sync_shutdown(lua_State *L)
{
	LUA_TRACE_POINT;
	struct lua_tcp_cbdata *cbd = lua_check_sync_tcp(L, 1);
	if (cbd == NULL) {
		return luaL_error(L, "invalid arguments [self is not rspamd{tcp_sync}]");
	}

	if (lua_tcp_conn_closed(cbd)) {
		lua_pushboolean(L, FALSE);
		lua_pushliteral(L, "connection is closed");

		return 2;
	}

	if (shutdown(cbd->fd, SHUT_WR) == -1) {
		lua_pushboolean(L, FALSE);
		lua_pushstring(L, strerror(errno));

		return 2;
	}

	lua_pushboolean(L, TRUE);

	return 1;
}

static int
lua_tcp_starttls(lua_State *L)
{
	LUA_TRACE_POINT;
	struct lua_tcp_cbdata *cbd = lua_check_tcp(L, 1);
	gpointer ssl_ctx;
	gboolean verify_peer, no_verify = FALSE;
	GError *err = NULL;

	if (cbd == NULL || lua_tcp_conn_closed(cbd)) {
		return luaL_error(L, "starttls: connection is closed");
	}

	if (!(cbd->flags & LUA_TCP_FLAG_CONNECTED)) {
		return luaL_error(L, "starttls: connection is not established yet");
	}

	if (cbd->ssl_conn != NULL) {
		return luaL_error(L, "starttls: TLS is already started on this connection");
	}

	if (cbd->flags & LUA_TCP_FLAG_TLS_FAILED) {
		return luaL_error(L, "starttls: the TLS handshake has failed on this connection");
	}

	if (cbd->in->len > cbd->in_delivered) {
		/*
		 * Plaintext that the peer has sent ahead of the handshake would be
		 * given to the next read handler as if it were protected by TLS
		 */
		return luaL_error(L, "starttls refused: %d bytes of plaintext received "
							 "before the TLS handshake are buffered (protocol violation by the peer)",
						  (int) (cbd->in->len - cbd->in_delivered));
	}

	if (lua_type(L, 2) == LUA_TBOOLEAN) {
		no_verify = lua_toboolean(L, 2);
	}

	if (no_verify || (cbd->flags & LUA_TCP_FLAG_SSL_NOVERIFY)) {
		ssl_ctx = cbd->cfg->libs_ctx->ssl_ctx_noverify;
		verify_peer = FALSE;
	}
	else {
		ssl_ctx = cbd->cfg->libs_ctx->ssl_ctx;
		verify_peer = TRUE;
	}

	cbd->ssl_conn = rspamd_ssl_connection_new(ssl_ctx,
											  cbd->event_loop,
											  verify_peer,
											  cbd->tag);

	if (!rspamd_ssl_connect_fd_err(cbd->ssl_conn, cbd->fd, cbd->hostname, &cbd->ev,
								   cbd->connect_timeout, lua_tcp_handler, lua_tcp_ssl_on_error, cbd, &err)) {
		/*
		 * The handshake has failed at once. It is not raised: the failure is
		 * recorded and reaches the handlers like one found later by the event
		 * loop (as one fatal "ssl error" to what is queued when the running
		 * callback returns), as pushing it from inside the callback would call
		 * the handlers re-entrantly. There is no way back to plaintext, so the
		 * stream is shut down here (the TLS session is freed, the watcher is
		 * stopped) and the connection is closed on delivery
		 */
		rspamd_ssl_connection_free(cbd->ssl_conn);
		cbd->ssl_conn = NULL;
		rspamd_ev_watcher_stop(cbd->event_loop, &cbd->ev);
		cbd->flags |= LUA_TCP_FLAG_TLS_FAILED;

		g_free(cbd->pending_err);
		cbd->pending_err = g_strdup_printf("ssl error: %s",
										   err ? err->message : "unknown error");
		g_clear_error(&err);

		lua_pushboolean(L, FALSE);
		lua_pushstring(L, cbd->pending_err);

		if (cbd->cb_depth == 0) {
			/*
			 * No callback of this connection is running (a stored handle used
			 * from a timer): nobody is going to come back to it, report now.
			 * cbd may be gone afterwards
			 */
			lua_tcp_plan_handler_event(cbd, FALSE, FALSE);
		}

		return 2;
	}

	lua_pushboolean(L, TRUE);

	return 1;
}

static int
lua_tcp_sync_gc(lua_State *L)
{
	struct lua_tcp_cbdata **pcbd = rspamd_lua_check_udata_maybe(L, 1, rspamd_tcp_sync_classname);
	struct lua_tcp_cbdata *cbd;

	/* Never raise an error from a finaliser; a dead handle is already freed */
	if (pcbd == NULL || *pcbd == NULL) {
		return 0;
	}

	cbd = *pcbd;
	/* Any later use of this userdata sees a dead handle */
	*pcbd = NULL;
	/* From now on the last reference to the object frees it */
	cbd->flags &= ~LUA_TCP_FLAG_HANDLE;

	/*
	 * An operation (or a dispatcher that is running Lua code right now) may
	 * still hold the object: this very call can come from a coroutine that
	 * is being resumed by it. It is torn down when the last reference is
	 * released (lua_tcp_maybe_free); with no reference left do it here
	 */
	if (cbd->ref.refcount == 0) {
		lua_tcp_maybe_free(cbd);
	}

	return 0;
}

static int
lua_load_tcp(lua_State *L)
{
	lua_newtable(L);
	luaL_register(L, NULL, tcp_libf);

	return 1;
}

void luaopen_tcp(lua_State *L)
{
	rspamd_lua_add_preload(L, "rspamd_tcp", lua_load_tcp);
	rspamd_lua_new_class(L, rspamd_tcp_classname, tcp_libm);
	rspamd_lua_new_class(L, rspamd_tcp_sync_classname, tcp_sync_libm);
	lua_pop(L, 1);
}
