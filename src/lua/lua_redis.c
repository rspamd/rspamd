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
#include "lua_common.h"
#include "lua_thread_pool.h"
#include "utlist.h"

#include "contrib/hiredis/hiredis.h"
#include "contrib/hiredis/async.h"
#include "redis_pool.h"

#define REDIS_DEFAULT_TIMEOUT 1.0

static const char *M = "rspamd lua redis";
static void *redis_null;

/***
 * @module rspamd_redis
 * This module implements redis asynchronous client for rspamd LUA API.
 * Here is an example of using of this module:
 * @example
local rspamd_redis = require "rspamd_redis"
local rspamd_logger = require "rspamd_logger"

local function symbol_callback(task)
	local redis_key = 'some_key'
	local function redis_cb(err, data)
		if not err then
			rspamd_logger.infox('redis returned %1=%2', redis_key, data)
		end
	end

	rspamd_redis.make_request(task, "127.0.0.1:6379", redis_cb,
		'GET', {redis_key})
	-- or in table form:
	-- rspamd_redis.make_request({task=task, host="127.0.0.1:6379,
	--	callback=redis_cb, timeout=2.0, cmd='GET', args={redis_key}})
end
 */

LUA_FUNCTION_DEF(redis, make_request);
LUA_FUNCTION_DEF(redis, make_request_sync);
LUA_FUNCTION_DEF(redis, connect);
LUA_FUNCTION_DEF(redis, connect_sync);
LUA_FUNCTION_DEF(redis, add_cmd);
LUA_FUNCTION_DEF(redis, exec);
LUA_FUNCTION_DEF(redis, gc);

static const struct luaL_reg redislib_f[] = {
	LUA_INTERFACE_DEF(redis, make_request),
	LUA_INTERFACE_DEF(redis, make_request_sync),
	LUA_INTERFACE_DEF(redis, connect),
	LUA_INTERFACE_DEF(redis, connect_sync),
	{NULL, NULL}};

static const struct luaL_reg redislib_m[] = {
	LUA_INTERFACE_DEF(redis, add_cmd),
	LUA_INTERFACE_DEF(redis, exec),
	{"__gc", lua_redis_gc},
	{"__tostring", rspamd_lua_class_tostring},
	{NULL, NULL}};

#undef REDIS_DEBUG_REFS
#ifdef REDIS_DEBUG_REFS
#define REDIS_RETAIN(x)                                                 \
	do {                                                                \
		msg_err("retain ref %p, refcount: %d", (x), (x)->ref.refcount); \
		REF_RETAIN(x);                                                  \
	} while (0)

#define REDIS_RELEASE(x)                                                 \
	do {                                                                 \
		msg_err("release ref %p, refcount: %d", (x), (x)->ref.refcount); \
		REF_RELEASE(x);                                                  \
	} while (0)
#else
#define REDIS_RETAIN REF_RETAIN
#define REDIS_RELEASE REF_RELEASE
#endif

struct lua_redis_request_specific_userdata;
/**
 * Struct for userdata representation
 */
struct lua_redis_userdata {
	redisAsyncContext *ctx;
	struct rspamd_task *task;
	struct rspamd_symcache_dynamic_item *item;
	struct rspamd_async_session *s;
	struct ev_loop *event_loop;
	struct rspamd_config *cfg;
	struct rspamd_redis_pool *pool;
	char *server;
	char log_tag[RSPAMD_LOG_ID_LEN + 1];
	struct lua_redis_request_specific_userdata *specific;
	ev_tstamp timeout;
	uint16_t port;
	uint16_t terminated;
};

#define msg_debug_lua_redis(...) rspamd_conditional_debug_fast(NULL, NULL,                                        \
															   rspamd_lua_redis_log_id, "lua_redis", ud->log_tag, \
															   G_STRFUNC,                                         \
															   __VA_ARGS__)
INIT_LOG_MODULE(lua_redis)

#define LUA_REDIS_SPECIFIC_REPLIED (1 << 0)
/* session was finished */
#define LUA_REDIS_SPECIFIC_FINISHED (1 << 1)
/*
 * The command holds an async counter of the symbol, taken with its session
 * event; lua_redis_release_item() gives it back
 */
#define LUA_REDIS_SPECIFIC_ITEM_HELD (1 << 2)
#define LUA_REDIS_ASYNC (1 << 0)
#define LUA_REDIS_TEXTDATA (1 << 1)
#define LUA_REDIS_TERMINATED (1 << 2)
#define LUA_REDIS_NO_POOL (1 << 3)
#define LUA_REDIS_SUBSCRIBED (1 << 4)
#define IS_ASYNC(ctx) ((ctx)->flags & LUA_REDIS_ASYNC)

struct lua_redis_request_specific_userdata {
	int cbref;
	unsigned int nargs;
	char **args;
	gsize *arglens;
	/* NUL-terminated copy of args[0] for diagnostic labels; args[0] itself is
	 * sized to arglens[0] and is not NUL-terminated */
	char *cmd;
	struct lua_redis_userdata *common_ud;
	struct lua_redis_ctx *ctx;
	struct lua_redis_request_specific_userdata *next;
	ev_timer timeout_ev;
	unsigned int flags;
};

struct lua_redis_ctx {
	unsigned int flags;
	struct lua_redis_userdata async;
	unsigned int cmds_pending;
	ref_entry_t ref;
	GQueue *replies;             /* for sync connection only */
	GQueue *events_cleanup;      /* for sync connection only */
	struct thread_entry *thread; /* for sync mode, set only if there was yield */
	guint64 thread_generation;   /* generation of thread snapshotted at yield */
};

struct lua_redis_result {
	gboolean is_error;
	/* The command holds no session event, async counter or ctx reference any more */
	gboolean released;
	int result_ref;
	struct rspamd_async_session *s;
	struct lua_redis_request_specific_userdata *sp_ud;
};

static struct lua_redis_ctx *
lua_check_redis(lua_State *L, int pos)
{
	void *ud = rspamd_lua_check_udata(L, pos, rspamd_redis_classname);
	luaL_argcheck(L, ud != NULL, pos, "'redis' expected");
	return ud ? *((struct lua_redis_ctx **) ud) : NULL;
}

static void
lua_redis_free_args(char **args, gsize *arglens, unsigned int nargs)
{
	unsigned int i;

	if (args) {
		for (i = 0; i < nargs; i++) {
			g_free(args[i]);
		}

		g_free(args);
		g_free(arglens);
	}
}

/*
 * Frees the replies that nobody is going to take. Neither the task nor its
 * session is touched: the task can be gone.
 */
static void
lua_redis_drop_replies(struct lua_redis_ctx *ctx)
{
	while (!g_queue_is_empty(ctx->replies)) {
		struct lua_redis_result *result = g_queue_pop_head(ctx->replies);

		/* The registry is shared by all threads: the main state is alive with the config */
		if (rspamd_lua_is_initialised()) {
			luaL_unref(ctx->async.cfg->lua_state, LUA_REGISTRYINDEX, result->result_ref);
		}

		g_free(result);
	}
}

static void
lua_redis_dtor(struct lua_redis_ctx *ctx)
{
	struct lua_redis_userdata *ud;
	struct lua_redis_request_specific_userdata *cur, *tmp;
	gboolean is_successful = TRUE;
	struct redisAsyncContext *ac;

	ud = &ctx->async;
	msg_debug_lua_redis("destructing %p", ctx);

	if (ud->ctx) {

		LL_FOREACH_SAFE(ud->specific, cur, tmp)
		{
			ev_timer_stop(ud->event_loop, &cur->timeout_ev);

			if (!(cur->flags & LUA_REDIS_SPECIFIC_REPLIED)) {
				is_successful = FALSE;
			}

			cur->flags |= LUA_REDIS_SPECIFIC_FINISHED;
		}

		ctx->flags |= LUA_REDIS_TERMINATED;

		ud->terminated = 1;
		ac = ud->ctx;
		ud->ctx = NULL;

		if (!is_successful) {
			rspamd_redis_pool_release_connection(ud->pool, ac,
												 RSPAMD_REDIS_RELEASE_FATAL);
		}
		else {
			rspamd_redis_pool_release_connection(ud->pool, ac,
												 (ctx->flags & LUA_REDIS_NO_POOL) ? RSPAMD_REDIS_RELEASE_ENFORCE : RSPAMD_REDIS_RELEASE_DEFAULT);
		}
	}

	LL_FOREACH_SAFE(ud->specific, cur, tmp)
	{
		lua_redis_free_args(cur->args, cur->arglens, cur->nargs);
		g_free(cur->cmd);

		if (cur->cbref != -1 && rspamd_lua_is_initialised()) {
			luaL_unref(ud->cfg->lua_state, LUA_REGISTRYINDEX, cur->cbref);
		}

		g_free(cur);
	}

	/*
	 * Every command that has been sent has run lua_redis_fin() by now (each
	 * one holds a reference until then): nothing queued has an event any
	 * more, and its task must not be touched, as it can be gone
	 */
	if (ctx->events_cleanup) {
		while (!g_queue_is_empty(ctx->events_cleanup)) {
			/* Their values are unreferenced when they are returned */
			g_free(g_queue_pop_head(ctx->events_cleanup));
		}

		g_queue_free(ctx->events_cleanup);
		ctx->events_cleanup = NULL;
	}
	if (ctx->replies) {
		lua_redis_drop_replies(ctx);
		g_queue_free(ctx->replies);
		ctx->replies = NULL;
	}

	if (ctx->thread) {
		/* A coroutine was still parked on this ctx; balance the yield retain */
		lua_thread_pool_release_entry(ctx->thread);
		ctx->thread = NULL;
	}

	g_free(ctx);
}

static int
lua_redis_gc(lua_State *L)
{
	struct lua_redis_ctx *ctx = lua_check_redis(L, 1);

	if (ctx) {
		REDIS_RELEASE(ctx);
	}

	return 0;
}

/*
 * Terminates the coroutine that has waited in exec() on ctx; the caller has
 * cleared ctx->thread and holds a reference to ctx. Terminating the coroutine
 * can give back the async counter of its symbol, and, unless the session is
 * being cleaned up, the symbols that depend on it run at once: their Lua code
 * can use this connection. Its replies are dropped before, so that such code
 * cannot take them with exec(), and nothing of ctx is used after.
 */
static void
lua_redis_terminate_waiter(struct lua_redis_ctx *ctx, struct thread_entry *thread)
{
	struct lua_thread_pool *pool = ctx->async.cfg->lua_thread_pool;
	guint64 generation = ctx->thread_generation;

	/* Its replies have nobody to go to */
	lua_redis_drop_replies(ctx);

	/* A dead entry is terminated already, a recycled one serves somebody else */
	if (pool != NULL && thread->state == LUA_THREAD_YIELDED &&
		thread->generation == generation) {
		lua_thread_pool_terminate_entry_full(pool, thread, G_STRLOC, true);
	}

	/* Balances the retain taken at the yield: the entry is alive until here */
	lua_thread_pool_release_entry(thread);
}

/*
 * The session of a sync connection has dropped a command that is still in
 * flight (task timeout, task destruction): its reply is not going to be
 * returned, and its timer is stopped. Nothing would end the wait of exec(), so
 * the connection is closed, and a coroutine that waits in exec() is
 * terminated, as its task does not wait for it any more.
 */
static void
lua_redis_cancel_sync(struct lua_redis_ctx *ctx)
{
	struct lua_redis_userdata *ud = &ctx->async;
	struct thread_entry *thread = ctx->thread;
	redisAsyncContext *ac = ud->ctx;

	ctx->thread = NULL;
	ctx->flags |= LUA_REDIS_TERMINATED;
	/* The callbacks run by closing the connection return at once */
	ud->terminated = 1;
	ud->ctx = NULL;
	/* No reply is waited for: exec() returns what is stored */
	ctx->cmds_pending = 0;

	if (ac) {
		rspamd_redis_pool_release_connection(ud->pool, ac, RSPAMD_REDIS_RELEASE_FATAL);
	}

	if (thread) {
		/* The connection is closed and terminated before any Lua code can run */
		lua_redis_terminate_waiter(ctx, thread);
	}
}

/*
 * Gives back the async counter of the symbol that the command holds, once:
 * when the command is done with (a reply, an error, a timeout) before its
 * session event is removed, or when a session cleanup cancels it. The event
 * holds the task, so the task is alive.
 */
static void
lua_redis_release_item(struct lua_redis_request_specific_userdata *sp_ud)
{
	struct lua_redis_userdata *ud = sp_ud->common_ud;

	if (sp_ud->flags & LUA_REDIS_SPECIFIC_ITEM_HELD) {
		sp_ud->flags &= ~LUA_REDIS_SPECIFIC_ITEM_HELD;
		rspamd_symcache_item_async_dec_check(ud->task, ud->item, M);
	}
}

static void
lua_redis_fin(void *arg)
{
	struct lua_redis_request_specific_userdata *sp_ud = arg;
	struct lua_redis_userdata *ud;
	struct lua_redis_ctx *ctx;

	ctx = sp_ud->ctx;
	ud = sp_ud->common_ud;

	if (ev_can_stop(&sp_ud->timeout_ev)) {
		ev_timer_stop(sp_ud->ctx->async.event_loop, &sp_ud->timeout_ev);
	}

	msg_debug_lua_redis("finished redis query %p from session %p; refcount=%d",
						sp_ud, ctx, ctx->ref.refcount);
	sp_ud->flags |= LUA_REDIS_SPECIFIC_FINISHED;

	/*
	 * A command that is done with gives its counter back before its event is
	 * removed. The counter is still held when a session cleanup cancels the
	 * command: one in flight, a subscription, or a sync one whose stored reply
	 * has not been returned yet. The symbol cache starts no dependent symbol
	 * from a session that is being cleaned up.
	 */
	lua_redis_release_item(sp_ud);

	/*
	 * A sync command is finished after its reply has been stored, unless the
	 * session finishes it first
	 */
	if (!IS_ASYNC(ctx) && !(sp_ud->flags & LUA_REDIS_SPECIFIC_REPLIED)) {
		/* ctx is alive: the reference of this command is dropped below */
		lua_redis_cancel_sync(ctx);
	}
	else if (IS_ASYNC(ctx) && (!(sp_ud->flags & LUA_REDIS_SPECIFIC_REPLIED) ||
							   (sp_ud->flags & LUA_REDIS_SUBSCRIBED))) {
		/*
		 * The session cancels an async command in flight or a subscription,
		 * and its counter is given back above: the symbol of the connection
		 * can be finished, and a command added later would charge it again.
		 * The connection takes no more commands; what is in flight stays on
		 * the wire, and what comes for it is dropped.
		 */
		ctx->flags |= LUA_REDIS_TERMINATED;
	}

	REDIS_RELEASE(ctx);
}

/**
 * Push error of redis request to lua callback
 * @param code
 * @param ud
 */
#ifdef __GNUC__
__attribute__((format(printf, 1, 5)))
#endif
static void
lua_redis_push_error(const char *err,
					 struct lua_redis_ctx *ctx,
					 struct lua_redis_request_specific_userdata *sp_ud,
					 gboolean connected,
					 ...)
{
	struct lua_redis_userdata *ud = sp_ud->common_ud;
	struct lua_callback_state cbs;
	lua_State *L;

	va_list ap;
	va_start(ap, connected);

	if (!(sp_ud->flags & (LUA_REDIS_SPECIFIC_REPLIED | LUA_REDIS_SPECIFIC_FINISHED))) {
		if (sp_ud->cbref != -1) {

			lua_thread_pool_prepare_callback(ud->cfg->lua_thread_pool, &cbs);
			L = cbs.L;

			lua_pushcfunction(L, &rspamd_lua_traceback);
			int err_idx = lua_gettop(L);
			/* Push error */
			lua_rawgeti(cbs.L, LUA_REGISTRYINDEX, sp_ud->cbref);

			/* String of error */
			lua_pushvfstring(cbs.L, err, ap);
			/* Data is nil */
			lua_pushnil(cbs.L);

			struct rspamd_worker_activity_scope act_scope;
			rspamd_worker_activity_scope_init(&act_scope);

			if (ud->item) {
				rspamd_symcache_set_cur_item_scoped(ud->task, ud->item, &act_scope);
			}

			if (lua_pcall(cbs.L, 2, 0, err_idx) != 0) {
				msg_info("call to callback failed: %s", lua_tostring(cbs.L, -1));
			}

			rspamd_worker_activity_leave(&act_scope);

			lua_settop(L, err_idx - 1);
			lua_thread_pool_restore_callback(&cbs);
		}

		sp_ud->flags |= LUA_REDIS_SPECIFIC_REPLIED;

		if (connected && ud->s) {
			lua_redis_release_item(sp_ud);
			rspamd_session_remove_event(ud->s, lua_redis_fin, sp_ud);
		}
		else {
			lua_redis_fin(sp_ud);
		}
	}

	va_end(ap);
}

/*
 * With text_data, strings are pushed as rspamd_text: views into the reply,
 * valid while the reply lives, unless copy_text asks for owned copies for a
 * reply freed before Lua gets the result
 */
/* Replies are nested no deeper: what Redis sends is nested a few times */
#define LUA_REDIS_MAX_REPLY_DEPTH 32

static void
lua_redis_push_reply_depth(lua_State *L, const redisReply *r, gboolean text_data,
						   gboolean copy_text, unsigned int depth)
{
	gsize i;

	/*
	 * Exactly one value is pushed for a reply of any type: the callers store
	 * it or pass it on, and a value that is missing shifts all the others
	 */
	if (r == NULL || depth > LUA_REDIS_MAX_REPLY_DEPTH || !lua_checkstack(L, 4)) {
		if (r != NULL) {
			msg_info("redis reply is nested too deep: the rest of it is dropped");
		}

		lua_getfield(L, LUA_REGISTRYINDEX, "redis.null");

		return;
	}

	switch (r->type) {
	case REDIS_REPLY_INTEGER:
		lua_pushinteger(L, r->integer);
		break;
	case REDIS_REPLY_BOOL:
		lua_pushboolean(L, r->integer != 0);
		break;
	case REDIS_REPLY_DOUBLE:
		lua_pushnumber(L, r->dval);
		break;
	case REDIS_REPLY_NIL:
		lua_getfield(L, LUA_REGISTRYINDEX, "redis.null");
		break;
	case REDIS_REPLY_STRING:
	case REDIS_REPLY_STATUS:
	case REDIS_REPLY_ERROR:
	case REDIS_REPLY_BIGNUM:
	case REDIS_REPLY_VERB:
		if (r->str == NULL) {
			lua_getfield(L, LUA_REGISTRYINDEX, "redis.null");
		}
		else if (text_data) {
			lua_new_text(L, r->str, r->len, copy_text);
		}
		else {
			lua_pushlstring(L, r->str, r->len);
		}
		break;
	case REDIS_REPLY_ARRAY:
	case REDIS_REPLY_SET:
	case REDIS_REPLY_PUSH:
	case REDIS_REPLY_MAP:
	case REDIS_REPLY_ATTR:
		/* A map is its keys and values one after another, as RESP2 has it */
		lua_createtable(L, MIN(r->elements, 1024), 0);
		for (i = 0; i < r->elements; ++i) {
			lua_redis_push_reply_depth(L, r->element ? r->element[i] : NULL, text_data,
									   copy_text, depth + 1);
			lua_rawseti(L, -2, i + 1); /* Store sub-reply */
		}
		break;
	default:
		msg_info("unknown reply type: %d", r->type);
		lua_getfield(L, LUA_REGISTRYINDEX, "redis.null");
		break;
	}
}

static void
lua_redis_push_reply(lua_State *L, const redisReply *r, gboolean text_data,
					 gboolean copy_text)
{
	lua_redis_push_reply_depth(L, r, text_data, copy_text, 0);
}

/**
 * Push data of redis request to lua callback
 * @param r redis reply data
 * @param ud
 */
static void
lua_redis_push_data(const redisReply *r, struct lua_redis_ctx *ctx,
					struct lua_redis_request_specific_userdata *sp_ud)
{
	struct lua_redis_userdata *ud = sp_ud->common_ud;
	struct lua_callback_state cbs;
	lua_State *L;

	/*
	 * A subscription gets every message while its session event is held.
	 * Once the session has finished it, the task can be gone: the callback
	 * (whose closure can hold the task) is not called for what comes after.
	 */
	if (!(sp_ud->flags & LUA_REDIS_SPECIFIC_FINISHED) &&
		(!(sp_ud->flags & LUA_REDIS_SPECIFIC_REPLIED) ||
		 (sp_ud->flags & LUA_REDIS_SUBSCRIBED))) {
		if (sp_ud->cbref != -1) {
			lua_thread_pool_prepare_callback(ud->cfg->lua_thread_pool, &cbs);
			L = cbs.L;

			lua_pushcfunction(L, &rspamd_lua_traceback);
			int err_idx = lua_gettop(L);
			/* Push error */
			lua_rawgeti(cbs.L, LUA_REGISTRYINDEX, sp_ud->cbref);
			/* Error is nil */
			lua_pushnil(cbs.L);
			/* Data */
			lua_redis_push_reply(cbs.L, r, ctx->flags & LUA_REDIS_TEXTDATA, FALSE);

			struct rspamd_worker_activity_scope act_scope;
			rspamd_worker_activity_scope_init(&act_scope);

			if (ud->item) {
				rspamd_symcache_set_cur_item_scoped(ud->task, ud->item, &act_scope);
			}

			int ret = lua_pcall(cbs.L, 2, 0, err_idx);
			rspamd_worker_activity_leave(&act_scope);

			if (ret != 0) {
				msg_info("call to lua_redis callback failed (%d): %s",
						 ret, lua_tostring(cbs.L, -1));
			}

			lua_settop(L, err_idx - 1);
			lua_thread_pool_restore_callback(&cbs);
		}

		if (sp_ud->flags & LUA_REDIS_SUBSCRIBED) {
			if (!(sp_ud->flags & LUA_REDIS_SPECIFIC_REPLIED)) {
				if (ev_can_stop(&sp_ud->timeout_ev)) {
					ev_timer_stop(sp_ud->ctx->async.event_loop,
								  &sp_ud->timeout_ev);
				}
			}
		}

		sp_ud->flags |= LUA_REDIS_SPECIFIC_REPLIED;

		if (!(sp_ud->flags & LUA_REDIS_SUBSCRIBED)) {
			if (ud->s) {
				lua_redis_release_item(sp_ud);
				rspamd_session_remove_event(ud->s, lua_redis_fin, sp_ud);
			}
			else {
				lua_redis_fin(sp_ud);
			}
		}
	}
}

/**
 * Callback for redis replies
 * @param c context of redis connection
 * @param r redis reply
 * @param priv userdata
 */
static void
lua_redis_callback(redisAsyncContext *c, gpointer r, gpointer priv)
{
	redisReply *reply = r;
	struct lua_redis_request_specific_userdata *sp_ud = priv;
	struct lua_redis_ctx *ctx;
	struct lua_redis_userdata *ud;
	redisAsyncContext *ac;

	ctx = sp_ud->ctx;
	ud = sp_ud->common_ud;

	if (ud->terminated || !rspamd_lua_is_initialised()) {
		/* We are already at the termination stage, just go out */
		return;
	}

	msg_debug_lua_redis("got async reply from redis %p for query %p", sp_ud->common_ud->ctx,
						sp_ud);

	REDIS_RETAIN(ctx);

	/*
	 * If session is finished, we cannot call lua callbacks: neither for a
	 * reply nor for a message of a subscription
	 */
	if (!(sp_ud->flags & LUA_REDIS_SPECIFIC_FINISHED)) {
		if (c->err == 0) {
			if (r != NULL) {
				if (reply->type != REDIS_REPLY_ERROR) {
					lua_redis_push_data(reply, ctx, sp_ud);
				}
				else {
					lua_redis_push_error("%s", ctx, sp_ud, TRUE, reply->str);
				}
			}
			else {
				lua_redis_push_error("received no data from server", ctx, sp_ud, TRUE);
			}
		}
		else {
			if (c->err == REDIS_ERR_IO) {
				lua_redis_push_error("%s", ctx, sp_ud, TRUE, strerror(errno));
			}
			else {
				lua_redis_push_error("%s", ctx, sp_ud, TRUE, c->errstr);
			}
		}
	}

	if (!(sp_ud->flags & LUA_REDIS_SUBSCRIBED)) {
		ctx->cmds_pending--;

		if (ctx->cmds_pending == 0 && !ud->terminated) {
			/* Disconnect redis early as we don't need it anymore */
			ud->terminated = 1;
			/* No command is taken after that: there is no connection for it */
			ctx->flags |= LUA_REDIS_TERMINATED;
			ac = ud->ctx;
			ud->ctx = NULL;

			if (ac) {
				msg_debug_lua_redis("release redis connection ud=%p; ctx=%p; refcount=%d",
									ud, ctx, ctx->ref.refcount);
				rspamd_redis_pool_release_connection(ud->pool, ac,
													 (ctx->flags & LUA_REDIS_NO_POOL) ? RSPAMD_REDIS_RELEASE_ENFORCE : RSPAMD_REDIS_RELEASE_DEFAULT);
			}
		}
	}

	REDIS_RELEASE(ctx);
}

/*
 * Moves the stored replies to the stack of L. It never raises: it also runs
 * from the event loop, on a suspended coroutine, where no error can be caught.
 */
static int
lua_redis_push_results(struct lua_redis_ctx *ctx, lua_State *L)
{
	unsigned int results = g_queue_get_length(ctx->replies);
	unsigned int i;
	gboolean can_use_lua = results <= (G_MAXINT - 1) / 2 &&
						   lua_checkstack(L, (int) (results * 2) + 1);

	for (i = 0; i < results; i++) {
		struct lua_redis_result *result = g_queue_pop_head(ctx->replies);

		if (can_use_lua) {
			lua_pushboolean(L, !result->is_error);
			lua_rawgeti(L, LUA_REGISTRYINDEX, result->result_ref);
		}

		luaL_unref(L, LUA_REGISTRYINDEX, result->result_ref);

		if (result->released) {
			g_free(result);
		}
		else {
			/* Released by lua_redis_cleanup_events() once the coroutine has stopped */
			g_queue_push_tail(ctx->events_cleanup, result);
		}
	}

	if (!can_use_lua) {
		/* The replies are lost: the caller gets an error instead of them */
		if (!lua_checkstack(L, 2)) {
			return 0;
		}

		lua_pushboolean(L, FALSE);
		lua_pushfstring(L, "cannot resize stack to fit %d replies", (int) results);

		return 2;
	}

	return (int) results * 2;
}

/*
 * Gives back what the command of a stored reply holds: the async counter of
 * its symbol, its session event and its reference to the connection. This is
 * done from the event loop and never under a running coroutine: removing the
 * last event of a task session finishes the task, which can be freed on
 * return. The caller keeps ctx alive.
 */
static void
lua_redis_release_result(struct lua_redis_result *result)
{
	struct lua_redis_request_specific_userdata *sp_ud = result->sp_ud;
	struct rspamd_async_session *s = result->s;

	if (result->released) {
		return;
	}

	/*
	 * The calls below can run Lua code (dependent symbols, the next stage of
	 * the task) whose exec() returns and frees a released result that is still
	 * queued: the result is not used after them
	 */
	result->released = TRUE;
	result->s = NULL;

	/*
	 * Once a session cleanup has run lua_redis_fin, the event is gone, the
	 * counter is given back and the task can be gone as well; otherwise the
	 * event holds the task
	 */
	if (!(sp_ud->flags & LUA_REDIS_SPECIFIC_FINISHED)) {
		lua_redis_release_item(sp_ud);

		if (s) {
			rspamd_session_remove_event(s, lua_redis_fin, sp_ud);
		}
		else {
			lua_redis_fin(sp_ud);
		}
	}
}

static void
lua_redis_cleanup_events(struct lua_redis_ctx *ctx)
{
	REDIS_RETAIN(ctx); /* To avoid preliminary destruction */

	while (!g_queue_is_empty(ctx->events_cleanup)) {
		struct lua_redis_result *result = g_queue_pop_head(ctx->events_cleanup);

		lua_redis_release_result(result);
		g_free(result);
	}

	REDIS_RELEASE(ctx);
}

/**
 * Callback for redis replies
 * @param c context of redis connection
 * @param r redis reply
 * @param priv userdata
 */
static void
lua_redis_callback_sync(redisAsyncContext *ac, gpointer r, gpointer priv)
{
	redisReply *reply = r;

	struct lua_redis_request_specific_userdata *sp_ud = priv;
	struct lua_redis_ctx *ctx;
	struct lua_redis_userdata *ud;
	struct lua_redis_result *result = NULL;
	struct thread_entry *thread;
	int results;

	ctx = sp_ud->ctx;
	ud = sp_ud->common_ud;
	lua_State *L = ctx->async.cfg->lua_state;

	if (sp_ud->flags & LUA_REDIS_SPECIFIC_REPLIED) {
		/*
		 * A command has one reply. A subscription is called back again for
		 * every channel and message: exec() has no way to return those, and
		 * the command has given back its event with the first one.
		 */
		return;
	}

	sp_ud->flags |= LUA_REDIS_SPECIFIC_REPLIED;

	if (ud->terminated || !rspamd_lua_is_initialised()) {
		/*
		 * The connection is being destroyed or has been cancelled by the
		 * session, which has dealt with a waiting coroutine; or Lua is closed
		 * (the redis pool is destroyed after it at shutdown)
		 */
		return;
	}

	/* Giving back an event or a coroutine can drop the last other reference */
	REDIS_RETAIN(ctx);

	if (ev_can_stop(&sp_ud->timeout_ev)) {
		ev_timer_stop(ud->event_loop, &sp_ud->timeout_ev);
	}

	if (!(sp_ud->flags & LUA_REDIS_SPECIFIC_FINISHED)) {
		msg_debug_lua_redis("got sync reply from redis: %p for query %p", ac, sp_ud);

		result = g_malloc0(sizeof *result);

		if (ac->err == 0) {
			if (r != NULL) {
				if (reply->type != REDIS_REPLY_ERROR) {
					result->is_error = FALSE;
					/* Stored for the coroutine, which may run after hiredis frees the reply */
					lua_redis_push_reply(L, reply, ctx->flags & LUA_REDIS_TEXTDATA, TRUE);
				}
				else {
					result->is_error = TRUE;
					lua_pushstring(L, reply->str);
				}
			}
			else {
				result->is_error = TRUE;
				lua_pushliteral(L, "received no data from server");
			}
		}
		else {
			result->is_error = TRUE;
			if (ac->err == REDIS_ERR_IO) {
				lua_pushstring(L, strerror(errno));
			}
			else {
				lua_pushstring(L, ac->errstr);
			}
		}

		/* if error happened, we should terminate the connection,
		   and release it */

		if (result->is_error && sp_ud->common_ud->ctx) {
			ac = sp_ud->common_ud->ctx;
			/* Set to NULL to avoid double free in dtor */
			sp_ud->common_ud->ctx = NULL;
			ctx->flags |= LUA_REDIS_TERMINATED;

			/*
			 * This will call all callbacks pending so the entire context
			 * will be destructed
			 */
			rspamd_redis_pool_release_connection(sp_ud->common_ud->pool, ac,
												 RSPAMD_REDIS_RELEASE_FATAL);
		}

		result->result_ref = luaL_ref(L, LUA_REGISTRYINDEX);
		result->s = ud->s;
		result->sp_ud = sp_ud;

		g_queue_push_tail(ctx->replies, result);
	}

	ctx->cmds_pending--;

	if (ctx->cmds_pending == 0 && ctx->thread) {
		msg_debug_lua_redis("no more commands left for: %p for query %p", ac, sp_ud);

		if (!(sp_ud->flags & LUA_REDIS_SPECIFIC_FINISHED)) {
			/* somebody yielded and waits for results */
			guint64 thread_generation = ctx->thread_generation;
			lua_State *thread_L;
			int top;

			thread = ctx->thread;
			ctx->thread = NULL;
			thread_L = thread->lua_state;
			top = lua_gettop(thread_L);

			results = lua_redis_push_results(ctx, thread_L);

			if (ud->item) {
				rspamd_symcache_set_cur_item(ud->task, ud->item);
			}

			if (!lua_thread_resume_checked(thread, thread_generation, results)) {
				/* Dead or recycled: leave its stack as it was */
				lua_settop(thread_L, top);
			}

			/* Drop the reference taken at yield */
			lua_thread_pool_release_entry(thread);
			/* The coroutine has stopped: its task can be finished now */
			lua_redis_cleanup_events(ctx);
		}
		else {
			/* We cannot resume the thread as the associated task has gone */
			thread = ctx->thread;
			ctx->thread = NULL;
			/* ctx is held until the end of this function */
			lua_redis_terminate_waiter(ctx, thread);
		}
	}
	else if (result != NULL && ctx->thread == NULL) {
		/*
		 * Nobody waits for this reply: it stays for a later exec(), which
		 * returns it at once, and what its command holds is given back now,
		 * from the event loop. Nothing else can do it: exec() runs inside of
		 * the coroutine, and the coroutine may never call it.
		 */
		lua_redis_release_result(result);
	}

	REDIS_RELEASE(ctx);
}

static void
lua_redis_timeout_sync(EV_P_ ev_timer *w, int revents)
{
	struct lua_redis_request_specific_userdata *sp_ud =
		(struct lua_redis_request_specific_userdata *) w->data;
	struct lua_redis_ctx *ctx;
	struct lua_redis_userdata *ud;
	redisAsyncContext *ac;

	if (sp_ud->flags & LUA_REDIS_SPECIFIC_FINISHED) {
		return;
	}

	ud = sp_ud->common_ud;
	ctx = sp_ud->ctx;
	msg_debug_lua_redis("timeout while querying redis server: %p, redis: %p", sp_ud,
						sp_ud->common_ud->ctx);

	if (sp_ud->common_ud->ctx) {
		ac = sp_ud->common_ud->ctx;

		/* Set to NULL to avoid double free in dtor */
		sp_ud->common_ud->ctx = NULL;
		ac->err = REDIS_ERR_IO;
		errno = ETIMEDOUT;
		ctx->flags |= LUA_REDIS_TERMINATED;

		/*
		 * This will call all callbacks pending so the entire context
		 * will be destructed
		 */
		rspamd_redis_pool_release_connection(sp_ud->common_ud->pool, ac,
											 RSPAMD_REDIS_RELEASE_FATAL);
	}
}

static void
lua_redis_timeout(EV_P_ ev_timer *w, int revents)
{
	struct lua_redis_request_specific_userdata *sp_ud =
		(struct lua_redis_request_specific_userdata *) w->data;
	struct lua_redis_userdata *ud;
	struct lua_redis_ctx *ctx;
	redisAsyncContext *ac;

	if (sp_ud->flags & LUA_REDIS_SPECIFIC_FINISHED) {
		return;
	}

	ctx = sp_ud->ctx;
	ud = sp_ud->common_ud;

	REDIS_RETAIN(ctx);
	msg_debug_lua_redis("timeout while querying redis server: %p, redis: %p", sp_ud,
						sp_ud->common_ud->ctx);
	/* Note: lua_pushvfstring supports %f but not precision modifiers like %.2f */
	lua_redis_push_error("timeout while connecting the server (%f sec)", ctx, sp_ud, TRUE, ud->timeout);

	if (sp_ud->common_ud->ctx) {
		ac = sp_ud->common_ud->ctx;
		/* Set to NULL to avoid double free in dtor */
		sp_ud->common_ud->ctx = NULL;
		ac->err = REDIS_ERR_IO;
		errno = ETIMEDOUT;
		/*
		 * This will call all callbacks pending so the entire context
		 * will be destructed
		 */
		rspamd_redis_pool_release_connection(sp_ud->common_ud->pool, ac,
											 RSPAMD_REDIS_RELEASE_FATAL);
	}

	REDIS_RELEASE(ctx);
}


static void
lua_redis_parse_args(lua_State *L, int idx, const char *cmd,
					 char ***pargs, gsize **parglens, unsigned int *nargs)
{
	char **args = NULL;
	gsize *arglens;
	int top;

	if (cmd == NULL) {
		/* Not a string: Redis replies that there is no such command */
		cmd = "";
	}

	if (idx != 0 && lua_type(L, idx) == LUA_TTABLE) {
		/* Get all arguments */
		lua_pushvalue(L, idx);
		lua_pushnil(L);
		top = 0;

		while (lua_next(L, -2) != 0) {
			int type = lua_type(L, -1);

			if (type == LUA_TNUMBER || type == LUA_TSTRING ||
				type == LUA_TUSERDATA) {
				top++;
			}
			lua_pop(L, 1);
		}

		args = g_malloc((top + 1) * sizeof(char *));
		arglens = g_malloc((top + 1) * sizeof(gsize));
		arglens[0] = strlen(cmd);
		args[0] = g_malloc(arglens[0] + 1);
		memcpy(args[0], cmd, arglens[0]);
		top = 1;
		lua_pushnil(L);

		while (lua_next(L, -2) != 0) {
			int type = lua_type(L, -1);

			if (type == LUA_TSTRING) {
				const char *s;

				s = lua_tolstring(L, -1, &arglens[top]);
				args[top] = g_malloc(arglens[top] + 1);
				memcpy(args[top], s, arglens[top]);
				top++;
			}
			else if (type == LUA_TUSERDATA) {
				struct rspamd_lua_text *t;

				t = lua_check_text(L, -1);

				if (t && t->start) {
					arglens[top] = t->len;
					args[top] = g_malloc(arglens[top] + 1);
					memcpy(args[top], t->start, arglens[top]);
					top++;
				}
			}
			else if (type == LUA_TNUMBER) {
				double val = lua_tonumber(L, -1);
				int r;
				char numbuf[64];

				if (val == (double) ((int64_t) val)) {
					r = rspamd_snprintf(numbuf, sizeof(numbuf), "%L",
										(int64_t) val);
				}
				else {
					r = rspamd_snprintf(numbuf, sizeof(numbuf), "%f",
										val);
				}

				arglens[top] = r;
				args[top] = g_malloc(arglens[top] + 1);
				memcpy(args[top], numbuf, arglens[top]);
				top++;
			}

			lua_pop(L, 1);
		}

		lua_pop(L, 1);
	}
	else {
		/* Use merely cmd */

		args = g_malloc(sizeof(char *));
		arglens = g_malloc(sizeof(gsize));
		arglens[0] = strlen(cmd);
		args[0] = g_malloc(arglens[0] + 1);
		memcpy(args[0], cmd, arglens[0]);
		top = 1;
	}

	*pargs = args;
	*parglens = arglens;
	*nargs = top;
}

/*
 * Commands that leave something on a connection for whoever uses it next: a
 * database or a user that is not the one of the pool, an open transaction,
 * a subscription. A connection that had one of them is closed, not reused
 */
static gboolean
lua_redis_cmd_changes_state(const char *cmd)
{
	static const char *const names[] = {
		"select", "auth", "hello", "multi", "watch", "subscribe", "psubscribe",
		"ssubscribe", "monitor", "client", "reset", "readonly", "readwrite", "asking"};

	if (cmd == NULL) {
		return FALSE;
	}

	for (unsigned int i = 0; i < G_N_ELEMENTS(names); i++) {
		if (g_ascii_strcasecmp(cmd, names[i]) == 0) {
			return TRUE;
		}
	}

	return FALSE;
}

/* Keep fetched values rooted until the pool has copied the connection identity. */
static const char *
lua_redis_connection_string(lua_State *L, int index, const char *name,
							rspamd_mempool_t *pool, gboolean numeric)
{
	lua_getfield(L, index, name);
	if (lua_type(L, -1) == LUA_TSTRING || (numeric && lua_type(L, -1) == LUA_TNUMBER)) {
		const char *value = lua_tostring(L, -1);
		return pool ? rspamd_mempool_strdup(pool, value) : value;
	}

	return NULL;
}

void rspamd_lua_redis_parse_connection(lua_State *L, int index,
									   struct rspamd_redis_connection_opts *opts,
									   rspamd_mempool_t *pool)
{
	index = lua_absindex(L, index);
	luaL_checktype(L, index, LUA_TTABLE);
	luaL_checkstack(L, 12, "Redis connection options");
	memset(opts, 0, sizeof(*opts));

	lua_getfield(L, index, "connection");
	if (!lua_isnil(L, -1)) {
		/* Never fall back to plaintext when a nested configuration is invalid. */
		luaL_checktype(L, -1, LUA_TTABLE);
		index = lua_gettop(L);
	}

	opts->username = lua_redis_connection_string(L, index, "username", pool, FALSE);
	opts->password = lua_redis_connection_string(L, index, "password", pool, FALSE);
	opts->dbname = lua_redis_connection_string(L, index, "dbname", pool, TRUE);
	if (opts->dbname == NULL) {
		opts->dbname = lua_redis_connection_string(L, index, "db", pool, TRUE);
	}

	lua_getfield(L, index, "ssl");
	opts->tls.use_tls = !!lua_toboolean(L, -1);
	lua_pop(L, 1);
	lua_getfield(L, index, "no_ssl_verify");
	opts->tls.no_ssl_verify = !!lua_toboolean(L, -1);
	lua_pop(L, 1);

	opts->tls.ca_file = lua_redis_connection_string(L, index, "ssl_ca", pool, FALSE);
	opts->tls.ca_dir = lua_redis_connection_string(L, index, "ssl_ca_dir", pool, FALSE);
	opts->tls.cert_file = lua_redis_connection_string(L, index, "ssl_cert", pool, FALSE);
	opts->tls.key_file = lua_redis_connection_string(L, index, "ssl_key", pool, FALSE);
	opts->tls.sni = lua_redis_connection_string(L, index, "sni", pool, FALSE);
}

static struct lua_redis_ctx *
rspamd_lua_redis_prepare_connection(lua_State *L, int *pcbref, gboolean is_async)
{
	struct lua_redis_ctx *ctx = NULL;
	rspamd_inet_addr_t *ip = NULL;
	struct lua_redis_userdata *ud = NULL;
	struct rspamd_lua_ip *addr = NULL;
	struct rspamd_task *task = NULL;
	const char *host = NULL;
	const char *log_tag = NULL;
	struct rspamd_redis_connection_opts connection;
	int cbref = -1;
	const int stack_top = lua_gettop(L);
	struct rspamd_config *cfg = NULL;
	struct rspamd_async_session *session = NULL;
	struct ev_loop *ev_base = NULL;
	gboolean ret = FALSE;
	unsigned int flags = 0;

	if (lua_istable(L, 1)) {
		rspamd_lua_redis_parse_connection(L, 1, &connection, NULL);
		/* Table version */
		lua_pushvalue(L, 1);
		lua_pushstring(L, "task");
		lua_gettable(L, -2);
		if (lua_type(L, -1) == LUA_TUSERDATA) {
			task = lua_check_task_maybe(L, -1);
		}
		lua_pop(L, 1);

		if (!task) {
			/* We need to get ev_base, config and session separately */
			lua_pushstring(L, "config");
			lua_gettable(L, -2);
			if (lua_type(L, -1) == LUA_TUSERDATA) {
				cfg = lua_check_config(L, -1);
			}
			lua_pop(L, 1);

			lua_pushstring(L, "session");
			lua_gettable(L, -2);
			if (lua_type(L, -1) == LUA_TUSERDATA) {
				session = lua_check_session(L, -1);
			}
			lua_pop(L, 1);

			lua_pushstring(L, "ev_base");
			lua_gettable(L, -2);
			if (lua_type(L, -1) == LUA_TUSERDATA) {
				ev_base = lua_check_ev_base(L, -1);
			}
			lua_pop(L, 1);

			if (cfg && ev_base) {
				ret = TRUE;
			}
			else if (!cfg) {
				msg_err_task_check("config is not passed");
			}
			else {
				msg_err_task_check("ev_base is not set");
			}
		}
		else {
			cfg = task->cfg;
			session = task->s;
			ev_base = task->event_loop;
			log_tag = task->task_pool->tag.uid;
			ret = TRUE;
		}

		if (pcbref) {
			lua_pushstring(L, "callback");
			lua_gettable(L, -2);
			if (lua_type(L, -1) == LUA_TFUNCTION) {
				/* This also pops function from the stack */
				cbref = luaL_ref(L, LUA_REGISTRYINDEX);
				*pcbref = cbref;
			}
			else {
				*pcbref = -1;
				lua_pop(L, 1);
			}
		}

		lua_pushstring(L, "host");
		lua_gettable(L, -2);

		if (lua_type(L, -1) == LUA_TUSERDATA) {
			addr = lua_check_ip(L, -1);
			host = rspamd_inet_address_to_string_pretty(addr->addr);
		}
		else if (lua_type(L, -1) == LUA_TSTRING) {
			host = lua_tostring(L, -1);

			if (rspamd_parse_inet_address(&ip,
										  host, strlen(host), RSPAMD_INET_ADDRESS_PARSE_DEFAULT)) {
				addr = g_alloca(sizeof(*addr));
				addr->addr = ip;

				if (rspamd_inet_address_get_port(ip) == 0) {
					rspamd_inet_address_set_port(ip, 6379);
				}
			}
		}
		lua_pop(L, 1);

		lua_pushstring(L, "opaque_data");
		lua_gettable(L, -2);
		if (!!lua_toboolean(L, -1)) {
			flags |= LUA_REDIS_TEXTDATA;
		}
		lua_pop(L, 1);

		lua_pushstring(L, "no_pool");
		lua_gettable(L, -2);
		if (!!lua_toboolean(L, -1)) {
			flags |= LUA_REDIS_NO_POOL;
		}
		lua_pop(L, 1);

		if (session && rspamd_session_blocked(session)) {
			msg_err_task_check("Session is being destroying");
			ret = FALSE;
		}

		if (ret && addr != NULL) {
			ctx = g_malloc0(sizeof(struct lua_redis_ctx));
			REF_INIT_RETAIN(ctx, lua_redis_dtor);
			if (is_async) {
				ctx->flags |= flags | LUA_REDIS_ASYNC;
				ud = &ctx->async;
			}
			else {
				ud = &ctx->async;
				/* The pool is left as asked; text replies stay strings here */
				ctx->flags |= flags & LUA_REDIS_NO_POOL;
				ctx->replies = g_queue_new();
				ctx->events_cleanup = g_queue_new();
			}

			ud->s = session;
			ud->cfg = cfg;
			ud->pool = cfg->redis_pool;
			ud->event_loop = ev_base;
			ud->task = task;

			if (log_tag) {
				rspamd_strlcpy(ud->log_tag, log_tag, sizeof(ud->log_tag));
			}
			else {
				/* Use pointer itself as a tag */
				rspamd_snprintf(ud->log_tag, sizeof(ud->log_tag),
								"%ud",
								(int) rspamd_cryptobox_fast_hash(&ud, sizeof(ud), 0));
			}

			if (task) {
				ud->item = rspamd_symcache_get_cur_item(task);
			}

			ret = TRUE;
		}
		else {
			if (cbref != -1) {
				luaL_unref(L, LUA_REGISTRYINDEX, cbref);
			}

			msg_err_task_check("incorrect function invocation");
			ret = FALSE;
		}
	}

	if (ret) {
		ud->terminated = 0;
		ud->ctx = rspamd_redis_pool_connect_opts(ud->pool, &connection,
												 rspamd_inet_address_to_string(addr->addr),
												 rspamd_inet_address_get_port(addr->addr));
		lua_settop(L, stack_top);

		if (ip) {
			rspamd_inet_address_free(ip);
		}

		if (ud->ctx == NULL || ud->ctx->err) {
			if (ud->ctx) {
				msg_err_task_check("cannot connect to redis: %s",
								   ud->ctx->errstr);
				rspamd_redis_pool_release_connection(ud->pool, ud->ctx,
													 RSPAMD_REDIS_RELEASE_FATAL);
				ud->ctx = NULL;
			}
			else {
				msg_err_task_check("cannot connect to redis (OS error): %s",
								   strerror(errno));
			}

			REDIS_RELEASE(ctx);

			return NULL;
		}

		msg_debug_lua_redis("opened redis connection host=%s; lua_ctx=%p; redis_ctx=%p; ud=%p",
							host, ctx, ud->ctx, ud);

		return ctx;
	}

	if (ip) {
		rspamd_inet_address_free(ip);
	}

	lua_settop(L, stack_top);
	return NULL;
}

/***
 * @function rspamd_redis.make_request({params})
 * Make request to redis server, params is a table of key=value arguments in any order
 * @param {task} task worker task object
 * @param {ip|string} host server address
 * @param {table} connection connection settings (username, password, db/dbname,
 *   ssl, no_ssl_verify, ssl_ca, ssl_ca_dir, ssl_cert, ssl_key, sni). When present,
 *   this table is authoritative; otherwise legacy flat connection fields apply.
 * @param {function} callback callback to be called in form `function (task, err, data)`
 * @param {string} cmd command to be sent to redis
 * @param {table} args numeric array of strings used as redis arguments
 * @param {number} timeout timeout in seconds for request (1.0 by default)
 * @return {boolean} `true` if a request has been scheduled
 */
static int
lua_redis_make_request(lua_State *L)
{
	LUA_TRACE_POINT;
	struct lua_redis_request_specific_userdata *sp_ud;
	struct lua_redis_userdata *ud;
	struct lua_redis_ctx *ctx, **pctx;
	const char *cmd = NULL;
	double timeout = REDIS_DEFAULT_TIMEOUT;
	int cbref = -1;
	gboolean ret = FALSE;

	ctx = rspamd_lua_redis_prepare_connection(L, &cbref, TRUE);

	if (ctx) {
		ud = &ctx->async;
		sp_ud = g_malloc0(sizeof(*sp_ud));
		sp_ud->cbref = cbref;
		sp_ud->common_ud = ud;
		sp_ud->ctx = ctx;

		lua_pushstring(L, "cmd");
		lua_gettable(L, -2);
		cmd = lua_tostring(L, -1);
		lua_pop(L, 1);
		sp_ud->cmd = g_strdup(cmd);

		if (lua_redis_cmd_changes_state(cmd)) {
			ctx->flags |= LUA_REDIS_NO_POOL;
		}

		lua_pushstring(L, "timeout");
		lua_gettable(L, 1);
		if (lua_type(L, -1) == LUA_TNUMBER) {
			timeout = lua_tonumber(L, -1);
		}
		lua_pop(L, 1);
		ud->timeout = timeout;


		lua_pushstring(L, "args");
		lua_gettable(L, 1);
		lua_redis_parse_args(L, -1, cmd, &sp_ud->args, &sp_ud->arglens,
							 &sp_ud->nargs);
		lua_pop(L, 1);
		LL_PREPEND(ud->specific, sp_ud);

		ret = redisAsyncCommandArgv(ud->ctx,
									lua_redis_callback,
									sp_ud,
									sp_ud->nargs,
									(const char **) sp_ud->args,
									sp_ud->arglens);

		if (ret == REDIS_OK) {
			if (ud->s) {
				rspamd_session_add_event_full(ud->s,
											  lua_redis_fin, sp_ud,
											  M,
											  sp_ud->cmd);

				if (ud->item) {
					rspamd_symcache_item_async_inc(ud->task, ud->item, M);
					sp_ud->flags |= LUA_REDIS_SPECIFIC_ITEM_HELD;
				}
			}

			REDIS_RETAIN(ctx); /* Cleared by fin event */
			ctx->cmds_pending++;

			if (ud->ctx->c.flags & REDIS_SUBSCRIBED) {
				msg_debug_lua_redis("subscribe command, never unref/timeout");
				sp_ud->flags |= LUA_REDIS_SUBSCRIBED;
			}

			sp_ud->timeout_ev.data = sp_ud;
			ev_now_update_if_cheap((struct ev_loop *) ud->event_loop);
			ev_timer_init(&sp_ud->timeout_ev, lua_redis_timeout, timeout, 0.0);
			ev_timer_start(ud->event_loop, &sp_ud->timeout_ev);

			ret = TRUE;
		}
		else {
			msg_info("call to redis failed: %s", ud->ctx->errstr);
			rspamd_redis_pool_release_connection(ud->pool, ud->ctx,
												 RSPAMD_REDIS_RELEASE_FATAL);
			ud->ctx = NULL;
			REDIS_RELEASE(ctx);
			ret = FALSE;
		}
	}
	else {
		lua_pushboolean(L, FALSE);
		lua_pushnil(L);

		return 2;
	}

	lua_pushboolean(L, ret);

	if (ret) {
		pctx = lua_newuserdata(L, sizeof(ctx));
		*pctx = ctx;
		rspamd_lua_setclass(L, rspamd_redis_classname, -1);
	}
	else {
		lua_pushnil(L);
	}

	return 2;
}

/***
 * @function rspamd_redis.make_request_sync({params})
 * Make blocking request to redis server, params is a table of key=value arguments in any order
 * @param {ip|string} host server address
 * @param {string} cmd command to be sent to redis
 * @param {table} args numeric array of strings used as redis arguments
 * @param {number} timeout timeout in seconds for request (1.0 by default)
 * @return {boolean + result} `true` and a result if a request has been successful
 */
static int
lua_redis_make_request_sync(lua_State *L)
{
	LUA_TRACE_POINT;
	struct rspamd_lua_ip *addr = NULL;
	rspamd_inet_addr_t *ip = NULL;
	const char *cmd = NULL, *host;
	struct timeval tv;
	gboolean ret = FALSE;
	double timeout = REDIS_DEFAULT_TIMEOUT;
	char **args = NULL;
	gsize *arglens = NULL;
	unsigned int nargs = 0, flags = 0;
	redisContext *ctx;
	redisReply *r;

	if (lua_istable(L, 1)) {
		lua_pushvalue(L, 1);

		lua_pushstring(L, "cmd");
		lua_gettable(L, -2);
		cmd = lua_tostring(L, -1);
		lua_pop(L, 1);

		lua_pushstring(L, "host");
		lua_gettable(L, -2);
		if (lua_type(L, -1) == LUA_TUSERDATA) {
			addr = lua_check_ip(L, -1);
		}
		else if (lua_type(L, -1) == LUA_TSTRING) {
			host = lua_tostring(L, -1);
			if (rspamd_parse_inet_address(&ip,
										  host, strlen(host), RSPAMD_INET_ADDRESS_PARSE_DEFAULT)) {
				addr = g_alloca(sizeof(*addr));
				addr->addr = ip;

				if (rspamd_inet_address_get_port(ip) == 0) {
					rspamd_inet_address_set_port(ip, 6379);
				}
			}
		}
		lua_pop(L, 1);

		lua_pushstring(L, "timeout");
		lua_gettable(L, -2);
		if (lua_type(L, -1) == LUA_TNUMBER) {
			timeout = lua_tonumber(L, -1);
		}
		lua_pop(L, 1);

		lua_pushstring(L, "opaque_data");
		lua_gettable(L, -2);
		if (!!lua_toboolean(L, -1)) {
			flags |= LUA_REDIS_TEXTDATA;
		}
		lua_pop(L, 1);


		if (cmd) {
			lua_pushstring(L, "args");
			lua_gettable(L, -2);
			lua_redis_parse_args(L, -1, cmd, &args, &arglens, &nargs);
			lua_pop(L, 1);
		}

		lua_pop(L, 1);

		if (addr && cmd) {
			ret = TRUE;
		}
	}

	if (ret) {
		double_to_tv(timeout, &tv);

		if (rspamd_inet_address_get_af(addr->addr) == AF_UNIX) {
			ctx = redisConnectUnixWithTimeout(
				rspamd_inet_address_to_string(addr->addr), tv);
		}
		else {
			ctx = redisConnectWithTimeout(
				rspamd_inet_address_to_string(addr->addr),
				rspamd_inet_address_get_port(addr->addr), tv);
		}

		if (ip) {
			rspamd_inet_address_free(ip);
		}

		if (ctx == NULL || ctx->err) {
			redisFree(ctx);
			lua_redis_free_args(args, arglens, nargs);
			lua_pushboolean(L, FALSE);

			return 1;
		}

		r = redisCommandArgv(ctx,
							 nargs,
							 (const char **) args,
							 arglens);

		if (r != NULL) {
			if (r->type != REDIS_REPLY_ERROR) {
				lua_pushboolean(L, TRUE);
				/* The reply is freed right below */
				lua_redis_push_reply(L, r, flags & LUA_REDIS_TEXTDATA, TRUE);
			}
			else {
				lua_pushboolean(L, FALSE);
				lua_pushstring(L, r->str);
			}

			freeReplyObject(r);
			redisFree(ctx);
			lua_redis_free_args(args, arglens, nargs);

			return 2;
		}
		else {
			msg_info("call to redis failed: %s", ctx->errstr);
			redisFree(ctx);
			lua_redis_free_args(args, arglens, nargs);
			lua_pushboolean(L, FALSE);
		}
	}
	else {
		if (ip) {
			rspamd_inet_address_free(ip);
		}
		msg_err("bad arguments for redis request");
		lua_redis_free_args(args, arglens, nargs);

		lua_pushboolean(L, FALSE);
	}

	return 1;
}

/***
 * @function rspamd_redis.connect({params})
 * Make request to redis server, params is a table of key=value arguments in any order
 * @param {task} task worker task object
 * @param {ip|string} host server address
 * @param {table} connection optional connection settings, as in make_request
 * @param {number} timeout timeout in seconds for request (1.0 by default)
 * @return {boolean,redis} new connection object or nil if connection failed
 */
static int
lua_redis_connect(lua_State *L)
{
	LUA_TRACE_POINT;
	struct lua_redis_userdata *ud;
	struct lua_redis_ctx *ctx, **pctx;
	double timeout = REDIS_DEFAULT_TIMEOUT;

	ctx = rspamd_lua_redis_prepare_connection(L, NULL, TRUE);

	if (ctx) {
		ud = &ctx->async;

		lua_pushstring(L, "timeout");
		lua_gettable(L, 1);
		if (lua_type(L, -1) == LUA_TNUMBER) {
			timeout = lua_tonumber(L, -1);
		}

		lua_pop(L, 1);
		ud->timeout = timeout;
	}
	else {
		lua_pushboolean(L, FALSE);
		lua_pushnil(L);

		return 2;
	}

	lua_pushboolean(L, TRUE);
	pctx = lua_newuserdata(L, sizeof(ctx));
	*pctx = ctx;
	rspamd_lua_setclass(L, rspamd_redis_classname, -1);

	return 2;
}

/***
 * @function rspamd_redis.connect_sync({params})
 * Make blocking request to redis server, params is a table of key=value arguments in any order
 * @param {ip|string} host server address
 * @param {table} connection optional connection settings, as in make_request
 * @param {number} timeout timeout in seconds for request (1.0 by default)
 * @return {redis} redis object if a request has been successful
 */
static int
lua_redis_connect_sync(lua_State *L)
{
	LUA_TRACE_POINT;
	double timeout = REDIS_DEFAULT_TIMEOUT;
	struct lua_redis_ctx *ctx, **pctx;

	ctx = rspamd_lua_redis_prepare_connection(L, NULL, FALSE);

	if (ctx) {
		if (lua_istable(L, 1)) {
			lua_pushstring(L, "timeout");
			lua_gettable(L, 1);
			if (lua_type(L, -1) == LUA_TNUMBER) {
				timeout = lua_tonumber(L, -1);
			}
			lua_pop(L, 1);
		}

		ctx->async.timeout = timeout;

		lua_pushboolean(L, TRUE);
		pctx = lua_newuserdata(L, sizeof(ctx));
		*pctx = ctx;
		rspamd_lua_setclass(L, rspamd_redis_classname, -1);
	}
	else {
		lua_pushboolean(L, FALSE);
		lua_pushstring(L, "bad arguments for redis request");
		return 2;
	}

	return 2;
}

/***
 * @method rspamd_redis:add_cmd(cmd, {args})
 * Append new cmd to redis pipeline
 * @param {string} cmd command to be sent to redis
 * @param {table} args array of strings used as redis arguments
 * @return {boolean} `true` if a request has been successful
 */
static int
lua_redis_add_cmd(lua_State *L)
{
	LUA_TRACE_POINT;
	struct lua_redis_ctx *ctx = lua_check_redis(L, 1);
	struct lua_redis_request_specific_userdata *sp_ud;
	struct lua_redis_userdata *ud;
	const char *cmd = NULL;
	int args_pos = 2;
	int cbref = -1, ret;

	if (ctx) {
		if ((ctx->flags & LUA_REDIS_TERMINATED) || ctx->async.ctx == NULL) {
			lua_pushboolean(L, FALSE);
			lua_pushstring(L, "Connection is terminated");

			return 2;
		}

		if (!IS_ASYNC(ctx)) {
			/*
			 * A command of a sync connection is sent right here, and only
			 * exec() can wait for its reply. Refuse it before anything is in
			 * flight if the caller will not be able to wait: otherwise the
			 * command, its session event and the async counter of the symbol
			 * would stay with nobody to collect them.
			 */
			struct lua_thread_pool *pool = ctx->async.cfg->lua_thread_pool;

			/* A config made without Lua has no thread pool */
			if (pool == NULL || lua_thread_pool_get_yieldable_entry(pool, L) == NULL) {
				return luaL_error(L, "redis add_cmd() on a sync connection must be "
									 "called from a coroutine that can yield (a symbol "
									 "registered with flags = 'coro', not an async callback)");
			}
		}

		/* Async version */
		if (lua_type(L, 2) == LUA_TSTRING) {
			/* No callback version */
			cmd = lua_tostring(L, 2);
			args_pos = 3;
		}
		else if (lua_type(L, 2) == LUA_TFUNCTION) {
			/* A sync connection returns the replies from exec(): the callback is unused */
			if (IS_ASYNC(ctx)) {
				lua_pushvalue(L, 2);
				cbref = luaL_ref(L, LUA_REGISTRYINDEX);
			}

			cmd = lua_tostring(L, 3);
			args_pos = 4;
		}
		else {
			return luaL_error(L, "invalid arguments");
		}

		sp_ud = g_malloc0(sizeof(*sp_ud));
		sp_ud->common_ud = &ctx->async;
		ud = &ctx->async;
		/* -1 for a sync connection: 0 would be unreferenced in the dtor */
		sp_ud->cbref = cbref;

		sp_ud->ctx = ctx;
		sp_ud->cmd = g_strdup(cmd);

		if (lua_redis_cmd_changes_state(cmd)) {
			ctx->flags |= LUA_REDIS_NO_POOL;
		}

		lua_redis_parse_args(L, args_pos, cmd, &sp_ud->args,
							 &sp_ud->arglens, &sp_ud->nargs);

		LL_PREPEND(sp_ud->common_ud->specific, sp_ud);

		if (ud->s && rspamd_session_blocked(ud->s)) {
			lua_pushboolean(L, 0);
			lua_pushstring(L, "session is terminating");

			return 2;
		}

		if (IS_ASYNC(ctx)) {
			ret = redisAsyncCommandArgv(sp_ud->common_ud->ctx,
										lua_redis_callback,
										sp_ud,
										sp_ud->nargs,
										(const char **) sp_ud->args,
										sp_ud->arglens);
		}
		else {
			ret = redisAsyncCommandArgv(sp_ud->common_ud->ctx,
										lua_redis_callback_sync,
										sp_ud,
										sp_ud->nargs,
										(const char **) sp_ud->args,
										sp_ud->arglens);
		}

		if (ret == REDIS_OK) {
			if (ud->s) {
				rspamd_session_add_event_full(ud->s,
											  lua_redis_fin,
											  sp_ud,
											  M,
											  sp_ud->cmd);

				if (ud->item) {
					rspamd_symcache_item_async_inc(ud->task, ud->item, M);
					sp_ud->flags |= LUA_REDIS_SPECIFIC_ITEM_HELD;
				}
			}

			sp_ud->timeout_ev.data = sp_ud;
			ev_now_update_if_cheap(ud->event_loop);

			if (IS_ASYNC(ctx)) {
				ev_timer_init(&sp_ud->timeout_ev, lua_redis_timeout,
							  sp_ud->common_ud->timeout, 0.0);
			}
			else {
				ev_timer_init(&sp_ud->timeout_ev, lua_redis_timeout_sync,
							  sp_ud->common_ud->timeout, 0.0);
			}

			ev_timer_start(ud->event_loop, &sp_ud->timeout_ev);
			msg_debug_lua_redis("added timeout %f for %p", sp_ud->common_ud->timeout, sp_ud);

			REDIS_RETAIN(ctx);
			ctx->cmds_pending++;
		}
		else {
			msg_info("call to redis failed: %s",
					 sp_ud->common_ud->ctx->errstr);
			lua_pushboolean(L, 0);
			lua_pushstring(L, sp_ud->common_ud->ctx->errstr);

			return 2;
		}
	}

	lua_pushboolean(L, true);

	return 1;
}

/***
 * @method rspamd_redis:exec()
 * Executes pending commands (suitable for blocking IO only for now)
 * @return {boolean}, {table}, ...: pairs in format [bool, result] for each request pending;
 * a single pair `false, error` if the replies cannot be returned: there are more of
 * them than the Lua stack can hold, or the task session has been finished (task
 * timeout, client gone) and has dropped the commands in flight
 */
static int
lua_redis_exec(lua_State *L)
{
	LUA_TRACE_POINT;
	struct lua_redis_ctx *ctx = lua_check_redis(L, 1);

	if (ctx == NULL) {
		lua_error(L);

		return 1;
	}

	if (IS_ASYNC(ctx)) {
		lua_pushstring(L, "Async redis pipelining is not implemented");
		lua_error(L);
		return 0;
	}
	else {
		struct lua_redis_userdata *ud = &ctx->async;
		int replies_pending = g_queue_get_length(ctx->replies);

		msg_debug_lua_redis("execute pending commands for %p; commands pending = %d; replies pending = %d",
							ctx,
							ctx->cmds_pending,
							replies_pending);

		if (ud->terminated && replies_pending == 0) {
			/* The session has dropped the commands that were in flight */
			lua_pushboolean(L, FALSE);
			lua_pushliteral(L, "Connection is terminated");

			return 2;
		}

		if (ctx->cmds_pending == 0 && replies_pending == 0) {
			lua_pushstring(L, "No pending commands to execute");
			lua_error(L);
		}

		if (ctx->cmds_pending == 0 && replies_pending > 0) {
			/*
			 * Every reply has come while nobody waited for it, and its command
			 * has given back its event then: nothing is left to do but return
			 */
			int results = lua_redis_push_results(ctx, L);
			return results;
		}
		else {
			struct lua_thread_pool *pool = ctx->async.cfg->lua_thread_pool;
			struct thread_entry *thread;

			if (ctx->thread != NULL) {
				/* A second waiter would replace the first one, which is then lost */
				lua_pushboolean(L, FALSE);
				lua_pushliteral(L, "another exec() is in progress on this connection");

				return 2;
			}

			if (ud->s && rspamd_session_blocked(ud->s)) {
				/*
				 * The session is being cleaned up (e.g. a coroutine resumed by
				 * it calls exec()): it cancels the commands in flight, so the
				 * wait could never end with their replies
				 */
				lua_pushboolean(L, FALSE);
				lua_pushliteral(L, "session is terminating");

				return 2;
			}

			/* A config made without Lua has no thread pool */
			thread = pool ? lua_thread_pool_get_yieldable_entry(pool, L) : NULL;

			if (thread == NULL) {
				/*
				 * add_cmd() makes the same check, so this is a caller that could
				 * wait when it sent the commands and cannot now (e.g. exec() is
				 * called through a C function). The replies are queued and are
				 * returned by an exec() from a proper place.
				 */
				return luaL_error(L, "redis exec() must be called from a coroutine "
									 "that can yield (a symbol registered with "
									 "flags = 'coro', not an async callback)");
			}

			ctx->thread = thread;
			ctx->thread_generation = thread->generation;
			/* Held while ctx->thread is set, released when consumed or in dtor */
			lua_thread_pool_retain_entry(thread);
			return lua_thread_yield(thread, 0);
		}
	}
}

static int
lua_load_redis(lua_State *L)
{
	lua_newtable(L);
	luaL_register(L, NULL, redislib_f);
	/*
	 * Expose the sentinel used for a nil reply: it is a truthy userdata, so
	 * without it Lua has no way to tell a missing key from data
	 */
	lua_getfield(L, LUA_REGISTRYINDEX, "redis.null");
	lua_setfield(L, -2, "null");

	return 1;
}

static int
lua_redis_null_idx(lua_State *L)
{
	lua_pushnil(L);

	return 1;
}

static void
lua_redis_null_mt(lua_State *L)
{
	luaL_newmetatable(L, "redis{null}");

	lua_pushcfunction(L, lua_redis_null_idx);
	lua_setfield(L, -2, "__index");
	lua_pushcfunction(L, lua_redis_null_idx);
	lua_setfield(L, -2, "__tostring");

	lua_pop(L, 1);
}

/**
 * Open redis library
 * @param L lua stack
 * @return
 */
void luaopen_redis(lua_State *L)
{
	rspamd_lua_new_class(L, rspamd_redis_classname, redislib_m);
	lua_pop(L, 1);
	rspamd_lua_add_preload(L, "rspamd_redis", lua_load_redis);

	/* Set null element */
	lua_redis_null_mt(L);
	redis_null = lua_newuserdata(L, 0);
	luaL_getmetatable(L, "redis{null}");
	lua_setmetatable(L, -2);
	lua_setfield(L, LUA_REGISTRYINDEX, "redis.null");
}
