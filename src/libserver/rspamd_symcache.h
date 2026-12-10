/*
 * Copyright 2023 Vsevolod Stakhov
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
#ifndef RSPAMD_SYMBOLS_CACHE_H
#define RSPAMD_SYMBOLS_CACHE_H

#include "config.h"
#include "ucl.h"
#include "cfg_file.h"
#include "worker_activity.h"
#include "contrib/libev/ev.h"

/* Lua headers do not have __cplusplus guards, so keep their C linkage
 * explicitly; including lua_common.h here is not an option as it creates
 * an include cycle via rspamd.h -> cfg_file.h -> rspamd_symcache.h */
#ifdef __cplusplus
extern "C" {
#endif
#include <lua.h>
#ifdef __cplusplus
}
#endif

#ifdef __cplusplus
extern "C" {
#endif

struct rspamd_task;
struct rspamd_config;
struct rspamd_symcache;
struct rspamd_worker;
struct rspamd_symcache_dynamic_item;
struct rspamd_symcache_item;
struct rspamd_config_settings_elt;

/* Input availability is independent of the symbol's pipeline stage. */
enum rspamd_symcache_input {
	RSPAMD_SYMCACHE_INPUT_CONNECTION = (1u << 0u),
	RSPAMD_SYMCACHE_INPUT_HELO = (1u << 1u),
	RSPAMD_SYMCACHE_INPUT_SENDER = (1u << 2u),
	RSPAMD_SYMCACHE_INPUT_RECIPIENTS = (1u << 3u), /* Complete envelope recipient set */
	RSPAMD_SYMCACHE_INPUT_HEADERS = (1u << 4u),
	RSPAMD_SYMCACHE_INPUT_BODY = (1u << 5u),
	RSPAMD_SYMCACHE_INPUT_MIME = (1u << 6u),
	RSPAMD_SYMCACHE_INPUT_CONTENT = (1u << 7u),
	RSPAMD_SYMCACHE_INPUT_EOM = (1u << 8u), /* Legacy callbacks require EOM */
	RSPAMD_SYMCACHE_INPUT_ENVELOPE = RSPAMD_SYMCACHE_INPUT_CONNECTION |
		RSPAMD_SYMCACHE_INPUT_HELO |
		RSPAMD_SYMCACHE_INPUT_SENDER |
		RSPAMD_SYMCACHE_INPUT_RECIPIENTS,
	RSPAMD_SYMCACHE_INPUT_ALL = (1u << 9u) - 1u,
};

/* Returns zero for an unknown input name. */
unsigned int rspamd_symcache_input_from_string(const char *name);
ucl_object_t *rspamd_symcache_inputs_to_ucl(unsigned int inputs);

/* Declare callback requirements before its execution plan is built.
 * Virtual symbols inherit their producer's requirements. Unknown callbacks
 * remain EOM-only; declaring inputs does not authorize early rejection. */
gboolean rspamd_symcache_set_symbol_inputs(struct rspamd_symcache *cache,
										   int id, unsigned int inputs);

enum rspamd_symcache_checkpoint_result {
	RSPAMD_SYMCACHE_CHECKPOINT_ERROR = -1,
	RSPAMD_SYMCACHE_CHECKPOINT_PENDING = 0,
	RSPAMD_SYMCACHE_CHECKPOINT_COMPLETE = 1,
};

/* Evaluate input-ready filters before the normal task pipeline starts.
 * The caller supplies an async session, drives pending events, and owns the
 * deadline. COMPLETE drains this checkpoint without finalizing the task.
 * Inputs may only grow; EOM is reserved for normal process_symbols calls. */
enum rspamd_symcache_checkpoint_result rspamd_symcache_process_checkpoint(
	struct rspamd_task *task, struct rspamd_symcache *cache, unsigned int inputs);

/* Opt in to portable replay before the execution plan is built. A nonzero
 * version promises that the callback reads only declared immutable inputs and
 * explicit facts from replayable prerequisites, and writes only raw result
 * insertions/options and check facts (or state covered by a replay callback).
 * Mutable admission inputs must be exported and synchronously revalidated by
 * a replay callback (for example, an audited whitelist gate's visible options
 * from declared prerequisites). Scores and arbitrary task/Lua state are not
 * replayable inputs. Bump the version whenever that contract changes. */
gboolean rspamd_symcache_set_symbol_replay(struct rspamd_symcache *cache,
										   int id, unsigned int version);

/* Attach an independently scheduled check to a public callback. The parent
 * waits for all parts; parts inherit its settings, conditions and external
 * dependencies. Ownership is one level deep and must be declared before init. */
gboolean rspamd_symcache_set_execution_parent(struct rspamd_symcache *cache,
											  int id, int parent_id);

/* Optional Lua replay_callback(task, facts), called at the producer's EOM
 * slot before results/facts are published. Validate all facts and mutable
 * admission inputs first; return false on incompatibility to run normally.
 * After validation, restore only explicitly exported state and return true.
 * The callback must be synchronous: no async work, result insertion or other
 * side effects. Errors/non-boolean returns also fall back; mutations cannot
 * be rolled back, so validation must precede restoration. Owns cbref on success. */
gboolean rspamd_symcache_set_symbol_replay_callback(struct rspamd_symcache *cache,
													int id, lua_State *L, int cbref);

/* Explicitly audit an idempotent callback for terminal execution without a
 * message. It must declare its inputs/dependencies and use cancellable async
 * events. It runs at EOM normally, and only after an early terminal decision. */
gboolean rspamd_symcache_set_terminal_observer(struct rspamd_symcache *cache, int id);

/* Internal, trusted transfer API; not an authentication boundary. The caller
 * must bind `binding` to the envelope, transaction, policy and configuration,
 * authenticate remote records and enforce their lifetime before importing.
 * Export returns an owned object only after a drained checkpoint. Import is
 * atomic, before any pipeline/checkpoint execution, and changes no results.
 * Incompatible/malformed records return FALSE so the caller can scan normally.
 * No public protocol or Lua interface accepts these records. */
ucl_object_t *rspamd_symcache_export_checkpoint(struct rspamd_task *task,
												const char *binding);
gboolean rspamd_symcache_import_checkpoint(struct rspamd_task *task,
										   const ucl_object_t *record, const char *binding);

enum rspamd_symcache_checkpoint_symbol {
	/* Nothing that can still produce the symbol at this checkpoint is left */
	RSPAMD_SYMCACHE_CHECKPOINT_SYMBOL_SETTLED = 0,
	/* Inserted by a completed check that an exported record would carry */
	RSPAMD_SYMCACHE_CHECKPOINT_SYMBOL_FIRED,
	/* A producer, or one of its prerequisites, was cancelled or never ran */
	RSPAMD_SYMCACHE_CHECKPOINT_SYMBOL_UNSETTLED,
};

/* What a checkpoint knows about a symbol without exporting a record, e.g.
 * after the owner cancelled unfinished work at its deadline. Producers are
 * the symbol's item, the parent of a virtual symbol and the parts of a split
 * check; an unknown symbol is settled. */
enum rspamd_symcache_checkpoint_symbol rspamd_symcache_checkpoint_symbol_state(
	struct rspamd_task *task, const char *symbol);

/* Give up the input-ready checks that never started, so that a checkpoint
 * interrupted by its owner counts as drained. Fails while work is in flight. */
gboolean rspamd_symcache_abandon_checkpoint(struct rspamd_task *task);

/* Facts are copied, bounded JSON-compatible values scoped to the currently
 * executing producer. Consumers get a borrowed value after the producer ran
 * or was replayed. These APIs do not serialize arbitrary Lua/mempool state.
 * Only a DATA checkpoint validates and journals a fact; an ordinary scan
 * keeps a reference for its dependents without measuring or copying it. */
gboolean rspamd_symcache_set_check_fact(struct rspamd_task *task,
										const char *key, const ucl_object_t *value);
const ucl_object_t *rspamd_symcache_get_check_fact(struct rspamd_task *task,
												   const char *producer, const char *key);

typedef void (*symbol_func_t)(struct rspamd_task *task,
							  struct rspamd_symcache_dynamic_item *item,
							  gpointer user_data);

enum rspamd_symbol_type {
	SYMBOL_TYPE_NORMAL = (1u << 0u),
	SYMBOL_TYPE_VIRTUAL = (1u << 1u),
	SYMBOL_TYPE_CALLBACK = (1u << 2u),
	SYMBOL_TYPE_GHOST = (1u << 3u),
	SYMBOL_TYPE_SKIPPED = (1u << 4u),
	SYMBOL_TYPE_COMPOSITE = (1u << 5u),
	SYMBOL_TYPE_CLASSIFIER = (1u << 6u),
	SYMBOL_TYPE_FINE = (1u << 7u),
	SYMBOL_TYPE_EMPTY = (1u << 8u),      /* Allow execution on empty tasks */
	SYMBOL_TYPE_CONNFILTER = (1u << 9u), /* Connection stage filter */
	SYMBOL_TYPE_PREFILTER = (1u << 10u),
	SYMBOL_TYPE_POSTFILTER = (1u << 11u),
	SYMBOL_TYPE_NOSTAT = (1u << 12u),             /* Skip as statistical symbol */
	SYMBOL_TYPE_IDEMPOTENT = (1u << 13u),         /* Symbol cannot change metric */
	SYMBOL_TYPE_TRIVIAL = (1u << 14u),            /* Symbol is trivial */
	SYMBOL_TYPE_MIME_ONLY = (1u << 15u),          /* Symbol is mime only */
	SYMBOL_TYPE_EXPLICIT_DISABLE = (1u << 16u),   /* Symbol should be disabled explicitly only */
	SYMBOL_TYPE_IGNORE_PASSTHROUGH = (1u << 17u), /* Symbol ignores passthrough result */
	SYMBOL_TYPE_EXPLICIT_ENABLE = (1u << 18u),    /* Symbol should be enabled explicitly only */
	SYMBOL_TYPE_USE_CORO = (1u << 19u),           /* Symbol uses lua coroutines */
	SYMBOL_TYPE_HANG_BLOCKED = (1u << 20u),       /* Idempotent symbol also runs for a message soft rejected by the hang blacklist (not parsed) */
};

/**
 * Abstract structure for saving callback data for symbols
 */
struct rspamd_abstract_callback_data {
	uint64_t magic;
	char data[];
};

/**
 * Shared memory block specific for each symbol
 */
struct rspamd_symcache_item_stat {
	struct rspamd_counter_data time_counter;
	double avg_time;
	double weight;
	unsigned int hits;
	uint64_t total_hits;
	struct rspamd_counter_data frequency_counter;
	double avg_frequency;
	double stddev_frequency;
};

/**
 * Creates new cache structure
 * @return
 */
struct rspamd_symcache *rspamd_symcache_new(struct rspamd_config *cfg);

/**
 * Remove the cache structure syncing data if needed
 * @param cache
 */
void rspamd_symcache_destroy(struct rspamd_symcache *cache);

/**
 * Saves symbols cache to disk if possible
 * @param cache
 */
void rspamd_symcache_save(struct rspamd_symcache *cache);

/**
 * Load symbols cache from file, must be called _after_ init_symbols_cache
 */
gboolean rspamd_symcache_init(struct rspamd_symcache *cache);

/**
 * Generic function to register a symbol
 * @param cache
 * @param name
 * @param weight
 * @param priority
 * @param func
 * @param user_data
 * @param type
 * @param parent
 */
int rspamd_symcache_add_symbol(struct rspamd_symcache *cache,
							   const char *name,
							   int priority,
							   symbol_func_t func,
							   gpointer user_data,
							   int type,
							   int parent);

/**
 * Adds augmentation to the symbol
 * @param cache
 * @param sym_id
 * @param augmentation
 * @return
 */
bool rspamd_symcache_add_symbol_augmentation(struct rspamd_symcache *cache,
											 int sym_id,
											 const char *augmentation,
											 const char *value);

/**
 * Add callback to be executed whenever symbol has peak value
 * @param cache
 * @param cbref
 */
void rspamd_symcache_set_peak_callback(struct rspamd_symcache *cache,
									   int cbref);

/**
 * Add delayed condition to the specific symbol in cache. So symbol can be absent
 * to the moment of addition
 * @param cache
 * @param id id of symbol
 * @param L lua state pointer
 * @param cbref callback reference (returned by luaL_ref)
 * @return TRUE if condition has been added
 */
gboolean rspamd_symcache_add_condition_delayed(struct rspamd_symcache *cache,
											   const char *sym,
											   lua_State *L, int cbref);

/**
 * Find symbol in cache by id and returns its id resolving virtual symbols if
 * applicable
 * @param cache
 * @param name
 * @return id of symbol or (-1) if a symbol has not been found
 */
int rspamd_symcache_find_symbol(struct rspamd_symcache *cache,
								const char *name);

/**
 * Get statistics for a specific symbol
 * @param cache
 * @param name
 * @param frequency
 * @param tm
 * @return
 */
gboolean rspamd_symcache_stat_symbol(struct rspamd_symcache *cache,
									 const char *name,
									 double *frequency,
									 double *freq_stddev,
									 double *tm,
									 unsigned int *nhits);

/**
 * Returns number of symbols registered in symbols cache
 * @param cache
 * @return number of symbols in the cache
 */
unsigned int rspamd_symcache_stats_symbols_count(struct rspamd_symcache *cache);

/**
 * Validate cache items against theirs weights defined in metrics
 * @param cache symbols cache
 * @param cfg configuration
 * @param strict do strict checks - symbols MUST be described in metrics
 */
gboolean rspamd_symcache_validate(struct rspamd_symcache *cache,
								  struct rspamd_config *cfg,
								  gboolean strict);

/**
 * Call function for cached symbol using saved callback
 * @param task task object
 * @param cache symbols cache
 * @param saved_item pointer to currently saved item
 */
gboolean rspamd_symcache_process_symbols(struct rspamd_task *task,
										 struct rspamd_symcache *cache,
										 unsigned int stage);

/**
 * Return statistics about the cache as ucl object (array of objects one per item)
 * @param cache
 * @return
 */
ucl_object_t *rspamd_symcache_counters(struct rspamd_symcache *cache);

/**
 * Start cache reloading
 * @param cache
 * @param ev_base
 */
void *rspamd_symcache_start_refresh(struct rspamd_symcache *cache,
									struct ev_loop *ev_base,
									struct rspamd_worker *w);

/**
 * Increases counter for a specific symbol
 * @param cache
 * @param symbol
 */
void rspamd_symcache_inc_frequency(struct rspamd_symcache *_cache,
								   struct rspamd_symcache_item *item,
								   const char *sym_name);

/**
 * Add delayed dependency that is resolved on cache post-load routine
 * @param cache
 * @param from
 * @param to
 * @param hard if TRUE, disabling the dependency cascade-disables the dependent
 */
void rspamd_symcache_add_delayed_dependency(struct rspamd_symcache *cache,
											const char *from, const char *to,
											gboolean hard);

/**
 * Add delayed start dependency: `from` waits until `to` has started (it has
 * been called or replayed) or will not run, but not for the asynchronous
 * events of `to`. The callbacks keep their order while the asynchronous work
 * of both runs concurrently
 * @param cache
 * @param from
 * @param to
 * @param hard if TRUE, disabling the dependency cascade-disables the dependent
 */
void rspamd_symcache_add_delayed_start_dependency(struct rspamd_symcache *cache,
												  const char *from, const char *to,
												  gboolean hard);

/**
 * Get abstract callback data for a symbol (or its parent symbol)
 * @param cache cache object
 * @param symbol symbol name
 * @return abstract callback data or NULL if symbol is absent or has no data attached
 */
struct rspamd_abstract_callback_data *rspamd_symcache_get_cbdata(
	struct rspamd_symcache *cache, const char *symbol);

/**
 * Returns symbol's parent name (or symbol name itself)
 * @param cache
 * @param symbol
 * @return
 */
const char *rspamd_symcache_get_parent(struct rspamd_symcache *cache,
									   const char *symbol);

unsigned int rspamd_symcache_get_symbol_flags(struct rspamd_symcache *cache,
											  const char *symbol);

/**
 * Returns the processing stage of a symbol as a single SYMBOL_TYPE_* bit
 * (SYMBOL_TYPE_NORMAL for a plain filter). Virtual symbols are resolved to
 * their parent so the returned stage reflects when the symbol is actually
 * produced. Returns 0 if the symbol is unknown or its parent cannot be
 * resolved. Used by the composites two-phase analysis to detect dependencies
 * on symbols computed after the first composites pass (postfilters).
 */
unsigned int rspamd_symcache_get_symbol_stage(struct rspamd_symcache *cache,
											  const char *symbol);

void rspamd_symcache_get_symbol_details(struct rspamd_symcache *cache,
										const char *symbol,
										ucl_object_t *this_sym_ucl);

/**
 * Execution plan of a symbol: the stage that runs it, its level within the
 * stage (a higher level runs earlier) and the symbol that hoisted it, if any
 */
struct rspamd_symcache_exec_info {
	const char *stage;
	int level;
	const char *hoisted_by;
	unsigned int required_inputs;
	unsigned int effective_inputs; /* Includes prerequisites and safety restrictions */
};

/**
 * Fills the execution plan of a symbol (virtual symbols are resolved to their parents)
 * @param cache
 * @param symbol
 * @param info
 * @return FALSE if the symbol is unknown or is not executed by the cache
 */
gboolean rspamd_symcache_get_symbol_exec_info(struct rspamd_symcache *cache,
											  const char *symbol,
											  struct rspamd_symcache_exec_info *info);

/**
 * Dumps the execution plan: an array of buckets (stage, level, symbols with
 * their dependencies) in the execution order
 * @param cache
 * @return newly allocated ucl object
 */
ucl_object_t *rspamd_symcache_dump_exec_plan(struct rspamd_symcache *cache);


/**
 * Process settings for task
 * @param task
 * @param cache
 * @return
 */
gboolean rspamd_symcache_process_settings(struct rspamd_task *task,
										  struct rspamd_symcache *cache);


/**
 * Checks if a symbol specified has been checked (or disabled)
 * @param task
 * @param cache
 * @param symbol
 * @return
 */
gboolean rspamd_symcache_is_checked(struct rspamd_task *task,
									struct rspamd_symcache *cache,
									const char *symbol);

/**
 * Returns checksum for all cache items
 * @param cache
 * @return
 */
uint64_t rspamd_symcache_get_cksum(struct rspamd_symcache *cache);

/**
 * Checks if a symbols is enabled (not checked and conditions return true if present)
 * @param task
 * @param cache
 * @param symbol
 * @return
 */
gboolean rspamd_symcache_is_symbol_enabled(struct rspamd_task *task,
										   struct rspamd_symcache *cache,
										   const char *symbol);

/**
 * Checks if a symbol is switched off for a task: it is not registered (or is
 * removed by the static configuration), is switched off at runtime, is denied
 * by the settings id or is disabled or not selected by the settings of the
 * task. A symbol that has been executed already, or that waits for its
 * dependencies or its inputs, is not switched off; conditions are not evaluated
 * @param task
 * @param cache
 * @param symbol
 * @return TRUE if the symbol is not going to be executed for this task
 */
gboolean rspamd_symcache_is_symbol_disabled(struct rspamd_task *task,
											struct rspamd_symcache *cache,
											const char *symbol);

/**
 * Enable this symbol for task
 * @param task
 * @param cache
 * @param symbol
 * @return TRUE if a symbol has been enabled (not executed before)
 */
gboolean rspamd_symcache_enable_symbol(struct rspamd_task *task,
									   struct rspamd_symcache *cache,
									   const char *symbol);

/**
 * Enable this symbol for task
 * @param task
 * @param cache
 * @param symbol
 * @return TRUE if a symbol has been disabled (not executed before)
 */
gboolean rspamd_symcache_disable_symbol(struct rspamd_task *task,
										struct rspamd_symcache *cache,
										const char *symbol);

/**
 * Disable execution of a symbol or a pattern (a string enclosed in `//`) permanently
 * @param task
 * @param cache
 * @param symbol
 * @return
 */
void rspamd_symcache_disable_symbol_static(struct rspamd_symcache *cache,
										   const char *symbol);
/**
 * Add a symbol or a pattern to the list of explicitly and statically enabled symbols
 * @param cache
 * @param symbol
 * @return
 */
void rspamd_symcache_enable_symbol_static(struct rspamd_symcache *cache,
										  const char *symbol);

/**
 * Switches a symbol on or off for all the tasks that start from now on. This works
 * after the cache has been initialised (unlike the static variants above): a
 * disabled symbol is not executed and its results are not inserted. A symbol that
 * is disabled by its own definition (`enabled = false`) stays disabled.
 * @param cache
 * @param symbol
 * @param enabled
 * @return FALSE if the symbol is unknown
 */
gboolean rspamd_symcache_set_symbol_enabled_runtime(struct rspamd_symcache *cache,
													const char *symbol,
													gboolean enabled);

/**
 * Returns FALSE if the symbol is switched off (statically or at runtime) or unknown
 */
gboolean rspamd_symcache_get_symbol_enabled_runtime(struct rspamd_symcache *cache,
													const char *symbol);

/**
 * Returns TRUE only for a known symbol that is switched off (statically or at runtime)
 */
gboolean rspamd_symcache_is_symbol_disabled_runtime(struct rspamd_symcache *cache,
													const char *symbol);

/**
 * Process specific function for each cache element (in order they are added)
 * @param cache
 * @param func
 * @param ud
 */
void rspamd_symcache_foreach(struct rspamd_symcache *cache,
							 void (*func)(struct rspamd_symcache_item *item, gpointer /* userdata */),
							 gpointer ud);

/**
 * Returns the current item being processed (if any)
 * @param task
 * @return
 */
struct rspamd_symcache_dynamic_item *rspamd_symcache_get_cur_item(struct rspamd_task *task);

/**
 * Replaces the current item being processed.
 * Returns the current item being processed (if any)
 * @param task
 * @param item
 * @return
 */
struct rspamd_symcache_dynamic_item *rspamd_symcache_set_cur_item(struct rspamd_task *task,
																  struct rspamd_symcache_dynamic_item *item);

/**
 * Like rspamd_symcache_set_cur_item, but also stamps the worker activity slot
 * (async callback of the symbol). The caller must call
 * rspamd_worker_activity_leave(scope) when the callback returns: leave touches
 * only the slot, so it is safe even if the task has been destroyed meanwhile.
 * scope must be initialised with rspamd_worker_activity_scope_init().
 */
struct rspamd_symcache_dynamic_item *rspamd_symcache_set_cur_item_scoped(struct rspamd_task *task,
																		 struct rspamd_symcache_dynamic_item *item,
																		 struct rspamd_worker_activity_scope *scope);

/**
 * Finalize the current async element potentially calling its deps
 */
void rspamd_symcache_finalize_item(struct rspamd_task *task,
								   struct rspamd_symcache_dynamic_item *item);

/*
 * Increase number of async events pending for an item
 */
unsigned int rspamd_symcache_item_async_inc_full(struct rspamd_task *task,
												 struct rspamd_symcache_dynamic_item *item,
												 const char *subsystem,
												 const char *loc);

#define rspamd_symcache_item_async_inc(task, item, subsystem) \
	rspamd_symcache_item_async_inc_full(task, item, subsystem, G_STRLOC)

/*
 * Decrease number of async events pending for an item, asserts if no events pending
 */
unsigned int rspamd_symcache_item_async_dec_full(struct rspamd_task *task,
												 struct rspamd_symcache_dynamic_item *item,
												 const char *subsystem,
												 const char *loc);

#define rspamd_symcache_item_async_dec(task, item, subsystem) \
	rspamd_symcache_item_async_dec_full(task, item, subsystem, G_STRLOC)

/**
 * Decrease number of async events pending for an item, asserts if no events pending
 * If no events are left, this function calls `rspamd_symbols_cache_finalize_item` and returns TRUE
 * @param task
 * @param item
 * @return
 */
gboolean rspamd_symcache_item_async_dec_check_full(struct rspamd_task *task,
												   struct rspamd_symcache_dynamic_item *item,
												   const char *subsystem,
												   const char *loc);

#define rspamd_symcache_item_async_dec_check(task, item, subsystem) \
	rspamd_symcache_item_async_dec_check_full(task, item, subsystem, G_STRLOC)

/**
 * Disables execution of all symbols, excluding those specified in `skip_mask`
 * @param task
 * @param cache
 * @param skip_mask
 */
void rspamd_symcache_disable_all_symbols(struct rspamd_task *task,
										 struct rspamd_symcache *cache,
										 unsigned int skip_mask);

/**
 * Iterates over the list of the enabled composites calling specified function
 * @param task
 * @param cache
 * @param func
 * @param fd
 */
void rspamd_symcache_composites_foreach(struct rspamd_task *task,
										struct rspamd_symcache *cache,
										GHFunc func,
										gpointer fd);

/**
 * Sets allowed settings ids for a symbol
 * @param cache
 * @param symbol
 * @param ids
 * @param nids
 */
bool rspamd_symcache_set_allowed_settings_ids(struct rspamd_symcache *cache,
											  const char *symbol,
											  const uint32_t *ids,
											  unsigned int nids);
/**
 * Sets denied settings ids for a symbol
 * @param cache
 * @param symbol
 * @param ids
 * @param nids
 */
bool rspamd_symcache_set_forbidden_settings_ids(struct rspamd_symcache *cache,
												const char *symbol,
												const uint32_t *ids,
												unsigned int nids);

/**
 * Returns allowed ids for a symbol as a constant array
 * @param cache
 * @param symbol
 * @param nids
 * @return
 */
const uint32_t *rspamd_symcache_get_allowed_settings_ids(struct rspamd_symcache *cache,
														 const char *symbol,
														 unsigned int *nids);

/**
 * Returns denied ids for a symbol as a constant array
 * @param cache
 * @param symbol
 * @param nids
 * @return
 */
const uint32_t *rspamd_symcache_get_forbidden_settings_ids(struct rspamd_symcache *cache,
														   const char *symbol,
														   unsigned int *nids);


/**
 * Processes settings_elt in cache and converts it to a set of
 * adjustments for forbidden/allowed settings_ids for each symbol
 * @param cache
 * @param elt
 */
void rspamd_symcache_process_settings_elt(struct rspamd_symcache *cache,
										  struct rspamd_config_settings_elt *elt);

/**
 * Check if a symbol is allowed for execution/insertion, this does not involve
 * condition scripts to be checked (so it is intended to be fast).
 * @param task
 * @param item
 * @param exec_only
 * @return
 */
gboolean rspamd_symcache_is_item_allowed(struct rspamd_task *task,
										 struct rspamd_symcache_item *item,
										 gboolean exec_only);

/**
 * Returns symcache item flags
 * @param item
 * @return
 */
int rspamd_symcache_dyn_item_flags(struct rspamd_task *task,
								   struct rspamd_symcache_dynamic_item *dyn_item);
int rspamd_symcache_item_flags(struct rspamd_symcache_item *item);

/**
 * Returns cache item name
 * @param item
 * @return
 */
const char *rspamd_symcache_dyn_item_name(struct rspamd_task *task,
										  struct rspamd_symcache_dynamic_item *dyn_item);
const char *rspamd_symcache_item_name(struct rspamd_symcache_item *item);

/**
 * Returns the current item stat
 * @param item
 * @return
 */
const struct rspamd_symcache_item_stat *
rspamd_symcache_item_stat(struct rspamd_symcache_item *item);

/**
 * Enable profiling for task (e.g. when a slow rule has been found)
 * @param task
 */
void rspamd_symcache_enable_profile(struct rspamd_task *task);

/**
 * Selects symbols whose precise execution times are recorded on every scan.
 * The name of a virtual symbol selects its parent (the executable item); names
 * of composites, classifiers and unknown symbols select nothing. A check that
 * has parts (see `rspamd_symcache_set_execution_parent`) is selected with all
 * its parts, also by the name of one of them. May be called
 * before or after the cache is initialised: names are resolved when the cache
 * is initialised, and again whenever new symbols are registered.
 * @param cache
 * @param name symbol name
 */
void rspamd_symcache_add_profiled_symbol(struct rspamd_symcache *cache, const char *name);

/**
 * Selects all symbols of a group (see `rspamd_symcache_add_profiled_symbol`)
 * @param cache
 * @param name group name
 */
void rspamd_symcache_add_profiled_group(struct rspamd_symcache *cache, const char *name);

enum rspamd_symcache_profile_flags {
	/** The item is asynchronous: it still had events pending when its call returned */
	RSPAMD_SYMCACHE_PROFILE_ASYNC = 1u << 0u,
	/** The item has started but has not finished (it hangs); the time is the time so far */
	RSPAMD_SYMCACHE_PROFILE_UNFINISHED = 1u << 1u,
	/** The item was finished by the forced cleanup of the session (e.g. a task timeout) */
	RSPAMD_SYMCACHE_PROFILE_ABORTED = 1u << 2u,
	/**
	 * The item, or a part of it, was not called in this scan: it was replayed
	 * from the record of the DATA scan of the message. The time includes its run
	 * in that scan if the scan has timed it
	 */
	RSPAMD_SYMCACHE_PROFILE_REPLAYED = 1u << 3u,
};

struct rspamd_symcache_profile_entry {
	const char *symbol;  /**< executed item name, owned by the cache */
	double time_ms;      /**< total time of the item */
	double sync_time_ms; /**< synchronous part of the item call */
	unsigned int flags;  /**< enum rspamd_symcache_profile_flags */
};

typedef void (*rspamd_symcache_profile_cb)(struct rspamd_task *task,
										   const struct rspamd_symcache_profile_entry *entry,
										   gpointer ud);

/**
 * Passes the precise timings of the task items to a callback, in the order of
 * the execution plan.
 *
 * Items are timed on every scan when they are selected with
 * `rspamd_symcache_add_profiled_symbol/group`, and all items are timed on a task
 * with RSPAMD_TASK_FLAG_PROFILE. With `all == FALSE` only the selected items are
 * reported, with `all == TRUE` every timed item is reported.
 *
 * The numbers are raw wall time measured with the monotonic clock:
 * - a synchronous item: the run time of its callback;
 * - an asynchronous item: the wall time from the start of the call to the release
 *   of its last async event, including network waits and the time other rules kept
 *   the event loop busy; `sync_time_ms` is the synchronous part of its own call;
 * - virtual symbols are accounted to their parent item;
 * - the parts of a check are accounted to the check and never reported under
 *   their own names: its entry has the time when the check or at least one of
 *   its parts was at work (parts that run together are not counted twice, a
 *   pause between them is not counted), the sum of the synchronous parts of
 *   their calls and the flags of all of them. A part that has not started
 *   yet is not there, and the entry is skipped while one is in flight;
 * - an item, or a part of a check, that is replayed from a DATA record is not
 *   called. A DATA scan that times it puts its run into the record, and the
 *   entry of the scan that replays it has that run: the time and the
 *   synchronous time are added, and RSPAMD_SYMCACHE_PROFILE_REPLAYED is set.
 *   A record of a scan that did not time it, or that had no room left for
 *   the run, brings no time: a replayed item has no entry then, and a check
 *   with a replayed part has the flag alone;
 * - conditions and dependencies are not included.
 *
 * An item that has started but not finished is reported with
 * RSPAMD_SYMCACHE_PROFILE_UNFINISHED and the time so far, but only if it belongs
 * to a stage earlier than the current one of the task (it hangs, e.g. after a task
 * timeout); unfinished items of the current stage (including the caller itself)
 * are skipped. A DATA checkpoint counts as one current stage for all its items.
 * @param task
 * @param all report every timed item and not only the selected ones
 * @param cb callback, the entry is valid during the call only
 * @param ud
 * @return the number of entries passed to the callback; 0 when the task has no
 * symcache runtime or no timings
 */
unsigned int rspamd_symcache_profile_foreach(struct rspamd_task *task, gboolean all,
											 rspamd_symcache_profile_cb cb, gpointer ud);

/**
 * Tells whether the task records precise timings at all: there is a symcache
 * runtime with a timings array (the task has the profile flag or the cache has
 * selected items). Allows to tell "no timings" from "nothing was reported".
 * @param task
 * @return TRUE if `rspamd_symcache_profile_foreach` has anything to look at
 */
gboolean rspamd_symcache_has_profile(struct rspamd_task *task);

/**
 * Builds a human-readable description of symbols that have been started but
 * have not yet finished (i.e. are blocked on async events). Intended for use
 * from timeout handlers so operators can see which rules stalled the task.
 * Returns NULL if there are no inflight symbols. Caller owns the returned
 * GString and MUST free it with g_string_free(..., TRUE).
 * @param task
 * @return
 */
GString *rspamd_symcache_describe_inflight_symbols(struct rspamd_task *task);

/**
 * True if any symcache item of the task was not run because of a passthrough
 * result or the score limit. False if there is no runtime.
 */
bool rspamd_symcache_skipped_by_result(struct rspamd_task *task);

struct rspamd_symcache_timeout_item {
	double timeout;
	const struct rspamd_symcache_item *item;
};

struct rspamd_symcache_timeout_result {
	double max_timeout;
	struct rspamd_symcache_timeout_item *items;
	size_t nitems;
};
/**
 * Gets maximum timeout announced by symbols cache
 * @param cache
 * @return new symcache timeout_result structure, that should be freed by call
 * `rspamd_symcache_timeout_result_free`
 */
struct rspamd_symcache_timeout_result *rspamd_symcache_get_max_timeout(struct rspamd_symcache *cache);

/**
 * Frees results obtained from the previous function
 * @param res
 */
void rspamd_symcache_timeout_result_free(struct rspamd_symcache_timeout_result *res);

/**
 * Destroy internal state of the symcache runtime
 * @param task
 */
void rspamd_symcache_runtime_destroy(struct rspamd_task *task);

/**
 * Promote symbols cache resort (typically after dynamic symbol registration)
 * @param cache
 */
void rspamd_symcache_promote_resort(struct rspamd_symcache *cache);

/**
 * Marks a symbol with SYMBOL_TYPE_FINE flag so it won't be skipped on early stop
 * (when reject threshold is reached). Also propagates flag to parent/children.
 * @param cache
 * @param symbol symbol name
 * @return TRUE if symbol was found and marked
 */
gboolean rspamd_symcache_set_symbol_fine(struct rspamd_symcache *cache,
										 const char *symbol);

#ifdef __cplusplus
}
#endif

#endif
