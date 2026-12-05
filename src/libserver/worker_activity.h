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

/*
 * Worker "current activity" slot.
 *
 * Every worker owns one 64-byte slot in anonymous shared memory (allocated by
 * the main process before fork). The worker stamps what it is executing right
 * now; the main process reads the slot (seqlock) when the worker stops sending
 * heartbeats, and the crash handler prints it. The slot holds no pointers as it
 * is read from another process. Only one writer exists (the worker itself,
 * never from signal handlers).
 *
 * In processes with no slot (main, rspamadm, tests) the global pointer is NULL
 * and every stamp is a cheap no-op.
 */

#ifndef RSPAMD_WORKER_ACTIVITY_H
#define RSPAMD_WORKER_ACTIVITY_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

enum rspamd_worker_phase {
	RSPAMD_WORKER_PHASE_IDLE = 0,     /**< idle or unknown */
	RSPAMD_WORKER_PHASE_TASK_PARSE,   /**< parsing a message */
	RSPAMD_WORKER_PHASE_TASK_STAGE,   /**< task processing stage (not in a symbol) */
	RSPAMD_WORKER_PHASE_SYMBOL,       /**< synchronous part of a symbol */
	RSPAMD_WORKER_PHASE_SYMBOL_ASYNC, /**< async callback of a symbol */
	RSPAMD_WORKER_PHASE_MAP,          /**< map data processing */
	RSPAMD_WORKER_PHASE_PERIODIC,     /**< periodic Lua callback */
	RSPAMD_WORKER_PHASE_MAX
};

#define RSPAMD_WORKER_ACTIVITY_TAG_LEN 20
#define RSPAMD_WORKER_ACTIVITY_NAME_LEN 32

#define RSPAMD_WORKER_ACTIVITY_FIELDS                                                        \
	uint32_t seq;            /**< seqlock counter: odd while being written */                \
	uint8_t phase;           /**< enum rspamd_worker_phase */                                \
	uint8_t abort_requested; /**< set by main before SIGABRT; never touched by stamps */     \
	uint8_t reserved[2];                                                                     \
	int32_t symbol_id;                          /**< symcache item id, -1 if not a symbol */ \
	char tag[RSPAMD_WORKER_ACTIVITY_TAG_LEN];   /**< task log tag (NUL terminated) */        \
	char name[RSPAMD_WORKER_ACTIVITY_NAME_LEN]; /**< symbol/map name (truncated, NUL terminated) */

/** The shared slot: cache line aligned */
struct rspamd_worker_activity {
	RSPAMD_WORKER_ACTIVITY_FIELDS
} __attribute__((aligned(64)));

/** Plain copy of a slot (snapshots, saved content): no special alignment */
struct rspamd_worker_activity_copy {
	RSPAMD_WORKER_ACTIVITY_FIELDS
};

#ifdef __cplusplus
static_assert(sizeof(struct rspamd_worker_activity) == 64, "activity slot must be 64 bytes");
static_assert(alignof(struct rspamd_worker_activity) == 64, "activity slot must be 64-byte aligned");
#else
_Static_assert(sizeof(struct rspamd_worker_activity) == 64, "activity slot must be 64 bytes");
_Static_assert(_Alignof(struct rspamd_worker_activity) == 64, "activity slot must be 64-byte aligned");
#endif

#ifdef __cplusplus
static_assert(sizeof(struct rspamd_worker_activity_copy) == 64, "activity copy must be 64 bytes");
#else
_Static_assert(sizeof(struct rspamd_worker_activity_copy) == 64, "activity copy must be 64 bytes");
#endif

/**
 * Saved previous content, restored by leave. active is zero when there was no
 * slot (or the scope was never entered), so leave is a no-op.
 */
struct rspamd_worker_activity_scope {
	int active;
	struct rspamd_worker_activity_copy prev; /* valid only when active */
};

/** Must be called before the first enter/leave: sets just the flag, nothing else is touched */
static inline void
rspamd_worker_activity_scope_init(struct rspamd_worker_activity_scope *scope)
{
	scope->active = 0;
}

/** Slot of the current process, NULL if none */
extern struct rspamd_worker_activity *rspamd_worker_activity_slot;

/**
 * Allocates a slot in anonymous shared memory (main, before fork): zeroed, but
 * with symbol_id = -1. The first call also registers a pthread_atfork child
 * handler that resets the process-global slot pointer to NULL, so processes
 * forked by a worker (spawn_process, probes...) never write its slot;
 * rspamd_fork_worker sets the pointer in the new worker after the fork.
 */
struct rspamd_worker_activity *rspamd_worker_activity_alloc(void);

/**
 * Main side: marks that main is about to send SIGABRT to the owner of the slot
 * (single byte store outside the seqlock; stamps and the reader never touch it).
 */
void rspamd_worker_activity_request_abort(struct rspamd_worker_activity *slot);

/**
 * True if main requested the abort. NULL slot: false.
 */
bool rspamd_worker_activity_abort_requested(const struct rspamd_worker_activity *slot);

/**
 * Releases a slot allocated by rspamd_worker_activity_alloc (main, after reaping)
 */
void rspamd_worker_activity_free(struct rspamd_worker_activity *slot);

/* Out of line parts: only run when a slot exists */
void rspamd_worker_activity_enter_slow(struct rspamd_worker_activity_scope *scope,
									   enum rspamd_worker_phase phase,
									   int32_t symbol_id,
									   const char *tag,
									   const char *name);
void rspamd_worker_activity_leave_slow(struct rspamd_worker_activity_scope *scope);

/**
 * Stamps a new activity, saving the previous one into scope.
 * tag and name may be NULL; they are copied and truncated.
 */
static inline void
rspamd_worker_activity_enter(struct rspamd_worker_activity_scope *scope,
							 enum rspamd_worker_phase phase,
							 int32_t symbol_id,
							 const char *tag,
							 const char *name)
{
	if (rspamd_worker_activity_slot != NULL) {
		rspamd_worker_activity_enter_slow(scope, phase, symbol_id, tag, name);
	}
}

/**
 * Restores the activity saved by enter; no-op if enter did not stamp
 */
static inline void
rspamd_worker_activity_leave(struct rspamd_worker_activity_scope *scope)
{
	if (scope->active) {
		rspamd_worker_activity_leave_slow(scope);
	}
}

/**
 * Reads a slot of another process. Retries a bounded number of times if the
 * writer is mid-update, then accepts what it has. tag and name of the output
 * are always NUL terminated. Returns true if a consistent snapshot was read.
 */
bool rspamd_worker_activity_read(const struct rspamd_worker_activity *slot,
								 struct rspamd_worker_activity_copy *out);

/**
 * Reads and describes a slot of another process into buf; appends
 * " (inconsistent snapshot)" if no consistent snapshot could be read.
 */
void rspamd_worker_activity_read_describe(const struct rspamd_worker_activity *slot,
										  char *buf, size_t buflen);

/**
 * Human readable name of a phase
 */
const char *rspamd_worker_phase_to_string(unsigned int phase);

/**
 * Describes a snapshot as "symbol FOO (id 12), task <tag>" into buf. Content is
 * untrusted: non printable bytes are replaced. Always NUL terminates buf.
 */
void rspamd_worker_activity_describe(const struct rspamd_worker_activity_copy *act,
									 char *buf, size_t buflen);

#ifdef __cplusplus
}

/* RAII guard */
class worker_activity_guard {
public:
	worker_activity_guard(enum rspamd_worker_phase phase, int32_t symbol_id,
						  const char *tag, const char *name)
	{
		rspamd_worker_activity_scope_init(&scope);
		rspamd_worker_activity_enter(&scope, phase, symbol_id, tag, name);
	}
	~worker_activity_guard()
	{
		rspamd_worker_activity_leave(&scope);
	}
	worker_activity_guard(const worker_activity_guard &) = delete;
	worker_activity_guard &operator=(const worker_activity_guard &) = delete;

private:
	struct rspamd_worker_activity_scope scope;
};
#endif

#endif
