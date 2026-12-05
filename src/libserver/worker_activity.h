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

#define RSPAMD_WORKER_ACTIVITY_TAG_LEN 16  /* NOT NUL terminated in the slot */
#define RSPAMD_WORKER_ACTIVITY_NAME_LEN 28 /* NUL terminated: 27 chars */

#define RSPAMD_WORKER_ACTIVITY_FIELDS                                                                     \
	uint32_t seq;            /**< seqlock counter: odd while being written */                             \
	uint8_t phase;           /**< enum rspamd_worker_phase */                                             \
	uint8_t abort_requested; /**< set by main before SIGABRT; never touched by stamps */                  \
	uint8_t reserved[2];                                                                                  \
	uint64_t fingerprint;                       /**< fingerprint of the message of the task, 0 if none */ \
	int32_t symbol_id;                          /**< symcache item id, -1 if not a symbol */              \
	char tag[RSPAMD_WORKER_ACTIVITY_TAG_LEN];   /**< task log tag, truncated, NOT NUL terminated */       \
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
									   uint64_t fingerprint,
									   const char *tag,
									   const char *name);
void rspamd_worker_activity_leave_slow(struct rspamd_worker_activity_scope *scope);

/**
 * Stamps a new activity, saving the previous one into scope.
 * fingerprint is the message fingerprint of the task (0 if none).
 * tag and name may be NULL; they are copied and truncated.
 */
static inline void
rspamd_worker_activity_enter(struct rspamd_worker_activity_scope *scope,
							 enum rspamd_worker_phase phase,
							 int32_t symbol_id,
							 uint64_t fingerprint,
							 const char *tag,
							 const char *name)
{
	if (rspamd_worker_activity_slot != NULL) {
		rspamd_worker_activity_enter_slow(scope, phase, symbol_id, fingerprint, tag, name);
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
 * writer is mid-update, then accepts what it has. The name of the output is
 * always NUL terminated; the tag is not (it has at most 16 chars). Returns true
 * if a consistent snapshot was read.
 */
bool rspamd_worker_activity_read(const struct rspamd_worker_activity *slot,
								 struct rspamd_worker_activity_copy *out);

/**
 * Reads and describes a slot of another process into buf; appends
 * " (inconsistent snapshot)" if no consistent snapshot could be read.
 * snapshot (may be NULL) receives the copy. Returns true if it was consistent.
 */
bool rspamd_worker_activity_read_describe(const struct rspamd_worker_activity *slot,
										  char *buf, size_t buflen,
										  struct rspamd_worker_activity_copy *snapshot);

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

/* ---- Message fingerprint ---- */

/**
 * Fingerprint of a raw message with an explicit seed. For MIME input it is a
 * hash of the identity headers `Message-ID`, `Date` and `From` (first
 * occurrence of each, case insensitive name at line start, folded continuation
 * lines included, bytes as on the wire) and the bytes after the first
 * header/body separator ("\r\n\r\n", "\n\n" or "\n\r\n"), so added or changed
 * trace headers (Received...) do not matter. A plain bounded line scan, no
 * parser is involved. The whole input is hashed instead if is_mime is false,
 * there is no separator, the prefix is not a header block (the first line is
 * not `name:`), or none of the three headers is present. Never returns 0.
 */
uint64_t rspamd_message_fingerprint_seeded(const char *msg, size_t len, uint64_t seed, bool is_mime);

/**
 * Same with the process seed: the random seed generated by main for the shared
 * blacklist state, or a fixed one in processes that have no such state
 */
uint64_t rspamd_message_fingerprint(const char *msg, size_t len, bool is_mime);

/* ---- Hang blacklist: shared state, main writes, workers read ---- */

#define RSPAMD_HANG_BLACKLIST_SIZE 64

struct rspamd_hang_blacklist_entry {
	uint64_t fingerprint;
	uint64_t expiry; /**< unix seconds, 0 for an empty entry */
};

struct rspamd_hang_blacklist {
	uint64_t seed;
	struct rspamd_hang_blacklist_entry entries[RSPAMD_HANG_BLACKLIST_SIZE];
};

/** Shared state of this process, NULL if none (rspamadm, tests) */
extern struct rspamd_hang_blacklist *rspamd_hang_blacklist_shared;

/**
 * Main: allocates the shared state (anonymous shared mapping) with a random
 * seed from ottery. Must be done before any worker is forked.
 */
struct rspamd_hang_blacklist *rspamd_hang_blacklist_alloc(void);
void rspamd_hang_blacklist_free(struct rspamd_hang_blacklist *bl);

/**
 * Main only. Adds a fingerprint until expiry (unix seconds). An existing entry
 * of the fingerprint is refreshed; when the table is full an expired entry is
 * replaced first, otherwise the one that expires soonest.
 */
void rspamd_hang_blacklist_add(struct rspamd_hang_blacklist *bl, uint64_t fingerprint,
							   uint64_t expiry, uint64_t now);

/** Lock free scan, no syscalls. NULL bl or zero fingerprint: false */
bool rspamd_hang_blacklist_contains(const struct rspamd_hang_blacklist *bl,
									uint64_t fingerprint, uint64_t now);

/** Check against the process shared state */
bool rspamd_hang_blacklist_is_blacklisted(uint64_t fingerprint, uint64_t now);

/* ---- Strike accounting (private to main) ---- */

#define RSPAMD_HANG_STRIKES_MAX 256

struct rspamd_hang_strike {
	uint64_t fingerprint;
	double first; /**< time of the first strike of the current series */
	double last;
	unsigned int strikes;
};

struct rspamd_hang_strikes {
	struct rspamd_hang_strike entries[RSPAMD_HANG_STRIKES_MAX];
	unsigned int n;
};

/**
 * Records a strike. The window is measured from the first strike of the
 * current series: if the series is older than window the count restarts at 1. Returns true when the count reached max_strikes (the entry is
 * then forgotten); *strikes receives the count. max_strikes <= 0 disables it
 * (nothing is recorded, false). When the table is full, entries older than the
 * window are dropped, then the oldest one.
 */
bool rspamd_hang_strikes_record(struct rspamd_hang_strikes *s, uint64_t fingerprint,
								double now, int max_strikes, double window,
								unsigned int *strikes);

/** Forgets all strikes, returns how many entries were dropped */
unsigned int rspamd_hang_strikes_flush(struct rspamd_hang_strikes *s);

/** Main only: empties the blacklist table, returns how many live entries were dropped */
unsigned int rspamd_hang_blacklist_flush(struct rspamd_hang_blacklist *bl);

/** What main knows about another worker that lost its heartbeats */
struct rspamd_hang_peer {
	uint8_t phase;
	uint64_t fingerprint;
	bool consistent;
};

/**
 * Decides if a stall that is about to be blamed on `fingerprint` looks
 * environmental. It does if any other lost worker shows a consistent snapshot
 * that is task bound with a different fingerprint (including 0: stuck before
 * or outside of a message, e.g. in connection level checks), or that is not
 * task bound at all (idle, map, periodic). Peers stuck on the same fingerprint
 * (the retry pattern) and inconsistent snapshots do not count.
 */
bool rspamd_hang_stall_is_environmental(uint64_t fingerprint,
										const struct rspamd_hang_peer *peers, size_t npeers);

/** True for phases that work on a message of a task */
bool rspamd_worker_phase_is_task_bound(unsigned int phase);

#ifdef __cplusplus
}

/* RAII guard */
class worker_activity_guard {
public:
	worker_activity_guard(enum rspamd_worker_phase phase, int32_t symbol_id,
						  uint64_t fingerprint, const char *tag, const char *name)
	{
		rspamd_worker_activity_scope_init(&scope);
		rspamd_worker_activity_enter(&scope, phase, symbol_id, fingerprint, tag, name);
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
