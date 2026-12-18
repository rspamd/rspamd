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
	RSPAMD_WORKER_PHASE_TASK_PART,    /**< step of message parsing/processing: name is the step, symbol_id the part number or -1 */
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
 * Worker side: forgets the request (main sends it once), so that a genuine
 * abort() later is not taken for the one of main
 */
void rspamd_worker_activity_clear_abort(struct rspamd_worker_activity *slot);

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
 * Stamps a step of message parsing/processing of a task (C callers). part_no is
 * the index of the MIME part in the parts array, -1 if the step is not per part;
 * step_name must be a short string (literal). The task tag and the message
 * fingerprint are taken from the task. Pair it with rspamd_worker_activity_leave
 * on every exit path of the stamped region. Without a slot this is one store
 * and one load of the global pointer.
 */
#define RSPAMD_TASK_STEP_ENTER(scope, task, part_no, step_name)                                   \
	do {                                                                                          \
		rspamd_worker_activity_scope_init(scope);                                                 \
		rspamd_worker_activity_enter((scope), RSPAMD_WORKER_PHASE_TASK_PART, (int32_t) (part_no), \
									 (task)->msg_fingerprint, (task)->task_pool->tag.uid,         \
									 (step_name));                                                \
	} while (0)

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

/**
 * Short place of a snapshot for the hang blacklist and events: the phase and
 * the name only ("message step lua_content", "symbol SPIN_SYM"), no task tag,
 * no fingerprint, no ids. Content is untrusted: non printable bytes, double
 * quotes and backslashes are replaced by '?', so the text can be put into a
 * quoted log field as is. Truncated to buflen - 1, always NUL terminates buf.
 */
void rspamd_worker_activity_where(const struct rspamd_worker_activity_copy *act,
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

/** Symbol inserted into the result of a message soft rejected by the hang blacklist */
#define RSPAMD_HANG_BLACKLISTED_SYMBOL "HANG_BLACKLISTED"

/** Size of the buffer for rspamd_message_fingerprint_hex */
#define RSPAMD_MESSAGE_FINGERPRINT_HEX_LEN 17

/**
 * Formats a fingerprint as 16 lower case hex digits (zero padded, unlike
 * `%xL`) and a trailing NUL. out must hold RSPAMD_MESSAGE_FINGERPRINT_HEX_LEN bytes.
 */
void rspamd_message_fingerprint_hex(uint64_t fingerprint, char *out);

/**
 * Parses exactly 16 hex digits (either case) into a fingerprint. False on any
 * other input and for zero (0 is never a valid fingerprint).
 */
bool rspamd_message_fingerprint_parse(const char *str, size_t len, uint64_t *fingerprint);

/* ---- Hang blacklist and strikes: shared state ---- */

/*
 * One anonymous shared mapping created by main before fork. Main is the only
 * process that adds or modifies entries. Workers read lock free and may
 * remove entries (a scan of a message completed), and claim probes, using
 * compare-and-swap on single fields only:
 *
 *  - fingerprint  fp -> 0   removes an entry or a strike record; 0 is never a
 *                           valid fingerprint, so a removed entry never matches
 *                           and main treats it as a free slot whatever the rest
 *                           of its fields contain
 *  - next_probe   old -> new  claims a probe
 *
 * Races of worker side removal against main (the writer order is below):
 *
 *  - main installs into a slot only when its fingerprint is 0 (after its own
 *    CAS fp -> 0 if it evicts); a worker CAS compares the fingerprint it saw,
 *    so it cannot hit a slot main has already reused for another message. If
 *    both race to free the same slot exactly one CAS wins.
 *  - main writes the other fields of a slot first and publishes the
 *    fingerprint last (release store); readers load the fingerprint with
 *    acquire, so a reader that sees a newly installed fingerprint sees its
 *    complete fields. A refresh of a live entry changes `expiry` and, under
 *    the record's `seq`, the place and time of the last hang. An
 *    expired entry of the same fingerprint is reinstalled in place with the
 *    fingerprint unchanged: there main stores expiry = 0, the other fields,
 *    then expiry (release), and readers load expiry with acquire before they
 *    look at the fields.
 *  - a worker removal followed by main re-adding the SAME fingerprint into
 *    the same slot between the worker's load and its CAS removes the fresh
 *    entry (ABA). It is benign: the scan of that message completed, the
 *    message starts from zero strikes again.
 *  - a worker removes a record while main is updating it in place (a strike
 *    increment, a refresh of the expiry): main's update lands in a free slot
 *    that nothing reads and the strike or refresh is lost. Benign as well.
 *  - the live counters (hints) have ONE writer, main: it raises them before
 *    it publishes a fingerprint, lowers them when its own CAS frees a slot,
 *    and rspamd_hang_state_sweep/flush recompute them from the tables.
 *    Workers never modify them, so a worker that dies mid removal cannot
 *    corrupt them. A removal by a worker leaves the hint too high until the
 *    next sweep (a harmless slow path); it is never too low while an entry is
 *    visible.
 */

#define RSPAMD_HANG_BLACKLIST_SIZE 64
#define RSPAMD_HANG_STRIKES_MAX 256

/** next_probe value of an entry that is never probed */
#define RSPAMD_HANG_NO_PROBE UINT64_MAX

/** Size of the place description kept in an entry or a strike record: NUL padded, at most 47 chars plus NUL */
#define RSPAMD_HANG_WHERE_LEN 48

/*
 * `where` and `last_hang` (and, for strikes, first/last/strikes) are guarded
 * by the per record sequence counter `seq`: main (the only writer) makes it
 * odd, writes, makes it even again. A reader copies the fields and accepts the
 * copy only if the counter was even and unchanged and the fingerprint was the
 * same before and after (rspamd_hang_blacklist_snapshot, rspamd_hang_strikes_snapshot), so it never gets
 * a text torn by an in place refresh nor one of another message. The text is
 * written before the fingerprint of a new record is published as well.
 */
struct rspamd_hang_blacklist_entry {
	uint64_t fingerprint;              /**< 0 for a free slot */
	uint64_t expiry;                   /**< unix seconds, 0 while the slot is being filled */
	uint64_t next_probe;               /**< unix seconds, RSPAMD_HANG_NO_PROBE if never */
	uint64_t last_hang;                /**< unix seconds of the last hang (guarded by seq) */
	uint32_t probes;                   /**< probes claimed so far */
	uint32_t seq;                      /**< sequence counter of where/last_hang, main writes */
	char where[RSPAMD_HANG_WHERE_LEN]; /**< place of the last hang, NUL padded (guarded by seq) */
};

/** Strike record, main writes everything except a worker clearing fingerprint */
struct rspamd_hang_strike {
	uint64_t fingerprint;              /**< 0 for a free slot */
	double first;                      /**< time of the first strike of the current series (guarded by seq) */
	double last;                       /**< (guarded by seq) */
	unsigned int strikes;              /**< (guarded by seq) */
	uint32_t seq;                      /**< sequence counter of the fields above and where, main writes */
	char where[RSPAMD_HANG_WHERE_LEN]; /**< place of the last strike, NUL padded (guarded by seq) */
};

struct rspamd_hang_blacklist {
	uint64_t seed;
	uint32_t live_entries; /**< upper bound of non empty blacklist slots, main writes (see above) */
	uint32_t live_strikes; /**< upper bound of non empty strike slots, main writes (see above) */
	struct rspamd_hang_blacklist_entry entries[RSPAMD_HANG_BLACKLIST_SIZE];
	struct rspamd_hang_strike strikes[RSPAMD_HANG_STRIKES_MAX];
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
 * Main only. Adds a fingerprint until expiry (unix seconds) with the first
 * probe due at next_probe (RSPAMD_HANG_NO_PROBE for none). A live entry of the
 * fingerprint is only refreshed: its expiry changes, next_probe and the probe
 * counter are kept (use rspamd_hang_blacklist_refresh if the caller needs to
 * know). Otherwise the slot of an expired entry of the same fingerprint, a
 * free slot, an expired entry, or the one that expires soonest is used.
 */
void rspamd_hang_blacklist_add(struct rspamd_hang_blacklist *bl, uint64_t fingerprint,
							   uint64_t expiry, uint64_t now, uint64_t next_probe);

/**
 * Same, and records where the message hung (NULL: empty text, truncated to
 * RSPAMD_HANG_WHERE_LEN - 1) with now as the time of the last hang. For an
 * existing entry the text and the time are updated as well (a refresh is a
 * new hang).
 */
void rspamd_hang_blacklist_add_where(struct rspamd_hang_blacklist *bl, uint64_t fingerprint,
									 uint64_t expiry, uint64_t now, uint64_t next_probe,
									 const char *where);

/**
 * Main only. If the fingerprint is live in the blacklist, sets its expiry,
 * keeps next_probe and the probe counter, stores them in *next_probe /
 * *probes (either may be NULL) and returns true; otherwise false.
 */
bool rspamd_hang_blacklist_refresh(struct rspamd_hang_blacklist *bl, uint64_t fingerprint,
								   uint64_t expiry, uint64_t now,
								   uint64_t *next_probe, unsigned int *probes);

/** Same, and the text and the time of the last hang of the entry are updated (where NULL: empty text) */
bool rspamd_hang_blacklist_refresh_where(struct rspamd_hang_blacklist *bl, uint64_t fingerprint,
										 uint64_t expiry, uint64_t now,
										 uint64_t *next_probe, unsigned int *probes,
										 const char *where);

/**
 * Whole seconds of the probe interval option for the shared code of main and
 * workers: 0 (probing disabled) for 0, a negative value or NaN; any positive
 * value below one second is rounded up to 1; a huge value is capped.
 */
uint64_t rspamd_hang_probe_interval(double seconds);

/** Lock free scan, no syscalls. NULL bl or zero fingerprint: false */
bool rspamd_hang_blacklist_contains(const struct rspamd_hang_blacklist *bl,
									uint64_t fingerprint, uint64_t now);

/** Check against the process shared state */
bool rspamd_hang_blacklist_is_blacklisted(uint64_t fingerprint, uint64_t now);

enum rspamd_hang_check {
	RSPAMD_HANG_CHECK_CLEAN = 0, /**< not blacklisted */
	RSPAMD_HANG_CHECK_BLOCKED,   /**< blacklisted: soft reject */
	RSPAMD_HANG_CHECK_PROBE      /**< blacklisted, but this scan won the probe */
};

/**
 * Worker side check: one atomic load when the blacklist is empty. For a
 * blacklisted fingerprint with probing enabled (probe_interval > 0, seconds)
 * and now >= next_probe, one caller wins a CAS of next_probe from the value it
 * observed to now + (probe_interval << (probes + 1)): the wait doubles after
 * every claimed probe. Only the winner gets RSPAMD_HANG_CHECK_PROBE and
 * *probes receives its (1 based) number; everybody else is BLOCKED. A probe is
 * allowed whenever the entry is live and now >= next_probe; the new next_probe
 * may be at or after the expiry (then it is simply the last probe: if it hangs,
 * main refreshes the expiry). The claim moves next_probe itself, so there is nothing to undo if the
 * winner dies.
 */
enum rspamd_hang_check rspamd_hang_blacklist_check(struct rspamd_hang_blacklist *bl,
												   uint64_t fingerprint, uint64_t now,
												   uint64_t probe_interval,
												   unsigned int *probes);

/**
 * Worker side: removes the blacklist entry and the strike record of a
 * fingerprint (the scan of the message completed). One atomic load per table
 * when they are empty. *bl_removed / *strikes_removed (either may be NULL)
 * receive what was actually removed by this call. Returns true if anything was.
 */
bool rspamd_hang_state_clear(struct rspamd_hang_blacklist *bl, uint64_t fingerprint,
							 unsigned int *bl_removed, unsigned int *strikes_removed);

/**
 * Worker side (the controller): removes everything, CAS on each fingerprint
 * like rspamd_hang_state_clear, no hints and no other field is written.
 * Returns how many records were removed.
 */
unsigned int rspamd_hang_state_clear_all(struct rspamd_hang_blacklist *bl,
										 unsigned int *bl_removed, unsigned int *strikes_removed);

/** Consistent copy of a live blacklist entry, for any reader process */
struct rspamd_hang_entry_info {
	uint64_t fingerprint;
	uint64_t expiry;
	uint64_t next_probe; /**< RSPAMD_HANG_NO_PROBE if never */
	uint64_t last_hang;
	uint32_t probes;
	char where[RSPAMD_HANG_WHERE_LEN + 1]; /**< always NUL terminated */
};

/** Consistent copy of a strike record */
struct rspamd_hang_strike_info {
	uint64_t fingerprint;
	double first;
	double last;
	unsigned int strikes;
	char where[RSPAMD_HANG_WHERE_LEN + 1]; /**< always NUL terminated */
};

/**
 * Lock free, no syscalls: copies live (not expired at now, fully installed)
 * entries into out (at most max_out), each one consistent (see the comment at
 * the entry layout; an entry that cannot be read consistently after a few
 * retries is left out). Removed slots are not listed. Returns the number of
 * entries written. NULL bl: 0.
 */
size_t rspamd_hang_blacklist_snapshot(const struct rspamd_hang_blacklist *bl, uint64_t now,
									  struct rspamd_hang_entry_info *out, size_t max_out);

/** Same for strike records */
size_t rspamd_hang_strikes_snapshot(const struct rspamd_hang_blacklist *bl,
									struct rspamd_hang_strike_info *out, size_t max_out);

/**
 * Consistent copy of the live entry of one fingerprint; false if there is none.
 */
bool rspamd_hang_blacklist_get(const struct rspamd_hang_blacklist *bl, uint64_t fingerprint,
							   uint64_t now, struct rspamd_hang_entry_info *out);

/** True if either table may hold something: the cheap per task hint */
bool rspamd_hang_state_has_entries(const struct rspamd_hang_blacklist *bl);

/**
 * Records a strike (main only). The window is measured from the first strike
 * of the current series: if the series is older than window the count
 * restarts at 1. Returns true when the count reached max_strikes (the record
 * is then removed); *strikes receives the count. max_strikes <= 0 disables it
 * (nothing is recorded, false). When the table is full, records older than the
 * window are dropped, then the one with the oldest last strike. If a worker
 * removed the record concurrently the strike is lost (false).
 */
bool rspamd_hang_strikes_record(struct rspamd_hang_blacklist *bl, uint64_t fingerprint,
								double now, int max_strikes, double window,
								unsigned int *strikes);

/** Same, and the place of this strike is stored in the record (where NULL: empty text) */
bool rspamd_hang_strikes_record_where(struct rspamd_hang_blacklist *bl, uint64_t fingerprint,
									  double now, int max_strikes, double window,
									  unsigned int *strikes, const char *where);

/** Main only: removes all strike records, returns how many were dropped */
unsigned int rspamd_hang_strikes_flush(struct rspamd_hang_blacklist *bl);

/** Main only: empties the blacklist table, returns how many entries were dropped */
unsigned int rspamd_hang_blacklist_flush(struct rspamd_hang_blacklist *bl);

/**
 * Main only: drops blacklist entries that expired and strike records whose
 * window elapsed, so that the empty table hint comes back to zero. Returns
 * how many records were dropped.
 */
unsigned int rspamd_hang_state_sweep(struct rspamd_hang_blacklist *bl, uint64_t now, double window);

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
