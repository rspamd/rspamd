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

#include "config.h"
#include "worker_activity.h"

#include <string.h>
#include <sys/mman.h>
#include <pthread.h>
#include "libcryptobox/cryptobox.h"
#include "contrib/libottery/ottery.h"

#ifndef MAP_ANON
#define MAP_ANON MAP_ANONYMOUS
#endif

#define ACTIVITY_READ_RETRIES 16

struct rspamd_worker_activity *rspamd_worker_activity_slot = NULL;

static pthread_once_t activity_atfork_once = PTHREAD_ONCE_INIT;

static void
activity_atfork_child(void)
{
	/*
	 * A child of a worker must not write the worker's slot (nor be blamed for
	 * it). rspamd_fork_worker sets the pointer for real workers after fork().
	 */
	rspamd_worker_activity_slot = NULL;
}

static void
activity_register_atfork(void)
{
	(void) pthread_atfork(NULL, NULL, activity_atfork_child);
}

struct rspamd_worker_activity *
rspamd_worker_activity_alloc(void)
{
	void *p = mmap(NULL, sizeof(struct rspamd_worker_activity),
				   PROT_READ | PROT_WRITE, MAP_ANON | MAP_SHARED, -1, 0);

	if (p == MAP_FAILED) {
		return NULL;
	}

	memset(p, 0, sizeof(struct rspamd_worker_activity));
	((struct rspamd_worker_activity *) p)->symbol_id = -1;
	pthread_once(&activity_atfork_once, activity_register_atfork);

	return (struct rspamd_worker_activity *) p;
}

void rspamd_worker_activity_request_abort(struct rspamd_worker_activity *slot)
{
	if (slot != NULL) {
		__atomic_store_n(&slot->abort_requested, 1, __ATOMIC_RELEASE);
	}
}

void rspamd_worker_activity_clear_abort(struct rspamd_worker_activity *slot)
{
	if (slot != NULL) {
		__atomic_store_n(&slot->abort_requested, 0, __ATOMIC_RELEASE);
	}
}

bool rspamd_worker_activity_abort_requested(const struct rspamd_worker_activity *slot)
{
	return slot != NULL && __atomic_load_n(&slot->abort_requested, __ATOMIC_ACQUIRE) != 0;
}

void rspamd_worker_activity_free(struct rspamd_worker_activity *slot)
{
	if (slot != NULL) {
		munmap(slot, sizeof(struct rspamd_worker_activity));
	}
}

/* Copies at most dstlen - (terminate ? 1 : 0) chars, zero pads the rest */
static void
activity_copy_str(char *dst, size_t dstlen, const char *src, bool terminate)
{
	size_t i = 0;
	size_t lim = terminate ? dstlen - 1 : dstlen;

	if (src != NULL) {
		for (; i < lim && src[i] != '\0'; i++) {
			dst[i] = src[i];
		}
	}

	memset(dst + i, 0, dstlen - i);
}

/* Single writer: begin/end bracket a write with an odd counter */
static inline void
activity_write_begin(struct rspamd_worker_activity *slot)
{
	uint32_t s = __atomic_load_n(&slot->seq, __ATOMIC_RELAXED);

	__atomic_store_n(&slot->seq, s + 1, __ATOMIC_RELAXED);
	__atomic_thread_fence(__ATOMIC_RELEASE);
}

static inline void
activity_write_end(struct rspamd_worker_activity *slot)
{
	uint32_t s = __atomic_load_n(&slot->seq, __ATOMIC_RELAXED);

	__atomic_store_n(&slot->seq, s + 1, __ATOMIC_RELEASE);
}

void rspamd_worker_activity_enter_slow(struct rspamd_worker_activity_scope *scope,
									   enum rspamd_worker_phase phase,
									   int32_t symbol_id,
									   uint64_t fingerprint,
									   const char *tag,
									   const char *name)
{
	struct rspamd_worker_activity *slot = rspamd_worker_activity_slot;

	memcpy(&scope->prev, slot, sizeof(scope->prev));
	scope->active = 1;

	activity_write_begin(slot);
	slot->phase = (uint8_t) phase;
	slot->symbol_id = symbol_id;
	slot->fingerprint = fingerprint;
	activity_copy_str(slot->tag, sizeof(slot->tag), tag, false);
	activity_copy_str(slot->name, sizeof(slot->name), name, true);
	activity_write_end(slot);
}

void rspamd_worker_activity_leave_slow(struct rspamd_worker_activity_scope *scope)
{
	struct rspamd_worker_activity *slot = rspamd_worker_activity_slot;

	scope->active = 0;

	if (slot == NULL) {
		return;
	}

	activity_write_begin(slot);
	slot->phase = scope->prev.phase;
	slot->symbol_id = scope->prev.symbol_id;
	slot->fingerprint = scope->prev.fingerprint;
	memcpy(slot->tag, scope->prev.tag, sizeof(slot->tag));
	memcpy(slot->name, scope->prev.name, sizeof(slot->name));
	activity_write_end(slot);
}

bool rspamd_worker_activity_read(const struct rspamd_worker_activity *slot,
								 struct rspamd_worker_activity_copy *out)
{
	bool consistent = false;

	memset(out, 0, sizeof(*out));

	if (slot == NULL) {
		return false;
	}

	for (int i = 0; i < ACTIVITY_READ_RETRIES; i++) {
		uint32_t s1 = __atomic_load_n(&slot->seq, __ATOMIC_ACQUIRE);

		out->phase = slot->phase;
		out->symbol_id = slot->symbol_id;
		out->fingerprint = slot->fingerprint;
		memcpy(out->tag, slot->tag, sizeof(out->tag));
		memcpy(out->name, slot->name, sizeof(out->name));
		__atomic_thread_fence(__ATOMIC_ACQUIRE);

		uint32_t s2 = __atomic_load_n(&slot->seq, __ATOMIC_RELAXED);

		out->seq = s2;

		if ((s1 & 1u) == 0 && s1 == s2) {
			consistent = true;
			break;
		}
	}

	/* tag is not terminated by design: describe bounds it */
	out->name[sizeof(out->name) - 1] = '\0';

	return consistent;
}

const char *
rspamd_worker_phase_to_string(unsigned int phase)
{
	switch (phase) {
	case RSPAMD_WORKER_PHASE_IDLE:
		return "idle/unknown";
	case RSPAMD_WORKER_PHASE_TASK_PARSE:
		return "task parse";
	case RSPAMD_WORKER_PHASE_TASK_STAGE:
		return "task stage";
	case RSPAMD_WORKER_PHASE_SYMBOL:
		return "symbol";
	case RSPAMD_WORKER_PHASE_SYMBOL_ASYNC:
		return "symbol async callback";
	case RSPAMD_WORKER_PHASE_MAP:
		return "map";
	case RSPAMD_WORKER_PHASE_PERIODIC:
		return "periodic callback";
	case RSPAMD_WORKER_PHASE_TASK_PART:
		return "message step";
	default:
		return "invalid";
	}
}

static size_t
activity_append(char *buf, size_t buflen, size_t pos, const char *s, size_t len,
				bool sanitize)
{
	for (size_t i = 0; i < len && pos + 1 < buflen; i++) {
		unsigned char c = (unsigned char) s[i];

		if (sanitize && (c < 0x20 || c > 0x7e)) {
			c = '?';
		}

		buf[pos++] = (char) c;
	}

	buf[pos] = '\0';

	return pos;
}

#define APPEND_LIT(lit) pos = activity_append(buf, buflen, pos, lit, sizeof(lit) - 1, false)

bool rspamd_worker_activity_read_describe(const struct rspamd_worker_activity *slot,
										  char *buf, size_t buflen,
										  struct rspamd_worker_activity_copy *snapshot)
{
	struct rspamd_worker_activity_copy act;
	bool ok = rspamd_worker_activity_read(slot, &act);
	size_t len;

	rspamd_worker_activity_describe(&act, buf, buflen);

	if (!ok) {
		static const char suffix[] = " (inconsistent snapshot)";

		len = strnlen(buf, buflen);
		(void) activity_append(buf, buflen, len, suffix, sizeof(suffix) - 1, false);
	}

	if (snapshot != NULL) {
		memcpy(snapshot, &act, sizeof(act));
	}

	return ok;
}

bool rspamd_worker_phase_is_task_bound(unsigned int phase)
{
	return phase == RSPAMD_WORKER_PHASE_TASK_PARSE ||
		   phase == RSPAMD_WORKER_PHASE_TASK_STAGE ||
		   phase == RSPAMD_WORKER_PHASE_SYMBOL ||
		   phase == RSPAMD_WORKER_PHASE_SYMBOL_ASYNC ||
		   phase == RSPAMD_WORKER_PHASE_TASK_PART;
}

void rspamd_worker_activity_describe(const struct rspamd_worker_activity_copy *act,
									 char *buf, size_t buflen)
{
	size_t pos = 0;
	const char *ph;
	char idbuf[16];
	size_t n;

	if (buflen == 0) {
		return;
	}

	buf[0] = '\0';
	ph = rspamd_worker_phase_to_string(act->phase);
	pos = activity_append(buf, buflen, pos, ph, strlen(ph), false);

	if (act->name[0] != '\0') {
		APPEND_LIT(" ");
		pos = activity_append(buf, buflen, pos, act->name,
							  strnlen(act->name, sizeof(act->name)), true);
	}

	if ((act->phase == RSPAMD_WORKER_PHASE_SYMBOL ||
		 act->phase == RSPAMD_WORKER_PHASE_SYMBOL_ASYNC ||
		 act->phase == RSPAMD_WORKER_PHASE_TASK_PART) &&
		act->symbol_id >= 0) {
		/* No printf here: this runs from the crash handler as well */
		unsigned int v = (unsigned int) act->symbol_id;
		char tmp[12];
		size_t tl = 0;

		do {
			tmp[tl++] = (char) ('0' + v % 10);
			v /= 10;
		} while (v > 0 && tl < sizeof(tmp));

		n = 0;
		while (tl > 0 && n < sizeof(idbuf) - 1) {
			idbuf[n++] = tmp[--tl];
		}
		idbuf[n] = '\0';
		if (act->phase == RSPAMD_WORKER_PHASE_TASK_PART) {
			APPEND_LIT(", part ");
			pos = activity_append(buf, buflen, pos, idbuf, n, false);
		}
		else {
			APPEND_LIT(" (id ");
			pos = activity_append(buf, buflen, pos, idbuf, n, false);
			APPEND_LIT(")");
		}
	}

	if (act->tag[0] != '\0') {
		APPEND_LIT(", task ");
		pos = activity_append(buf, buflen, pos, act->tag,
							  strnlen(act->tag, sizeof(act->tag)), true);
	}

	if (act->fingerprint != 0 && rspamd_worker_phase_is_task_bound(act->phase)) {
		char hex[RSPAMD_MESSAGE_FINGERPRINT_HEX_LEN];

		rspamd_message_fingerprint_hex(act->fingerprint, hex);
		APPEND_LIT(", message fingerprint ");
		pos = activity_append(buf, buflen, pos, hex, sizeof(hex) - 1, false);
	}
}

void rspamd_worker_activity_where(const struct rspamd_worker_activity_copy *act,
								  char *buf, size_t buflen)
{
	size_t pos = 0;
	const char *ph;

	if (buflen == 0) {
		return;
	}

	buf[0] = '\0';
	ph = rspamd_worker_phase_to_string(act->phase);
	pos = activity_append(buf, buflen, pos, ph, strlen(ph), false);

	if (act->name[0] != '\0') {
		size_t start;

		APPEND_LIT(" ");
		start = pos;
		pos = activity_append(buf, buflen, pos, act->name,
							  strnlen(act->name, sizeof(act->name)), true);

		/* The text goes into quoted log fields */
		for (size_t i = start; i < pos; i++) {
			if (buf[i] == '"' || buf[i] == '\\') {
				buf[i] = '?';
			}
		}
	}
}

void rspamd_message_fingerprint_hex(uint64_t fingerprint, char *out)
{
	static const char hexd[] = "0123456789abcdef";

	for (int i = 0; i < 16; i++) {
		out[i] = hexd[(fingerprint >> (60 - 4 * i)) & 0xf];
	}

	out[16] = '\0';
}

bool rspamd_message_fingerprint_parse(const char *str, size_t len, uint64_t *fingerprint)
{
	uint64_t v = 0;

	if (str == NULL || len != 16) {
		return false;
	}

	for (size_t i = 0; i < 16; i++) {
		char c = str[i];
		unsigned int d;

		if (c >= '0' && c <= '9') {
			d = (unsigned int) (c - '0');
		}
		else if (c >= 'a' && c <= 'f') {
			d = (unsigned int) (c - 'a') + 10;
		}
		else if (c >= 'A' && c <= 'F') {
			d = (unsigned int) (c - 'A') + 10;
		}
		else {
			return false;
		}

		v = (v << 4) | d;
	}

	if (v == 0) {
		return false;
	}

	if (fingerprint) {
		*fingerprint = v;
	}

	return true;
}

/* ---- Message fingerprint ---- */

static const uint64_t fingerprint_fixed_seed = 0x72737061666e6770ULL;

/* Position of the body after the first header/body separator, or 0 if there is none */
static size_t
fingerprint_find_body(const char *msg, size_t len, size_t *hdr_end)
{
	for (size_t i = 0; i < len; i++) {
		if (msg[i] == '\n') {
			if (i + 1 < len && msg[i + 1] == '\n') {
				*hdr_end = i + 1;
				return i + 2;
			}

			if (i + 2 < len && msg[i + 1] == '\r' && msg[i + 2] == '\n') {
				*hdr_end = i + 1;
				return i + 3;
			}
		}
		else if (msg[i] == '\r') {
			if (i + 3 < len && msg[i + 1] == '\n' && msg[i + 2] == '\r' && msg[i + 3] == '\n') {
				*hdr_end = i + 2;
				return i + 4;
			}
		}
	}

	return 0;
}

/* "name:" at the start of a line: a non empty token of printable chars except ':' */
static size_t
fingerprint_header_name_len(const char *line, size_t avail)
{
	for (size_t i = 0; i < avail; i++) {
		unsigned char c = (unsigned char) line[i];

		if (c == ':') {
			return i;
		}

		if (c <= 0x20 || c >= 0x7f) {
			return 0;
		}
	}

	return 0;
}

static bool
fingerprint_name_eq(const char *name, size_t nlen, const char *lit, size_t llen)
{
	if (nlen != llen) {
		return false;
	}

	for (size_t i = 0; i < nlen; i++) {
		char c = name[i];

		if (c >= 'A' && c <= 'Z') {
			c = (char) (c + 32);
		}

		if (c != lit[i]) {
			return false;
		}
	}

	return true;
}

uint64_t rspamd_message_fingerprint_seeded(const char *msg, size_t len, uint64_t seed, bool is_mime)
{
	size_t hdr_end = 0, body;
	rspamd_cryptobox_fast_hash_state_t st;
	bool seen[3] = {false, false, false};
	bool any = false;

	if (is_mime && len > 0 && (body = fingerprint_find_body(msg, len, &hdr_end)) != 0 &&
		fingerprint_header_name_len(msg, hdr_end) != 0) {
		static const char *const names[3] = {"message-id", "date", "from"};
		static const size_t nlens[3] = {10, 4, 4};
		static const unsigned char hdr_mark = 1, body_mark = 2;
		size_t pos = 0;
		int cur = -1;

		rspamd_cryptobox_fast_hash_init(&st, seed);
		rspamd_cryptobox_fast_hash_update(&st, &hdr_mark, 1);

		/* Plain bounded line scan of the header block, no MIME parser */
		while (pos < hdr_end) {
			const char *line = msg + pos;
			size_t avail = hdr_end - pos;
			const char *nl = memchr(line, '\n', avail);
			size_t llen = nl ? (size_t) (nl - line) + 1 : avail;

			if (line[0] == ' ' || line[0] == '\t') {
				/* A folded continuation belongs to the header above */
				if (cur >= 0) {
					rspamd_cryptobox_fast_hash_update(&st, line, llen);
				}
			}
			else {
				size_t nlen = fingerprint_header_name_len(line, llen);

				cur = -1;

				for (int k = 0; nlen != 0 && k < 3; k++) {
					if (!seen[k] && fingerprint_name_eq(line, nlen, names[k], nlens[k])) {
						seen[k] = true;
						any = true;
						cur = k;
						rspamd_cryptobox_fast_hash_update(&st, line, llen);
						break;
					}
				}
			}

			pos += llen;
		}

		if (any) {
			rspamd_cryptobox_fast_hash_update(&st, &body_mark, 1);
			rspamd_cryptobox_fast_hash_update(&st, msg + body, len - body);

			uint64_t h = rspamd_cryptobox_fast_hash_final(&st);

			/* 0 means "no fingerprint" */
			return h == 0 ? 1 : h;
		}
	}

	/* Not MIME, no separator, not a header block or none of the identity headers: everything */
	uint64_t h = rspamd_cryptobox_fast_hash(msg, len, seed);

	return h == 0 ? 1 : h;
}

uint64_t rspamd_message_fingerprint(const char *msg, size_t len, bool is_mime)
{
	uint64_t seed = rspamd_hang_blacklist_shared ? rspamd_hang_blacklist_shared->seed : fingerprint_fixed_seed;

	return rspamd_message_fingerprint_seeded(msg, len, seed, is_mime);
}

/* ---- Hang blacklist ---- */

struct rspamd_hang_blacklist *rspamd_hang_blacklist_shared = NULL;

#define HANG_LOAD(p) __atomic_load_n((p), __ATOMIC_RELAXED)
#define HANG_LOAD_ACQ(p) __atomic_load_n((p), __ATOMIC_ACQUIRE)
#define HANG_STORE_REL(p, v) __atomic_store_n((p), (v), __ATOMIC_RELEASE)

/*
 * Frees a slot by CAS fingerprint -> 0 (main and workers may race): exactly
 * one caller wins. The live hint has a single writer, main: only main passes
 * `live` and lowers it when it wins; a worker passes NULL and never touches
 * it, so a worker that dies at any point cannot corrupt it. The hint is then
 * only an upper bound that a worker removal does not lower; main's sweep
 * recomputes it from the table.
 */
static bool
hang_slot_release(uint64_t *fingerprint, uint32_t *live, uint64_t expected)
{
	if (expected != 0 &&
		__atomic_compare_exchange_n(fingerprint, &expected, 0, false,
									__ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
		if (live != NULL) {
			uint32_t v = HANG_LOAD(live);

			if (v > 0) {
				__atomic_store_n(live, v - 1, __ATOMIC_RELAXED);
			}
		}

		return true;
	}

	return false;
}

/* Main only: raise the hint before a fingerprint is published */
static void
hang_hint_raise(uint32_t *live)
{
	__atomic_store_n(live, HANG_LOAD(live) + 1, __ATOMIC_RELAXED);
}

/* Main only: the hint becomes the real number of non-empty slots */
static void
hang_hint_recount(struct rspamd_hang_blacklist *bl)
{
	uint32_t ne = 0, ns = 0;

	for (int i = 0; i < RSPAMD_HANG_BLACKLIST_SIZE; i++) {
		ne += HANG_LOAD_ACQ(&bl->entries[i].fingerprint) != 0;
	}

	for (int i = 0; i < RSPAMD_HANG_STRIKES_MAX; i++) {
		ns += HANG_LOAD_ACQ(&bl->strikes[i].fingerprint) != 0;
	}

	__atomic_store_n(&bl->live_entries, ne, __ATOMIC_RELAXED);
	__atomic_store_n(&bl->live_strikes, ns, __ATOMIC_RELAXED);
}

/*
 * Main only: the per record sequence counter (a seqlock with a single writer).
 * Odd while the guarded fields (where, last_hang, the strike counters) are
 * being written; readers use hang_seq_read_begin/validate.
 */
static inline void
hang_seq_write_begin(uint32_t *seq)
{
	__atomic_store_n(seq, HANG_LOAD(seq) + 1, __ATOMIC_RELAXED);
	__atomic_thread_fence(__ATOMIC_RELEASE);
}

static inline void
hang_seq_write_end(uint32_t *seq)
{
	__atomic_store_n(seq, HANG_LOAD(seq) + 1, __ATOMIC_RELEASE);
}

/* Copies a NUL terminated string, truncated, zero padding the whole field */
static void
hang_set_where(char *dst, const char *where)
{
	size_t i = 0;

	if (where != NULL) {
		for (; i < RSPAMD_HANG_WHERE_LEN - 1 && where[i] != '\0'; i++) {
			dst[i] = where[i];
		}
	}

	memset(dst + i, 0, RSPAMD_HANG_WHERE_LEN - i);
}

/* Main only: updates the text and the time of the last hang of an entry */
static void
hang_entry_set_where(struct rspamd_hang_blacklist_entry *e, const char *where, uint64_t now)
{
	hang_seq_write_begin(&e->seq);
	hang_set_where(e->where, where);
	e->last_hang = now;
	hang_seq_write_end(&e->seq);
}

#define HANG_SNAPSHOT_RETRIES 8

/* A consistent copy of a published entry; fingerprint is the one the caller saw */
static bool
hang_entry_read(const struct rspamd_hang_blacklist_entry *e, struct rspamd_hang_entry_info *out)
{
	for (int i = 0; i < HANG_SNAPSHOT_RETRIES; i++) {
		uint64_t fp = HANG_LOAD_ACQ(&e->fingerprint);
		uint32_t s1 = HANG_LOAD_ACQ(&e->seq);

		if (fp == 0) {
			return false;
		}

		if (s1 & 1u) {
			continue;
		}

		out->fingerprint = fp;
		out->expiry = HANG_LOAD_ACQ(&e->expiry);
		out->next_probe = HANG_LOAD(&e->next_probe);
		out->probes = HANG_LOAD(&e->probes);
		out->last_hang = e->last_hang;
		memcpy(out->where, e->where, RSPAMD_HANG_WHERE_LEN);
		__atomic_thread_fence(__ATOMIC_ACQUIRE);

		if (HANG_LOAD(&e->seq) == s1 && HANG_LOAD(&e->fingerprint) == fp) {
			out->where[RSPAMD_HANG_WHERE_LEN] = '\0';

			return true;
		}
	}

	return false;
}

static bool
hang_strike_read(const struct rspamd_hang_strike *e, struct rspamd_hang_strike_info *out)
{
	for (int i = 0; i < HANG_SNAPSHOT_RETRIES; i++) {
		uint64_t fp = HANG_LOAD_ACQ(&e->fingerprint);
		uint32_t s1 = HANG_LOAD_ACQ(&e->seq);

		if (fp == 0) {
			return false;
		}

		if (s1 & 1u) {
			continue;
		}

		out->fingerprint = fp;
		out->first = e->first;
		out->last = e->last;
		out->strikes = e->strikes;
		memcpy(out->where, e->where, RSPAMD_HANG_WHERE_LEN);
		__atomic_thread_fence(__ATOMIC_ACQUIRE);

		if (HANG_LOAD(&e->seq) == s1 && HANG_LOAD(&e->fingerprint) == fp) {
			out->where[RSPAMD_HANG_WHERE_LEN] = '\0';

			return true;
		}
	}

	return false;
}

size_t rspamd_hang_blacklist_snapshot(const struct rspamd_hang_blacklist *bl, uint64_t now,
									  struct rspamd_hang_entry_info *out, size_t max_out)
{
	size_t n = 0;

	if (bl == NULL || out == NULL) {
		return 0;
	}

	for (int i = 0; i < RSPAMD_HANG_BLACKLIST_SIZE && n < max_out; i++) {
		struct rspamd_hang_entry_info info;

		/* expiry is 0 while the slot is being filled, <= now when it is not live */
		if (hang_entry_read(&bl->entries[i], &info) && info.expiry > now &&
			HANG_LOAD_ACQ(&bl->entries[i].expiry) > now) {
			out[n++] = info;
		}
	}

	return n;
}

size_t rspamd_hang_strikes_snapshot(const struct rspamd_hang_blacklist *bl,
									struct rspamd_hang_strike_info *out, size_t max_out)
{
	size_t n = 0;

	if (bl == NULL || out == NULL) {
		return 0;
	}

	for (int i = 0; i < RSPAMD_HANG_STRIKES_MAX && n < max_out; i++) {
		struct rspamd_hang_strike_info info;

		if (hang_strike_read(&bl->strikes[i], &info)) {
			out[n++] = info;
		}
	}

	return n;
}

bool rspamd_hang_blacklist_get(const struct rspamd_hang_blacklist *bl, uint64_t fingerprint,
							   uint64_t now, struct rspamd_hang_entry_info *out)
{
	if (bl == NULL || fingerprint == 0 || out == NULL) {
		return false;
	}

	for (int i = 0; i < RSPAMD_HANG_BLACKLIST_SIZE; i++) {
		if (HANG_LOAD_ACQ(&bl->entries[i].fingerprint) == fingerprint &&
			hang_entry_read(&bl->entries[i], out) && out->fingerprint == fingerprint &&
			out->expiry > now) {
			return true;
		}
	}

	return false;
}

struct rspamd_hang_blacklist *
rspamd_hang_blacklist_alloc(void)
{
	void *p = mmap(NULL, sizeof(struct rspamd_hang_blacklist),
				   PROT_READ | PROT_WRITE, MAP_ANON | MAP_SHARED, -1, 0);

	if (p == MAP_FAILED) {
		return NULL;
	}

	memset(p, 0, sizeof(struct rspamd_hang_blacklist));
	((struct rspamd_hang_blacklist *) p)->seed = ottery_rand_uint64();

	return (struct rspamd_hang_blacklist *) p;
}

void rspamd_hang_blacklist_free(struct rspamd_hang_blacklist *bl)
{
	if (bl != NULL) {
		munmap(bl, sizeof(struct rspamd_hang_blacklist));
	}
}

void rspamd_hang_blacklist_add(struct rspamd_hang_blacklist *bl, uint64_t fingerprint,
							   uint64_t expiry, uint64_t now, uint64_t next_probe)
{
	rspamd_hang_blacklist_add_where(bl, fingerprint, expiry, now, next_probe, NULL);
}

void rspamd_hang_blacklist_add_where(struct rspamd_hang_blacklist *bl, uint64_t fingerprint,
									 uint64_t expiry, uint64_t now, uint64_t next_probe,
									 const char *where)
{
	int same = -1, freeslot = -1, expired = -1, soonest = 0;
	uint64_t soonest_expiry = UINT64_MAX;

	if (bl == NULL || fingerprint == 0 || expiry == 0) {
		return;
	}

	for (int i = 0; i < RSPAMD_HANG_BLACKLIST_SIZE; i++) {
		uint64_t fp = HANG_LOAD(&bl->entries[i].fingerprint);
		uint64_t ex = HANG_LOAD(&bl->entries[i].expiry);

		if (fp == fingerprint) {
			same = i;
			break;
		}

		if (fp == 0) {
			if (freeslot == -1) {
				freeslot = i;
			}
		}
		else if (ex <= now) {
			if (expired == -1) {
				expired = i;
			}
		}
		else if (ex < soonest_expiry) {
			soonest_expiry = ex;
			soonest = i;
		}
	}

	if (same != -1) {
		struct rspamd_hang_blacklist_entry *e = &bl->entries[same];

		if (HANG_LOAD(&e->expiry) > now) {
			/*
			 * A refresh keeps the probe schedule so that the backoff keeps growing;
			 * the place and the time of the new hang replace the old ones
			 */
			hang_entry_set_where(e, where, now);
			HANG_STORE_REL(&e->expiry, expiry);
		}
		else {
			/* The expired entry of the same message starts afresh in place */
			HANG_STORE_REL(&e->expiry, 0);
			hang_entry_set_where(e, where, now);
			HANG_STORE_REL(&e->next_probe, next_probe);
			HANG_STORE_REL(&e->probes, 0);
			HANG_STORE_REL(&e->expiry, expiry);
		}

		return;
	}

	/* A free slot, then an expired entry, then the soonest to expire */
	int victim = freeslot != -1 ? freeslot : (expired != -1 ? expired : soonest);
	struct rspamd_hang_blacklist_entry *e = &bl->entries[victim];

	/* If a worker frees it first the slot is free as well */
	hang_slot_release(&e->fingerprint, &bl->live_entries, HANG_LOAD(&e->fingerprint));

	/*
	 * Writer order: expiry = 0, the other fields (the text under the sequence
	 * counter), the live counter, then the fingerprint, then the expiry (the
	 * entry matches only after the last store)
	 */
	HANG_STORE_REL(&e->expiry, 0);
	hang_entry_set_where(e, where, now);
	HANG_STORE_REL(&e->next_probe, next_probe);
	HANG_STORE_REL(&e->probes, 0);
	hang_hint_raise(&bl->live_entries);
	HANG_STORE_REL(&e->fingerprint, fingerprint);
	HANG_STORE_REL(&e->expiry, expiry);
}

bool rspamd_hang_blacklist_refresh(struct rspamd_hang_blacklist *bl, uint64_t fingerprint,
								   uint64_t expiry, uint64_t now,
								   uint64_t *next_probe, unsigned int *probes)
{
	return rspamd_hang_blacklist_refresh_where(bl, fingerprint, expiry, now, next_probe, probes, NULL);
}

bool rspamd_hang_blacklist_refresh_where(struct rspamd_hang_blacklist *bl, uint64_t fingerprint,
										 uint64_t expiry, uint64_t now,
										 uint64_t *next_probe, unsigned int *probes,
										 const char *where)
{
	if (bl == NULL || fingerprint == 0 || expiry == 0) {
		return false;
	}

	for (int i = 0; i < RSPAMD_HANG_BLACKLIST_SIZE; i++) {
		struct rspamd_hang_blacklist_entry *e = &bl->entries[i];

		if (HANG_LOAD(&e->fingerprint) == fingerprint && HANG_LOAD(&e->expiry) > now) {
			hang_entry_set_where(e, where, now);
			HANG_STORE_REL(&e->expiry, expiry);

			if (next_probe) {
				*next_probe = HANG_LOAD(&e->next_probe);
			}

			if (probes) {
				*probes = HANG_LOAD(&e->probes);
			}

			return true;
		}
	}

	return false;
}

bool rspamd_hang_blacklist_contains(const struct rspamd_hang_blacklist *bl,
									uint64_t fingerprint, uint64_t now)
{
	if (bl == NULL || fingerprint == 0) {
		return false;
	}

	for (int i = 0; i < RSPAMD_HANG_BLACKLIST_SIZE; i++) {
		uint64_t ex = HANG_LOAD_ACQ(&bl->entries[i].expiry);

		if (ex > now && HANG_LOAD_ACQ(&bl->entries[i].fingerprint) == fingerprint) {
			/* Re-check: an entry being rewritten drops its expiry first */
			if (HANG_LOAD_ACQ(&bl->entries[i].expiry) > now) {
				return true;
			}
		}
	}

	return false;
}

bool rspamd_hang_blacklist_is_blacklisted(uint64_t fingerprint, uint64_t now)
{
	return rspamd_hang_blacklist_contains(rspamd_hang_blacklist_shared, fingerprint, now);
}

enum rspamd_hang_check
rspamd_hang_blacklist_check(struct rspamd_hang_blacklist *bl, uint64_t fingerprint,
							uint64_t now, uint64_t probe_interval, unsigned int *probes)
{
	if (probes) {
		*probes = 0;
	}

	/* Fast path: nothing is blacklisted */
	if (bl == NULL || fingerprint == 0 || HANG_LOAD(&bl->live_entries) == 0) {
		return RSPAMD_HANG_CHECK_CLEAN;
	}

	for (int i = 0; i < RSPAMD_HANG_BLACKLIST_SIZE; i++) {
		struct rspamd_hang_blacklist_entry *e = &bl->entries[i];
		uint64_t ex = HANG_LOAD_ACQ(&e->expiry);

		if (ex <= now || HANG_LOAD_ACQ(&e->fingerprint) != fingerprint ||
			HANG_LOAD_ACQ(&e->expiry) <= now) {
			continue;
		}

		uint64_t np = HANG_LOAD(&e->next_probe);

		if (probe_interval == 0 || np == RSPAMD_HANG_NO_PROBE || now < np) {
			return RSPAMD_HANG_CHECK_BLOCKED;
		}

		/* The wait doubles after each probe: interval * 2^(probes + 1) */
		unsigned int shift = HANG_LOAD(&e->probes) + 1;
		uint64_t wait, newnp;

		if (shift > 30) {
			shift = 30;
		}

		wait = probe_interval > (UINT64_MAX >> shift) ? UINT64_MAX : probe_interval << shift;
		newnp = wait > UINT64_MAX - now ? UINT64_MAX : now + wait;

		if (__atomic_compare_exchange_n(&e->next_probe, &np, newnp, false,
										__ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
			if (HANG_LOAD(&e->fingerprint) != fingerprint) {
				/* The slot was reused meanwhile: not a probe of this message */
				return RSPAMD_HANG_CHECK_BLOCKED;
			}

			unsigned int n = __atomic_add_fetch(&e->probes, 1, __ATOMIC_RELAXED);

			if (probes) {
				*probes = n;
			}

			return RSPAMD_HANG_CHECK_PROBE;
		}

		return RSPAMD_HANG_CHECK_BLOCKED;
	}

	return RSPAMD_HANG_CHECK_CLEAN;
}

uint64_t rspamd_hang_probe_interval(double seconds)
{
	if (!(seconds > 0.0)) {
		return 0; /* also NaN */
	}

	if (seconds < 1.0) {
		return 1;
	}

	/* ~35000 years: keeps the shift and the addition away from overflow */
	return seconds > 1e12 ? (uint64_t) 1e12 : (uint64_t) seconds;
}

bool rspamd_hang_state_has_entries(const struct rspamd_hang_blacklist *bl)
{
	return bl != NULL &&
		   (HANG_LOAD(&bl->live_entries) | HANG_LOAD(&bl->live_strikes)) != 0;
}

bool rspamd_hang_state_clear(struct rspamd_hang_blacklist *bl, uint64_t fingerprint,
							 unsigned int *bl_removed, unsigned int *strikes_removed)
{
	unsigned int nb = 0, ns = 0;

	if (bl != NULL && fingerprint != 0) {
		if (HANG_LOAD(&bl->live_entries) != 0) {
			for (int i = 0; i < RSPAMD_HANG_BLACKLIST_SIZE; i++) {
				if (HANG_LOAD_ACQ(&bl->entries[i].fingerprint) == fingerprint &&
					hang_slot_release(&bl->entries[i].fingerprint, NULL, fingerprint)) {
					nb++;
				}
			}
		}

		if (HANG_LOAD(&bl->live_strikes) != 0) {
			for (int i = 0; i < RSPAMD_HANG_STRIKES_MAX; i++) {
				if (HANG_LOAD_ACQ(&bl->strikes[i].fingerprint) == fingerprint &&
					hang_slot_release(&bl->strikes[i].fingerprint, NULL, fingerprint)) {
					ns++;
				}
			}
		}
	}

	if (bl_removed) {
		*bl_removed = nb;
	}

	if (strikes_removed) {
		*strikes_removed = ns;
	}

	return nb + ns != 0;
}

unsigned int rspamd_hang_state_clear_all(struct rspamd_hang_blacklist *bl,
										 unsigned int *bl_removed, unsigned int *strikes_removed)
{
	unsigned int nb = 0, ns = 0;

	if (bl != NULL) {
		for (int i = 0; i < RSPAMD_HANG_BLACKLIST_SIZE; i++) {
			uint64_t fp = HANG_LOAD_ACQ(&bl->entries[i].fingerprint);

			if (fp != 0 && hang_slot_release(&bl->entries[i].fingerprint, NULL, fp)) {
				nb++;
			}
		}

		for (int i = 0; i < RSPAMD_HANG_STRIKES_MAX; i++) {
			uint64_t fp = HANG_LOAD_ACQ(&bl->strikes[i].fingerprint);

			if (fp != 0 && hang_slot_release(&bl->strikes[i].fingerprint, NULL, fp)) {
				ns++;
			}
		}
	}

	if (bl_removed) {
		*bl_removed = nb;
	}

	if (strikes_removed) {
		*strikes_removed = ns;
	}

	return nb + ns;
}

/* ---- Strike accounting ---- */

unsigned int rspamd_hang_strikes_flush(struct rspamd_hang_blacklist *bl)
{
	unsigned int n = 0;

	if (bl == NULL) {
		return 0;
	}

	for (int i = 0; i < RSPAMD_HANG_STRIKES_MAX; i++) {
		if (hang_slot_release(&bl->strikes[i].fingerprint, &bl->live_strikes,
							  HANG_LOAD(&bl->strikes[i].fingerprint))) {
			n++;
		}
	}

	hang_hint_recount(bl);

	return n;
}

unsigned int rspamd_hang_blacklist_flush(struct rspamd_hang_blacklist *bl)
{
	unsigned int n = 0;

	if (bl == NULL) {
		return 0;
	}

	for (int i = 0; i < RSPAMD_HANG_BLACKLIST_SIZE; i++) {
		if (hang_slot_release(&bl->entries[i].fingerprint, &bl->live_entries,
							  HANG_LOAD(&bl->entries[i].fingerprint))) {
			n++;
		}

		HANG_STORE_REL(&bl->entries[i].expiry, 0);
	}

	hang_hint_recount(bl);

	return n;
}

unsigned int rspamd_hang_state_sweep(struct rspamd_hang_blacklist *bl, uint64_t now, double window)
{
	unsigned int n = 0;

	if (bl == NULL || !rspamd_hang_state_has_entries(bl)) {
		return 0;
	}

	for (int i = 0; i < RSPAMD_HANG_BLACKLIST_SIZE; i++) {
		uint64_t fp = HANG_LOAD(&bl->entries[i].fingerprint);

		if (fp != 0 && HANG_LOAD(&bl->entries[i].expiry) <= now &&
			hang_slot_release(&bl->entries[i].fingerprint, &bl->live_entries, fp)) {
			n++;
		}
	}

	for (int i = 0; i < RSPAMD_HANG_STRIKES_MAX; i++) {
		uint64_t fp = HANG_LOAD(&bl->strikes[i].fingerprint);

		if (fp != 0 && (double) now - bl->strikes[i].first > window &&
			hang_slot_release(&bl->strikes[i].fingerprint, &bl->live_strikes, fp)) {
			n++;
		}
	}

	hang_hint_recount(bl);

	return n;
}

bool rspamd_hang_stall_is_environmental(uint64_t fingerprint,
										const struct rspamd_hang_peer *peers, size_t npeers)
{
	for (size_t i = 0; i < npeers; i++) {
		if (!peers[i].consistent) {
			continue;
		}

		if (!rspamd_worker_phase_is_task_bound(peers[i].phase)) {
			return true;
		}

		if (peers[i].fingerprint != fingerprint) {
			return true;
		}
	}

	return false;
}

bool rspamd_hang_strikes_record(struct rspamd_hang_blacklist *bl, uint64_t fingerprint,
								double now, int max_strikes, double window,
								unsigned int *strikes)
{
	return rspamd_hang_strikes_record_where(bl, fingerprint, now, max_strikes, window, strikes, NULL);
}

bool rspamd_hang_strikes_record_where(struct rspamd_hang_blacklist *bl, uint64_t fingerprint,
									  double now, int max_strikes, double window,
									  unsigned int *strikes, const char *where)
{
	struct rspamd_hang_strike *e = NULL;
	unsigned int nstrikes;

	if (strikes) {
		*strikes = 0;
	}

	if (bl == NULL || max_strikes <= 0 || fingerprint == 0) {
		return false;
	}

	for (int i = 0; i < RSPAMD_HANG_STRIKES_MAX; i++) {
		if (HANG_LOAD(&bl->strikes[i].fingerprint) == fingerprint) {
			e = &bl->strikes[i];
			break;
		}
	}

	if (e == NULL) {
		int slot = -1;

		for (int pass = 0; pass < 2 && slot == -1; pass++) {
			if (pass == 1) {
				/* Full: drop what is older than the window */
				for (int i = 0; i < RSPAMD_HANG_STRIKES_MAX; i++) {
					uint64_t fp = HANG_LOAD(&bl->strikes[i].fingerprint);

					if (fp != 0 && now - bl->strikes[i].first > window) {
						hang_slot_release(&bl->strikes[i].fingerprint, &bl->live_strikes, fp);
					}
				}
			}

			for (int i = 0; i < RSPAMD_HANG_STRIKES_MAX; i++) {
				if (HANG_LOAD(&bl->strikes[i].fingerprint) == 0) {
					slot = i;
					break;
				}
			}
		}

		if (slot == -1) {
			/* Everything is fresh: forget the one with the oldest last strike */
			int oldest = 0;

			for (int i = 1; i < RSPAMD_HANG_STRIKES_MAX; i++) {
				if (bl->strikes[i].last < bl->strikes[oldest].last) {
					oldest = i;
				}
			}

			hang_slot_release(&bl->strikes[oldest].fingerprint, &bl->live_strikes,
							  HANG_LOAD(&bl->strikes[oldest].fingerprint));
			slot = oldest;
		}

		e = &bl->strikes[slot];
		/* The record is not published yet: fields, then the counter, then the fingerprint */
		hang_seq_write_begin(&e->seq);
		e->first = now;
		e->last = now;
		e->strikes = 1;
		hang_set_where(e->where, where);
		hang_seq_write_end(&e->seq);
		nstrikes = 1;
		/* Counter first, then publish the fingerprint: the counter is never too low */
		hang_hint_raise(&bl->live_strikes);
		HANG_STORE_REL(&e->fingerprint, fingerprint);
	}
	else {
		/* A reader copies these under the sequence counter */
		hang_seq_write_begin(&e->seq);

		if (now - e->first > window) {
			/* The series is older than the window: start a new one */
			e->strikes = 0;
			e->first = now;
		}

		e->strikes++;
		e->last = now;
		nstrikes = e->strikes;
		hang_set_where(e->where, where);
		hang_seq_write_end(&e->seq);
	}

	if (strikes) {
		*strikes = nstrikes;
	}

	if (nstrikes >= (unsigned int) max_strikes) {
		/* Lost to a worker that cleared the record: the scan completed, no verdict */
		return hang_slot_release(&e->fingerprint, &bl->live_strikes, fingerprint);
	}

	return false;
}
