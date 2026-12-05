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
		   phase == RSPAMD_WORKER_PHASE_SYMBOL_ASYNC;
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
		 act->phase == RSPAMD_WORKER_PHASE_SYMBOL_ASYNC) &&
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
		APPEND_LIT(" (id ");
		pos = activity_append(buf, buflen, pos, idbuf, n, false);
		APPEND_LIT(")");
	}

	if (act->tag[0] != '\0') {
		APPEND_LIT(", task ");
		pos = activity_append(buf, buflen, pos, act->tag,
							  strnlen(act->tag, sizeof(act->tag)), true);
	}

	if (act->fingerprint != 0 && rspamd_worker_phase_is_task_bound(act->phase)) {
		static const char hexd[] = "0123456789abcdef";
		char hex[16];

		for (int i = 0; i < 16; i++) {
			hex[i] = hexd[(act->fingerprint >> (60 - 4 * i)) & 0xf];
		}

		APPEND_LIT(", message fingerprint ");
		pos = activity_append(buf, buflen, pos, hex, sizeof(hex), false);
	}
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
							   uint64_t expiry, uint64_t now)
{
	int same = -1, expired = -1, soonest = 0;
	uint64_t soonest_expiry = UINT64_MAX;

	if (bl == NULL || fingerprint == 0 || expiry == 0) {
		return;
	}

	for (int i = 0; i < RSPAMD_HANG_BLACKLIST_SIZE; i++) {
		uint64_t fp = __atomic_load_n(&bl->entries[i].fingerprint, __ATOMIC_RELAXED);
		uint64_t ex = __atomic_load_n(&bl->entries[i].expiry, __ATOMIC_RELAXED);

		if (ex > now && fp == fingerprint) {
			same = i;
			break;
		}

		if (ex <= now) {
			if (expired == -1) {
				expired = i;
			}
		}
		else if (ex < soonest_expiry) {
			soonest_expiry = ex;
			soonest = i;
		}
	}

	/* The same fingerprint is refreshed in place, then an expired entry, then the soonest to expire */
	int victim = same != -1 ? same : (expired != -1 ? expired : soonest);

	/* Writer order: expiry = 0, then fingerprint, then expiry */
	__atomic_store_n(&bl->entries[victim].expiry, 0, __ATOMIC_RELEASE);
	__atomic_store_n(&bl->entries[victim].fingerprint, fingerprint, __ATOMIC_RELEASE);
	__atomic_store_n(&bl->entries[victim].expiry, expiry, __ATOMIC_RELEASE);
}

bool rspamd_hang_blacklist_contains(const struct rspamd_hang_blacklist *bl,
									uint64_t fingerprint, uint64_t now)
{
	if (bl == NULL || fingerprint == 0) {
		return false;
	}

	for (int i = 0; i < RSPAMD_HANG_BLACKLIST_SIZE; i++) {
		uint64_t ex = __atomic_load_n(&bl->entries[i].expiry, __ATOMIC_ACQUIRE);

		if (ex > now && __atomic_load_n(&bl->entries[i].fingerprint, __ATOMIC_RELAXED) == fingerprint) {
			/* Re-check: an entry being rewritten drops its expiry first */
			if (__atomic_load_n(&bl->entries[i].expiry, __ATOMIC_ACQUIRE) > now) {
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

/* ---- Strike accounting ---- */

unsigned int rspamd_hang_strikes_flush(struct rspamd_hang_strikes *s)
{
	unsigned int n = s->n;

	s->n = 0;

	return n;
}

unsigned int rspamd_hang_blacklist_flush(struct rspamd_hang_blacklist *bl)
{
	unsigned int n = 0;

	if (bl == NULL) {
		return 0;
	}

	for (int i = 0; i < RSPAMD_HANG_BLACKLIST_SIZE; i++) {
		if (__atomic_load_n(&bl->entries[i].expiry, __ATOMIC_RELAXED) != 0) {
			n++;
		}

		__atomic_store_n(&bl->entries[i].expiry, 0, __ATOMIC_RELEASE);
	}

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

bool rspamd_hang_strikes_record(struct rspamd_hang_strikes *s, uint64_t fingerprint,
								double now, int max_strikes, double window,
								unsigned int *strikes)
{
	struct rspamd_hang_strike *e = NULL;

	if (strikes) {
		*strikes = 0;
	}

	if (max_strikes <= 0 || fingerprint == 0) {
		return false;
	}

	for (unsigned int i = 0; i < s->n; i++) {
		if (s->entries[i].fingerprint == fingerprint) {
			e = &s->entries[i];
			break;
		}
	}

	if (e == NULL) {
		if (s->n == RSPAMD_HANG_STRIKES_MAX) {
			/* Drop what is older than the window, then the oldest if nothing is */
			unsigned int j = 0;
			unsigned int oldest = 0;

			for (unsigned int i = 1; i < s->n; i++) {
				if (s->entries[i].last < s->entries[oldest].last) {
					oldest = i;
				}
			}

			for (unsigned int i = 0; i < s->n; i++) {
				if (now - s->entries[i].first <= window) {
					s->entries[j++] = s->entries[i];
				}
			}

			if (j == s->n) {
				/* Everything is fresh: forget the oldest */
				s->entries[oldest] = s->entries[--s->n];
			}
			else {
				s->n = j;
			}
		}

		e = &s->entries[s->n++];
		e->fingerprint = fingerprint;
		e->strikes = 0;
		e->first = now;
	}
	else if (now - e->first > window) {
		/* The series is older than the window: start a new one */
		e->strikes = 0;
		e->first = now;
	}

	e->strikes++;
	e->last = now;

	if (strikes) {
		*strikes = e->strikes;
	}

	if (e->strikes >= (unsigned int) max_strikes) {
		*e = s->entries[--s->n];

		return true;
	}

	return false;
}
