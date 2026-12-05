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

static void
activity_copy_str(char *dst, size_t dstlen, const char *src)
{
	size_t i = 0;

	if (src != NULL) {
		for (; i < dstlen - 1 && src[i] != '\0'; i++) {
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
									   const char *tag,
									   const char *name)
{
	struct rspamd_worker_activity *slot = rspamd_worker_activity_slot;

	memcpy(&scope->prev, slot, sizeof(scope->prev));
	scope->active = 1;

	activity_write_begin(slot);
	slot->phase = (uint8_t) phase;
	slot->symbol_id = symbol_id;
	activity_copy_str(slot->tag, sizeof(slot->tag), tag);
	activity_copy_str(slot->name, sizeof(slot->name), name);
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

	out->tag[sizeof(out->tag) - 1] = '\0';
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

void rspamd_worker_activity_read_describe(const struct rspamd_worker_activity *slot,
										  char *buf, size_t buflen)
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
}
