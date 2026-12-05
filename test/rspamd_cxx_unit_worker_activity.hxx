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

/* Worker activity slot: enter/leave nesting, truncation, NULL slot, reader */

#ifndef RSPAMD_CXX_UNIT_WORKER_ACTIVITY_HXX
#define RSPAMD_CXX_UNIT_WORKER_ACTIVITY_HXX

#define DOCTEST_CONFIG_IMPLEMENTATION_IN_DLL
#include "doctest/doctest.h"

#include "config.h"
#include <cstring>
#include <string>
#include <cstdint>
#include <unistd.h>
#include <sys/wait.h>
#include "libserver/worker_activity.h"

namespace {
struct activity_slot_fixture {
	struct rspamd_worker_activity *slot;
	struct rspamd_worker_activity *saved;

	activity_slot_fixture()
	{
		saved = rspamd_worker_activity_slot;
		slot = rspamd_worker_activity_alloc();
		rspamd_worker_activity_slot = slot;
	}
	~activity_slot_fixture()
	{
		rspamd_worker_activity_slot = saved;
		rspamd_worker_activity_free(slot);
	}
};
}// namespace

TEST_SUITE("worker_activity")
{
	TEST_CASE("layout")
	{
		CHECK(sizeof(struct rspamd_worker_activity) == 64);
		CHECK(alignof(struct rspamd_worker_activity) == 64);
		/* The saved copy in a scope must not drag the 64-byte alignment along */
		CHECK(alignof(struct rspamd_worker_activity_scope) < 64);
		CHECK(sizeof(struct rspamd_worker_activity_scope) <= 72);
	}

	TEST_CASE("null slot is a no-op")
	{
		auto *saved = rspamd_worker_activity_slot;
		rspamd_worker_activity_slot = nullptr;
		struct rspamd_worker_activity_scope sc;
		rspamd_worker_activity_scope_init(&sc);
		rspamd_worker_activity_enter(&sc, RSPAMD_WORKER_PHASE_SYMBOL, 1, 0, "tag", "name");
		CHECK(sc.active == 0);
		rspamd_worker_activity_leave(&sc);
		{
			worker_activity_guard g(RSPAMD_WORKER_PHASE_MAP, -1, 0, nullptr, "m");
		}
		struct rspamd_worker_activity_copy out;
		CHECK(rspamd_worker_activity_read(nullptr, &out) == false);
		rspamd_worker_activity_slot = saved;
	}

	TEST_CASE("alloc is zeroed and aligned")
	{
		activity_slot_fixture f;
		REQUIRE(f.slot != nullptr);
		CHECK((reinterpret_cast<uintptr_t>(f.slot) % 64) == 0);
		struct rspamd_worker_activity_copy out;
		CHECK(rspamd_worker_activity_read(f.slot, &out));
		CHECK(out.phase == RSPAMD_WORKER_PHASE_IDLE);
		CHECK(out.name[0] == '\0');
	}

	TEST_CASE("enter, nested enter and restore")
	{
		activity_slot_fixture f;
		struct rspamd_worker_activity_copy out;
		struct rspamd_worker_activity_scope outer;
		rspamd_worker_activity_scope_init(&outer);
		struct rspamd_worker_activity_scope inner;
		rspamd_worker_activity_scope_init(&inner);

		rspamd_worker_activity_enter(&outer, RSPAMD_WORKER_PHASE_SYMBOL, 7, 0, "tag-a", "SYM_A");
		CHECK(rspamd_worker_activity_read(f.slot, &out));
		CHECK(out.phase == RSPAMD_WORKER_PHASE_SYMBOL);
		CHECK(out.symbol_id == 7);
		CHECK(std::string(out.tag) == "tag-a");
		CHECK(std::string(out.name) == "SYM_A");
		CHECK((out.seq & 1u) == 0);

		rspamd_worker_activity_enter(&inner, RSPAMD_WORKER_PHASE_SYMBOL_ASYNC, 9, 0, "tag-b", "SYM_B");
		rspamd_worker_activity_read(f.slot, &out);
		CHECK(out.phase == RSPAMD_WORKER_PHASE_SYMBOL_ASYNC);
		CHECK(std::string(out.name) == "SYM_B");

		rspamd_worker_activity_leave(&inner);
		rspamd_worker_activity_read(f.slot, &out);
		CHECK(out.phase == RSPAMD_WORKER_PHASE_SYMBOL);
		CHECK(out.symbol_id == 7);
		CHECK(std::string(out.tag) == "tag-a");
		CHECK(std::string(out.name) == "SYM_A");

		/* Leave twice is harmless */
		rspamd_worker_activity_leave(&inner);
		rspamd_worker_activity_read(f.slot, &out);
		CHECK(std::string(out.name) == "SYM_A");

		rspamd_worker_activity_leave(&outer);
		rspamd_worker_activity_read(f.slot, &out);
		CHECK(out.phase == RSPAMD_WORKER_PHASE_IDLE);
		CHECK(out.name[0] == '\0');
		CHECK(out.tag[0] == '\0');
	}

	TEST_CASE("RAII guard restores")
	{
		activity_slot_fixture f;
		struct rspamd_worker_activity_copy out;
		{
			worker_activity_guard g1(RSPAMD_WORKER_PHASE_TASK_STAGE, -1, 0, "t", "filters");
			{
				worker_activity_guard g2(RSPAMD_WORKER_PHASE_MAP, -1, 0, nullptr, "mymap");
				rspamd_worker_activity_read(f.slot, &out);
				CHECK(out.phase == RSPAMD_WORKER_PHASE_MAP);
				CHECK(out.tag[0] == '\0');
			}
			rspamd_worker_activity_read(f.slot, &out);
			CHECK(out.phase == RSPAMD_WORKER_PHASE_TASK_STAGE);
			CHECK(std::string(out.name) == "filters");
		}
		rspamd_worker_activity_read(f.slot, &out);
		CHECK(out.phase == RSPAMD_WORKER_PHASE_IDLE);
	}

	TEST_CASE("truncation keeps NUL termination")
	{
		activity_slot_fixture f;
		struct rspamd_worker_activity_copy out;
		std::string long_name(200, 'n');
		std::string long_tag(100, 't');
		struct rspamd_worker_activity_scope sc;
		rspamd_worker_activity_scope_init(&sc);

		rspamd_worker_activity_enter(&sc, RSPAMD_WORKER_PHASE_SYMBOL, 1, 0, long_tag.c_str(), long_name.c_str());
		/* Check the raw slot too: the writer must terminate on its own */
		CHECK(f.slot->name[RSPAMD_WORKER_ACTIVITY_NAME_LEN - 1] == '\0');
		rspamd_worker_activity_read(f.slot, &out);
		CHECK(strlen(out.name) == RSPAMD_WORKER_ACTIVITY_NAME_LEN - 1);
		/* The tag is not NUL terminated: it takes all 16 chars */
		CHECK(strnlen(out.tag, sizeof(out.tag)) == RSPAMD_WORKER_ACTIVITY_TAG_LEN);
		CHECK(std::string(out.name) == std::string(RSPAMD_WORKER_ACTIVITY_NAME_LEN - 1, 'n'));
		CHECK(std::string(out.tag, sizeof(out.tag)) == std::string(RSPAMD_WORKER_ACTIVITY_TAG_LEN, 't'));

		/* A shorter name afterwards leaves no tail of the previous one */
		struct rspamd_worker_activity_scope sc2;
		rspamd_worker_activity_scope_init(&sc2);
		rspamd_worker_activity_enter(&sc2, RSPAMD_WORKER_PHASE_MAP, -1, 0, nullptr, "ab");
		rspamd_worker_activity_read(f.slot, &out);
		CHECK(std::string(out.name) == "ab");
		CHECK(out.tag[0] == '\0');
		CHECK(out.name[5] == '\0');
		rspamd_worker_activity_leave(&sc2);
		rspamd_worker_activity_leave(&sc);
	}

	TEST_CASE("reader gives up on a stuck writer and terminates garbage")
	{
		activity_slot_fixture f;
		struct rspamd_worker_activity_copy out;

		/* Untrusted content: no NUL anywhere, writer stuck mid-update (odd seq) */
		memset(f.slot->name, 'x', sizeof(f.slot->name));
		memset(f.slot->tag, 'y', sizeof(f.slot->tag));
		f.slot->seq = 5;
		CHECK(rspamd_worker_activity_read(f.slot, &out) == false);
		CHECK(out.name[RSPAMD_WORKER_ACTIVITY_NAME_LEN - 1] == '\0');
		CHECK(out.name[0] == 'x');

		f.slot->seq = 6;
		CHECK(rspamd_worker_activity_read(f.slot, &out) == true);
	}

	TEST_CASE("abort request flag is independent of stamps")
	{
		activity_slot_fixture f;
		struct rspamd_worker_activity_copy out;
		char buf[160];

		CHECK(rspamd_worker_activity_abort_requested(f.slot) == false);
		CHECK(rspamd_worker_activity_abort_requested(nullptr) == false);

		struct rspamd_worker_activity_scope outer, inner;
		rspamd_worker_activity_scope_init(&outer);
		rspamd_worker_activity_scope_init(&inner);
		rspamd_worker_activity_enter(&outer, RSPAMD_WORKER_PHASE_SYMBOL, 1, 0, "t1", "A");
		/* "main" requests the abort while the worker is inside nested scopes */
		rspamd_worker_activity_request_abort(f.slot);
		CHECK(rspamd_worker_activity_abort_requested(f.slot));
		rspamd_worker_activity_enter(&inner, RSPAMD_WORKER_PHASE_SYMBOL_ASYNC, 2, 0, "t2", "B");
		CHECK(rspamd_worker_activity_abort_requested(f.slot));
		rspamd_worker_activity_leave(&inner);
		CHECK(rspamd_worker_activity_abort_requested(f.slot));
		rspamd_worker_activity_leave(&outer);
		CHECK(rspamd_worker_activity_abort_requested(f.slot));

		/* The reader and describe ignore it */
		CHECK(rspamd_worker_activity_read(f.slot, &out));
		CHECK(out.abort_requested == 0);
		rspamd_worker_activity_read_describe(f.slot, buf, sizeof(buf), nullptr);
		CHECK(std::string(buf) == "idle/unknown");

		/* Releasing nothing: a NULL slot request is a no-op */
		rspamd_worker_activity_request_abort(nullptr);
	}

	TEST_CASE("fresh slot describes as idle without an id")
	{
		activity_slot_fixture f;
		char buf[160];

		CHECK(f.slot->symbol_id == -1);
		rspamd_worker_activity_read_describe(f.slot, buf, sizeof(buf), nullptr);
		CHECK(std::string(buf) == "idle/unknown");

		/* Even a stale id is not printed outside of the symbol phases */
		struct rspamd_worker_activity_copy a;
		memset(&a, 0, sizeof(a));
		a.phase = RSPAMD_WORKER_PHASE_IDLE;
		a.symbol_id = 0;
		rspamd_worker_activity_describe(&a, buf, sizeof(buf));
		CHECK(std::string(buf) == "idle/unknown");
		a.phase = RSPAMD_WORKER_PHASE_MAP;
		a.symbol_id = 5;
		strcpy(a.name, "m");
		rspamd_worker_activity_describe(&a, buf, sizeof(buf));
		CHECK(std::string(buf) == "map m");
	}

	TEST_CASE("read_describe flags an inconsistent snapshot")
	{
		activity_slot_fixture f;
		char buf[160];

		f.slot->seq = 3; /* stuck writer */
		f.slot->phase = RSPAMD_WORKER_PHASE_SYMBOL;
		f.slot->symbol_id = 4;
		strcpy(f.slot->name, "S");
		rspamd_worker_activity_read_describe(f.slot, buf, sizeof(buf), nullptr);
		CHECK(std::string(buf) == "symbol S (id 4) (inconsistent snapshot)");
	}

	TEST_CASE("a forked child does not inherit the slot")
	{
		activity_slot_fixture f;
		pid_t pid = fork();

		REQUIRE(pid != -1);

		if (pid == 0) {
			/* pthread_atfork handler must have reset the pointer */
			_exit(rspamd_worker_activity_slot == nullptr ? 0 : 1);
		}

		int status = 0;
		REQUIRE(waitpid(pid, &status, 0) == pid);
		CHECK(WIFEXITED(status));
		CHECK(WEXITSTATUS(status) == 0);
		/* The parent keeps its slot, and a "worker" re-sets it after fork like rspamd_fork_worker */
		CHECK(rspamd_worker_activity_slot == f.slot);

		pid = fork();
		REQUIRE(pid != -1);

		if (pid == 0) {
			rspamd_worker_activity_slot = f.slot;
			struct rspamd_worker_activity_scope sc;
			rspamd_worker_activity_scope_init(&sc);
			rspamd_worker_activity_enter(&sc, RSPAMD_WORKER_PHASE_MAP, -1, 0, nullptr, "child");
			_exit(f.slot->phase == RSPAMD_WORKER_PHASE_MAP ? 0 : 1);
		}

		REQUIRE(waitpid(pid, &status, 0) == pid);
		CHECK(WIFEXITED(status));
		CHECK(WEXITSTATUS(status) == 0);
		/* The shared slot got the child's stamp (never left) */
		struct rspamd_worker_activity_copy out;
		rspamd_worker_activity_read(f.slot, &out);
		CHECK(out.phase == RSPAMD_WORKER_PHASE_MAP);
		CHECK(std::string(out.name) == "child");
	}

	TEST_CASE("cross-process reader sees coherent snapshots")
	{
		activity_slot_fixture f;
		static const int writer_iters = 200000; /* hard cap, the child exits by itself */
		static const int reader_snaps = 20000;
		pid_t pid = fork();

		REQUIRE(pid != -1);

		if (pid == 0) {
			rspamd_worker_activity_slot = f.slot;

			for (int i = 0; i < writer_iters; i++) {
				char name[RSPAMD_WORKER_ACTIVITY_NAME_LEN];
				char tag[RSPAMD_WORKER_ACTIVITY_TAG_LEN + 1];
				struct rspamd_worker_activity_scope sc;

				/* name, tag and id all derive from i; fill them to the limit */
				snprintf(name, sizeof(name), "n%0*d", RSPAMD_WORKER_ACTIVITY_NAME_LEN - 2, i);
				snprintf(tag, sizeof(tag), "t%0*d", RSPAMD_WORKER_ACTIVITY_TAG_LEN - 1, i);
				rspamd_worker_activity_scope_init(&sc);
				rspamd_worker_activity_enter(&sc, RSPAMD_WORKER_PHASE_SYMBOL, i, (uint64_t) i + 1, tag, name);
				rspamd_worker_activity_leave(&sc);
			}

			_exit(0);
		}

		int consistent = 0, incoherent = 0;

		for (int n = 0; n < reader_snaps; n++) {
			struct rspamd_worker_activity_copy out;

			if (rspamd_worker_activity_read(f.slot, &out)) {
				consistent++;

				if (out.phase == RSPAMD_WORKER_PHASE_SYMBOL) {
					int id = out.symbol_id;
					char name[RSPAMD_WORKER_ACTIVITY_NAME_LEN];
					char tag[RSPAMD_WORKER_ACTIVITY_TAG_LEN + 1];

					snprintf(name, sizeof(name), "n%0*d", RSPAMD_WORKER_ACTIVITY_NAME_LEN - 2, id);
					snprintf(tag, sizeof(tag), "t%0*d", RSPAMD_WORKER_ACTIVITY_TAG_LEN - 1, id);

					if (std::string(out.name) != name || std::string(out.tag, strnlen(out.tag, sizeof(out.tag))) != tag ||
						out.fingerprint != (uint64_t) id + 1) {
						incoherent++;
					}
				}
				else if (out.phase != RSPAMD_WORKER_PHASE_IDLE) {
					incoherent++;
				}
			}

			if ((n & 1023) == 0) {
				usleep(100); /* give the writer a chance to interleave */
			}
		}

		int status = 0;
		REQUIRE(waitpid(pid, &status, 0) == pid);
		CHECK(WIFEXITED(status));
		CHECK(WEXITSTATUS(status) == 0);
		CHECK(consistent > 0);
		CHECK(incoherent == 0);
	}

	TEST_CASE("slot layout")
	{
		CHECK(offsetof(struct rspamd_worker_activity, seq) == 0);
		CHECK(offsetof(struct rspamd_worker_activity, phase) == 4);
		CHECK(offsetof(struct rspamd_worker_activity, abort_requested) == 5);
		CHECK(offsetof(struct rspamd_worker_activity, fingerprint) == 8);
		CHECK(offsetof(struct rspamd_worker_activity, symbol_id) == 16);
		CHECK(offsetof(struct rspamd_worker_activity, tag) == 20);
		CHECK(offsetof(struct rspamd_worker_activity, name) == 36);
		CHECK(RSPAMD_WORKER_ACTIVITY_TAG_LEN == 16);
		CHECK(RSPAMD_WORKER_ACTIVITY_NAME_LEN == 28);
	}

	TEST_CASE("fingerprint is stamped, restored and described for task phases")
	{
		activity_slot_fixture f;
		struct rspamd_worker_activity_copy out;
		char buf[160];
		struct rspamd_worker_activity_scope outer, inner;
		rspamd_worker_activity_scope_init(&outer);
		rspamd_worker_activity_scope_init(&inner);

		rspamd_worker_activity_enter(&outer, RSPAMD_WORKER_PHASE_SYMBOL, 3, 0x1234abcdULL, "tg", "SYM");
		rspamd_worker_activity_enter(&inner, RSPAMD_WORKER_PHASE_MAP, -1, 0, nullptr, "m");
		rspamd_worker_activity_read(f.slot, &out);
		CHECK(out.fingerprint == 0);
		rspamd_worker_activity_leave(&inner);
		rspamd_worker_activity_read(f.slot, &out);
		CHECK(out.fingerprint == 0x1234abcdULL);
		rspamd_worker_activity_read_describe(f.slot, buf, sizeof(buf), nullptr);
		CHECK(std::string(buf) == "symbol SYM (id 3), task tg, message fingerprint 000000001234abcd");

		/* Not shown for a non task phase even if set, and not shown when 0 */
		out.phase = RSPAMD_WORKER_PHASE_MAP;
		rspamd_worker_activity_describe(&out, buf, sizeof(buf));
		CHECK(std::string(buf).find("fingerprint") == std::string::npos);
		rspamd_worker_activity_leave(&outer);
		rspamd_worker_activity_read(f.slot, &out);
		CHECK(out.fingerprint == 0);
	}

	TEST_CASE("message fingerprint")
	{
		const uint64_t seed = 0x1122334455667788ULL;
		std::string body(400, 'b');
		for (size_t i = 0; i < body.size(); i++) {
			body[i] = (char) ('a' + (i * 7) % 23);
		}

		auto fp = [&](const std::string &m, bool mime = true) {
			return rspamd_message_fingerprint_seeded(m.data(), m.size(), seed, mime);
		};
		const std::string ids = "Message-ID: <abc@example.com>\r\nDate: Mon, 1 Jan 2026 10:00:00 +0000\r\nFrom: a@example.com\r\n";
		const std::string base = ids + "Subject: hi\r\n\r\n" + body;

		/* Added or changed trace headers do not matter */
		CHECK(fp(base) == fp("Received: from a by b\r\nReceived: from c by d\r\n" + ids + "Subject: other\r\nX-Foo: 1\r\n\r\n" + body));
		CHECK(fp(base) == fp(ids + "Received: later\r\n\r\n" + body));
		/* Changing any identity header or the body changes the value */
		CHECK(fp(base) != fp("Message-ID: <abd@example.com>\r\nDate: Mon, 1 Jan 2026 10:00:00 +0000\r\nFrom: a@example.com\r\n\r\n" + body));
		CHECK(fp(base) != fp("Message-ID: <abc@example.com>\r\nDate: Mon, 1 Jan 2026 10:00:01 +0000\r\nFrom: a@example.com\r\n\r\n" + body));
		CHECK(fp(base) != fp("Message-ID: <abc@example.com>\r\nDate: Mon, 1 Jan 2026 10:00:00 +0000\r\nFrom: b@example.com\r\n\r\n" + body));
		std::string body2 = body;
		body2[300] ^= 1;
		CHECK(fp(base) != fp(ids + "Subject: hi\r\n\r\n" + body2));
		/* Even a tiny body: identity headers decide, not the other headers */
		CHECK(fp(ids + "A: 1\r\n\r\nshort") == fp(ids + "B: 2\r\n\r\nshort"));
		CHECK(fp(ids + "A: 1\r\n\r\nshort") != fp(ids + "A: 1\r\n\r\nshorT"));
		/* A different seed gives a different value */
		CHECK(fp(base) != rspamd_message_fingerprint_seeded(base.data(), base.size(), seed + 1, true));
		/* A folded Message-ID is part of the identity, a changed fold changes it */
		const std::string folded = "Message-ID:\r\n <abc@example.com>\r\nDate: d\r\nFrom: f\r\n\r\n" + body;
		const std::string folded2 = "Message-ID:\r\n <abc@example.org>\r\nDate: d\r\nFrom: f\r\n\r\n" + body;
		CHECK(fp(folded) != fp(folded2));
		CHECK(fp(folded) == fp("X: y\r\n" + folded));
		/* Header names are matched case insensitively; the bytes hashed are the wire ones */
		const std::string lower = "message-id: <abc@example.com>\r\nDATE: d\r\nfRoM: f\r\n";
		CHECK(fp(lower + "X: 1\r\n\r\n" + body) == fp(lower + "X: 2\r\n\r\n" + body));
		CHECK(fp(lower + "X: 1\r\n\r\n" + body) != fp("message-id: <abc@example.com>\r\nDATE: d\r\nfRoM: g\r\nX: 1\r\n\r\n" + body));
		/* Only the first occurrence counts */
		CHECK(fp("From: f\r\nFrom: g\r\nDate: d\r\nMessage-ID: m\r\n\r\n" + body) ==
			  fp("From: f\r\nDate: d\r\nMessage-ID: m\r\n\r\n" + body));
		/* A name that only has the identity name as a prefix is not taken */
		const std::string prefixed = "From-Foo: f\r\nDate-Time: d\r\nMessage-ID-X: m\r\n\r\n" + body;
		CHECK(fp(prefixed) == fp(prefixed, false)); /* falls back to the whole input */
		CHECK(fp(prefixed) != fp("From-Foo: g\r\nDate-Time: d\r\nMessage-ID-X: m\r\n\r\n" + body));
		/* Separators: CRLF, LF and LF CRLF give the same body identity */
		CHECK(fp("From: f\n\n" + body) == fp("From: f\n\r\n" + body));
		CHECK(fp("From: f\n\n" + body) != fp("From: f\n\n" + body2));
		CHECK(fp("From: f\r\n\r\n" + body) != fp("From: f\r\n\r\n" + body2));
		/* Mixed: the first separator wins, later ones are body */
		const std::string tail1 = body + "\r\n\r\nmore";
		CHECK(fp("From: f\n\n" + tail1) != fp("From: f\n\n" + body + "\r\n\r\nmorf"));
		CHECK(fp("X: 1\nFrom: f\n\n" + tail1) == fp("From: f\nX: 2\n\n" + tail1));
		/* Not MIME: the whole input, so any header change matters */
		CHECK(fp(base, false) != fp(ids + "Subject: other\r\n\r\n" + body, false));
		CHECK(fp(base, false) == rspamd_message_fingerprint_seeded(base.data(), base.size(), seed, false));
		/* Headerless or not a header block: the whole input */
		CHECK(fp(body) == fp(body));
		CHECK(fp(body) != fp(body + "x"));
		CHECK(fp("\n\n" + body) != fp("\n\n" + body2));
		CHECK(fp("not a header\r\n\r\n" + body) != fp("not a header!\r\n\r\n" + body));
		/* No separator at all */
		CHECK(fp(ids) != fp(ids + "X: 1\r\n"));
		/* A header block without any identity header: the whole input */
		CHECK(fp("Subject: a\r\n\r\n" + body) != fp("Subject: b\r\n\r\n" + body));
		/* Never zero, also for an empty message */
		CHECK(rspamd_message_fingerprint_seeded("", 0, seed, true) != 0);
		CHECK(rspamd_message_fingerprint("abc", 3, true) != 0);
	}

	TEST_CASE("fingerprint uses the shared seed when there is shared state")
	{
		struct rspamd_hang_blacklist *bl = rspamd_hang_blacklist_alloc();
		REQUIRE(bl != nullptr);
		auto *saved = rspamd_hang_blacklist_shared;

		rspamd_hang_blacklist_shared = nullptr;
		auto fixed = rspamd_message_fingerprint("From: a\n\nbody", 14, true);
		rspamd_hang_blacklist_shared = bl;
		auto shared = rspamd_message_fingerprint("From: a\n\nbody", 14, true);
		CHECK(shared == rspamd_message_fingerprint_seeded("From: a\n\nbody", 14, bl->seed, true));
		/* The seed is random: it is not the fixed one (2^-64 chance of a flake) */
		CHECK(shared != fixed);
		rspamd_hang_blacklist_shared = saved;
		rspamd_hang_blacklist_free(bl);
	}

	TEST_CASE("hang blacklist table")
	{
		struct rspamd_hang_blacklist *bl = rspamd_hang_blacklist_alloc();
		REQUIRE(bl != nullptr);

		/* NULL mapping and zero fingerprint never match */
		CHECK(rspamd_hang_blacklist_contains(nullptr, 5, 100) == false);
		CHECK(rspamd_hang_blacklist_contains(bl, 0, 100) == false);
		CHECK(rspamd_hang_blacklist_contains(bl, 5, 100) == false);

		rspamd_hang_blacklist_add(bl, 5, 200, 100);
		CHECK(rspamd_hang_blacklist_contains(bl, 5, 100));
		CHECK(rspamd_hang_blacklist_contains(bl, 5, 199));
		CHECK(rspamd_hang_blacklist_contains(bl, 5, 200) == false); /* expired */
		CHECK(rspamd_hang_blacklist_contains(bl, 6, 100) == false);

		/* Refresh in place: no second entry */
		rspamd_hang_blacklist_add(bl, 5, 300, 100);
		CHECK(rspamd_hang_blacklist_contains(bl, 5, 250));
		int used = 0;
		for (int i = 0; i < RSPAMD_HANG_BLACKLIST_SIZE; i++) {
			if (bl->entries[i].expiry != 0) used++;
		}
		CHECK(used == 1);

		/* Make the first entry long lived so that it is not the soonest to expire */
		rspamd_hang_blacklist_add(bl, 5, 9000, 100);

		/* Fill up: fingerprints 1000+i expire at 1000+i (i = 0..62) */
		for (int i = 0; i < RSPAMD_HANG_BLACKLIST_SIZE - 1; i++) {
			rspamd_hang_blacklist_add(bl, 1000 + i, 1000 + i, 100);
		}
		/* Full, nothing expired at now = 100: the soonest to expire (1000) goes */
		rspamd_hang_blacklist_add(bl, 7777, 5000, 100);
		CHECK(rspamd_hang_blacklist_contains(bl, 7777, 100));
		CHECK(rspamd_hang_blacklist_contains(bl, 1000, 100) == false);
		CHECK(rspamd_hang_blacklist_contains(bl, 1001, 100));
		CHECK(rspamd_hang_blacklist_contains(bl, 5, 100));

		/* An expired entry is replaced before any live one (now = 1010: 1000..1009 are expired) */
		rspamd_hang_blacklist_add(bl, 8888, 6000, 1010);
		CHECK(rspamd_hang_blacklist_contains(bl, 8888, 1010));
		CHECK(rspamd_hang_blacklist_contains(bl, 1002, 1000));
		int live_small = 0;
		for (int i = 1001; i < 1010; i++) {
			if (rspamd_hang_blacklist_contains(bl, i, 100)) live_small++;
		}
		CHECK(live_small == 8); /* exactly one of the expired ones was reused */
		CHECK(rspamd_hang_blacklist_contains(bl, 1010, 1000));

		/* Process wide check: no mapping means false */
		auto *saved = rspamd_hang_blacklist_shared;
		rspamd_hang_blacklist_shared = nullptr;
		CHECK(rspamd_hang_blacklist_is_blacklisted(5, 100) == false);
		rspamd_hang_blacklist_shared = bl;
		CHECK(rspamd_hang_blacklist_is_blacklisted(5, 100));
		rspamd_hang_blacklist_shared = saved;
		rspamd_hang_blacklist_free(bl);
	}

	TEST_CASE("hang strikes")
	{
		struct rspamd_hang_strikes st;
		memset(&st, 0, sizeof(st));
		unsigned int n = 0;
		const double window = 3600.0;

		/* Strike 1 does not blacklist, strike 2 within the window does */
		CHECK(rspamd_hang_strikes_record(&st, 42, 1000.0, 2, window, &n) == false);
		CHECK(n == 1);
		CHECK(rspamd_hang_strikes_record(&st, 42, 1100.0, 2, window, &n) == true);
		CHECK(n == 2);
		/* Forgotten after blacklisting: starts again */
		CHECK(rspamd_hang_strikes_record(&st, 42, 1200.0, 2, window, &n) == false);
		CHECK(n == 1);

		/* The previous strike is older than the window: restart at 1 */
		CHECK(rspamd_hang_strikes_record(&st, 43, 1000.0, 2, window, &n) == false);
		CHECK(rspamd_hang_strikes_record(&st, 43, 1000.0 + window + 1, 2, window, &n) == false);
		CHECK(n == 1);
		CHECK(rspamd_hang_strikes_record(&st, 43, 1000.0 + window + 2, 2, window, &n) == true);

		/* Different fingerprints do not add up */
		CHECK(rspamd_hang_strikes_record(&st, 50, 10.0, 2, window, &n) == false);
		CHECK(rspamd_hang_strikes_record(&st, 51, 11.0, 2, window, &n) == false);
		CHECK(n == 1);

		/* Disabled: nothing recorded, never blacklists */
		CHECK(rspamd_hang_strikes_record(&st, 60, 10.0, 0, window, &n) == false);
		CHECK(rspamd_hang_strikes_record(&st, 60, 11.0, 0, window, &n) == false);
		CHECK(n == 0);
		/* One strike needed: the first one blacklists */
		CHECK(rspamd_hang_strikes_record(&st, 61, 10.0, 1, window, &n) == true);
		/* Zero fingerprint is never recorded */
		CHECK(rspamd_hang_strikes_record(&st, 0, 10.0, 2, window, &n) == false);
		CHECK(n == 0);

		/* The table is bounded: overflowing it keeps working */
		struct rspamd_hang_strikes big;
		memset(&big, 0, sizeof(big));
		for (unsigned int i = 0; i < RSPAMD_HANG_STRIKES_MAX * 3; i++) {
			rspamd_hang_strikes_record(&big, 1000 + i, (double) i, 5, window, &n);
			CHECK(big.n <= RSPAMD_HANG_STRIKES_MAX);
		}
		/* Old entries are dropped once they are out of the window */
		rspamd_hang_strikes_record(&big, 999999, 10.0 * window, 5, window, &n);
		CHECK(big.n == 1);
	}
	TEST_CASE("hang strikes: window runs from the first strike")
	{
		struct rspamd_hang_strikes st;
		memset(&st, 0, sizeof(st));
		unsigned int n = 0;

		/* 3 strikes needed within 100 s of the first one */
		CHECK(rspamd_hang_strikes_record(&st, 9, 0.0, 3, 100.0, &n) == false);
		CHECK(rspamd_hang_strikes_record(&st, 9, 60.0, 3, 100.0, &n) == false);
		CHECK(n == 2);
		/* 120 s after the first strike, only 60 s after the previous one: a new series */
		CHECK(rspamd_hang_strikes_record(&st, 9, 120.0, 3, 100.0, &n) == false);
		CHECK(n == 1);
		CHECK(rspamd_hang_strikes_record(&st, 9, 150.0, 3, 100.0, &n) == false);
		CHECK(rspamd_hang_strikes_record(&st, 9, 200.0, 3, 100.0, &n) == true);
		CHECK(n == 3);
	}

	TEST_CASE("hang strikes: partial compaction keeps the fresh entries")
	{
		struct rspamd_hang_strikes st;
		memset(&st, 0, sizeof(st));
		unsigned int n = 0;
		const double window = 100.0;

		/* Fill the table: even fingerprints are old, odd ones are fresh */
		for (unsigned int i = 0; i < RSPAMD_HANG_STRIKES_MAX; i++) {
			rspamd_hang_strikes_record(&st, 1 + i, (i % 2 == 0) ? 0.0 : 950.0, 5, window, &n);
		}
		REQUIRE(st.n == RSPAMD_HANG_STRIKES_MAX);

		/* A new fingerprint at t = 1000: the old half is dropped, the fresh half stays */
		rspamd_hang_strikes_record(&st, 5000, 1000.0, 5, window, &n);
		CHECK(st.n == RSPAMD_HANG_STRIKES_MAX / 2 + 1);

		unsigned int fresh = 0, old = 0, added = 0;
		for (unsigned int i = 0; i < st.n; i++) {
			if (st.entries[i].fingerprint == 5000) {
				added++;
			}
			else if (st.entries[i].first == 950.0) {
				fresh++;
			}
			else {
				old++;
			}
		}
		CHECK(added == 1);
		CHECK(fresh == RSPAMD_HANG_STRIKES_MAX / 2);
		CHECK(old == 0);
		/* A kept entry still carries its count */
		CHECK(rspamd_hang_strikes_record(&st, 2, 1001.0, 5, window, &n) == false);
		CHECK(n == 2);
	}

	TEST_CASE("hang blacklist and strikes flush")
	{
		struct rspamd_hang_blacklist *bl = rspamd_hang_blacklist_alloc();
		REQUIRE(bl != nullptr);
		struct rspamd_hang_strikes st;
		memset(&st, 0, sizeof(st));
		unsigned int n = 0;

		CHECK(rspamd_hang_blacklist_flush(nullptr) == 0);
		CHECK(rspamd_hang_blacklist_flush(bl) == 0);

		rspamd_hang_blacklist_add(bl, 11, 500, 100);
		rspamd_hang_blacklist_add(bl, 12, 500, 100);
		rspamd_hang_strikes_record(&st, 21, 1.0, 3, 100.0, &n);
		rspamd_hang_strikes_record(&st, 22, 1.0, 3, 100.0, &n);
		rspamd_hang_strikes_record(&st, 23, 1.0, 3, 100.0, &n);

		CHECK(rspamd_hang_blacklist_flush(bl) == 2);
		CHECK(rspamd_hang_blacklist_contains(bl, 11, 100) == false);
		CHECK(rspamd_hang_blacklist_contains(bl, 12, 100) == false);
		CHECK(rspamd_hang_strikes_flush(&st) == 3);
		CHECK(st.n == 0);
		/* The strike counts start from scratch */
		CHECK(rspamd_hang_strikes_record(&st, 21, 2.0, 3, 100.0, &n) == false);
		CHECK(n == 1);
		/* The table is usable again */
		rspamd_hang_blacklist_add(bl, 13, 500, 100);
		CHECK(rspamd_hang_blacklist_contains(bl, 13, 100));
		rspamd_hang_blacklist_free(bl);
	}

	TEST_CASE("environmental stall decision")
	{
		const uint64_t fp = 0xabcdefULL;
		struct rspamd_hang_peer same = {RSPAMD_WORKER_PHASE_SYMBOL, fp, true};
		struct rspamd_hang_peer other = {RSPAMD_WORKER_PHASE_SYMBOL, fp + 1, true};
		struct rspamd_hang_peer idle = {RSPAMD_WORKER_PHASE_IDLE, 0, true};
		struct rspamd_hang_peer map = {RSPAMD_WORKER_PHASE_MAP, 0, true};
		struct rspamd_hang_peer periodic = {RSPAMD_WORKER_PHASE_PERIODIC, 0, true};
		struct rspamd_hang_peer connf = {RSPAMD_WORKER_PHASE_TASK_STAGE, 0, true};
		struct rspamd_hang_peer broken_other = {RSPAMD_WORKER_PHASE_SYMBOL, fp + 1, false};
		struct rspamd_hang_peer broken_idle = {RSPAMD_WORKER_PHASE_IDLE, 0, false};

		/* No other lost workers */
		CHECK(rspamd_hang_stall_is_environmental(fp, nullptr, 0) == false);
		/* The retry pattern: others stuck on the same message do not block the strike */
		struct rspamd_hang_peer only_same[] = {same, same};
		CHECK(rspamd_hang_stall_is_environmental(fp, only_same, 2) == false);
		/* A different message, idle, map, periodic and connection level stalls are environmental */
		CHECK(rspamd_hang_stall_is_environmental(fp, &other, 1));
		CHECK(rspamd_hang_stall_is_environmental(fp, &idle, 1));
		CHECK(rspamd_hang_stall_is_environmental(fp, &map, 1));
		CHECK(rspamd_hang_stall_is_environmental(fp, &periodic, 1));
		CHECK(rspamd_hang_stall_is_environmental(fp, &connf, 1));
		/* One environmental peer among same-message ones is enough */
		struct rspamd_hang_peer mixed[] = {same, other, same};
		CHECK(rspamd_hang_stall_is_environmental(fp, mixed, 3));
		/* Inconsistent snapshots say nothing */
		struct rspamd_hang_peer unknown[] = {broken_other, broken_idle, same};
		CHECK(rspamd_hang_stall_is_environmental(fp, unknown, 3) == false);
	}


	TEST_CASE("describe sanitizes untrusted bytes")
	{
		struct rspamd_worker_activity_copy a;
		char buf[160];

		memset(&a, 0, sizeof(a));
		a.phase = RSPAMD_WORKER_PHASE_SYMBOL;
		a.symbol_id = 12;
		strcpy(a.tag, "abc123");
		a.name[0] = 'F';
		a.name[1] = '\n';
		a.name[2] = '\x01';
		a.name[3] = 'O';
		rspamd_worker_activity_describe(&a, buf, sizeof(buf));
		CHECK(std::string(buf) == "symbol F??O (id 12), task abc123");

		a.symbol_id = -1;
		a.tag[0] = '\0';
		a.name[0] = '\0';
		rspamd_worker_activity_describe(&a, buf, sizeof(buf));
		CHECK(std::string(buf) == "symbol");

		/* Tiny buffer: truncated but terminated */
		char small[4];
		rspamd_worker_activity_describe(&a, small, sizeof(small));
		CHECK(std::string(small) == "sym");
	}
}

#endif
