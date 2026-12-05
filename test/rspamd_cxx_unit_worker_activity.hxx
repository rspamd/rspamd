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
		rspamd_worker_activity_enter(&sc, RSPAMD_WORKER_PHASE_SYMBOL, 1, "tag", "name");
		CHECK(sc.active == 0);
		rspamd_worker_activity_leave(&sc);
		{
			worker_activity_guard g(RSPAMD_WORKER_PHASE_MAP, -1, nullptr, "m");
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

		rspamd_worker_activity_enter(&outer, RSPAMD_WORKER_PHASE_SYMBOL, 7, "tag-a", "SYM_A");
		CHECK(rspamd_worker_activity_read(f.slot, &out));
		CHECK(out.phase == RSPAMD_WORKER_PHASE_SYMBOL);
		CHECK(out.symbol_id == 7);
		CHECK(std::string(out.tag) == "tag-a");
		CHECK(std::string(out.name) == "SYM_A");
		CHECK((out.seq & 1u) == 0);

		rspamd_worker_activity_enter(&inner, RSPAMD_WORKER_PHASE_SYMBOL_ASYNC, 9, "tag-b", "SYM_B");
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
			worker_activity_guard g1(RSPAMD_WORKER_PHASE_TASK_STAGE, -1, "t", "filters");
			{
				worker_activity_guard g2(RSPAMD_WORKER_PHASE_MAP, -1, nullptr, "mymap");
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

		rspamd_worker_activity_enter(&sc, RSPAMD_WORKER_PHASE_SYMBOL, 1, long_tag.c_str(), long_name.c_str());
		/* Check the raw slot too: the writer must terminate on its own */
		CHECK(f.slot->name[RSPAMD_WORKER_ACTIVITY_NAME_LEN - 1] == '\0');
		CHECK(f.slot->tag[RSPAMD_WORKER_ACTIVITY_TAG_LEN - 1] == '\0');
		rspamd_worker_activity_read(f.slot, &out);
		CHECK(strlen(out.name) == RSPAMD_WORKER_ACTIVITY_NAME_LEN - 1);
		CHECK(strlen(out.tag) == RSPAMD_WORKER_ACTIVITY_TAG_LEN - 1);
		CHECK(std::string(out.name) == std::string(RSPAMD_WORKER_ACTIVITY_NAME_LEN - 1, 'n'));
		CHECK(std::string(out.tag) == std::string(RSPAMD_WORKER_ACTIVITY_TAG_LEN - 1, 't'));

		/* A shorter name afterwards leaves no tail of the previous one */
		struct rspamd_worker_activity_scope sc2;
		rspamd_worker_activity_scope_init(&sc2);
		rspamd_worker_activity_enter(&sc2, RSPAMD_WORKER_PHASE_MAP, -1, nullptr, "ab");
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
		CHECK(out.tag[RSPAMD_WORKER_ACTIVITY_TAG_LEN - 1] == '\0');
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
		rspamd_worker_activity_enter(&outer, RSPAMD_WORKER_PHASE_SYMBOL, 1, "t1", "A");
		/* "main" requests the abort while the worker is inside nested scopes */
		rspamd_worker_activity_request_abort(f.slot);
		CHECK(rspamd_worker_activity_abort_requested(f.slot));
		rspamd_worker_activity_enter(&inner, RSPAMD_WORKER_PHASE_SYMBOL_ASYNC, 2, "t2", "B");
		CHECK(rspamd_worker_activity_abort_requested(f.slot));
		rspamd_worker_activity_leave(&inner);
		CHECK(rspamd_worker_activity_abort_requested(f.slot));
		rspamd_worker_activity_leave(&outer);
		CHECK(rspamd_worker_activity_abort_requested(f.slot));

		/* The reader and describe ignore it */
		CHECK(rspamd_worker_activity_read(f.slot, &out));
		CHECK(out.abort_requested == 0);
		rspamd_worker_activity_read_describe(f.slot, buf, sizeof(buf));
		CHECK(std::string(buf) == "idle/unknown");

		/* Releasing nothing: a NULL slot request is a no-op */
		rspamd_worker_activity_request_abort(nullptr);
	}

	TEST_CASE("fresh slot describes as idle without an id")
	{
		activity_slot_fixture f;
		char buf[160];

		CHECK(f.slot->symbol_id == -1);
		rspamd_worker_activity_read_describe(f.slot, buf, sizeof(buf));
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
		rspamd_worker_activity_read_describe(f.slot, buf, sizeof(buf));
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
			rspamd_worker_activity_enter(&sc, RSPAMD_WORKER_PHASE_MAP, -1, nullptr, "child");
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
				char tag[RSPAMD_WORKER_ACTIVITY_TAG_LEN];
				struct rspamd_worker_activity_scope sc;

				/* name, tag and id all derive from i; fill them to the limit */
				snprintf(name, sizeof(name), "n%0*d", RSPAMD_WORKER_ACTIVITY_NAME_LEN - 3, i);
				snprintf(tag, sizeof(tag), "t%0*d", RSPAMD_WORKER_ACTIVITY_TAG_LEN - 2, i);
				rspamd_worker_activity_scope_init(&sc);
				rspamd_worker_activity_enter(&sc, RSPAMD_WORKER_PHASE_SYMBOL, i, tag, name);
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
					char tag[RSPAMD_WORKER_ACTIVITY_TAG_LEN];

					snprintf(name, sizeof(name), "n%0*d", RSPAMD_WORKER_ACTIVITY_NAME_LEN - 3, id);
					snprintf(tag, sizeof(tag), "t%0*d", RSPAMD_WORKER_ACTIVITY_TAG_LEN - 2, id);

					if (std::string(out.name) != name || std::string(out.tag) != tag) {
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
