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
#include <cmath>
#include <string>
#include <cstdint>
#include <unistd.h>
#include <poll.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <atomic>
#include <chrono>
#include <thread>
#include <vector>
#include "libserver/worker_activity.h"
#include "lua/lua_common.h"
#include "libserver/worker_util.h"

extern "C" {
#include "libserver/logger/logger_private.h"
}


namespace {
unsigned int
hang_real_entries(const struct rspamd_hang_blacklist *bl)
{
	unsigned int n = 0;

	for (const auto &e: bl->entries) {
		n += e.fingerprint != 0;
	}

	return n;
}

unsigned int
hang_real_strikes(const struct rspamd_hang_blacklist *bl)
{
	unsigned int n = 0;

	for (const auto &e: bl->strikes) {
		n += e.fingerprint != 0;
	}

	return n;
}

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

	/* What a process has logged, how it died, and whether its worker is dead as well */
	struct crash_result {
		std::string log;
		int status = 0;
		bool worker_died = false;
	};

	/* A page that cannot be read or written */
	static auto bad_page() -> void *
	{
		return mmap(nullptr, 65536, PROT_NONE, MAP_PRIVATE | MAP_ANON, -1, 0);
	}

	/* Crashes a main process with one worker (or a bad pointer to it); it logs by `log_fn` */
	static auto crash_main_process(decltype(rspamd_logger_funcs::log) log_fn, int *log_fd,
								   bool bad_worker = false) -> crash_result
	{
		crash_result res;
		int out[2], alive[2];

		REQUIRE(pipe(out) == 0);
		REQUIRE(pipe(alive) == 0);
		const auto pid = fork();
		REQUIRE(pid != -1);

		if (pid == 0) {
			struct rspamd_main srv{};
			struct rspamd_worker worker{};
			struct rspamd_logger_s logger{};
			struct rlimit no_core{};

			setrlimit(RLIMIT_CORE, &no_core);
			close(out[0]);
			close(alive[0]);
			/* A crash that never ends is an error, not a hang of the test */
			alarm(30);
			/* The test runner has its own handler, the worker must not inherit it */
			signal(SIGTERM, SIG_DFL);
			worker.pid = fork();

			if (worker.pid == -1) {
				/* It would be kill(-1) */
				_exit(1);
			}

			if (worker.pid == 0) {
				close(out[1]);
				alarm(30);
				pause();
				_exit(0);
			}

			close(alive[1]);
			*log_fd = out[1];
			logger.log_level = G_LOG_LEVEL_DEBUG;
			logger.process_type = "main";
			logger.pid = getpid();
			logger.ops.log = log_fn;
			rspamd_log_set_default_logger(&logger);
			srv.pid = getpid();
			srv.workers = g_hash_table_new(g_direct_hash, g_direct_equal);
			g_hash_table_insert(srv.workers, GSIZE_TO_POINTER(worker.pid),
								bad_worker ? bad_page() : &worker);
			rspamd_set_crash_handler(&srv);
			raise(SIGSEGV);
			_exit(0);
		}

		close(out[1]);
		close(alive[1]);

		char buf[4096];
		ssize_t r;

		/* Do not collect gigabytes of repeated reports */
		while (res.log.size() < 1024 * 1024 && (r = read(out[0], buf, sizeof(buf))) > 0) {
			res.log.append(buf, r);
		}

		if (res.log.size() >= 1024 * 1024) {
			kill(pid, SIGKILL);
		}

		close(out[0]);
		REQUIRE(waitpid(pid, &res.status, 0) == pid);

		/* The other end is closed when the worker is dead */
		struct pollfd pfd{
			alive[0], POLLIN, 0};
		res.worker_died = poll(&pfd, 1, 5000) == 1;
		close(alive[0]);

		return res;
	}

	static int crash_log_fd = -1;

	static bool crash_log_line(const char *, const char *, const char *, int,
							   const char *message, gsize mlen, rspamd_logger_t *, gpointer)
	{
		return write(crash_log_fd, message, mlen) > 0 && write(crash_log_fd, "\n", 1) > 0;
	}

	TEST_CASE("crash is reported once and kills with the same signal")
	{
		const auto res = crash_main_process(crash_log_line, &crash_log_fd);

		const std::string first = "caught fatal signal", last = "please see Rspamd FAQ";
		CHECK(res.log.find(first) == 0);
		CHECK(res.log.rfind(first) == 0);
		CHECK(res.log.find(last) != std::string::npos);
		CHECK(WIFSIGNALED(res.status));
		CHECK(WTERMSIG(res.status) == SIGSEGV);
		CHECK(res.worker_died);
	}

	TEST_CASE("crash of the crash report is not reported again")
	{
		/* As if the heap was broken: whatever the report does ends in abort() */
		const auto res = crash_main_process([](const char *, const char *, const char *, int,
											   const char *, gsize, rspamd_logger_t *, gpointer) -> bool {
			if (write(crash_log_fd, "x", 1) == 1) {
				abort();
			}
			return false;
		},
											&crash_log_fd);

		CHECK(res.log == "x");
		CHECK(WIFSIGNALED(res.status));
		CHECK(WTERMSIG(res.status) == SIGABRT);
		CHECK(res.worker_died);
	}

	TEST_CASE("crash of the crash report by the same signal")
	{
		/* The handler must be entered again, otherwise the worker is not stopped */
		const auto res = crash_main_process([](const char *, const char *, const char *, int,
											   const char *, gsize, rspamd_logger_t *, gpointer) -> bool {
			if (write(crash_log_fd, "x", 1) == 1) {
				*(volatile char *) bad_page() = 1;
			}
			return false;
		},
											&crash_log_fd);

		CHECK(res.log == "x");
		CHECK(WIFSIGNALED(res.status));
		/* Darwin has SIGBUS for that */
		CHECK((WTERMSIG(res.status) == SIGSEGV || WTERMSIG(res.status) == SIGBUS));
		CHECK(res.worker_died);
	}

	TEST_CASE("crash after the crash report does not lose or repeat it")
	{
		const auto res = crash_main_process(crash_log_line, &crash_log_fd, true);

		const std::string first = "caught fatal signal", last = "please see Rspamd FAQ";
		CHECK(res.log.find(first) == 0);
		CHECK(res.log.rfind(first) == 0);
		CHECK(res.log.find(last) != std::string::npos);
		CHECK(WIFSIGNALED(res.status));
		CHECK((WTERMSIG(res.status) == SIGSEGV || WTERMSIG(res.status) == SIGBUS));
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

		rspamd_hang_blacklist_add(bl, 5, 200, 100, RSPAMD_HANG_NO_PROBE);
		CHECK(rspamd_hang_blacklist_contains(bl, 5, 100));
		CHECK(rspamd_hang_blacklist_contains(bl, 5, 199));
		CHECK(rspamd_hang_blacklist_contains(bl, 5, 200) == false); /* expired */
		CHECK(rspamd_hang_blacklist_contains(bl, 6, 100) == false);

		/* Refresh in place: no second entry */
		rspamd_hang_blacklist_add(bl, 5, 300, 100, RSPAMD_HANG_NO_PROBE);
		CHECK(rspamd_hang_blacklist_contains(bl, 5, 250));
		int used = 0;
		for (int i = 0; i < RSPAMD_HANG_BLACKLIST_SIZE; i++) {
			if (bl->entries[i].fingerprint != 0) used++;
		}
		CHECK(used == 1);
		CHECK(bl->live_entries == 1);

		/* Make the first entry long lived so that it is not the soonest to expire */
		rspamd_hang_blacklist_add(bl, 5, 9000, 100, RSPAMD_HANG_NO_PROBE);

		/* Fill up: fingerprints 1000+i expire at 1000+i (i = 0..62) */
		for (int i = 0; i < RSPAMD_HANG_BLACKLIST_SIZE - 1; i++) {
			rspamd_hang_blacklist_add(bl, 1000 + i, 1000 + i, 100, RSPAMD_HANG_NO_PROBE);
		}
		CHECK(bl->live_entries == RSPAMD_HANG_BLACKLIST_SIZE);
		/* Full, nothing expired at now = 100: the soonest to expire (1000) goes */
		rspamd_hang_blacklist_add(bl, 7777, 5000, 100, RSPAMD_HANG_NO_PROBE);
		CHECK(rspamd_hang_blacklist_contains(bl, 7777, 100));
		CHECK(rspamd_hang_blacklist_contains(bl, 1000, 100) == false);
		CHECK(rspamd_hang_blacklist_contains(bl, 1001, 100));
		CHECK(rspamd_hang_blacklist_contains(bl, 5, 100));
		CHECK(bl->live_entries == RSPAMD_HANG_BLACKLIST_SIZE);

		/* An expired entry is replaced before any live one (now = 1010: 1000..1009 are expired) */
		rspamd_hang_blacklist_add(bl, 8888, 6000, 1010, RSPAMD_HANG_NO_PROBE);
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
		struct rspamd_hang_blacklist *st = rspamd_hang_blacklist_alloc();
		REQUIRE(st != nullptr);
		unsigned int n = 0;
		const double window = 3600.0;

		/* Strike 1 does not blacklist, strike 2 within the window does */
		CHECK(rspamd_hang_strikes_record(st, 42, 1000.0, 2, window, &n) == false);
		CHECK(n == 1);
		CHECK(rspamd_hang_strikes_record(st, 42, 1100.0, 2, window, &n) == true);
		CHECK(n == 2);
		CHECK(st->live_strikes == 0); /* the record is gone */
		/* Forgotten after blacklisting: starts again */
		CHECK(rspamd_hang_strikes_record(st, 42, 1200.0, 2, window, &n) == false);
		CHECK(n == 1);

		/* The previous strike is older than the window: restart at 1 */
		CHECK(rspamd_hang_strikes_record(st, 43, 1000.0, 2, window, &n) == false);
		CHECK(rspamd_hang_strikes_record(st, 43, 1000.0 + window + 1, 2, window, &n) == false);
		CHECK(n == 1);
		CHECK(rspamd_hang_strikes_record(st, 43, 1000.0 + window + 2, 2, window, &n) == true);

		/* Different fingerprints do not add up */
		CHECK(rspamd_hang_strikes_record(st, 50, 10.0, 2, window, &n) == false);
		CHECK(rspamd_hang_strikes_record(st, 51, 11.0, 2, window, &n) == false);
		CHECK(n == 1);

		/* Disabled: nothing recorded, never blacklists */
		CHECK(rspamd_hang_strikes_record(st, 60, 10.0, 0, window, &n) == false);
		CHECK(rspamd_hang_strikes_record(st, 60, 11.0, 0, window, &n) == false);
		CHECK(n == 0);
		/* One strike needed: the first one blacklists */
		CHECK(rspamd_hang_strikes_record(st, 61, 10.0, 1, window, &n) == true);
		/* Zero fingerprint is never recorded */
		CHECK(rspamd_hang_strikes_record(st, 0, 10.0, 2, window, &n) == false);
		CHECK(n == 0);
		CHECK(rspamd_hang_strikes_record(nullptr, 7, 10.0, 2, window, &n) == false);
		rspamd_hang_blacklist_free(st);

		/* The table is bounded: overflowing it keeps working */
		struct rspamd_hang_blacklist *big = rspamd_hang_blacklist_alloc();
		REQUIRE(big != nullptr);
		for (unsigned int i = 0; i < RSPAMD_HANG_STRIKES_MAX * 3; i++) {
			rspamd_hang_strikes_record(big, 1000 + i, (double) i, 5, window, &n);
			CHECK(big->live_strikes <= RSPAMD_HANG_STRIKES_MAX);
		}
		CHECK(big->live_strikes == RSPAMD_HANG_STRIKES_MAX);
		/*
		 * The newest MAX records survive (fingerprints 1000+512 .. 1000+767, all
		 * strike 1 at t < 768), the older ones were evicted. A second strike at
		 * t = 800 (within the window of every first strike) counts as 2 only if the
		 * record survived; a record that was evicted starts again at 1.
		 */
		const unsigned int first_kept = RSPAMD_HANG_STRIKES_MAX * 3 - RSPAMD_HANG_STRIKES_MAX;
		CHECK(rspamd_hang_strikes_record(big, 1000 + first_kept, 800.0, 5, window, &n) == false);
		CHECK(n == 2); /* the oldest survivor */
		CHECK(rspamd_hang_strikes_record(big, 1000 + first_kept - 1, 800.0, 5, window, &n) == false);
		CHECK(n == 1); /* the newest evicted one */
		CHECK(rspamd_hang_strikes_record(big, 1000, 800.0, 5, window, &n) == false);
		CHECK(n == 1); /* the very first one */
		CHECK(rspamd_hang_strikes_record(big, 1000 + RSPAMD_HANG_STRIKES_MAX * 3 - 1, 800.0, 5, window, &n) == false);
		CHECK(n == 2); /* the newest one */
		/* Old entries are dropped once they are out of the window */
		rspamd_hang_strikes_record(big, 999999, 10.0 * window, 5, window, &n);
		CHECK(big->live_strikes == 1);
		rspamd_hang_blacklist_free(big);
	}

	TEST_CASE("hang strikes: eviction picks the oldest last strike")
	{
		struct rspamd_hang_blacklist *st = rspamd_hang_blacklist_alloc();
		REQUIRE(st != nullptr);
		unsigned int n = 0;

		/* All fresh (window is huge); fingerprint 1 is the oldest, then it gets a strike */
		for (unsigned int i = 0; i < RSPAMD_HANG_STRIKES_MAX; i++) {
			rspamd_hang_strikes_record(st, 1 + i, 10.0 + i, 5, 1e9, &n);
		}
		/* fingerprint 1 gets a fresh strike: fingerprint 2 is now the oldest by last strike */
		rspamd_hang_strikes_record(st, 1, 5000.0, 5, 1e9, &n);
		CHECK(n == 2);
		rspamd_hang_strikes_record(st, 9999, 6000.0, 5, 1e9, &n);
		CHECK(st->live_strikes == RSPAMD_HANG_STRIKES_MAX);

		bool has1 = false, has2 = false, has9999 = false;
		for (const auto &e: st->strikes) {
			has1 |= e.fingerprint == 1;
			has2 |= e.fingerprint == 2;
			has9999 |= e.fingerprint == 9999;
		}
		CHECK(has1);
		CHECK(has2 == false);
		CHECK(has9999);
		rspamd_hang_blacklist_free(st);
	}

	TEST_CASE("hang strikes: window runs from the first strike")
	{
		struct rspamd_hang_blacklist *st = rspamd_hang_blacklist_alloc();
		REQUIRE(st != nullptr);
		unsigned int n = 0;

		/* 3 strikes needed within 100 s of the first one */
		CHECK(rspamd_hang_strikes_record(st, 9, 0.0, 3, 100.0, &n) == false);
		CHECK(rspamd_hang_strikes_record(st, 9, 60.0, 3, 100.0, &n) == false);
		CHECK(n == 2);
		/* 120 s after the first strike, only 60 s after the previous one: a new series */
		CHECK(rspamd_hang_strikes_record(st, 9, 120.0, 3, 100.0, &n) == false);
		CHECK(n == 1);
		CHECK(rspamd_hang_strikes_record(st, 9, 150.0, 3, 100.0, &n) == false);
		CHECK(rspamd_hang_strikes_record(st, 9, 200.0, 3, 100.0, &n) == true);
		CHECK(n == 3);
		rspamd_hang_blacklist_free(st);
	}

	TEST_CASE("hang strikes: dropping stale records keeps the fresh entries")
	{
		struct rspamd_hang_blacklist *st = rspamd_hang_blacklist_alloc();
		REQUIRE(st != nullptr);
		unsigned int n = 0;
		const double window = 100.0;

		/* Fill the table: even fingerprints are old, odd ones are fresh */
		for (unsigned int i = 0; i < RSPAMD_HANG_STRIKES_MAX; i++) {
			rspamd_hang_strikes_record(st, 1 + i, (i % 2 == 0) ? 0.0 : 950.0, 5, window, &n);
		}
		REQUIRE(st->live_strikes == RSPAMD_HANG_STRIKES_MAX);

		/* A new fingerprint at t = 1000: the old half is dropped, the fresh half stays */
		rspamd_hang_strikes_record(st, 5000, 1000.0, 5, window, &n);
		CHECK(st->live_strikes == RSPAMD_HANG_STRIKES_MAX / 2 + 1);

		unsigned int fresh = 0, old = 0, added = 0, live = 0;
		for (const auto &e: st->strikes) {
			if (e.fingerprint == 0) {
				continue;
			}
			live++;
			if (e.fingerprint == 5000) {
				added++;
			}
			else if (e.first == 950.0) {
				fresh++;
			}
			else {
				old++;
			}
		}
		CHECK(live == st->live_strikes);
		CHECK(added == 1);
		CHECK(fresh == RSPAMD_HANG_STRIKES_MAX / 2);
		CHECK(old == 0);
		/* A kept entry still carries its count */
		CHECK(rspamd_hang_strikes_record(st, 2, 1001.0, 5, window, &n) == false);
		CHECK(n == 2);
		rspamd_hang_blacklist_free(st);
	}

	TEST_CASE("hang blacklist and strikes flush")
	{
		struct rspamd_hang_blacklist *bl = rspamd_hang_blacklist_alloc();
		REQUIRE(bl != nullptr);
		unsigned int n = 0;

		CHECK(rspamd_hang_blacklist_flush(nullptr) == 0);
		CHECK(rspamd_hang_strikes_flush(nullptr) == 0);
		CHECK(rspamd_hang_blacklist_flush(bl) == 0);

		rspamd_hang_blacklist_add(bl, 11, 500, 100, 200);
		rspamd_hang_blacklist_add(bl, 12, 500, 100, 200);
		rspamd_hang_strikes_record(bl, 21, 1.0, 3, 100.0, &n);
		rspamd_hang_strikes_record(bl, 22, 1.0, 3, 100.0, &n);
		rspamd_hang_strikes_record(bl, 23, 1.0, 3, 100.0, &n);

		CHECK(rspamd_hang_blacklist_flush(bl) == 2);
		CHECK(rspamd_hang_blacklist_contains(bl, 11, 100) == false);
		CHECK(rspamd_hang_blacklist_contains(bl, 12, 100) == false);
		CHECK(rspamd_hang_strikes_flush(bl) == 3);
		CHECK(rspamd_hang_state_has_entries(bl) == false);
		/* The strike counts start from scratch */
		CHECK(rspamd_hang_strikes_record(bl, 21, 2.0, 3, 100.0, &n) == false);
		CHECK(n == 1);
		/* The table is usable again */
		rspamd_hang_blacklist_add(bl, 13, 500, 100, 200);
		CHECK(rspamd_hang_blacklist_contains(bl, 13, 100));
		rspamd_hang_blacklist_free(bl);
	}

	TEST_CASE("hang blacklist probe: claim, doubling, expiry, disabled")
	{
		struct rspamd_hang_blacklist *bl = rspamd_hang_blacklist_alloc();
		REQUIRE(bl != nullptr);
		unsigned int pr = 0;
		const uint64_t fp = 0x1234;
		const uint64_t interval = 600;

		/* Empty table, NULL, zero fingerprint: clean, and *probes is zeroed */
		pr = 77;
		CHECK(rspamd_hang_blacklist_check(bl, fp, 1000, interval, &pr) == RSPAMD_HANG_CHECK_CLEAN);
		CHECK(pr == 0);
		CHECK(rspamd_hang_blacklist_check(nullptr, fp, 1000, interval, &pr) == RSPAMD_HANG_CHECK_CLEAN);
		CHECK(rspamd_hang_blacklist_check(bl, 0, 1000, interval, &pr) == RSPAMD_HANG_CHECK_CLEAN);

		/* Blacklisted at t = 1000 for a day, first probe in 10 min */
		rspamd_hang_blacklist_add(bl, fp, 1000 + 86400, 1000, 1000 + interval);
		CHECK(rspamd_hang_blacklist_check(bl, fp, 1000, interval, &pr) == RSPAMD_HANG_CHECK_BLOCKED);
		CHECK(rspamd_hang_blacklist_check(bl, fp, 1599, interval, &pr) == RSPAMD_HANG_CHECK_BLOCKED);
		CHECK(rspamd_hang_blacklist_check(bl, 0x999, 1700, interval, &pr) == RSPAMD_HANG_CHECK_CLEAN);

		/* First probe: the wait doubles, 10 -> 20 min; a second caller does not get it */
		CHECK(rspamd_hang_blacklist_check(bl, fp, 1600, interval, &pr) == RSPAMD_HANG_CHECK_PROBE);
		CHECK(pr == 1);
		CHECK(bl->entries[0].next_probe == 1600 + 2 * interval);
		CHECK(rspamd_hang_blacklist_check(bl, fp, 1600, interval, &pr) == RSPAMD_HANG_CHECK_BLOCKED);
		CHECK(rspamd_hang_blacklist_contains(bl, fp, 1600)); /* still blacklisted */

		/* Second probe: 20 -> 40 min */
		uint64_t t2 = 1600 + 2 * interval;
		CHECK(rspamd_hang_blacklist_check(bl, fp, t2 - 1, interval, &pr) == RSPAMD_HANG_CHECK_BLOCKED);
		CHECK(rspamd_hang_blacklist_check(bl, fp, t2, interval, &pr) == RSPAMD_HANG_CHECK_PROBE);
		CHECK(pr == 2);
		CHECK(bl->entries[0].next_probe == t2 + 4 * interval);
		CHECK(bl->entries[0].probes == 2);

		/* Third: 40 -> 80 min */
		uint64_t t3 = t2 + 4 * interval;
		CHECK(rspamd_hang_blacklist_check(bl, fp, t3 + 5, interval, &pr) == RSPAMD_HANG_CHECK_PROBE);
		CHECK(pr == 3);
		CHECK(bl->entries[0].next_probe == t3 + 5 + 8 * interval);

		/* Probing disabled in the config of the caller */
		CHECK(rspamd_hang_blacklist_check(bl, fp, 80000, 0, &pr) == RSPAMD_HANG_CHECK_BLOCKED);
		CHECK(rspamd_hang_blacklist_flush(bl) == 1);

		/* Disabled by main: no next probe, whatever the time */
		rspamd_hang_blacklist_add(bl, fp, 1000 + 86400, 1000, RSPAMD_HANG_NO_PROBE);
		CHECK(rspamd_hang_blacklist_check(bl, fp, 1000 + 86399, interval, &pr) == RSPAMD_HANG_CHECK_BLOCKED);
		CHECK(rspamd_hang_blacklist_flush(bl) == 1);

		/* A probe is allowed while the entry is live, even if the next one falls after the expiry */
		rspamd_hang_blacklist_add(bl, fp, 1000 + 3000, 1000, 1000 + interval);
		/* t = 1600: next 1600 + 1200 = 2800 < 4000 */
		CHECK(rspamd_hang_blacklist_check(bl, fp, 1600, interval, &pr) == RSPAMD_HANG_CHECK_PROBE);
		/* t = 2800: next 2800 + 2400 = 5200 > 4000: still a probe (the last one) */
		CHECK(rspamd_hang_blacklist_check(bl, fp, 2800, interval, &pr) == RSPAMD_HANG_CHECK_PROBE);
		CHECK(pr == 2);
		CHECK(bl->entries[0].next_probe == 5200);
		/* Nothing is due before the expiry, and then the entry is gone */
		CHECK(rspamd_hang_blacklist_check(bl, fp, 3999, interval, &pr) == RSPAMD_HANG_CHECK_BLOCKED);
		CHECK(rspamd_hang_blacklist_check(bl, fp, 4000, interval, &pr) == RSPAMD_HANG_CHECK_CLEAN); /* expired */
		CHECK(rspamd_hang_blacklist_check(bl, fp, 5200, interval, &pr) == RSPAMD_HANG_CHECK_CLEAN);

		/* A ttl shorter than 3 intervals still gets its probe */
		rspamd_hang_blacklist_flush(bl);
		rspamd_hang_blacklist_add(bl, fp, 1000 + 1000, 1000, 1000 + interval);
		CHECK(rspamd_hang_blacklist_check(bl, fp, 1599, interval, &pr) == RSPAMD_HANG_CHECK_BLOCKED);
		CHECK(rspamd_hang_blacklist_check(bl, fp, 1600, interval, &pr) == RSPAMD_HANG_CHECK_PROBE);
		CHECK(rspamd_hang_blacklist_check(bl, fp, 1601, interval, &pr) == RSPAMD_HANG_CHECK_BLOCKED);
		/* The first probe due exactly at the last second of the entry */
		rspamd_hang_blacklist_flush(bl);
		rspamd_hang_blacklist_add(bl, fp, 1600 + 1, 1000, 1600);
		CHECK(rspamd_hang_blacklist_check(bl, fp, 1600, interval, &pr) == RSPAMD_HANG_CHECK_PROBE);

		/* A huge interval does not overflow: the next probe saturates (never) */
		rspamd_hang_blacklist_flush(bl);
		rspamd_hang_blacklist_add(bl, fp, UINT64_MAX - 1, 1000, 1000);
		CHECK(rspamd_hang_blacklist_check(bl, fp, 1000, UINT64_MAX / 2, &pr) == RSPAMD_HANG_CHECK_PROBE);
		CHECK(bl->entries[0].next_probe == UINT64_MAX);
		CHECK(rspamd_hang_blacklist_check(bl, fp, 1000000, UINT64_MAX / 2, &pr) == RSPAMD_HANG_CHECK_BLOCKED);
		rspamd_hang_blacklist_free(bl);
	}

	TEST_CASE("hang probe interval helper rounds sub-second values up")
	{
		CHECK(rspamd_hang_probe_interval(0.0) == 0);
		CHECK(rspamd_hang_probe_interval(-5.0) == 0);
		CHECK(rspamd_hang_probe_interval(std::nan("")) == 0);
		CHECK(rspamd_hang_probe_interval(0.001) == 1);
		CHECK(rspamd_hang_probe_interval(0.5) == 1);
		CHECK(rspamd_hang_probe_interval(0.999) == 1);
		CHECK(rspamd_hang_probe_interval(1.0) == 1);
		CHECK(rspamd_hang_probe_interval(1.9) == 1);
		CHECK(rspamd_hang_probe_interval(600.0) == 600);
		CHECK(rspamd_hang_probe_interval(1e300) == 1000000000000ULL);
		CHECK(rspamd_hang_probe_interval(INFINITY) == 1000000000000ULL);

		/* A sub-second interval still probes */
		struct rspamd_hang_blacklist *bl = rspamd_hang_blacklist_alloc();
		REQUIRE(bl != nullptr);
		unsigned int pr = 0;
		rspamd_hang_blacklist_add(bl, 3, 100000, 1000, 1001);
		CHECK(rspamd_hang_blacklist_check(bl, 3, 1001, rspamd_hang_probe_interval(0.3), &pr) == RSPAMD_HANG_CHECK_PROBE);
		CHECK(bl->entries[0].next_probe == 1001 + 2);
		rspamd_hang_blacklist_free(bl);
	}

	TEST_CASE("hang blacklist probe: only one of many racers wins")
	{
		struct rspamd_hang_blacklist *bl = rspamd_hang_blacklist_alloc();
		REQUIRE(bl != nullptr);
		const int nthreads = 8;

		for (int round = 0; round < 200; round++) {
			uint64_t fp = 0x5000 + round;

			rspamd_hang_blacklist_add(bl, fp, 1000000, 1000, 1600);

			std::atomic<int> ready{0};
			std::atomic<int> winners{0}, blocked{0};
			std::vector<std::thread> threads;

			for (int t = 0; t < nthreads; t++) {
				threads.emplace_back([&]() {
					ready++;
					while (ready.load() < nthreads) {
					}
					unsigned int pr = 0;
					auto r = rspamd_hang_blacklist_check(bl, fp, 1600, 600, &pr);
					if (r == RSPAMD_HANG_CHECK_PROBE) {
						winners++;
					}
					else if (r == RSPAMD_HANG_CHECK_BLOCKED) {
						blocked++;
					}
				});
			}
			for (auto &th: threads) {
				th.join();
			}

			CHECK(winners.load() == 1);
			CHECK(blocked.load() == nthreads - 1);
			rspamd_hang_blacklist_flush(bl);
		}
		rspamd_hang_blacklist_free(bl);
	}

	TEST_CASE("hang blacklist refresh keeps the probe schedule")
	{
		struct rspamd_hang_blacklist *bl = rspamd_hang_blacklist_alloc();
		REQUIRE(bl != nullptr);
		unsigned int pr = 0;
		uint64_t np = 0;
		unsigned int probes = 99;

		/* Nothing to refresh */
		CHECK(rspamd_hang_blacklist_refresh(bl, 7, 5000, 1000, &np, &probes) == false);
		CHECK(rspamd_hang_blacklist_refresh(nullptr, 7, 5000, 1000, &np, &probes) == false);

		rspamd_hang_blacklist_add(bl, 7, 5000, 1000, 1600);
		CHECK(rspamd_hang_blacklist_check(bl, 7, 1600, 600, &pr) == RSPAMD_HANG_CHECK_PROBE);

		/* The probe hung again: expiry moves, the schedule and the counter stay */
		CHECK(rspamd_hang_blacklist_refresh(bl, 7, 90000, 1700, &np, &probes));
		CHECK(np == 2800);
		CHECK(probes == 1);
		CHECK(rspamd_hang_blacklist_contains(bl, 7, 80000));
		CHECK(bl->entries[0].next_probe == 2800);
		CHECK(bl->entries[0].probes == 1);

		/* add() of a live fingerprint is a refresh too, whatever next_probe it is given */
		rspamd_hang_blacklist_add(bl, 7, 95000, 1700, 1700 + 600);
		CHECK(bl->entries[0].next_probe == 2800);
		CHECK(bl->entries[0].probes == 1);
		CHECK(rspamd_hang_blacklist_contains(bl, 7, 94000));
		CHECK(bl->live_entries == 1);

		/* Refresh with NULL outputs works; an expired entry is not refreshed */
		CHECK(rspamd_hang_blacklist_refresh(bl, 7, 99000, 1800, nullptr, nullptr));
		CHECK(rspamd_hang_blacklist_refresh(bl, 7, 199000, 99000, nullptr, nullptr) == false);

		/* The expired entry of the same message starts a fresh schedule in place */
		rspamd_hang_blacklist_add(bl, 7, 300000, 100000, 100600);
		CHECK(bl->entries[0].next_probe == 100600);
		CHECK(bl->entries[0].probes == 0);
		CHECK(bl->live_entries == 1);
		rspamd_hang_blacklist_free(bl);
	}

	TEST_CASE("hang state: clear by fingerprint")
	{
		struct rspamd_hang_blacklist *bl = rspamd_hang_blacklist_alloc();
		REQUIRE(bl != nullptr);
		unsigned int nbl = 99, ns = 99, n = 0;

		/* Nothing there: no work, zeroed outputs */
		CHECK(rspamd_hang_state_clear(bl, 10, &nbl, &ns) == false);
		CHECK(nbl == 0);
		CHECK(ns == 0);
		CHECK(rspamd_hang_state_clear(nullptr, 10, &nbl, &ns) == false);
		CHECK(rspamd_hang_state_clear(bl, 0, nullptr, nullptr) == false);

		rspamd_hang_blacklist_add(bl, 10, 5000, 100, 700);
		rspamd_hang_blacklist_add(bl, 11, 5000, 100, 700);
		rspamd_hang_strikes_record(bl, 10, 1.0, 3, 100.0, &n);
		rspamd_hang_strikes_record(bl, 12, 1.0, 3, 100.0, &n);
		CHECK(bl->live_entries == 2);
		CHECK(bl->live_strikes == 2);

		/* Both the entry and the strike record of 10 go, nothing else */
		CHECK(rspamd_hang_state_clear(bl, 10, &nbl, &ns));
		CHECK(nbl == 1);
		CHECK(ns == 1);
		CHECK(rspamd_hang_blacklist_contains(bl, 10, 100) == false);
		CHECK(rspamd_hang_blacklist_check(bl, 10, 100000, 600, nullptr) == RSPAMD_HANG_CHECK_CLEAN);
		CHECK(rspamd_hang_blacklist_contains(bl, 11, 100));
		/* Workers never touch the hints: they stay upper bounds until main sweeps */
		CHECK(hang_real_entries(bl) == 1);
		CHECK(hang_real_strikes(bl) == 1);
		CHECK(bl->live_entries == 2);
		CHECK(bl->live_strikes == 2);
		/* The strike count of 10 starts from scratch */
		CHECK(rspamd_hang_strikes_record(bl, 10, 2.0, 3, 100.0, &n) == false);
		CHECK(n == 1);

		/* Clearing twice removes nothing the second time */
		CHECK(rspamd_hang_state_clear(bl, 11, &nbl, &ns));
		CHECK(nbl == 1);
		CHECK(ns == 0);
		CHECK(rspamd_hang_state_clear(bl, 11, &nbl, &ns) == false);
		CHECK(hang_real_entries(bl) == 0);
		CHECK(rspamd_hang_state_has_entries(bl)); /* the hint is stale until the sweep */
		CHECK(rspamd_hang_state_sweep(bl, 100, 100.0) == 0);
		CHECK(bl->live_entries == 0);
		CHECK(bl->live_strikes == hang_real_strikes(bl));

		/* Only the strike of 12 and 10 are left */
		CHECK(rspamd_hang_state_clear(bl, 12, &nbl, nullptr));
		CHECK(nbl == 0);
		CHECK(hang_real_strikes(bl) == 1);
		rspamd_hang_blacklist_free(bl);
	}

	TEST_CASE("hang state: main reuses a slot a worker cleared")
	{
		struct rspamd_hang_blacklist *bl = rspamd_hang_blacklist_alloc();
		REQUIRE(bl != nullptr);
		unsigned int n = 0;

		/* Full table of live entries, the middle one is cleared by a worker */
		for (int i = 0; i < RSPAMD_HANG_BLACKLIST_SIZE; i++) {
			rspamd_hang_blacklist_add(bl, 100 + i, 10000 + i, 100, 700);
		}
		CHECK(rspamd_hang_state_clear(bl, 100 + 30, nullptr, nullptr));
		CHECK(hang_real_entries(bl) == RSPAMD_HANG_BLACKLIST_SIZE - 1);
		CHECK(bl->entries[30].fingerprint == 0);

		/* The new entry takes the free slot and evicts nothing alive, although it expires later than the soonest */
		rspamd_hang_blacklist_add(bl, 5000, 99999, 100, 700);
		CHECK(bl->entries[30].fingerprint == 5000);
		CHECK(hang_real_entries(bl) == RSPAMD_HANG_BLACKLIST_SIZE);
		CHECK(bl->live_entries >= RSPAMD_HANG_BLACKLIST_SIZE);
		for (int i = 0; i < RSPAMD_HANG_BLACKLIST_SIZE; i++) {
			if (i != 30) {
				CHECK(rspamd_hang_blacklist_contains(bl, 100 + i, 100));
			}
		}
		CHECK(rspamd_hang_blacklist_contains(bl, 5000, 100));
		/* The reused slot has a fresh schedule, not the leftovers of the cleared entry */
		CHECK(bl->entries[30].probes == 0);
		CHECK(bl->entries[30].next_probe == 700);

		/* Same for strikes */
		for (unsigned int i = 0; i < RSPAMD_HANG_STRIKES_MAX; i++) {
			rspamd_hang_strikes_record(bl, 1 + i, 10.0 + i, 5, 1e9, &n);
		}
		CHECK(rspamd_hang_state_clear(bl, 1 + 77, nullptr, nullptr));
		CHECK(hang_real_strikes(bl) == RSPAMD_HANG_STRIKES_MAX - 1);
		/* A new fingerprint goes to the free slot; the oldest live record is not evicted */
		rspamd_hang_strikes_record(bl, 9999, 5000.0, 5, 1e9, &n);
		CHECK(bl->strikes[77].fingerprint == 9999);
		CHECK(hang_real_strikes(bl) == RSPAMD_HANG_STRIKES_MAX);
		CHECK(bl->live_strikes >= RSPAMD_HANG_STRIKES_MAX);
		CHECK(rspamd_hang_strikes_record(bl, 1, 5001.0, 5, 1e9, &n) == false);
		CHECK(n == 2);
		rspamd_hang_blacklist_free(bl);
	}

	TEST_CASE("fingerprint hex formatting and parsing")
	{
		char hex[RSPAMD_MESSAGE_FINGERPRINT_HEX_LEN];
		uint64_t fp = 0;

		/* Zero padded, lower case, unlike %xL */
		rspamd_message_fingerprint_hex(0x1, hex);
		CHECK(std::string(hex) == "0000000000000001");
		rspamd_message_fingerprint_hex(0xDEADBEEF01234567ULL, hex);
		CHECK(std::string(hex) == "deadbeef01234567");
		CHECK(std::strlen(hex) == 16);

		CHECK(rspamd_message_fingerprint_parse("deadbeef01234567", 16, &fp));
		CHECK(fp == 0xDEADBEEF01234567ULL);
		CHECK(rspamd_message_fingerprint_parse("DEADBEEF01234567", 16, &fp));
		CHECK(fp == 0xDEADBEEF01234567ULL);
		CHECK(rspamd_message_fingerprint_parse("0000000000000001", 16, &fp));
		CHECK(fp == 1);

		/* Wrong length, bad digits, zero, NULL */
		CHECK(rspamd_message_fingerprint_parse("deadbeef0123456", 15, &fp) == false);
		CHECK(rspamd_message_fingerprint_parse("deadbeef012345678", 17, &fp) == false);
		CHECK(rspamd_message_fingerprint_parse("deadbeef0123456g", 16, &fp) == false);
		CHECK(rspamd_message_fingerprint_parse("0x adbeef01234567", 16, &fp) == false);
		CHECK(rspamd_message_fingerprint_parse("0000000000000000", 16, &fp) == false);
		CHECK(rspamd_message_fingerprint_parse(nullptr, 16, &fp) == false);
		CHECK(rspamd_message_fingerprint_parse("all", 3, &fp) == false);

		/* Round trip */
		for (uint64_t v: {1ULL, 0xffffffffffffffffULL, 0x0123456789abcdefULL, 0x00000000000000ffULL}) {
			rspamd_message_fingerprint_hex(v, hex);
			CHECK(rspamd_message_fingerprint_parse(hex, 16, &fp));
			CHECK(fp == v);
		}
	}

	TEST_CASE("hang place text of a snapshot")
	{
		struct rspamd_worker_activity_copy act;
		char buf[RSPAMD_HANG_WHERE_LEN];

		std::memset(&act, 0, sizeof(act));
		act.phase = RSPAMD_WORKER_PHASE_TASK_PART;
		act.symbol_id = 3;
		std::strcpy(act.name, "lua_content");
		std::memcpy(act.tag, "tasktag123456789", 16);
		act.fingerprint = 0xabc;
		rspamd_worker_activity_where(&act, buf, sizeof(buf));
		/* Phase and name only: no tag, no fingerprint, no ids */
		CHECK(std::string(buf) == "message step lua_content");

		act.phase = RSPAMD_WORKER_PHASE_SYMBOL;
		std::strcpy(act.name, "SPIN_SYM");
		rspamd_worker_activity_where(&act, buf, sizeof(buf));
		CHECK(std::string(buf) == "symbol SPIN_SYM");

		/* Untrusted name: control bytes, quotes and backslashes are replaced */
		std::memcpy(act.name, "a\"b\\c\nd\x01", 8);
		act.name[8] = '\0';
		rspamd_worker_activity_where(&act, buf, sizeof(buf));
		CHECK(std::string(buf) == "symbol a?b?c?d?");

		act.phase = RSPAMD_WORKER_PHASE_IDLE;
		act.name[0] = '\0';
		rspamd_worker_activity_where(&act, buf, sizeof(buf));
		CHECK(std::string(buf) == "idle/unknown");

		/* Truncated to the buffer, always terminated */
		char small[8];
		act.phase = RSPAMD_WORKER_PHASE_SYMBOL;
		std::strcpy(act.name, "LONG_SYMBOL_NAME");
		rspamd_worker_activity_where(&act, small, sizeof(small));
		CHECK(std::string(small) == "symbol ");
		rspamd_worker_activity_where(&act, small, 0);
	}

	TEST_CASE("hang blacklist entries keep where and the last hang time")
	{
		struct rspamd_hang_blacklist *bl = rspamd_hang_blacklist_alloc();
		REQUIRE(bl != nullptr);
		struct rspamd_hang_entry_info info[RSPAMD_HANG_BLACKLIST_SIZE];

		CHECK(rspamd_hang_blacklist_snapshot(nullptr, 100, info, 4) == 0);
		CHECK(rspamd_hang_blacklist_snapshot(bl, 100, info, 4) == 0);

		rspamd_hang_blacklist_add_where(bl, 5, 500, 100, 150, "message step lua_content");
		CHECK(rspamd_hang_blacklist_snapshot(bl, 100, info, RSPAMD_HANG_BLACKLIST_SIZE) == 1);
		CHECK(info[0].fingerprint == 5);
		CHECK(std::string(info[0].where) == "message step lua_content");
		CHECK(info[0].last_hang == 100);
		CHECK(info[0].expiry == 500);
		CHECK(info[0].next_probe == 150);
		CHECK(info[0].probes == 0);

		/* A refresh is a new hang: the place and the time are replaced, the schedule stays */
		uint64_t np = 0;
		unsigned int probes = 99;
		CHECK(rspamd_hang_blacklist_refresh_where(bl, 5, 900, 200, &np, &probes, "symbol SPIN_SYM"));
		CHECK(np == 150);
		CHECK(probes == 0);
		CHECK(rspamd_hang_blacklist_snapshot(bl, 200, info, RSPAMD_HANG_BLACKLIST_SIZE) == 1);
		CHECK(std::string(info[0].where) == "symbol SPIN_SYM");
		CHECK(info[0].last_hang == 200);
		CHECK(info[0].expiry == 900);
		CHECK(info[0].next_probe == 150);

		/* add on a live entry is a refresh as well */
		rspamd_hang_blacklist_add_where(bl, 5, 1200, 300, RSPAMD_HANG_NO_PROBE, "map X");
		CHECK(rspamd_hang_blacklist_snapshot(bl, 300, info, RSPAMD_HANG_BLACKLIST_SIZE) == 1);
		CHECK(std::string(info[0].where) == "map X");
		CHECK(info[0].last_hang == 300);
		CHECK(info[0].next_probe == 150);

		/* The old text does not leak into a shorter one: the field is zero padded */
		CHECK(std::strlen(bl->entries[0].where) == 5);
		CHECK(bl->entries[0].where[5] == '\0');
		CHECK(bl->entries[0].where[RSPAMD_HANG_WHERE_LEN - 1] == '\0');

		/* A long text is truncated and terminated */
		std::string longtxt(200, 'x');
		rspamd_hang_blacklist_add_where(bl, 6, 1200, 300, RSPAMD_HANG_NO_PROBE, longtxt.c_str());
		struct rspamd_hang_entry_info one;
		CHECK(rspamd_hang_blacklist_get(bl, 6, 300, &one));
		CHECK(std::strlen(one.where) == RSPAMD_HANG_WHERE_LEN - 1);
		CHECK(std::string(one.where) == std::string(RSPAMD_HANG_WHERE_LEN - 1, 'x'));
		CHECK(one.next_probe == RSPAMD_HANG_NO_PROBE);

		/* NULL text: empty */
		rspamd_hang_blacklist_add(bl, 7, 1200, 300, RSPAMD_HANG_NO_PROBE);
		CHECK(rspamd_hang_blacklist_get(bl, 7, 300, &one));
		CHECK(one.where[0] == '\0');
		CHECK(one.last_hang == 300);

		/* Expired entries are not listed, an expired one of the same message restarts in place with new text */
		CHECK(rspamd_hang_blacklist_snapshot(bl, 1200, info, RSPAMD_HANG_BLACKLIST_SIZE) == 0);
		CHECK(rspamd_hang_blacklist_get(bl, 5, 1200, &one) == false);
		rspamd_hang_blacklist_add_where(bl, 5, 2000, 1300, 1400, "symbol AGAIN");
		CHECK(rspamd_hang_blacklist_get(bl, 5, 1300, &one));
		CHECK(std::string(one.where) == "symbol AGAIN");
		CHECK(one.last_hang == 1300);
		CHECK(one.next_probe == 1400);
		CHECK(one.probes == 0);

		/* The snapshot respects the output size */
		CHECK(rspamd_hang_blacklist_snapshot(bl, 1300, info, 1) == 1);
		CHECK(rspamd_hang_blacklist_snapshot(bl, 1300, info, 0) == 0);

		/* Removal by a worker: not listed any more, whatever the slot still contains */
		CHECK(rspamd_hang_state_clear(bl, 5, nullptr, nullptr));
		CHECK(rspamd_hang_blacklist_get(bl, 5, 1300, &one) == false);
		for (size_t i = 0, n = rspamd_hang_blacklist_snapshot(bl, 1300, info, RSPAMD_HANG_BLACKLIST_SIZE); i < n; i++) {
			CHECK(info[i].fingerprint != 5);
		}
		rspamd_hang_blacklist_free(bl);
	}

	TEST_CASE("hang strikes keep where, first and last")
	{
		struct rspamd_hang_blacklist *bl = rspamd_hang_blacklist_alloc();
		REQUIRE(bl != nullptr);
		unsigned int n = 0;
		struct rspamd_hang_strike_info info[RSPAMD_HANG_STRIKES_MAX];

		CHECK(rspamd_hang_strikes_snapshot(nullptr, info, 4) == 0);
		CHECK(rspamd_hang_strikes_snapshot(bl, info, 4) == 0);

		CHECK(rspamd_hang_strikes_record_where(bl, 42, 1000.0, 3, 600.0, &n, "message step lua_content") == false);
		CHECK(n == 1);
		CHECK(rspamd_hang_strikes_snapshot(bl, info, RSPAMD_HANG_STRIKES_MAX) == 1);
		CHECK(info[0].fingerprint == 42);
		CHECK(info[0].strikes == 1);
		CHECK(info[0].first == 1000.0);
		CHECK(info[0].last == 1000.0);
		CHECK(std::string(info[0].where) == "message step lua_content");

		/* The last place wins, the first time stays */
		CHECK(rspamd_hang_strikes_record_where(bl, 42, 1100.0, 3, 600.0, &n, "symbol SPIN_SYM") == false);
		CHECK(n == 2);
		CHECK(rspamd_hang_strikes_snapshot(bl, info, RSPAMD_HANG_STRIKES_MAX) == 1);
		CHECK(info[0].strikes == 2);
		CHECK(info[0].first == 1000.0);
		CHECK(info[0].last == 1100.0);
		CHECK(std::string(info[0].where) == "symbol SPIN_SYM");

		/* A new series after the window restarts the time */
		CHECK(rspamd_hang_strikes_record_where(bl, 42, 1700.0, 3, 600.0, &n, "symbol OTHER") == false);
		CHECK(n == 1);
		CHECK(rspamd_hang_strikes_snapshot(bl, info, RSPAMD_HANG_STRIKES_MAX) == 1);
		CHECK(info[0].first == 1700.0);
		CHECK(std::string(info[0].where) == "symbol OTHER");

		/* Truncation, NULL text through the old entry point */
		std::string longtxt(100, 'y');
		CHECK(rspamd_hang_strikes_record_where(bl, 43, 1000.0, 3, 600.0, &n, longtxt.c_str()) == false);
		CHECK(rspamd_hang_strikes_record(bl, 44, 1000.0, 3, 600.0, &n) == false);
		CHECK(rspamd_hang_strikes_snapshot(bl, info, RSPAMD_HANG_STRIKES_MAX) == 3);

		for (int i = 0; i < 3; i++) {
			if (info[i].fingerprint == 43) {
				CHECK(std::string(info[i].where) == std::string(RSPAMD_HANG_WHERE_LEN - 1, 'y'));
			}
			else if (info[i].fingerprint == 44) {
				CHECK(info[i].where[0] == '\0');
			}
		}

		/* A record that reaches the limit is removed and not listed */
		CHECK(rspamd_hang_strikes_record_where(bl, 43, 1100.0, 2, 600.0, &n, "x") == true);
		CHECK(rspamd_hang_strikes_snapshot(bl, info, RSPAMD_HANG_STRIKES_MAX) == 2);

		/* Removal by a worker */
		CHECK(rspamd_hang_state_clear(bl, 42, nullptr, nullptr));
		size_t cnt = rspamd_hang_strikes_snapshot(bl, info, RSPAMD_HANG_STRIKES_MAX);
		CHECK(cnt == 1);
		CHECK(info[0].fingerprint == 44);
		rspamd_hang_blacklist_free(bl);
	}

	TEST_CASE("hang state removal as done by the controller")
	{
		struct rspamd_hang_blacklist *bl = rspamd_hang_blacklist_alloc();
		REQUIRE(bl != nullptr);
		unsigned int n = 0, nb = 99, ns = 99;
		struct rspamd_hang_entry_info einfo[RSPAMD_HANG_BLACKLIST_SIZE];
		struct rspamd_hang_strike_info sinfo[RSPAMD_HANG_STRIKES_MAX];

		CHECK(rspamd_hang_state_clear_all(nullptr, &nb, &ns) == 0);
		CHECK(nb == 0);
		CHECK(ns == 0);
		CHECK(rspamd_hang_state_clear_all(bl, nullptr, nullptr) == 0);

		rspamd_hang_blacklist_add_where(bl, 11, 5000, 100, 200, "symbol A");
		rspamd_hang_blacklist_add_where(bl, 12, 5000, 100, 200, "symbol B");
		rspamd_hang_blacklist_add_where(bl, 13, 5000, 100, 200, "symbol C");
		rspamd_hang_strikes_record_where(bl, 11, 100.0, 3, 600.0, &n, "symbol A");
		rspamd_hang_strikes_record_where(bl, 21, 100.0, 3, 600.0, &n, "symbol D");

		/* One fingerprint: both tables, nothing else */
		CHECK(rspamd_hang_state_clear(bl, 11, &nb, &ns));
		CHECK(nb == 1);
		CHECK(ns == 1);
		CHECK(rspamd_hang_blacklist_snapshot(bl, 100, einfo, RSPAMD_HANG_BLACKLIST_SIZE) == 2);
		CHECK(rspamd_hang_strikes_snapshot(bl, sinfo, RSPAMD_HANG_STRIKES_MAX) == 1);
		CHECK(rspamd_hang_state_clear(bl, 11, &nb, &ns) == false);
		CHECK(nb == 0);
		CHECK(ns == 0);

		/* The hints are the business of main only: a removal by a worker does not touch them */
		CHECK(bl->live_entries == 3);
		CHECK(bl->live_strikes == 2);

		/* Everything */
		CHECK(rspamd_hang_state_clear_all(bl, &nb, &ns) == 3);
		CHECK(nb == 2);
		CHECK(ns == 1);
		CHECK(rspamd_hang_blacklist_snapshot(bl, 100, einfo, RSPAMD_HANG_BLACKLIST_SIZE) == 0);
		CHECK(rspamd_hang_strikes_snapshot(bl, sinfo, RSPAMD_HANG_STRIKES_MAX) == 0);
		CHECK(hang_real_entries(bl) == 0);
		CHECK(hang_real_strikes(bl) == 0);
		CHECK(bl->live_entries == 3);
		CHECK(bl->live_strikes == 2);

		/* Main's sweep brings the hints back and the tables are usable again */
		rspamd_hang_state_sweep(bl, 100, 600.0);
		CHECK(rspamd_hang_state_has_entries(bl) == false);
		rspamd_hang_blacklist_add_where(bl, 11, 5000, 100, 200, "symbol A2");
		CHECK(rspamd_hang_blacklist_snapshot(bl, 100, einfo, RSPAMD_HANG_BLACKLIST_SIZE) == 1);
		CHECK(std::string(einfo[0].where) == "symbol A2");
		rspamd_hang_blacklist_free(bl);
	}

	TEST_CASE("hang blacklist snapshot is never torn while main refreshes in place")
	{
		struct rspamd_hang_blacklist *bl = rspamd_hang_blacklist_alloc();
		REQUIRE(bl != nullptr);
		std::atomic<bool> stop{false};
		std::atomic<unsigned long> bad{0}, seen{0};
		/* Texts of different length: any mix of two of them is detectable */
		const std::string ta(40, 'a'), tb(17, 'b');

		rspamd_hang_blacklist_add_where(bl, 77, 1000000, 1, RSPAMD_HANG_NO_PROBE, tb.c_str());

		std::thread reader([&]() {
			struct rspamd_hang_entry_info info[RSPAMD_HANG_BLACKLIST_SIZE];
			struct rspamd_hang_strike_info sinfo[RSPAMD_HANG_STRIKES_MAX];

			while (!stop.load()) {
				size_t n = rspamd_hang_blacklist_snapshot(bl, 2, info, RSPAMD_HANG_BLACKLIST_SIZE);

				for (size_t i = 0; i < n; i++) {
					std::string w(info[i].where);
					seen++;

					if (!((w == ta && info[i].last_hang % 2 == 0) || (w == tb && info[i].last_hang % 2 == 1))) {
						bad++;
					}
				}

				n = rspamd_hang_strikes_snapshot(bl, sinfo, RSPAMD_HANG_STRIKES_MAX);

				for (size_t i = 0; i < n; i++) {
					std::string w(sinfo[i].where);
					seen++;

					/* The text and the counters belong to the same update: 'a' with an even count */
					if (!((w == ta && sinfo[i].strikes % 2 == 0) || (w == tb && sinfo[i].strikes % 2 == 1))) {
						bad++;
					}
				}
			}
		});

		unsigned int n = 0;
		/* Odd values go with the short text, even ones with the long one */
		rspamd_hang_strikes_record_where(bl, 88, 10.0, 1000000, 1e9, &n, tb.c_str());

		for (uint64_t i = 2; i < 40000; i++) {
			rspamd_hang_blacklist_add_where(bl, 77, 1000000, i, RSPAMD_HANG_NO_PROBE,
											i % 2 == 0 ? ta.c_str() : tb.c_str());
			/* Strike count 1 is 'b' (odd), 2 is 'a'... */
			rspamd_hang_strikes_record_where(bl, 88, 10.0, 1000000, 1e9, &n,
											 n % 2 == 1 ? ta.c_str() : tb.c_str());
		}

		/* A slow or single CPU machine may not have scheduled the reader yet */
		for (int spin = 0; seen.load() == 0 && spin < 5000; spin++) {
			std::this_thread::sleep_for(std::chrono::milliseconds(1));
		}

		stop = true;
		reader.join();
		CHECK(bad.load() == 0);
		CHECK(seen.load() > 0);
		rspamd_hang_blacklist_free(bl);
	}

	TEST_CASE("hang state: the empty table hint and the sweep")
	{
		struct rspamd_hang_blacklist *bl = rspamd_hang_blacklist_alloc();
		REQUIRE(bl != nullptr);
		unsigned int n = 0;

		CHECK(rspamd_hang_state_has_entries(nullptr) == false);
		CHECK(rspamd_hang_state_has_entries(bl) == false);
		CHECK(rspamd_hang_state_sweep(bl, 1000, 100.0) == 0);

		rspamd_hang_blacklist_add(bl, 5, 2000, 1000, 1600);
		CHECK(rspamd_hang_state_has_entries(bl));
		CHECK(rspamd_hang_state_clear(bl, 5, nullptr, nullptr));
		/* The worker does not lower the hint, main's sweep recomputes it */
		CHECK(rspamd_hang_state_has_entries(bl));
		CHECK(rspamd_hang_state_sweep(bl, 1000, 100.0) == 0);
		CHECK(rspamd_hang_state_has_entries(bl) == false);

		rspamd_hang_strikes_record(bl, 6, 1000.0, 3, 100.0, &n);
		CHECK(rspamd_hang_state_has_entries(bl));
		CHECK(rspamd_hang_state_clear(bl, 6, nullptr, nullptr));
		CHECK(rspamd_hang_state_has_entries(bl));
		CHECK(rspamd_hang_state_sweep(bl, 1000, 100.0) == 0);
		CHECK(rspamd_hang_state_has_entries(bl) == false);

		/* Expired entries and out of the window strikes are swept, live ones stay */
		rspamd_hang_blacklist_add(bl, 1, 2000, 1000, RSPAMD_HANG_NO_PROBE);
		rspamd_hang_blacklist_add(bl, 2, 9000, 1000, RSPAMD_HANG_NO_PROBE);
		rspamd_hang_strikes_record(bl, 3, 1000.0, 3, 100.0, &n);
		rspamd_hang_strikes_record(bl, 4, 1850.0, 3, 100.0, &n);
		CHECK(rspamd_hang_state_sweep(bl, 1500, 100.0) == 1); /* strike 3 only: 500 s old */
		CHECK(rspamd_hang_state_sweep(bl, 2000, 100.0) == 2); /* entry 1 and strike 4 */
		CHECK(rspamd_hang_blacklist_contains(bl, 2, 2000));
		CHECK(bl->live_entries == 1);
		CHECK(bl->live_strikes == 0);
		CHECK(rspamd_hang_state_has_entries(bl));
		CHECK(rspamd_hang_state_sweep(bl, 9000, 100.0) == 1);
		CHECK(rspamd_hang_state_has_entries(bl) == false);
		rspamd_hang_blacklist_free(bl);
	}

	TEST_CASE("hang state: main and worker threads on the same fingerprints")
	{
		struct rspamd_hang_blacklist *bl = rspamd_hang_blacklist_alloc();
		REQUIRE(bl != nullptr);
		const int nworkers = 4;
		const int npool = 24; /* more than fits in a lucky slot, less than the table */
		const uint64_t now = 1000;
		std::atomic<bool> stop{false};
		std::atomic<int> ready{0};
		std::atomic<unsigned long> probes{0}, blocked{0}, cleared{0};
		std::vector<std::thread> workers;

		for (int w = 0; w < nworkers; w++) {
			workers.emplace_back([&, w]() {
				ready++;
				while (ready.load() < nworkers + 1) {
				}
				uint64_t i = w;
				while (!stop.load(std::memory_order_relaxed)) {
					uint64_t fp = 0x7000 + (i++ % npool);
					unsigned int pr = 0;
					auto r = rspamd_hang_blacklist_check(bl, fp, now, 1, &pr);
					if (r == RSPAMD_HANG_CHECK_PROBE) {
						probes++;
					}
					else if (r == RSPAMD_HANG_CHECK_BLOCKED) {
						blocked++;
					}
					(void) rspamd_hang_blacklist_contains(bl, fp, now);
					if (i % 3 == 0 && rspamd_hang_state_clear(bl, fp, nullptr, nullptr)) {
						cleared++;
					}
				}
			});
		}

		/* "main": the only writer */
		ready++;
		while (ready.load() < nworkers + 1) {
		}
		unsigned int n = 0;
		for (int it = 0; it < 30000; it++) {
			uint64_t fp = 0x7000 + (it % npool);

			rspamd_hang_blacklist_add(bl, fp, 1000000 + it, now, now);
			rspamd_hang_strikes_record(bl, 0x9000 + (it % (npool * 4)), (double) it * 0.01, 1000, 50.0, &n);

			if (it % 5 == 0) {
				rspamd_hang_blacklist_refresh(bl, fp, 2000000 + it, now, nullptr, nullptr);
			}
			if (it % 50 == 0) {
				rspamd_hang_state_sweep(bl, now, 50.0);
			}
			if (it % 4000 == 3999) {
				rspamd_hang_blacklist_flush(bl);
				rspamd_hang_strikes_flush(bl);
			}
			/* Never too low while something is visible */
			if (hang_real_entries(bl) > 0) {
				CHECK(bl->live_entries > 0);
			}
		}

		stop = true;
		for (auto &t: workers) {
			t.join();
		}

		/* The last word of main, nobody clears it any more */
		const uint64_t last_fp = 0xabcdef12ULL;
		rspamd_hang_blacklist_add(bl, last_fp, 5000000, now, RSPAMD_HANG_NO_PROBE);
		CHECK(rspamd_hang_blacklist_contains(bl, last_fp, now));
		CHECK(rspamd_hang_blacklist_check(bl, last_fp, now, 1, nullptr) == RSPAMD_HANG_CHECK_BLOCKED);

		/* After the threads stopped a final sweep makes the hints exact */
		rspamd_hang_state_sweep(bl, now, 50.0);
		CHECK(bl->live_entries == hang_real_entries(bl));
		CHECK(bl->live_strikes == hang_real_strikes(bl));
		CHECK(hang_real_entries(bl) >= 1);
		CHECK(rspamd_hang_blacklist_contains(bl, last_fp, now));

		MESSAGE("probes " << probes.load() << ", blocked " << blocked.load() << ", cleared " << cleared.load());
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

	TEST_CASE("message step phase: describe, task bound, nesting")
	{
		activity_slot_fixture f;
		struct rspamd_worker_activity_copy out;
		char buf[160];
		struct rspamd_worker_activity_scope stage, step, inner;

		CHECK(rspamd_worker_phase_is_task_bound(RSPAMD_WORKER_PHASE_TASK_PART));
		CHECK(RSPAMD_WORKER_PHASE_TASK_PART < RSPAMD_WORKER_PHASE_MAX);
		CHECK(std::string(rspamd_worker_phase_to_string(RSPAMD_WORKER_PHASE_TASK_PART)) == "message step");
		/* The wording of the other phases is unchanged */
		CHECK(std::string(rspamd_worker_phase_to_string(RSPAMD_WORKER_PHASE_TASK_STAGE)) == "task stage");
		CHECK(std::string(rspamd_worker_phase_to_string(RSPAMD_WORKER_PHASE_MAX)) == "invalid");

		/* The macro takes the tag and the fingerprint from the task */
		struct {
			uint64_t msg_fingerprint;
			struct {
				struct {
					char uid[16];
				} tag;
			} *task_pool;
		} fake_task;
		struct {
			struct {
				char uid[16];
			} tag;
		} fake_pool;
		strcpy(fake_pool.tag.uid, "abc123");
		fake_task.msg_fingerprint = 0xfeedULL;
		fake_task.task_pool = (decltype(fake_task.task_pool)) &fake_pool;

		rspamd_worker_activity_scope_init(&stage);
		rspamd_worker_activity_enter(&stage, RSPAMD_WORKER_PHASE_TASK_STAGE, -1, 0xfeedULL, "abc123", "process_message");

		RSPAMD_TASK_STEP_ENTER(&step, &fake_task, 3, "lua_content");
		rspamd_worker_activity_read_describe(f.slot, buf, sizeof(buf), nullptr);
		CHECK(std::string(buf) == "message step lua_content, part 3, task abc123, message fingerprint 000000000000feed");

		/* Nested steps restore the outer one */
		RSPAMD_TASK_STEP_ENTER(&inner, &fake_task, -1, "html");
		rspamd_worker_activity_read_describe(f.slot, buf, sizeof(buf), nullptr);
		CHECK(std::string(buf) == "message step html, task abc123, message fingerprint 000000000000feed");
		rspamd_worker_activity_leave(&inner);
		rspamd_worker_activity_read(f.slot, &out);
		CHECK(out.phase == RSPAMD_WORKER_PHASE_TASK_PART);
		CHECK(out.symbol_id == 3);
		CHECK(std::string(out.name) == "lua_content");

		rspamd_worker_activity_leave(&step);
		rspamd_worker_activity_read_describe(f.slot, buf, sizeof(buf), nullptr);
		CHECK(std::string(buf) == "task stage process_message, task abc123, message fingerprint 000000000000feed");

		rspamd_worker_activity_leave(&stage);
		rspamd_worker_activity_read(f.slot, &out);
		CHECK(out.phase == RSPAMD_WORKER_PHASE_IDLE);
	}

	TEST_CASE("message step is a no-op without a slot")
	{
		struct rspamd_worker_activity *saved = rspamd_worker_activity_slot;
		struct rspamd_worker_activity_scope sc;
		struct {
			struct {
				char uid[16];
			} tag;
		} pool;
		struct {
			uint64_t msg_fingerprint;
			decltype(pool) *task_pool;
		} t = {1, &pool};

		pool.tag.uid[0] = '\0';
		rspamd_worker_activity_slot = nullptr;

		RSPAMD_TASK_STEP_ENTER(&sc, &t, 1, "x");
		CHECK(sc.active == 0);
		rspamd_worker_activity_leave(&sc);
		rspamd_worker_activity_slot = saved;
	}

	TEST_CASE("lua frames are described from a C function called by Lua")
	{
		static std::vector<std::string> frames;
		static std::string beyond;
		lua_State *L = luaL_newstate();

		frames.clear();
		beyond = "unset";
		lua_pushcfunction(L, [](lua_State *Ls) -> int {
			char buf[256];

			for (int level = 0; level < 20; level++) {
				if (!rspamd_lua_describe_frame(Ls, level, buf, sizeof(buf))) {
					break;
				}
				frames.emplace_back(buf);
			}
			/* A missing frame leaves an empty string */
			beyond = "x";
			CHECK(!rspamd_lua_describe_frame(Ls, 100, buf, sizeof(buf)));
			beyond = buf;
			/* Tiny buffers are terminated */
			char tiny[8];
			CHECK(rspamd_lua_describe_frame(Ls, 0, tiny, sizeof(tiny)));
			CHECK(strlen(tiny) < sizeof(tiny));
			/* the Lua stack is not touched */
			CHECK(lua_gettop(Ls) == 0);
			return 0;
		});
		lua_setglobal(L, "probe");

		const char *code =
			"local function inner()\n"
			"  probe()\n"
			"  return 1\n"
			"end\n"
			"local function outer()\n"
			"  local r = inner()\n"
			"  return r + 1\n"
			"end\n"
			"local v = outer()\n"
			"return v\n";
		REQUIRE(luaL_loadbuffer(L, code, strlen(code), "=chunk") == 0);
		REQUIRE(lua_pcall(L, 0, 1, 0) == 0);
		lua_close(L);

		REQUIRE(frames.size() >= 4);
		CHECK(frames[0].find("#0 [C]:") == 0);
		CHECK(frames[1].find("#1 chunk:2 in function 'inner' [Lua]") == 0);
		CHECK(frames[2].find("#2 chunk:6 in function 'outer' [Lua]") == 0);
		CHECK(frames[3].find("#3 chunk:9") == 0);
		CHECK(beyond.empty());
	}

#ifdef HAVE_SA_SIGINFO
	TEST_CASE("abort hook reports the Lua stack at a safe point")
	{
		static std::vector<std::string> lines;

		for (int use_coroutine = 0; use_coroutine < 2; use_coroutine++) {
			lines.clear();
			lua_State *L = luaL_newstate();
			lua_State *co = nullptr;
			static lua_State *main_state;

			main_state = L;
			rspamd_worker_crash_lua_set_test_sink([](const char *line) { lines.emplace_back(line); });
			/* Arms the hook from inside the Lua code, as the signal would do mid-loop */
			lua_pushcfunction(L, [](lua_State *Ls) -> int {
				rspamd_worker_crash_lua_arm(main_state, Ls == main_state ? nullptr : Ls);
				return 0;
			});
			lua_setglobal(L, "arm");

			const char *code =
				"local function spin()\n"
				"  local n = 0\n"
				"  arm()\n"
				"  while true do n = n + #string.rep('a', 3) end\n"
				"end\n"
				"local function outer()\n"
				"  spin()\n"
				"  return 1\n"
				"end\n"
				"outer()\n"
				"return 2\n";
			int rc;

			if (use_coroutine) {
				co = lua_newthread(L);
				REQUIRE(luaL_loadbuffer(co, code, strlen(code), "=spinner") == 0);
#if LUA_VERSION_NUM < 502
				rc = lua_resume(co, 0);
#elif LUA_VERSION_NUM >= 504
				int nres = 0;
				rc = lua_resume(co, NULL, 0, &nres);
#else
				rc = lua_resume(co, NULL, 0);
#endif
				CHECK(rc != 0);
			}
			else {
				REQUIRE(luaL_loadbuffer(L, code, strlen(code), "=spinner") == 0);
				rc = lua_pcall(L, 0, 1, 0);
				CHECK(rc != 0);
			}

			rspamd_worker_crash_lua_set_test_sink(nullptr);
			lua_close(L);

			REQUIRE(lines.size() >= 3);
			size_t hdr = lines.size();
			for (size_t i = 0; i < lines.size(); i++) {
				if (lines[i].find("at the next VM safe point") != std::string::npos) {
					hdr = i;
					break;
				}
			}
			REQUIRE(hdr < lines.size());
			CHECK(lines[hdr].find(use_coroutine ? "running coroutine" : "main Lua state") != std::string::npos);

			bool saw_spin = false, saw_outer = false;
			for (const auto &l: lines) {
				/*
				 * No line number here: the first hook event differs between
				 * Lua implementations (PUC Lua reports the return from the C
				 * function that armed the hook, LuaJIT the next line)
				 */
				if (l.find("spinner:") != std::string::npos && l.find("in function 'spin'") != std::string::npos) {
					saw_spin = true;
				}
				if (l.find("spinner:7 in function 'outer'") != std::string::npos) {
					saw_outer = true;
				}
			}
			CHECK(saw_spin);
			CHECK(saw_outer);
		}
	}

	TEST_CASE("abort hook says when the stuck activity has finished")
	{
		static std::vector<std::string> lines;
		static int mode;
		static struct rspamd_worker_activity_scope other;

		/* 0: unchanged, 1: another task, 2: the same task moved on */
		for (mode = 0; mode < 3; mode++) {
			activity_slot_fixture f;
			struct rspamd_worker_activity_scope stuck;
			lua_State *L = luaL_newstate();

			lines.clear();
			rspamd_worker_activity_scope_init(&stuck);
			rspamd_worker_activity_scope_init(&other);
			rspamd_worker_activity_enter(&stuck, RSPAMD_WORKER_PHASE_SYMBOL, 1, 0, "t1", "STUCK_SYM");
			rspamd_worker_crash_lua_set_test_sink([](const char *line) { lines.emplace_back(line); });
			lua_pushcfunction(L, [](lua_State *Ls) -> int {
				rspamd_worker_crash_lua_arm(Ls, nullptr);
				if (mode != 0) {
					/* The next activity starts before the VM reaches a safe point */
					rspamd_worker_activity_enter(&other, RSPAMD_WORKER_PHASE_SYMBOL, 2, 0,
												 mode == 1 ? "t2" : "t1", "OTHER_SYM");
				}
				return 0;
			});
			lua_setglobal(L, "arm");

			const char *code = "arm()\nwhile true do end\n";

			REQUIRE(luaL_loadbuffer(L, code, strlen(code), "=spinner") == 0);
			CHECK(lua_pcall(L, 0, 0, 0) != 0);
			rspamd_worker_crash_lua_set_test_sink(nullptr);
			lua_close(L);
			rspamd_worker_activity_leave(&other);
			rspamd_worker_activity_leave(&stuck);

			std::string all;
			for (const auto &l: lines) {
				all += l + "\n";
			}

			CHECK(all.find("worker activity at the time of the signal: symbol STUCK_SYM (id 1), task t1") != std::string::npos);

			if (mode == 1) {
				CHECK(all.find("finished before the Lua VM reached a safe point") != std::string::npos);
				CHECK(all.find("belongs to \"symbol OTHER_SYM (id 2), task t2\"") != std::string::npos);
			}
			else if (mode == 2) {
				CHECK(all.find("moved on within the same task from \"symbol STUCK_SYM (id 1), task t1\" to "
							   "\"symbol OTHER_SYM (id 2), task t1\"") != std::string::npos);
				CHECK(all.find("finished before") == std::string::npos);
			}
			else {
				CHECK(all.find("finished before") == std::string::npos);
				CHECK(all.find("moved on") == std::string::npos);
			}
		}
	}

	TEST_CASE("abort report is printed when the worker shuts down before the hook runs")
	{
		static std::vector<std::string> lines;
		activity_slot_fixture f;
		struct rspamd_worker_activity_scope stuck;
		lua_State *L = luaL_newstate();
		auto *cfg = (struct rspamd_config *) g_malloc0(sizeof(struct rspamd_config));

		lines.clear();
		cfg->lua_state = L;
		cfg->heartbeat_interval = 3.0;
		rspamd_worker_crash_lua_register(cfg);
		rspamd_worker_activity_scope_init(&stuck);
		rspamd_worker_activity_enter(&stuck, RSPAMD_WORKER_PHASE_SYMBOL, 1, 0, "t1", "STUCK_SYM");
		rspamd_worker_crash_lua_set_test_sink([](const char *line) { lines.emplace_back(line); });
		/* Armed, but no Lua runs on the state: the worker exits */
		rspamd_worker_crash_lua_arm(L, nullptr);
		rspamd_worker_crash_lua_unregister(L);
		rspamd_worker_crash_lua_set_test_sink(nullptr);

		std::string all;
		for (const auto &l: lines) {
			all += l + "\n";
		}

		CHECK(all.find("worker activity at the time of the signal: symbol STUCK_SYM (id 1), task t1") != std::string::npos);
		CHECK(all.find("shutting down before the Lua VM reached a safe point") != std::string::npos);

		/* Idle now: the hook, if it ran, would do nothing; unregistering again reports nothing */
		lines.clear();
		rspamd_worker_crash_lua_set_test_sink([](const char *line) { lines.emplace_back(line); });
		rspamd_worker_crash_lua_unregister(L);
		rspamd_worker_crash_lua_set_test_sink(nullptr);
		CHECK(lines.empty());

		rspamd_worker_activity_leave(&stuck);
		lua_close(L);
		g_free(cfg);
	}
#endif
}

#endif
