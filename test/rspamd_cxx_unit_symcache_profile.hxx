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
 * Precise per-item timings of the symcache runtime. A real task is driven
 * through rspamd_symcache_process_symbols with C callbacks and the fake
 * monotonic clock, so every number is deterministic.
 */

#ifndef RSPAMD_CXX_UNIT_SYMCACHE_PROFILE_HXX
#define RSPAMD_CXX_UNIT_SYMCACHE_PROFILE_HXX

#define DOCTEST_CONFIG_IMPLEMENTATION_IN_DLL
#include "doctest/doctest.h"

#include "libserver/async_session.h"
#include "libserver/cfg_file.h"
#include "libserver/rspamd_symcache.h"
#include "libserver/task.h"
#include "libutil/util.h"
#include "rspamd_test_fake_time.hxx"

#include <map>
#include <string>
#include <vector>

namespace {

struct profile_cb_data {
	rspamd_test::fake_clock *clock = nullptr;
	/* Time spent in the synchronous part of the callback, seconds */
	double sync_time = 0.0;
	/* Asynchronous items keep their event open and remember the item */
	bool async = false;
	struct rspamd_symcache_dynamic_item *item = nullptr;
	struct rspamd_task *task = nullptr;
	/* Release the symcache item when the session finishes the event */
	bool dec_on_fin = false;
};

static void
profile_event_fin(gpointer ud)
{
	auto *cbd = static_cast<profile_cb_data *>(ud);

	if (cbd->dec_on_fin && cbd->item != nullptr) {
		auto *item = cbd->item;
		cbd->item = nullptr;
		rspamd_symcache_item_async_dec_check(cbd->task, item, "unit-test");
	}
}

static void
profile_callback(struct rspamd_task *task, struct rspamd_symcache_dynamic_item *item, gpointer ud)
{
	auto *cbd = static_cast<profile_cb_data *>(ud);

	rspamd_symcache_item_async_inc(task, item, "unit-test");
	cbd->clock->advance(cbd->sync_time);

	if (cbd->async) {
		/* A real asynchronous request keeps an event in the session */
		rspamd_session_add_event(task->s, profile_event_fin, cbd, "unit-test");
		cbd->item = item;
		cbd->task = task;
		return;
	}

	rspamd_symcache_item_async_dec_check(task, item, "unit-test");
}

/* Stores a fact of the given size, as a check does for its replay */
static void
profile_fact_callback(struct rspamd_task *task, struct rspamd_symcache_dynamic_item *item, gpointer ud)
{
	std::string value(*static_cast<std::size_t *>(ud), 'x');
	auto *fact = ucl_object_fromlstring(value.data(), value.size());

	rspamd_symcache_item_async_inc(task, item, "unit-test");
	rspamd_symcache_set_check_fact(task, "x", fact);
	ucl_object_unref(fact);
	rspamd_symcache_item_async_dec_check(task, item, "unit-test");
}

static gboolean
profile_session_fin(gpointer ud)
{
	return TRUE;
}

struct profile_entry {
	double time_ms;
	double sync_time_ms;
	unsigned int flags;
};

static void
profile_collect_cb(struct rspamd_task *task, const struct rspamd_symcache_profile_entry *entry, gpointer ud)
{
	auto *out = static_cast<std::vector<std::pair<std::string, profile_entry>> *>(ud);

	out->emplace_back(entry->symbol, profile_entry{entry->time_ms, entry->sync_time_ms, entry->flags});
}

struct symcache_profile_fixture {
	rspamd_test::fake_clock clock{1000.0};
	struct rspamd_config *cfg = nullptr;
	struct rspamd_symcache *cache = nullptr;
	struct ev_loop *loop = nullptr;
	struct rspamd_task *task = nullptr;
	std::map<std::string, profile_cb_data> cbdata;

	symcache_profile_fixture()
	{
		cfg = rspamd_config_new(RSPAMD_CONFIG_INIT_DEFAULT);
		REQUIRE(cfg != nullptr);
		cache = rspamd_symcache_new(cfg);
		REQUIRE(cache != nullptr);
		cfg->cache = cache;
		loop = ev_loop_new(EVFLAG_AUTO);
		REQUIRE(loop != nullptr);
	}

	~symcache_profile_fixture()
	{
		if (task != nullptr) {
			rspamd_task_free(task);
		}
		/* The cache is owned here, not by the config */
		cfg->cache = nullptr;
		rspamd_symcache_destroy(cache);
		rspamd_config_free(cfg);
		ev_loop_destroy(loop);
	}

	int add(const char *name, double sync_time, bool async = false, int type = SYMBOL_TYPE_NORMAL)
	{
		auto &cbd = cbdata[name];
		cbd.clock = &clock;
		cbd.sync_time = sync_time;
		cbd.async = async;

		return rspamd_symcache_add_symbol(cache, name, 0, profile_callback, &cbd, type, -1);
	}

	/* A part of the check `parent`: an item of its own that the check waits for */
	int add_part(const char *name, int parent, double sync_time, bool async = false)
	{
		auto id = add(name, sync_time, async);

		REQUIRE(rspamd_symcache_set_execution_parent(cache, id, parent));

		return id;
	}

	/* Releases the event of an asynchronous callback */
	void finish(const char *name)
	{
		auto &cbd = cbdata[name];

		REQUIRE(cbd.item != nullptr);
		auto *item = cbd.item;
		cbd.item = nullptr;
		rspamd_symcache_item_async_dec_check(task, item, "unit-test");
	}

	/* The first group is the main one, the others are secondary memberships */
	void add_to_group(const char *name, const char *group)
	{
		if (g_hash_table_lookup(cfg->symbols, name) == nullptr) {
			rspamd_config_add_symbol(cfg, name, 1.0, "test", group, 0, 0, 1);
		}
		else {
			rspamd_config_add_symbol_group(cfg, name, group);
		}
	}

	void init()
	{
		REQUIRE(rspamd_symcache_init(cache));
	}

	void make_task(unsigned int extra_flags = 0)
	{
		task = rspamd_task_new(nullptr, cfg, nullptr, nullptr, loop, FALSE);
		task->flags |= extra_flags;
		task->s = rspamd_session_create(task->task_pool, profile_session_fin, nullptr, nullptr, task);
	}

	bool run_filters()
	{
		return rspamd_symcache_process_symbols(task, cache, RSPAMD_TASK_STAGE_FILTERS);
	}

	/* What a DATA scan has of the message */
	static constexpr unsigned int envelope = RSPAMD_SYMCACHE_INPUT_CONNECTION | RSPAMD_SYMCACHE_INPUT_HELO;

	/*
	 * A DATA scan of the task: the items that need the envelope alone run, and
	 * the asynchronous item `name` is answered `wait` seconds after its call.
	 * Returns the record of the scan
	 */
	ucl_object_t *data_scan(const char *name, double wait)
	{
		REQUIRE(rspamd_symcache_process_checkpoint(task, cache, envelope) ==
				RSPAMD_SYMCACHE_CHECKPOINT_PENDING);
		clock.advance(wait);
		/* A checkpoint is complete when the session has no events */
		cbdata[name].dec_on_fin = true;
		rspamd_session_remove_event(task->s, profile_event_fin, &cbdata[name]);
		REQUIRE(rspamd_symcache_process_checkpoint(task, cache, envelope) ==
				RSPAMD_SYMCACHE_CHECKPOINT_COMPLETE);

		auto *record = rspamd_symcache_export_checkpoint(task, "unit-test");
		REQUIRE(record != nullptr);

		return record;
	}

	/* The scan of the whole message, in a task of its own, that has the record */
	bool replay_scan(ucl_object_t *record, unsigned int extra_flags = 0)
	{
		rspamd_task_free(task);
		task = nullptr;
		make_task(extra_flags);

		auto imported = rspamd_symcache_import_checkpoint(task, record, "unit-test");

		ucl_object_unref(record);

		return imported && run_filters();
	}

	/* The run that a record has for a check, nullptr if the check was not timed */
	static const ucl_object_t *recorded_timing(const ucl_object_t *record, const char *name)
	{
		return ucl_object_lookup(ucl_object_lookup(ucl_object_lookup(record, "checks"), name), "timing");
	}

	std::vector<std::pair<std::string, profile_entry>> report(bool all)
	{
		std::vector<std::pair<std::string, profile_entry>> out;
		auto n = rspamd_symcache_profile_foreach(task, all ? TRUE : FALSE, profile_collect_cb, &out);

		CHECK(n == out.size());

		return out;
	}
};

}// namespace

TEST_SUITE("symcache_profile")
{
	TEST_CASE("sync item reports its callback time")
	{
		symcache_profile_fixture fx;

		fx.add("SYNC_A", 0.25);
		fx.cfg->cache = fx.cache;
		rspamd_symcache_add_profiled_symbol(fx.cache, "SYNC_A");
		fx.init();
		fx.make_task();

		CHECK(fx.run_filters());

		auto rep = fx.report(false);
		REQUIRE(rep.size() == 1);
		CHECK(rep[0].first == "SYNC_A");
		CHECK(rep[0].second.time_ms == doctest::Approx(250.0));
		CHECK(rep[0].second.sync_time_ms == doctest::Approx(250.0));
		CHECK(rep[0].second.flags == 0);
	}

	TEST_CASE("async item reports total time and the synchronous part")
	{
		symcache_profile_fixture fx;

		fx.add("ASYNC_A", 0.05, true);
		rspamd_symcache_add_profiled_symbol(fx.cache, "ASYNC_A");
		fx.init();
		fx.make_task();

		/* The item is pending: not finished, but it belongs to the current stage */
		CHECK_FALSE(fx.run_filters());
		CHECK(fx.report(false).empty());

		fx.clock.advance(0.45);
		auto &cbd = fx.cbdata["ASYNC_A"];
		REQUIRE(cbd.item != nullptr);
		CHECK(rspamd_symcache_item_async_dec_check(fx.task, cbd.item, "unit-test"));

		auto rep = fx.report(false);
		REQUIRE(rep.size() == 1);
		CHECK(rep[0].second.time_ms == doctest::Approx(500.0));
		CHECK(rep[0].second.sync_time_ms == doctest::Approx(50.0));
		CHECK(rep[0].second.sync_time_ms < rep[0].second.time_ms);
		CHECK(rep[0].second.flags == RSPAMD_SYMCACHE_PROFILE_ASYNC);
	}

	TEST_CASE("an item finished by forced session cleanup is aborted")
	{
		symcache_profile_fixture fx;

		fx.add("ABORTED_A", 0.05, true);
		rspamd_symcache_add_profiled_symbol(fx.cache, "ABORTED_A");
		fx.init();
		fx.make_task();
		fx.cbdata["ABORTED_A"].dec_on_fin = true;

		CHECK_FALSE(fx.run_filters());
		fx.clock.advance(0.45);
		/* What rspamd_task_timeout does: finish pending events by force */
		rspamd_session_cleanup(fx.task->s, true);

		auto rep = fx.report(false);
		REQUIRE(rep.size() == 1);
		CHECK(rep[0].second.flags == (RSPAMD_SYMCACHE_PROFILE_ASYNC | RSPAMD_SYMCACHE_PROFILE_ABORTED));
		CHECK(rep[0].second.time_ms == doctest::Approx(500.0));
		CHECK(rep[0].second.sync_time_ms == doctest::Approx(50.0));
	}

	TEST_CASE("a hanging item of an earlier stage is reported as unfinished")
	{
		symcache_profile_fixture fx;

		fx.add("HANGING", 0.01, true);
		rspamd_symcache_add_profiled_symbol(fx.cache, "HANGING");
		fx.init();
		fx.make_task();

		fx.run_filters();
		/* Same stage: the item is merely in flight */
		CHECK(fx.report(false).empty());

		fx.clock.advance(2.0);
		rspamd_symcache_process_symbols(fx.task, fx.cache, RSPAMD_TASK_STAGE_POST_FILTERS);

		auto rep = fx.report(false);
		REQUIRE(rep.size() == 1);
		CHECK(rep[0].second.flags == (RSPAMD_SYMCACHE_PROFILE_ASYNC | RSPAMD_SYMCACHE_PROFILE_UNFINISHED));
		CHECK(rep[0].second.time_ms == doctest::Approx(2010.0));
		CHECK(rep[0].second.sync_time_ms == doctest::Approx(10.0));
	}

	TEST_CASE("unselected items are absent, also with all, when not timed")
	{
		symcache_profile_fixture fx;

		fx.add("SELECTED", 0.01);
		fx.add("OTHER", 0.02);
		rspamd_symcache_add_profiled_symbol(fx.cache, "SELECTED");
		fx.init();
		fx.make_task();

		CHECK(fx.run_filters());

		auto rep = fx.report(false);
		REQUIRE(rep.size() == 1);
		CHECK(rep[0].first == "SELECTED");

		/* `all` reports only items that were timed: the other one was not */
		CHECK(fx.report(true).size() == 1);
	}

	TEST_CASE("a task without selected items has no timings")
	{
		symcache_profile_fixture fx;

		fx.add("PLAIN", 0.01);
		fx.init();
		fx.make_task();

		CHECK(fx.run_filters());
		CHECK(fx.report(false).empty());
		CHECK(fx.report(true).empty());
	}

	TEST_CASE("an unselected item is absent on a task without the profile flag")
	{
		symcache_profile_fixture fx;

		fx.add("SELECTED", 0.01);
		fx.add("OTHER", 0.02);
		rspamd_symcache_add_profiled_symbol(fx.cache, "SELECTED");
		fx.init();
		fx.make_task();
		CHECK(fx.run_filters());

		auto rep = fx.report(true);
		REQUIRE(rep.size() == 1);
		CHECK(rep[0].first == "SELECTED");
	}

	TEST_CASE("a dependent started inside the parent callback does not inflate it")
	{
		symcache_profile_fixture fx;

		fx.add("SYNC_PARENT", 0.01);
		fx.add("SYNC_CHILD", 0.2);
		fx.add("ASYNC_CHILD", 0.03, true);
		fx.cfg->cache = fx.cache;
		for (const auto *n: {"SYNC_PARENT", "SYNC_CHILD", "ASYNC_CHILD"}) {
			rspamd_symcache_add_profiled_symbol(fx.cache, n);
		}
		rspamd_symcache_add_delayed_dependency(fx.cache, "SYNC_CHILD", "SYNC_PARENT", FALSE);
		rspamd_symcache_add_delayed_dependency(fx.cache, "ASYNC_CHILD", "SYNC_PARENT", FALSE);
		fx.init();
		fx.make_task();

		/* The async child is still pending */
		CHECK_FALSE(fx.run_filters());
		fx.clock.advance(0.1);
		auto &cbd = fx.cbdata["ASYNC_CHILD"];
		REQUIRE(cbd.item != nullptr);
		CHECK(rspamd_symcache_item_async_dec_check(fx.task, cbd.item, "unit-test"));

		std::map<std::string, profile_entry> by_name;
		for (const auto &[name, e]: fx.report(false)) {
			by_name[name] = e;
		}
		REQUIRE(by_name.size() == 3);
		CHECK(by_name["SYNC_PARENT"].time_ms == doctest::Approx(10.0));
		CHECK(by_name["SYNC_PARENT"].sync_time_ms == doctest::Approx(10.0));
		CHECK(by_name["SYNC_PARENT"].flags == 0);
		CHECK(by_name["SYNC_CHILD"].time_ms == doctest::Approx(200.0));
		CHECK(by_name["SYNC_CHILD"].flags == 0);
		CHECK(by_name["ASYNC_CHILD"].sync_time_ms == doctest::Approx(30.0));
		CHECK(by_name["ASYNC_CHILD"].time_ms == doctest::Approx(130.0));
		CHECK(by_name["ASYNC_CHILD"].flags == RSPAMD_SYMCACHE_PROFILE_ASYNC);
	}

	TEST_CASE("clock reads happen only for tasks that time items")
	{
		{
			symcache_profile_fixture fx;

			fx.add("PLAIN_A", 0.01);
			fx.add("PLAIN_B", 0.01);
			fx.init();
			fx.make_task();

			auto before = fx.clock.reads();
			CHECK(fx.run_filters());
			CHECK(fx.clock.reads() == before);
			CHECK_FALSE(rspamd_symcache_has_profile(fx.task));
		}
		{
			symcache_profile_fixture fx;

			fx.add("SEL", 0.01);
			fx.add("UNSEL_A", 0.01);
			fx.add("UNSEL_B", 0.01);
			rspamd_symcache_add_profiled_symbol(fx.cache, "SEL");
			fx.init();
			fx.make_task();

			auto before = fx.clock.reads();
			CHECK(fx.run_filters());
			/* Runtime base, item start and item end: nothing for unselected items */
			CHECK(fx.clock.reads() - before == 3);
			CHECK(rspamd_symcache_has_profile(fx.task));
		}
	}

	TEST_CASE("the profile flag times every executed item")
	{
		symcache_profile_fixture fx;

		fx.add("ITEM_A", 0.01);
		fx.add("ITEM_B", 0.02);
		fx.add("ITEM_C", 0.03);
		fx.init();
		fx.make_task(RSPAMD_TASK_FLAG_PROFILE);

		CHECK(fx.run_filters());

		auto rep = fx.report(true);
		REQUIRE(rep.size() == 3);

		std::map<std::string, double> times;
		for (const auto &[name, e]: rep) {
			times[name] = e.time_ms;
		}

		CHECK(times["ITEM_A"] == doctest::Approx(10.0));
		CHECK(times["ITEM_B"] == doctest::Approx(20.0));
		CHECK(times["ITEM_C"] == doctest::Approx(30.0));
		/* Nothing is selected, so the selective view is empty */
		CHECK(fx.report(false).empty());
	}

	TEST_CASE("a virtual child and its group select the parent once")
	{
		symcache_profile_fixture fx;

		auto parent = fx.add("PARENT_CB", 0.1);
		rspamd_symcache_add_symbol(fx.cache, "VIRT_CHILD", 0, nullptr, nullptr, SYMBOL_TYPE_VIRTUAL, parent);
		fx.add_to_group("VIRT_CHILD", "unit_group");
		/* The group of a secondary membership is selected as well */
		fx.add_to_group("VIRT_CHILD", "unit_second_group");

		rspamd_symcache_add_profiled_symbol(fx.cache, "VIRT_CHILD");
		rspamd_symcache_add_profiled_group(fx.cache, "unit_group");
		rspamd_symcache_add_profiled_group(fx.cache, "unit_second_group");
		fx.init();
		fx.make_task();

		CHECK(fx.run_filters());

		auto rep = fx.report(false);
		REQUIRE(rep.size() == 1);
		CHECK(rep[0].first == "PARENT_CB");
		CHECK(rep[0].second.time_ms == doctest::Approx(100.0));
	}

	TEST_CASE("a secondary group selects its symbols")
	{
		symcache_profile_fixture fx;

		fx.add("GROUPED", 0.01);
		fx.add("UNGROUPED", 0.01);
		fx.add_to_group("GROUPED", "first_group");
		fx.add_to_group("GROUPED", "second_group");
		rspamd_symcache_add_profiled_group(fx.cache, "second_group");
		fx.init();
		fx.make_task();

		CHECK(fx.run_filters());

		auto rep = fx.report(false);
		REQUIRE(rep.size() == 1);
		CHECK(rep[0].first == "GROUPED");
	}

	TEST_CASE("unknown names select nothing")
	{
		symcache_profile_fixture fx;

		fx.add("KNOWN", 0.01);
		rspamd_symcache_add_profiled_symbol(fx.cache, "NO_SUCH_SYMBOL");
		rspamd_symcache_add_profiled_group(fx.cache, "no_such_group");
		fx.init();
		fx.make_task();

		CHECK(fx.run_filters());
		CHECK(fx.report(false).empty());
		CHECK(fx.report(true).empty());
	}

	TEST_CASE("a request after init resolves immediately")
	{
		symcache_profile_fixture fx;

		fx.add("LATE", 0.01);
		fx.init();
		rspamd_symcache_add_profiled_symbol(fx.cache, "LATE");
		fx.make_task();

		CHECK(fx.run_filters());
		CHECK(fx.report(false).size() == 1);
	}

	TEST_CASE("a symbol registered after init is covered")
	{
		symcache_profile_fixture fx;

		fx.add("EARLY", 0.01);
		rspamd_symcache_add_profiled_symbol(fx.cache, "DYNAMIC");
		fx.init();

		fx.add("DYNAMIC", 0.02);
		rspamd_symcache_promote_resort(fx.cache);
		fx.make_task();

		CHECK(fx.run_filters());

		auto rep = fx.report(false);
		REQUIRE(rep.size() == 1);
		CHECK(rep[0].first == "DYNAMIC");
	}

	TEST_CASE("a disabled item is absent")
	{
		symcache_profile_fixture fx;

		fx.add("DISABLED_ONE", 0.01);
		fx.add("ENABLED_ONE", 0.01);
		rspamd_symcache_add_profiled_symbol(fx.cache, "DISABLED_ONE");
		rspamd_symcache_add_profiled_symbol(fx.cache, "ENABLED_ONE");
		fx.init();
		fx.make_task();

		/* The runtime is created by the first processed stage */
		CHECK(rspamd_symcache_process_symbols(fx.task, fx.cache, RSPAMD_TASK_STAGE_PRE_FILTERS));
		CHECK(rspamd_symcache_disable_symbol(fx.task, fx.cache, "DISABLED_ONE"));
		CHECK(fx.run_filters());

		auto rep = fx.report(false);
		REQUIRE(rep.size() == 1);
		CHECK(rep[0].first == "ENABLED_ONE");
	}

	TEST_CASE("a task without a runtime reports nothing")
	{
		symcache_profile_fixture fx;

		fx.add("NEVER_RUN", 0.01);
		rspamd_symcache_add_profiled_symbol(fx.cache, "NEVER_RUN");
		fx.init();
		fx.make_task();

		std::vector<std::pair<std::string, profile_entry>> out;
		CHECK(rspamd_symcache_profile_foreach(fx.task, TRUE, profile_collect_cb, &out) == 0);
		CHECK(out.empty());
	}

	TEST_CASE("the parts of a check are reported as the check")
	{
		symcache_profile_fixture fx;

		auto check = fx.add("CHECK", 0.001);
		fx.add_part("CHECK_EARLY", check, 0.01, true);
		fx.add_part("CHECK_LATE", check, 0.02, true);
		rspamd_symcache_add_profiled_symbol(fx.cache, "CHECK");
		fx.init();
		fx.make_task();

		/* Both parts have sent their requests: 30 ms of synchronous work */
		CHECK_FALSE(fx.run_filters());
		CHECK(fx.report(false).empty());

		fx.clock.advance(0.1);
		fx.finish("CHECK_EARLY");
		/* The other part is in flight, so the check is */
		CHECK(fx.report(false).empty());

		fx.clock.advance(0.05);
		/* The check itself runs when its last part is done */
		fx.finish("CHECK_LATE");

		auto rep = fx.report(false);
		REQUIRE(rep.size() == 1);
		CHECK(rep[0].first == "CHECK");
		/* The parts have waited together: 30 + 100 + 50 + 1, not the sum of their times */
		CHECK(rep[0].second.time_ms == doctest::Approx(181.0));
		CHECK(rep[0].second.sync_time_ms == doctest::Approx(31.0));
		CHECK(rep[0].second.flags == RSPAMD_SYMCACHE_PROFILE_ASYNC);
		/* `all` does not list the parts either */
		CHECK(fx.report(true).size() == 1);
	}

	TEST_CASE("a pause between the parts of a check is not its time")
	{
		symcache_profile_fixture fx;

		auto check = fx.add("CHECK", 0.001);
		fx.add_part("CHECK_EARLY", check, 0.01);
		fx.add_part("CHECK_LATE", check, 0.02);
		fx.add("SLOW_OTHER", 0.005, true);
		rspamd_symcache_add_delayed_dependency(fx.cache, "CHECK_LATE", "SLOW_OTHER", FALSE);
		rspamd_symcache_add_profiled_symbol(fx.cache, "CHECK");
		fx.init();
		fx.make_task();

		CHECK_FALSE(fx.run_filters());
		/* The first part is done, the second one has not started: nothing is in flight */
		auto rep = fx.report(false);
		REQUIRE(rep.size() == 1);
		CHECK(rep[0].first == "CHECK");
		CHECK(rep[0].second.time_ms == doctest::Approx(10.0));

		fx.clock.advance(0.5);
		fx.finish("SLOW_OTHER");

		rep = fx.report(false);
		REQUIRE(rep.size() == 1);
		CHECK(rep[0].first == "CHECK");
		/* 10 + 20 + 1: the wait for the other symbol is not the work of the check */
		CHECK(rep[0].second.time_ms == doctest::Approx(31.0));
		CHECK(rep[0].second.sync_time_ms == doctest::Approx(31.0));
		CHECK(rep[0].second.flags == 0);
	}

	TEST_CASE("a check with parts is selected as a whole")
	{
		const auto run = [](const char *symbol, const char *group) {
			symcache_profile_fixture fx;

			auto check = fx.add("CHECK", 0.001);
			fx.add_part("CHECK_PART", check, 0.05);
			rspamd_symcache_add_symbol(fx.cache, "CHECK_RESULT", 0, nullptr, nullptr, SYMBOL_TYPE_VIRTUAL, check);
			fx.add_to_group("CHECK_RESULT", "check_group");
			fx.add("OTHER", 0.02);

			if (symbol) {
				rspamd_symcache_add_profiled_symbol(fx.cache, symbol);
			}
			if (group) {
				rspamd_symcache_add_profiled_group(fx.cache, group);
			}

			fx.init();
			fx.make_task();
			CHECK(fx.run_filters());

			return fx.report(false);
		};

		SUBCASE("by its name")
		{
			auto rep = run("CHECK", nullptr);
			REQUIRE(rep.size() == 1);
			CHECK(rep[0].first == "CHECK");
			CHECK(rep[0].second.time_ms == doctest::Approx(51.0));
		}
		SUBCASE("by a virtual symbol")
		{
			auto rep = run("CHECK_RESULT", nullptr);
			REQUIRE(rep.size() == 1);
			CHECK(rep[0].first == "CHECK");
			CHECK(rep[0].second.time_ms == doctest::Approx(51.0));
		}
		SUBCASE("by the group of a virtual symbol")
		{
			auto rep = run(nullptr, "check_group");
			REQUIRE(rep.size() == 1);
			CHECK(rep[0].first == "CHECK");
			CHECK(rep[0].second.time_ms == doctest::Approx(51.0));
		}
		SUBCASE("by the name of a part")
		{
			auto rep = run("CHECK_PART", nullptr);
			REQUIRE(rep.size() == 1);
			CHECK(rep[0].first == "CHECK");
			CHECK(rep[0].second.time_ms == doctest::Approx(51.0));
		}
		SUBCASE("not by another symbol")
		{
			auto rep = run("OTHER", nullptr);
			REQUIRE(rep.size() == 1);
			CHECK(rep[0].first == "OTHER");
		}
	}

	TEST_CASE("a part registered after its check was selected is timed")
	{
		symcache_profile_fixture fx;

		fx.add("EARLY", 0.01);
		fx.init();

		auto check = fx.add("CHECK", 0.001);
		/* Resolved at once: the check has no parts yet */
		rspamd_symcache_add_profiled_symbol(fx.cache, "CHECK");
		fx.add_part("CHECK_PART", check, 0.05);
		rspamd_symcache_promote_resort(fx.cache);
		fx.make_task();

		CHECK(fx.run_filters());

		auto rep = fx.report(false);
		REQUIRE(rep.size() == 1);
		CHECK(rep[0].first == "CHECK");
		CHECK(rep[0].second.time_ms == doctest::Approx(51.0));
	}

	TEST_CASE("the profile flag reports a check with parts once")
	{
		symcache_profile_fixture fx;

		auto check = fx.add("CHECK", 0.001);
		fx.add_part("CHECK_PART", check, 0.05);
		fx.add("OTHER", 0.02);
		fx.init();
		fx.make_task(RSPAMD_TASK_FLAG_PROFILE);

		CHECK(fx.run_filters());

		std::map<std::string, profile_entry> by_name;
		for (const auto &[name, e]: fx.report(true)) {
			by_name[name] = e;
		}
		REQUIRE(by_name.size() == 2);
		CHECK(by_name["CHECK"].time_ms == doctest::Approx(51.0));
		CHECK(by_name["OTHER"].time_ms == doctest::Approx(20.0));
		CHECK(fx.report(false).empty());
	}

	TEST_CASE("a hanging part makes its check unfinished")
	{
		symcache_profile_fixture fx;

		auto check = fx.add("CHECK", 0.001);
		fx.add_part("CHECK_HANGS", check, 0.01, true);
		fx.add_part("CHECK_DONE", check, 0.02);
		rspamd_symcache_add_profiled_symbol(fx.cache, "CHECK");
		fx.init();
		fx.make_task();

		fx.run_filters();
		/* Same stage: the part is merely in flight */
		CHECK(fx.report(false).empty());

		fx.clock.advance(2.0);
		rspamd_symcache_process_symbols(fx.task, fx.cache, RSPAMD_TASK_STAGE_POST_FILTERS);

		auto rep = fx.report(false);
		REQUIRE(rep.size() == 1);
		CHECK(rep[0].first == "CHECK");
		CHECK(rep[0].second.flags == (RSPAMD_SYMCACHE_PROFILE_ASYNC | RSPAMD_SYMCACHE_PROFILE_UNFINISHED));
		/* The time so far; the check itself has not run */
		CHECK(rep[0].second.time_ms == doctest::Approx(2030.0));
		CHECK(rep[0].second.sync_time_ms == doctest::Approx(30.0));
	}

	TEST_CASE("a part replayed from a checkpoint brings the time of its run")
	{
		symcache_profile_fixture fx;
		const auto envelope = symcache_profile_fixture::envelope;

		auto check = fx.add("CHECK", 0.001);
		auto early = fx.add_part("CHECK_EARLY", check, 0.3, true);
		fx.add_part("CHECK_LATE", check, 0.02);
		REQUIRE(rspamd_symcache_set_symbol_inputs(fx.cache, early, envelope));
		REQUIRE(rspamd_symcache_set_symbol_replay(fx.cache, early, 1));
		rspamd_symcache_add_profiled_symbol(fx.cache, "CHECK");
		fx.init();
		fx.make_task();

		/* The early part runs alone, before the message is there */
		REQUIRE(rspamd_symcache_process_checkpoint(fx.task, fx.cache, envelope) ==
				RSPAMD_SYMCACHE_CHECKPOINT_PENDING);
		/* A checkpoint is one step: the part is in flight and not hanging */
		CHECK(fx.report(false).empty());
		fx.clock.advance(0.2);
		/* A checkpoint is complete when the session has no events */
		fx.cbdata["CHECK_EARLY"].dec_on_fin = true;
		rspamd_session_remove_event(fx.task->s, profile_event_fin, &fx.cbdata["CHECK_EARLY"]);
		REQUIRE(rspamd_symcache_process_checkpoint(fx.task, fx.cache, envelope) ==
				RSPAMD_SYMCACHE_CHECKPOINT_COMPLETE);

		/* The check has not run and the late part is deferred: the row is the early part */
		auto rep = fx.report(false);
		REQUIRE(rep.size() == 1);
		CHECK(rep[0].first == "CHECK");
		CHECK(rep[0].second.time_ms == doctest::Approx(500.0));
		CHECK(rep[0].second.sync_time_ms == doctest::Approx(300.0));
		CHECK(rep[0].second.flags == RSPAMD_SYMCACHE_PROFILE_ASYNC);

		auto *record = rspamd_symcache_export_checkpoint(fx.task, "unit-test");
		REQUIRE(record != nullptr);

		/* The record has the run of the part: microseconds, asynchronous */
		const auto *run = symcache_profile_fixture::recorded_timing(record, "CHECK_EARLY");
		REQUIRE(run != nullptr);
		REQUIRE(ucl_object_type(run) == UCL_ARRAY);
		REQUIRE(run->len == 3);
		CHECK(ucl_object_toint(ucl_array_find_index(run, 0)) == 500000);
		CHECK(ucl_object_toint(ucl_array_find_index(run, 1)) == 300000);
		CHECK(ucl_object_toboolean(ucl_array_find_index(run, 2)));

		/* A call of the replayed part would show */
		fx.cbdata["CHECK_EARLY"].sync_time = 1000.0;
		CHECK(fx.replay_scan(record));

		/*
		 * The early part is replayed and not called. The row is what has run
		 * here, 21 ms, and the run of the part in the scan that made the record
		 */
		rep = fx.report(false);
		REQUIRE(rep.size() == 1);
		CHECK(rep[0].first == "CHECK");
		CHECK(rep[0].second.time_ms == doctest::Approx(521.0));
		CHECK(rep[0].second.sync_time_ms == doctest::Approx(321.0));
		CHECK(rep[0].second.flags == (RSPAMD_SYMCACHE_PROFILE_ASYNC | RSPAMD_SYMCACHE_PROFILE_REPLAYED));
	}

	TEST_CASE("a replayed item is reported with its run in the scan of the record")
	{
		symcache_profile_fixture fx;

		auto early = fx.add("EARLY", 0.3, true);
		fx.add("LATE", 0.02);
		REQUIRE(rspamd_symcache_set_symbol_inputs(fx.cache, early, symcache_profile_fixture::envelope));
		REQUIRE(rspamd_symcache_set_symbol_replay(fx.cache, early, 1));
		rspamd_symcache_add_profiled_symbol(fx.cache, "EARLY");
		rspamd_symcache_add_profiled_symbol(fx.cache, "LATE");
		fx.init();
		fx.make_task();

		auto *record = fx.data_scan("EARLY", 0.2);

		fx.cbdata["EARLY"].sync_time = 1000.0;
		CHECK(fx.replay_scan(record));

		/* Not called here: without the run of the record it would have no row */
		auto rep = fx.report(false);
		REQUIRE(rep.size() == 2);

		for (const auto &[name, entry]: rep) {
			if (name == "EARLY") {
				CHECK(entry.time_ms == doctest::Approx(500.0));
				CHECK(entry.sync_time_ms == doctest::Approx(300.0));
				CHECK(entry.flags == (RSPAMD_SYMCACHE_PROFILE_ASYNC | RSPAMD_SYMCACHE_PROFILE_REPLAYED));
			}
			else {
				CHECK(name == "LATE");
				CHECK(entry.time_ms == doctest::Approx(20.0));
				CHECK(entry.flags == 0);
			}
		}
	}

	TEST_CASE("a record of a scan that has timed nothing brings no time")
	{
		symcache_profile_fixture fx;

		auto check = fx.add("CHECK", 0.001);
		auto part = fx.add_part("CHECK_EARLY", check, 0.3, true);
		fx.add_part("CHECK_LATE", check, 0.02);
		auto early = fx.add("EARLY", 0.1);

		for (auto id: {part, early}) {
			REQUIRE(rspamd_symcache_set_symbol_inputs(fx.cache, id, symcache_profile_fixture::envelope));
			REQUIRE(rspamd_symcache_set_symbol_replay(fx.cache, id, 1));
		}

		/* Nothing is selected: only a task with the profile flag is timed */
		fx.init();
		fx.make_task();

		auto *record = fx.data_scan("CHECK_EARLY", 0.2);

		CHECK(symcache_profile_fixture::recorded_timing(record, "CHECK_EARLY") == nullptr);
		CHECK(symcache_profile_fixture::recorded_timing(record, "EARLY") == nullptr);
		CHECK(fx.replay_scan(record, RSPAMD_TASK_FLAG_PROFILE));

		/* The replayed item has no row. The check has what it has done here, and the flag */
		auto rep = fx.report(true);
		REQUIRE(rep.size() == 1);
		CHECK(rep[0].first == "CHECK");
		CHECK(rep[0].second.time_ms == doctest::Approx(21.0));
		CHECK(rep[0].second.sync_time_ms == doctest::Approx(21.0));
		CHECK(rep[0].second.flags == RSPAMD_SYMCACHE_PROFILE_REPLAYED);
	}

	TEST_CASE("the run of a timed check takes no room of the checks in a record")
	{
		symcache_profile_fixture fx;
		const auto envelope = symcache_profile_fixture::envelope;
		/* What a check and the fact `x` reserve in the journal of a DATA scan, and its limit */
		constexpr std::size_t check_room = 2 + 256, fact_room = 32 + 1, limit = 64 * 1024;
		std::size_t fact_len = 0;
		std::vector<const char *> names{"PA", "PB"};

		auto timed = fx.add("PA", 0.3);
		auto fact = rspamd_symcache_add_symbol(fx.cache, "PB", 0, profile_fact_callback, &fact_len,
											   SYMBOL_TYPE_NORMAL, -1);
		std::vector<int> ids{timed, fact};
		bool with_run = false;

		/*
		 * The checks leave less room in the journal than a run used to
		 * reserve there, so with one a later check found none and the scan
		 * had no record at all
		 */
		SUBCASE("the run is exported where the record has room for it")
		{
			/* A check takes less of a record than it reserves, so four more leave the room */
			for (const auto *name: {"F1", "F2", "F3", "F4"}) {
				names.push_back(name);
				ids.push_back(fx.add(name, 0.001));
			}

			with_run = true;
		}

		SUBCASE("the run is left out where the record has no room for it")
		{
			names.push_back("F1");
			ids.push_back(fx.add("F1", 0.001));
		}

		fact_len = limit - 80 - names.size() * check_room - fact_room;

		for (auto id: ids) {
			REQUIRE(rspamd_symcache_set_symbol_inputs(fx.cache, id, envelope));
			REQUIRE(rspamd_symcache_set_symbol_replay(fx.cache, id, 1));
		}

		/* The timed check finishes before the others take their room */
		for (std::size_t i = 1; i < names.size(); i++) {
			rspamd_symcache_add_delayed_dependency(fx.cache, names[i], "PA", FALSE);
		}

		rspamd_symcache_add_profiled_symbol(fx.cache, "PA");
		fx.init();
		fx.make_task();

		REQUIRE(rspamd_symcache_process_checkpoint(fx.task, fx.cache, envelope) ==
				RSPAMD_SYMCACHE_CHECKPOINT_COMPLETE);

		auto *record = rspamd_symcache_export_checkpoint(fx.task, "unit-test");
		REQUIRE(record != nullptr);

		const auto *checks = ucl_object_lookup(record, "checks");
		REQUIRE(checks != nullptr);
		CHECK(checks->len == names.size());

		for (const auto *name: names) {
			CHECK(ucl_object_lookup(checks, name) != nullptr);
		}

		const auto *run = symcache_profile_fixture::recorded_timing(record, "PA");

		if (with_run) {
			REQUIRE(run != nullptr);
			CHECK(ucl_object_toint(ucl_array_find_index(run, 0)) == 300000);
		}
		else {
			CHECK(run == nullptr);
		}

		/* With or without the run, the record is one that is imported and replayed */
		fx.cbdata["PA"].sync_time = 1000.0;
		CHECK(fx.replay_scan(record));

		auto rep = fx.report(false);
		REQUIRE(rep.size() == (with_run ? 1 : 0));

		if (with_run) {
			CHECK(rep[0].first == "PA");
			CHECK(rep[0].second.time_ms == doctest::Approx(300.0));
			CHECK(rep[0].second.flags == RSPAMD_SYMCACHE_PROFILE_REPLAYED);
		}
	}

	TEST_CASE("a record with a malformed run of a check is not imported")
	{
		symcache_profile_fixture fx;

		auto early = fx.add("EARLY", 0.3, true);
		REQUIRE(rspamd_symcache_set_symbol_inputs(fx.cache, early, symcache_profile_fixture::envelope));
		REQUIRE(rspamd_symcache_set_symbol_replay(fx.cache, early, 1));
		rspamd_symcache_add_profiled_symbol(fx.cache, "EARLY");
		fx.init();
		fx.make_task();

		auto *record = fx.data_scan("EARLY", 0.2);
		auto *entry = const_cast<ucl_object_t *>(ucl_object_lookup(ucl_object_lookup(record, "checks"), "EARLY"));
		REQUIRE(entry != nullptr);

		ucl_object_t *run = nullptr;

		SUBCASE("the synchronous part is longer than the run")
		{
			run = ucl_object_typed_new(UCL_ARRAY);
			ucl_array_append(run, ucl_object_fromint(10));
			ucl_array_append(run, ucl_object_fromint(11));
			ucl_array_append(run, ucl_object_frombool(false));
		}

		SUBCASE("a time that does not fit")
		{
			run = ucl_object_typed_new(UCL_ARRAY);
			ucl_array_append(run, ucl_object_fromint(std::int64_t{1} << 32));
			ucl_array_append(run, ucl_object_fromint(0));
			ucl_array_append(run, ucl_object_frombool(false));
		}

		SUBCASE("a value is missing")
		{
			run = ucl_object_typed_new(UCL_ARRAY);
			ucl_array_append(run, ucl_object_fromint(10));
			ucl_array_append(run, ucl_object_fromint(10));
		}

		SUBCASE("not an array")
		{
			run = ucl_object_fromint(10);
		}

		REQUIRE(run != nullptr);
		ucl_object_replace_key(entry, run, "timing", 0, false);

		rspamd_task_free(fx.task);
		fx.task = nullptr;
		fx.make_task();
		CHECK_FALSE(rspamd_symcache_import_checkpoint(fx.task, record, "unit-test"));
		ucl_object_unref(record);
	}

	TEST_CASE("long times saturate instead of wrapping")
	{
		symcache_profile_fixture fx;

		/* More than 2^32 microseconds (about 4295 s) */
		fx.add("VERY_SLOW", 6000.0);
		rspamd_symcache_add_profiled_symbol(fx.cache, "VERY_SLOW");
		fx.init();
		fx.make_task();

		CHECK(fx.run_filters());

		auto rep = fx.report(false);
		REQUIRE(rep.size() == 1);
		CHECK(rep[0].second.time_ms == doctest::Approx(4294967.295));
		CHECK(rep[0].second.sync_time_ms == doctest::Approx(4294967.295));
	}
}

#endif
