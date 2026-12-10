/*
 * Copyright 2026 Vsevolod Stakhov
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 * http://www.apache.org/licenses/LICENSE-2.0
 */

#ifndef RSPAMD_CXX_UNIT_SYMCACHE_CHECKPOINT_HXX
#define RSPAMD_CXX_UNIT_SYMCACHE_CHECKPOINT_HXX

#include "libserver/task.h"
#include "libserver/rspamd_symcache.h"
#include "libmime/scan_result.h"
#include "lua/lua_common.h"
#include <deque>
#include <string>
#include <vector>
#include <functional>
#include <memory>

namespace {
struct checkpoint_fixture {
	struct callback_data {
		checkpoint_fixture *fixture;
		std::string name;
		bool async;
		struct rspamd_symcache_dynamic_item *item = nullptr;
		std::function<void(struct rspamd_task *)> run{};
		std::function<void(struct rspamd_task *)> complete{};
	};
	struct rspamd_config *cfg = rspamd_config_new(RSPAMD_CONFIG_INIT_DEFAULT);
	struct ev_loop *loop = ev_loop_new(0);
	struct rspamd_task *task = nullptr;
	std::deque<callback_data> callbacks;
	std::vector<std::string> calls;
	static constexpr unsigned int envelope = RSPAMD_SYMCACHE_INPUT_CONNECTION | RSPAMD_SYMCACHE_INPUT_HELO |
											 RSPAMD_SYMCACHE_INPUT_SENDER | RSPAMD_SYMCACHE_INPUT_RECIPIENTS;

	~checkpoint_fixture()
	{
		if (task) {
			rspamd_session_destroy(task->s);
			rspamd_task_free(task);
		}

		rspamd_config_free(cfg);
		ev_loop_destroy(loop);
	}

	static void event_done(gpointer ud)
	{
		auto *cb = static_cast<callback_data *>(ud);
		auto *task = cb->fixture->task;
		auto *saved = rspamd_symcache_set_cur_item(task, cb->item);

		if (cb->complete && !rspamd_session_blocked(task->s)) {
			cb->complete(task);
		}

		rspamd_symcache_item_async_dec_check(cb->fixture->task, cb->item, "checkpoint test");
		rspamd_symcache_set_cur_item(task, saved);
	}

	static void callback(struct rspamd_task *task, struct rspamd_symcache_dynamic_item *item, gpointer ud)
	{
		auto *cb = static_cast<callback_data *>(ud);
		cb->fixture->calls.push_back(cb->name);

		if (cb->run) {
			cb->run(task);
		}

		if (cb->async) {
			cb->item = item;
			rspamd_symcache_item_async_inc(task, item, "checkpoint test");
			rspamd_session_add_event(task->s, event_done, cb, "checkpoint test");
		}
		else {
			rspamd_symcache_finalize_item(task, item);
		}
	}

	void add(const char *name, unsigned int inputs = RSPAMD_SYMCACHE_INPUT_EOM, int type = SYMBOL_TYPE_NORMAL,
			 bool async = false, int priority = 0, unsigned int replay_version = 0)
	{
		callbacks.push_back({this, name, async});
		auto id = rspamd_symcache_add_symbol(cfg->cache, name, priority, callback, &callbacks.back(), type, -1);
		REQUIRE(id >= 0);
		REQUIRE(rspamd_symcache_set_symbol_inputs(cfg->cache, id, inputs));

		if (replay_version) {
			REQUIRE(rspamd_symcache_set_symbol_replay(cfg->cache, id, replay_version));
		}
	}

	void depends(const char *from, const char *to, bool hard = false)
	{
		rspamd_symcache_add_delayed_dependency(cfg->cache, from, to, hard);
	}

	void starts_after(const char *from, const char *to)
	{
		rspamd_symcache_add_delayed_start_dependency(cfg->cache, from, to, FALSE);
	}

	/* Completes the asynchronous event of one callback */
	void finish_async(const char *name)
	{
		for (auto &cb: callbacks) {
			if (cb.item && cb.name == name) {
				rspamd_session_remove_event(task->s, event_done, &cb);
				cb.item = nullptr;
			}
		}
	}

	auto filters()
	{
		return rspamd_symcache_process_symbols(task, cfg->cache, RSPAMD_TASK_STAGE_FILTERS);
	}

	void init()
	{
		REQUIRE(rspamd_symcache_init(cfg->cache));
		new_task();
	}

	void new_task()
	{
		if (task) {
			rspamd_session_destroy(task->s);
			rspamd_task_free(task);
		}

		task = rspamd_task_new(nullptr, cfg, nullptr, nullptr, loop, FALSE);
		task->s = rspamd_session_create(task->task_pool, nullptr, nullptr, nullptr, nullptr);
	}

	void run_lua(const char *source)
	{
		auto *L = RSPAMD_LUA_CFG_STATE(cfg);
		auto **pcfg = static_cast<struct rspamd_config **>(lua_newuserdata(L, sizeof(cfg)));
		*pcfg = cfg;
		rspamd_lua_setclass(L, rspamd_config_classname, -1);
		lua_setglobal(L, "checkpoint_config");
		auto ret = luaL_dostring(L, source);

		if (ret != 0) {
			FAIL(lua_tostring(L, -1));
			lua_pop(L, 1);
		}
	}

	auto checkpoint(unsigned int inputs = envelope)
	{
		return rspamd_symcache_process_checkpoint(task, cfg->cache, inputs);
	}

	void finish_async()
	{
		for (auto &cb: callbacks) {
			if (cb.item) {
				rspamd_session_remove_event(task->s, event_done, &cb);
				cb.item = nullptr;
			}
		}
	}

	void full_scan()
	{
		for (auto stage: {RSPAMD_TASK_STAGE_CONNFILTERS, RSPAMD_TASK_STAGE_PRE_FILTERS, RSPAMD_TASK_STAGE_FILTERS,
						  RSPAMD_TASK_STAGE_POST_FILTERS, RSPAMD_TASK_STAGE_IDEMPOTENT}) {
			REQUIRE(rspamd_symcache_process_symbols(task, cfg->cache, stage));
		}
	}
};
}// namespace

TEST_SUITE("symcache_checkpoint")
{
	TEST_CASE_FIXTURE(checkpoint_fixture, "owned parts preserve public selection and completion")
	{
		add("PUBLIC");
		add("EARLY", envelope);
		add("LATE", RSPAMD_SYMCACHE_INPUT_BODY);
		add("CONSUMER");
		REQUIRE(rspamd_symcache_set_execution_parent(cfg->cache, 1, 0));
		REQUIRE(rspamd_symcache_set_execution_parent(cfg->cache, 2, 0));
		REQUIRE(rspamd_symcache_add_symbol(cfg->cache, "OUTPUT", 0, nullptr, nullptr,
										   SYMBOL_TYPE_VIRTUAL, 0) >= 0);
		depends("CONSUMER", "OUTPUT");
		init();

		for (const auto *selected: {"PUBLIC", "OUTPUT"}) {
			new_task();
			calls.clear();
			REQUIRE(checkpoint(0) == RSPAMD_SYMCACHE_CHECKPOINT_COMPLETE);
			rspamd_symcache_disable_all_symbols(task, cfg->cache, 0);
			REQUIRE(rspamd_symcache_enable_symbol(task, cfg->cache, selected));
			REQUIRE(checkpoint() == RSPAMD_SYMCACHE_CHECKPOINT_COMPLETE);
			CHECK(calls == std::vector<std::string>{"EARLY"});
			full_scan();
			CHECK(calls == std::vector<std::string>{"EARLY", "LATE", "PUBLIC"});
		}

		new_task();
		calls.clear();
		full_scan();
		CHECK(calls.size() == 4);
		CHECK(calls[2] == "PUBLIC");
		CHECK(calls[3] == "CONSUMER");
	}

	TEST_CASE_FIXTURE(checkpoint_fixture, "owned parts inherit external prerequisites and conditions")
	{
		run_lua(R"lua(
local cfg = checkpoint_config
local parent = cfg:register_symbol { name = 'PUBLIC',
  condition = function(task)
    assert(task:get_check_fact('HEADER', 'ready'))
    owned_condition_calls = (owned_condition_calls or 0) + 1
    return false
  end,
  callback = function() error('parent condition was ignored') end,
}
cfg:register_symbol { name = 'PART', execution_parent = parent,
  required_inputs = {'connection'},
  callback = function() error('inherited condition was ignored') end,
}
cfg:register_symbol { name = 'HEADER', required_inputs = {'headers'},
  replay_version = 1,
  callback = function(task) task:set_check_fact('ready', true) end,
}
cfg:register_dependency('PUBLIC', 'HEADER')
)lua");
		init();
		REQUIRE(checkpoint() == RSPAMD_SYMCACHE_CHECKPOINT_COMPLETE);
		CHECK_FALSE(rspamd_symcache_is_checked(task, cfg->cache, "PART"));
		full_scan();
		CHECK(rspamd_symcache_is_checked(task, cfg->cache, "PART"));
		run_lua("assert(owned_condition_calls == 1)");
	}

	TEST_CASE_FIXTURE(checkpoint_fixture, "disabling a public check disables all its parts")
	{
		add("PUBLIC");
		add("EARLY", envelope);
		add("LATE");
		REQUIRE(rspamd_symcache_set_execution_parent(cfg->cache, 1, 0));
		REQUIRE(rspamd_symcache_set_execution_parent(cfg->cache, 2, 0));
		CHECK_FALSE(rspamd_symcache_set_execution_parent(cfg->cache, 0, 1));
		CHECK_FALSE(rspamd_symcache_set_execution_parent(cfg->cache, 2, 1));
		init();
		REQUIRE(checkpoint(0) == RSPAMD_SYMCACHE_CHECKPOINT_COMPLETE);
		REQUIRE(rspamd_symcache_disable_symbol(task, cfg->cache, "PUBLIC"));
		REQUIRE(rspamd_symcache_enable_symbol(task, cfg->cache, "EARLY"));
		REQUIRE(checkpoint() == RSPAMD_SYMCACHE_CHECKPOINT_COMPLETE);
		full_scan();
		CHECK(calls.empty());
	}

	TEST_CASE_FIXTURE(checkpoint_fixture, "checkpoint waits for transitive asynchronous prerequisites")
	{
		add("DNS", envelope, SYMBOL_TYPE_NORMAL, true);
		add("WHITELIST", envelope);
		add("BLACKLIST", envelope);
		depends("WHITELIST", "DNS");
		depends("BLACKLIST", "WHITELIST");
		init();
		REQUIRE(checkpoint() == RSPAMD_SYMCACHE_CHECKPOINT_PENDING);
		CHECK(calls == std::vector<std::string>{"DNS"});
		finish_async();
		REQUIRE(checkpoint() == RSPAMD_SYMCACHE_CHECKPOINT_COMPLETE);
		CHECK(calls == std::vector<std::string>{"DNS", "WHITELIST", "BLACKLIST"});
	}

	TEST_CASE_FIXTURE(checkpoint_fixture, "owned parts inherit explicit-disable admission")
	{
		add("PUBLIC", RSPAMD_SYMCACHE_INPUT_EOM, SYMBOL_TYPE_NORMAL | SYMBOL_TYPE_EXPLICIT_DISABLE);
		add("EARLY", envelope);
		add("LATE");
		REQUIRE(rspamd_symcache_set_execution_parent(cfg->cache, 1, 0));
		REQUIRE(rspamd_symcache_set_execution_parent(cfg->cache, 2, 0));
		init();
		REQUIRE(checkpoint(0) == RSPAMD_SYMCACHE_CHECKPOINT_COMPLETE);
		rspamd_symcache_disable_all_symbols(task, cfg->cache, SYMBOL_TYPE_EXPLICIT_DISABLE);
		REQUIRE(checkpoint() == RSPAMD_SYMCACHE_CHECKPOINT_COMPLETE);
		CHECK(calls == std::vector<std::string>{"EARLY"});
		full_scan();
		CHECK(calls == std::vector<std::string>{"EARLY", "LATE", "PUBLIC"});
	}

	TEST_CASE_FIXTURE(checkpoint_fixture, "Lua declarations are validated and conditions remain EOM-only")
	{
		run_lua(R"lua(
local cfg = checkpoint_config
for _, invalid in ipairs({'sender', {'unknown'}, {false}, {sender = true},
    {[0] = 'sender'}, {[1.5] = 'sender'}, {'sender\0body'}}) do
  assert(not pcall(function()
    cfg:register_symbol({name = 'INVALID_INPUT', required_inputs = invalid,
      callback = function() end})
  end))
end
cfg:register_symbol({name = 'LUA_EARLY', required_inputs = {'sender'},
  callback = function(task) task:insert_result('LUA_EARLY', 1) end})
cfg:register_symbol({name = 'LUA_CONDITION', required_inputs = {'sender'},
  condition = function(task)
    condition_calls = (condition_calls or 0) + 1
    return true
  end,
  callback = function(task) task:insert_result('LUA_CONDITION', 1) end})
)lua");
		init();
		REQUIRE(checkpoint() == RSPAMD_SYMCACHE_CHECKPOINT_COMPLETE);
		CHECK(rspamd_task_find_symbol_result(task, "LUA_EARLY", nullptr) != nullptr);
		CHECK_FALSE(rspamd_symcache_is_symbol_enabled(task, cfg->cache, "LUA_CONDITION"));
		run_lua("assert(condition_calls == nil)");
		full_scan();
		CHECK(rspamd_task_find_symbol_result(task, "LUA_CONDITION", nullptr) != nullptr);
		run_lua("assert(condition_calls == 1)");
	}

	TEST_CASE_FIXTURE(checkpoint_fixture,
					  "disabled deferred checks can be re-enabled without bypassing input readiness")
	{
		add("BODY", RSPAMD_SYMCACHE_INPUT_BODY);
		init();
		REQUIRE(checkpoint() == RSPAMD_SYMCACHE_CHECKPOINT_COMPLETE);
		rspamd_symcache_disable_all_symbols(task, cfg->cache, 0);
		REQUIRE(rspamd_symcache_enable_symbol(task, cfg->cache, "BODY"));
		CHECK_FALSE(rspamd_symcache_is_checked(task, cfg->cache, "BODY"));
		REQUIRE(checkpoint() == RSPAMD_SYMCACHE_CHECKPOINT_COMPLETE);
		CHECK(calls.empty());
		full_scan();
		CHECK(calls == std::vector<std::string>{"BODY"});
	}

	TEST_CASE_FIXTURE(checkpoint_fixture, "abort cancels asynchronous work without starting dependents")
	{
		add("DNS", envelope, SYMBOL_TYPE_NORMAL, true);
		add("CONSUMER", envelope);
		depends("CONSUMER", "DNS");
		init();
		REQUIRE(checkpoint() == RSPAMD_SYMCACHE_CHECKPOINT_PENDING);
		rspamd_session_destroy(task->s);
		CHECK(checkpoint() == RSPAMD_SYMCACHE_CHECKPOINT_ERROR);
		CHECK(calls == std::vector<std::string>{"DNS"});
	}

	TEST_CASE_FIXTURE(checkpoint_fixture,
					  "checkpoint preserves content checks for EOM and does not repeat completed checks")
	{
		add("ENVELOPE", envelope);
		add("BODY", RSPAMD_SYMCACHE_INPUT_BODY);
		add("DEPENDENT", envelope);
		add("LEGACY", RSPAMD_SYMCACHE_INPUT_EOM, SYMBOL_TYPE_NORMAL | SYMBOL_TYPE_EMPTY);
		add("POST", 0, SYMBOL_TYPE_POSTFILTER);
		add("OBSERVER", 0, SYMBOL_TYPE_IDEMPOTENT);
		depends("DEPENDENT", "BODY", true);
		init();
		REQUIRE(checkpoint() == RSPAMD_SYMCACHE_CHECKPOINT_COMPLETE);
		CHECK(calls == std::vector<std::string>{"ENVELOPE"});
		CHECK(task->message == nullptr);
		CHECK(task->processed_stages == 0);
		CHECK_FALSE(rspamd_symcache_is_checked(task, cfg->cache, "BODY"));
		CHECK_FALSE(rspamd_symcache_is_checked(task, cfg->cache, "DEPENDENT"));
		REQUIRE(checkpoint() == RSPAMD_SYMCACHE_CHECKPOINT_COMPLETE);
		CHECK(calls.size() == 1);
		full_scan();
		CHECK(calls.size() == 6);
		CHECK(std::count(calls.begin(), calls.end(), "ENVELOPE") == 1);
		CHECK(std::find(calls.begin(), calls.end(), "BODY") < std::find(calls.begin(), calls.end(), "DEPENDENT"));
		CHECK(checkpoint() == RSPAMD_SYMCACHE_CHECKPOINT_ERROR);
	}

	TEST_CASE_FIXTURE(checkpoint_fixture, "a finished prerequisite starts its dependent while other events are in flight")
	{
		add("DNS", envelope, SYMBOL_TYPE_NORMAL, true);
		add("SLOW", envelope, SYMBOL_TYPE_NORMAL, true);
		add("CONSUMER", envelope);
		depends("CONSUMER", "DNS");
		init();
		REQUIRE(checkpoint() == RSPAMD_SYMCACHE_CHECKPOINT_PENDING);
		CHECK(calls == std::vector<std::string>{"DNS", "SLOW"});
		auto &dns = callbacks.front();
		rspamd_session_remove_event(task->s, event_done, &dns);
		dns.item = nullptr;
		/* SLOW is still pending, yet CONSUMER must not wait for it */
		CHECK(calls == std::vector<std::string>{"DNS", "SLOW", "CONSUMER"});
		REQUIRE(checkpoint() == RSPAMD_SYMCACHE_CHECKPOINT_PENDING);
		finish_async();
		REQUIRE(checkpoint() == RSPAMD_SYMCACHE_CHECKPOINT_COMPLETE);
		CHECK(calls.size() == 3);
	}

	TEST_CASE_FIXTURE(checkpoint_fixture, "async prerequisite drains before its dependent without completing the task")
	{
		add("DNS", envelope, SYMBOL_TYPE_NORMAL, true);
		add("CONSUMER", envelope);
		depends("CONSUMER", "DNS");
		init();
		REQUIRE(checkpoint() == RSPAMD_SYMCACHE_CHECKPOINT_PENDING);
		CHECK(calls == std::vector<std::string>{"DNS"});
		REQUIRE(checkpoint() == RSPAMD_SYMCACHE_CHECKPOINT_PENDING);
		CHECK(calls.size() == 1);
		CHECK_FALSE(rspamd_symcache_process_symbols(task, cfg->cache, RSPAMD_TASK_STAGE_CONNFILTERS));
		finish_async();
		REQUIRE(checkpoint() == RSPAMD_SYMCACHE_CHECKPOINT_COMPLETE);
		CHECK(calls == std::vector<std::string>{"DNS", "CONSUMER"});
		CHECK(task->processed_stages == 0);
		full_scan();
		CHECK(calls.size() == 2);
	}

	TEST_CASE_FIXTURE(checkpoint_fixture, "a start dependency orders the callbacks without waiting for events")
	{
		auto message_first = false;

		/* Whatever the order of the cache is, the dependency is called first */
		SUBCASE("the dependent is registered first")
		{
			message_first = true;
		}
		SUBCASE("the dependency is registered first")
		{
		}

		if (message_first) {
			add("MESSAGE", RSPAMD_SYMCACHE_INPUT_EOM, SYMBOL_TYPE_NORMAL, true);
		}

		add("ENVELOPE", envelope, SYMBOL_TYPE_NORMAL, true);

		if (!message_first) {
			add("MESSAGE", RSPAMD_SYMCACHE_INPUT_EOM, SYMBOL_TYPE_NORMAL, true);
		}

		add("CONSUMER");
		starts_after("MESSAGE", "ENVELOPE");
		depends("CONSUMER", "ENVELOPE");
		init();
		CHECK_FALSE(filters());
		/* ENVELOPE is in flight: MESSAGE runs with it, an ordinary dependent waits */
		CHECK(calls == std::vector<std::string>{"ENVELOPE", "MESSAGE"});
		finish_async("MESSAGE");
		CHECK(calls.size() == 2);
		finish_async("ENVELOPE");
		CHECK(calls == std::vector<std::string>{"ENVELOPE", "MESSAGE", "CONSUMER"});
		CHECK(filters());

		std::unique_ptr<ucl_object_t, decltype(&ucl_object_unref)> details{ucl_object_typed_new(UCL_OBJECT),
																		   &ucl_object_unref};
		rspamd_symcache_get_symbol_details(cfg->cache, "MESSAGE", details.get());
		const auto *dep = ucl_array_head(ucl_object_lookup(details.get(), "dependencies"));
		REQUIRE(dep != nullptr);
		CHECK(std::string{ucl_object_tostring(ucl_object_lookup(dep, "symbol"))} == "ENVELOPE");
		CHECK(ucl_object_toboolean(ucl_object_lookup(dep, "start")));
		details.reset(ucl_object_typed_new(UCL_OBJECT));
		rspamd_symcache_get_symbol_details(cfg->cache, "CONSUMER", details.get());
		dep = ucl_array_head(ucl_object_lookup(details.get(), "dependencies"));
		REQUIRE(dep != nullptr);
		CHECK_FALSE(ucl_object_toboolean(ucl_object_lookup(dep, "start")));
	}

	TEST_CASE_FIXTURE(checkpoint_fixture, "a start dependent waits until its dependency can start")
	{
		add("MESSAGE");
		add("GATE", envelope, SYMBOL_TYPE_NORMAL, true);
		add("ENVELOPE", envelope, SYMBOL_TYPE_NORMAL, true);
		add("CONSUMER");
		depends("ENVELOPE", "GATE");
		depends("CONSUMER", "ENVELOPE");
		starts_after("MESSAGE", "ENVELOPE");
		init();
		CHECK_FALSE(filters());
		CHECK(calls == std::vector<std::string>{"GATE"});
		finish_async("GATE");
		/* Released by the start of ENVELOPE, which is still in flight */
		CHECK(calls == std::vector<std::string>{"GATE", "ENVELOPE", "MESSAGE"});
		CHECK_FALSE(filters());
		finish_async();
		CHECK(calls == std::vector<std::string>{"GATE", "ENVELOPE", "MESSAGE", "CONSUMER"});
		CHECK(filters());
	}

	TEST_CASE_FIXTURE(checkpoint_fixture, "a start dependent does not wait for a dependency that will not run")
	{
		add("MESSAGE");
		add("ENVELOPE", RSPAMD_SYMCACHE_INPUT_BODY, SYMBOL_TYPE_NORMAL, true);
		starts_after("MESSAGE", "ENVELOPE");
		init();
		REQUIRE(checkpoint() == RSPAMD_SYMCACHE_CHECKPOINT_COMPLETE);
		REQUIRE(rspamd_symcache_disable_symbol(task, cfg->cache, "ENVELOPE"));
		full_scan();
		CHECK(calls == std::vector<std::string>{"MESSAGE"});
	}

	TEST_CASE_FIXTURE(checkpoint_fixture, "an ordinary dependency on the same symbol overrides a start one")
	{
		add("MESSAGE");
		add("ENVELOPE", envelope, SYMBOL_TYPE_NORMAL, true);
		starts_after("MESSAGE", "ENVELOPE");
		depends("MESSAGE", "ENVELOPE");
		init();
		CHECK_FALSE(filters());
		CHECK(calls == std::vector<std::string>{"ENVELOPE"});
		finish_async();
		CHECK(calls == std::vector<std::string>{"ENVELOPE", "MESSAGE"});
		CHECK(filters());
	}

	TEST_CASE_FIXTURE(checkpoint_fixture, "new input unblocks deferred checks and shrinking input is rejected")
	{
		add("SENDER", RSPAMD_SYMCACHE_INPUT_SENDER);
		add("BODY", RSPAMD_SYMCACHE_INPUT_BODY);
		init();
		REQUIRE(checkpoint() == RSPAMD_SYMCACHE_CHECKPOINT_COMPLETE);
		REQUIRE(checkpoint(envelope | RSPAMD_SYMCACHE_INPUT_BODY) == RSPAMD_SYMCACHE_CHECKPOINT_COMPLETE);
		CHECK(calls.size() == 2);
		CHECK(checkpoint() == RSPAMD_SYMCACHE_CHECKPOINT_ERROR);
		CHECK(checkpoint(RSPAMD_SYMCACHE_INPUT_ALL) == RSPAMD_SYMCACHE_CHECKPOINT_ERROR);
		CHECK(checkpoint(~0u) == RSPAMD_SYMCACHE_CHECKPOINT_ERROR);
	}

	TEST_CASE_FIXTURE(checkpoint_fixture, "partial score does not suppress remaining early evidence")
	{
		add("FIRST", envelope);
		add("SECOND", envelope);
		depends("SECOND", "FIRST");
		init();
		task->result->score = 1000.0;
		REQUIRE(checkpoint() == RSPAMD_SYMCACHE_CHECKPOINT_COMPLETE);
		CHECK(calls == std::vector<std::string>{"FIRST", "SECOND"});
	}

	TEST_CASE_FIXTURE(checkpoint_fixture, "symbol state tells fired, settled and unsettled producers apart")
	{
		auto hit = [this](const char *name, const char *parent) {
			REQUIRE(rspamd_symcache_add_symbol(cfg->cache, name, 0, nullptr, nullptr, SYMBOL_TYPE_VIRTUAL,
											   rspamd_symcache_find_symbol(cfg->cache, parent)) >= 0);
		};
		auto inserts = [this](const char *symbol) {
			callbacks.back().run = [symbol](auto *t) {
				rspamd_task_insert_result(t, symbol, 1.0, nullptr);
			};
		};
		auto state = [this](const char *name) {
			return rspamd_symcache_checkpoint_symbol_state(task, name);
		};
		add("FAST", envelope, SYMBOL_TYPE_NORMAL, false, 0, 1);
		inserts("FAST_HIT");
		hit("FAST_HIT", "FAST");
		add("DNS", envelope, SYMBOL_TYPE_NORMAL, true, 0, 1);
		inserts("DNS_HIT");
		hit("DNS_HIT", "DNS");
		add("AFTER_DNS", envelope, SYMBOL_TYPE_NORMAL, false, 0, 1);
		depends("AFTER_DNS", "DNS");
		add("BODY", RSPAMD_SYMCACHE_INPUT_BODY, SYMBOL_TYPE_NORMAL, false, 0, 1);
		add("PUBLIC");
		add("PART", envelope, SYMBOL_TYPE_NORMAL, true, 0, 1);
		REQUIRE(rspamd_symcache_set_execution_parent(cfg->cache, rspamd_symcache_find_symbol(cfg->cache, "PART"),
													 rspamd_symcache_find_symbol(cfg->cache, "PUBLIC")));
		hit("PUBLIC_HIT", "PUBLIC");
		init();
		CHECK(state("FAST_HIT") == RSPAMD_SYMCACHE_CHECKPOINT_SYMBOL_SETTLED);
		REQUIRE(checkpoint() == RSPAMD_SYMCACHE_CHECKPOINT_PENDING);
		CHECK(calls.size() == 3);
		CHECK(std::count(calls.begin(), calls.end(), "AFTER_DNS") == 0);

		for (auto cancelled: {false, true}) {
			CAPTURE(cancelled);

			if (cancelled) {
				CHECK_FALSE(rspamd_symcache_abandon_checkpoint(task));
				rspamd_session_cleanup(task->s, true);
			}

			CHECK(state("FAST_HIT") == RSPAMD_SYMCACHE_CHECKPOINT_SYMBOL_FIRED);
			/* Finished without inserting its own name */
			CHECK(state("FAST") == RSPAMD_SYMCACHE_CHECKPOINT_SYMBOL_SETTLED);
			/* Inserted already, but by a check that has not completed */
			REQUIRE(rspamd_task_find_symbol_result(task, "DNS_HIT", nullptr) != nullptr);
			CHECK(state("DNS_HIT") == RSPAMD_SYMCACHE_CHECKPOINT_SYMBOL_UNSETTLED);
			CHECK(state("AFTER_DNS") == RSPAMD_SYMCACHE_CHECKPOINT_SYMBOL_UNSETTLED);
			CHECK(state("PUBLIC_HIT") == RSPAMD_SYMCACHE_CHECKPOINT_SYMBOL_UNSETTLED);
			CHECK(state("PUBLIC") == RSPAMD_SYMCACHE_CHECKPOINT_SYMBOL_UNSETTLED);
			/* Cannot run before the body arrives */
			CHECK(state("BODY") == RSPAMD_SYMCACHE_CHECKPOINT_SYMBOL_SETTLED);
			CHECK(state("UNKNOWN") == RSPAMD_SYMCACHE_CHECKPOINT_SYMBOL_SETTLED);
		}

		/* The dependent of a cancelled check never starts */
		CHECK(rspamd_symcache_export_checkpoint(task, "txn") == nullptr);
		REQUIRE(rspamd_symcache_abandon_checkpoint(task));
		CHECK(calls.size() == 3);
		auto *record = rspamd_symcache_export_checkpoint(task, "txn");
		REQUIRE(record != nullptr);
		auto *checks = ucl_object_lookup(record, "checks");
		CHECK(checks->len == 1);
		CHECK(ucl_object_lookup(checks, "FAST") != nullptr);
		ucl_object_unref(record);
		full_scan();
		CHECK(std::count(calls.begin(), calls.end(), "AFTER_DNS") == 0);
	}

	TEST_CASE_FIXTURE(checkpoint_fixture, "disabling deferred work is preserved when EOM starts")
	{
		add("BODY", RSPAMD_SYMCACHE_INPUT_BODY);
		add("HARD", envelope);
		add("WEAK", envelope);
		depends("HARD", "BODY", true);
		depends("WEAK", "BODY");
		init();
		REQUIRE(checkpoint() == RSPAMD_SYMCACHE_CHECKPOINT_COMPLETE);
		REQUIRE(rspamd_symcache_disable_symbol(task, cfg->cache, "BODY"));
		full_scan();
		CHECK(calls == std::vector<std::string>{"WEAK"});
	}

	TEST_CASE_FIXTURE(checkpoint_fixture, "a symbol is disabled for a task only where settings or switches exclude it")
	{
		add("LATE");
		add("EARLY", envelope);
		add("PUBLIC");
		add("PART", RSPAMD_SYMCACHE_INPUT_BODY);
		REQUIRE(rspamd_symcache_set_execution_parent(cfg->cache, 3, 2));
		REQUIRE(rspamd_symcache_add_symbol(cfg->cache, "RESULT", 0, nullptr, nullptr,
										   SYMBOL_TYPE_VIRTUAL, 0) >= 0);
		run_lua("checkpoint_config:register_settings_id('no_late', nil, { LATE = true })");
		init();

		/* The Lua method tells the same */
		auto disabled = [&](const char *name) {
			auto res = rspamd_symcache_is_symbol_disabled(task, cfg->cache, name) != FALSE;
			auto *L = RSPAMD_LUA_CFG_STATE(cfg);
			REQUIRE(luaL_dostring(L, "return function(task, name) return task:is_symbol_disabled(name) end") == 0);
			rspamd_lua_task_push(L, task);
			lua_pushstring(L, name);
			REQUIRE(lua_pcall(L, 2, 1, 0) == 0);
			CHECK(lua_isboolean(L, -1));
			CHECK((lua_toboolean(L, -1) != 0) == res);
			lua_pop(L, 1);
			return res;
		};

		/* A task that is not scanned yet has no selection */
		CHECK(disabled("MISSING"));
		CHECK_FALSE(disabled("LATE"));
		CHECK_FALSE(disabled("RESULT"));

		/* Neither waiting for the inputs of a checkpoint nor having run is being disabled */
		REQUIRE(checkpoint() == RSPAMD_SYMCACHE_CHECKPOINT_COMPLETE);
		CHECK(calls == std::vector<std::string>{"EARLY"});
		CHECK(disabled("MISSING"));
		CHECK_FALSE(disabled("LATE"));
		CHECK_FALSE(disabled("RESULT"));
		CHECK_FALSE(disabled("EARLY"));
		CHECK_FALSE(disabled("PART"));

		/* Not selected by the settings of the task, then selected; a virtual symbol follows its parent */
		rspamd_symcache_disable_all_symbols(task, cfg->cache, SYMBOL_TYPE_EXPLICIT_DISABLE);
		CHECK(disabled("LATE"));
		CHECK(disabled("RESULT"));
		CHECK(disabled("PUBLIC"));
		CHECK(disabled("PART"));
		CHECK_FALSE(disabled("EARLY"));
		REQUIRE(rspamd_symcache_enable_symbol(task, cfg->cache, "RESULT"));
		CHECK_FALSE(disabled("LATE"));
		CHECK_FALSE(disabled("RESULT"));
		REQUIRE(rspamd_symcache_enable_symbol(task, cfg->cache, "PUBLIC"));
		CHECK_FALSE(disabled("PUBLIC"));
		CHECK_FALSE(disabled("PART"));

		/* Disabled for the task; a part does not run without the check that owns it */
		REQUIRE(rspamd_symcache_disable_symbol(task, cfg->cache, "LATE"));
		CHECK(disabled("LATE"));
		CHECK(disabled("RESULT"));
		REQUIRE(rspamd_symcache_disable_symbol(task, cfg->cache, "PUBLIC"));
		REQUIRE(rspamd_symcache_enable_symbol(task, cfg->cache, "PART"));
		CHECK(disabled("PUBLIC"));
		CHECK(disabled("PART"));
		full_scan();
		CHECK(calls == std::vector<std::string>{"EARLY"});

		/* Switched off at runtime, for every task */
		new_task();
		REQUIRE(rspamd_symcache_set_symbol_enabled_runtime(cfg->cache, "LATE", FALSE));
		CHECK(disabled("LATE"));
		CHECK_FALSE(disabled("EARLY"));
		REQUIRE(checkpoint() == RSPAMD_SYMCACHE_CHECKPOINT_COMPLETE);
		CHECK(disabled("LATE"));
		REQUIRE(rspamd_symcache_set_symbol_enabled_runtime(cfg->cache, "LATE", TRUE));
		CHECK_FALSE(disabled("LATE"));

		/* Denied by the settings id of the task */
		new_task();
		task->settings_elt = rspamd_config_find_settings_name_ref(cfg, "no_late", strlen("no_late"));
		REQUIRE(task->settings_elt != nullptr);
		CHECK(disabled("LATE"));
		CHECK_FALSE(disabled("EARLY"));
		full_scan();
		CHECK(disabled("LATE"));
		CHECK_FALSE(disabled("EARLY"));
		CHECK(std::count(calls.begin(), calls.end(), "LATE") == 0);
		CHECK(std::count(calls.begin(), calls.end(), "PUBLIC") == 1);
	}
}

#endif
