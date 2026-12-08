/* Copyright 2026 Vsevolod Stakhov. Licensed under the Apache License, Version 2.0. */
#ifndef RSPAMD_CXX_UNIT_MULTISTAGE_HXX
#define RSPAMD_CXX_UNIT_MULTISTAGE_HXX

#include "rspamd_cxx_unit_symcache_replay.hxx"
#include "rspamd_test_fake_time.hxx"
#include "libserver/multistage.h"
#include "libserver/scan_finalization.h"
#include "libserver/http/http_message.h"
#include "libserver/http/http_private.h"

namespace {
using transport_string = std::unique_ptr<rspamd_fstring_t, decltype(&rspamd_fstring_free)>;
struct multistage_fixture : checkpoint_fixture {
	replay_record metadata{ucl_object_typed_new(UCL_OBJECT), &ucl_object_unref};
	transport_string reply{nullptr, &rspamd_fstring_free};
	unsigned int replies = 0;
	struct rspamd_stat statistics{};
	struct rspamd_main server{};
	struct rspamd_worker worker{};
	static constexpr const char *id = "0123456789abcdef0123456789abcdef";

	multistage_fixture()
	{
		rspamd_lua_set_path(RSPAMD_LUA_CFG_STATE(cfg), nullptr, nullptr);
		cfg->cfg_ucl_obj = ucl_object_typed_new(UCL_OBJECT);
		auto *opts = ucl_object_typed_new(UCL_OBJECT);
		replay_replace(opts, "key", ucl_object_fromstring("test-only-multistage-shared-key-01"));
		replay_replace(cfg->cfg_ucl_obj, "multistage", opts);
		replay_replace(metadata.get(), "from", ucl_object_fromstring("<sender@example.com>"));
		replay_replace(metadata.get(), "helo", ucl_object_fromstring("mail.example.com"));
		replay_replace(metadata.get(), "ip", ucl_object_fromstring("192.0.2.1"));
		auto *rcpts = ucl_object_typed_new(UCL_ARRAY);
		ucl_array_append(rcpts, ucl_object_fromstring("<recipient@example.org>"));
		replay_replace(metadata.get(), "rcpt", rcpts);
	}

	~multistage_fixture()
	{
		clear_data_task();

		if (task) {
			task->worker = nullptr;
		}
	}

	/* Counts what the scanner accounts for the task created by init() */
	void account()
	{
		server.stat = &statistics;
		worker.srv = &server;
		task->worker = &worker;
	}

	auto counter(enum rspamd_multistage_counter which) const -> uint64_t
	{
		return statistics.multistage.counters[which];
	}

	void clear_data_task()
	{
		if (task && task->multistage) {
			rspamd_session_destroy(task->s);
			task = nullptr;
		}
	}

	void policy(const char *action)
	{
		auto *p = ucl_object_typed_new(UCL_OBJECT);
		replay_replace(p, "name", ucl_object_fromstring("explicit-envelope-policy"));
		replay_replace(p, "symbol", ucl_object_fromstring("EARLY"));
		replay_replace(p, "action", ucl_object_fromstring(action));
		replay_replace(p, "reason", ucl_object_fromstring("test policy"));
		auto *policies = ucl_object_typed_new(UCL_ARRAY);
		ucl_array_append(policies, p);
		replay_replace(replay_field(cfg->cfg_ucl_obj, "multistage"), "policies", policies);
	}

	void option(const char *key, ucl_object_t *value)
	{
		replay_replace(replay_field(cfg->cfg_ucl_obj, "multistage"), key, value);
	}

	/* A check that the DATA scan may run and that journals its results */
	void producer(const char *name, bool async, const char *inserts = nullptr)
	{
		add(name, envelope, SYMBOL_TYPE_NORMAL, async, 0, 1);

		if (inserts) {
			callbacks.back().run = [inserts](auto *t) {
				rspamd_task_insert_result(t, inserts, 1.0, nullptr);
			};
		}
	}

	void observer(const char *name, bool async)
	{
		add(name, envelope, SYMBOL_TYPE_IDEMPOTENT, async);
		REQUIRE(rspamd_symcache_set_terminal_observer(cfg->cache, rspamd_symcache_find_symbol(cfg->cache, name)));
	}

	/* Arms a 1 s deadline; expire() moves the fake clock past it */
	void deadline(const char *on_timeout = nullptr)
	{
		policy("reject");
		option("timeout", ucl_object_fromdouble(1.0));

		if (on_timeout) {
			option("on_timeout", ucl_object_fromstring(on_timeout));
		}
	}

	void expire(rspamd_test::fake_clock &clk, double seconds = 1.5)
	{
		clk.advance(seconds);
		ev_run(loop, EVRUN_NOWAIT);
	}

	auto reply_field(const char *key, bool terminal = false) -> std::string
	{
		auto payload = response();
		REQUIRE(payload != nullptr);
		auto *value =
			ucl_object_lookup(terminal ? ucl_object_lookup(payload.get(), "terminal") : payload.get(), key);
		return value && ucl_object_type(value) == UCL_STRING ? ucl_object_tostring(value) : "";
	}

	auto has_record() -> bool
	{
		auto payload = response();
		REQUIRE(payload != nullptr);
		return ucl_object_lookup(payload.get(), "record") != nullptr;
	}

	static void on_reply(struct rspamd_task *, const rspamd_fstring_t *wire, void *ud)
	{
		auto *fixture = static_cast<multistage_fixture *>(ud);
		fixture->replies++;

		if (wire) {
			fixture->reply.reset(rspamd_fstring_new_init(wire->str, wire->len));
		}
	}

	void start()
	{
		rspamd_session_destroy(task->s);
		task->s = nullptr;
		auto *msg = rspamd_multistage_data_request(cfg, metadata.get(), id);
		REQUIRE(msg != nullptr);
		REQUIRE(rspamd_multistage_start(task, msg, on_reply, this));
		rspamd_http_message_unref(msg);
	}

	auto response() -> replay_record
	{
		REQUIRE(reply != nullptr);
		return replay_record{rspamd_multistage_open(cfg, "data-response", reply->str, reply->len), &ucl_object_unref};
	}
};
}// namespace

TEST_SUITE("multistage")
{
	TEST_CASE_FIXTURE(multistage_fixture, "explicit disable stops both sides of the transport")
	{
		auto *msg = rspamd_multistage_data_request(cfg, metadata.get(), id);
		gsize len;
		auto *wire = rspamd_http_message_get_body(msg, &len);
		auto *opts = replay_field(cfg->cfg_ucl_obj, "multistage");
		policy("reject");
		REQUIRE(rspamd_multistage_validate(cfg));
		REQUIRE(cfg->multistage_policy_ref > 0);
		replay_replace(opts, "enabled", ucl_object_frombool(false));
		CHECK(rspamd_multistage_validate(cfg));
		CHECK(cfg->multistage_policy_ref == 0);
		CHECK_FALSE(rspamd_multistage_enabled(cfg));
		CHECK(rspamd_multistage_open(cfg, "data-request", wire, len) == nullptr);
		CHECK(rspamd_multistage_seal(cfg, "data-request", metadata.get()) == nullptr);
		replay_replace(opts, "key", ucl_object_fromstring(""));
		CHECK(rspamd_multistage_validate(cfg));
		replay_replace(opts, "enabled", ucl_object_frombool(true));
		CHECK_FALSE(rspamd_multistage_validate(cfg));
		replay_replace(opts, "enabled", ucl_object_fromint(1));
		CHECK_FALSE(rspamd_multistage_validate(cfg));
		CHECK_FALSE(rspamd_multistage_enabled(cfg));
		rspamd_http_message_unref(msg);
	}

	TEST_CASE_FIXTURE(multistage_fixture, "execution diagnostics explain DATA admission")
	{
		add("EARLY", envelope, SYMBOL_TYPE_NORMAL, false, 0, 1);
		add("UNAUDITED", envelope);
		add("DEPENDENT", envelope, SYMBOL_TYPE_NORMAL, false, 0, 1);
		depends("DEPENDENT", "UNAUDITED");
		add("TRANSITIVE", envelope, SYMBOL_TYPE_NORMAL, false, 0, 1);
		depends("TRANSITIVE", "DEPENDENT");
		add("BODY");
		init();

		for (auto *name: {"EARLY", "UNAUDITED", "DEPENDENT", "TRANSITIVE", "BODY"}) {
			replay_record details{ucl_object_typed_new(UCL_OBJECT), &ucl_object_unref};
			rspamd_symcache_get_symbol_details(cfg->cache, name, details.get());
			CHECK(ucl_object_toboolean(ucl_object_lookup(details.get(), "data_candidate")) == (std::string_view{name} == "EARLY"));

			if (std::string_view{name} == "DEPENDENT") {
				auto *blocked = ucl_object_lookup(details.get(), "data_blocking_dependencies");
				REQUIRE(blocked->len == 1);
				CHECK(std::string_view{ucl_object_tostring(ucl_array_find_index(blocked, 0))} == "UNAUDITED");
			}
		}
	}

	TEST_CASE("statistics snapshot, histogram boundaries and reset")
	{
		rspamd_stat stat{};
		rspamd_main srv{};
		rspamd_worker worker{};
		srv.stat = &stat;
		worker.srv = &srv;
		rspamd_multistage_count(&worker, RSPAMD_MULTISTAGE_DATA_STARTED);
		rspamd_multistage_observe(&worker, 0.005);
		rspamd_multistage_observe(&worker, 0.3);
		rspamd_multistage_observe(&worker, 2.0);
		replay_record snapshot{rspamd_multistage_stats(&stat.multistage, TRUE), &ucl_object_unref};
		CHECK(ucl_object_toint(ucl_object_lookup(snapshot.get(), "data_started")) == 1);
		CHECK(ucl_object_toint(ucl_object_lookup(snapshot.get(), "data_duration_count")) == 3);
		CHECK(ucl_object_todouble(ucl_object_lookup(snapshot.get(), "data_duration_sum")) == doctest::Approx(2.305));
		auto *buckets = ucl_object_lookup(snapshot.get(), "data_duration_buckets");
		CHECK(ucl_object_toint(ucl_object_lookup(ucl_array_find_index(buckets, 0), "count")) == 1);
		CHECK(ucl_object_toint(ucl_object_lookup(ucl_array_find_index(buckets, 6), "count")) == 2);
		rspamd_fstring_t *metrics = rspamd_fstring_new();
		rspamd_multistage_metrics(snapshot.get(), &metrics);
		std::string_view text{metrics->str, metrics->len};
		CHECK(text.find("rspamd_multistage_data_duration_seconds_bucket{le=\"+Inf\"} 3") != std::string_view::npos);
		CHECK(text.find("rspamd_multistage_data_started_total 1") != std::string_view::npos);
		rspamd_fstring_free(metrics);
		snapshot.reset(rspamd_multistage_stats(&stat.multistage, FALSE));
		CHECK(ucl_object_toint(ucl_object_lookup(snapshot.get(), "data_started")) == 0);
		CHECK(ucl_object_toint(ucl_object_lookup(snapshot.get(), "data_duration_count")) == 0);
	}

	TEST_CASE_FIXTURE(multistage_fixture, "authentication binds domain, bytes, key and expiry")
	{
		auto *msg = rspamd_multistage_data_request(cfg, metadata.get(), id);
		gsize len;
		auto *body = rspamd_http_message_get_body(msg, &len);
		replay_record request{rspamd_multistage_open(cfg, "data-request", body, len), &ucl_object_unref};
		REQUIRE(request != nullptr);
		CHECK(rspamd_multistage_open(cfg, "data-response", body, len) == nullptr);
		std::string tampered(body, len);
		tampered.back() ^= 1;
		CHECK(rspamd_multistage_open(cfg, "data-request", tampered.data(), tampered.size()) == nullptr);
		replay_replace(request.get(), "issued", ucl_object_fromdouble(ev_time() - 301));
		transport_string expired{rspamd_multistage_seal(cfg, "data-request", request.get()), &rspamd_fstring_free};
		CHECK(rspamd_multistage_open(cfg, "data-request", expired->str, expired->len) == nullptr);
		replay_replace(replay_field(cfg->cfg_ucl_obj, "multistage"), "key",
					   ucl_object_fromstring("test-only-multistage-shared-key-02"));
		CHECK(rspamd_multistage_open(cfg, "data-request", body, len) == nullptr);
		CHECK(rspamd_multistage_open(cfg, "data-request", body, RSPAMD_MULTISTAGE_MAX_WIRE + 1) == nullptr);
		rspamd_http_message_unref(msg);
	}

	TEST_CASE_FIXTURE(multistage_fixture, "portable DATA excludes unaudited dependency closure and replays once at EOM")
	{
		int type = SYMBOL_TYPE_NORMAL;

		SUBCASE("audited prefilter")
		{
			type = SYMBOL_TYPE_PREFILTER;
		}

		add("EARLY", envelope, type, false, 0, 1);
		callbacks.back().run = [](auto *t) {
			rspamd_task_insert_result(t, "EARLY", 100.0, "data");
		};
		add("UNAUDITED", envelope);
		add("DEPENDENT", envelope, SYMBOL_TYPE_NORMAL, false, 0, 1);
		depends("DEPENDENT", "UNAUDITED");
		add("BODY");
		init();
		start();
		CHECK(calls == std::vector<std::string>{"EARLY"});
		REQUIRE(replies == 1);
		auto payload = response();
		REQUIRE(payload != nullptr);
		CHECK(std::string(ucl_object_tostring(ucl_object_lookup(payload.get(), "decision"))) == "continue");
		CHECK(task->processed_stages == 0);
		clear_data_task();
		new_task();
		task->meta = replay_copy(metadata.get());
		replay_replace(task->meta, "early_record", ucl_object_fromlstring(reply->str, reply->len));
		REQUIRE(rspamd_multistage_import(task));
		CHECK(rspamd_task_find_symbol_result(task, "EARLY", nullptr) == nullptr);
		calls.clear();
		full_scan();
		CHECK(calls == std::vector<std::string>{"UNAUDITED", "DEPENDENT", "BODY"});
		CHECK(rspamd_task_find_symbol_result(task, "EARLY", nullptr)->nshots == 1);
		new_task();
		task->meta = replay_copy(metadata.get());
		replay_replace(task->meta, "helo", ucl_object_fromstring("changed.example.com"));
		replay_replace(task->meta, "early_record", ucl_object_fromlstring(reply->str, reply->len));
		CHECK_FALSE(rspamd_multistage_import(task));
		calls.clear();
		full_scan();
		CHECK(std::count(calls.begin(), calls.end(), "EARLY") == 1);
	}

	TEST_CASE_FIXTURE(multistage_fixture, "only explicit policy produces a terminal DATA response")
	{
		const char *action = "reject";
		SUBCASE("temporary")
		{
			action = "soft reject";
		}

		policy(action);
		REQUIRE(rspamd_multistage_validate(cfg));
		add("EARLY", envelope, SYMBOL_TYPE_NORMAL, false, 0, 1);
		callbacks.back().run = [](auto *t) {
			rspamd_task_insert_result(t, "EARLY", 1.0, nullptr);
		};
		init();
		start();
		REQUIRE(replies == 1);
		auto payload = response();
		REQUIRE(payload != nullptr);
		CHECK(std::string(ucl_object_tostring(ucl_object_lookup(payload.get(), "decision"))) == action);
		CHECK(ucl_object_lookup(payload.get(), "record") == nullptr);
		CHECK(ucl_object_lookup(payload.get(), "terminal") != nullptr);
		auto *terminal_action = ucl_object_lookup(ucl_object_lookup(payload.get(), "terminal"), "action");
		REQUIRE(terminal_action != nullptr);
		CHECK(std::string(ucl_object_tostring(terminal_action)) == action);
		CHECK(std::string(ucl_object_tostring(ucl_object_lookup(
				  ucl_object_lookup(payload.get(), "terminal"), "policy_recipient"))) == "recipient@example.org");
		CHECK((task->processed_stages & RSPAMD_TASK_STAGE_DONE) != 0);
	}

	TEST_CASE_FIXTURE(multistage_fixture, "an envelope without a parsed sender is checked without the sender checks")
	{
		/* What the proxy sends when the MTA sender did not parse */
		ucl_object_delete_key(metadata.get(), "from");
		policy("reject");
		REQUIRE(rspamd_multistage_validate(cfg));
		add("EARLY", envelope & ~RSPAMD_SYMCACHE_INPUT_SENDER, SYMBOL_TYPE_NORMAL, false, 0, 1);
		auto &early = callbacks.back();
		add("SENDER", envelope, SYMBOL_TYPE_NORMAL, false, 0, 1);
		observer("OBSERVER", false);

		SUBCASE("a policy on the rest of the envelope decides")
		{
			early.run = [](auto *t) {
				rspamd_task_insert_result(t, "EARLY", 1.0, nullptr);
			};
			init();
			start();
			/* The observer declares a sender and still sees the decision */
			CHECK(calls == std::vector<std::string>{"EARLY", "OBSERVER"});
			REQUIRE(replies == 1);
			CHECK(reply_field("decision") == "reject");
			CHECK(reply_field("policy", true) == "explicit-envelope-policy");
			CHECK(reply_field("policy_recipient", true) == "recipient@example.org");
			CHECK(reply_field("observer_status", true) == "complete");
			CHECK_FALSE(has_record());
			auto payload = response();
			auto *terminal = ucl_object_lookup(payload.get(), "terminal");
			CHECK(ucl_object_lookup(terminal, "sender") == nullptr);
			auto *inputs = ucl_object_lookup(terminal, "available_inputs");
			REQUIRE(inputs != nullptr);
			std::vector<std::string> available;
			ucl_object_iter_t it = nullptr;

			while (auto *input = ucl_object_iterate(inputs, &it, true)) {
				available.emplace_back(ucl_object_tostring(input));
			}

			CHECK(available == std::vector<std::string>{"connection", "helo", "recipients"});
		}

		SUBCASE("the sender checks wait for EOM and the rest is replayed")
		{
			early.run = [](auto *t) {
				rspamd_task_insert_result(t, "UNRELATED", 1.0, nullptr);
			};
			init();
			start();
			CHECK(calls == std::vector<std::string>{"EARLY"});
			REQUIRE(replies == 1);
			CHECK(reply_field("decision") == "continue");
			auto payload = response();
			auto *checks = ucl_object_lookup(ucl_object_lookup(payload.get(), "record"), "checks");
			REQUIRE(checks != nullptr);
			CHECK(ucl_object_lookup(checks, "EARLY") != nullptr);
			CHECK(ucl_object_lookup(checks, "SENDER") == nullptr);
			clear_data_task();
			new_task();
			task->meta = replay_copy(metadata.get());
			replay_replace(task->meta, "early_record", ucl_object_fromlstring(reply->str, reply->len));
			REQUIRE(rspamd_multistage_import(task));
			calls.clear();
			full_scan();
			CHECK(calls == std::vector<std::string>{"SENDER", "OBSERVER"});
			CHECK(rspamd_task_find_symbol_result(task, "UNRELATED", nullptr)->nshots == 1);
		}
	}

	TEST_CASE_FIXTURE(multistage_fixture, "deadline cancels unfinished checks and continues without a record")
	{
		rspamd_test::fake_clock clk(1000.0, loop);
		policy("reject");
		replay_replace(replay_field(cfg->cfg_ucl_obj, "multistage"), "timeout", ucl_object_fromdouble(1.0));
		/* The policy is live: its own producer is the check that never finishes */
		REQUIRE(rspamd_multistage_validate(cfg));
		add("EARLY", envelope, SYMBOL_TYPE_NORMAL, true, 0, 1);
		init();
		start();
		CHECK(replies == 0);
		clk.advance(0.5);
		ev_run(loop, EVRUN_NOWAIT);
		CHECK(replies == 0);
		clk.advance(1.0);
		ev_run(loop, EVRUN_NOWAIT);
		REQUIRE(replies == 1);
		auto payload = response();
		REQUIRE(payload != nullptr);
		CHECK(std::string(ucl_object_tostring(ucl_object_lookup(payload.get(), "decision"))) == "continue");
		CHECK(ucl_object_lookup(payload.get(), "record") == nullptr);
		CHECK(task->processed_stages == 0);
	}

	TEST_CASE_FIXTURE(multistage_fixture, "deadline applies the policies of checks that finished in time")
	{
		rspamd_test::fake_clock clk(1000.0, loop);
		deadline();
		REQUIRE(rspamd_multistage_validate(cfg));
		producer("EARLY", false, "EARLY");
		producer("SLOW", true);
		init();
		account();
		start();
		CHECK(calls == std::vector<std::string>{"EARLY", "SLOW"});
		CHECK(replies == 0);
		expire(clk);
		REQUIRE(replies == 1);
		CHECK(counter(RSPAMD_MULTISTAGE_SCANNER_TIMEOUT) == 1);
		CHECK(statistics.actions_stat[METRIC_ACTION_REJECT] == 1);
		CHECK(statistics.messages_scanned == 1);
		CHECK(reply_field("decision") == "reject");
		CHECK(reply_field("policy", true) == "explicit-envelope-policy");
		CHECK(reply_field("reason", true) == "test policy");
		CHECK(reply_field("policy_recipient", true) == "recipient@example.org");
		CHECK(reply_field("observer_status", true) == "complete");
		CHECK_FALSE(has_record());
		CHECK((task->processed_stages & RSPAMD_TASK_STAGE_DONE) != 0);
		expire(clk);
		CHECK(replies == 1);
	}

	TEST_CASE_FIXTURE(multistage_fixture, "a check waiting for a task timer does not hold the deadline decision")
	{
		rspamd_test::fake_clock clk(1000.0, loop);
		std::string expected;
		auto wait_for_timer = [](struct rspamd_task *t) {
			auto *L = RSPAMD_LUA_CFG_STATE(t->cfg);
			REQUIRE(luaL_dostring(L, "return function(task) task:add_timer(60.0, function() end) end") == 0);
			rspamd_lua_task_push(L, t);
			REQUIRE(lua_pcall(L, 1, 0, 0) == 0);
		};

		SUBCASE("the policy of a finished check still fires")
		{
			deadline();
			producer("EARLY", false, "EARLY");
			producer("TIMER", false);
			callbacks.back().run = wait_for_timer;
			expected = "reject";
		}

		SUBCASE("its own policy is unsettled")
		{
			deadline("soft reject");
			producer("EARLY", false);
			callbacks.back().run = wait_for_timer;
			expected = "soft reject";
		}

		REQUIRE(rspamd_multistage_validate(cfg));
		init();
		start();
		CHECK(replies == 0);
		expire(clk);
		REQUIRE(replies == 1);
		CHECK(reply_field("decision") == expected);
		CHECK_FALSE(has_record());
		expire(clk);
		CHECK(replies == 1);
	}

	TEST_CASE_FIXTURE(multistage_fixture, "on_timeout decides for a policy the deadline left unsettled")
	{
		rspamd_test::fake_clock clk(1000.0, loop);
		std::string expected = "continue", reason;

		SUBCASE("continue by default")
		{
			deadline();
			producer("EARLY", true);
		}

		SUBCASE("soft reject on request")
		{
			deadline("soft reject");
			producer("EARLY", true);
			expected = "soft reject";
			reason = "Try again later";
		}

		SUBCASE("soft reject with a configured reason")
		{
			deadline("soft reject");
			option("timeout_reason", ucl_object_fromstring("slow lookups"));
			producer("EARLY", true);
			expected = "soft reject";
			reason = "slow lookups";
		}

		SUBCASE("a producer waiting for a slow prerequisite is unsettled")
		{
			deadline("soft reject");
			producer("SLOW", true);
			producer("EARLY", false, "EARLY");
			depends("EARLY", "SLOW");
			expected = "soft reject";
			reason = "Try again later";
		}

		SUBCASE("a symbol inserted by a check the deadline cancelled does not fire")
		{
			deadline();
			producer("EARLY", true, "EARLY");
		}

		SUBCASE("a symbol inserted by a cancelled check is unsettled")
		{
			deadline("soft reject");
			producer("EARLY", true, "EARLY");
			expected = "soft reject";
			reason = "Try again later";
		}

		SUBCASE("settled policies continue past a slow unrelated check")
		{
			deadline("soft reject");
			producer("EARLY", false);
			producer("SLOW", true);
		}

		SUBCASE("a policy that exempts every recipient does not defer")
		{
			deadline("soft reject");
			auto *item = const_cast<ucl_object_t *>(
				ucl_array_find_index(replay_field(replay_field(cfg->cfg_ucl_obj, "multistage"), "policies"), 0));
			auto *scope = ucl_object_typed_new(UCL_OBJECT);
			replay_replace(scope, "rcpt", ucl_object_fromstring("recipient@example.org"));
			replay_replace(item, "except", scope);
			producer("EARLY", true);
		}

		REQUIRE(rspamd_multistage_validate(cfg));
		init();
		start();
		CHECK(replies == 0);
		expire(clk);
		REQUIRE(replies == 1);
		CHECK(reply_field("decision") == expected);
		CHECK_FALSE(has_record());

		if (expected == "continue") {
			CHECK(task->processed_stages == 0);
		}
		else {
			CHECK(reply_field("action", true) == expected);
			CHECK(reply_field("policy", true) == "explicit-envelope-policy");
			CHECK(reply_field("reason", true) == reason);
		}

		expire(clk);
		CHECK(replies == 1);
	}

	TEST_CASE_FIXTURE(multistage_fixture, "poisoned checks do not fire a policy at the deadline")
	{
		rspamd_test::fake_clock clk(1000.0, loop);
		deadline("soft reject");
		REQUIRE(rspamd_multistage_validate(cfg));

		SUBCASE("the producer itself")
		{
			producer("EARLY", false);
			callbacks.back().run = [](auto *t) {
				rspamd_task_insert_result(t, "EARLY", 1.0, nullptr);
				rspamd_symcache_checkpoint_invalidate(t);
			};
		}

		SUBCASE("a prerequisite of the producer")
		{
			producer("POISONED", false);
			callbacks.back().run = [](auto *t) {
				rspamd_symcache_checkpoint_invalidate(t);
			};
			producer("EARLY", false, "EARLY");
			depends("EARLY", "POISONED");
		}

		producer("SLOW", true);
		init();
		start();
		CHECK(replies == 0);
		REQUIRE(rspamd_task_find_symbol_result(task, "EARLY", nullptr) != nullptr);
		expire(clk);
		REQUIRE(replies == 1);
		/* Finished, so nothing is unsettled either */
		CHECK(reply_field("decision") == "continue");
		CHECK_FALSE(has_record());
	}

	TEST_CASE_FIXTURE(multistage_fixture, "observers of a deadline decision get a bounded grace and one reply")
	{
		rspamd_test::fake_clock clk(1000.0, loop);
		deadline();
		REQUIRE(rspamd_multistage_validate(cfg));
		producer("EARLY", false, "EARLY");
		producer("SLOW", true);
		observer("OBSERVER", true);
		auto &pending = callbacks.back();
		init();
		account();
		start();
		expire(clk);
		/* The decision is frozen and its observer runs instead of being cancelled */
		CHECK(calls == std::vector<std::string>{"EARLY", "SLOW", "OBSERVER"});
		REQUIRE(replies == 0);
		REQUIRE(rspamd_task_get_terminal_event(task) != nullptr);
		unsigned int expected = 1;
		std::string status;

		SUBCASE("the grace expires")
		{
			expire(clk, 0.2);
			CHECK(replies == 0);
			expire(clk, 0.1);
			status = "timeout";
		}

		SUBCASE("observers finish within the grace")
		{
			expire(clk, 0.1);
			CHECK(replies == 0);
			rspamd_session_remove_event(task->s, event_done, &pending);
			status = "complete";
		}

		SUBCASE("the task is destroyed during the grace")
		{
			clear_data_task();
			expected = 0;
		}

		CHECK(replies == expected);

		if (expected) {
			CHECK(reply_field("decision") == "reject");
			CHECK(reply_field("observer_status", true) == status);
			CHECK_FALSE(has_record());
			CHECK(counter(RSPAMD_MULTISTAGE_OBSERVER_TIMEOUT) == (status == "timeout" ? 1 : 0));
			CHECK(statistics.actions_stat[METRIC_ACTION_REJECT] == 1);
		}

		expire(clk);
		CHECK(replies == expected);
		/* The grace is not a second deadline */
		CHECK(counter(RSPAMD_MULTISTAGE_SCANNER_TIMEOUT) == 1);
		CHECK(statistics.messages_scanned == expected);
	}

	TEST_CASE_FIXTURE(multistage_fixture, "on_timeout and timeout_reason are validated")
	{
		policy("reject");
		REQUIRE(rspamd_multistage_validate(cfg));

		for (const auto &[mode, valid]: {std::pair{"continue", true},
										 {"soft reject", true},
										 {"reject", false},
										 {"tempfail", false},
										 {"", false}}) {
			CAPTURE(mode);
			option("on_timeout", ucl_object_fromstring(mode));
			CHECK(bool(rspamd_multistage_validate(cfg)) == valid);
		}

		option("on_timeout", ucl_object_frombool(true));
		CHECK_FALSE(rspamd_multistage_validate(cfg));
		option("on_timeout", ucl_object_fromstring("soft reject"));

		for (const auto &[text, valid]: {std::pair{"Try later", true},
										 {"", false},
										 {"bad\r\n250 injected", false}}) {
			CAPTURE(text);
			option("timeout_reason", ucl_object_fromstring(text));
			CHECK(bool(rspamd_multistage_validate(cfg)) == valid);
		}

		option("timeout_reason", ucl_object_fromint(451));
		CHECK_FALSE(rspamd_multistage_validate(cfg));
	}

	TEST_CASE_FIXTURE(multistage_fixture, "configuration rejects invalid keys and unsupported early actions")
	{
		policy("add header");
		CHECK_FALSE(rspamd_multistage_validate(cfg));
		policy("reject");
		CHECK(rspamd_multistage_validate(cfg));
		auto *policy = ucl_array_find_index(replay_field(replay_field(cfg->cfg_ucl_obj, "multistage"), "policies"), 0);
		auto *scope = ucl_object_typed_new(UCL_OBJECT);
		replay_replace(scope, "header", ucl_object_fromstring("Subject"));
		replay_replace(const_cast<ucl_object_t *>(policy), "match", scope);
		CHECK_FALSE(rspamd_multistage_validate(cfg));
		replay_replace(replay_field(cfg->cfg_ucl_obj, "multistage"), "key", ucl_object_fromstring("short"));
		CHECK_FALSE(rspamd_multistage_enabled(cfg));
		CHECK_FALSE(rspamd_multistage_validate(cfg));
	}

	TEST_CASE_FIXTURE(multistage_fixture, "reply decisions require the authenticated transaction and envelope")
	{
		transport_string binding{rspamd_multistage_binding(metadata.get(), id), &rspamd_fstring_free};
		REQUIRE(binding != nullptr);
		replay_record payload{ucl_object_typed_new(UCL_OBJECT), &ucl_object_unref};
		replay_replace(payload.get(), "version", ucl_object_fromint(1));
		replay_replace(payload.get(), "issued", ucl_object_fromdouble(ev_time()));
		replay_replace(payload.get(), "id", ucl_object_fromstring(id));
		replay_replace(payload.get(), "binding", ucl_object_fromlstring(binding->str, binding->len));
		replay_replace(payload.get(), "record", ucl_object_typed_new(UCL_OBJECT));

		for (const auto &[decision, expected]: {std::pair{"continue", RSPAMD_MULTISTAGE_CONTINUE},
												{"reject", RSPAMD_MULTISTAGE_REJECT},
												{"soft reject", RSPAMD_MULTISTAGE_TEMPFAIL},
												{"accept", RSPAMD_MULTISTAGE_CONTINUE}}) {
			replay_replace(payload.get(), "decision", ucl_object_fromstring(decision));
			auto *terminal = ucl_object_typed_new(UCL_OBJECT);
			replay_replace(terminal, "action", ucl_object_fromstring(decision));
			replay_replace(terminal, "reason", ucl_object_fromstring("policy response"));
			replay_replace(payload.get(), "terminal", terminal);
			transport_string wire{rspamd_multistage_seal(cfg, "data-response", payload.get()), &rspamd_fstring_free};
			REQUIRE(wire != nullptr);

			auto check_reply = [&](const char *expected_id, const rspamd_fstring_t *expected_binding, bool has_record) {
				rspamd_fstring_t *record = nullptr;
				rspamd_fstring_t *reason = nullptr;
				auto result =
					rspamd_multistage_check_reply(cfg, wire->str, wire->len, expected_id, expected_binding, &record, &reason);
				transport_string owned_record{record, &rspamd_fstring_free};
				transport_string owned_reason{reason, &rspamd_fstring_free};
				CHECK(bool(owned_record) == has_record);
				CHECK(bool(owned_reason) == (result != RSPAMD_MULTISTAGE_CONTINUE));

				if (reason) {
					CHECK(std::string(reason->str, reason->len) == "policy response");
				}

				if (record) {
					CHECK(std::string(record->str, record->len) == std::string(wire->str, wire->len));
				}

				return result;
			};

			CHECK(check_reply(id, binding.get(), strcmp(decision, "continue") == 0) == expected);
			CHECK(check_reply("1123456789abcdef0123456789abcdef", binding.get(), false) == RSPAMD_MULTISTAGE_CONTINUE);
			CHECK(check_reply(id, nullptr, false) == RSPAMD_MULTISTAGE_CONTINUE);

			binding->str[0] ^= 1;
			CHECK(check_reply(id, binding.get(), false) == RSPAMD_MULTISTAGE_CONTINUE);
			binding->str[0] ^= 1;
			wire->str[0] ^= 1;
			CHECK(check_reply(id, binding.get(), false) == RSPAMD_MULTISTAGE_CONTINUE);
		}
	}

	TEST_CASE_FIXTURE(multistage_fixture, "SMTP reasons are bounded single-line text")
	{
		policy("reject");
		auto *item = const_cast<ucl_object_t *>(ucl_array_find_index(
			replay_field(replay_field(cfg->cfg_ucl_obj, "multistage"), "policies"), 0));
		transport_string binding{rspamd_multistage_binding(metadata.get(), id), &rspamd_fstring_free};
		replay_record payload{ucl_object_typed_new(UCL_OBJECT), &ucl_object_unref};
		replay_replace(payload.get(), "version", ucl_object_fromint(1));
		replay_replace(payload.get(), "issued", ucl_object_fromdouble(ev_time()));
		replay_replace(payload.get(), "id", ucl_object_fromstring(id));
		replay_replace(payload.get(), "binding", ucl_object_fromlstring(binding->str, binding->len));
		replay_replace(payload.get(), "decision", ucl_object_fromstring("reject"));

		/* The JSON emitter replaces a NUL with U+FFFD, so it cannot reach the
		 * wire: the configuration check refuses it, a sealed reply carries the
		 * replacement character instead. */
		for (const auto &[text, configurable, valid]: {std::tuple{std::string(500, 'x'), true, true},
													   {std::string(501, 'x'), false, false},
													   {std::string{}, false, false},
													   {std::string{"bad\r\n250 injected"}, false, false},
													   {std::string{"bad\0hidden", 10}, false, true},
													   {std::string{"bad\ttext"}, false, false}}) {
			CAPTURE(text.size());
			replay_replace(item, "reason", ucl_object_fromlstring(text.data(), text.size()));
			CHECK(bool(rspamd_multistage_validate(cfg)) == configurable);
			replay_replace(payload.get(), "terminal", ucl_object_ref(item));
			transport_string wire{rspamd_multistage_seal(cfg, "data-response", payload.get()), &rspamd_fstring_free};
			rspamd_fstring_t *record = nullptr, *reason = nullptr;
			CHECK(rspamd_multistage_check_reply(cfg, wire->str, wire->len, id, binding.get(), &record, &reason) == RSPAMD_MULTISTAGE_REJECT);
			transport_string owned_reason{reason, &rspamd_fstring_free};
			CHECK(record == nullptr);
			CHECK(bool(owned_reason) == valid);

			if (owned_reason) {
				CHECK(std::none_of(owned_reason->str, owned_reason->str + owned_reason->len, [](char c) {
					return g_ascii_iscntrl(c);
				}));
			}
		}
	}

	TEST_CASE_FIXTURE(multistage_fixture, "binding is canonical, transaction-specific and bounded")
	{
		auto *args = ucl_object_typed_new(UCL_OBJECT);
		replay_replace(args, "SIZE", ucl_object_fromstring("100"));
		replay_replace(args, "BODY", ucl_object_fromstring("8BITMIME"));
		replay_replace(metadata.get(), "mail_esmtp_args", args);
		transport_string first{rspamd_multistage_binding(metadata.get(), id), &rspamd_fstring_free};
		REQUIRE(first != nullptr);
		args = ucl_object_typed_new(UCL_OBJECT);
		replay_replace(args, "BODY", ucl_object_fromstring("8BITMIME"));
		replay_replace(args, "SIZE", ucl_object_fromstring("100"));
		replay_replace(metadata.get(), "mail_esmtp_args", args);
		transport_string second{rspamd_multistage_binding(metadata.get(), id), &rspamd_fstring_free};
		REQUIRE(second != nullptr);
		CHECK(std::string(first->str, first->len) == std::string(second->str, second->len));
		transport_string other{rspamd_multistage_binding(metadata.get(), "another-transaction"), &rspamd_fstring_free};
		CHECK(std::string(first->str, first->len) != std::string(other->str, other->len));
		auto *nested = ucl_object_fromstring("leaf");

		for (auto i = 0; i < 30; i++) {
			auto *array = ucl_object_typed_new(UCL_ARRAY);
			ucl_array_append(array, nested);
			nested = array;
		}

		replay_replace(metadata.get(), "headers", nested);
		CHECK(rspamd_multistage_binding(metadata.get(), id) == nullptr);
	}
}
#endif
