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

#ifndef RSPAMD_CXX_UNIT_SETTINGS_MERGE_HXX
#define RSPAMD_CXX_UNIT_SETTINGS_MERGE_HXX

#define DOCTEST_CONFIG_IMPLEMENTATION_IN_DLL
#include "doctest/doctest.h"

#include "libserver/settings_merge.h"
#include "libserver/cfg_file.h"
#include "mem_pool.h"
#include <ucl.h>
#include <algorithm>
#include <array>
#include <cmath>
#include <cstdlib>
#include <string>
#include <utility>
#include <vector>

/* Helper to parse UCL from string */
static ucl_object_t *
ucl_parse_string(const char *str)
{
	auto *parser = ucl_parser_new(0);
	ucl_parser_add_string(parser, str, strlen(str));
	auto *obj = ucl_parser_get_object(parser);
	ucl_parser_free(parser);
	return obj;
}

/* Helper to check if a UCL array contains a string */
static bool
ucl_array_has_string(const ucl_object_t *arr, const char *str)
{
	ucl_object_iter_t it = nullptr;
	const ucl_object_t *cur;

	while ((cur = ucl_object_iterate(arr, &it, true)) != nullptr) {
		if (ucl_object_type(cur) == UCL_STRING &&
			strcmp(ucl_object_tostring(cur), str) == 0) {
			return true;
		}
	}
	return false;
}

/*
 * A config with the group `grp` = {SYM_G1, SYM_G2}, a merge context and the
 * merged result
 */
struct settings_merge_fixture {
	struct rspamd_config *cfg;
	struct rspamd_settings_merge_ctx *ctx;
	ucl_object_t *result = nullptr;

	settings_merge_fixture()
		: cfg(rspamd_config_new(RSPAMD_CONFIG_INIT_DEFAULT)),
		  ctx(rspamd_settings_merge_ctx_create(cfg->cfg_pool, cfg))
	{
		rspamd_config_add_symbol(cfg, "SYM_G1", 1.0, "test", "grp", 0, 0, -1);
		rspamd_config_add_symbol(cfg, "SYM_G2", 1.0, "test", "grp", 0, 0, -1);
	}

	~settings_merge_fixture()
	{
		if (result) {
			ucl_object_unref(result);
		}
		rspamd_config_free(cfg);
	}

	settings_merge_fixture(const settings_merge_fixture &) = delete;
	settings_merge_fixture &operator=(const settings_merge_fixture &) = delete;

	void add(enum rspamd_settings_layer level, int rank, const char *name,
			 const char *json, uint32_t id = 0)
	{
		auto *layer = ucl_parse_string(json);
		REQUIRE(layer != nullptr);
		rspamd_settings_merge_add_layer_ranked(ctx, level, rank, name, id, layer);
		ucl_object_unref(layer);
	}

	const ucl_object_t *merge()
	{
		if (result) {
			ucl_object_unref(result);
		}
		result = rspamd_settings_merge_finalize(ctx);
		return result;
	}

	bool enabled(const char *sym) const
	{
		const auto *arr = ucl_object_lookup(result, "symbols_enabled");
		return arr != nullptr && ucl_array_has_string(arr, sym);
	}

	bool disabled(const char *sym) const
	{
		const auto *arr = ucl_object_lookup(result, "symbols_disabled");
		return arr != nullptr && ucl_array_has_string(arr, sym);
	}

	/* NaN when there is no such key */
	double number(const char *section, const char *key) const
	{
		const auto *elt = ucl_object_lookup(ucl_object_lookup(result, section), key);
		return elt ? ucl_object_todouble(elt) : NAN;
	}

	std::string string(const char *section, const char *key = nullptr) const
	{
		const auto *elt = ucl_object_lookup(result, section);
		if (elt && key) {
			elt = ucl_object_lookup(elt, key);
		}
		return elt && ucl_object_type(elt) == UCL_STRING ? ucl_object_tostring(elt) : "(none)";
	}

	/* Compact JSON of a top level key of the result, "(none)" when it is absent */
	std::string json(const char *section) const
	{
		const auto *elt = ucl_object_lookup(result, section);

		if (elt == nullptr) {
			return "(none)";
		}

		auto *emitted = ucl_object_emit(elt, UCL_EMIT_JSON_COMPACT);
		std::string out{reinterpret_cast<const char *>(emitted)};
		free(emitted);

		return out;
	}

	/* "level:rank:name" of every merged layer, in merge order */
	std::vector<std::string> merge_info() const
	{
		std::vector<std::string> out;
		ucl_object_iter_t it = nullptr;
		const ucl_object_t *cur;

		while ((cur = ucl_object_iterate(ucl_object_lookup(result, "_merge_info"), &it, true)) != nullptr) {
			out.emplace_back(std::to_string(ucl_object_toint(ucl_object_lookup(cur, "layer"))) + ":" +
							 std::to_string(ucl_object_toint(ucl_object_lookup(cur, "rank"))) + ":" +
							 ucl_object_tostring(ucl_object_lookup(cur, "name")));
		}

		return out;
	}
};

TEST_SUITE("settings_merge")
{

	TEST_CASE("single layer passthrough")
	{
		auto *cfg = rspamd_config_new(RSPAMD_CONFIG_INIT_DEFAULT);
		auto *pool = cfg->cfg_pool;

		auto *ctx = rspamd_settings_merge_ctx_create(pool, cfg);
		auto *layer = ucl_parse_string(R"({"actions":{"reject":15.0},"symbols_enabled":["FOO"]})");

		rspamd_settings_merge_add_layer(ctx, RSPAMD_SETTINGS_LAYER_RULE, "test", 0, layer);
		ucl_object_unref(layer);

		auto *result = rspamd_settings_merge_finalize(ctx);
		REQUIRE(result != nullptr);

		/* Single layer: returned as-is (ref'd) */
		auto *actions = ucl_object_lookup(result, "actions");
		REQUIRE(actions != nullptr);
		auto *reject = ucl_object_lookup(actions, "reject");
		CHECK(ucl_object_todouble(reject) == doctest::Approx(15.0));

		ucl_object_unref(result);
		rspamd_config_free(cfg);
	}

	TEST_CASE("actions override by higher layer")
	{
		auto *cfg = rspamd_config_new(RSPAMD_CONFIG_INIT_DEFAULT);
		auto *pool = cfg->cfg_pool;

		auto *ctx = rspamd_settings_merge_ctx_create(pool, cfg);

		auto *low = ucl_parse_string(R"({"actions":{"reject":15.0,"greylist":4.0}})");
		auto *high = ucl_parse_string(R"({"actions":{"reject":20.0}})");

		rspamd_settings_merge_add_layer(ctx, RSPAMD_SETTINGS_LAYER_RULE, "rule", 0, low);
		rspamd_settings_merge_add_layer(ctx, RSPAMD_SETTINGS_LAYER_HTTP, "http", 0, high);
		ucl_object_unref(low);
		ucl_object_unref(high);

		auto *result = rspamd_settings_merge_finalize(ctx);
		REQUIRE(result != nullptr);

		auto *actions = ucl_object_lookup(result, "actions");
		REQUIRE(actions != nullptr);

		SUBCASE("higher layer reject wins")
		{
			auto *reject = ucl_object_lookup(actions, "reject");
			REQUIRE(reject != nullptr);
			CHECK(ucl_object_todouble(reject) == doctest::Approx(20.0));
		}

		SUBCASE("lower layer greylist preserved")
		{
			auto *greylist = ucl_object_lookup(actions, "greylist");
			REQUIRE(greylist != nullptr);
			CHECK(ucl_object_todouble(greylist) == doctest::Approx(4.0));
		}

		ucl_object_unref(result);
		rspamd_config_free(cfg);
	}

	TEST_CASE("scores override by higher layer")
	{
		auto *cfg = rspamd_config_new(RSPAMD_CONFIG_INIT_DEFAULT);
		auto *pool = cfg->cfg_pool;

		auto *ctx = rspamd_settings_merge_ctx_create(pool, cfg);

		auto *low = ucl_parse_string(R"({"scores":{"SYM_A":1.0,"SYM_B":2.0}})");
		auto *high = ucl_parse_string(R"({"scores":{"SYM_A":5.0,"SYM_C":3.0}})");

		rspamd_settings_merge_add_layer(ctx, RSPAMD_SETTINGS_LAYER_PROFILE, "profile", 0, low);
		rspamd_settings_merge_add_layer(ctx, RSPAMD_SETTINGS_LAYER_PER_USER, "user", 0, high);
		ucl_object_unref(low);
		ucl_object_unref(high);

		auto *result = rspamd_settings_merge_finalize(ctx);
		REQUIRE(result != nullptr);

		auto *scores = ucl_object_lookup(result, "scores");
		REQUIRE(scores != nullptr);

		CHECK(ucl_object_todouble(ucl_object_lookup(scores, "SYM_A")) == doctest::Approx(5.0));
		CHECK(ucl_object_todouble(ucl_object_lookup(scores, "SYM_B")) == doctest::Approx(2.0));
		CHECK(ucl_object_todouble(ucl_object_lookup(scores, "SYM_C")) == doctest::Approx(3.0));

		ucl_object_unref(result);
		rspamd_config_free(cfg);
	}

	TEST_CASE("symbols_enabled union across layers")
	{
		auto *cfg = rspamd_config_new(RSPAMD_CONFIG_INIT_DEFAULT);
		auto *pool = cfg->cfg_pool;

		auto *ctx = rspamd_settings_merge_ctx_create(pool, cfg);

		auto *layer1 = ucl_parse_string(R"({"symbols_enabled":["SYM_A","SYM_B"]})");
		auto *layer2 = ucl_parse_string(R"({"symbols_enabled":["SYM_B","SYM_C"]})");

		rspamd_settings_merge_add_layer(ctx, RSPAMD_SETTINGS_LAYER_RULE, "rule", 0, layer1);
		rspamd_settings_merge_add_layer(ctx, RSPAMD_SETTINGS_LAYER_PER_USER, "user", 0, layer2);
		ucl_object_unref(layer1);
		ucl_object_unref(layer2);

		auto *result = rspamd_settings_merge_finalize(ctx);
		REQUIRE(result != nullptr);

		auto *enabled = ucl_object_lookup(result, "symbols_enabled");
		REQUIRE(enabled != nullptr);

		/* Union: A, B, C all present */
		CHECK(ucl_array_has_string(enabled, "SYM_A"));
		CHECK(ucl_array_has_string(enabled, "SYM_B"));
		CHECK(ucl_array_has_string(enabled, "SYM_C"));

		ucl_object_unref(result);
		rspamd_config_free(cfg);
	}

	TEST_CASE("enable vs disable conflict resolution")
	{
		auto *cfg = rspamd_config_new(RSPAMD_CONFIG_INIT_DEFAULT);
		auto *pool = cfg->cfg_pool;

		auto *ctx = rspamd_settings_merge_ctx_create(pool, cfg);

		/* Lower layer disables SYM_A, higher layer enables it */
		auto *low = ucl_parse_string(R"({"symbols_disabled":["SYM_A","SYM_B"]})");
		auto *high = ucl_parse_string(R"({"symbols_enabled":["SYM_A"]})");

		rspamd_settings_merge_add_layer(ctx, RSPAMD_SETTINGS_LAYER_RULE, "rule", 0, low);
		rspamd_settings_merge_add_layer(ctx, RSPAMD_SETTINGS_LAYER_HTTP, "http", 0, high);
		ucl_object_unref(low);
		ucl_object_unref(high);

		auto *result = rspamd_settings_merge_finalize(ctx);
		REQUIRE(result != nullptr);

		auto *enabled = ucl_object_lookup(result, "symbols_enabled");
		auto *disabled = ucl_object_lookup(result, "symbols_disabled");

		SUBCASE("SYM_A enabled by higher layer wins over lower disable")
		{
			REQUIRE(enabled != nullptr);
			CHECK(ucl_array_has_string(enabled, "SYM_A"));
			/* SYM_A should NOT be in disabled */
			if (disabled) {
				CHECK_FALSE(ucl_array_has_string(disabled, "SYM_A"));
			}
		}

		SUBCASE("SYM_B remains disabled (no conflicting enable)")
		{
			REQUIRE(disabled != nullptr);
			CHECK(ucl_array_has_string(disabled, "SYM_B"));
		}

		ucl_object_unref(result);
		rspamd_config_free(cfg);
	}

	TEST_CASE("same layer same specificity disable wins")
	{
		auto *cfg = rspamd_config_new(RSPAMD_CONFIG_INIT_DEFAULT);
		auto *pool = cfg->cfg_pool;

		auto *ctx = rspamd_settings_merge_ctx_create(pool, cfg);

		/* Same layer has both enable and disable for SYM_A */
		auto *layer = ucl_parse_string(R"({"symbols_enabled":["SYM_A"],"symbols_disabled":["SYM_A"]})");

		rspamd_settings_merge_add_layer(ctx, RSPAMD_SETTINGS_LAYER_RULE, "rule", 0, layer);
		rspamd_settings_merge_add_layer(ctx, RSPAMD_SETTINGS_LAYER_HTTP, "http", 0, layer);
		ucl_object_unref(layer);

		auto *result = rspamd_settings_merge_finalize(ctx);
		REQUIRE(result != nullptr);

		auto *disabled = ucl_object_lookup(result, "symbols_disabled");
		REQUIRE(disabled != nullptr);
		CHECK(ucl_array_has_string(disabled, "SYM_A"));

		ucl_object_unref(result);
		rspamd_config_free(cfg);
	}

	TEST_CASE("whitelist any layer wins")
	{
		auto *cfg = rspamd_config_new(RSPAMD_CONFIG_INIT_DEFAULT);
		auto *pool = cfg->cfg_pool;

		auto *ctx = rspamd_settings_merge_ctx_create(pool, cfg);

		auto *no_wl = ucl_parse_string(R"({"actions":{"reject":15.0}})");
		auto *wl = ucl_parse_string(R"({"whitelist":true})");

		rspamd_settings_merge_add_layer(ctx, RSPAMD_SETTINGS_LAYER_RULE, "rule", 0, no_wl);
		rspamd_settings_merge_add_layer(ctx, RSPAMD_SETTINGS_LAYER_HTTP, "http", 0, wl);
		ucl_object_unref(no_wl);
		ucl_object_unref(wl);

		auto *result = rspamd_settings_merge_finalize(ctx);
		REQUIRE(result != nullptr);

		auto *whitelist = ucl_object_lookup(result, "whitelist");
		REQUIRE(whitelist != nullptr);
		CHECK(ucl_object_toboolean(whitelist));

		ucl_object_unref(result);
		rspamd_config_free(cfg);
	}

	TEST_CASE("merge metadata is present")
	{
		auto *cfg = rspamd_config_new(RSPAMD_CONFIG_INIT_DEFAULT);
		auto *pool = cfg->cfg_pool;

		auto *ctx = rspamd_settings_merge_ctx_create(pool, cfg);

		auto *l1 = ucl_parse_string(R"({"actions":{"reject":10}})");
		auto *l2 = ucl_parse_string(R"({"actions":{"reject":20}})");

		rspamd_settings_merge_add_layer(ctx, RSPAMD_SETTINGS_LAYER_PROFILE, "inbound", 42, l1);
		rspamd_settings_merge_add_layer(ctx, RSPAMD_SETTINGS_LAYER_PER_USER, "redis_user", 0, l2);
		ucl_object_unref(l1);
		ucl_object_unref(l2);

		auto *result = rspamd_settings_merge_finalize(ctx);
		REQUIRE(result != nullptr);

		auto *meta = ucl_object_lookup(result, "_merge_info");
		REQUIRE(meta != nullptr);
		CHECK(ucl_object_type(meta) == UCL_ARRAY);

		/* Should have 2 entries */
		int count = 0;
		ucl_object_iter_t it = nullptr;
		const ucl_object_t *cur;
		while ((cur = ucl_object_iterate(meta, &it, true)) != nullptr) {
			count++;
		}
		CHECK(count == 2);

		ucl_object_unref(result);
		rspamd_config_free(cfg);
	}

	TEST_CASE("no layers returns null")
	{
		auto *cfg = rspamd_config_new(RSPAMD_CONFIG_INIT_DEFAULT);
		auto *pool = cfg->cfg_pool;

		auto *ctx = rspamd_settings_merge_ctx_create(pool, cfg);
		auto *result = rspamd_settings_merge_finalize(ctx);
		CHECK(result == nullptr);

		rspamd_config_free(cfg);
	}

	TEST_CASE("flags union across layers")
	{
		auto *cfg = rspamd_config_new(RSPAMD_CONFIG_INIT_DEFAULT);
		auto *pool = cfg->cfg_pool;

		auto *ctx = rspamd_settings_merge_ctx_create(pool, cfg);

		auto *l1 = ucl_parse_string(R"({"flags":["no_stat"]})");
		auto *l2 = ucl_parse_string(R"({"flags":["skip"]})");

		rspamd_settings_merge_add_layer(ctx, RSPAMD_SETTINGS_LAYER_RULE, "rule", 0, l1);
		rspamd_settings_merge_add_layer(ctx, RSPAMD_SETTINGS_LAYER_HTTP, "http", 0, l2);
		ucl_object_unref(l1);
		ucl_object_unref(l2);

		auto *result = rspamd_settings_merge_finalize(ctx);
		REQUIRE(result != nullptr);

		auto *flags = ucl_object_lookup(result, "flags");
		REQUIRE(flags != nullptr);
		CHECK(ucl_array_has_string(flags, "no_stat"));
		CHECK(ucl_array_has_string(flags, "skip"));

		ucl_object_unref(result);
		rspamd_config_free(cfg);
	}

	TEST_CASE("unknown keys survive multi layer merge")
	{
		auto *cfg = rspamd_config_new(RSPAMD_CONFIG_INIT_DEFAULT);
		auto *pool = cfg->cfg_pool;

		auto *ctx = rspamd_settings_merge_ctx_create(pool, cfg);

		/* Custom (non-builtin) apply keys used by third party Lua consumers */
		auto *low = ucl_parse_string(R"({"actions":{"reject":15.0},"tenant":"acme","policy":{"quarantine":true}})");
		auto *high = ucl_parse_string(R"({"mode":"outbound"})");

		rspamd_settings_merge_add_layer(ctx, RSPAMD_SETTINGS_LAYER_RULE, "rule", 0, low);
		rspamd_settings_merge_add_layer(ctx, RSPAMD_SETTINGS_LAYER_HTTP, "http", 0, high);
		ucl_object_unref(low);
		ucl_object_unref(high);

		auto *result = rspamd_settings_merge_finalize(ctx);
		REQUIRE(result != nullptr);

		SUBCASE("scalar from the lower layer is preserved")
		{
			auto *tenant = ucl_object_lookup(result, "tenant");
			REQUIRE(tenant != nullptr);
			CHECK(std::string(ucl_object_tostring(tenant)) == "acme");
		}

		SUBCASE("scalar from the higher layer is preserved")
		{
			auto *mode = ucl_object_lookup(result, "mode");
			REQUIRE(mode != nullptr);
			CHECK(std::string(ucl_object_tostring(mode)) == "outbound");
		}

		SUBCASE("object valued unknown key is preserved")
		{
			auto *policy = ucl_object_lookup(result, "policy");
			REQUIRE(policy != nullptr);
			REQUIRE(ucl_object_type(policy) == UCL_OBJECT);
			CHECK(ucl_object_toboolean(ucl_object_lookup(policy, "quarantine")));
		}

		SUBCASE("known keys keep their semantics")
		{
			auto *actions = ucl_object_lookup(result, "actions");
			REQUIRE(actions != nullptr);
			CHECK(ucl_object_todouble(ucl_object_lookup(actions, "reject")) == doctest::Approx(15.0));
		}

		ucl_object_unref(result);
		rspamd_config_free(cfg);
	}

	TEST_CASE("unknown key conflict higher layer wins")
	{
		auto *cfg = rspamd_config_new(RSPAMD_CONFIG_INIT_DEFAULT);
		auto *pool = cfg->cfg_pool;

		auto *ctx = rspamd_settings_merge_ctx_create(pool, cfg);

		auto *low = ucl_parse_string(R"({"tenant":"low","only_low":1})");
		auto *high = ucl_parse_string(R"({"tenant":"high"})");

		rspamd_settings_merge_add_layer(ctx, RSPAMD_SETTINGS_LAYER_PROFILE, "profile", 0, low);
		rspamd_settings_merge_add_layer(ctx, RSPAMD_SETTINGS_LAYER_PER_USER, "user", 0, high);
		ucl_object_unref(low);
		ucl_object_unref(high);

		auto *result = rspamd_settings_merge_finalize(ctx);
		REQUIRE(result != nullptr);

		auto *tenant = ucl_object_lookup(result, "tenant");
		REQUIRE(tenant != nullptr);
		CHECK(std::string(ucl_object_tostring(tenant)) == "high");

		auto *only_low = ucl_object_lookup(result, "only_low");
		REQUIRE(only_low != nullptr);
		CHECK(ucl_object_toint(only_low) == 1);

		ucl_object_unref(result);
		rspamd_config_free(cfg);
	}

	TEST_CASE("layer supplied merge info does not clobber metadata")
	{
		auto *cfg = rspamd_config_new(RSPAMD_CONFIG_INIT_DEFAULT);
		auto *pool = cfg->cfg_pool;

		auto *ctx = rspamd_settings_merge_ctx_create(pool, cfg);

		/* A layer that is itself a previously merged object must not win over ours */
		auto *low = ucl_parse_string(R"({"_merge_info":"bogus","tenant":"acme"})");
		auto *high = ucl_parse_string(R"({"mode":"outbound"})");

		rspamd_settings_merge_add_layer(ctx, RSPAMD_SETTINGS_LAYER_RULE, "rule", 0, low);
		rspamd_settings_merge_add_layer(ctx, RSPAMD_SETTINGS_LAYER_HTTP, "http", 0, high);
		ucl_object_unref(low);
		ucl_object_unref(high);

		auto *result = rspamd_settings_merge_finalize(ctx);
		REQUIRE(result != nullptr);

		auto *meta = ucl_object_lookup(result, "_merge_info");
		REQUIRE(meta != nullptr);
		CHECK(ucl_object_type(meta) == UCL_ARRAY);

		ucl_object_unref(result);
		rspamd_config_free(cfg);
	}

	TEST_CASE("null valued action survives the merge")
	{
		auto *cfg = rspamd_config_new(RSPAMD_CONFIG_INIT_DEFAULT);
		auto *pool = cfg->cfg_pool;

		auto *ctx = rspamd_settings_merge_ctx_create(pool, cfg);

		/* `actions { greylist = null }` is the documented way to disable an action */
		auto *low = ucl_parse_string(R"({"actions":{"greylist":null,"reject":15.0}})");
		auto *high = ucl_parse_string(R"({"actions":{"reject":20.0}})");

		rspamd_settings_merge_add_layer(ctx, RSPAMD_SETTINGS_LAYER_RULE, "rule", 0, low);
		rspamd_settings_merge_add_layer(ctx, RSPAMD_SETTINGS_LAYER_HTTP, "http", 0, high);
		ucl_object_unref(low);
		ucl_object_unref(high);

		auto *result = rspamd_settings_merge_finalize(ctx);
		REQUIRE(result != nullptr);

		auto *actions = ucl_object_lookup(result, "actions");
		REQUIRE(actions != nullptr);

		auto *greylist = ucl_object_lookup(actions, "greylist");
		REQUIRE(greylist != nullptr);
		CHECK(ucl_object_type(greylist) == UCL_NULL);

		CHECK(ucl_object_todouble(ucl_object_lookup(actions, "reject")) == doctest::Approx(20.0));

		ucl_object_unref(result);
		rspamd_config_free(cfg);
	}

	TEST_CASE("null valued action from the higher layer survives the merge")
	{
		auto *cfg = rspamd_config_new(RSPAMD_CONFIG_INIT_DEFAULT);
		auto *pool = cfg->cfg_pool;

		auto *ctx = rspamd_settings_merge_ctx_create(pool, cfg);

		auto *low = ucl_parse_string(R"({"actions":{"greylist":4.0}})");
		auto *high = ucl_parse_string(R"({"actions":{"greylist":null}})");

		rspamd_settings_merge_add_layer(ctx, RSPAMD_SETTINGS_LAYER_RULE, "rule", 0, low);
		rspamd_settings_merge_add_layer(ctx, RSPAMD_SETTINGS_LAYER_HTTP, "http", 0, high);
		ucl_object_unref(low);
		ucl_object_unref(high);

		auto *result = rspamd_settings_merge_finalize(ctx);
		REQUIRE(result != nullptr);

		auto *actions = ucl_object_lookup(result, "actions");
		REQUIRE(actions != nullptr);

		auto *greylist = ucl_object_lookup(actions, "greylist");
		REQUIRE(greylist != nullptr);
		CHECK(ucl_object_type(greylist) == UCL_NULL);

		ucl_object_unref(result);
		rspamd_config_free(cfg);
	}

	TEST_CASE("subject highest layer wins")
	{
		auto *cfg = rspamd_config_new(RSPAMD_CONFIG_INIT_DEFAULT);
		auto *pool = cfg->cfg_pool;

		auto *ctx = rspamd_settings_merge_ctx_create(pool, cfg);

		auto *l1 = ucl_parse_string(R"({"subject":"[SPAM] %s"})");
		auto *l2 = ucl_parse_string(R"({"subject":"[JUNK] %s"})");

		rspamd_settings_merge_add_layer(ctx, RSPAMD_SETTINGS_LAYER_RULE, "rule", 0, l1);
		rspamd_settings_merge_add_layer(ctx, RSPAMD_SETTINGS_LAYER_HTTP, "http", 0, l2);
		ucl_object_unref(l1);
		ucl_object_unref(l2);

		auto *result = rspamd_settings_merge_finalize(ctx);
		REQUIRE(result != nullptr);

		auto *subject = ucl_object_lookup(result, "subject");
		REQUIRE(subject != nullptr);
		CHECK(std::string(ucl_object_tostring(subject)) == "[JUNK] %s");

		ucl_object_unref(result);
		rspamd_config_free(cfg);
	}

	/*
	 * Layers of the same level merge in the order they were collected, so the
	 * last collected one wins. Enough layers are used for an unstable sort to
	 * leave its small-input path and reorder equal elements.
	 */
	TEST_CASE("equal levels merge in collection order")
	{
		auto *cfg = rspamd_config_new(RSPAMD_CONFIG_INIT_DEFAULT);
		auto *pool = cfg->cfg_pool;
		constexpr int nlayers = 40;

		auto *ctx = rspamd_settings_merge_ctx_create(pool, cfg);

		for (int i = 0; i < nlayers; i++) {
			auto json = "{\"tenant\":\"t" + std::to_string(i) +
						"\",\"subject\":\"s" + std::to_string(i) +
						"\",\"actions\":{\"reject\":" + std::to_string(i) + "}}";
			auto *layer = ucl_parse_string(json.c_str());
			REQUIRE(layer != nullptr);
			auto name = "l" + std::to_string(i);
			rspamd_settings_merge_add_layer(ctx, RSPAMD_SETTINGS_LAYER_RULE,
											name.c_str(), 0, layer);
			ucl_object_unref(layer);
		}

		auto *result = rspamd_settings_merge_finalize(ctx);
		REQUIRE(result != nullptr);

		CHECK(std::string(ucl_object_tostring(ucl_object_lookup(result, "tenant"))) == "t39");
		CHECK(std::string(ucl_object_tostring(ucl_object_lookup(result, "subject"))) == "s39");
		auto *actions = ucl_object_lookup(result, "actions");
		REQUIRE(actions != nullptr);
		CHECK(ucl_object_toint(ucl_object_lookup(actions, "reject")) == 39);

		/* Merge metadata lists the layers in merge order */
		auto *meta = ucl_object_lookup(result, "_merge_info");
		REQUIRE(meta != nullptr);
		std::vector<std::string> names;
		ucl_object_iter_t it = nullptr;
		const ucl_object_t *cur;
		while ((cur = ucl_object_iterate(meta, &it, true)) != nullptr) {
			names.emplace_back(ucl_object_tostring(ucl_object_lookup(cur, "name")));
		}
		REQUIRE(names.size() == nlayers);
		for (int i = 0; i < nlayers; i++) {
			CHECK(names[i] == "l" + std::to_string(i));
		}

		ucl_object_unref(result);
		rspamd_config_free(cfg);
	}

	TEST_CASE("levels order first, collection order breaks ties")
	{
		auto *cfg = rspamd_config_new(RSPAMD_CONFIG_INIT_DEFAULT);
		auto *pool = cfg->cfg_pool;
		constexpr int nlayers = 42;
		constexpr std::array<rspamd_settings_layer, 3> levels{
			RSPAMD_SETTINGS_LAYER_HTTP,
			RSPAMD_SETTINGS_LAYER_RULE,
			RSPAMD_SETTINGS_LAYER_PER_USER,
		};

		auto *ctx = rspamd_settings_merge_ctx_create(pool, cfg);
		/* Expected merge order (level:name): by level, then by collection */
		std::vector<std::pair<int, std::string>> order;

		for (int i = 0; i < nlayers; i++) {
			auto level = levels[i % levels.size()];
			auto name = "l" + std::to_string(i);
			auto json = "{\"tenant\":\"" + name + "\"}";
			auto *layer = ucl_parse_string(json.c_str());
			REQUIRE(layer != nullptr);
			rspamd_settings_merge_add_layer(ctx, level, name.c_str(), 0, layer);
			ucl_object_unref(layer);
			order.emplace_back((int) level, name);
		}

		std::stable_sort(order.begin(), order.end(),
						 [](const auto &a, const auto &b) { return a.first < b.first; });
		std::vector<std::string> expected;
		for (const auto &[level, name]: order) {
			expected.emplace_back(std::to_string(level) + ":" + name);
		}

		auto *result = rspamd_settings_merge_finalize(ctx);
		REQUIRE(result != nullptr);

		/* The last collected HTTP layer wins */
		CHECK(std::string(ucl_object_tostring(ucl_object_lookup(result, "tenant"))) == "l39");

		auto *meta = ucl_object_lookup(result, "_merge_info");
		REQUIRE(meta != nullptr);
		std::vector<std::string> got;
		ucl_object_iter_t it = nullptr;
		const ucl_object_t *cur;
		while ((cur = ucl_object_iterate(meta, &it, true)) != nullptr) {
			got.emplace_back(std::to_string(ucl_object_toint(ucl_object_lookup(cur, "layer"))) +
							 ":" + ucl_object_tostring(ucl_object_lookup(cur, "name")));
		}
		REQUIRE(got.size() == expected.size());
		for (std::size_t i = 0; i < expected.size(); i++) {
			CHECK(got[i] == expected[i]);
		}

		ucl_object_unref(result);
		rspamd_config_free(cfg);
	}

	/*
	 * Rank inside a level: every decision is made on (level, rank), so a higher
	 * rank behaves towards a lower rank of the same level as a higher level
	 * behaves towards a lower level
	 */
	TEST_CASE("rank orders override fields inside a level")
	{
		settings_merge_fixture fx;

		/* Collected highest rank first: only the rank can make it win */
		fx.add(RSPAMD_SETTINGS_LAYER_PER_USER, 20, "account",
			   R"({"actions":{"reject":20},"scores":{"SYM_A":20},"subject":"s20",
				"variables":{"v":"20"},"add_headers":{"X-H":"20"},
				"messages":{"smtp_message":"m20"},"symbols":{"S":20},"tenant":"t20"})");
		fx.add(RSPAMD_SETTINGS_LAYER_PER_USER, 0, "tenant",
			   R"({"actions":{"reject":0,"greylist":0},"scores":{"SYM_A":0,"SYM_B":0},
				"subject":"s0","variables":{"v":"0"},"add_headers":{"X-H":"0"},
				"messages":{"smtp_message":"m0"},"symbols":{"S":0},"tenant":"t0"})");
		fx.add(RSPAMD_SETTINGS_LAYER_PER_USER, 10, "domain",
			   R"({"actions":{"reject":10,"greylist":10},"scores":{"SYM_A":10},
				"subject":"s10","variables":{"v":"10"},"add_headers":{"X-H":"10"},
				"messages":{"smtp_message":"m10"},"symbols":{"S":10},"tenant":"t10"})");
		REQUIRE(fx.merge() != nullptr);

		/* Per key: the highest rank that sets the key */
		CHECK(fx.number("actions", "reject") == doctest::Approx(20.0));
		CHECK(fx.number("actions", "greylist") == doctest::Approx(10.0));
		CHECK(fx.number("scores", "SYM_A") == doctest::Approx(20.0));
		CHECK(fx.number("scores", "SYM_B") == doctest::Approx(0.0));
		CHECK(fx.number("symbols", "S") == doctest::Approx(20.0));
		CHECK(fx.string("variables", "v") == "20");
		CHECK(fx.string("add_headers", "X-H") == "20");
		CHECK(fx.string("messages", "smtp_message") == "m20");
		/* Scalar field and an operator defined key */
		CHECK(fx.string("subject") == "s20");
		CHECK(fx.string("tenant") == "t20");
	}

	TEST_CASE("a level outranks any rank of a lower level")
	{
		settings_merge_fixture fx;

		fx.add(RSPAMD_SETTINGS_LAYER_PER_USER, -5, "user",
			   R"({"actions":{"reject":3},"symbols_enabled":["SYM_A"],"groups_enabled":["grp"]})");
		fx.add(RSPAMD_SETTINGS_LAYER_RULE, 1000, "rule",
			   R"({"actions":{"reject":2},"symbols_disabled":["SYM_A"],"groups_disabled":["grp"]})");
		REQUIRE(fx.merge() != nullptr);

		CHECK(fx.number("actions", "reject") == doctest::Approx(3.0));
		CHECK(fx.enabled("SYM_A"));
		CHECK(fx.enabled("SYM_G1"));
		CHECK(fx.enabled("SYM_G2"));
	}

	TEST_CASE("a negative rank is below the default rank")
	{
		settings_merge_fixture fx;

		fx.add(RSPAMD_SETTINGS_LAYER_RULE, 0, "default", R"({"subject":"default"})");
		fx.add(RSPAMD_SETTINGS_LAYER_RULE, -1, "below", R"({"subject":"below"})");
		REQUIRE(fx.merge() != nullptr);

		CHECK(fx.string("subject") == "default");
	}

	TEST_CASE("equal level and rank merge in collection order")
	{
		settings_merge_fixture fx;

		fx.add(RSPAMD_SETTINGS_LAYER_PER_USER, 10, "first",
			   R"({"actions":{"reject":1},"subject":"first","tenant":"first"})");
		fx.add(RSPAMD_SETTINGS_LAYER_PER_USER, 10, "second",
			   R"({"actions":{"reject":2},"subject":"second","tenant":"second"})");
		/* A lower rank that is collected last does not win */
		fx.add(RSPAMD_SETTINGS_LAYER_PER_USER, 9, "third",
			   R"({"actions":{"reject":3},"subject":"third","tenant":"third"})");
		REQUIRE(fx.merge() != nullptr);

		CHECK(fx.number("actions", "reject") == doctest::Approx(2.0));
		CHECK(fx.string("subject") == "second");
		CHECK(fx.string("tenant") == "second");
	}

	TEST_CASE("merge info lists level, rank and name in merge order")
	{
		settings_merge_fixture fx;

		fx.add(RSPAMD_SETTINGS_LAYER_HTTP, 0, "http", R"({"k":1})");
		fx.add(RSPAMD_SETTINGS_LAYER_PER_USER, 20, "account", R"({"k":2})");
		fx.add(RSPAMD_SETTINGS_LAYER_PER_USER, 0, "tenant-a", R"({"k":3})");
		fx.add(RSPAMD_SETTINGS_LAYER_RULE, 7, "rule", R"({"k":4})");
		fx.add(RSPAMD_SETTINGS_LAYER_PER_USER, 10, "domain", R"({"k":5})");
		fx.add(RSPAMD_SETTINGS_LAYER_PER_USER, 0, "tenant-b", R"({"k":6})");
		fx.add(RSPAMD_SETTINGS_LAYER_PROFILE, -3, "profile", R"({"k":7})");
		REQUIRE(fx.merge() != nullptr);

		const std::vector<std::string> expected{
			"1:-3:profile",
			"2:7:rule",
			"3:0:tenant-a",
			"3:0:tenant-b",
			"3:10:domain",
			"3:20:account",
			"4:0:http",
		};
		CHECK(fx.merge_info() == expected);
		CHECK(ucl_object_toint(ucl_object_lookup(fx.result, "k")) == 1);
	}

	TEST_CASE("symbol enable needs a strictly higher level and rank")
	{
		settings_merge_fixture fx;

		SUBCASE("an enable of a higher rank wins over a disable")
		{
			fx.add(RSPAMD_SETTINGS_LAYER_PER_USER, 10, "domain",
				   R"({"symbols_enabled":["SYM_A"]})");
			fx.add(RSPAMD_SETTINGS_LAYER_PER_USER, 0, "tenant",
				   R"({"symbols_disabled":["SYM_A","SYM_B"]})");
			REQUIRE(fx.merge() != nullptr);

			CHECK(fx.enabled("SYM_A"));
			CHECK_FALSE(fx.disabled("SYM_A"));
			/* Nothing enables it */
			CHECK(fx.disabled("SYM_B"));
		}

		SUBCASE("an enable of a lower rank loses to a disable")
		{
			fx.add(RSPAMD_SETTINGS_LAYER_PER_USER, 10, "domain",
				   R"({"symbols_disabled":["SYM_A"]})");
			fx.add(RSPAMD_SETTINGS_LAYER_PER_USER, 0, "tenant",
				   R"({"symbols_enabled":["SYM_A"]})");
			REQUIRE(fx.merge() != nullptr);

			CHECK(fx.disabled("SYM_A"));
			CHECK_FALSE(fx.enabled("SYM_A"));
		}

		SUBCASE("at an equal level and rank a disable wins, enable collected last")
		{
			fx.add(RSPAMD_SETTINGS_LAYER_PER_USER, 10, "first",
				   R"({"symbols_disabled":["SYM_A"]})");
			fx.add(RSPAMD_SETTINGS_LAYER_PER_USER, 10, "second",
				   R"({"symbols_enabled":["SYM_A"]})");
			REQUIRE(fx.merge() != nullptr);

			CHECK(fx.disabled("SYM_A"));
			CHECK_FALSE(fx.enabled("SYM_A"));
		}

		SUBCASE("at an equal level and rank a disable wins, disable collected last")
		{
			fx.add(RSPAMD_SETTINGS_LAYER_PER_USER, 10, "first",
				   R"({"symbols_enabled":["SYM_A"]})");
			fx.add(RSPAMD_SETTINGS_LAYER_PER_USER, 10, "second",
				   R"({"symbols_disabled":["SYM_A"]})");
			REQUIRE(fx.merge() != nullptr);

			CHECK(fx.disabled("SYM_A"));
			CHECK_FALSE(fx.enabled("SYM_A"));
		}

		SUBCASE("a disable moves the symbol up to its rank")
		{
			/*
			 * The second disable owns the symbol at rank 10, so an enable of
			 * rank 10 is not strictly higher any more
			 */
			fx.add(RSPAMD_SETTINGS_LAYER_PER_USER, 0, "tenant",
				   R"({"symbols_disabled":["SYM_A"]})");
			fx.add(RSPAMD_SETTINGS_LAYER_PER_USER, 10, "domain-a",
				   R"({"symbols_disabled":["SYM_A"]})");
			fx.add(RSPAMD_SETTINGS_LAYER_PER_USER, 10, "domain-b",
				   R"({"symbols_enabled":["SYM_A"]})");
			REQUIRE(fx.merge() != nullptr);

			CHECK(fx.disabled("SYM_A"));
			CHECK_FALSE(fx.enabled("SYM_A"));
		}

		SUBCASE("an enable moves the symbol up to its rank")
		{
			fx.add(RSPAMD_SETTINGS_LAYER_PER_USER, 0, "tenant",
				   R"({"symbols_disabled":["SYM_A"]})");
			fx.add(RSPAMD_SETTINGS_LAYER_PER_USER, 10, "domain",
				   R"({"symbols_enabled":["SYM_A"]})");
			fx.add(RSPAMD_SETTINGS_LAYER_PER_USER, 5, "between",
				   R"({"symbols_disabled":["SYM_A"]})");
			REQUIRE(fx.merge() != nullptr);

			CHECK(fx.enabled("SYM_A"));
			CHECK_FALSE(fx.disabled("SYM_A"));
		}
	}

	TEST_CASE("group expansion compares level and rank")
	{
		settings_merge_fixture fx;

		SUBCASE("a group enable of a higher rank wins over a group disable")
		{
			fx.add(RSPAMD_SETTINGS_LAYER_PER_USER, 10, "domain",
				   R"({"groups_enabled":["grp"]})");
			fx.add(RSPAMD_SETTINGS_LAYER_PER_USER, 0, "tenant",
				   R"({"groups_disabled":["grp"]})");
			REQUIRE(fx.merge() != nullptr);

			CHECK(fx.enabled("SYM_G1"));
			CHECK(fx.enabled("SYM_G2"));
			CHECK_FALSE(fx.disabled("SYM_G1"));
			CHECK_FALSE(fx.disabled("SYM_G2"));
		}

		SUBCASE("a group disable of a higher rank wins over a group enable")
		{
			fx.add(RSPAMD_SETTINGS_LAYER_PER_USER, 10, "domain",
				   R"({"groups_disabled":["grp"]})");
			fx.add(RSPAMD_SETTINGS_LAYER_PER_USER, 0, "tenant",
				   R"({"groups_enabled":["grp"]})");
			REQUIRE(fx.merge() != nullptr);

			CHECK(fx.disabled("SYM_G1"));
			CHECK(fx.disabled("SYM_G2"));
			CHECK_FALSE(fx.enabled("SYM_G1"));
			CHECK_FALSE(fx.enabled("SYM_G2"));
		}

		SUBCASE("at an equal level and rank a group disable wins, enable collected last")
		{
			fx.add(RSPAMD_SETTINGS_LAYER_PER_USER, 10, "first",
				   R"({"groups_disabled":["grp"]})");
			fx.add(RSPAMD_SETTINGS_LAYER_PER_USER, 10, "second",
				   R"({"groups_enabled":["grp"]})");
			REQUIRE(fx.merge() != nullptr);

			CHECK(fx.disabled("SYM_G1"));
			CHECK(fx.disabled("SYM_G2"));
		}

		SUBCASE("at an equal level and rank a group disable wins, disable collected last")
		{
			fx.add(RSPAMD_SETTINGS_LAYER_PER_USER, 10, "first",
				   R"({"groups_enabled":["grp"]})");
			fx.add(RSPAMD_SETTINGS_LAYER_PER_USER, 10, "second",
				   R"({"groups_disabled":["grp"]})");
			REQUIRE(fx.merge() != nullptr);

			CHECK(fx.disabled("SYM_G1"));
			CHECK(fx.disabled("SYM_G2"));
		}

		SUBCASE("a group disable moves its symbols up to its rank")
		{
			fx.add(RSPAMD_SETTINGS_LAYER_PER_USER, 0, "tenant",
				   R"({"groups_disabled":["grp"]})");
			fx.add(RSPAMD_SETTINGS_LAYER_PER_USER, 10, "domain-a",
				   R"({"groups_disabled":["grp"]})");
			fx.add(RSPAMD_SETTINGS_LAYER_PER_USER, 10, "domain-b",
				   R"({"groups_enabled":["grp"]})");
			REQUIRE(fx.merge() != nullptr);

			CHECK(fx.disabled("SYM_G1"));
			CHECK(fx.disabled("SYM_G2"));
		}

		SUBCASE("a per symbol entry beats a group entry of any rank")
		{
			fx.add(RSPAMD_SETTINGS_LAYER_PER_USER, 0, "tenant",
				   R"({"symbols_enabled":["SYM_G1"]})");
			fx.add(RSPAMD_SETTINGS_LAYER_PER_USER, 10, "domain",
				   R"({"groups_disabled":["grp"]})");
			REQUIRE(fx.merge() != nullptr);

			CHECK(fx.enabled("SYM_G1"));
			CHECK(fx.disabled("SYM_G2"));
		}

		SUBCASE("a per symbol entry takes a group symbol over at its own rank")
		{
			/*
			 * The per symbol disable owns SYM_G1 at rank 10, so an enable of
			 * rank 10 is not strictly higher
			 */
			fx.add(RSPAMD_SETTINGS_LAYER_PER_USER, 0, "tenant",
				   R"({"groups_enabled":["grp"]})");
			fx.add(RSPAMD_SETTINGS_LAYER_PER_USER, 10, "domain-a",
				   R"({"symbols_disabled":["SYM_G1"]})");
			fx.add(RSPAMD_SETTINGS_LAYER_PER_USER, 10, "domain-b",
				   R"({"symbols_enabled":["SYM_G1"]})");
			REQUIRE(fx.merge() != nullptr);

			CHECK(fx.disabled("SYM_G1"));
			CHECK(fx.enabled("SYM_G2"));
		}
	}

	TEST_CASE("levels have names")
	{
		const std::array<std::pair<const char *, rspamd_settings_layer>, 5> levels{{
			{"config", RSPAMD_SETTINGS_LAYER_CONFIG},
			{"profile", RSPAMD_SETTINGS_LAYER_PROFILE},
			{"rule", RSPAMD_SETTINGS_LAYER_RULE},
			{"per_user", RSPAMD_SETTINGS_LAYER_PER_USER},
			{"http", RSPAMD_SETTINGS_LAYER_HTTP},
		}};

		/* The numbers are part of the Lua API */
		CHECK((int) RSPAMD_SETTINGS_LAYER_CONFIG == 0);
		CHECK((int) RSPAMD_SETTINGS_LAYER_PROFILE == 1);
		CHECK((int) RSPAMD_SETTINGS_LAYER_RULE == 2);
		CHECK((int) RSPAMD_SETTINGS_LAYER_PER_USER == 3);
		CHECK((int) RSPAMD_SETTINGS_LAYER_HTTP == 4);

		for (const auto &[name, level]: levels) {
			auto parsed = RSPAMD_SETTINGS_LAYER_CONFIG;

			CAPTURE(name);
			CHECK(rspamd_settings_layer_from_string(name, &parsed));
			CHECK(parsed == level);
			REQUIRE(rspamd_settings_layer_to_string(level) != nullptr);
			CHECK(std::string(rspamd_settings_layer_to_string(level)) == name);
		}

		SUBCASE("names are matched in any case")
		{
			auto parsed = RSPAMD_SETTINGS_LAYER_CONFIG;

			CHECK(rspamd_settings_layer_from_string("PER_USER", &parsed));
			CHECK(parsed == RSPAMD_SETTINGS_LAYER_PER_USER);
			CHECK(rspamd_settings_layer_from_string("Http", &parsed));
			CHECK(parsed == RSPAMD_SETTINGS_LAYER_HTTP);
		}

		SUBCASE("anything else is refused and leaves the output alone")
		{
			for (const auto *bad: {"", "user", "per-user", "per_user ", " rule", "rules",
								   "htt", "2", "RSPAMD_SETTINGS_LAYER_RULE"}) {
				auto parsed = RSPAMD_SETTINGS_LAYER_PROFILE;

				CAPTURE(bad);
				CHECK_FALSE(rspamd_settings_layer_from_string(bad, &parsed));
				CHECK(parsed == RSPAMD_SETTINGS_LAYER_PROFILE);
			}

			auto parsed = RSPAMD_SETTINGS_LAYER_PROFILE;
			CHECK_FALSE(rspamd_settings_layer_from_string(nullptr, &parsed));
			CHECK_FALSE(rspamd_settings_layer_from_string("rule", nullptr));
		}

		SUBCASE("a value that is not a level has no name")
		{
			CHECK(rspamd_settings_layer_to_string((rspamd_settings_layer) 5) == nullptr);
			CHECK(rspamd_settings_layer_to_string((rspamd_settings_layer) 7) == nullptr);
		}
	}

	/*
	 * The merged result stands for the id of the highest (level, rank) layer
	 * that has one, whatever the collection order is
	 */
	TEST_CASE("settings id of the merged layers")
	{
		settings_merge_fixture fx;

		SUBCASE("no context and no layers give no id")
		{
			CHECK(rspamd_settings_merge_get_settings_id(nullptr) == 0);
			CHECK(rspamd_settings_merge_get_settings_id(fx.ctx) == 0);
		}

		SUBCASE("no layer has an id")
		{
			fx.add(RSPAMD_SETTINGS_LAYER_RULE, 0, "rule", R"({"k":1})");
			fx.add(RSPAMD_SETTINGS_LAYER_HTTP, 0, "http", R"({"k":2})");

			CHECK(rspamd_settings_merge_get_settings_id(fx.ctx) == 0);
			REQUIRE(fx.merge() != nullptr);
			CHECK(rspamd_settings_merge_get_settings_id(fx.ctx) == 0);
		}

		SUBCASE("a single layer gives its id")
		{
			fx.add(RSPAMD_SETTINGS_LAYER_PROFILE, 0, "profile", R"({"k":1})", 42);

			CHECK(rspamd_settings_merge_get_settings_id(fx.ctx) == 42);
			REQUIRE(fx.merge() != nullptr);
			CHECK(rspamd_settings_merge_get_settings_id(fx.ctx) == 42);
		}

		SUBCASE("the higher level wins, collected first")
		{
			fx.add(RSPAMD_SETTINGS_LAYER_RULE, 0, "rule", R"({"k":1})", 2);
			fx.add(RSPAMD_SETTINGS_LAYER_PROFILE, 100, "profile", R"({"k":2})", 1);

			CHECK(rspamd_settings_merge_get_settings_id(fx.ctx) == 2);
		}

		SUBCASE("the higher level wins, collected last")
		{
			fx.add(RSPAMD_SETTINGS_LAYER_PROFILE, 100, "profile", R"({"k":2})", 1);
			fx.add(RSPAMD_SETTINGS_LAYER_RULE, 0, "rule", R"({"k":1})", 2);

			CHECK(rspamd_settings_merge_get_settings_id(fx.ctx) == 2);
		}

		SUBCASE("inside a level the higher rank wins, collected first")
		{
			fx.add(RSPAMD_SETTINGS_LAYER_RULE, 10, "high", R"({"k":1})", 10);
			fx.add(RSPAMD_SETTINGS_LAYER_RULE, 0, "low", R"({"k":2})", 20);
			fx.add(RSPAMD_SETTINGS_LAYER_RULE, 5, "middle", R"({"k":3})", 30);

			CHECK(rspamd_settings_merge_get_settings_id(fx.ctx) == 10);
		}

		SUBCASE("at an equal level and rank the layer collected later wins")
		{
			fx.add(RSPAMD_SETTINGS_LAYER_RULE, 10, "first", R"({"k":1})", 10);
			fx.add(RSPAMD_SETTINGS_LAYER_RULE, 10, "second", R"({"k":2})", 20);
			fx.add(RSPAMD_SETTINGS_LAYER_RULE, 9, "third", R"({"k":3})", 30);

			CHECK(rspamd_settings_merge_get_settings_id(fx.ctx) == 20);
		}

		SUBCASE("a higher layer without an id does not hide a lower id")
		{
			fx.add(RSPAMD_SETTINGS_LAYER_PROFILE, 0, "profile", R"({"k":1})", 1);
			fx.add(RSPAMD_SETTINGS_LAYER_PER_USER, 20, "account", R"({"k":2})");
			fx.add(RSPAMD_SETTINGS_LAYER_HTTP, 0, "http", R"({"k":3})");

			CHECK(rspamd_settings_merge_get_settings_id(fx.ctx) == 1);
		}

		SUBCASE("the id is the same before and after a merge, and after one more layer")
		{
			/* A merge sorts the layers in place: the answer must not move */
			fx.add(RSPAMD_SETTINGS_LAYER_RULE, 10, "first", R"({"k":1})", 10);
			fx.add(RSPAMD_SETTINGS_LAYER_RULE, 10, "second", R"({"k":2})", 20);
			fx.add(RSPAMD_SETTINGS_LAYER_PROFILE, 0, "profile", R"({"k":3})", 30);

			CHECK(rspamd_settings_merge_get_settings_id(fx.ctx) == 20);
			REQUIRE(fx.merge() != nullptr);
			CHECK(rspamd_settings_merge_get_settings_id(fx.ctx) == 20);

			/* Collected after the merge, equal to the current winner */
			fx.add(RSPAMD_SETTINGS_LAYER_RULE, 10, "late", R"({"k":4})", 40);
			CHECK(rspamd_settings_merge_get_settings_id(fx.ctx) == 40);
			REQUIRE(fx.merge() != nullptr);
			CHECK(rspamd_settings_merge_get_settings_id(fx.ctx) == 40);
			/* And it merges last as well */
			CHECK(ucl_object_toint(ucl_object_lookup(fx.result, "k")) == 4);
			CHECK(fx.merge_info().back() == "2:10:late");
		}
	}

	/*
	 * `remove_headers` is an object of `name -> position` or
	 * `name -> [positions]`: that is what the milter and the protocol read, so
	 * a merge has to give the same form back
	 */
	TEST_CASE("remove_headers stay an object of header names")
	{
		settings_merge_fixture fx;

		SUBCASE("the names of all layers are united")
		{
			fx.add(RSPAMD_SETTINGS_LAYER_PROFILE, 0, "profile", R"({"remove_headers":{"X-Low":0}})");
			fx.add(RSPAMD_SETTINGS_LAYER_RULE, 0, "rule", R"({"remove_headers":{"X-High":1}})");
			REQUIRE(fx.merge() != nullptr);

			const auto *rh = ucl_object_lookup(fx.result, "remove_headers");
			REQUIRE(rh != nullptr);
			CHECK(ucl_object_type(rh) == UCL_OBJECT);
			CHECK(fx.json("remove_headers") == R"({"X-Low":0,"X-High":1})");
		}

		SUBCASE("one layer has them, the other has not")
		{
			fx.add(RSPAMD_SETTINGS_LAYER_PROFILE, 0, "profile", R"({"actions":{"reject":20}})");
			fx.add(RSPAMD_SETTINGS_LAYER_RULE, 0, "rule", R"({"remove_headers":{"X-Spam":0}})");
			REQUIRE(fx.merge() != nullptr);

			CHECK(fx.json("remove_headers") == R"({"X-Spam":0})");
		}

		SUBCASE("the positions of one name are united")
		{
			fx.add(RSPAMD_SETTINGS_LAYER_RULE, 0, "rule", R"({"remove_headers":{"X-H":1,"X-Same":2}})");
			fx.add(RSPAMD_SETTINGS_LAYER_PER_USER, 0, "user",
				   R"({"remove_headers":{"X-H":[2,1,-1],"X-Same":2}})");
			REQUIRE(fx.merge() != nullptr);

			CHECK(fx.json("remove_headers") == R"({"X-H":[1,2,-1],"X-Same":2})");
		}

		SUBCASE("the position 0 is every header of that name")
		{
			fx.add(RSPAMD_SETTINGS_LAYER_RULE, 0, "rule", R"({"remove_headers":{"X-H":[1,2]}})");
			fx.add(RSPAMD_SETTINGS_LAYER_PER_USER, 0, "user", R"({"remove_headers":{"X-H":0}})");
			REQUIRE(fx.merge() != nullptr);

			CHECK(fx.json("remove_headers") == R"({"X-H":0})");
		}

		SUBCASE("the order of collection does not change the names")
		{
			fx.add(RSPAMD_SETTINGS_LAYER_PER_USER, 0, "user", R"({"remove_headers":{"X-High":1}})");
			fx.add(RSPAMD_SETTINGS_LAYER_PROFILE, 0, "profile", R"({"remove_headers":{"X-Low":0}})");
			REQUIRE(fx.merge() != nullptr);

			CHECK(fx.json("remove_headers") == R"({"X-Low":0,"X-High":1})");
		}

		SUBCASE("what the readers do not understand is left out")
		{
			/* A list of names has never removed anything; neither has a string */
			fx.add(RSPAMD_SETTINGS_LAYER_PROFILE, 0, "list", R"({"remove_headers":["X-List"]})");
			fx.add(RSPAMD_SETTINGS_LAYER_RULE, 0, "rule",
				   R"({"remove_headers":{"X-Str":"all","X-Mixed":[1,"two",3],"X-Ok":1}})");
			REQUIRE(fx.merge() != nullptr);

			CHECK(fx.json("remove_headers") == R"({"X-Mixed":[1,3],"X-Ok":1})");
		}

		SUBCASE("nothing valid gives no key at all")
		{
			fx.add(RSPAMD_SETTINGS_LAYER_PROFILE, 0, "list", R"({"remove_headers":["X-List"]})");
			fx.add(RSPAMD_SETTINGS_LAYER_RULE, 0, "rule", R"({"remove_headers":{"X-Str":"all"}})");
			REQUIRE(fx.merge() != nullptr);

			CHECK(fx.json("remove_headers") == "(none)");
		}
	}

	/*
	 * `symbols` (what the settings insert) is an object of `name -> score` or
	 * `name -> {score, options}`, or a list of names that are inserted with 1.0
	 */
	TEST_CASE("inserted symbols are merged in both forms")
	{
		settings_merge_fixture fx;

		SUBCASE("a list next to a layer that has no symbols")
		{
			fx.add(RSPAMD_SETTINGS_LAYER_PROFILE, 0, "profile", R"({"actions":{"reject":20}})");
			fx.add(RSPAMD_SETTINGS_LAYER_RULE, 0, "rule", R"({"symbols":["SYM_A","SYM_B"]})");
			REQUIRE(fx.merge() != nullptr);

			const auto *syms = ucl_object_lookup(fx.result, "symbols");
			REQUIRE(syms != nullptr);
			CHECK(ucl_object_type(syms) == UCL_OBJECT);
			CHECK(fx.number("symbols", "SYM_A") == doctest::Approx(1.0));
			CHECK(fx.number("symbols", "SYM_B") == doctest::Approx(1.0));
		}

		SUBCASE("two lists are united")
		{
			fx.add(RSPAMD_SETTINGS_LAYER_RULE, 0, "rule", R"({"symbols":["SYM_A","SYM_B"]})");
			fx.add(RSPAMD_SETTINGS_LAYER_PER_USER, 0, "user", R"({"symbols":["SYM_B","SYM_C"]})");
			REQUIRE(fx.merge() != nullptr);

			CHECK(fx.json("symbols") == R"({"SYM_A":1.0,"SYM_B":1.0,"SYM_C":1.0})");
		}

		SUBCASE("a list of a higher layer overrides the score of an object")
		{
			fx.add(RSPAMD_SETTINGS_LAYER_RULE, 0, "rule", R"({"symbols":{"SYM_A":5.5,"SYM_B":2.5}})");
			fx.add(RSPAMD_SETTINGS_LAYER_PER_USER, 0, "user", R"({"symbols":["SYM_A"]})");
			REQUIRE(fx.merge() != nullptr);

			CHECK(fx.number("symbols", "SYM_A") == doctest::Approx(1.0));
			CHECK(fx.number("symbols", "SYM_B") == doctest::Approx(2.5));
		}

		SUBCASE("an object of a higher layer overrides a name of a list")
		{
			/* Collected highest first: only the level can make it win */
			fx.add(RSPAMD_SETTINGS_LAYER_PER_USER, 0, "user",
				   R"({"symbols":{"SYM_A":{"score":3.5,"options":["opt"]}}})");
			fx.add(RSPAMD_SETTINGS_LAYER_RULE, 0, "rule", R"({"symbols":["SYM_A","SYM_B"]})");
			REQUIRE(fx.merge() != nullptr);

			const auto *sym_a = ucl_object_lookup(ucl_object_lookup(fx.result, "symbols"), "SYM_A");
			REQUIRE(sym_a != nullptr);
			REQUIRE(ucl_object_type(sym_a) == UCL_OBJECT);
			CHECK(ucl_object_todouble(ucl_object_lookup(sym_a, "score")) == doctest::Approx(3.5));
			CHECK(fx.number("symbols", "SYM_B") == doctest::Approx(1.0));
		}

		SUBCASE("entries of a list that are not names are left out")
		{
			fx.add(RSPAMD_SETTINGS_LAYER_RULE, 0, "rule", R"({"symbols":["SYM_A",1,{"k":"v"}]})");
			fx.add(RSPAMD_SETTINGS_LAYER_PER_USER, 0, "user", R"({"symbols":"SYM_STR"})");
			REQUIRE(fx.merge() != nullptr);

			CHECK(fx.json("symbols") == R"({"SYM_A":1.0})");
		}
	}

	/*
	 * A layer can come from a client (the `Settings` header) or from a database:
	 * a list of names that holds something else must not break the merge
	 */
	TEST_CASE("list entries that are not strings are left out")
	{
		settings_merge_fixture fx;

		fx.add(RSPAMD_SETTINGS_LAYER_RULE, 0, "rule",
			   R"({"flags":["no_stat",1,null,{"k":"v"}],
				"symbols_enabled":["SYM_A",2,true],"symbols_disabled":[3.5,"SYM_B"],
				"groups_enabled":[4,"grp"],"groups_disabled":[{"g":1}]})");
		fx.add(RSPAMD_SETTINGS_LAYER_HTTP, 0, "http",
			   R"({"flags":[5,"skip"],"symbols_enabled":[6],"symbols_disabled":[7],
				"groups_enabled":[8],"groups_disabled":[9]})");
		REQUIRE(fx.merge() != nullptr);

		CHECK(fx.json("flags") == R"(["no_stat","skip"])");
		CHECK(fx.enabled("SYM_A"));
		CHECK(fx.enabled("SYM_G1"));
		CHECK(fx.enabled("SYM_G2"));
		CHECK(fx.disabled("SYM_B"));
		CHECK(ucl_array_size(ucl_object_lookup(fx.result, "symbols_enabled")) == 3);
		CHECK(ucl_array_size(ucl_object_lookup(fx.result, "symbols_disabled")) == 1);
	}
}

#endif//RSPAMD_CXX_UNIT_SETTINGS_MERGE_HXX
