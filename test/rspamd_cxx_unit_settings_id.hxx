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

/* Unit tests for the registration of static settings ids */

#ifndef RSPAMD_CXX_UNIT_SETTINGS_ID_HXX
#define RSPAMD_CXX_UNIT_SETTINGS_ID_HXX

#define DOCTEST_CONFIG_IMPLEMENTATION_IN_DLL
#include "doctest/doctest.h"

#include "libserver/cfg_file.h"
#include "libserver/rspamd_symcache.h"
#include <ucl.h>

#include <cstring>
#include <initializer_list>

namespace rspamd_settings_id_test {

static void
dummy_callback(struct rspamd_task *task, struct rspamd_symcache_dynamic_item *item, gpointer ud)
{
}

/* A symbols list in the form register_settings_id takes: {name = true} */
static ucl_object_t *
symbols_object(std::initializer_list<const char *> names)
{
	auto *obj = ucl_object_typed_new(UCL_OBJECT);

	for (const auto *name: names) {
		ucl_object_insert_key(obj, ucl_object_frombool(true), name, 0, true);
	}

	return obj;
}

static void
register_id(struct rspamd_config *cfg, const char *name,
			std::initializer_list<const char *> enabled,
			std::initializer_list<const char *> disabled)
{
	auto *en = enabled.size() > 0 ? symbols_object(enabled) : nullptr;
	auto *dis = disabled.size() > 0 ? symbols_object(disabled) : nullptr;

	rspamd_config_register_settings_id(cfg, name, en, dis,
									   RSPAMD_SETTINGS_POLICY_DEFAULT);

	/* The callee takes its own references */
	if (en) {
		ucl_object_unref(en);
	}
	if (dis) {
		ucl_object_unref(dis);
	}
}

static bool
ids_contain(const uint32_t *ids, unsigned int nids, uint32_t id)
{
	for (unsigned int i = 0; i < nids; i++) {
		if (ids[i] == id) {
			return true;
		}
	}

	return false;
}

static bool
allowed_for(struct rspamd_config *cfg, const char *symbol, uint32_t id)
{
	unsigned int nids = 0;
	const auto *ids = rspamd_symcache_get_allowed_settings_ids(cfg->cache, symbol, &nids);

	return ids_contain(ids, nids, id);
}

/* How many times id is in the allowed ids of the symbol */
static unsigned int
allowed_count(struct rspamd_config *cfg, const char *symbol, uint32_t id)
{
	unsigned int nids = 0, count = 0;
	const auto *ids = rspamd_symcache_get_allowed_settings_ids(cfg->cache, symbol, &nids);

	for (unsigned int i = 0; i < nids; i++) {
		if (ids[i] == id) {
			count++;
		}
	}

	return count;
}

static bool
forbidden_for(struct rspamd_config *cfg, const char *symbol, uint32_t id)
{
	unsigned int nids = 0;
	const auto *ids = rspamd_symcache_get_forbidden_settings_ids(cfg->cache, symbol, &nids);

	return ids_contain(ids, nids, id);
}

}// namespace rspamd_settings_id_test

TEST_SUITE("settings_id")
{
	using namespace rspamd_settings_id_test;

	TEST_CASE("registering a settings id fills the symbols lists")
	{
		auto *cfg = rspamd_config_new(RSPAMD_CONFIG_INIT_DEFAULT);
		REQUIRE(cfg->cache != nullptr);

		for (const auto *sym: {"SID_ALLOWED", "SID_DENIED"}) {
			REQUIRE(rspamd_symcache_add_symbol(cfg->cache, sym, 0, dummy_callback,
											   nullptr, SYMBOL_TYPE_NORMAL, -1) >= 0);
		}

		register_id(cfg, "sid_first", {"SID_ALLOWED"}, {"SID_DENIED"});
		auto id = rspamd_config_name_to_id("sid_first", strlen("sid_first"));

		CHECK(allowed_for(cfg, "SID_ALLOWED", id));
		CHECK(forbidden_for(cfg, "SID_DENIED", id));

		rspamd_config_free(cfg);
	}

	TEST_CASE("re-registering a settings id applies the new element")
	{
		auto *cfg = rspamd_config_new(RSPAMD_CONFIG_INIT_DEFAULT);
		REQUIRE(cfg->cache != nullptr);

		for (const auto *sym: {"SID_OLD", "SID_NEW", "SID_NEW_DENIED"}) {
			REQUIRE(rspamd_symcache_add_symbol(cfg->cache, sym, 0, dummy_callback,
											   nullptr, SYMBOL_TYPE_NORMAL, -1) >= 0);
		}

		register_id(cfg, "sid_replaced", {"SID_OLD"}, {});
		register_id(cfg, "sid_replaced", {"SID_NEW"}, {"SID_NEW_DENIED"});
		auto id = rspamd_config_name_to_id("sid_replaced", strlen("sid_replaced"));

		/* The lists of the replacing element reach the symbols */
		CHECK(allowed_for(cfg, "SID_NEW", id));
		CHECK(forbidden_for(cfg, "SID_NEW_DENIED", id));

		/* And it is the one the config holds */
		auto *elt = rspamd_config_find_settings_id_ref(cfg, id);
		REQUIRE(elt != nullptr);
		REQUIRE(elt->symbols_enabled != nullptr);
		CHECK(ucl_object_lookup(elt->symbols_enabled, "SID_NEW") != nullptr);
		CHECK(ucl_object_lookup(elt->symbols_enabled, "SID_OLD") == nullptr);
		REF_RELEASE(elt);

		rspamd_config_free(cfg);
	}

	TEST_CASE("re-registering a settings id drops the old pending operations")
	{
		auto *cfg = rspamd_config_new(RSPAMD_CONFIG_INIT_DEFAULT);
		REQUIRE(cfg->cache != nullptr);

		/* No listed symbol exists yet, so every operation is left pending */
		register_id(cfg, "sid_pending", {"SID_LATE_OLD", "SID_LATE_VIRT"},
					{"SID_LATE_OLD_DENIED"});
		register_id(cfg, "sid_pending", {"SID_LATE_NEW"}, {"SID_LATE_NEW_DENIED"});
		auto id = rspamd_config_name_to_id("sid_pending", strlen("sid_pending"));

		for (const auto *sym: {"SID_LATE_OLD", "SID_LATE_OLD_DENIED",
							   "SID_LATE_NEW", "SID_LATE_NEW_DENIED"}) {
			REQUIRE(rspamd_symcache_add_symbol(cfg->cache, sym, 0, dummy_callback,
											   nullptr, SYMBOL_TYPE_NORMAL, -1) >= 0);
		}

		/*
		 * An enabled virtual symbol makes the deferred operation read the
		 * disabled list of its element, which the replace has released
		 */
		auto parent = rspamd_symcache_add_symbol(cfg->cache, "SID_LATE_PARENT", 0,
												 dummy_callback, nullptr,
												 SYMBOL_TYPE_NORMAL, -1);
		REQUIRE(parent >= 0);
		REQUIRE(rspamd_symcache_add_symbol(cfg->cache, "SID_LATE_VIRT", 0, nullptr,
										   nullptr, SYMBOL_TYPE_VIRTUAL, parent) >= 0);

		/* Only the old element listed these */
		CHECK_FALSE(allowed_for(cfg, "SID_LATE_OLD", id));
		CHECK_FALSE(allowed_for(cfg, "SID_LATE_VIRT", id));
		CHECK_FALSE(forbidden_for(cfg, "SID_LATE_OLD_DENIED", id));

		/* The pending operations of the replacing element still apply */
		CHECK(allowed_for(cfg, "SID_LATE_NEW", id));
		CHECK(forbidden_for(cfg, "SID_LATE_NEW_DENIED", id));

		rspamd_config_free(cfg);
	}

	TEST_CASE("re-registering a settings id takes the old ids back")
	{
		auto *cfg = rspamd_config_new(RSPAMD_CONFIG_INIT_DEFAULT);
		REQUIRE(cfg->cache != nullptr);

		for (const auto *sym: {"SID_KEEP", "SID_GONE", "SID_GONE_DENIED",
							   "SID_EXPLICIT"}) {
			REQUIRE(rspamd_symcache_add_symbol(cfg->cache, sym, 0, dummy_callback,
											   nullptr, SYMBOL_TYPE_NORMAL, -1) >= 0);
		}

		auto parent = rspamd_symcache_add_symbol(cfg->cache, "SID_GONE_PARENT", 0,
												 dummy_callback, nullptr,
												 SYMBOL_TYPE_NORMAL, -1);
		REQUIRE(parent >= 0);
		REQUIRE(rspamd_symcache_add_symbol(cfg->cache, "SID_GONE_VIRT", 0, nullptr,
										   nullptr, SYMBOL_TYPE_VIRTUAL, parent) >= 0);

		auto id = rspamd_config_name_to_id("sid_undo", strlen("sid_undo"));

		/* An id that a symbol is registered with is not the element's */
		REQUIRE(rspamd_symcache_set_allowed_settings_ids(cfg->cache, "SID_EXPLICIT",
														 &id, 1));

		register_id(cfg, "sid_undo",
					{"SID_KEEP", "SID_GONE", "SID_GONE_VIRT", "SID_EXPLICIT"},
					{"SID_GONE_DENIED"});
		REQUIRE(allowed_for(cfg, "SID_GONE", id));
		REQUIRE(allowed_for(cfg, "SID_GONE_VIRT", id));
		REQUIRE(forbidden_for(cfg, "SID_GONE_DENIED", id));
		REQUIRE(allowed_count(cfg, "SID_EXPLICIT", id) == 2);

		register_id(cfg, "sid_undo", {"SID_KEEP"}, {});

		/* Only what the replacing element lists is left */
		CHECK(allowed_count(cfg, "SID_KEEP", id) == 1);
		CHECK_FALSE(allowed_for(cfg, "SID_GONE", id));
		CHECK_FALSE(allowed_for(cfg, "SID_GONE_VIRT", id));
		CHECK_FALSE(forbidden_for(cfg, "SID_GONE_DENIED", id));
		CHECK(allowed_count(cfg, "SID_EXPLICIT", id) == 1);

		rspamd_config_free(cfg);
	}
}

#endif//RSPAMD_CXX_UNIT_SETTINGS_ID_HXX
