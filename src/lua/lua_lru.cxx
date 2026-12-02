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

#include "lua_common.h"
#include "lua_classnames.h"
#include "libutil/hash.h"
#include "libutil/util.h"
#include "libcryptobox/cryptobox.h"

#include <cmath>
#include <cstring>

/***
 * @module rspamd_lru
 * A bounded cache of Lua values with a time to live per element, backed by
 * the LRU hash of the core. Keys are strings (any bytes). A full cache evicts
 * the elements that are used least; an element that has outlived its time is
 * never returned.
 *
 * The cache belongs to the Lua state that has created it, so every worker
 * has its own.
 *
 * The clock is whatever the caller says it is: `now` is a number of seconds,
 * and it defaults to the monotonic clock of the process. Give it either on
 * every call or on none.
 * @example
local rspamd_lru = require "rspamd_lru"
local cache = rspamd_lru.create(1024)
cache:set('key', { some = 'value' }, 30.0)
local v = cache:get('key') -- nil in 30 seconds from now
 */

namespace {

struct lru_cache {
	rspamd_lru_hash_t *hash = nullptr;
	/*
	 * The state of the call that is being served. Elements are destroyed
	 * only inside the methods of the cache, so this one is always alive
	 * when a reference has to be released.
	 */
	lua_State *L = nullptr;
	unsigned int max_size = 0;
};

struct lru_key {
	std::size_t len;
	const char *data;
};

struct lru_value {
	lru_cache *cache;
	int ref;
	/* On the clock of the caller; 0 means that it never expires */
	double expires;
};

auto key_hash(gconstpointer p) -> unsigned int
{
	const auto *k = static_cast<const lru_key *>(p);

	return static_cast<unsigned int>(
		rspamd_cryptobox_fast_hash(k->data, k->len, rspamd_hash_seed()));
}

auto key_equal(gconstpointer a, gconstpointer b) -> gboolean
{
	const auto *ka = static_cast<const lru_key *>(a);
	const auto *kb = static_cast<const lru_key *>(b);

	return ka->len == kb->len && std::memcmp(ka->data, kb->data, ka->len) == 0;
}

auto value_destroy(gpointer p) -> void
{
	auto *v = static_cast<lru_value *>(p);

	luaL_unref(v->cache->L, LUA_REGISTRYINDEX, v->ref);
	g_free(v);
}

auto new_hash(unsigned int max_size) -> rspamd_lru_hash_t *
{
	/* Nothing is allocated until the first element comes */
	return rspamd_lru_hash_new_sized(static_cast<int>(max_size), 0, g_free, value_destroy,
									 key_hash, key_equal);
}

auto check_cache(lua_State *L, int pos) -> lru_cache *
{
	auto *cache = static_cast<lru_cache *>(rspamd_lua_check_udata(L, pos, rspamd_lru_classname));

	luaL_argcheck(L, cache != nullptr && cache->hash != nullptr, pos, "'lru' expected");
	cache->L = L;

	return cache;
}

auto check_now(lua_State *L, int pos) -> double
{
	if (lua_type(L, pos) == LUA_TNUMBER) {
		return lua_tonumber(L, pos);
	}

	return rspamd_get_ticks(FALSE);
}

constexpr auto max_capacity = 1u << 24u;
/* What the hash can count in its seconds */
constexpr auto max_ttl = 86400.0 * 365.0;

/***
 * @function rspamd_lru.create(max_size)
 * Creates a cache that holds `max_size` elements at most. The hash needs
 * room to choose what to evict from: a size below 32 gives a cache of 32
 * elements, as `capacity` tells.
 * @param {number} max_size from 1 to 16777216
 * @return {rspamd_lru} the cache
 */
auto lua_lru_create(lua_State *L) -> int
{
	LUA_TRACE_POINT;
	const auto size = luaL_checknumber(L, 1);

	if (!(size >= 1.0) || size > max_capacity || size != std::floor(size)) {
		return luaL_error(L, "invalid cache size: a whole number from 1 to %d is expected",
						  static_cast<int>(max_capacity));
	}

	auto *cache = static_cast<lru_cache *>(lua_newuserdata(L, sizeof(lru_cache)));

	cache->L = L;
	cache->max_size = static_cast<unsigned int>(size);
	cache->hash = nullptr;
	rspamd_lua_setclass(L, rspamd_lru_classname, -1);
	cache->hash = new_hash(cache->max_size);

	return 1;
}

/***
 * @method rspamd_lru:set(key, value[, ttl[, now]])
 * Stores a value, in place of the one that the key has had
 * @param {string} key any bytes
 * @param {any} value anything but nil
 * @param {number} ttl seconds to live, a fraction is fine; no ttl or 0 mean that the element does not expire
 * @param {number} now the current time
 */
auto lua_lru_set(lua_State *L) -> int
{
	LUA_TRACE_POINT;
	auto *cache = check_cache(L, 1);
	std::size_t klen;
	const auto *kdata = luaL_checklstring(L, 2, &klen);
	auto ttl = 0.0;

	luaL_argcheck(L, !lua_isnoneornil(L, 3), 3, "a value is expected");

	if (!lua_isnoneornil(L, 4)) {
		ttl = luaL_checknumber(L, 4);
		luaL_argcheck(L, ttl >= 0.0 && ttl <= max_ttl, 4, "invalid ttl");
	}

	const auto now = check_now(L, 5);

	/* The key and its bytes live in one block */
	auto *key = static_cast<lru_key *>(g_malloc(sizeof(lru_key) + klen));
	auto *bytes = reinterpret_cast<char *>(key + 1);

	std::memcpy(bytes, kdata, klen);
	key->len = klen;
	key->data = bytes;

	auto *value = static_cast<lru_value *>(g_malloc(sizeof(lru_value)));

	lua_pushvalue(L, 3);
	value->cache = cache;
	value->ref = luaL_ref(L, LUA_REGISTRYINDEX);
	value->expires = ttl > 0.0 ? now + ttl : 0.0;

	/*
	 * The hash counts whole seconds. Its own time to live is rounded up, so
	 * that it never drops an element that the exact check below would keep;
	 * what it gives is expired elements going first when the cache is full.
	 */
	rspamd_lru_hash_insert(cache->hash, key, value, static_cast<time_t>(std::floor(now)),
						   ttl > 0.0 ? static_cast<unsigned int>(std::ceil(ttl)) + 1 : 0);

	return 0;
}

/***
 * @method rspamd_lru:get(key[, now])
 * Returns the value of a key. An element whose time has passed is removed.
 * @param {string} key
 * @param {number} now the current time
 * @return {any} the value, or nil if there is none
 */
auto lua_lru_get(lua_State *L) -> int
{
	LUA_TRACE_POINT;
	auto *cache = check_cache(L, 1);
	lru_key key{};

	key.data = luaL_checklstring(L, 2, &key.len);

	const auto now = check_now(L, 3);
	const auto *value = static_cast<const lru_value *>(
		rspamd_lru_hash_lookup(cache->hash, &key, static_cast<time_t>(std::floor(now))));

	if (value == nullptr) {
		lua_pushnil(L);
	}
	else if (value->expires != 0.0 && now >= value->expires) {
		rspamd_lru_hash_remove(cache->hash, &key);
		lua_pushnil(L);
	}
	else {
		lua_rawgeti(L, LUA_REGISTRYINDEX, value->ref);
	}

	return 1;
}

/***
 * @method rspamd_lru:delete(key)
 * Removes a key
 * @param {string} key
 * @return {boolean} true if the key was there
 */
auto lua_lru_delete(lua_State *L) -> int
{
	LUA_TRACE_POINT;
	auto *cache = check_cache(L, 1);
	lru_key key{};

	key.data = luaL_checklstring(L, 2, &key.len);
	lua_pushboolean(L, rspamd_lru_hash_remove(cache->hash, &key));

	return 1;
}

/***
 * @method rspamd_lru:flush()
 * Removes every element
 * @return {number} how many elements there were
 */
auto lua_lru_flush(lua_State *L) -> int
{
	LUA_TRACE_POINT;
	auto *cache = check_cache(L, 1);
	const auto size = rspamd_lru_hash_size(cache->hash);

	if (size > 0) {
		rspamd_lru_hash_destroy(cache->hash);
		cache->hash = new_hash(cache->max_size);
	}

	lua_pushinteger(L, size);

	return 1;
}

/***
 * @method rspamd_lru:size()
 * Returns the number of elements, those that have expired and were not asked
 * for since then included
 * @return {number} elements in the cache
 */
auto lua_lru_size(lua_State *L) -> int
{
	LUA_TRACE_POINT;
	auto *cache = check_cache(L, 1);

	lua_pushinteger(L, rspamd_lru_hash_size(cache->hash));

	return 1;
}

/***
 * @method rspamd_lru:capacity()
 * Returns the most elements that the cache holds
 * @return {number} the size the cache was created with, or 32 if that was less
 */
auto lua_lru_capacity(lua_State *L) -> int
{
	LUA_TRACE_POINT;
	auto *cache = check_cache(L, 1);

	lua_pushinteger(L, rspamd_lru_hash_capacity(cache->hash));

	return 1;
}

auto lua_lru_gc(lua_State *L) -> int
{
	LUA_TRACE_POINT;
	auto *cache = static_cast<lru_cache *>(rspamd_lua_check_udata_maybe(L, 1, rspamd_lru_classname));

	if (cache != nullptr && cache->hash != nullptr) {
		cache->L = L;
		rspamd_lru_hash_destroy(cache->hash);
		cache->hash = nullptr;
	}

	return 0;
}

const struct luaL_reg lrulib_f[] = {
	{"create", lua_lru_create},
	{nullptr, nullptr},
};

const struct luaL_reg lrulib_m[] = {
	{"set", lua_lru_set},
	{"get", lua_lru_get},
	{"delete", lua_lru_delete},
	{"flush", lua_lru_flush},
	{"size", lua_lru_size},
	{"capacity", lua_lru_capacity},
	{"__gc", lua_lru_gc},
	{"__tostring", rspamd_lua_class_tostring},
	{nullptr, nullptr},
};

}// namespace

void luaopen_lru(lua_State *L)
{
	rspamd_lua_new_class(L, rspamd_lru_classname, lrulib_m);
	lua_pop(L, 1);

	rspamd_lua_add_preload(L, "rspamd_lru", [](lua_State *LL) -> int {
		lua_newtable(LL);
		luaL_register(LL, nullptr, lrulib_f);

		return 1;
	});
}
