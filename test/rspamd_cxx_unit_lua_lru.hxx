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

#ifndef RSPAMD_RSPAMD_CXX_UNIT_LUA_LRU_HXX
#define RSPAMD_RSPAMD_CXX_UNIT_LUA_LRU_HXX

#define DOCTEST_CONFIG_IMPLEMENTATION_IN_DLL
#include "doctest/doctest.h"

#include "lua/lua_common.h"

#include <string>

namespace rspamd_lua_lru_test {

/* A Lua state of its own; a chunk returns a string, "ok" when all is well */
class lru_fixture {
public:
	lru_fixture()
	{
		L = rspamd_lua_init(false);
		REQUIRE(L != nullptr);
	}

	lru_fixture(const lru_fixture &) = delete;
	lru_fixture &operator=(const lru_fixture &) = delete;

	~lru_fixture()
	{
		lua_close(L);
	}

	auto run(const std::string &code) -> std::string
	{
		const auto top = lua_gettop(L);
		const auto chunk = "local rspamd_lru = require 'rspamd_lru'\n" + code;

		if (luaL_loadstring(L, chunk.c_str()) != 0 || lua_pcall(L, 0, 1, 0) != 0) {
			std::string err = lua_tostring(L, -1);
			lua_settop(L, top);

			return "lua error: " + err;
		}

		std::string res = lua_isstring(L, -1) ? lua_tostring(L, -1) : "(not a string)";
		lua_settop(L, top);

		return res;
	}

	lua_State *L = nullptr;
};

}// namespace rspamd_lua_lru_test

TEST_SUITE("lua_lru")
{
	using rspamd_lua_lru_test::lru_fixture;

	TEST_CASE_FIXTURE(lru_fixture, "values of any type come back as they were stored")
	{
		CHECK(run(R"(
			local c = rspamd_lru.create(16)
			local t = { tenant = 'acme' }
			c:set('table', t, 30, 100)
			c:set('string', 'value', 30, 100)
			c:set('false', false, 30, 100)
			c:set('number', 42, 30, 100)
			c:set('bin\0ary', 'zero', 30, 100)
			if c:get('table', 100) ~= t then return 'not the same table' end
			if c:get('string', 100) ~= 'value' then return 'string' end
			if c:get('false', 100) ~= false then return 'false is lost' end
			if c:get('number', 100) ~= 42 then return 'number' end
			if c:get('bin\0ary', 100) ~= 'zero' then return 'binary key' end
			if c:get('bin', 100) ~= nil then return 'a key is cut at its zero byte' end
			if c:get('missing', 100) ~= nil then return 'missing' end
			if c:size() ~= 5 then return 'size ' .. c:size() end
			return 'ok'
		)") == "ok");
	}

	TEST_CASE_FIXTURE(lru_fixture, "time to live is exact on the clock of the caller")
	{
		CHECK(run(R"(
			local c = rspamd_lru.create(16)
			c:set('short', 'v', 0.5, 100.25)
			c:set('long', 'v', 30, 100.25)
			c:set('forever', 'v', 0, 100.25)
			c:set('nottl', 'v', nil, 100.25)
			if c:get('short', 100.74) ~= 'v' then return 'gone too early' end
			if c:get('short', 100.75) ~= nil then return 'alive at its last moment' end
			if c:size() ~= 3 then return 'an expired element is not removed' end
			if c:get('long', 130.24) ~= 'v' then return 'long gone too early' end
			if c:get('long', 130.25) ~= nil then return 'long is alive' end
			if c:get('forever', 1e9) ~= 'v' or c:get('nottl', 1e9) ~= 'v' then
				return 'an element with no ttl has expired'
			end
			return 'ok'
		)") == "ok");
	}

	TEST_CASE_FIXTURE(lru_fixture, "a new value replaces the old one and its time")
	{
		CHECK(run(R"(
			local c = rspamd_lru.create(16)
			c:set('k', 'old', 10, 100)
			c:set('k', 'new', 10, 105)
			if c:size() ~= 1 then return 'two elements for one key' end
			if c:get('k', 112) ~= 'new' then return 'the old time is kept' end
			if c:get('k', 115) ~= nil then return 'not expired' end
			c:set('k', 'again', 10, 200)
			if not c:delete('k') then return 'delete of a present key' end
			if c:delete('k') then return 'delete of a missing key' end
			if c:get('k', 200) ~= nil then return 'deleted key is found' end
			return 'ok'
		)") == "ok");
	}

	TEST_CASE_FIXTURE(lru_fixture, "the cache is bounded")
	{
		CHECK(run(R"(
			local c = rspamd_lru.create(64)
			if c:capacity() ~= 64 then return 'capacity ' .. c:capacity() end
			for i = 1, 300 do
				c:set('key' .. i, i, 30, 100)
				if c:size() > 64 then return 'size is ' .. c:size() .. ' after ' .. i end
			end
			if c:get('key300', 100) ~= 300 then return 'the last element is not there' end
			return 'ok'
		)") == "ok");
	}

	TEST_CASE_FIXTURE(lru_fixture, "a tiny cache gets the least size of the hash")
	{
		CHECK(run(R"(
			local c = rspamd_lru.create(4)
			if c:capacity() ~= 32 then return 'capacity ' .. c:capacity() end
			for i = 1, 200 do
				c:set('key' .. i, i, 30, 100)
				if c:size() > 32 then return 'size is ' .. c:size() .. ' after ' .. i end
			end
			return 'ok'
		)") == "ok");
	}

	TEST_CASE_FIXTURE(lru_fixture, "flush empties the cache and it works on")
	{
		CHECK(run(R"(
			local c = rspamd_lru.create(16)
			if c:flush() ~= 0 then return 'flush of an empty cache' end
			for i = 1, 5 do c:set('key' .. i, i, 30, 100) end
			if c:flush() ~= 5 then return 'flush count' end
			if c:size() ~= 0 or c:get('key1', 100) ~= nil then return 'not empty' end
			c:set('key1', 'again', 30, 100)
			if c:get('key1', 100) ~= 'again' then return 'dead after a flush' end
			return 'ok'
		)") == "ok");
	}

	TEST_CASE_FIXTURE(lru_fixture, "stored values are released")
	{
		/* Every value is watched through a weak table: none may be held on */
		CHECK(run(R"(
			local watched = setmetatable({}, { __mode = 'k' })
			local function value(i)
				local t = { i }
				watched[t] = true
				return t
			end
			local function alive()
				collectgarbage()
				collectgarbage()
				local n = 0
				for _ in pairs(watched) do n = n + 1 end
				return n
			end

			local c = rspamd_lru.create(8)
			for i = 1, 64 do c:set('key' .. i, value(i), 30, 100) end   -- evicted
			if alive() ~= c:size() then return 'evicted values are held: ' .. alive() end
			for i = 1, 8 do c:set('same', value(i), 30, 100) end        -- replaced
			if alive() ~= c:size() then return 'replaced values are held: ' .. alive() end
			c:flush()
			if alive() ~= 0 then return 'flushed values are held: ' .. alive() end
			c:set('gone', value(1), 1, 100)
			c:get('gone', 200)                                          -- expired
			c:set('deleted', value(2), 30, 100)
			c:delete('deleted')
			if alive() ~= 0 then return 'removed values are held: ' .. alive() end
			for i = 1, 8 do c:set('left' .. i, value(i), 30, 100) end
			if alive() ~= 8 then return 'live values are lost: ' .. alive() end
			c = nil                                                     -- collected
			if alive() ~= 0 then return 'values of a dead cache are held: ' .. alive() end
			return 'ok'
		)") == "ok");
	}

	TEST_CASE_FIXTURE(lru_fixture, "bad arguments are Lua errors")
	{
		CHECK(run("rspamd_lru.create(0) return 'ok'").find("invalid cache size") != std::string::npos);
		CHECK(run("rspamd_lru.create(1.5) return 'ok'").find("invalid cache size") != std::string::npos);
		CHECK(run("rspamd_lru.create(2^30) return 'ok'").find("invalid cache size") != std::string::npos);
		CHECK(run("rspamd_lru.create(4):set('k', nil, 1) return 'ok'").find("a value is expected") !=
			  std::string::npos);
		CHECK(run("rspamd_lru.create(4):set('k', 1, -1) return 'ok'").find("invalid ttl") != std::string::npos);
		CHECK(run("rspamd_lru.create(4):set({}, 1) return 'ok'").find("string expected") != std::string::npos);
	}
}

#endif
