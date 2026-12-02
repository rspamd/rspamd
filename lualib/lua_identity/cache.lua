--[[
Copyright (c) 2026, Vsevolod Stakhov <vsevolod@rspamd.com>

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
]] --

--[[[
-- @module lua_identity.cache
-- The cache of the identity directory: one per worker, bounded, with one
-- time to live for the entries that were found and another, shorter one for
-- the keys that were not. It is the LRU hash of the core (`rspamd_lru`) with
-- these two rules on top; which keys may be remembered as absent is decided
-- by the caller.
--
-- The cache has no clock: every call gets the time.
--]]

local rspamd_lru = require "rspamd_lru"

local exports = {}

local cache_mt = {}
cache_mt.__index = cache_mt

--[[[
-- @function lua_identity.cache.new(opts)
-- Creates a cache
-- @param {table} opts `size` (elements), `ttl` and `negative_ttl` (seconds; with 0 that class of answers is not kept at all)
-- @return {table} cache
--]]
exports.new = function(opts)
  return setmetatable({
    lru = rspamd_lru.create(opts.size),
    ttl = opts.ttl,
    negative_ttl = opts.negative_ttl,
    hits = 0,
    negative_hits = 0,
    misses = 0,
    flushes = 0,
  }, cache_mt)
end

--[[[
-- @method cache:get(key, now[, peek])
-- @param {string} key
-- @param {number} now
-- @param {boolean} peek do not count the answer
-- @return {table|boolean} the entry, `false` for a key that is known to be absent, nil for a key that is not known
--]]
function cache_mt:get(key, now, peek)
  local v = self.lru:get(key, now)

  if not peek then
    if v == nil then
      self.misses = self.misses + 1
    elseif v then
      self.hits = self.hits + 1
    else
      self.negative_hits = self.negative_hits + 1
    end
  end

  return v
end

--[[[
-- @method cache:set(key, entry, now)
-- Remembers an entry that a backend has
--]]
function cache_mt:set(key, entry, now)
  if self.ttl > 0 then
    self.lru:set(key, entry, self.ttl, now)
  else
    -- What is not to be kept must not be found either
    self.lru:delete(key)
  end
end

--[[[
-- @method cache:set_negative(key, now)
-- Remembers that no backend has the key
--]]
function cache_mt:set_negative(key, now)
  if self.negative_ttl > 0 then
    self.lru:set(key, false, self.negative_ttl, now)
  else
    self.lru:delete(key)
  end
end

--[[[
-- @method cache:flush()
-- Forgets everything
-- @return {number} how many elements there were
--]]
function cache_mt:flush()
  self.flushes = self.flushes + 1

  return self.lru:flush()
end

function cache_mt:size()
  return self.lru:size()
end

return exports
