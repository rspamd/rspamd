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
-- @module lua_identity.backend_redis
-- The `redis` backend of the identity directory. An entry is the string
-- value of the key `<prefix><kind>:<key>` (the prefix is `rsid:` unless told
-- otherwise): `rsid:d:example.com`, `rsid:a:user@example.com`,
-- `rsid:u:login`, `rsid:c:<subject>`, `rsid:t:<tenant>`.
--
-- One lookup is one `MGET` of every key that the cache does not have. The
-- key `<prefix>rev` rides in each of them: whoever writes the directory
-- changes its value (`INCR` will do) after a change that must be seen at
-- once, and a worker that reads another value than the last time forgets
-- what it has cached.
--
-- Options of the backend: the usual Redis ones (`servers`, `password`, `db`
-- and so on; without them the `redis` section of the configuration is used),
-- `prefix`, and `timeout`, which may not be above `identity.timeout`.
--]]

local lua_redis = require "lua_redis"
local lua_util = require "lua_util"

local exports = {}

exports.sync = false

-- Without a timeout of its own a request gets this part of
-- `identity.timeout`, so that the directory tells about a slow server itself
-- before the core stops waiting
local default_timeout_part = 0.8

local function parse_timeout(value)
  if type(value) == 'number' then
    return value
  elseif type(value) == 'string' then
    return lua_util.parse_time_interval(value)
  end

  return nil
end

exports.configure = function(opts, ctx)
  local prefix = opts.prefix
  if prefix == nil then
    prefix = ctx.prefix
  end

  if type(prefix) ~= 'string' then
    return nil, '`prefix` must be a string'
  end

  local timeout

  if opts.timeout ~= nil then
    timeout = parse_timeout(opts.timeout)

    if not timeout or timeout <= 0 then
      return nil, '`timeout` must be a positive time'
    elseif timeout > ctx.timeout then
      return nil, string.format('`timeout` (%s) is above identity.timeout (%s): ' ..
          'a scan would wait for this backend longer than for its identity',
          timeout, ctx.timeout)
    end
  end

  local redis_params = lua_redis.parse_redis_server('identity', opts)

  if not redis_params then
    return nil, 'no Redis servers are defined, neither here nor in the `redis` section'
  end

  if not timeout then
    timeout = math.min(redis_params.timeout or 1.0, ctx.timeout * default_timeout_part)
  end

  lua_redis.register_prefix(prefix .. '<kind>:<key>', 'identity',
      'Identity directory entry', { type = 'string' })
  lua_redis.register_prefix(prefix .. 'rev', 'identity',
      'Identity directory revision', { type = 'string' })

  local function connection()
    if not redis_params.expand_keys then
      return redis_params
    end

    -- A directory key is data, not a template: `$` in a mailbox must stay
    local copy = {}
    for k, v in pairs(redis_params) do
      copy[k] = v
    end
    copy.expand_keys = false

    return copy
  end

  local instance = {
    sync = false,
    timeout = timeout,
    prefix = prefix,
  }

  instance.lookup = function(task, klist, cb)
    local args = { prefix .. 'rev' }

    for i, key in ipairs(klist) do
      args[i + 1] = prefix .. key
    end

    local nargs = #args

    local function redis_cb(err, data)
      if err then
        cb(tostring(err))
        return
      end

      if type(data) ~= 'table' or #data ~= nargs then
        cb('unexpected reply to MGET')
        return
      end

      local found = {}

      for i, key in ipairs(klist) do
        local v = data[i + 1]

        if not lua_redis.is_null(v) then
          found[key] = v
        end
      end

      local rev = data[1]

      -- No revision key is a revision as well
      cb(nil, found, type(rev) == 'string' and rev or '')
    end

    local ret = lua_redis.redis_make_request(task, connection(), nil, false,
        redis_cb, 'MGET', args, { timeout = timeout })

    if not ret then
      cb('cannot make a request')
    end
  end

  return instance
end

return exports
