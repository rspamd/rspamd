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
]]--

--[[[
-- @module lua_bayes_keys
-- The keys of per-user Bayes statistics in Redis, as the statistics backend
-- makes them of the `prefix` pattern of a classifier
-- (rspamd_redis_expand_object): how to build the key of a user and how to
-- take the user out of a key. Pure functions for the tools that walk the
-- statistics; nothing here talks to Redis.
--
-- The layout: a hash at `<key>` holds the learn counts (`learns_spam`,
-- `learns_ham`, `learns_<class>`) and `version`; every token is a hash at
-- `<key>_<token id>` whose fields are the class labels (and `tokens` when
-- the text of tokens is stored); `<key>_z` is a sorted set of the token keys
-- (stored tokens only); the set `<symbol>_keys` lists the keys of a statfile.
--]]

local rspamd_util = require "rspamd_util"

local exports = {}

-- The same bounds as the core has for an account and a principal recipient
local max_user_len = 512

local function escape_lua_pattern(s)
  return (s:gsub('[%^%$%(%)%%%.%[%]%*%+%-%?]', '%%%0'))
end

-- Walks a key pattern the way the backend does. `on_code(code)` returns the
-- text of a code, or nil for a character that is no code (it then stands for
-- itself); `on_text(text)` gets the literal pieces.
local function walk(pattern, on_code, on_text)
  local i, n = 1, #pattern

  while i <= n do
    local c = pattern:sub(i, i)

    if c ~= '%' then
      on_text(c)
      i = i + 1
    elseif i == n then
      -- A percent sign that ends the pattern gives nothing
      i = i + 1
    else
      local code = pattern:sub(i + 1, i + 1)
      i = i + 2

      if on_code(code) then
        -- A `d` after a code is a modifier that is accepted and ignored
        if pattern:sub(i, i) == 'd' then
          i = i + 1
        end
      else
        on_text(code)
      end
    end
  end
end

--[[[
-- @function lua_bayes_keys.expand(pattern, values)
-- Expands a key pattern. `values` has the text of the codes by their letter:
-- `r` (the user), `u`, `l` (the label of the statfile), `t`, `a`; `s` is
-- always `RS`. A code with no value expands to nothing.
-- @param {string} pattern the `prefix` of a classifier
-- @param {table} values the values of the codes
-- @return {string} the key
--]]
exports.expand = function(pattern, values)
  local out = {}

  walk(pattern, function(code)
    if code == 's' then
      out[#out + 1] = 'RS'
    elseif code == 'r' or code == 'u' or code == 'l' or code == 't' or code == 'a' then
      out[#out + 1] = values[code] or ''
    else
      return false
    end

    return true
  end, function(text)
    out[#out + 1] = text
  end)

  return table.concat(out)
end

--[[[
-- @function lua_bayes_keys.user_matcher(pattern, label)
-- Makes a Lua pattern that takes the user (`%r`) out of a key of a statfile.
-- Only a pattern whose one variable part is a single `%r` can be read back:
-- with `%u`, `%t` or `%a` in it nothing tells where the user ends.
-- @param {string} pattern the `prefix` of a classifier
-- @param {string} label the label of the statfile (`%l`), may be nil
-- @return {string} a Lua pattern with one capture, or nil and the reason
-- @return {string} the literal text of the key before the user
--]]
exports.user_matcher = function(pattern, label)
  local out, head = {}, {}
  local users = 0
  local err

  walk(pattern, function(code)
    if code == 'r' then
      users = users + 1
      out[#out + 1] = '(.+)'
    elseif code == 's' then
      out[#out + 1] = 'RS'
      if users == 0 then
        head[#head + 1] = 'RS'
      end
    elseif code == 'l' then
      out[#out + 1] = escape_lua_pattern(label or '')
      if users == 0 then
        head[#head + 1] = label or ''
      end
    elseif code == 'u' or code == 't' or code == 'a' then
      err = err or string.format('%%%s is a part of the key next to the user', code)
    else
      return false
    end

    return true
  end, function(text)
    out[#out + 1] = escape_lua_pattern(text)
    if users == 0 then
      head[#head + 1] = text
    end
  end)

  if err then
    return nil, err
  end

  if users == 0 then
    return nil, 'the key has no %r: the statistics are not kept for each recipient'
  elseif users > 1 then
    return nil, 'the key has more than one %r'
  end

  return '^' .. table.concat(out) .. '$', table.concat(head)
end

--[[[
-- @function lua_bayes_keys.canonical_user(user[, opts])
-- The canonical form of a user of per-user statistics: what the principal
-- recipient of a task is for a recipient written like `user`. A mailbox gets
-- the canonical form of `rspamd_util.mailbox_identity`, a name with no domain
-- its canonical local part.
-- @param {string} user the user part of a key
-- @param {table|rspamd_config} opts options of the canonicaliser (the default
-- is `rspamd_config`, that is the options of the `identity` section)
-- @return {string} the canonical user, or nil when `user` has no canonical
-- form or cannot be a part of a key (such a user is left alone)
--]]
exports.canonical_user = function(user, opts)
  if type(user) ~= 'string' or user == '' then
    return nil
  end

  local canon, _, local_part, domain = rspamd_util.mailbox_identity(user, opts or rspamd_config)

  if not canon then
    return nil
  end

  if domain == '' then
    canon = local_part
  end

  if #canon == 0 or #canon > max_user_len or canon:find('%c') then
    return nil
  end

  return canon
end

--[[[
-- @function lua_bayes_keys.split_token_key(key)
-- Splits the key of a token into the key of its user and the token id.
-- @param {string} key a Redis key
-- @return {string} the key of the user, or nil if `key` is no token key
-- @return {string} the token id
--]]
exports.split_token_key = function(key)
  return key:match('^(.+)_(%d+)$')
end

--[[[
-- @function lua_bayes_keys.common_head(heads)
-- The longest text that all the strings of a list start with.
-- @param {table} heads list of strings
-- @return {string} their common head, an empty string if there is none
--]]
exports.common_head = function(heads)
  local common = heads[1] or ''

  for i = 2, #heads do
    local h = heads[i]
    local n = math.min(#common, #h)
    local same = 0

    for j = 1, n do
      if common:byte(j) ~= h:byte(j) then
        break
      end
      same = j
    end

    common = common:sub(1, same)
  end

  return common
end

return exports
