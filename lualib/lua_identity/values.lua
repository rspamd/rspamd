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
-- @module lua_identity.values
-- Values of the identity directory. A value, as a backend stores it, is
--
-- * a bare string: the tenant id, or
-- * an object (JSON when it is text):
--   `{"tenant": "id", "account": "mailbox", "flags": ["..."], "apply": {...}}`,
--   every field optional, at least one present.
--
-- Flags: `disabled`, `ambiguous`, `no_addrs` (a domain: no address under it
-- has an entry of its own), `subdomains` (a domain: the entry covers its
-- subdomains), `exclusive` (a network: nobody else sends from it).
--
-- `apply` is a settings layer that comes with the entry. A value can never
-- name a static settings id: `settings_id`, `profile` and `id` are refused,
-- in the value and in its `apply`.
--
-- A parsed value is an *entry*: `{tenant, account, flags, apply}` where
-- `flags` is always a table of `name = true`. Entries are shared between
-- scans by the cache: never change one.
--
-- A value that fails any check is not ignored: its key gets an entry with
-- the `ambiguous` flag and the reason in `invalid`, so that a broken record
-- can never look like a free name.
--]]

local ucl = require "ucl"
local keys = require "lua_identity.keys"

local exports = {}

local known_flags = {
  disabled = true,
  ambiguous = true,
  no_addrs = true,
  subdomains = true,
  exclusive = true,
}

exports.known_flags = known_flags

-- A text value is one small record; an `apply` is the largest part of it
local max_text_len = 65536
local max_account_len = 512

-- Fields that would bind a static settings id
local id_fields = {
  settings_id = true,
  profile = true,
  id = true,
}

local known_fields = {
  tenant = true,
  account = true,
  flags = true,
  apply = true,
}

local function is_array(t)
  local n = 0

  for _ in pairs(t) do
    n = n + 1
  end

  return n == #t
end

local function check_object(kind, key_value, obj)
  for field in pairs(obj) do
    if type(field) ~= 'string' then
      return nil, 'not an object'
    elseif id_fields[field] then
      return nil, string.format('names a settings id (%s)', field)
    elseif not known_fields[field] then
      return nil, string.format('unknown field (%s)', field)
    end
  end

  local entry = { flags = {} }

  if obj.tenant ~= nil then
    local ok, why = keys.valid_tenant(obj.tenant)

    if not ok then
      return nil, why
    end

    entry.tenant = obj.tenant
  end

  if kind == 't' then
    -- The key is the id
    if entry.tenant and entry.tenant ~= key_value then
      return nil, 'tenant differs from the key'
    end

    entry.tenant = key_value
  end

  if obj.account ~= nil then
    local account = obj.account

    if type(account) ~= 'string' or #account == 0 or #account > max_account_len
        or not keys.usable(account) then
      return nil, 'bad account'
    end

    entry.account = account
  end

  if obj.flags ~= nil then
    if type(obj.flags) ~= 'table' or not is_array(obj.flags) then
      return nil, 'flags is not a list'
    end

    for _, flag in ipairs(obj.flags) do
      if type(flag) ~= 'string' or not known_flags[flag] then
        return nil, string.format('unknown flag (%s)', tostring(flag))
      end

      entry.flags[flag] = true
    end
  end

  if obj.apply ~= nil then
    local apply = obj.apply

    if type(apply) ~= 'table' or (next(apply) ~= nil and is_array(apply)) then
      return nil, 'apply is not an object'
    end

    for field in pairs(apply) do
      if id_fields[field] then
        return nil, string.format('apply names a settings id (%s)', field)
      end
    end

    entry.apply = apply
  end

  if not entry.tenant and not entry.account and not entry.apply and not next(entry.flags) then
    return nil, 'empty object'
  end

  return entry
end

--[[[
-- @function lua_identity.values.parse(kind, key_value, raw)
-- Checks a value of a backend and makes an entry of it
-- @param {string} kind kind of the key (`d`, `a`, `u`, `c`, `t`) or `ip`
-- @param {string} key_value the key without its kind
-- @param {string|table} raw the value: text, or an object that is parsed already
-- @return {table} the entry; nil and a reason for a value that is not valid
--]]
local function parse(kind, key_value, raw)
  if type(raw) == 'table' then
    if next(raw) ~= nil and is_array(raw) then
      return nil, 'not an object'
    end

    return check_object(kind, key_value, raw)
  elseif type(raw) ~= 'string' then
    return nil, 'neither a string nor an object'
  end

  if #raw > max_text_len then
    return nil, 'too long'
  end

  -- Spaces by name: a character class would follow the locale
  local text = raw:match('^[ \t\r\n]*(.-)[ \t\r\n]*$')

  if #text == 0 then
    return nil, 'empty'
  end

  if text:sub(1, 1) == '{' then
    -- No macros, no includes, bounded nesting: the data is not ours
    local parser = ucl.untrusted_parser()
    local ok, err = parser:parse_string(text)

    if not ok then
      return nil, 'bad JSON: ' .. tostring(err)
    end

    local obj = parser:get_object()

    if type(obj) ~= 'table' then
      return nil, 'not an object'
    end

    return check_object(kind, key_value, obj)
  end

  local ok, why = keys.valid_tenant(text)

  if not ok then
    return nil, why
  end

  if kind == 't' and text ~= key_value then
    return nil, 'tenant differs from the key'
  end

  return { tenant = text, flags = {} }
end

exports.parse = parse

--[[[
-- @function lua_identity.values.invalid(reason)
-- The entry of a key whose value cannot be used: nothing but `ambiguous`
-- @param {string} reason
-- @return {table} entry
--]]
exports.invalid = function(reason)
  return { flags = { ambiguous = true }, invalid = reason }
end

local function deep_equal(a, b)
  if a == b then
    return true
  elseif type(a) ~= 'table' or type(b) ~= 'table' then
    return false
  end

  for k, v in pairs(a) do
    if not deep_equal(v, b[k]) then
      return false
    end
  end

  for k in pairs(b) do
    if a[k] == nil then
      return false
    end
  end

  return true
end

--[[[
-- @function lua_identity.values.equal(a, b)
-- Tells if two entries say the same: tenant, account, flags and `apply`
-- @param {table} a entry
-- @param {table} b entry
-- @return {boolean} true if they do
--]]
exports.equal = function(a, b)
  return a.tenant == b.tenant and a.account == b.account and a.invalid == b.invalid
      and deep_equal(a.flags, b.flags) and deep_equal(a.apply, b.apply)
end

return exports
