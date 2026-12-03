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
-- @module plugins/settings
-- The parts of the settings plugin that work on plain values: what a rule
-- compares with the identity of a scan and how. The plugin
-- (`src/plugins/lua/settings.lua`) does the rest.
--]]

local rspamd_regexp = require "rspamd_regexp"

local exports = {}

-- What `task:get_identity().status` can be
local identity_statuses = {
  implicit = true,
  resolved = true,
  unresolved = true,
  cross = true,
  ambiguous = true,
  error = true,
}

local lanes = {
  inbound = true,
  outbound = true,
  unknown = true,
}

local function as_list(v)
  if type(v) ~= 'table' then
    return { v }
  end

  return v
end

local function sorted_names(set)
  local names = {}

  for name in pairs(set) do
    names[#names + 1] = name
  end

  table.sort(names)

  return table.concat(names, ', ')
end

--[[[
-- @function settings.identity_value(value)
-- Makes of a value of the scan identity (the tenant, the lane or the
-- account) what the address conditions of a rule compare with: a list of one
-- element that has `addr`, `user` and, for a value that is a mailbox,
-- `domain`. So a condition of a rule has one grammar for `rcpt`, `user` and
-- the identity: a word is the whole value when it is no mailbox and the
-- local part when it is one, `@domain` is the domain of a mailbox,
-- `local@domain` the mailbox, `/re/` a regexp over the whole value and
-- `map:name` a map of whole values.
-- @param {string} value
-- @return {table} the list, or nil for a value that is not set
--]]
exports.identity_value = function(value)
  if type(value) ~= 'string' or #value == 0 then
    return nil
  end

  local user, domain = value:match('^(.+)@([^@]+)$')

  if user then
    return { { addr = value, user = user, domain = domain } }
  end

  return { { addr = value, user = value } }
end

--[[[
-- @function settings.check_identity_condition(what, spec)
-- Checks a `tenant`, `lane` or `account` condition of a rule when the
-- configuration is loaded: a string or a list of strings, every regexp must
-- compile, and a word that can never be the value (a lane that does not
-- exist, a text that is no tenant id) is an error and not a rule that
-- silently never matches.
-- @param {string} what `tenant`, `lane` or `account`
-- @param {string|table} spec the condition as it is written
-- @return {boolean} true; nil and an error text otherwise
--]]
exports.check_identity_condition = function(what, spec)
  if type(spec) ~= 'string' and type(spec) ~= 'table' then
    return nil, string.format('a string or a list of strings is expected, got %s', type(spec))
  end

  local list = as_list(spec)

  if #list == 0 then
    return nil, 'the list is empty'
  end

  for _, value in ipairs(list) do
    if type(value) ~= 'string' or #value == 0 then
      return nil, string.format('a string is expected, got %s', type(value))
    end

    -- A map (`map:name`) holds whole values and is looked at when it is asked
    if value:sub(1, 4) ~= 'map:' then
      if value:sub(1, 1) == '/' then
        if not rspamd_regexp.create(value) then
          return nil, string.format('bad regexp %s', value)
        end
      elseif what == 'lane' then
        if not lanes[value] then
          return nil, string.format('`%s` is not a lane (%s)', value, sorted_names(lanes))
        end
      elseif what == 'tenant' then
        local ok, why = require("lua_identity.keys").valid_tenant(value)

        if not ok then
          return nil, string.format('`%s` cannot be a tenant (%s)', value, why)
        end
      end
    end
  end

  return true
end

--[[[
-- @function settings.parse_identity_statuses(spec)
-- Checks an `identity_status` condition of a rule: a status or a list of
-- them
-- @param {string|table} spec
-- @return {table} set of the statuses; nil and an error text otherwise
--]]
exports.parse_identity_statuses = function(spec)
  if type(spec) ~= 'string' and type(spec) ~= 'table' then
    return nil, string.format('a status or a list of them is expected, got %s', type(spec))
  end

  local set = {}

  for _, status in ipairs(as_list(spec)) do
    if type(status) ~= 'string' or not identity_statuses[status] then
      return nil, string.format('`%s` is not a status (%s)', tostring(status),
          sorted_names(identity_statuses))
    end

    set[status] = true
  end

  if not next(set) then
    return nil, 'the list is empty'
  end

  return set
end

return exports
