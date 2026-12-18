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
-- @module lua_identity.keys
-- Keys of the identity directory. A key is a string `<kind>:<value>`:
--
-- | kind | value | canonical form |
-- |---|---|---|
-- | `d` | domain | lowercase A-labels; the domain as it came, then its operator-local equivalent |
-- | `a` | mailbox | two candidates: the lowercased address as it came, then its canonical form |
-- | `u` | login | lowercased, or as it came when the connector has `auth_canon = "exact"` |
-- | `c` | certificate subject | as it came |
-- | `t` | tenant id | a valid id |
--
-- Networks are not keys: they live in a radix that is asked with an address.
--
-- Every function returns nil and a reason for an input that can be no key.
-- Nothing here does any I/O. Equivalent domains are those of the `identity`
-- section of the configuration and no other: a remote list must never move a
-- mailbox from one owner to another.
--]]

local rspamd_util = require "rspamd_util"

local exports = {}

-- Bytes of the value of a key at most
local max_value_len = 512
-- What the DNS allows a name to be
local max_domain_len = 253
-- Parent domains that are worth asking about
local max_parents = 8

local kind_names = {
  d = 'domain',
  a = 'address',
  u = 'login',
  c = 'certificate',
  t = 'tenant',
}

exports.kind_names = kind_names
exports.max_value_len = max_value_len

-- Only ASCII letters, whatever the locale is: other bytes can be parts of
-- UTF-8 characters
local function ascii_lower(s)
  if not s:find('[A-Z]') then
    return s
  end

  return (s:gsub('[A-Z]', string.lower))
end

exports.ascii_lower = ascii_lower

-- What a string has of the bytes that matter: control characters (a space
-- is one of them if `space_too`) and bytes above ASCII. Counted by hand: the
-- character classes of patterns follow the locale, and `%z` is not the same
-- thing in every Lua.
local function scan_bytes(s, space_too)
  local ctl, high = false, false
  local low = space_too and 33 or 32

  for i = 1, #s do
    local b = s:byte(i)

    if b < low or b == 127 then
      ctl = true
    elseif b > 127 then
      high = true
    end
  end

  return ctl, high
end

local function usable(s)
  if type(s) ~= 'string' then
    return nil, 'not a string'
  elseif #s == 0 then
    return nil, 'empty'
  elseif #s > max_value_len then
    return nil, 'too long'
  elseif scan_bytes(s) then
    return nil, 'has control characters'
  end

  return true
end

exports.usable = usable

--[[[
-- @function lua_identity.keys.split(key)
-- Splits a key into its kind and its value
-- @param {string} key
-- @return {string,string} kind and value; nil and a reason for what is no key
--]]
local function split(key)
  if type(key) ~= 'string' then
    return nil, 'not a string'
  end

  local kind = key:sub(1, 1)

  if key:sub(2, 2) ~= ':' or not kind_names[kind] then
    return nil, 'unknown kind'
  end

  local value = key:sub(3)
  local ok, why = usable(value)

  if not ok then
    return nil, why
  end

  return kind, value
end

exports.split = split

--[[[
-- @function lua_identity.keys.valid_tenant(id)
-- Checks a tenant id: `^[a-z0-9][a-z0-9_-]{0,63}$`, and `default` is reserved
-- @param {string} id
-- @return {boolean} true; nil and a reason otherwise
--]]
local function valid_tenant(id)
  if type(id) ~= 'string' then
    return nil, 'not a string'
  elseif #id == 0 or #id > 64 or not id:find('^[a-z0-9][a-z0-9_%-]*$') then
    return nil, 'bad tenant id'
  elseif id == 'default' then
    return nil, 'reserved tenant id'
  end

  return true
end

exports.valid_tenant = valid_tenant

local function get_resolver(task)
  if task then
    return task:get_resolver()
  elseif rspamd_config then
    return rspamd_config:get_resolver()
  end

  return nil
end

--[[[
-- @function lua_identity.keys.to_alabel(domain[, task])
-- Gives a domain the form that directory keys have: lowercase, U-labels
-- converted to A-labels (UTS #46, by the converter of the DNS resolver)
-- @param {string} domain as it was received
-- @param {rspamd_task} task whose resolver converts; that of the configuration when omitted
-- @return {string} the domain; nil and a reason for what can be no domain
--]]
local function to_alabel(domain, task)
  if type(domain) ~= 'string' then
    return nil, 'not a string'
  elseif #domain == 0 then
    return nil, 'empty'
  elseif #domain > max_value_len then
    return nil, 'too long'
  end

  local ctl, high = scan_bytes(domain, true)

  if ctl then
    return nil, 'has spaces or control characters'
  end

  if high then
    local resolver = get_resolver(task)

    if not resolver then
      return nil, 'no IDN converter'
    end

    domain = resolver:idna_convert_utf8(domain)

    if not domain or #domain == 0 then
      return nil, 'bad IDN'
    end

    -- The converter leaves a label that it cannot convert as it is
    ctl, high = scan_bytes(domain, true)

    if ctl or high then
      return nil, 'bad IDN'
    end
  end

  if #domain > max_domain_len then
    return nil, 'too long'
  end

  return ascii_lower(domain)
end

exports.to_alabel = to_alabel

--[[[
-- @function lua_identity.keys.domain(domain[, task][, canon])
-- Keys of a domain, in the order they are to be tried: the domain as it came,
-- then the domain that the operator has declared equivalent, if there is one
-- @param {string} domain
-- @param {rspamd_task} task
-- @param {table} canon options of the canonicaliser in place of those of the `identity` section (see `rspamd_util.mailbox_identity`)
-- @return {table} list of one or two `d:` keys; nil and a reason otherwise
-- @return {string} the domain in the form that the first key has
--]]
local function domain_keys(domain, task, canon)
  local wire, why = to_alabel(domain, task)

  if not wire then
    return nil, why
  end

  local keys = { 'd:' .. wire }
  local folded = rspamd_util.mailbox_canonical_domain(wire, canon or rspamd_config)

  if folded and folded ~= wire and #folded > 0 then
    keys[2] = 'd:' .. folded
  end

  return keys, wire
end

exports.domain = domain_keys

--[[[
-- @function lua_identity.keys.parent_domains(domain)
-- Keys of the parents of a domain, the nearest one first. An entry found
-- under one of them counts only if it has the flag `subdomains`. Top level
-- domains are no parents, and of a very deep name only the eight shortest
-- parents are given.
-- @param {string} domain in the form of a key (see `to_alabel`)
-- @return {table} list of `d:` keys, may be empty
--]]
local function parent_domains(domain)
  local keys = {}
  local pos = 1

  while true do
    local dot = domain:find('.', pos, true)

    if not dot then
      break
    end

    local parent = domain:sub(dot + 1)

    -- At least two labels, and a trailing dot makes none
    if not parent:find('.', 1, true) or parent:find('^[^.]+%.$') then
      break
    end

    keys[#keys + 1] = 'd:' .. parent
    pos = dot + 1
  end

  while #keys > max_parents do
    table.remove(keys, 1)
  end

  return keys
end

exports.parent_domains = parent_domains

--[[[
-- @function lua_identity.keys.address(addr[, task][, canon])
-- Keys of a mailbox, in the order they are to be tried: the address as it
-- came (lowercased, its domain in A-labels), then its canonical form (no tag,
-- service rules, the operator-local equivalent domain) when that differs
-- @param {string|table} addr `local@domain` (cut at the last `@`), or a table with `user` and `domain` as tasks give addresses
-- @param {rspamd_task} task
-- @param {table} canon options of the canonicaliser in place of those of the `identity` section
-- @return {table} list of one or two `a:` keys; nil and a reason otherwise
-- @return {string} the domain of the address in the form of a key
--]]
local function address_keys(addr, task, canon)
  local user, domain

  if type(addr) == 'table' then
    user, domain = addr.user, addr.domain
  elseif type(addr) == 'string' then
    local at

    -- The last `@`: a local part may have one
    for i = #addr, 1, -1 do
      if addr:byte(i) == 0x40 then
        at = i
        break
      end
    end

    if at then
      user, domain = addr:sub(1, at - 1), addr:sub(at + 1)
    end
  else
    return nil, 'not an address'
  end

  if type(user) ~= 'string' or #user == 0 then
    return nil, 'no local part'
  elseif type(domain) ~= 'string' or #domain == 0 then
    return nil, 'no domain'
  end

  local why
  domain, why = to_alabel(domain, task)

  if not domain then
    return nil, 'domain: ' .. why
  end

  local wire = ascii_lower(user) .. '@' .. domain
  local ok
  ok, why = usable(wire)

  if not ok then
    return nil, why
  end

  local keys = { 'a:' .. wire }
  local canonical = rspamd_util.mailbox_identity({ user = user, domain = domain },
      canon or rspamd_config)

  if canonical and canonical ~= wire and usable(canonical) then
    keys[2] = 'a:' .. canonical
  end

  return keys, domain
end

exports.address = address_keys

--[[[
-- @function lua_identity.keys.address_domain(key)
-- The domain of an `a:` key
-- @param {string} key
-- @return {string} the domain, nil if the key has none
--]]
exports.address_domain = function(key)
  return key:match('^a:.*@([^@]+)$')
end

--[[[
-- @function lua_identity.keys.login(login[, auth_canon])
-- Key of an authenticated user
-- @param {string} login
-- @param {string} auth_canon `lower` (default) or `exact`, the option of the connector
-- @return {string} the `u:` key; nil and a reason otherwise
--]]
exports.login = function(login, auth_canon)
  local ok, why = usable(login)

  if not ok then
    return nil, why
  end

  if auth_canon == 'exact' then
    return 'u:' .. login
  elseif auth_canon == nil or auth_canon == 'lower' then
    return 'u:' .. ascii_lower(login)
  end

  return nil, 'unknown auth_canon'
end

--[[[
-- @function lua_identity.keys.cert(subject)
-- Key of the subject of a client certificate: nothing is changed in it
-- @param {string} subject
-- @return {string} the `c:` key; nil and a reason otherwise
--]]
exports.cert = function(subject)
  local ok, why = usable(subject)

  if not ok then
    return nil, why
  end

  return 'c:' .. subject
end

--[[[
-- @function lua_identity.keys.tenant(id)
-- Key of a tenant
-- @param {string} id
-- @return {string} the `t:` key; nil and a reason for an id that is not valid
--]]
exports.tenant = function(id)
  local ok, why = valid_tenant(id)

  if not ok then
    return nil, why
  end

  return 't:' .. id
end

return exports
