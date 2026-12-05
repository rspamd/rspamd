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
-- compares with the identity of a scan and with its addresses, which
-- settings layers come with an identity (from the entries of the identity
-- directory and from templated Redis keys) and which of them are admitted.
-- The plugin (`src/plugins/lua/settings.lua`) does the rest.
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
-- @function settings.fold_identity_condition(what, spec)
-- Gives a `tenant`, `lane` or `account` condition the form that the values
-- of a scan are compared in. The words of a condition are compared with the
-- lowercased value of the scan, so a mailbox or a login that is written
-- with capital letters would never match: the words of an `account`
-- condition are lowercased. Regexps and maps are left as they are, and so
-- are tenants and lanes, which have no other spelling.
-- @param {string} what `tenant`, `lane` or `account`
-- @param {string|table} spec a condition that `check_identity_condition` has accepted
-- @return {string|table} the condition to compare with
--]]
exports.fold_identity_condition = function(what, spec)
  if what ~= 'account' then
    return spec
  end

  local function fold(value)
    if type(value) ~= 'string' or value:sub(1, 4) == 'map:' or value:sub(1, 1) == '/' then
      return value
    end

    return value:lower()
  end

  if type(spec) ~= 'table' then
    return fold(spec)
  end

  local folded = {}

  for i, value in ipairs(spec) do
    folded[i] = fold(value)
  end

  return folded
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

--[[[
-- @function settings.parse_rcpt_match(value)
-- Checks the `rcpt_match` option of a rule: `any` (the default) when one
-- recipient that matches is enough, `all` when every recipient has to match
-- @param {string} value the option, nil for the default
-- @return {string} `any` or `all`; nil and an error text otherwise
--]]
exports.parse_rcpt_match = function(value)
  if value == nil then
    return 'any'
  end

  if value == 'any' or value == 'all' then
    return value
  end

  return nil, string.format('`any` or `all` is expected, got `%s`', tostring(value))
end

--[[[
-- @function settings.address_forms(addrs, canon)
-- Makes of the addresses of a scan, as they were received, what the address
-- conditions of a rule compare with: for every address the list of its
-- forms, the address itself and then its canonical form when that is
-- another one. A condition matches an address when it matches any of its
-- forms, so a rule for `user@example.com` is also the rule of
-- `User+folder@example.com`, and no address has to be rewritten for it.
-- @param {table} addrs list of addresses: tables with `addr`, `user` and `domain`
-- @param {function} canon takes an address, returns its canonical form, the local part and the domain of that form (nil for an address that has none)
-- @return {table} list of lists of forms, one per address; nil if there is no address
--]]
exports.address_forms = function(addrs, canon)
  if type(addrs) ~= 'table' or not addrs[1] then
    return nil
  end

  local groups = {}

  for i, addr in ipairs(addrs) do
    local forms = { addr }

    if type(addr.domain) == 'string' and #addr.domain > 0 then
      local canonical, user, domain = canon(addr)

      if canonical and canonical ~= addr.addr then
        forms[2] = { addr = canonical, user = user, domain = domain }
      end
    end

    groups[i] = forms
  end

  return groups
end

--[[[
-- @function settings.match_addresses(groups, expected, mode, match)
-- Tells if the addresses of a scan satisfy an address condition of a rule
-- @param {table} groups what `address_forms` returns
-- @param {table} expected list of the configured values of the condition
-- @param {string} mode `any`: one address that matches is enough; `all`: every address has to match (and there has to be one)
-- @param {function} match `match(value, forms)` is true if a configured value matches any of the forms
-- @return {boolean} true if the condition holds
--]]
exports.match_addresses = function(groups, expected, mode, match)
  local all = mode == 'all'

  if type(groups) ~= 'table' or not groups[1] then
    return false
  end

  for _, forms in ipairs(groups) do
    local hit = false

    for _, value in ipairs(expected) do
      if match(value, forms) then
        hit = true
        break
      end
    end

    if hit and not all then
      return true
    elseif all and not hit then
      return false
    end
  end

  return all
end

--[[[
-- @function settings.check_layer_tenant(apply, tenant)
-- The consistency rule of the settings that come from where identities do
-- (an entry of the identity directory, a templated Redis key): settings that
-- say whose they are (`tenant = "id"`) are taken only for a scan of that
-- tenant. Settings that say nothing are taken as they are.
--
-- Settings may come inside the old `default` wrapper, which is taken off
-- when a layer is collected (see `task:add_settings_layer`): what is inside
-- is what gets applied, so that is looked at as well, and neither place may
-- name another tenant.
-- @param {table} apply the settings of the layer
-- @param {string} tenant the tenant of the scan, nil if it has none
-- @return {boolean} true if the layer is admitted; false and the reason otherwise
--]]
exports.check_layer_tenant = function(apply, tenant)
  local function check(claimed)
    if claimed == nil then
      return true
    end

    if type(claimed) ~= 'string' then
      return false, string.format('its `tenant` is a %s, not a tenant id', type(claimed))
    end

    if claimed ~= tenant then
      return false, string.format('it is of the tenant `%s` and the scan is of %s', claimed,
          tenant and string.format('the tenant `%s`', tenant) or 'no tenant')
    end

    return true
  end

  local ok, why = check(apply.tenant)

  if ok and type(apply.default) == 'table' then
    ok, why = check(apply.default.tenant)
  end

  return ok, why
end

-- Where the settings of a directory entry go inside the `per_user` level, by
-- the kind of the entry. An entry of a domain is the layer of that domain
-- whether or not it is also the entry that has named the tenant: what a
-- directory says about one domain is not said about the other domains of
-- the tenant. The settings of the whole tenant come with what stands for
-- the tenant as such: its own entry, a login, a certificate or a network.
local directory_ranks = {
  t = 0,
  u = 0,
  c = 0,
  ip = 0,
  d = 10,
  a = 20,
}

exports.directory_ranks = directory_ranks

--[[[
-- @function settings.directory_layers(identity, entries)
-- Makes settings layers of what the entries of the identity directory that
-- have decided a scan carry in their `apply`. Only a scan that is resolved
-- to one tenant gets any. The layers are of the `per_user` level: rank 0 for
-- the settings of the tenant (the entries of a tenant, a login, a
-- certificate and a network), rank 10 for those of a domain and rank 20 for
-- those of a mailbox. A layer that names another tenant than the scan has
-- is dropped (see `check_layer_tenant`), and so is one whose entry does.
-- The `apply` tables are the ones of the entries, which are shared: they are
-- to be read only.
-- @param {table} identity `status` and `tenant` of the scan, as `task:get_identity()` has them
-- @param {table} entries `evidence.layers` of `lua_identity.decide`: `{ kind, key, tenant, apply }`
-- @return {table} list of layers for `lua_settings.collect_layer`
-- @return {table} list of what was dropped: `{ name, reason }`
--]]
exports.directory_layers = function(identity, entries)
  local layers, dropped = {}, {}

  if type(entries) ~= 'table' or identity.status ~= 'resolved' or not identity.tenant then
    return layers, dropped
  end

  for _, entry in ipairs(entries) do
    local name = 'identity:' .. tostring(entry.key)
    local rank = directory_ranks[entry.kind]
    local ok, why

    if not rank then
      ok, why = false, string.format('entries of the kind `%s` carry no settings', tostring(entry.kind))
    elseif type(entry.apply) ~= 'table' then
      ok, why = false, 'its settings are not an object'
    elseif entry.tenant ~= nil and entry.tenant ~= identity.tenant then
      ok, why = false, string.format('the entry is of the tenant `%s` and the scan is of the tenant `%s`',
          tostring(entry.tenant), identity.tenant)
    else
      ok, why = exports.check_layer_tenant(entry.apply, identity.tenant)
    end

    if ok then
      layers[#layers + 1] = {
        level = 'per_user',
        rank = rank,
        name = name,
        apply = entry.apply,
      }
    else
      dropped[#dropped + 1] = { name = name, reason = why }
    end
  end

  return layers, dropped
end

-- The levels that a layer may name, see lua_settings.collect_layer
local layer_levels = {
  config = true,
  profile = true,
  rule = true,
  per_user = true,
  http = true,
}

local redis_layer_fields = {
  level = true,
  rank = true,
  key = true,
}

local max_rank = 2147483647

-- The variables of a key that say whose the settings are. The lane is not
-- one of them: it is a fact of the transport, and every scan has it
local owner_variables = {
  tenant = true,
  account = true,
  account_domain = true,
}

--[[[
-- @function settings.parse_redis_layers(spec, key_variables)
-- Checks the `layers` option of the `settings_redis` section: a list of
-- `{ level = "per_user"; rank = 0; key = "rs:set:t:${tenant}"; }`. `key` is
-- a key template (see `lua_redis.expand_key`) and is required; `level` is
-- the name of a layer level (`per_user` by default); `rank` is an integer
-- (0 by default). Anything else is an error, and so is a variable that no
-- scan has: a key with it would never be asked for.
-- @param {table} spec the option as it is written
-- @param {function} key_variables `lua_redis.key_variables`
-- @return {table} list of `{ level, rank, key, name, owned }`, `owned` is true for a key with the tenant or the account in it; nil and an error text otherwise
--]]
exports.parse_redis_layers = function(spec, key_variables)
  if type(spec) ~= 'table' then
    return nil, string.format('a list of layers is expected, got %s', type(spec))
  end

  if spec.key ~= nil then
    -- One layer that is written without the brackets of a list
    spec = { spec }
  end

  local nfields = 0

  for _ in pairs(spec) do
    nfields = nfields + 1
  end

  if nfields == 0 then
    return nil, 'the list of layers is empty'
  elseif nfields ~= #spec then
    return nil, 'a list of layers is expected: every layer needs a `key`'
  end

  local layers = {}

  for i, elt in ipairs(spec) do
    local function bad(fmt, ...)
      return nil, string.format('layer %d: ' .. fmt, i, ...)
    end

    if type(elt) ~= 'table' then
      return bad('an object is expected, got %s', type(elt))
    end

    for field in pairs(elt) do
      if not redis_layer_fields[field] then
        return bad('unknown option `%s`', tostring(field))
      end
    end

    local key = elt.key

    if type(key) ~= 'string' or #key == 0 then
      return bad('`key` is required and must be a string')
    end

    local names, unknown = key_variables(key)

    if unknown then
      return bad('the key `%s` has variables that do not exist: %s', key,
          table.concat(unknown, ', '))
    end

    local owned = false

    for _, name in ipairs(names) do
      owned = owned or owner_variables[name] or false
    end

    local level = elt.level

    if level == nil then
      level = 'per_user'
    elseif type(level) ~= 'string' or not layer_levels[level] then
      return bad('`%s` is not a level (%s)', tostring(level), sorted_names(layer_levels))
    end

    local rank = elt.rank

    if rank == nil then
      rank = 0
    elseif type(rank) ~= 'number' or rank ~= math.floor(rank)
        or rank < -max_rank or rank > max_rank then
      return bad('`rank` must be an integer, got `%s`', tostring(rank))
    end

    layers[i] = {
      level = level,
      rank = rank,
      key = key,
      name = 'redis:' .. key,
      owned = owned,
    }
  end

  return layers
end

--[[[
-- @function settings.expand_redis_layers(layers, expand)
-- Makes the Redis keys of the templated layers for one scan. A layer whose
-- key has a variable with no value for the scan is left out: its key is
-- never asked for, neither with an empty place nor with a name where the
-- value should be. So a scan with no tenant gets no layer of a tenant.
--
-- The layers of a tenant and of an account (`owned`) are for the scans
-- that are somebody's: those whose identity is `resolved` or `implicit`.
-- The resolver of rspamd gives no tenant and no account to any other scan,
-- so their keys have nothing to expand with; a resolver of the
-- configuration may give an account to an unresolved one, and that is why
-- the status is looked at here and not just the values.
-- @param {table} layers what `parse_redis_layers` returns
-- @param {function} expand takes a key template, returns the key and the list of the variables that have no value (nil if all have one): `lua_redis.expand_key` for a task
-- @param {string} status the status of the identity of the scan; nil when the caller has none to tell, and no layer is left out for it then
-- @return {table} list of the keys to ask for
-- @return {table} list of the layers of these keys, in the same order
-- @return {table} list of what was left out: `{ layer, unset }` for a variable with no value, `{ layer, unset = {}, status }` for the status
--]]
exports.expand_redis_layers = function(layers, expand, status)
  local keys, used, skipped = {}, {}, {}
  local somebodys = status == nil or status == 'resolved' or status == 'implicit'

  for _, layer in ipairs(layers) do
    local key, unset = expand(layer.key)

    if unset or type(key) ~= 'string' or #key == 0 then
      skipped[#skipped + 1] = { layer = layer, unset = unset or {} }
    elseif layer.owned and not somebodys then
      skipped[#skipped + 1] = { layer = layer, unset = {}, status = status }
    else
      keys[#keys + 1] = key
      used[#used + 1] = layer
    end
  end

  return keys, used, skipped
end

return exports
