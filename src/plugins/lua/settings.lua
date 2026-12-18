--[[
Copyright (c) 2022, Vsevolod Stakhov <vsevolod@rspamd.com>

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

if confighelp then
  return
end

-- This plugin implements user dynamic settings
-- Settings documentation can be found here:
-- https://rspamd.com/doc/configuration/settings.html

local rspamd_logger = require "rspamd_logger"
local lua_maps = require "lua_maps"
local lua_util = require "lua_util"
local rspamd_ip = require "rspamd_ip"
local rspamd_regexp = require "rspamd_regexp"
local rspamd_util = require "rspamd_util"
local lua_redis = require "lua_redis"
local lua_selectors = require "lua_selectors"
local lua_settings = require "lua_settings"
local settings_lib = require "plugins/settings"
local ucl = require "ucl"
local fun = require "fun"
local rspamd_mempool = require "rspamd_mempool"

local redis_params
local redis_sym_names -- populated if redis settings are configured
local redis_layers_symbol = 'REDIS_SETTINGS_LAYERS'

local settings = {}
local N = "settings"
local settings_initialized = false
local max_pri = 0
local module_sym_id -- Main module symbol

-- Collects a settings layer. Nothing is applied here: SETTINGS_APPLY merges
-- whatever has been collected for the task and applies the result once.
-- `level` is the name of a layer level, see lua_settings.collect_layer
local function collect_settings_layer(task, level, name, settings_id, to_apply)
  name = name or 'unknown'

  local ok, err = lua_settings.collect_layer(task, {
    level = level,
    name = name,
    settings_id = settings_id,
    apply = to_apply,
  })

  if not ok then
    rspamd_logger.errx(task, 'cannot collect settings layer %s: %s', name, err)

    return false
  end

  -- The name of the last collected layer, as it has always been
  task:cache_set('settings_name', name)
  lua_util.debugm(N, task, "collected settings layer %s (level=%s, id=%s)",
      name, level, settings_id)

  return true
end

-- Before lua_settings.collect_layer existed, a plugin could only add a layer
-- of its own by appending `{level=, name=, settings_id=, apply=}` to the
-- `settings_layers` task cache key. The key is still read for one release:
-- what is found there is moved to the collected layers, and the worker says
-- once that this way is going away
local legacy_layers_warned = false

local function fold_legacy_layers(task)
  local legacy = task:cache_get('settings_layers')

  if type(legacy) ~= 'table' then
    return
  end

  -- Called more than once for a task: take what has been appended since
  local folded = task:cache_get('settings_layers_folded') or 0

  if #legacy <= folded then
    return
  end

  if not legacy_layers_warned then
    legacy_layers_warned = true
    rspamd_logger.warnx(task, "a plugin collects settings layers in the 'settings_layers' " ..
        "task cache key: this is deprecated and will stop working in the next release, " ..
        "use lua_settings.collect_layer instead (logged once per worker)")
  end

  for i = folded + 1, #legacy do
    local layer = legacy[i]

    if type(layer) == 'table' then
      local name = layer.name and tostring(layer.name) or 'unknown'
      local ok, err = lua_settings.collect_layer(task, {
        level = layer.level,
        rank = layer.rank,
        name = name,
        settings_id = layer.settings_id,
        apply = layer.apply,
      })

      if not ok then
        rspamd_logger.errx(task, "ignore settings layer %s from the 'settings_layers' " ..
            "task cache key: %s", name, err)
      end
    end
  end

  task:cache_set('settings_layers_folded', #legacy)
end

-- Symbols that a matched rule asks to insert (its own `symbols`, not the ones
-- of its `apply`) are inserted by SETTINGS_APPLY as well: under the settings
-- and the settings id that the scan ends up with
local function defer_rule_symbols(task, symbols)
  local pending = task:cache_get('settings_rule_symbols') or {}

  fun.each(function(val)
    pending[#pending + 1] = val
  end, symbols)

  task:cache_set('settings_rule_symbols', pending)
end

-- Apply Lua-side effects from merged settings (headers, flags, symbols, etc.)
local function apply_settings_side_effects(task, to_apply)
  if to_apply['add_headers'] or to_apply['remove_headers'] then
    local rep = {
      add_headers = to_apply['add_headers'] or {},
      remove_headers = to_apply['remove_headers'] or {},
    }
    task:set_rmilter_reply(rep)
  end

  if to_apply.flags and type(to_apply.flags) == 'table' then
    for _, fl in ipairs(to_apply.flags) do
      task:set_flag(fl)
    end
  end

  if to_apply.symbols then
    -- Add symbols, specified in the settings
    if #to_apply.symbols > 0 then
      -- Array like symbols
      for _, val in ipairs(to_apply.symbols) do
        task:insert_result(val, 1.0)
      end
    else
      -- Object like symbols
      for k, v in pairs(to_apply.symbols) do
        if type(v) == 'table' then
          task:insert_result(k, v.score or 1.0, v.options or {})
        elseif tonumber(v) then
          task:insert_result(k, tonumber(v))
        end
      end
    end
  end

  if to_apply.subject then
    task:set_metric_subject(to_apply.subject)
  end

  -- E.g.
  -- messages = { smtp_message = "5.3.1 Go away" }
  if to_apply.messages and type(to_apply.messages) == 'table' then
    fun.each(function(category, message)
      task:append_message(message, category)
    end, to_apply.messages)
  end
end

-- The settings id of a scan is either what its request has asked for (a
-- `Settings-ID`) or what the identity step has bound to it: the profile of
-- its connector or of its lane (see the `identity` section). The second is
-- the configuration speaking, not the request. Returns the settings element
-- when the settings id of the task is such a profile
local function bound_profile(task, settings_id)
  if not settings_id or not settings_initialized then
    return nil
  end

  local name = task:get_identity().profile

  if not name then
    return nil
  end

  local cached = lua_settings.settings_by_id(settings_id)

  if cached and cached.name == name then
    return cached
  end

  return nil
end

-- Task flags that describe what rspamd itself has done to the message, so a
-- client must not be able to assert them through its own settings
local client_forbidden_flags = {
  -- Makes the reply carry the message body back (see the `body_block` protocol
  -- flag); it is only meaningful once task:set_message() has replaced the body
  message_rewrite = true,
}

-- Removes the flags above from client supplied settings, in place
local function sanitize_client_settings(task, settings_obj)
  if type(settings_obj) ~= 'table' or type(settings_obj.flags) ~= 'table' then
    return settings_obj
  end

  local flags = {}
  for _, fl in ipairs(settings_obj.flags) do
    if client_forbidden_flags[tostring(fl):lower()] then
      rspamd_logger.warnx(task, 'ignore flag %s in client supplied settings', fl)
    else
      flags[#flags + 1] = fl
    end
  end
  settings_obj.flags = flags

  return settings_obj
end

-- Checks for overridden settings within query params and returns 4 values:
-- * Apply element
-- * Settings ID element if found
-- * Priority of the settings according to the place where it is found
-- * The profile of the lane or of the connector (a settings element), when
--   the scan has one and the request has changed nothing in it: with a
--   settings ID element it is that element, and what is returned is no
--   choice of the request at all; without one it is still to be collected
--   under the settings of the request
--
-- If no override has been found, it returns `false`
local function check_query_settings(task)
  -- Try 'settings' attribute
  local settings_id = task:get_settings_id()
  local profile = bound_profile(task, settings_id)
  local query_set = task:get_request_header('settings')
  if query_set then

    -- Client supplied header, so bound what it may cost us to represent
    local parser = ucl.untrusted_parser()
    local res, err = parser:parse_text(tostring(query_set))
    if res then
      if settings_id and not profile then
        rspamd_logger.warnx(task, "both settings-id '%s' and settings headers are presented, ignore settings-id; ",
            tostring(settings_id))
      end
      local settings_obj = sanitize_client_settings(task, parser:get_object())

      -- Treat as low priority
      return settings_obj, nil, 1, profile
    else
      rspamd_logger.errx(task, 'Parse error: %s', err)
    end
  end

  local query_maxscore = task:get_request_header('maxscore')
  local nset

  if query_maxscore then
    if settings_id then
      rspamd_logger.infox(task, "both settings id '%s' and maxscore '%s' headers are presented, merge them; " ..
          "settings id has priority",
          tostring(settings_id), tostring(query_maxscore))
    end
    -- We have score limits redefined by request
    local ms = tonumber(tostring(query_maxscore))
    if ms then
      nset = {
        actions = {
          reject = ms
        }
      }

      local query_softscore = task:get_request_header('softscore')
      if query_softscore then
        local ss = tonumber(tostring(query_softscore))
        nset.actions['add header'] = ss
      end

      if not settings_id then
        rspamd_logger.infox(task, 'apply maxscore = %s', nset.actions)
        -- Maxscore is low priority
        return nset, nil, 1
      end
    end
  end

  if settings_id and settings_initialized then
    local cached = lua_settings.settings_by_id(settings_id)
    lua_util.debugm(N, task, "check settings id for %s", settings_id)

    if cached then
      -- The registered element is shared by every request with this id:
      -- build what this request applies without writing into it
      local elt = cached.settings
      local apply = elt.apply
      if elt['whitelist'] then
        apply = { whitelist = true }
      end

      if apply and nset then
        apply = lua_util.override_defaults(nset, apply)
      end
      -- With the score limits of the request merged in, the profile of a
      -- lane is what a Settings-ID with these limits has always been
      return apply, cached, cached.priority or 1, (not nset) and profile or nil
    else
      rspamd_logger.warnx(task, 'no settings id "%s" has been found', settings_id)
      if nset then
        rspamd_logger.infox(task, 'apply maxscore = %s', nset.actions)
        return nset, nil, 1
      end
    end
  else
    if nset then
      rspamd_logger.infox(task, 'apply maxscore = %s', nset.actions)
      return nset, nil, 1
    end
  end

  return false
end

local function check_addr_setting(expected, addr)
  local function check_specific_addr(elt)
    if expected.name then
      if lua_maps.rspamd_maybe_check_map(expected.name, elt.addr) then
        return true
      end
    end
    if expected.user then
      if lua_maps.rspamd_maybe_check_map(expected.user, elt.user) then
        return true
      end
    end
    if expected.domain and elt.domain then
      if lua_maps.rspamd_maybe_check_map(expected.domain, elt.domain) then
        return true
      end
    end
    if expected.regexp then
      if expected.regexp:match(elt.addr) then
        return true
      end
    end
    return false
  end

  for _, e in ipairs(addr) do
    if check_specific_addr(e) then
      return true
    end
  end

  return false
end

local function check_string_setting(expected, str)
  if expected.regexp then
    if expected.regexp:match(str) then
      return true
    end
  elseif expected.check then
    if lua_maps.rspamd_maybe_check_map(expected.check, str) then
      return true
    end
  end
  return false
end

local function check_ip_setting(expected, ip)
  if type(expected) == "string" then
    if lua_maps.rspamd_maybe_check_map(expected, ip:to_string()) then
      return true
    end
  else
    local nip = ip:apply_mask(expected[2])
    if nip and nip:to_string() == expected[1] then
      return true
    end
  end

  return false
end

-- A map cannot go through gen_check_closure: a map object is a table, and that closure reads a
-- table as a list of expected values, so the check would be called on the map's own fields
local function gen_map_check_closure(map)
  return function(value)
    if type(value) == 'function' then
      value = value()
    end

    if not value then
      return false
    end

    return map:get_key(value) and true or false
  end
end

local function priority_to_string(pri)
  if pri then
    if pri >= 3 then
      return "high"
    elseif pri >= 2 then
      return "medium"
    end
  end

  return "low"
end

-- Check limit for a task
local function check_settings(task)
  -- What the rules of this scan have looked at already: the addresses of a
  -- scan are made ready once, however many rules look at them
  local seen = {}

  local function check_specific_setting(rule, matched)
    local function process_atom(atom)
      local elt = rule.checks[atom]

      if elt then
        local input = elt.extract(task, seen)
        if not input then
          return false
        end

        if elt.check(input) then
          matched[#matched + 1] = atom
          return 1.0
        end
      else
        rspamd_logger.errx(task, 'error in settings: check %s is not defined!', atom)
      end

      return 0
    end

    if rule.needs_tenant and not task:get_tenant() then
      -- Whatever its expression says (`inverse` and `!tenant` included), a
      -- rule that looks at the tenant is not for a scan that has none
      return nil
    end

    local res = rule.expression and rule.expression:process(process_atom) or rule.implicit

    if res and res > 0 then
      if rule['whitelist'] then
        rule['apply'] = { whitelist = true }
      end

      return rule
    end

    return nil
  end

  -- Layers of the plugins that ran before, so that they keep their place in
  -- the order of collection
  fold_legacy_layers(task)

  -- Check if we have override as query argument
  local query_apply, id_elt, priority, profile = check_query_settings(task)

  -- The profile of a lane or of a connector is what the configuration says
  -- about every scan of that lane: the lowest layer, with the rules of every
  -- priority over it. A request that has chosen settings itself (a
  -- Settings-ID, a `Settings` header, score limits) is not shown the rules
  -- of the low priority, as it never was
  local of_lane = profile ~= nil and id_elt ~= nil and id_elt.id == profile.id
  local of_request = query_apply and not of_lane

  if profile and not id_elt then
    -- Settings of the request on a lane that has a profile: they are merged
    -- over the profile (which gates the symbols of the scan all the same),
    -- they do not take its place. A profile that only whitelists gives way
    local elt = profile.settings

    if type(elt) == 'table' and elt.apply and not elt.whitelist then
      collect_settings_layer(task, 'profile', profile.name, profile.id, elt.apply)
      rspamd_logger.infox(task, "apply settings id %s(%s) of the lane under the settings of the request",
          profile.name, profile.id)
    end
  end

  -- A whitelisting Settings-ID has no apply: all it says is that the scan is
  -- skipped. The merge keeps a whitelist that any layer sets, so under a rule
  -- it would switch the rule off instead of being merged with it
  local id_whitelist = id_elt and type(id_elt.settings) == 'table'
      and id_elt.settings.whitelist

  local function collect_profile_layer()
    collect_settings_layer(task, 'profile', id_elt.name, id_elt.id, query_apply)
    rspamd_logger.infox(task, "apply settings id %s(%s); priority %s",
        id_elt.name, id_elt.id, priority_to_string(priority))
  end

  if query_apply and id_elt and not id_whitelist then
    -- The apply of a Settings-ID profile is a layer of its own, below the
    -- rules: whatever rule matches later is merged over it
    collect_profile_layer()
  end

  -- What gives way to a matching rule of a higher priority, as it always has:
  -- the settings of the request itself and the whitelist of a Settings-ID
  local function maybe_collect_query_settings()
    if not query_apply then
      return
    end

    if not id_elt then
      collect_settings_layer(task, 'http', 'HTTP query', nil, query_apply)
      rspamd_logger.infox(task, "apply settings from query; priority %s",
          priority_to_string(priority))
    elseif id_whitelist then
      collect_profile_layer()
    end
  end

  local min_pri = 1
  if query_apply then
    if of_request then
      if priority >= min_pri then
        -- Do not check lower or equal priorities
        min_pri = priority + 1
      end

      if priority > max_pri then
        -- Our internal priorities are lower then a priority from query, so no need to check
        maybe_collect_query_settings()

        return
      end
    end
  elseif id_elt and type(id_elt.settings) == 'table' and id_elt.settings.external_map then
    local external_map = id_elt.settings.external_map
    local selector_result = external_map.selector(task)

    if selector_result then
      external_map.map:get_key(selector_result, nil, task)
      -- No more selection logic
      return
    else
      rspamd_logger.infox(task, "cannot query selector to make external map request")
    end
  end

  -- Do not waste resources
  if not settings_initialized then
    maybe_collect_query_settings()
    return
  end

  -- Match rules according their order
  local applied = false

  for pri = max_pri, min_pri, -1 do
    if not applied and settings[pri] then
      for _, s in ipairs(settings[pri]) do
        local matched = {}

        local result = check_specific_setting(s.rule, matched)
        lua_util.debugm(N, task, "check for settings element %s; result = %s",
            s.name, result)
        -- Can use xor here but more complicated for reading
        if result then
          if s.rule.apply then
            if s.rule.id then
              -- Extract static settings
              local cached = lua_settings.settings_by_id(s.rule.id)

              if not cached or not cached.settings or not cached.settings.apply then
                rspamd_logger.errx(task, 'unregistered settings id found: %s!', s.rule.id)
              else
                rspamd_logger.infox(task, "<%s> apply static settings %s (id = %s); %s matched; priority %s",
                    task:get_message_id(),
                    cached.name, s.rule.id,
                    table.concat(matched, ','),
                    priority_to_string(pri))
                collect_settings_layer(task, 'rule', s.name, s.rule.id,
                    cached.settings.apply)
              end

            else
              -- Dynamic settings
              rspamd_logger.infox(task, "<%s> apply settings according to rule %s (%s matched)",
                  task:get_message_id(), s.name, table.concat(matched, ','))
              collect_settings_layer(task, 'rule', s.name, nil, s.rule.apply)
            end

            applied = true
          elseif s.rule.external_map then
            -- Skip external map query if settings were provided via header
            if of_request then
              lua_util.debugm(N, task, "skip external map %s: settings provided via header", s.name)
            else
              local external_map = s.rule.external_map
              local selector_result = external_map.selector(task)

              if selector_result then
                external_map.map:get_key(selector_result, nil, task)
                -- No more selection logic
                return
              else
                rspamd_logger.infox(task, "cannot query selector to make external map request")
              end
            end
          end
          if s.rule['symbols'] then
            -- Add symbols, specified in the settings
            defer_rule_symbols(task, s.rule['symbols'])
          end
        end
      end
    end
  end

  if not applied then
    maybe_collect_query_settings()
  elseif id_whitelist then
    rspamd_logger.infox(task, "ignore whitelist of settings id %s(%s): " ..
        "a rule %s has matched",
        id_elt.name, id_elt.id, of_lane and "of the scan" or "of a higher priority")
  end

end

local function convert_to_table(chk_elt, out)
  if type(chk_elt) == 'string' then
    return { out }
  end

  return out
end

local function gen_settings_external_cb(name)
  return function(result, err_or_data, code, task)
    if result then
      local parser = ucl.untrusted_parser()

      local res, ucl_err = parser:parse_text(err_or_data)
      if not res then
        rspamd_logger.warnx(task, 'cannot parse settings from the external map %s: %s',
            name, ucl_err)
      else
        local obj = parser:get_object()
        rspamd_logger.infox(task, "<%s> apply settings from external map %s",
            name, task:get_message_id())
        collect_settings_layer(task, 'rule', 'external_map:' .. name, nil, obj)
      end
    else
      rspamd_logger.infox(task, "<%s> no settings returned from the external map %s: %s (code = %s)",
          task:get_message_id(), name, err_or_data, code)
    end
  end
end

-- Process IP address: converted to a table {ip, mask}
local function process_ip_condition(ip, out)
  if type(ip) == "table" then
    for _, v in ipairs(ip) do
      process_ip_condition(v, out)
    end
    return
  end

  if type(ip) == "string" then
    if string.sub(ip, 1, 4) == "map:" then
      -- It is a map, don't apply any extra logic
      table.insert(out, ip)
      return
    end

    local mask
    local slash = string.find(ip, '/')
    if slash then
      mask = string.sub(ip, slash + 1)
      ip = string.sub(ip, 1, slash - 1)
    end

    local res = rspamd_ip.from_string(ip)
    if res:is_valid() then
      if mask then
        local mask_num = tonumber(mask)
        if mask_num then
          -- normalize IP
          res = res:apply_mask(mask_num)
          if res:is_valid() then
            table.insert(out, { res:to_string(), mask_num })
            return
          end
        end

        rspamd_logger.errx(rspamd_config, "bad IP mask: %s/%s", ip, mask)
        return
      end

      -- Just a plain IP address
      table.insert(out, res:to_string())
      return
    end
  end

  rspamd_logger.errx(rspamd_config, "bad IP address: " .. ip)
end

-- Process email like condition, converted to a table with fields:
-- name - full email (surprise!)
-- user - user part
-- domain - domain part
-- regexp - full email regexp (yes, it sucks)
local function process_email_condition(addr)
  local out = {}
  if type(addr) == "table" then
    for _, v in ipairs(addr) do
      table.insert(out, process_email_condition(v))
    end
  elseif type(addr) == "string" then
    if string.sub(addr, 1, 4) == "map:" then
      -- It is map, don't apply any extra logic
      out['name'] = addr
    else
      local start = string.sub(addr, 1, 1)
      if start == '/' then
        -- It is a regexp
        local re = rspamd_regexp.create(addr)
        if re then
          out['regexp'] = re
        else
          rspamd_logger.errx(rspamd_config, "bad regexp: " .. addr)
          return nil
        end

      elseif start == '@' then
        -- It is a domain if form @domain
        out['domain'] = string.sub(addr, 2)
      else
        -- Check user@domain parts
        local at = string.find(addr, '@')
        if at then
          -- It is full address
          out['name'] = addr
        else
          -- It is a user
          out['user'] = addr
        end
      end
    end
  else
    return nil
  end

  return out
end

-- Convert a plain string condition to a table:
-- check - string to match
-- regexp - regexp to match
local function process_string_condition(addr)
  local out = {}
  if type(addr) == "table" then
    for _, v in ipairs(addr) do
      table.insert(out, process_string_condition(v))
    end
  elseif type(addr) == "string" then
    if string.sub(addr, 1, 4) == "map:" then
      -- It is map, don't apply any extra logic
      out['check'] = addr
    else
      local start = string.sub(addr, 1, 1)
      if start == '/' then
        -- It is a regexp
        local re = rspamd_regexp.create(addr)
        if re then
          out['regexp'] = re
        else
          rspamd_logger.errx(rspamd_config, "bad regexp: " .. addr)
          return nil
        end

      else
        out['check'] = addr
      end
    end
  else
    return nil
  end

  return out
end

local function get_priority (elt)
  local pri_tonum = function(p)
    if p then
      if type(p) == "number" then
        return tonumber(p)
      elseif type(p) == "string" then
        if p == "high" then
          return 3
        elseif p == "medium" then
          return 2
        end

      end

    end

    return 1
  end

  return pri_tonum(elt['priority'])
end

-- Used to create a checking closure: if value matches expected somehow, return true
local function gen_check_closure(expected, check_func)
  if not check_func then
    check_func = function(a, b)
      return a == b
    end
  end

  return function(value)
    if not value then
      return false
    end

    if type(value) == 'function' then
      value = value()
    end

    if value then
      local ret
      if type(expected) == 'table' then
        ret = fun.any(function(d)
          return check_func(d, value)
        end, expected)
      else
        ret = check_func(expected, value)
      end
      if ret then
        return true
      end
    end

    return false
  end
end

-- The canonical form of an address of a scan, by the options of the
-- `identity` section: a form to compare with, never an address
local function canonical_address(addr)
  local canonical, _, user, domain = rspamd_util.mailbox_identity(addr, rspamd_config)

  return canonical, user, domain
end

-- Gives the addresses of one kind for a scan in the forms that the address
-- conditions compare with; `seen` keeps them for the other rules of the scan
local function gen_address_extract(what, getter)
  return function(task, seen)
    local groups = seen and seen[what]

    if groups == nil then
      groups = settings_lib.address_forms(getter(task), canonical_address) or false

      if seen then
        seen[what] = groups
      end
    end

    return groups or nil
  end
end

-- The addresses as they were received: the `orig` flavour is the wire view
-- when something has rewritten them and the only view when nothing has
local address_matchers = {
  from = {
    extract = gen_address_extract('from', function(task)
      return task:get_from({ 'smtp', 'orig' })
    end),
  },
  rcpt = {
    rcpt = true,
    extract = gen_address_extract('rcpt', function(task)
      return task:get_recipients({ 'smtp', 'orig' })
    end),
  },
  from_mime = {
    extract = gen_address_extract('from_mime', function(task)
      return task:get_from({ 'mime', 'orig' })
    end),
  },
  rcpt_mime = {
    rcpt = true,
    extract = gen_address_extract('rcpt_mime', function(task)
      return task:get_recipients({ 'mime', 'orig' })
    end),
  },
}

-- Process settings based on their priority
local function process_settings_table(tbl, allow_ids, mempool, is_static)

  -- Check the setting element internal data
  local process_setting_elt = function(name, elt)

    lua_util.debugm(N, rspamd_config, 'process settings "%s"', name)

    local out = {}

    local checks = {}
    if elt.ip then
      local ips_table = {}
      process_ip_condition(elt.ip, ips_table)

      lua_util.debugm(N, rspamd_config, 'added ip condition to "%s": %s',
          name, ips_table)
      checks.ip = {
        check = gen_check_closure(ips_table, check_ip_setting),
        extract = function(task)
          local ip = task:get_from_ip()
          if ip and ip:is_valid() then
            return ip
          end
          return nil
        end,
      }
    end
    if elt.ip_map then
      local ips_map = lua_maps.map_add_from_ucl(elt.ip_map, 'radix',
          'settings ip map for ' .. name)

      if ips_map then
        lua_util.debugm(N, rspamd_config, 'added ip_map condition to "%s"',
            name)
        checks.ip_map = {
          check = gen_map_check_closure(ips_map),
          extract = function(task)
            local ip = task:get_from_ip()
            if ip and ip:is_valid() then
              return ip
            end
            return nil
          end,
        }
      end
    end

    if elt.client_ip then
      local client_ips_table = {}
      process_ip_condition(elt.client_ip, client_ips_table)

      lua_util.debugm(N, rspamd_config, 'added client_ip condition to "%s": %s',
          name, client_ips_table)
      checks.client_ip = {
        check = gen_check_closure(client_ips_table, check_ip_setting),
        extract = function(task)
          local ip = task:get_client_ip()
          if ip:is_valid() then
            return ip
          end
          return nil
        end,
      }
    end
    if elt.client_ip_map then
      local ips_map = lua_maps.map_add_from_ucl(elt.client_ip_map, 'radix',
          'settings client ip map for ' .. name)

      if ips_map then
        lua_util.debugm(N, rspamd_config, 'added client ip_map condition to "%s"',
            name)
        checks.client_ip_map = {
          check = gen_map_check_closure(ips_map),
          extract = function(task)
            local ip = task:get_client_ip()
            if ip and ip:is_valid() then
              return ip
            end
            return nil
          end,
        }
      end
    end

    -- The addresses of a scan are compared as they were received, whether
    -- or not something has rewritten them since, and each one in two forms:
    -- as it came and as its canonical form (no tag, see the `identity`
    -- section). A rule for `user@example.com` is so the rule of
    -- `user+folder@example.com` too, with no rewrite of addresses.
    -- `rcpt_match = "all"` asks every recipient to match, not just one.
    local rcpt_match, rcpt_match_err = settings_lib.parse_rcpt_match(elt.rcpt_match)

    if not rcpt_match then
      rspamd_logger.errx(rspamd_config, 'settings %s: bad `rcpt_match`: %s; the rule is ignored',
          name, rcpt_match_err)
      return nil
    end

    for _, what in ipairs({ 'from', 'rcpt', 'from_mime', 'rcpt_mime' }) do
      if elt[what] then
        local condition = process_email_condition(elt[what])

        if condition then
          local expected = convert_to_table(elt[what], condition)
          local mode = address_matchers[what].rcpt and rcpt_match or 'any'

          lua_util.debugm(N, rspamd_config, 'added %s condition to "%s" (match %s): %s',
              what, name, mode, condition)
          checks[what] = {
            check = function(groups)
              return settings_lib.match_addresses(groups, expected, mode, check_addr_setting)
            end,
            extract = address_matchers[what].extract,
          }
        end
      end
    end

    if elt.user then
      local user_condition = process_email_condition(elt.user)
      if user_condition then
        lua_util.debugm(N, rspamd_config, 'added user condition to "%s": %s',
            name, user_condition)
        checks.user = {
          check = gen_check_closure(convert_to_table(elt.user, user_condition),
              check_addr_setting),
          extract = function(task)
            local uname = task:get_user()
            local user = {}
            if uname then
              user[1] = {}
              local localpart, domainpart = string.gmatch(uname, "(.+)@(.+)")()
              if localpart then
                user[1]["user"] = localpart
                user[1]["domain"] = domainpart
                user[1]["addr"] = uname
              else
                user[1]["user"] = uname
                user[1]["addr"] = uname
              end

              return user
            end

            return nil
          end,
        }
      end
    end

    -- The identity of the scan (see the `identity` section): its tenant, its
    -- lane and its account, each one value for the whole scan. The grammar
    -- is the one of `rcpt` and `user`. A condition that cannot be used
    -- drops the rule: without it the rule would match more scans than it
    -- was written for.
    local identity_getters = {
      tenant = function(task)
        return task:get_tenant()
      end,
      lane = function(task)
        return task:get_lane()
      end,
      account = function(task)
        return task:get_account()
      end,
    }

    for _, what in ipairs({ 'tenant', 'lane', 'account' }) do
      if elt[what] ~= nil then
        local ok, err = settings_lib.check_identity_condition(what, elt[what])
        -- An account is written here as an operator writes a mailbox
        local spec = ok and settings_lib.fold_identity_condition(what, elt[what])
        local condition = ok and process_email_condition(spec)

        if not condition then
          rspamd_logger.errx(rspamd_config, 'settings %s: bad `%s` condition: %s; the rule is ignored',
              name, what, err or 'cannot be parsed')
          return nil
        end

        local getter = identity_getters[what]

        lua_util.debugm(N, rspamd_config, 'added %s condition to "%s": %s',
            what, name, condition)
        checks[what] = {
          check = gen_check_closure(convert_to_table(spec, condition),
              check_addr_setting),
          extract = function(task)
            return settings_lib.identity_value(getter(task))
          end,
        }
      end
    end

    if elt.tenant ~= nil then
      out.needs_tenant = true
    end

    if elt.identity_status ~= nil then
      local statuses, err = settings_lib.parse_identity_statuses(elt.identity_status)

      if not statuses then
        rspamd_logger.errx(rspamd_config, 'settings %s: bad `identity_status` condition: %s; ' ..
            'the rule is ignored', name, err)
        return nil
      end

      lua_util.debugm(N, rspamd_config, 'added identity_status condition to "%s": %s',
          name, statuses)
      checks.identity_status = {
        check = function(status)
          return statuses[status] or false
        end,
        extract = function(task)
          return task:get_identity().status
        end,
      }
    end

    if elt.hostname then
      local hostname_condition = process_string_condition(elt.hostname)
      if hostname_condition then
        lua_util.debugm(N, rspamd_config, 'added hostname condition to "%s": %s',
            name, hostname_condition)
        checks.hostname = {
          check = gen_check_closure(convert_to_table(elt.hostname, hostname_condition),
              check_string_setting),
          extract = function(task)
            return task:get_hostname() or ''
          end,
        }
      end
    end

    if elt.authenticated then
      lua_util.debugm(N, rspamd_config, 'added authenticated condition to "%s"',
          name)
      checks.authenticated = {
        check = function(value)
          if value then
            return true
          end
          return false
        end,
        extract = function(task)
          return task:get_user()
        end
      }
    end

    if elt['local'] then
      lua_util.debugm(N, rspamd_config, 'added local condition to "%s"',
          name)
      checks['local'] = {
        check = function(value)
          if value then
            return true
          end
          return false
        end,
        extract = function(task)
          local ip = task:get_from_ip()
          if not ip or not ip:is_valid() then
            return nil
          end

          if ip:is_local() then
            return true
          else
            return nil
          end
        end
      }
    end

    local aliases = {}
    -- This function is used to convert compound condition with
    -- generic type and specific part (e.g. `header`, `Content-Transfer-Encoding`)
    -- to a set of usable check elements:
    -- `generic:specific` - most common part
    -- `generic:<order>` - e.g. `header:1` for the first header
    -- `generic:safe` - replace unsafe stuff with safe + lowercase
    -- also aliases entry is set to avoid implicit expression
    local function process_compound_condition(cond, generic, specific)
      local full_key = generic .. ':' .. specific
      checks[full_key] = cond

      -- Try numeric key
      for i = 1, 1000 do
        local num_key = generic .. ':' .. tostring(i)
        if not checks[num_key] then
          checks[num_key] = cond
          aliases[num_key] = true
          break
        end
      end

      local safe_key = generic .. ':' ..
          specific:gsub('[:%-+&|>< %c]', '_')
                  :gsub('%(', '[')
                  :gsub('%)', ']')
                  :lower()

      if not checks[safe_key] then
        checks[safe_key] = cond
        aliases[full_key] = true
      end

      return safe_key
    end
    -- Headers are tricky:
    -- We create an closure with extraction function depending on header name
    -- We also inserts it into `checks` table as an atom in form header:<hname>
    -- Check function depends on the input:
    -- * for something that looks like `header = "/bar/"` we create a regexp
    -- * for something that looks like `header = true` we just check the existence
    local function process_header_elt(table_element, extractor_func)
      if elt[table_element] then
        for k, v in pairs(elt[table_element]) do
          if type(v) == 'string' then
            local re = rspamd_regexp.create(v)
            if re then
              local cond = {
                check = function(values)
                  return fun.any(function(c)
                    return re:match(c)
                  end, values)
                end,
                extract = extractor_func(k),
              }
              local skey = process_compound_condition(cond, table_element,
                  k)
              lua_util.debugm(N, rspamd_config, 'added %s condition to "%s": %s =~ %s',
                  skey, name, k, v)
            end
          elseif type(v) == 'boolean' then
            local cond = {
              check = function(values)
                if #values == 0 then
                  return (not v)
                end
                return v
              end,
              extract = extractor_func(k),
            }

            local skey = process_compound_condition(cond, table_element,
                k)
            lua_util.debugm(N, rspamd_config, 'added %s condition to "%s": %s == %s',
                skey, name, k, v)
          else
            rspamd_logger.errx(rspamd_config, 'invalid %s %s = %s', table_element, k, v)
          end
        end
      end
    end

    process_header_elt('request_header', function(hname)
      return function(task)
        local rh = task:get_request_header(hname)
        if rh then
          return { tostring(rh) }
        end
        return {}
      end
    end)
    process_header_elt('header', function(hname)
      return function(task)
        local rh = task:get_header_full(hname)
        if rh then
          return fun.totable(fun.map(function(h)
            return h.decoded
          end, rh))
        end
        return {}
      end
    end)

    if elt.selector then
      local sel = lua_selectors.create_selector_closure(rspamd_config, elt.selector,
          elt.delimiter or "")

      if sel then
        local cond = {
          check = function(values)
            return fun.any(function(c)
              return c
            end, values)
          end,
          extract = sel,
        }
        local skey = process_compound_condition(cond, 'selector', elt.selector)
        lua_util.debugm(N, rspamd_config, 'added selector condition to "%s": %s',
            name, skey)
      end

    end

    -- Special, special case!
    local inverse = false
    if elt.inverse then
      lua_util.debugm(N, rspamd_config, 'added inverse condition to "%s"',
          name)
      inverse = true
    end

    -- Count checks and create Rspamd expression from a set of rules
    local nchecks = 0
    for k, _ in pairs(checks) do
      if not aliases[k] then
        nchecks = nchecks + 1
      end
    end

    if nchecks > 0 then
      -- Now we can deal with the expression!
      if not elt.expression then
        -- Artificial & expression to deal with the legacy parts
        -- Here we get all keys and concatenate them with '&&'
        local s = ' && '
        -- By De Morgan laws
        if inverse then
          s = ' || '
        end
        -- Exclude aliases and join all checks by key
        local expr_str = table.concat(lua_util.keys(fun.filter(
            function(k, _)
              return not aliases[k]
            end,
            checks)), s)

        if inverse then
          expr_str = string.format('!(%s)', expr_str)
        end

        elt.expression = expr_str
        lua_util.debugm(N, rspamd_config, 'added implicit settings expression for %s: %s',
            name, expr_str)
      end

      -- Parse expression's sanity
      local function parse_atom(str)
        local atom = table.concat(fun.totable(fun.take_while(function(c)
          if string.find(', \t()><+!|&\n', c, 1, true) then
            return false
          end
          return true
        end, fun.iter(str))), '')

        if checks[atom] then
          return atom
        end

        rspamd_logger.errx(rspamd_config,
            'use of undefined element "%s" when parsing settings expression, known checks: %s',
            atom, table.concat(fun.totable(fun.map(function(k, _)
              return k
            end, checks)), ','))

        return nil
      end

      local rspamd_expression = require "rspamd_expression"
      out.expression = rspamd_expression.create(elt.expression, parse_atom,
          mempool)
      out.checks = checks

      if not out.expression then
        rspamd_logger.errx(rspamd_config, 'cannot parse expression %s for %s',
            elt.expression, name)
      else
        lua_util.debugm(N, rspamd_config, 'registered settings %s with %s checks',
            name, nchecks)
      end
    else
      if not elt.disabled and elt.external_map then
        lua_util.debugm(N, rspamd_config, 'registered settings %s with no checks, assume it as implicit',
            name)
        out.implicit = 1
      end
    end

    -- Process symbols part/apply part
    if elt['symbols'] then
      lua_util.debugm(N, rspamd_config, 'added symbols condition to "%s": %s',
          name, elt.symbols)
      out['symbols'] = elt['symbols']
    end

    --[[
    external_map = {
      map = { ... };
      selector = "...";
    }
    --]]
    if type(elt.external_map) == 'table'
        and elt.external_map.map and elt.external_map.selector then
      local maybe_external_map = {}
      maybe_external_map.map = lua_maps.map_add_from_ucl(elt.external_map.map, "",
          string.format("External map for settings element %s", name),
          gen_settings_external_cb(name))
      maybe_external_map.selector = lua_selectors.create_selector_closure_fn(rspamd_config,
          rspamd_config, elt.external_map.selector, ";", lua_selectors.kv_table_from_pairs)

      if maybe_external_map.map and maybe_external_map.selector then
        rspamd_logger.infox(rspamd_config, "added external map for user's settings %s", name)
        out.external_map = maybe_external_map
      else
        local incorrect_element
        if not maybe_external_map.map then
          incorrect_element = "map definition"
        else
          incorrect_element = "selector definition"
        end
        rspamd_logger.warnx(rspamd_config, "cannot add external map for user's settings; incorrect element: %s",
            incorrect_element)
        out.external_map = nil
      end
    end

    if not elt.external_map then
      if elt['apply'] then
        -- Just insert all metric results to the action key
        out['apply'] = elt['apply']
      elseif elt['whitelist'] or elt['want_spam'] then
        out['whitelist'] = true
      else
        rspamd_logger.errx(rspamd_config, "no actions in settings: " .. name)
        return nil
      end
    end

    if allow_ids then
      if not elt.id then
        elt.id = name
      end

      if elt['id'] then
        -- We are here from a postload script
        out.id = lua_settings.register_settings_id(elt.id, out, true)
        lua_util.debugm(N, rspamd_config,
            'added settings id to "%s": %s -> %s',
            name, elt.id, out.id)
      end

      if not is_static then
        -- If we apply that from map
        -- In fact, it is useless and evil but who cares...
        if elt.apply and elt.apply.symbols then
          -- Register virtual symbols
          for k, v in pairs(elt.apply.symbols) do
            local rtb = {
              type = 'virtual',
              parent = module_sym_id,
            }
            if type(k) == 'number' and type(v) == 'string' then
              rtb.name = v
            elseif type(k) == 'string' then
              rtb.name = k
            end
            if out.id then
              rtb.allowed_ids = tostring(elt.id)
            end
            rspamd_config:register_symbol(rtb)
          end
        end
      end
    else
      if elt['id'] then
        rspamd_logger.errx(rspamd_config,
            'cannot set static IDs from dynamic settings, please read the docs')
      end
    end

    return out
  end

  settings_initialized = false
  -- filter trash in the input
  local ft = fun.filter(
      function(_, elt)
        if type(elt) == "table" then
          return true
        end
        return false
      end, tbl)

  -- clear all settings
  max_pri = 0
  local nrules = 0
  for k in pairs(settings) do
    settings[k] = {}
  end
  -- fill new settings by priority
  fun.for_each(function(k, v)
    local pri = get_priority(v)
    if pri > max_pri then
      max_pri = pri
    end
    if not settings[pri] then
      settings[pri] = {}
    end
    local s = process_setting_elt(k, v)
    if s then
      table.insert(settings[pri], { name = k, rule = s })
      nrules = nrules + 1
    end
  end, ft)
  -- sort settings with equal priorities in alphabetical order
  for pri, _ in pairs(settings) do
    table.sort(settings[pri], function(a, b)
      return a.name < b.name
    end)
  end

  settings_initialized = true
  lua_settings.load_all_settings(true)
  rspamd_logger.infox(rspamd_config, 'loaded %s elements of settings', nrules)

  return true
end

-- Parse settings map from the ucl line
local settings_map_pool

local function process_settings_map(map_text)
  local parser = ucl.parser()
  local res, err = parser:parse_text(map_text)

  if not res then
    rspamd_logger.warnx(rspamd_config, 'cannot parse settings map: ' .. err)
  else
    if settings_map_pool then
      settings_map_pool:destroy()
    end

    settings_map_pool = rspamd_mempool.create()
    local obj = parser:get_object()
    if obj['settings'] then
      process_settings_table(obj['settings'], false,
          settings_map_pool, false)
    else
      process_settings_table(obj, false, settings_map_pool,
          false)
    end
  end

  return res
end

local function gen_redis_callback(handler, id)
  return function(task)
    local key = handler(task)

    local function redis_settings_cb(err, data)
      if not err and type(data) == 'table' then
        for _, d in ipairs(data) do
          if type(d) == 'string' then
            local parser = ucl.parser()
            local res, ucl_err = parser:parse_text(d)
            if not res then
              rspamd_logger.warnx(rspamd_config, 'cannot parse settings from redis: %s',
                  ucl_err)
            else
              local obj = parser:get_object()
              rspamd_logger.infox(task, "<%s> apply settings from redis rule %s",
                  task:get_message_id(), id)
              collect_settings_layer(task, 'per_user', 'redis:' .. tostring(id), nil, obj)
              break
            end
          end
        end
      elseif err then
        rspamd_logger.errx(task, 'Redis error: %s', err)
      end
    end

    if not key then
      lua_util.debugm(N, task, 'handler number %s returned nil', id)
      return
    end

    local keys
    if type(key) == 'table' then
      keys = key
    else
      keys = { key }
    end
    key = keys[1]

    local ret, _, _ = lua_redis.rspamd_redis_make_request(task,
        redis_params, -- connect params
        key, -- hash key
        false, -- is write
        redis_settings_cb, --callback
        'MGET', -- command
        keys -- arguments
    )
    if not ret then
      rspamd_logger.errx(task, 'Redis MGET failed: %s', ret)
    end
  end
end

-- Settings that come from where identities do say whose they are with a
-- `tenant` key, and are taken only for a scan of that tenant
local function admit_identity_layer(task, name, apply)
  local ok, why = settings_lib.check_layer_tenant(apply, task:get_tenant())

  if not ok then
    rspamd_logger.warnx(task, 'settings layer %s is dropped: %s', name, why)
  end

  return ok
end

-- Templated layers (`settings_redis { layers = [...] }`): the keys of all the
-- layers are asked for with one MGET, and every key that is found is a layer
-- of its own, with the level and the rank of its template
local function gen_redis_layers_callback(layers)
  -- The keys are expanded here and are data from then on: a `$` in the
  -- account of a scan is no variable
  local connection = redis_params

  if redis_params.expand_keys then
    connection = lua_util.shallowcopy(redis_params)
    connection.expand_keys = false
  end

  return function(task)
    local keys, used, skipped = settings_lib.expand_redis_layers(layers, function(key)
      return lua_redis.expand_key(task, key)
    end, task:get_identity().status)

    for _, skip in ipairs(skipped) do
      if skip.status then
        lua_util.debugm(N, task, 'skip settings layer %s: the identity of the scan is %s',
            skip.layer.name, skip.status)
      else
        lua_util.debugm(N, task, 'skip settings layer %s: no value for %s',
            skip.layer.name, table.concat(skip.unset, ', '))
      end
    end

    if not keys[1] then
      return
    end

    local function redis_layers_cb(err, data)
      if err then
        rspamd_logger.errx(task, 'Redis error: %s', err)

        return
      elseif type(data) ~= 'table' then
        return
      end

      for i, layer in ipairs(used) do
        local value = data[i]

        if type(value) == 'string' then
          -- Data of users: neither macros nor includes
          local parser = ucl.untrusted_parser()
          local res, ucl_err = parser:parse_text(value)
          local obj = res and parser:get_object()

          if type(obj) ~= 'table' then
            rspamd_logger.warnx(task, 'cannot parse settings layer %s (key %s) from redis: %s',
                layer.name, keys[i], ucl_err or 'not an object')
          elseif admit_identity_layer(task, layer.name, obj) then
            local ok, layer_err = lua_settings.collect_layer(task, {
              level = layer.level,
              rank = layer.rank,
              name = layer.name,
              apply = obj,
            })

            if ok then
              rspamd_logger.infox(task, "<%s> apply settings layer %s from redis (level %s, rank %s)",
                  task:get_message_id(), layer.name, layer.level, layer.rank)
            else
              rspamd_logger.errx(task, 'cannot collect settings layer %s: %s',
                  layer.name, layer_err)
            end
          end
        end
      end
    end

    local ret = lua_redis.rspamd_redis_make_request(task,
        connection, -- connect params
        keys[1], -- hash key
        false, -- is write
        redis_layers_cb, --callback
        'MGET', -- command
        keys -- arguments
    )

    if not ret then
      rspamd_logger.errx(task, 'Redis MGET of the settings layers failed')
    end
  end
end

local redis_section = rspamd_config:get_all_opt("settings_redis")
local redis_key_handlers = {}
local redis_layers

if redis_section then
  redis_params = lua_redis.rspamd_parse_redis_server('settings_redis')

  if redis_section.layers ~= nil then
    -- Checked whether or not there is a server to ask
    local layers, err = settings_lib.parse_redis_layers(redis_section.layers,
        lua_redis.key_variables)

    if not layers then
      -- None of them is used: half of a stack of layers is another policy
      err = string.format('settings_redis: bad `layers`, no templated layer is used: %s', err)
      rspamd_logger.errx(rspamd_config, '%s', err)
      lua_util.config_utils.push_config_error(N, err)
    elseif not redis_params then
      -- The same: layers that are never asked for are no configuration
      err = 'settings_redis: `layers` are set and no Redis server is, no templated layer is used'
      rspamd_logger.errx(rspamd_config, '%s', err)
      lua_util.config_utils.push_config_error(N, err)
    else
      redis_layers = layers
    end
  end

  if redis_params then
    local handlers = redis_section.handlers

    if handlers == nil then
      handlers = {}
    elseif type(handlers) ~= 'table' then
      rspamd_logger.errx(rspamd_config, 'settings_redis: `handlers` must be an object, got %s',
          type(handlers))
      handlers = {}
    end

    for id, h in pairs(handlers) do
      local chunk, err = load(h)

      if not chunk then
        rspamd_logger.errx(rspamd_config, 'Cannot load handler from string: %s',
            tostring(err))
      else
        local res, func = pcall(chunk)
        if not res then
          rspamd_logger.errx(rspamd_config, 'Cannot add handler from string: %s',
              tostring(func))
        elseif redis_layers and 'REDIS_SETTINGS' .. tostring(id) == redis_layers_symbol then
          rspamd_logger.errx(rspamd_config, 'settings_redis: the handler `%s` is ignored: ' ..
              'its symbol %s is the one of the templated layers', id, redis_layers_symbol)
        else
          redis_key_handlers[id] = func
        end
      end
    end
  end

  redis_sym_names = {}
  fun.each(function(id, h)
    local redis_sym_name = 'REDIS_SETTINGS' .. tostring(id)
    rspamd_config:register_symbol({
      name = redis_sym_name,
      type = 'prefilter',
      callback = gen_redis_callback(h, id),
      priority = lua_util.symbols_priorities.top,
      -- A Settings-ID that lists its symbols must not skip per-user settings
      flags = 'empty,nostat,explicit_disable',
      augmentations = { string.format("timeout=%f", redis_params.timeout or 0.0) },
    })
    redis_sym_names[#redis_sym_names + 1] = redis_sym_name
  end, redis_key_handlers)

  if redis_layers then
    rspamd_config:register_symbol({
      name = redis_layers_symbol,
      type = 'prefilter',
      callback = gen_redis_layers_callback(redis_layers),
      priority = lua_util.symbols_priorities.top,
      -- The settings id of a lane must not switch the layers of its users off
      flags = 'empty,nostat,explicit_disable',
      augmentations = { string.format("timeout=%f", redis_params.timeout or 0.0) },
    })
    redis_sym_names[#redis_sym_names + 1] = redis_layers_symbol
    rspamd_logger.infox(rspamd_config, 'settings_redis: %s templated layers', #redis_layers)
  end
end

-- The settings that the entries of the identity directory carry (`apply`)
-- are layers of the scan that these entries have decided. They are taken
-- when the identity is sealed, in the connect stage, and SETTINGS_APPLY
-- merges them with everything else: nothing is applied here. The entries
-- are shared with the cache of the directory and are only read; the layer
-- gets its own copy of the settings when it is collected.
local identity_options = type(rspamd_config.get_identity_options) == 'function'
    and rspamd_config:get_identity_options()

if identity_options and identity_options.directory then
  require("lua_identity").add_hook(function(task, _, evidence)
    local layers, dropped = settings_lib.directory_layers(task:get_identity(), evidence.layers)

    for _, drop in ipairs(dropped) do
      rspamd_logger.warnx(task, 'settings layer %s is dropped: %s', drop.name, drop.reason)
    end

    for _, layer in ipairs(layers) do
      local ok, err = lua_settings.collect_layer(task, layer)

      if ok then
        lua_util.debugm(N, task, 'collected settings layer %s (level=%s, rank=%s)',
            layer.name, layer.level, layer.rank)
      else
        rspamd_logger.errx(task, 'cannot collect settings layer %s: %s', layer.name, err)
      end
    end
  end)
end

module_sym_id = rspamd_config:register_symbol({
  name = 'SETTINGS_CHECK',
  type = 'prefilter',
  callback = check_settings,
  priority = lua_util.symbols_priorities.top,
  flags = 'empty,nostat,explicit_disable,ignore_passthrough',
})

-- SETTINGS_APPLY is the only place where the settings plugin applies settings.
-- The collectors (SETTINGS_CHECK, REDIS_SETTINGS* and whatever other plugins
-- collect with lua_settings.collect_layer, or still leave in the deprecated
-- `settings_layers` task cache key) only collect layers; here they are
-- merged in the order of (level, rank) and the result is applied once, a
-- single layer included. The settings id of the task comes from the merge:
-- the id of the highest layer that has one.
rspamd_config:register_symbol({
  name = 'SETTINGS_APPLY',
  type = 'prefilter',
  callback = function(task)
    fold_legacy_layers(task)

    local applied, nlayers = task:apply_settings_layers()

    if applied then
      local merged = task:get_settings()

      if nlayers > 1 then
        rspamd_logger.infox(task, "merged %s settings layers", nlayers)
      end

      -- Other plugins read their part of the settings from here
      task:cache_set('settings', merged)
      -- Lua-side effects of the result: headers, flags, symbols, subject
      apply_settings_side_effects(task, merged)
    end

    local rule_symbols = task:cache_get('settings_rule_symbols')

    if rule_symbols then
      for _, sym in ipairs(rule_symbols) do
        task:insert_result(sym, 1.0)
      end
    end
  end,
  priority = lua_util.symbols_priorities.top,
  flags = 'empty,nostat,explicit_disable,ignore_passthrough',
})

-- SETTINGS_APPLY waits for every collector of its priority. The dependencies
-- are not hard ones: a collector that is disabled (task:disable_symbol) or
-- skipped (a passthrough result) must not take SETTINGS_APPLY with it, as the
-- layers of the other collectors still have to be applied
rspamd_config:register_dependency('SETTINGS_APPLY', 'SETTINGS_CHECK')

if redis_sym_names then
  for _, sym_name in ipairs(redis_sym_names) do
    rspamd_config:register_dependency('SETTINGS_APPLY', sym_name)
  end
end

local set_section = rspamd_config:get_all_opt("settings")
require("lua_dynconf").register_static("settings", set_section)

if set_section and set_section[1] and type(set_section[1]) == "string" then
  -- Just a map of ucl
  local map_attrs = {
    url = set_section[1],
    description = "settings map",
    callback = process_settings_map,
    opaque_data = true
  }
  if not rspamd_config:add_map(map_attrs) then
    rspamd_logger.errx(rspamd_config, 'cannot load settings from %s', set_section)
  end
elseif set_section and type(set_section) == "table" then
  settings_map_pool = rspamd_mempool.create()
  -- We need to check this table and register static symbols first
  -- Postponed settings init is needed to ensure that all symbols have been
  -- registered BEFORE settings plugin. Otherwise, we can have inconsistent settings expressions
  fun.each(function(_, elt)
    if elt.register_symbols then
      for k, v in pairs(elt.register_symbols) do
        local rtb = {
          type = 'virtual',
          parent = module_sym_id,
        }
        if type(k) == 'number' and type(v) == 'string' then
          rtb.name = v
        elseif type(k) == 'string' then
          rtb.name = k
          if type(v) == 'table' then
            for kk, vv in pairs(v) do
              -- Enrich table wih extra values
              rtb[kk] = vv
            end
          end
        end
        rspamd_config:register_symbol(rtb)
      end
    end
    if elt.apply and elt.apply.symbols then
      -- Register virtual symbols
      for k, v in pairs(elt.apply.symbols) do
        local rtb = {
          type = 'virtual',
          parent = module_sym_id,
        }
        if type(k) == 'number' and type(v) == 'string' then
          rtb.name = v
        elseif type(k) == 'string' then
          rtb.name = k
        end
        rspamd_config:register_symbol(rtb)
      end
    end
  end,
  -- Include only settings, exclude all maps
      fun.filter(
          function(_, elt)
            if type(elt) == "table" then
              return true
            end
            return false
          end, set_section)
  )

  rspamd_config:add_post_init(function()
    process_settings_table(set_section, true, settings_map_pool, true)
  end, 100)
end

rspamd_config:add_config_unload(function()
  if settings_map_pool then
    settings_map_pool:destroy()
  end
end)
