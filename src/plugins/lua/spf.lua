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

local N = "spf"
local lua_util = require "lua_util"
local rspamd_spf = require "rspamd_spf"
local bit = require "bit"
local rspamd_logger = require "rspamd_logger"
local dynconf = require "lua_dynconf"

if confighelp then
  rspamd_config:add_example(nil, N,
      'Performs SPF checks',
      [[
spf {
  # Enable module
  enabled = true
  # Number of elements in the cache of parsed SPF records
  spf_cache_size = 2048;
  # Default max expire for an element in this cache
  spf_cache_expire = 1d;
  # Whitelist IPs from checks
  whitelist = "/path/to/some/file";
  # Maximum number of recursive DNS subrequests (e.g. includes chanin length),
  # 0 disables the limit but the chain is still capped at 64 levels
  max_dns_nesting = 10;
  # Maximum count of DNS requests per record
  max_dns_requests = 30;
  # Maximum count of address requests spawned by all mx/ptr elements in a record
  max_dns_expansions = 100;
  # Minimum TTL enforced for all elements in SPF records
  min_cache_ttl = 5min;
  # Disable all IPv6 lookups
  disable_ipv6 = false;
  # Use IP address from a received header produced by this relay (using by attribute)
  external_relay = ["192.168.1.1"];
}
  ]])
  return
end

local settings = {
  spf_cache_size = 2048,
  max_dns_nesting = 10,
  max_dns_requests = 30,
  max_dns_expansions = 100,
  whitelist = nil,
  min_cache_ttl = 60 * 5,
  disable_ipv6 = false,
  symbols = {
    fail = "R_SPF_FAIL",
    softfail = "R_SPF_SOFTFAIL",
    neutral = "R_SPF_NEUTRAL",
    allow = "R_SPF_ALLOW",
    dnsfail = "R_SPF_DNSFAIL",
    permfail = "R_SPF_PERMFAIL",
    na = "R_SPF_NA",
    plusall = "R_SPF_PLUSALL",
  },
  external_relay = nil,
}

local opts = rspamd_config:get_all_opt(N)
local auth_and_local_conf = lua_util.config_check_local_or_authed(rspamd_config, N,
    false, false)

-- No schema: options such as whitelist/external_relay accept several types (map definitions).
-- Nothing is dynamic: symbol names are registered once and the rest is consumed at load.
local dyn_settings, dyn_err = dynconf.register(N, {
  defaults = settings,
  opts = opts or false,
  dynamic = {},
})
if not dyn_settings then
  rspamd_logger.errx(rspamd_config, 'cannot register settings for %s: %s', N, dyn_err)
  lua_util.disable_module(N, 'config')
  return
end
settings = dyn_settings

-- Received-based relay selection needs the message even if map loading fails.
local replay_enabled = not settings.external_relay

local function spf_skip_reason(task, ip)
  if ip then
    if settings.whitelist and settings.whitelist:get_key(ip) then
      return 'whitelist'
    end

    if lua_util.is_skip_local_or_authed(task, auth_and_local_conf, ip) then
      return 'local_or_authed'
    end
  end

  return false
end

local function spf_identity(task, ip)
  local from = task:get_from({ 'smtp', 'orig' })

  return {
    ip = ip and tostring(ip) or false,
    sender = from and from[1] and from[1].addr or false,
    helo = task:get_helo() or false,
    skip = spf_skip_reason(task, ip),
    result = false,
    record = false,
  }
end

local function spf_count_check(task)
  -- Preserve the legacy contribution even without an IP; whitelist and
  -- local/authenticated skips contribute nothing. DKIM owns its own increment.
  local mpool = task:get_mempool()
  local dmarc_checks = mpool:get_variable('dmarc_checks', 'double') or 0
  mpool:set_variable('dmarc_checks', dmarc_checks + 1)
end

local spf_results = {
  pass = true,
  fail = true,
  softfail = true,
  neutral = true,
  temperror = true,
  permerror = true,
  none = true,
}

local function spf_replay_callback(task, facts)
  local saved = facts.spf

  if type(saved) ~= 'table' or
      (saved.result ~= false and
          (type(saved.result) ~= 'string' or not spf_results[saved.result])) or
      (saved.record ~= false and
          (type(saved.record) ~= 'string' or saved.record:find('%z'))) then
    return false
  end

  local current = spf_identity(task, task:get_from_ip())

  for _, key in ipairs({ 'ip', 'sender', 'helo', 'skip' }) do
    if saved[key] ~= current[key] then
      return false
    end
  end

  if (saved.skip or not saved.ip) and (saved.result or saved.record) then
    return false
  end

  -- Validation is complete. Restore only SPF's contribution, before the
  -- scheduler releases DMARC, reputation and fuzzy dependencies.
  local mpool = task:get_mempool()

  if saved.result then
    mpool:set_variable('spf_result', saved.result)
  end

  if saved.record then
    mpool:set_variable('spf_record', saved.record)
  end

  if not saved.skip then
    spf_count_check(task)
  end

  return true
end

local function spf_check_callback(task)

  local ip

  if settings.external_relay then
    -- Search received headers to get header produced by an external relay
    local rh = task:get_received_headers() or {}
    local found = false

    for i, hdr in ipairs(rh) do
      if hdr.real_ip and settings.external_relay:get_key(hdr.real_ip) then
        -- We can use the next header as a source of IP address
        if rh[i + 1] then
          local nhdr = rh[i + 1]
          lua_util.debugm(N, task, 'found external relay %s at received header number %s -> %s',
              settings.external_relay, i, nhdr.real_ip)

          if nhdr.real_ip then
            ip = nhdr.real_ip
            found = true
          end
        end

        break
      end
    end

    if not found then
      ip = task:get_from_ip()
      rspamd_logger.warnx(task,
          "cannot find external relay for SPF checks in received headers; use the original IP: %s",
          tostring(ip))
    end
  else
    ip = task:get_from_ip()
  end

  local evidence = spf_identity(task, ip)

  local function save_evidence()
    if replay_enabled then
      task:set_check_fact('spf', evidence)
    end
  end

  -- Publish the policy result so that other modules (e.g. fuzzy_check) can use
  -- it without matching our symbol names, which are configurable
  local function publish_result(res)
    if res then
      task:get_mempool():set_variable('spf_result', res)
      evidence.result = res
    end
  end

  local function flag_to_symbol(fl)
    if bit.band(fl, rspamd_spf.flags.temp_fail) ~= 0 then
      publish_result('temperror')
      return settings.symbols.dnsfail
    elseif bit.band(fl, rspamd_spf.flags.plusall) ~= 0 then
      publish_result('pass')
      return settings.symbols.plusall
    elseif bit.band(fl, rspamd_spf.flags.perm_fail) ~= 0 then
      publish_result('permerror')
      return settings.symbols.permfail
    elseif bit.band(fl, rspamd_spf.flags.na) ~= 0 then
      publish_result('none')
      return settings.symbols.na
    end

    return 'SPF_UNKNOWN'
  end

  local function policy_decode(res)
    if res == rspamd_spf.policy.fail then
      publish_result('fail')
      return settings.symbols.fail, '-'
    elseif res == rspamd_spf.policy.pass then
      publish_result('pass')
      return settings.symbols.allow, '+'
    elseif res == rspamd_spf.policy.soft_fail then
      publish_result('softfail')
      return settings.symbols.softfail, '~'
    elseif res == rspamd_spf.policy.neutral then
      publish_result('neutral')
      return settings.symbols.neutral, '?'
    end

    return 'SPF_UNKNOWN', '?'
  end

  local function spf_resolved_cb(record, flags, err)
    lua_util.debugm(N, task, 'got spf results: %s flags, %s err',
        flags, err)

    if record then
      local result, flag_or_policy, error_or_addr = record:check_ip(ip)

      lua_util.debugm(N, task,
          'checked ip %s: result=%s, flag_or_policy=%s, error_or_addr=%s',
          ip, flags, err, error_or_addr)

      if result then
        local sym, code = policy_decode(flag_or_policy)
        local opt = string.format('%s%s', code, error_or_addr.str or '???')

        if bit.band(flags, rspamd_spf.flags.cached) ~= 0 then
          opt = opt .. ':c'
          rspamd_logger.infox(task,
              "use cached record for %s (0x%s) in LRU cache for %s seconds",
              record:get_domain(),
              record:get_digest(),
              record:get_ttl() - math.floor(task:get_timeval(true) -
                  record:get_timestamp()));
        end

        task:insert_result(sym, 1.0, opt)
      else
        local sym = flag_to_symbol(flag_or_policy)
        task:insert_result(sym, 1.0, error_or_addr)
      end
    else
      local sym = flag_to_symbol(flags)
      task:insert_result(sym, 1.0, err)
    end

    evidence.record = task:get_mempool():get_variable('spf_record') or false
    save_evidence()
  end

  if ip then
    if evidence.skip == 'whitelist' then
      rspamd_logger.infox(task, 'whitelisted SPF checks from %s',
          tostring(ip))
      save_evidence()
      return
    end

    if evidence.skip == 'local_or_authed' then
      rspamd_logger.infox(task, 'skip SPF checks for local networks and authorized users')
      save_evidence()
      return
    end

    -- The address checked may come from a relay: the record is resolved for it
    rspamd_spf.resolve(task, spf_resolved_cb, ip)
  else
    lua_util.debugm(N, task, "spf checks are not possible as no source IP address is defined")
    save_evidence()
  end

  spf_count_check(task)
end

-- Register all symbols and init rspamd_spf library
rspamd_spf.config(settings)
local sym_id = rspamd_config:register_symbol {
  name = 'SPF_CHECK',
  type = 'callback',
  flags = 'fine,empty',
  groups = { 'policies', 'spf' },
  score = 0.0,
  callback = spf_check_callback,
  required_inputs = replay_enabled and { 'connection', 'helo', 'sender' } or { 'eom' },
  replay_version = replay_enabled and 1 or nil,
  replay_callback = replay_enabled and spf_replay_callback or nil,
  -- We can merely estimate timeout here, as it is possible to construct an SPF record that would cause
  -- many DNS requests. But we won't like to set the maximum value for that all the time, as
  -- the majority of requests will typically have 1-4 subrequests
  augmentations = { string.format("timeout=%f", rspamd_config:get_dns_timeout() * 4 or 0.0) },
}

require('lua_multistage').register_connection_consumer(rspamd_config, 'SPF_CHECK')

if settings.whitelist then
  local lua_maps = require "lua_maps"

  settings.whitelist = lua_maps.map_add_from_ucl(settings.whitelist,
      "radix", "SPF whitelist map")
end

if settings.external_relay then
  local lua_maps = require "lua_maps"

  settings.external_relay = lua_maps.map_add_from_ucl(settings.external_relay,
      "radix", "External IP SPF map")
end

for _, sym in pairs(settings.symbols) do
  rspamd_config:register_symbol {
    name = sym,
    type = 'virtual',
    parent = sym_id,
    groups = { 'policies', 'spf' },
  }
end
