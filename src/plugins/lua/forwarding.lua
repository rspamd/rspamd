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

-- luacheck: globals rspamd_config confighelp

--[[[
-- @module forwarding
-- Detects messages that a mailbox provider or a forwarding service has
-- passed on: FWD_GOOGLE, FWD_YANDEX, FWD_MAILRU, FWD_SRS, FWD_SIEVE,
-- FWD_CPANEL and FORWARDED, all of the group `forwarding`.
--
-- The detectors look at the addresses as they were received: when another
-- module has rewritten addresses (the opt-in rewrite of the `aliases`
-- module), they read the original ones.
--]]

local rspamd_util = require "rspamd_util"
local lua_util = require "lua_util"

local N = "forwarding"

if confighelp then
  rspamd_config:add_example(nil, N,
      "Detects forwarded messages (the symbols of the group `forwarding`)",
      [[
forwarding {
  # The detectors have no options: the module is either enabled or not
  enabled = true;
}
]])
  return
end

-- The addresses as they were received
local smtp_wire = { 'smtp', 'orig' }
local mime_wire = { 'mime', 'orig' }

--- Check for Google forwarding (VERP-based)
local function check_fwd_google(task)
  if not (task:has_from(1) and task:has_recipients(1)) then
    return false
  end
  local envfrom = task:get_from(smtp_wire)
  local envrcpts = task:get_recipients(smtp_wire)
  if #envrcpts > 1 then
    return false
  end
  local rcpt = envrcpts[1].addr:lower()
  local verp = rcpt:gsub('@', '=')
  local ef_user = envfrom[1].user:lower()
  if ef_user:find('+caf_=' .. verp, 1, true) then
    local _, _, user = ef_user:find('^(.+)+caf_=')
    if user then
      user = user .. '@' .. envfrom[1].domain
      return true, 'google', user
    end
  end
  return false
end

--- Check for Yandex forwarding
local function check_fwd_yandex(task)
  if not (task:has_from(1) and task:has_recipients(1)) then
    return false
  end
  local hostname = task:get_hostname()
  if hostname and hostname:lower():find('%.yandex%.[a-z]+$') then
    if task:has_header('X-Yandex-Forward') then
      return true, 'yandex'
    end
  end
  return false
end

--- Check for Mail.ru forwarding
local function check_fwd_mailru(task)
  if not (task:has_from(1) and task:has_recipients(1)) then
    return false
  end
  local hostname = task:get_hostname()
  if hostname and hostname:lower():find('%.mail%.ru$') then
    if task:has_header('X-MailRu-Forward') then
      return true, 'mailru'
    end
  end
  return false
end

--- Check for SRS (Sender Rewriting Scheme) forwarding
local function check_fwd_srs(task)
  if not (task:has_from(1) and task:has_recipients(1)) then
    return false
  end
  local envfrom = task:get_from(smtp_wire)
  local envrcpts = task:get_recipients(smtp_wire)
  if #envrcpts > 1 then
    return false
  end
  -- The recipient is looked for as it is written: it is no pattern
  local srs = '=' .. envrcpts[1].domain:lower() ..
      '=' .. envrcpts[1].user:lower()
  if envfrom[1].user:lower():find('^srs[01]=') and
      envfrom[1].user:lower():find(srs, 1, true) then
    return true, 'srs'
  end
  return false
end

--- Check for Sieve forwarding
local function check_fwd_sieve(task)
  if not (task:has_from(1) and task:has_recipients(1)) then
    return false
  end
  local envfrom = task:get_from(smtp_wire)
  local envrcpts = task:get_recipients(smtp_wire)
  if #envrcpts > 1 then
    return false
  end
  if envfrom[1].user:lower():find('^srs[01]=') then
    if task:has_header('X-Sieve-Redirected-From') then
      return true, 'sieve'
    end
  end
  return false
end

--- Check for cPanel forwarding
local function check_fwd_cpanel(task)
  if not (task:has_from(1) and task:has_recipients(1)) then
    return false
  end
  local envfrom = task:get_from(smtp_wire)
  local envrcpts = task:get_recipients(smtp_wire)
  if #envrcpts > 1 then
    return false
  end
  if envfrom[1].user:lower():find('^srs[01]=') then
    local rewrite_hdr = task:get_header('From-Rewrite')
    if rewrite_hdr and rewrite_hdr:find('forwarded message') then
      return true, 'cpanel'
    end
  end
  return false
end

--- Check for generic forwarding (Received headers analysis)
local function check_fwd_generic(task)
  local function normalize_addr(addr)
    addr = string.match(addr, '^<?([^>]*)>?$') or addr
    local cap, _, domain = string.match(addr, '^([^%+][^%+]*)(%+[^@]*)@(.*)$')
    if cap then
      addr = string.format('%s@%s', cap, domain)
    end
    return addr
  end

  if not task:has_recipients(1) or not task:has_recipients(2) then
    return false
  end
  local envrcpts = task:get_recipients(smtp_wire)
  if #envrcpts > 1 then
    return false
  end
  local has_list_unsub = task:has_header('List-Unsubscribe')
  local to = task:get_recipients(mime_wire)
  local matches = 0
  local rcvds = task:get_received_headers()

  if rcvds then
    for _, rcvd in ipairs(rcvds) do
      local addr = rcvd['for']
      if addr then
        addr = normalize_addr(addr)
        matches = matches + 1
        if not rspamd_util.strequal_caseless(addr, envrcpts[1].addr) then
          if matches < 2 and has_list_unsub and to and rspamd_util.strequal_caseless(to[1].addr, addr) then
            return false
          else
            return true, 'generic', addr
          end
        end
        return false
      end
    end
  end
  return false
end

-- The specific kinds first, the generic one (the most expensive) last
local detectors = {
  check_fwd_google,
  check_fwd_yandex,
  check_fwd_mailru,
  check_fwd_srs,
  check_fwd_sieve,
  check_fwd_cpanel,
  check_fwd_generic,
}

--- Detect forwarding: the first detector that matches decides
-- @param task rspamd task
-- @return detected (boolean), forwarding_type (string), additional_info (string or nil)
local function detect_forwarding(task)
  for _, detector in ipairs(detectors) do
    local detected, fwd_type, info = detector(task)
    if detected then
      return detected, fwd_type, info
    end
  end

  return false
end

-- What each kind inserts; `info` says that the detail goes to the options
local symbols = {
  google = {
    name = 'FWD_GOOGLE',
    description = 'Message was forwarded by Google',
    info = true,
  },
  yandex = {
    name = 'FWD_YANDEX',
    description = 'Message was forwarded by Yandex',
  },
  mailru = {
    name = 'FWD_MAILRU',
    description = 'Message was forwarded by Mail.ru',
  },
  srs = {
    name = 'FWD_SRS',
    description = 'Message was forwarded using Sender Rewriting Scheme (SRS)',
  },
  sieve = {
    name = 'FWD_SIEVE',
    description = 'Message was forwarded using Sieve',
  },
  cpanel = {
    name = 'FWD_CPANEL',
    description = 'Message was forwarded using cPanel',
  },
  generic = {
    name = 'FORWARDED',
    description = 'Message was forwarded',
    info = true,
  },
}
-- The order of registration
local kinds = { 'google', 'yandex', 'mailru', 'srs', 'sieve', 'cpanel', 'generic' }

local function forwarding_callback(task)
  local detected, fwd_type, fwd_info = detect_forwarding(task)

  if not detected then
    return
  end

  local sym = symbols[fwd_type]

  if sym.info then
    task:insert_result(sym.name, 1.0, fwd_info or '')
  else
    task:insert_result(sym.name, 1.0)
  end

  lua_util.debugm(N, task, 'detected forwarding: %s', fwd_type)
end

-- The same place in the scan as the detectors had inside the `aliases`
-- module: a prefilter above the settings, not stopped by a list of enabled
-- symbols
local id = rspamd_config:register_symbol({
  name = 'FORWARDING_CHECK',
  type = 'prefilter',
  callback = forwarding_callback,
  priority = lua_util.symbols_priorities.top + 1,
  flags = 'nice,explicit_disable',
  group = 'forwarding',
})

for _, kind in ipairs(kinds) do
  local sym = symbols[kind]

  rspamd_config:register_symbol({
    name = sym.name,
    type = 'virtual',
    parent = id,
    score = 0.0,
    description = sym.description,
    group = 'forwarding',
  })
end
