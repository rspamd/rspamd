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

-- Policy over the scan identity: tells with symbols of no weight what the
-- connect stage has made of a scan when that is not one tenant, and carries
-- out `identity.on_error = "defer"`.
--
-- The identity itself is resolved by the core before any symbol runs (see
-- the `identity` section and `lua_identity`). This module only reads it. It
-- has no section of its own: it is configured by, and enabled with, the
-- `identity` section, and it works when that has connectors or a directory.

local N = 'identity'

local rspamd_logger = require "rspamd_logger"
local lua_util = require "lua_util"

if confighelp then
  rspamd_config:add_example(nil, N,
      "Scan identity: who a scan is for. The module adds symbols for scans that " ..
          "have not one owner and defers scans whose identity could not be resolved",
      [[
  identity {
    # What to do with a scan whose identity is an error (the directory has
    # failed or has not answered in time): "neutral" goes on with the base
    # policy, "defer" asks the client to come again (a soft reject)
    on_error {
      inbound = "neutral";
      outbound = "defer";
    }
  }
  ]])

  return
end

-- Symbols, by what they tell. Options are counts and never names: who the
-- tenants of a scan are is written to the log only.
local symbols = {
  cross = {
    name = 'IDENTITY_CROSS',
    description = 'Recipients belong to several tenants, or to a tenant and to nobody',
  },
  unresolved = {
    name = 'IDENTITY_UNRESOLVED',
    description = 'The identity directory has no owner for the scan',
  },
  ambiguous = {
    name = 'IDENTITY_AMBIGUOUS',
    description = 'The identity directory or the request contradicts itself about the owner of the scan',
  },
  error = {
    name = 'IDENTITY_ERROR',
    description = 'The identity of the scan could not be resolved: the directory has failed',
  },
  sender_mismatch = {
    name = 'IDENTITY_SENDER_MISMATCH',
    description = 'The envelope sender is of a domain that another tenant owns',
  },
}

local defer_message = 'Try again later'

if type(rspamd_config.get_identity_options) ~= 'function' then
  lua_util.disable_module(N, 'config')

  return
end

local options = rspamd_config:get_identity_options()

if options.connectors == 0 and not options.directory and not options.resolver then
  -- A plain install: every identity is implicit and there is nothing to tell
  rspamd_logger.infox(rspamd_config, 'the identity section has neither connectors nor a directory, ' ..
      'the policy symbols are not needed')
  lua_util.disable_module(N, 'config')

  return
end

local function identity_check(task)
  local id = task:get_identity()
  local status = id.status

  if status == 'cross' then
    task:insert_result(symbols.cross.name, 1.0,
        { string.format('tenants=%d', id.n_tenants), string.format('unowned=%d', id.n_unowned) })
  elseif status == 'unresolved' then
    if id.n_unowned > 0 then
      task:insert_result(symbols.unresolved.name, 1.0, string.format('unowned=%d', id.n_unowned))
    else
      task:insert_result(symbols.unresolved.name, 1.0)
    end
  elseif status == 'ambiguous' then
    task:insert_result(symbols.ambiguous.name, 1.0)
  elseif status == 'error' then
    task:insert_result(symbols.error.name, 1.0)

    if options.on_error[id.lane] == 'defer' then
      lua_util.debugm(N, task, 'the identity is an error on the %s lane: defer', id.lane)
      task:set_pre_result('soft reject', defer_message, N)
    end
  end

  if id.flags.sender_mismatch then
    task:insert_result(symbols.sender_mismatch.name, 1.0)
  end
end

-- After the settings are applied, so that they can switch the symbols off,
-- and before everything that is not worth doing for a scan that is deferred
local id = rspamd_config:register_symbol({
  name = 'IDENTITY_CHECK',
  type = 'prefilter',
  priority = lua_util.symbols_priorities.high,
  flags = 'empty,nostat,explicit_disable,ignore_passthrough',
  group = N,
  callback = identity_check,
})

for _, sym in pairs(symbols) do
  rspamd_config:register_symbol({
    name = sym.name,
    type = 'virtual',
    parent = id,
    score = 0.0,
    group = N,
    description = sym.description,
    flags = 'empty,nostat,explicit_disable,ignore_passthrough',
  })
end
