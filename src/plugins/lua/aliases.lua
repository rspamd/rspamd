--[[
Copyright (c) 2025, Vsevolod Stakhov <vsevolod@rspamd.com>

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
-- @module aliases
-- Tags of addresses, the lane of a scan and the opt-in rewrite of addresses
--
-- This plugin:
-- - Tells the tags of the sender and of the recipients (TAGGED_FROM,
--   TAGGED_RCPT): what the canonical form of a mailbox leaves out
-- - Tells the lane of a scan (LOCAL_INBOUND, LOCAL_OUTBOUND), which the
--   scan identity has decided: see the `identity` section
-- - When asked to (`apply_to_smtp`, `apply_to_mime`; off by default),
--   rewrites the addresses of a message in place: plus-addressing and
--   Gmail-specific rules, then alias tables (Unix, virtual, inline).
--   The settings module and the scan identity do not need that rewrite:
--   they compare canonical forms of the addresses as they were received
--]]

local rspamd_logger = require "rspamd_logger"
local lua_util = require "lua_util"
local lua_aliases = require "lua_aliases"
local dynconf = require "lua_dynconf"

local N = "aliases"

if confighelp then
  rspamd_config:add_example(nil, N,
    "Tags of addresses, the lane of a scan and the opt-in rewrite of addresses",
    [[
aliases {
	enabled = true;

#Unix aliases
	system_aliases = "/etc/aliases";

#Virtual aliases
	virtual_aliases = "/etc/postfix/virtual";

#Rewrite the addresses of the envelope and of the headers through the
#service rules and the alias tables (off by default)
	apply_to_smtp = true;
	apply_to_mime = true;

#Options
	max_recursion_depth = 10;
	enable_gmail_rules = true;
	enable_plus_aliases = true;
}
]])
  return
end

-- Options that are gone and what to tell whoever still sets them
local no_internal_mail = 'there is no INTERNAL_MAIL symbol any more: a scan ' ..
    'is either of the inbound or of the outbound lane'
local expand_multiple_gone = 'an alias with several targets is resolved to ' ..
    'the first one, as it always was'
local removed_options = {
  { 'local_domains', 'LOCAL_INBOUND and LOCAL_OUTBOUND tell the lane of the ' ..
      'scan identity now (see the `identity` section), no list of domains is needed' },
  { 'symbol_internal_mail', no_internal_mail },
  { 'score_internal_mail', no_internal_mail },
  { 'expand_multiple', expand_multiple_gone },
}

-- Configuration
local settings = {
  enabled = true,

  --Backend configurations
  system_aliases = nil,
  virtual_aliases = nil,
  rspamd_aliases = nil,

  --Resolution options
  max_recursion_depth = 10,
  track_chain = false,

  --Application scope: the rewrite of addresses is an opt-in
  apply_to_mime = false,
  apply_to_smtp = false,

  --Service - specific rules
  enable_gmail_rules = true,
  enable_plus_aliases = true,

  --Symbol names
  symbol_local_inbound = 'LOCAL_INBOUND',
  symbol_local_outbound = 'LOCAL_OUTBOUND',
  symbol_alias_resolved = 'ALIAS_RESOLVED',
  symbol_tagged_from = 'TAGGED_FROM',
  symbol_tagged_rcpt = 'TAGGED_RCPT',

  --Symbol scores
  score_local_inbound = 0.0,
  score_local_outbound = 0.0,
  score_alias_resolved = 0.0,
  score_tagged_from = 0.0,
  score_tagged_rcpt = 0.0,
}

--- Helper to update address fields after resolution
-- @param addr address table
-- @param new_user new user part
-- @param new_domain new domain part
local function set_addr(addr, new_user, new_domain)
  if new_user then
    addr.user = new_user
  end
  if new_domain then
    addr.domain = new_domain
  end

  -- Only update if we have both user and domain as non-empty strings
  if addr.user and addr.user ~= '' and addr.domain and addr.domain ~= '' then
    addr.addr = string.format('%s@%s', addr.user, addr.domain)

    if addr.name and #addr.name > 0 then
      addr.raw = string.format('"%s" <%s>', addr.name, addr.addr)
    else
      addr.raw = string.format('<%s>', addr.addr)
    end
  else
    -- Invalid address - don't modify
    lua_util.debugm(N, rspamd_config,
        'set_addr: invalid address user=%s domain=%s, not modifying',
        addr.user or 'nil', addr.domain or 'nil')
  end
end

-- The addresses as they were received
local wire_flavours = {
  { 'smtp', 'orig' },
  { 'mime', 'orig' },
}

--- Collects the tags of the sender and of the recipients, envelope and
-- headers alike. The tags are what the canonical form of a mailbox leaves
-- out (see the `identity` section); the addresses are read as they were
-- received, whether anything gets rewritten or not
-- @param task rspamd task
-- @param tagged_from list to add the tags of the sender to
-- @param tagged_rcpt list to add the tags of the recipients to
local function collect_tags(task, tagged_from, tagged_rcpt)
  local function add(dst, addr)
    local tags = lua_aliases.mailbox_tags(addr, rspamd_config)

    if tags then
      for _, t in ipairs(tags) do
        dst[#dst + 1] = t
      end
    end
  end

  for _, flavour in ipairs(wire_flavours) do
    local from = task:get_from(flavour)
    if from and from[1] then
      add(tagged_from, from[1])
    end

    for _, rcpt in ipairs(task:get_recipients(flavour) or {}) do
      add(tagged_rcpt, rcpt)
    end
  end
end

--- Process aliases callback (prefilter)
local function aliases_callback(task)
  local resolve_opts = {
    max_depth = settings.max_recursion_depth,
    track_chain = settings.track_chain,
    expand_multiple = false, -- Don't expand in simple resolution
  }

  local alias_resolved = false
  local tagged_from = {}
  local tagged_rcpt = {}

  -- Before anything is rewritten
  if settings.enable_gmail_rules or settings.enable_plus_aliases then
    collect_tags(task, tagged_from, tagged_rcpt)
  end

  --- Check and resolve From address
  -- The From address is the sender's identity: SPF, DKIM and DMARC all key on
  -- its domain, so only the local part may be rewritten here; any rewrite that
  -- would change the domain is discarded
  -- @param addr_type 'smtp' or 'mime'
  local function check_from(addr_type)
    if not task:has_from(addr_type) then
      return
    end

    local addr = task:get_from(addr_type)[1]
    local original_domain = addr.domain
    local modified = false

    local function same_domain(domain)
      return domain and original_domain and
          domain:lower() == original_domain:lower()
    end

    -- Apply service-specific rules (Gmail, plus-aliases)
    if settings.enable_gmail_rules or settings.enable_plus_aliases then
      local nu, _, nd = lua_aliases.apply_service_rules(addr)

      if nd and not same_domain(nd) then
        lua_util.debugm(N, task, 'refuse to rewrite %s from domain: %s -> %s',
            addr_type, original_domain, nd)
        nd = nil
      end

      if nu or nd then
        set_addr(addr, nu, nd)
        modified = true
      end
    end

    -- Resolve through alias system
    local canonical = lua_aliases.resolve_address(addr, resolve_opts)
    if canonical and canonical:lower() ~= addr.addr:lower() then
      -- Update address
      local user, domain = canonical:match('^([^@]+)@(.+)$')
      if user and domain then
        if same_domain(domain) then
          set_addr(addr, user, domain)
          modified = true
        else
          lua_util.debugm(N, task, 'refuse to resolve %s from %s -> %s: domain change',
              addr_type, addr.addr, canonical)
        end
      end
    end

    -- Update in task
    if modified then
      task:set_from(addr_type, addr, 'alias')
      alias_resolved = true
    end
  end

  --- Check and resolve recipients
  -- @param addr_type 'smtp' or 'mime'
  local function check_rcpt(addr_type)
    if not task:has_recipients(addr_type) then
      return
    end

    local modified = false
    local addrs = task:get_recipients(addr_type)

    for _, addr in ipairs(addrs) do
      local original_addr = addr.addr

      -- Apply service-specific rules
      if settings.enable_gmail_rules or settings.enable_plus_aliases then
        local nu, _, nd = lua_aliases.apply_service_rules(addr)
        if nu or nd then
          set_addr(addr, nu, nd)
          modified = true
          alias_resolved = true
        end
      end

      -- Resolve through alias system
      local canonical = lua_aliases.resolve_address(addr, resolve_opts)
      if canonical and canonical:lower() ~= original_addr:lower() then
        -- Update address
        local user, domain = canonical:match('^([^@]+)@(.+)$')
        if user and domain then
          set_addr(addr, user, domain)
          modified = true
          alias_resolved = true
        end
      end
    end

    -- Update in task
    if modified then
      task:set_recipients(addr_type, addrs, 'alias')
    end
  end

  -- Process SMTP addresses
  if settings.apply_to_smtp then
    check_from('smtp')
    check_rcpt('smtp')
  end

  -- Process MIME addresses
  if settings.apply_to_mime then
    check_from('mime')
    check_rcpt('mime')
  end

  -- Insert tagging symbols
  if #tagged_from > 0 then
    task:insert_result(settings.symbol_tagged_from, 1.0, tagged_from)
  end

  if #tagged_rcpt > 0 then
    task:insert_result(settings.symbol_tagged_rcpt, 1.0, tagged_rcpt)
  end

  -- The lane of the scan identity: the transport or a trusted credential has
  -- decided it before any symbol, addresses take no part
  local lane = task:get_lane()
  if lane == 'inbound' then
    task:insert_result(settings.symbol_local_inbound, 1.0)
  elseif lane == 'outbound' then
    task:insert_result(settings.symbol_local_outbound, 1.0)
  end

  -- Insert alias resolution symbol
  if alias_resolved then
    task:insert_result(settings.symbol_alias_resolved, 1.0)
  end
end

-- Module initialization
local opts = rspamd_config:get_all_opt(N)
if opts then
  local dyn_settings, dyn_err = dynconf.register(N, {
    defaults = settings,
    opts = opts,
    dynamic = {
      'max_recursion_depth',
      'track_chain',
      'enable_gmail_rules',
      'enable_plus_aliases',
      'apply_to_smtp',
      'apply_to_mime',
      -- Gone, but it was dynamic: an override that was stored for it is
      -- taken and does nothing. Were the path refused, the whole stored
      -- update of the module would be, with the options that still count
      'expand_multiple',
    },
    on_change = function(_, changed)
      for _, path in ipairs(changed or {}) do
        if path == 'expand_multiple' then
          rspamd_logger.warnx(rspamd_config, 'dynamic option `expand_multiple` of ' ..
              'the %s module is ignored: %s', N, expand_multiple_gone)
        end
      end
    end,
  })
  if not dyn_settings then
    rspamd_logger.errx(rspamd_config, 'cannot configure %s: %s', N, dyn_err)
    lua_util.disable_module(N, 'config')
    return
  end
  settings = dyn_settings

  for _, removed in ipairs(removed_options) do
    if opts[removed[1]] ~= nil then
      rspamd_logger.warnx(rspamd_config, 'option `%s` of the %s module is ' ..
          'ignored: %s', removed[1], N, removed[2])
    end
  end

  if settings.enabled then
    -- Initialize lua_aliases library
    local init_opts = {
      system_aliases = settings.system_aliases,
      virtual_aliases = settings.virtual_aliases,
      rspamd_aliases = settings.rspamd_aliases,
    }

    local success = lua_aliases.init(rspamd_config, init_opts)
    if not success then
      rspamd_logger.errx(rspamd_config, 'failed to initialize lua_aliases')
      return
    end

    -- Register prefilter callback
    local id = rspamd_config:register_symbol({
      name = 'ALIASES_CHECK',
      type = 'prefilter',
      callback = aliases_callback,
      priority = lua_util.symbols_priorities.top + 1,
      flags = 'nice,explicit_disable',
      group = 'aliases',
    })

    -- Register classification symbols
    rspamd_config:register_symbol({
      name = settings.symbol_local_inbound,
      type = 'virtual',
      parent = id,
      score = settings.score_local_inbound,
      description = 'Scan of the inbound lane',
      group = 'aliases',
    })

    rspamd_config:register_symbol({
      name = settings.symbol_local_outbound,
      type = 'virtual',
      parent = id,
      score = settings.score_local_outbound,
      description = 'Scan of the outbound lane',
      group = 'aliases',
    })

    rspamd_config:register_symbol({
      name = settings.symbol_alias_resolved,
      type = 'virtual',
      parent = id,
      score = settings.score_alias_resolved,
      description = 'Address was resolved through aliases',
      group = 'aliases',
    })

    rspamd_config:register_symbol({
      name = settings.symbol_tagged_from,
      type = 'virtual',
      parent = id,
      score = settings.score_tagged_from,
      description = 'From address has plus-tags',
      group = 'aliases',
    })

    rspamd_config:register_symbol({
      name = settings.symbol_tagged_rcpt,
      type = 'virtual',
      parent = id,
      score = settings.score_tagged_rcpt,
      description = 'Recipient has plus-tags',
      group = 'aliases',
    })

    if not (settings.apply_to_smtp or settings.apply_to_mime) and
        (settings.system_aliases or settings.virtual_aliases or settings.rspamd_aliases) then
      -- What an installation that relied on the old default has to hear
      rspamd_logger.warnx(rspamd_config, 'alias tables are configured, but ' ..
          'addresses are not rewritten unless `apply_to_smtp` or ' ..
          '`apply_to_mime` is set: the rewrite is off by default now')
    end

    rspamd_logger.infox(rspamd_config, 'aliases plugin enabled')
  else
    rspamd_logger.infox(rspamd_config, 'aliases plugin disabled')
  end
end
