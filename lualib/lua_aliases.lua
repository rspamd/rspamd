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

--[[[
-- @module lua_aliases
-- Email aliases resolution and mailbox identities
--
-- This module provides functionality for:
-- - Parsing Unix-style aliases (/etc/aliases format)
-- - Parsing virtual aliases (Postfix virtual format)
-- - Resolving email addresses through alias chains
-- - Comparing mailboxes by their canonical form (a wrapper over the
--   canonicaliser of the core, `rspamd_util.mailbox_identity`)
--]]

local rspamd_logger = require "rspamd_logger"
local rspamd_util = require "rspamd_util"
local lua_util = require "lua_util"
local lua_maps = require "lua_maps"

local N = "lua_aliases"

local exports = {}

--- Count elements in a table (including hash tables)
-- @param tbl table to count
-- @return number of elements
local function table_length(tbl)
  if not tbl then return 0 end
  local count = 0
  for _ in pairs(tbl) do
    count = count + 1
  end
  return count
end

-- Module state: the alias tables of the opt-in rewrite. Process-wide,
-- filled once by `init`
local function new_state()
  return {
    initialized = false,
    config = nil,
    unix_aliases = {},    -- alias (local part) -> list of targets
    virtual_aliases = {}, -- address -> target
    virtual_map = nil,    -- or a map of the same, see `init`
    rspamd_aliases = {},  -- address -> target or list of targets
  }
end

local module_state = new_state()

-- Forward declarations for parser functions
local parse_unix_aliases
local parse_virtual_aliases

--- Where an alias table comes from
-- @param rspamd_config rspamd config object
-- @param what name of the option, for the log
-- @param config value of the option: a path, `{type = "file", path = ...}`
--   or, where `allow_map` says so, `{type = "map", url = ...}`
-- @param allow_map true if a map can hold this table
-- @return 'file' and the path, 'map' and its definition, or nil (logged)
local function table_source(rspamd_config, what, config, allow_map)
  if type(config) == 'string' then
    return 'file', config
  end

  if type(config) ~= 'table' then
    rspamd_logger.errx(rspamd_config, '%s: a path or a table is expected, got %s',
        what, type(config))
    return nil
  end

  local backend_type = config.type or 'file'

  if backend_type == 'file' then
    if type(config.path) == 'string' then
      return 'file', config.path
    end

    rspamd_logger.errx(rspamd_config, '%s: a file needs a `path`', what)
  elseif backend_type == 'map' then
    if not allow_map then
      -- A map splits a line at the first space, so the keys of a file in
      -- the /etc/aliases format would be `alias:` and nothing would match
      rspamd_logger.errx(rspamd_config, '%s: a map cannot hold a table in the ' ..
          '/etc/aliases format, give the path of the file instead; ' ..
          'the table is not loaded', what)
    elseif config.url or config.urls then
      return 'map', config
    else
      rspamd_logger.errx(rspamd_config, '%s: a map needs an `url`', what)
    end
  elseif backend_type == 'cdb' then
    -- It was accepted and never returned anything: a CDB is asked key by key
    -- with a task, and aliases are resolved without one
    rspamd_logger.errx(rspamd_config, '%s: the cdb backend has been removed ' ..
        '(no lookup in it has ever succeeded), use a file; the table is not loaded',
        what)
  elseif backend_type == 'redis' then
    rspamd_logger.errx(rspamd_config, '%s: Redis is not supported for aliases, ' ..
        'use a file; the table is not loaded', what)
  else
    rspamd_logger.errx(rspamd_config, '%s: unknown backend type %s; ' ..
        'the table is not loaded', what, backend_type)
  end

  return nil
end

--- Initialize the module with configuration
-- @param rspamd_config rspamd config object
-- @param opts configuration options: `system_aliases`, `virtual_aliases`,
--   `rspamd_aliases`
-- @return true on success
local function init(rspamd_config, opts)
  if module_state.initialized then
    rspamd_logger.warnx(rspamd_config, 'lua_aliases already initialized')
    return true
  end

  module_state.config = rspamd_config
  opts = opts or {}

  -- Load system aliases: a file that is read once
  if opts.system_aliases then
    local kind, path = table_source(rspamd_config, 'system_aliases',
        opts.system_aliases, false)

    if kind == 'file' then
      local data = parse_unix_aliases(path)

      if data then
        module_state.unix_aliases = data
        rspamd_logger.infox(rspamd_config, 'loaded %s system aliases from %s',
            table_length(data), path)
      end
    end
  end

  -- Load virtual aliases: a file that is read once, or a map
  if opts.virtual_aliases then
    local kind, src = table_source(rspamd_config, 'virtual_aliases',
        opts.virtual_aliases, true)

    if kind == 'file' then
      local data = parse_virtual_aliases(src)

      if data then
        module_state.virtual_aliases = data
        rspamd_logger.infox(rspamd_config, 'loaded %s virtual aliases from %s',
            table_length(data), src)
      end
    elseif kind == 'map' then
      local map_type = src.map_type or 'hash'
      local map = lua_maps.map_add_from_ucl(src, map_type,
          'aliases map (' .. map_type .. ')')

      if map then
        module_state.virtual_map = map
        rspamd_logger.infox(rspamd_config, 'virtual aliases come from a map (%s)',
            map_type)
      else
        rspamd_logger.errx(rspamd_config, 'cannot create map from config: %s', src)
      end
    end
  end

  -- Load rspamd-specific aliases (always inline)
  if opts.rspamd_aliases then
    if type(opts.rspamd_aliases) == 'table' then
      module_state.rspamd_aliases = opts.rspamd_aliases
      rspamd_logger.infox(rspamd_config, 'loaded %s rspamd aliases from inline config',
        table_length(opts.rspamd_aliases))
    end
  end

  module_state.initialized = true
  return true
end
exports.init = init

--- Parse Unix-style aliases file (/etc/aliases format)
-- Format:
--   alias: target1, target2, ...
--   # Comments
--   continuation lines with backslash \
--
-- @param file_path path to aliases file
-- @return table of aliases {alias -> {targets...}} or nil on error
function parse_unix_aliases(file_path)
  local aliases = {}

  local f, err = io.open(file_path, 'r')
  if not f then
    if module_state.config then
      rspamd_logger.warnx(module_state.config,
        'cannot open aliases file %s: %s', file_path, err)
    end
    return nil
  end

  -- One logical line: `alias: target1, target2, ...`
  local function parse_entry(entry, line_num)
    local alias, targets = entry:match('^%s*([^:]+):%s*(.*)$')

    if not (alias and targets) then
      if module_state.config then
        rspamd_logger.debugm(N, module_state.config,
          'cannot parse line %d in %s: %s', line_num, file_path, entry)
      end
      return
    end

    alias = alias:gsub('%s+$', ''):lower() -- Normalize alias

    -- Split targets by comma
    local target_list = {}
    for raw_target in targets:gmatch('[^,]+') do
      local target = raw_target:gsub('^%s+', ''):gsub('%s+$', '') -- Trim

      -- Special targets are skipped (:include:, |program, /file)
      if not target:match('^:include:') and
          not target:match('^|') and
          not target:match('^/') then
        -- A target with no domain is a local user: it gets the domain of
        -- the address that is being resolved
        table.insert(target_list, target:lower())
      elseif module_state.config then
        rspamd_logger.debugm(N, module_state.config,
          'skipping special target in %s:%d: %s', file_path, line_num, target)
      end
    end

    if #target_list > 0 then
      aliases[alias] = target_list
    end
  end

  local current_line = ""
  local line_num = 0

  for raw_line in f:lines() do
    line_num = line_num + 1

    -- Strip trailing whitespace
    local line = raw_line:gsub('%s+$', '')

    if line:match('\\$') then
      -- A continuation: the entry goes on in the next line
      current_line = current_line .. line:gsub('\\$', '')
    else
      current_line = current_line .. line

      -- Skip empty lines and comments
      if not (current_line:match('^%s*$') or current_line:match('^%s*#')) then
        parse_entry(current_line, line_num)
      end

      current_line = ""
    end
  end

  f:close()
  return aliases
end

exports.parse_unix_aliases = parse_unix_aliases

--- Parse virtual aliases file (Postfix virtual format)
-- Format:
--   user@domain.com target@domain.com
-- A catch-all line (`@domain.com target`) is skipped: an alias is looked up
-- by the whole address only
--
-- @param file_path path to virtual aliases file
-- @return table of aliases {source -> target} or nil on error
function parse_virtual_aliases(file_path)
  local aliases = {}

  local f, err = io.open(file_path, 'r')
  if not f then
    if module_state.config then
      rspamd_logger.warnx(module_state.config,
        'cannot open virtual aliases file %s: %s', file_path, err)
    end
    return nil
  end

  local line_num = 0
  for line in f:lines() do
    line_num = line_num + 1

    -- Skip empty lines and comments
    if not (line:match('^%s*$') or line:match('^%s*#')) then
      -- Parse: source target
      local source, target = line:match('^%s*(%S+)%s+(%S+)')

      if source and target and source:sub(1, 1) ~= '@' then
        aliases[source:lower()] = target:lower()
      elseif module_state.config then
        rspamd_logger.debugm(N, module_state.config,
          '%s line %d in %s: %s',
          source and target and 'skipping catch-all' or 'cannot parse',
          line_num, file_path, line)
      end
    end
  end

  f:close()
  return aliases
end

exports.parse_virtual_aliases = parse_virtual_aliases

-- Options of the canonicaliser (rspamd_util.mailbox_identity) for the service
-- rules: the case is kept, as the result may be written back as an address,
-- and no domain is folded. googlemail.com shares gmail.com user-part
-- semantics (both are dotless by default), but the domain is never rewritten:
-- it is DNS-distinct from gmail.com (own SPF/DMARC records), so a rewrite
-- would break alignment and policy lookups
local service_rules_opts = {
  lowercase = false,
}

--- Apply service-specific alias rules (Gmail, plus-aliases)
-- A wrapper over the canonicaliser in the core that keeps the historic shape
-- of the result: the tags list starts with an empty element
-- @param email_addr email address table with user, domain, addr fields
-- @return new_user, tags, new_domain (always nil) or nil if nothing changes
local function apply_service_rules(email_addr)
  if type(email_addr) ~= 'table' then
    return nil
  end

  local _, tags, nu = rspamd_util.mailbox_identity(email_addr, service_rules_opts)

  if nu and nu ~= email_addr.user then
    if tags then
      table.insert(tags, 1, '')
    else
      tags = {}
    end

    return nu, tags, nil
  end

  return nil
end
exports.apply_service_rules = apply_service_rules

--[[ Equivalent domains and mailbox identity ]]--

-- Domains that deliver to the same mailbox namespace as another domain:
-- user@<alias> and user@<canonical> reach one and the same account. They are
-- used only to compare mailbox identities (see mailbox_identity); the rewrite
-- path (apply_service_rules) keeps the transmitted domain on purpose, since
-- the domains stay distinct for SPF, DKIM and DMARC.
-- The builtin table is the fallback when no source is configured; the normal
-- source is rspamd/equivalent_domains.inc registered via init_equivalent_domains
local builtin_equivalent_domains = {
  ['googlemail.com'] = 'gmail.com',
}
-- lua_maps kv maps (alias domain -> canonical domain), consulted in order
local equivalent_domains_maps = {}
-- alias -> canonical pairs given inline in the configuration
local equivalent_domains_inline = {}

--- Register a source of equivalent domains
-- Several modules may call this: identical map definitions are shared by
-- lua_maps, different ones are all consulted
-- @param rspamd_config config object
-- @param def map definition (url, list of urls or map object) or an inline
--   table { ["alias.domain"] = "canonical.domain" }
-- @return {boolean} true if the source was accepted
local function init_equivalent_domains(rspamd_config, def)
  if not def then
    return false
  end

  if type(def) == 'table' and def.external then
    -- External maps are queried per key and need a task context, but
    -- canonical_domain folds domains synchronously while comparing
    -- addresses, so such a map would fail every lookup
    rspamd_logger.errx(rspamd_config,
        'external maps are not supported for equivalent domains: ' ..
        'use a fully loaded map or an inline table')
    return false
  end

  if type(def) == 'table' and not def[1] and not def.url and not def.urls
      and not def.external then
    for alias, canonical in pairs(def) do
      if type(alias) == 'string' and type(canonical) == 'string' then
        equivalent_domains_inline[alias:lower()] = canonical:lower()
      end
    end

    return true
  end

  local map = lua_maps.map_add_from_ucl(def, 'map', 'Equivalent mailbox domains')
  if not map then
    rspamd_logger.errx(rspamd_config, 'cannot add equivalent domains map: %s', def)
    return false
  end

  for _, existing in ipairs(equivalent_domains_maps) do
    if existing == map then
      return true
    end
  end
  table.insert(equivalent_domains_maps, map)

  return true
end
exports.init_equivalent_domains = init_equivalent_domains

-- Equivalent domain lookup in the sources registered above: the maps in the
-- order of registration, then the inline pairs, then the builtin table.
-- The canonicaliser calls it with a lowercased domain and lowercases the result
-- @param d lowercased domain
-- @return {string} domain to use instead, or nil
local function fold_domain(d)
  for _, map in ipairs(equivalent_domains_maps) do
    local canonical = map:get_key(d)
    if type(canonical) == 'string' and canonical ~= '' then
      return canonical
    end
  end

  return equivalent_domains_inline[d] or builtin_equivalent_domains[d]
end

-- Options of the canonicaliser (rspamd_util.mailbox_identity) for the mailbox
-- identity: everything is lowercased and the domain is folded through the
-- sources of this module
local identity_opts = {
  equivalent_domains = fold_domain,
}

--- Fold a domain to the canonical domain of its mailbox namespace
-- @param domain domain string
-- @return {string} lowercased canonical domain (the domain itself when it has no alias)
local function canonical_domain(domain)
  if not domain or domain == '' then
    return domain
  end

  return (rspamd_util.mailbox_canonical_domain(domain, identity_opts))
end
exports.canonical_domain = canonical_domain

--- Identity of a mailbox for comparison purposes
-- A wrapper over the canonicaliser in the core: lowercases the address, folds
-- the domain as canonical_domain does and canonicalizes the user part (gmail
-- dots and tags, plus tags elsewhere). The result is a comparison key: it must
-- never be written back to a task as an address.
-- @param addr email address table (user/domain fields) or a 'user@domain' string
-- @return {string} identity and its canonical domain, or nil without a user part
local function mailbox_identity(addr)
  local id, _, _, domain = rspamd_util.mailbox_identity(addr, identity_opts)

  if not id then
    return nil
  end

  return id, domain
end
exports.mailbox_identity = mailbox_identity

--- Tags of a mailbox: the pieces that the canonical form leaves out
-- A wrapper over the canonicaliser in the core that drops the empty pieces
-- (`user++tag` has one tag, `user+` has none)
-- @param addr email address table (user/domain fields) or a 'user@domain' string
-- @param opts options of rspamd_util.mailbox_identity, or rspamd_config for
--   the options of the `identity` section; the defaults of the canonicaliser
--   (`+` starts a tag) when nil
-- @return {table} list of the tags as they were written, or nil if there is none
local function mailbox_tags(addr, opts)
  local _, tags = rspamd_util.mailbox_identity(addr, opts)

  if not tags then
    return nil
  end

  local res = {}
  for _, t in ipairs(tags) do
    if #t > 0 then
      res[#res + 1] = t
    end
  end

  if #res == 0 then
    return nil
  end

  return res
end
exports.mailbox_tags = mailbox_tags

--- Resolve one step of aliasing
-- @param email_str normalized email string
-- @return result (string, array of strings, or nil), rule_type
local function resolve_one_step(email_str)
  -- Check virtual aliases first
  local virtual_result = module_state.virtual_aliases[email_str]
  if not virtual_result and module_state.virtual_map then
    virtual_result = module_state.virtual_map:get_key(email_str)
  end
  if virtual_result then
    return virtual_result, 'virtual'
  end

  -- Check rspamd aliases
  if module_state.rspamd_aliases[email_str] then
    return module_state.rspamd_aliases[email_str], 'rspamd'
  end

  -- Check unix aliases (user part only)
  local user = email_str:match('^([^@]+)@')
  if user then
    local unix_result = module_state.unix_aliases[user]
    if unix_result then
      if #unix_result > 0 then
        -- Add domain to targets that don't have one
        local domain = email_str:match('@([^@]+)$')
        if domain then
          local normalized = {}
          for _, target in ipairs(unix_result) do
            if not target:match('@') then
              table.insert(normalized, target .. '@' .. domain)
            else
              table.insert(normalized, target)
            end
          end
          return normalized, 'unix'
        else
          return unix_result, 'unix'
        end
      end
    end
  end

  -- No alias found
  return nil, nil
end

--- Resolve email address recursively with loop detection
-- @param addr email address (string or table)
-- @param opts options: max_depth, track_chain, expand_multiple
-- @return canonical (string or array), chain, metadata
local function resolve_address_recursive(addr, opts)
  opts = opts or {}
  local max_depth = opts.max_depth or 10
  local track_chain = opts.track_chain
  local expand_multiple = opts.expand_multiple

  -- Convert to normalized form
  local email_str
  local original_str
  if type(addr) == 'string' then
    original_str = addr
    email_str = addr:lower()
  elseif type(addr) == 'table' and addr.addr then
    original_str = addr.addr
    email_str = addr.addr:lower()
  else
    return addr, nil, { error = 'invalid address format' }
  end

  -- Track visited addresses for loop detection
  local visited = {}
  local chain = track_chain and { email_str } or nil
  local rules_applied = {}

  --- Recursive resolve helper
  -- @param current_addr current address to resolve
  -- @param depth current recursion depth
  -- @param path current resolution path (for loop detection)
  -- @return array of canonical addresses
  local function resolve_recursive(current_addr, depth, path, orig)
    path = path or {}
    -- Check depth limit
    if depth > max_depth then
      lua_util.debugm(N, module_state.config,
        'max recursion depth %s reached for %s', max_depth, email_str)
      return { current_addr }
    end

    -- Check for loops (only in current path, not all visited)
    if path[current_addr] then
      lua_util.debugm(N, module_state.config,
        'alias loop detected for %s at %s', email_str, current_addr)
      return { current_addr }
    end

    -- Track in visited for metadata
    visited[current_addr] = true
    -- Create new path with current address
    local new_path = {}
    for k, v in pairs(path) do
      new_path[k] = v
    end
    new_path[current_addr] = true

    -- Try to resolve one step
    local result, rule_type = resolve_one_step(current_addr)

    if not result then
      -- No more aliases, this is canonical
      return { orig or current_addr }
    end

    -- Track rule application
    if rule_type and not rules_applied[rule_type] then
      rules_applied[rule_type] = 0
    end
    if rule_type then
      rules_applied[rule_type] = rules_applied[rule_type] + 1
    end

    -- Normalize result to array
    local targets
    if type(result) == 'string' then
      targets = { result }
    elseif type(result) == 'table' then
      targets = result
    else
      return { current_addr }
    end

    -- If we have multiple targets and expand_multiple is false, take first
    if #targets > 1 and not expand_multiple then
      if track_chain and chain then
        table.insert(chain, targets[1])
      end
      return resolve_recursive(targets[1], depth + 1, new_path)
    end

    -- Expand multiple targets
    local canonical_addrs = {}
    for _, target in ipairs(targets) do
      if track_chain and chain then
        table.insert(chain, target)
      end

      -- Recursively resolve each target with current path
      -- Each branch gets the same path, allowing convergence while detecting loops
      local resolved = resolve_recursive(target, depth + 1, new_path)
      for _, resolved_addr in ipairs(resolved) do
        table.insert(canonical_addrs, resolved_addr)
      end
    end

    return canonical_addrs
  end

  -- Start resolution
  local canonical_addrs = resolve_recursive(email_str, 1, nil, original_str)

  -- Build metadata
  local metadata = {
    depth = table_length(visited),
    rules_applied = rules_applied,
    expanded = #canonical_addrs > 1,
  }

  -- Return result
  if #canonical_addrs == 1 then
    return canonical_addrs[1], chain, metadata
  else
    return canonical_addrs, chain, metadata
  end
end

--- Resolve a single email address (backward compatible, non-recursive)
-- @param addr email address (string or table)
-- @param opts options table (can specify max_depth)
-- @return canonical address or original address if no alias found
local function resolve_address(addr, opts)
  opts = opts or {}

  -- Use recursive resolver with specified depth (default 10 for compatibility)
  local simple_opts = {
    max_depth = opts.max_depth or 10,
    track_chain = opts.track_chain or false,
    expand_multiple = opts.expand_multiple or false,
  }

  local canonical = resolve_address_recursive(addr, simple_opts)
  return canonical
end
exports.resolve_address = resolve_address
exports.resolve_address_recursive = resolve_address_recursive

--- Forget the alias tables, so that `init` can be called again (for testing)
local function reset()
  module_state = new_state()
end
exports.reset = reset

return exports
