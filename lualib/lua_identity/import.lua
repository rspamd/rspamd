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
-- @module lua_identity.import
-- Makes entries of the identity directory out of the alias tables of an
-- MTA: a Postfix virtual alias map (`virtual(5)`) and an `/etc/aliases`
-- style file (`aliases(5)`). This is what `rspamadm identity import` runs.
--
-- An alias that stands for exactly one mailbox becomes the entry
-- `a:<alias>` with the `account` of that mailbox: mail for the alias is then
-- scanned for the account behind it, and no address is rewritten. Aliases of
-- aliases are followed inside the table. What cannot be said that way is
-- left out and counted, never guessed:
--
-- * an alias with several targets (a list), or one that ends in a list;
-- * a catch-all of a domain (`@domain`);
-- * a target that is no mailbox: a command, a file, an `:include:`;
-- * a name with no domain when no domain was given for such names;
-- * an alias that leads back to itself, or a chain that is too long;
-- * an alias whose account is the alias itself: it says nothing.
--
-- Everything here works on a text that is in memory and has no side
-- effects; `read_file` is the only function that opens a file, and it never
-- reads more than its limit.
--]]

local keys = require "lua_identity.keys"

local exports = {}

-- Bytes of an alias table that are read at most
exports.max_file_size = 16 * 1024 * 1024
-- Aliases of aliases that are followed
exports.max_depth = 16
-- Warnings that are kept as text; all of them are counted
exports.max_warnings = 50

local ascii_lower = keys.ascii_lower

-- A limit above this one is this one: the largest size that a number of
-- Lua 5.1 and an integer of Lua 5.3+ both hold exactly
local max_limit = 2 ^ 53
-- Bytes that one `read` of a file asks for
local read_piece = 64 * 1024

--[[[
-- @function lua_identity.import.read_file(path[, max_size])
-- Reads a whole file that is not larger than the limit
-- @param {string} path
-- @param {number} max_size bytes, `max_file_size` by default
-- @return {string} the content; nil and an error text otherwise
--]]
exports.read_file = function(path, max_size)
  local limit = tonumber(max_size or exports.max_file_size)

  -- A NaN is what `tonumber('nan')` of LuaJIT gives
  if not limit or limit ~= limit or limit < 0 then
    return nil, string.format('the size limit must be a number of bytes, got %s', tostring(max_size))
  end

  -- Whole bytes, and no more of them than every Lua counts exactly: `%d` of
  -- Lua 5.3+ raises an error for a number with a fraction or for one that
  -- is no integer of its own, where Lua 5.1 drops what does not fit
  max_size = math.floor(math.min(limit, max_limit))

  local f, err = io.open(path, 'rb')

  if not f then
    return nil, string.format('cannot open %s: %s', path, tostring(err))
  end

  local size = f:seek('end')

  if size and size > max_size then
    f:close()

    return nil, string.format('%s has %d bytes, which is above the limit of %d', path, size, max_size)
  end

  f:seek('set', 0)

  -- In pieces: `read` takes the memory for all that it was asked for before
  -- it reads, so a single call with the limit costs the limit, not the file.
  -- One byte above the limit tells a file that is larger than it has said
  -- (it grows, or it is no regular file)
  local pieces, total = {}, 0

  while total <= max_size do
    local piece
    piece, err = f:read(math.min(read_piece, max_size + 1 - total))

    if not piece then
      break
    end

    pieces[#pieces + 1] = piece
    total = total + #piece
  end

  f:close()

  if err then
    return nil, string.format('cannot read %s: %s', path, tostring(err))
  elseif total > max_size then
    return nil, string.format('%s is above the limit of %d bytes', path, max_size)
  end

  return table.concat(pieces)
end

local function new_report()
  return {
    entries = {},
    warnings = {},
    stats = {
      lines = 0,
      aliases = 0,
      entries = 0,
      multi = 0,
      catchall = 0,
      not_mailbox = 0,
      unqualified = 0,
      loops = 0,
      self = 0,
      duplicates = 0,
      bad = 0,
      domain_lines = 0,
      warnings = 0,
    },
  }
end

local function warn(report, lineno, fmt, ...)
  report.stats.warnings = report.stats.warnings + 1

  if #report.warnings < exports.max_warnings then
    local text = string.format(fmt, ...)

    report.warnings[#report.warnings + 1] = lineno and string.format('line %d: %s', lineno, text) or text
  end
end

-- Logical lines of an alias table, both formats: an empty line and a line
-- whose first non-blank character is `#` are skipped, a line that starts
-- with a blank goes on with the line before it
local function logical_lines(text)
  local lines = {}
  local pos, len = 1, #text
  local lineno = 0
  local cur

  while pos <= len do
    local nl = text:find('\n', pos, true) or (len + 1)
    local line = text:sub(pos, nl - 1)

    pos = nl + 1
    lineno = lineno + 1

    if line:sub(-1) == '\r' then
      line = line:sub(1, -2)
    end

    local first = line:match('^[ \t]*(.?)')

    -- An empty line and a comment end nothing: they may sit between the
    -- parts of a logical line
    if first ~= '' and first ~= '#' then
      if line:find('^[ \t]') then
        if cur then
          cur.text = cur.text .. ' ' .. line:match('^[ \t]*(.-)[ \t]*$')
        end
      else
        cur = { text = line:match('^(.-)[ \t]*$'), lineno = lineno }
        lines[#lines + 1] = cur
      end
    end
  end

  return lines
end

exports.logical_lines = logical_lines

-- Takes the quotes off a name, `"a b"` -> `a b`
local function unquote(s)
  if #s >= 2 and s:sub(1, 1) == '"' and s:sub(-1) == '"' then
    return (s:sub(2, -2):gsub('\\(.)', '%1'))
  end

  return s
end

-- Splits the right hand side at commas (and at blanks when `blanks`), with
-- respect for double quotes
local function split_targets(rhs, blanks)
  local res = {}
  local cur = {}
  local quoted = false
  local i, n = 1, #rhs

  local function flush()
    local item = table.concat(cur)

    cur = {}
    item = item:match('^[ \t]*(.-)[ \t]*$')

    if #item > 0 then
      res[#res + 1] = item
    end
  end

  while i <= n do
    local c = rhs:sub(i, i)

    if c == '\\' and quoted and i < n then
      cur[#cur + 1] = rhs:sub(i, i + 1)
      i = i + 1
    elseif c == '"' then
      quoted = not quoted
      cur[#cur + 1] = c
    elseif not quoted and (c == ',' or (blanks and (c == ' ' or c == '\t'))) then
      flush()
    else
      cur[#cur + 1] = c
    end

    i = i + 1
  end

  flush()

  return res
end

-- The last `@` of an address: a quoted local part may have one
local function split_address(addr)
  for i = #addr, 1, -1 do
    if addr:byte(i) == 0x40 then
      return addr:sub(1, i - 1), addr:sub(i + 1)
    end
  end

  return addr, nil
end

local function valid_domain(domain)
  return type(domain) == 'string' and #domain > 0 and #domain <= 253
      and domain:find('^[A-Za-z0-9._-]+$') ~= nil
      and not domain:find('^[.-]') and not domain:find('%.%.') and not domain:find('%.$')
end

-- What a target of an alias is: `mailbox` with its parts, or the kind of
-- thing that is no mailbox
local function classify_target(target)
  local t = unquote(target)

  if t:sub(1, 1) == '|' then
    return 'command'
  elseif t:sub(1, 1) == '/' then
    return 'file'
  elseif t:sub(1, 9):lower() == ':include:' then
    return 'include'
  end

  local user, domain = split_address(target)

  user = unquote(user)

  if #user == 0 then
    return 'empty'
  elseif domain ~= nil and not valid_domain(domain) then
    return 'bad domain'
  end

  return 'mailbox', user, domain
end

-- The name of a mailbox as an alias table is keyed by: lowercase, whole
local function mailbox_name(user, domain)
  return ascii_lower(user) .. '@' .. ascii_lower(domain)
end

-- A key and a value are lines of a map and keys of Redis: nothing in them
-- may break either
local function writable(s)
  return keys.usable(s) and not s:find('[#"\\]') and true or false
end

--[[
The second half of both importers. `aliases` is `name -> { targets = {...},
lineno = n }` with the targets classified already: `{ kind = 'mailbox', name =
'user@domain' }` or `{ kind = '<what>' }`. Every alias is followed to the
mailbox that it stands for and becomes an entry, or is counted as left out.
]]
local function resolve_aliases(report, aliases, order, opts)
  local stats = report.stats
  local canonical = opts.canonical or function(addr)
    return addr
  end

  -- @return a mailbox name, or nil and why not
  local function follow(name)
    local seen = { [name] = true }
    local cur = name

    -- One step more than aliases: the last one finds the mailbox
    for _ = 1, exports.max_depth + 1 do
      local alias = aliases[cur]

      if not alias then
        return cur
      elseif #alias.targets ~= 1 then
        return nil, 'multi'
      end

      local target = alias.targets[1]

      if target.kind ~= 'mailbox' then
        return nil, target.kind == 'unqualified' and 'unqualified' or 'not_mailbox', target.kind
      elseif target.name == cur then
        -- `user: user` ends a chain: that is the mailbox
        return cur
      elseif seen[target.name] then
        return nil, 'loops'
      end

      seen[target.name] = true
      cur = target.name
    end

    return nil, 'loops'
  end

  local reasons = {
    multi = 'it has several targets, or leads to an alias that has',
    not_mailbox = 'its target is no mailbox (%s)',
    unqualified = 'its target has no domain and no domain was given for such names',
    loops = 'it leads back to itself, or through more than ' .. exports.max_depth .. ' aliases',
  }

  for _, name in ipairs(order) do
    local alias = aliases[name]
    local target, why, detail = follow(name)

    if not target then
      stats[why] = stats[why] + 1
      warn(report, alias.lineno, 'the alias %s is left out: ' .. reasons[why], name, detail)
    else
      local account = canonical(target)

      if type(account) ~= 'string' or #account == 0 then
        stats.bad = stats.bad + 1
        warn(report, alias.lineno, 'the alias %s is left out: its target %s has no canonical form',
            name, target)
      elseif account == name or account == canonical(name) then
        -- Scans for the alias are for that account anyway
        stats.self = stats.self + 1
      elseif not writable(name) or not writable(account) then
        stats.bad = stats.bad + 1
        warn(report, alias.lineno, 'the alias %s is left out: it or its account has characters ' ..
            'that an entry cannot have', name)
      else
        stats.entries = stats.entries + 1
        report.entries[#report.entries + 1] = { key = 'a:' .. name, value = { account = account } }
      end
    end
  end

  if type(opts.tenant) == 'string' then
    -- The domains that the caller has named are of that tenant
    local done = {}

    for _, domain in ipairs(opts.domains or {}) do
      local d = ascii_lower(domain)

      if not done[d] then
        done[d] = true
        stats.entries = stats.entries + 1
        report.entries[#report.entries + 1] = { key = 'd:' .. d, value = { tenant = opts.tenant } }
      end
    end
  end

  table.sort(report.entries, function(a, b)
    return a.key < b.key
  end)

  return report
end

local function check_options(opts)
  opts = opts or {}

  local domains = {}

  if type(opts.domain) == 'string' then
    domains[1] = opts.domain
  end

  for _, d in ipairs(opts.domains or {}) do
    domains[#domains + 1] = d
  end

  for _, d in ipairs(domains) do
    if not valid_domain(d) then
      return nil, string.format('`%s` is no domain name', tostring(d))
    end
  end

  if opts.tenant ~= nil then
    local ok, why = keys.valid_tenant(opts.tenant)

    if not ok then
      return nil, string.format('bad tenant id: %s', why)
    elseif #domains == 0 then
      return nil, 'a tenant needs the domains that are its own'
    end
  end

  return {
    default_domain = domains[1] and ascii_lower(domains[1]) or nil,
    domains = domains,
    tenant = opts.tenant,
    canonical = opts.canonical,
  }
end

local function add_alias(report, aliases, order, name, alias)
  report.stats.aliases = report.stats.aliases + 1

  if aliases[name] then
    -- The first one is what a lookup table of an MTA keeps
    report.stats.duplicates = report.stats.duplicates + 1
    warn(report, alias.lineno, 'the alias %s is defined again, the definition of line %d is kept',
        name, aliases[name].lineno)

    return
  end

  aliases[name] = alias
  order[#order + 1] = name
end

local function make_targets(list, default_domain)
  local targets = {}

  for i, raw in ipairs(list) do
    local kind, user, domain = classify_target(raw)

    if kind ~= 'mailbox' then
      targets[i] = { kind = kind }
    elseif domain then
      targets[i] = { kind = 'mailbox', name = mailbox_name(user, domain) }
    elseif default_domain then
      targets[i] = { kind = 'mailbox', name = mailbox_name(user, default_domain) }
    else
      targets[i] = { kind = 'unqualified' }
    end
  end

  return targets
end

--[[[
-- @function lua_identity.import.parse_virtual(text[, opts])
-- Reads a Postfix virtual alias map: lines of `pattern target[, target...]`.
--
-- * `user@domain target`: an alias; with one target that is a mailbox it
--   becomes an entry;
-- * `user target`: an alias of a name with no domain. It is taken as
--   `user@<domain>` when a domain was given, and left out otherwise;
-- * `@domain target`: a catch-all, left out;
-- * `domain anything`: the line that Postfix wants for a virtual alias
--   domain. It is recognised for the domains that were given and skipped; a
--   line of another domain cannot be told from an alias of a name with no
--   domain, so name every such domain.
-- @param {string} text
-- @param {table} opts `domain`: the domain for names with none; `domains`: more domains of the table; `tenant`: the tenant that these domains are of (a `d:` entry is made for each of them); `canonical`: a function that gives the canonical form of a mailbox, lowercasing only by default
-- @return {table} `entries` (a list of `{ key, value }` sorted by key, `value` is the object of the entry), `stats` (counts by name) and `warnings` (texts, `max_warnings` of them at most); nil and an error text for bad options
--]]
exports.parse_virtual = function(text, opts)
  local why
  opts, why = check_options(opts)

  if not opts then
    return nil, why
  end

  local report = new_report()
  local aliases, order = {}, {}
  local own_domains = {}

  for _, d in ipairs(opts.domains) do
    own_domains[ascii_lower(d)] = true
  end

  for _, line in ipairs(logical_lines(text)) do
    report.stats.lines = report.stats.lines + 1

    local pattern, rhs

    if line.text:sub(1, 1) == '"' then
      -- A quoted local part may have blanks
      pattern, rhs = line.text:match('^("[^"]*"[^ \t]*)[ \t]+(.+)$')
    else
      pattern, rhs = line.text:match('^([^ \t]+)[ \t]+(.+)$')
    end

    if not pattern then
      report.stats.bad = report.stats.bad + 1
      warn(report, line.lineno, 'no target')
    elseif pattern:sub(1, 1) == '@' then
      report.stats.catchall = report.stats.catchall + 1
      warn(report, line.lineno, 'the catch-all %s is left out', pattern)
    else
      local user, domain = split_address(pattern)

      user = unquote(user)

      if not domain and own_domains[ascii_lower(pattern)] then
        report.stats.domain_lines = report.stats.domain_lines + 1
      elseif #user == 0 or (domain and not valid_domain(domain)) then
        report.stats.bad = report.stats.bad + 1
        warn(report, line.lineno, '%s is no address', pattern)
      elseif not domain and not opts.default_domain then
        report.stats.unqualified = report.stats.unqualified + 1
        warn(report, line.lineno, 'the alias %s is left out: it has no domain and no domain ' ..
            'was given for such names', pattern)
      else
        add_alias(report, aliases, order, mailbox_name(user, domain or opts.default_domain), {
          targets = make_targets(split_targets(rhs, true), opts.default_domain),
          lineno = line.lineno,
        })
      end
    end
  end

  return resolve_aliases(report, aliases, order, opts)
end

--[[[
-- @function lua_identity.import.parse_aliases(text, opts)
-- Reads an `/etc/aliases` style file: lines of `name: target[, target...]`.
-- The names of such a file have no domain, so the domain that they live in
-- must be given: `postmaster: root` and `root: admin@example.org` with the
-- domain `example.com` make `a:postmaster@example.com` and
-- `a:root@example.com`, both with the account `admin@example.org`. A target
-- with no domain is a name of the same domain.
-- @param {string} text
-- @param {table} opts as for `parse_virtual`; `domain` is required
-- @return {table} as `parse_virtual`; nil and an error text for bad options
--]]
exports.parse_aliases = function(text, opts)
  local why
  opts, why = check_options(opts)

  if not opts then
    return nil, why
  elseif not opts.default_domain then
    return nil, 'the names of an aliases file have no domain: one must be given'
  end

  local report = new_report()
  local aliases, order = {}, {}

  for _, line in ipairs(logical_lines(text)) do
    report.stats.lines = report.stats.lines + 1

    local name, rhs

    if line.text:sub(1, 1) == '"' then
      name, rhs = line.text:match('^("[^"]*")[ \t]*:(.*)$')
    else
      name, rhs = line.text:match('^([^:]-)[ \t]*:(.*)$')
    end

    name = name and unquote(name)

    if not name or #name == 0 then
      report.stats.bad = report.stats.bad + 1
      warn(report, line.lineno, 'not a `name: target` line')
    elseif name:find('@', 1, true) then
      -- An MTA does not look such a name up
      report.stats.bad = report.stats.bad + 1
      warn(report, line.lineno, 'the name %s has a domain, which an aliases file cannot have', name)
    else
      local targets = make_targets(split_targets(rhs, false), opts.default_domain)

      if #targets == 0 then
        report.stats.bad = report.stats.bad + 1
        warn(report, line.lineno, 'the alias %s has no target', name)
      else
        add_alias(report, aliases, order, mailbox_name(name, opts.default_domain), {
          targets = targets,
          lineno = line.lineno,
        })
      end
    end
  end

  return resolve_aliases(report, aliases, order, opts)
end

-- The object of an entry as one line of JSON, the fields in a fixed order
local function value_text(value)
  local parts = {}

  for _, field in ipairs({ 'tenant', 'account' }) do
    if value[field] then
      parts[#parts + 1] = string.format('"%s":"%s"', field, value[field])
    end
  end

  return '{' .. table.concat(parts, ',') .. '}'
end

exports.value_text = value_text

--[[[
-- @function lua_identity.import.map_lines(entries, kind)
-- The entries of one kind as lines of a map of the `map` backend of the
-- directory: `key value`, the key without its kind
-- @param {table} entries as the parsers give them
-- @param {string} kind `a` (the `addresses` map) or `d` (the `domains` map)
-- @return {table} list of lines
--]]
exports.map_lines = function(entries, kind)
  local lines = {}

  for _, entry in ipairs(entries) do
    if entry.key:sub(1, 2) == kind .. ':' then
      local key = entry.key:sub(3)

      if key:find('[ \t]') then
        key = '"' .. key .. '"'
      end

      -- A tenant alone is written as the id, as people write it by hand
      local value = entry.value

      if value.tenant and not value.account then
        lines[#lines + 1] = key .. ' ' .. value.tenant
      else
        lines[#lines + 1] = key .. ' ' .. value_text(value)
      end
    end
  end

  return lines
end

--[[[
-- @function lua_identity.import.redis_pairs(entries, prefix)
-- The entries as keys and values of the `redis` backend of the directory
-- @param {table} entries as the parsers give them
-- @param {string} prefix the prefix of the directory (`rsid:`)
-- @return {table} list of `{ key, value }`
--]]
exports.redis_pairs = function(entries, prefix)
  local res = {}

  for i, entry in ipairs(entries) do
    local value = entry.value

    res[i] = {
      prefix .. entry.key,
      (value.tenant and not value.account) and value.tenant or value_text(value),
    }
  end

  return res
end

return exports
