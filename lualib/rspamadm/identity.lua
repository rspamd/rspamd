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

local argparse = require "argparse"
local rspamd_logger = require "rspamd_logger"
local rspamd_task = require "rspamd_task"
local rspamd_util = require "rspamd_util"
local lua_identity = require "lua_identity"
local import = require "lua_identity.import"
local ucl = require "ucl"

local parser = argparse()
    :name "rspamadm identity"
    :description "Scan identities: tell who a scan would be for, turn alias tables into directory entries"
    :help_description_margin(34)
    :command_target('command')
    :require_command(true)

parser:option "-c --config"
      :description "Path to config file"
      :argname("<cfg>")
      :default(rspamd_paths["CONFDIR"] .. "/" .. "rspamd.conf")

local resolve = parser:command "resolve"
                      :description("Tell who a scan would be for, and why, from the configuration " ..
    "alone. The request is judged as one of a client of --connector, or of a client that no " ..
    "connector lists: what such a client is not trusted to tell is dropped, as in a scan")
resolve:option "-C --connector"
       :description "Connector that the request comes through; `(unix)` is a unix socket that no connector takes"
       :argname("<name>")
resolve:option "-f --from"
       :description "Envelope sender"
       :argname("<addr>")
resolve:option "-r --rcpt"
       :description "Envelope recipient (may be repeated)"
       :argname("<addr>")
       :count("*")
resolve:option "-i --ip"
       :description "Address of the SMTP client"
       :argname("<ip>")
resolve:option "-u --user"
       :description "Authenticated user"
       :argname("<login>")
resolve:option "-d --deliver-to"
       :description "Deliver-To of the request"
       :argname("<addr>")
resolve:option "--helo"
       :description "HELO of the SMTP client"
       :argname("<name>")
resolve:option "--mta-tag"
       :description "MTA-Tag of the request"
       :argname("<tag>")
resolve:option "--mta-name"
       :description "MTA-Name of the request"
       :argname("<name>")
resolve:option "--cert-subject"
       :description "Subject of the client certificate (TLS-Cert-Subject)"
       :argname("<subject>")
resolve:option "--tenant"
       :description "Asserted tenant (Identity-Tenant)"
       :argname("<id>")
resolve:option "--account"
       :description "Asserted account (Identity-Account)"
       :argname("<mailbox>")
resolve:option "--lane"
       :description "Asserted lane (Identity-Lane)"
       :argname("<lane>")
resolve:option "--settings-id"
       :description "Settings-ID of the request"
       :argname("<id>")
resolve:option "-H --header"
       :description "Any other request header, as name=value (may be repeated)"
       :argname("<name=value>")
       :count("*")
resolve:flag "-j --json"
       :description "Print the answer as JSON"

local import_cmd = parser:command "import"
                         :description("Turn an alias table of an MTA into entries of the identity " ..
    "directory. An alias of exactly one mailbox becomes an `a:` entry with the account behind it; " ..
    "lists, catch-alls and targets that are no mailboxes are left out and counted. Nothing is " ..
    "written without --write")
import_cmd:argument "file"
          :description "The alias table"
          :args(1)
import_cmd:option "-t --type"
          :description "Format: `virtual` (Postfix virtual alias map) or `aliases` (/etc/aliases)"
          :argname("<type>")
          :choices { "virtual", "aliases" }
          :default "virtual"
import_cmd:option "-D --domain"
          :description("Domain of the table (may be repeated). The first one is the domain of names " ..
    "that have none; required for `aliases`")
          :argname("<domain>")
          :count("*")
import_cmd:option "-T --tenant"
          :description "Tenant that the domains of --domain belong to: a `d:` entry is made for each"
          :argname("<id>")
import_cmd:option "-m --map"
          :description "Write the `a:` entries to this file, as the `addresses` map of a `map` backend"
          :argname("<file>")
import_cmd:option "--domains-map"
          :description "Write the `d:` entries to this file, as the `domains` map of a `map` backend"
          :argname("<file>")
import_cmd:flag "-R --redis"
          :description "Write to the `redis` backend of the directory, with its prefix, and move its revision"
import_cmd:flag "-w --write"
          :description "Really write; without it the entries are only printed"
import_cmd:flag "--force"
          :description "Replace what is there: a map file that exists, entries of Redis that exist"
import_cmd:option "--max-size"
          :description "Bytes of the table that are read at most"
          :argname("<bytes>")
          :convert(tonumber)
          :default(import.max_file_size)
import_cmd:flag "-q --quiet"
          :description "Do not print the warnings, only their number"

local function die(fmt, ...)
  io.stderr:write(string.format(fmt, ...), '\n')
  os.exit(1)
end

local function load_config(opts)
  local _r, err = rspamd_config:load_ucl(opts['config'])

  if not _r then
    rspamd_logger.errx('cannot parse %s: %s', opts['config'], err)
    os.exit(1)
  end

  _r, err = rspamd_config:parse_rcl({ 'logging', 'worker' })

  if not _r then
    rspamd_logger.errx('cannot process %s: %s', opts['config'], err)
    os.exit(1)
  end
end

-- The server builds the directory when it loads its configuration with the
-- symbols; a tool does not load them, so it builds the directory here. The
-- backends are told to ask Redis without a scan to wait in.
-- @return true if the configuration has a directory
local function setup_directory()
  local directory = rspamd_config:get_identity_directory()

  if not directory then
    return false
  end

  local options = rspamd_config:get_identity_options()
  local ok, err = lua_identity.setup(rspamd_config, directory, {
    timeout = options.timeout,
    redis_attrs = {
      config = rspamd_config,
      ev_base = rspamadm_ev_base,
      session = rspamadm_session,
      log_obj = rspamd_config,
      resolver = rspamadm_dns_resolver,
    },
  })

  if not ok then
    die('cannot set the identity directory up: %s (a backend of a plugin is not known ' ..
        'to this tool)', tostring(err))
  end

  -- The maps of the directory: files and lists are read right now
  rspamd_config:init_subsystem('maps')

  return true
end

local function add_header(headers, name, value)
  if value == nil then
    return
  end

  local cur = headers[name]

  if cur == nil then
    headers[name] = value
  elseif type(cur) == 'table' then
    cur[#cur + 1] = value
  else
    headers[name] = { cur, value }
  end
end

local function print_entry(indent, e)
  local parts = { e.key }

  if not e.found then
    parts[#parts + 1] = 'not found'
  else
    if e.tenant then
      parts[#parts + 1] = 'tenant=' .. e.tenant
    end
    if e.account then
      parts[#parts + 1] = 'account=' .. e.account
    end
    if e.flags then
      parts[#parts + 1] = 'flags=' .. table.concat(e.flags, ',')
    end
    if e.settings then
      parts[#parts + 1] = 'has settings'
    end
    if e.invalid then
      parts[#parts + 1] = 'INVALID: ' .. e.invalid
    end
  end

  print(indent .. table.concat(parts, '  '))
end

local function print_description(res)
  local id = res.identity

  local function line(name, value)
    print(string.format('%-20s %s', name .. ':', value == nil and '-' or tostring(value)))
  end

  line('status', id.status)
  line('tenant', id.tenant)
  line('account', id.account)
  line('lane', id.lane)
  line('source', id.source)
  line('connector', id.connector)
  line('profile', id.profile)
  line('flags', id.flags and table.concat(id.flags, ',') or nil)

  if id.status == 'cross' then
    line('tenants', id.n_tenants)
    line('unowned recipients', id.n_unowned)
  end

  line('principal recipient', res.principal_recipient)
  line('directory', res.directory and 'yes' or 'no')

  local trusted = {}

  for _, bit in ipairs({ 'identity', 'user', 'ip', 'deliver_to', 'settings' }) do
    if res.trust[bit] then
      trusted[#trusted + 1] = bit
    end
  end

  line('trusted for', #trusted > 0 and table.concat(trusted, ',') or 'nothing')

  print('inputs that count:')

  local inputs = res.inputs or {}
  local n = 0

  local function input(name, value)
    if value ~= nil then
      n = n + 1
      print(string.format('  %-18s %s', name .. ':', tostring(value)))
    end
  end

  input('from', inputs.from)
  input('rcpt', inputs.rcpts and table.concat(inputs.rcpts, ', ') or nil)
  input('user', inputs.user)
  input('deliver-to', inputs.deliver_to)
  input('ip', inputs.ip)
  input('cert subject', inputs.cert_subject)

  if inputs.asserted then
    input('asserted tenant', inputs.asserted.tenant)
    input('asserted account', inputs.asserted.account)
    input('asserted lane', inputs.asserted.lane)
  end

  if n == 0 then
    print('  none')
  end

  local ev = res.evidence

  line('rule', ev.rule)
  line('decided by', ev.key)

  if ev.why then
    line('why', ev.why)
  end
  if ev.error then
    line('error', ev.error)
  end
  if ev.tenants then
    line('tenants', table.concat(ev.tenants, ', '))
  end
  if ev.sender_tenant then
    line('tenant of the sender', ev.sender_tenant)
  end

  if ev.network then
    print('network of the client:')
    print_entry('  ', ev.network)
  end

  if ev.keys then
    print('keys looked up:')
    for _, e in ipairs(ev.keys) do
      print_entry('  ', e)
    end
  end

  if ev.layers then
    print('settings layers:')
    for _, l in ipairs(ev.layers) do
      print(string.format('  %s  level=%s rank=%s', l.name, l.level, l.rank))
    end
  end

  if ev.dropped_layers then
    print('settings layers dropped:')
    for _, l in ipairs(ev.dropped_layers) do
      print(string.format('  %s  %s', l.name, l.reason))
    end
  end
end

local function resolve_handler(opts)
  if setup_directory() and not rspamd_config:get_identity_options().resolver then
    -- What the server does when it has a directory and nobody has set a
    -- resolver. A resolver that a `lua` file of the configuration has set is
    -- kept, as it is there; one of a plugin is not known to this tool
    rspamd_config:set_identity_resolver(lua_identity.resolve)
  end

  local headers = {}

  add_header(headers, 'From', opts.from)
  for _, rcpt in ipairs(opts.rcpt or {}) do
    add_header(headers, 'Rcpt', rcpt)
  end
  add_header(headers, 'IP', opts.ip)
  add_header(headers, 'User', opts.user)
  add_header(headers, 'Deliver-To', opts.deliver_to)
  add_header(headers, 'Helo', opts.helo)
  add_header(headers, 'MTA-Tag', opts.mta_tag)
  add_header(headers, 'MTA-Name', opts.mta_name)
  add_header(headers, 'TLS-Cert-Subject', opts.cert_subject)
  add_header(headers, 'Identity-Tenant', opts.tenant)
  add_header(headers, 'Identity-Account', opts.account)
  add_header(headers, 'Identity-Lane', opts.lane)
  add_header(headers, 'Settings-ID', opts.settings_id)

  for _, h in ipairs(opts.header or {}) do
    local name, value = h:match('^([^=]+)=(.*)$')

    if not name then
      die('a header is written as name=value: %s', h)
    end

    add_header(headers, name, value)
  end

  -- One request: a task of the made-up client, resolved by the core
  local function ask(prefetch)
    local task = rspamd_task.create(rspamd_config, rspamadm_ev_base)
    local ok, err = task:simulate_identity_peer(opts.connector)

    if not ok then
      task:destroy()
      die('%s', err)
    end

    ok, err = task:load_request_headers(headers)

    if not ok then
      task:destroy()
      die('bad request: %s', tostring(err))
    end

    local res = lua_identity.describe(task)
    local lookup_err

    if prefetch and res.identity.status == 'error' and res.evidence.keys then
      -- The resolver runs where nothing can be waited for, and a backend
      -- that has to be (Redis) has failed there. The keys that it wanted are
      -- known now: they are asked from here, and the answer stays in the
      -- cache for the second request
      local klist = {}

      for i, e in ipairs(res.evidence.keys) do
        klist[i] = e.key
      end

      lua_identity.lookup(task, klist, function(lerr)
        lookup_err = lerr or false
      end)
    end

    task:destroy()

    return res, lookup_err
  end

  local res, lookup_err = ask(true)

  if lookup_err == false then
    res = ask(false)
  elseif lookup_err then
    -- The directory has really failed: that is the reason to tell
    res.evidence.error = lookup_err
  end

  if opts.json then
    print(ucl.to_format(res, 'json'))
  else
    print_description(res)
  end
end

local function file_exists(path)
  local f = io.open(path, 'r')

  if f then
    f:close()

    return true
  end

  return false
end

-- Writes a map next to its place and moves it there: a server that watches
-- the file never reads a half of it
local function write_map(path, lines, what)
  local tmp = path .. '.new'
  local f, err = io.open(tmp, 'w')

  if not f then
    die('cannot write %s: %s', tmp, tostring(err))
  end

  f:write(string.format('# %s, written by `rspamadm identity import`\n', what))

  for _, l in ipairs(lines) do
    f:write(l, '\n')
  end

  f:close()

  local ok
  ok, err = os.rename(tmp, path)

  if not ok then
    os.remove(tmp)
    die('cannot move %s to %s: %s', tmp, path, tostring(err))
  end
end

local function import_handler(opts)
  local text, err = import.read_file(opts.file, opts.max_size)

  if not text then
    die('%s', err)
  end

  if #opts.domain == 0 and opts.type == 'aliases' then
    die('the names of an aliases file have no domain: tell it with --domain')
  elseif opts.tenant and #opts.domain == 0 then
    die('--tenant needs the domains that are of that tenant: tell them with --domain')
  end

  -- The directory is built only to write where it reads. A map file and a
  -- dry run are made of the table alone, also when the directory has a
  -- backend that this tool cannot build (one of a plugin)
  local has_directory = opts.redis and setup_directory()

  local parse_opts = {
    domains = opts.domain,
    tenant = opts.tenant,
    -- The account of an entry is a canonical mailbox, by the same options
    -- as the scans use
    canonical = function(addr)
      return rspamd_util.mailbox_identity(addr, rspamd_config)
    end,
  }

  local report
  if opts.type == 'aliases' then
    report, err = import.parse_aliases(text, parse_opts)
  else
    report, err = import.parse_virtual(text, parse_opts)
  end

  if not report then
    die('%s', err)
  end

  local addr_lines = import.map_lines(report.entries, 'a')
  local domain_lines = import.map_lines(report.entries, 'd')
  local store, prefix, backend_name

  if opts.redis then
    if not has_directory then
      die('--redis writes to the `redis` backend of identity.directory, and the ' ..
          'configuration has no directory')
    end

    local instance, name = lua_identity.find_backend('redis')

    if not instance or not instance.store then
      die('--redis writes to the `redis` backend of identity.directory, and the ' ..
          'directory has none')
    end

    store, prefix, backend_name = instance.store, instance.prefix, name
  elseif opts.map then
    if #domain_lines > 0 and not opts.domains_map then
      die('there are `d:` entries (--tenant): tell where their map goes with --domains-map')
    end

    if opts.write and not opts.force then
      for _, path in ipairs({ opts.map, opts.domains_map }) do
        if file_exists(path) then
          die('%s exists: --force replaces it', path)
        end
      end
    end
  elseif opts.write then
    die('tell where to write: --map <file> or --redis')
  end

  if not opts.quiet then
    for _, w in ipairs(report.warnings) do
      io.stderr:write('warning: ', w, '\n')
    end

    if report.stats.warnings > #report.warnings then
      io.stderr:write(string.format('warning: %d more warnings are not shown\n',
          report.stats.warnings - #report.warnings))
    end
  end

  local stats = report.stats
  local written, kept

  if store then
    local kv = import.redis_pairs(report.entries, prefix)

    if opts.write then
      written, kept = store(kv, opts.force)

      if not written then
        die('%s', kept)
      end
    else
      for _, pair in ipairs(kv) do
        print(string.format('SET %s %s', pair[1], pair[2]))
      end

      if #kv > 0 then
        print(string.format('INCR %srev', prefix))
      end
    end
  elseif opts.write then
    write_map(opts.map, addr_lines, 'addresses of the identity directory')

    if opts.domains_map then
      write_map(opts.domains_map, domain_lines, 'domains of the identity directory')
    end

    written, kept = #report.entries, 0
  else
    -- Nowhere to write, or nothing to be written yet: the lines of the maps
    if #domain_lines > 0 then
      print('# domains')
      for _, l in ipairs(domain_lines) do
        print(l)
      end
      print('# addresses')
    end

    for _, l in ipairs(addr_lines) do
      print(l)
    end
  end

  local target = 'nowhere'

  if store then
    target = string.format('redis backend `%s`, prefix %s', backend_name, prefix)
  elseif opts.map then
    target = opts.map
  end

  io.stderr:write(string.format('mode=%s target=%s lines=%d aliases=%d entries=%d written=%d kept=%d\n',
      opts.write and 'write' or 'dry-run', target, stats.lines, stats.aliases, stats.entries,
      written or 0, kept or 0))
  io.stderr:write(string.format('left out: lists=%d catch-alls=%d not-mailboxes=%d no-domain=%d ' ..
      'loops=%d same-account=%d duplicates=%d bad=%d\n',
      stats.multi, stats.catchall, stats.not_mailbox, stats.unqualified, stats.loops, stats.self,
      stats.duplicates, stats.bad))
  io.stderr:write(string.format('warnings=%d\n', stats.warnings))
end

local function handler(args)
  local opts = parser:parse(args)

  load_config(opts)

  if opts.command == 'resolve' then
    resolve_handler(opts)
  elseif opts.command == 'import' then
    import_handler(opts)
  else
    parser:error(string.format("command isn't implemented: %s", tostring(opts.command)))
  end
end

return {
  name = 'identity',
  aliases = { 'identity' },
  handler = handler,
  description = parser._description
}
