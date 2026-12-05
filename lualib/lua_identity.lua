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
-- @module lua_identity
-- The identity directory: who owns a domain, a mailbox, a login, a client
-- certificate or a network. It is configured by `identity { directory { } }`
-- and asked by the code that resolves the identity of a scan.
--
-- Keys are described in `lua_identity.keys`, values in `lua_identity.values`.
--
-- ## Backends
--
-- `directory.backends` is a list. Every backend in it is asked, in the order
-- of the list, about every key of a lookup that the cache does not have and
-- that is of a kind the backend serves; one lookup is one request to a
-- backend at most. The backends are equals:
--
-- * a key that one backend has and the others do not is found;
-- * a key that several backends have must have the same value in all of
--   them, otherwise its entry is `ambiguous` and nothing else: two sources
--   that disagree about an owner name none;
-- * if any backend that was asked fails or does not answer in time, the
--   lookup fails as a whole. A failure is never "not found": the backend
--   that is silent could have been the one to disagree. Nothing of a failed
--   lookup is cached.
--
-- Built in: `map` (`lua_identity.backend_map`) and `redis`
-- (`lua_identity.backend_redis`). Others are added with `register_backend`.
--
-- ## Cache
--
-- One per worker: `cache_size` elements (32768), found entries are kept for
-- `cache_ttl` (30 s), keys that no backend has for `negative_ttl` (10 s). A
-- mailbox that is not found is remembered only under a domain that has an
-- owner: for other domains anybody can make up addresses without end. The
-- owner must be known when the mailbox is looked up, so ask for the `d:`
-- keys of a mailbox together with its `a:` keys (a parent domain counts if
-- its entry has the `subdomains` flag). The cache is emptied when a backend
-- reports another revision of its data (the `rev` key of Redis, a reloaded
-- map).
--
-- A lookup can be made for a task that cannot wait (`sync`), and `known`
-- tells what is known without asking anybody who has to be waited for.
--
-- Networks are not cached and never cost a request: `lookup_ip` asks the
-- radix maps that are in memory. The resolver asks them only for a scan
-- whose rules can use the answer: an outbound one with no asserted tenant.
--
-- ## Resolver
--
-- `resolve` is the resolver of scan identities over the directory, and
-- `decide` is its rules as a function of plain tables (see
-- `lua_identity.precedence`). When the configuration has a directory, the
-- core makes `resolve` the resolver once the plugins and the `lua` files of
-- the configuration are loaded, unless one of them has called
-- `rspamd_config:set_identity_resolver` already: that resolver is kept.
-- Whoever sets a resolver after that (a post-init callback, a worker)
-- replaces it. Without a directory nothing is set, and the core resolves
-- the implicit identity itself, with no call into Lua.
--
-- `add_hook` is how something of the deciding entries (their settings first
-- of all) is passed on to the rest of the scan.
--]]

local logger = require "rspamd_logger"
local rspamd_util = require "rspamd_util"
local rspamd_ip = require "rspamd_ip"
local keys = require "lua_identity.keys"
local values = require "lua_identity.values"
local cache_lib = require "lua_identity.cache"
local precedence = require "lua_identity.precedence"
local lua_util = require "lua_util"

local settings_lib = require "plugins/settings"

local N = 'identity'

-- Where `resolve` leaves its reasons for `describe`, in the cache of a task
local explain_cache_key = 'identity_explain'
-- Recipients that `describe` prints
local describe_max_rcpts = 64

local exports = {}

exports.keys = keys
exports.values = values

local defaults = {
  cache_size = 32768,
  cache_ttl = 30.0,
  negative_ttl = 10.0,
  prefix = 'rsid:',
  timeout = 0.2,
}

exports.defaults = defaults

-- One log line about bad values per this many seconds, per worker
local invalid_log_interval = 10.0

local max_cache_size = 16777216
local max_ttl = 86400.0

local directory_options = {
  backends = true,
  prefix = true,
  cache_size = true,
  cache_ttl = true,
  negative_ttl = true,
}

-- Names of kinds as an option may spell them
local kind_aliases = {
  d = 'd', domain = 'd', domains = 'd',
  a = 'a', address = 'a', addresses = 'a',
  u = 'u', login = 'u', logins = 'u',
  c = 'c', cert = 'c', certs = 'c', certificate = 'c', certificates = 'c',
  t = 't', tenant = 't', tenants = 't',
}

local all_kinds = { d = true, a = true, u = true, c = true, t = true }

local backend_types = {}
local builtin_types = {
  map = 'lua_identity.backend_map',
  redis = 'lua_identity.backend_redis',
}

-- The directory of this Lua state, nil until `setup` succeeds
local state
-- The clock that `set_clock` has put in place of the monotonic one
local clock_override
-- What `add_hook` has collected
local hooks = {}

--[[[
-- @function lua_identity.register_backend(name, def)
-- Adds a kind of backend. It is used by listing it in
-- `identity.directory.backends` as `{ type = "<name>"; ... }`, so register
-- it when the plugin is loaded, not later.
--
-- `def` is a table:
--
-- * `lookup = function(task, keys, cb)`: `keys` is a list of
--   directory keys (`d:example.com`), all that the directory needs from this
--   backend for one scan. Call `cb(err, found[, rev])` exactly once, at once
--   or later: `found` is a table of the keys that exist with their values
--   (text or tables, see `lua_identity.values`), a key that is not there is
--   left out; `err` is a text when the backend could not tell. `rev`, if the
--   backend has such a thing, is any string that changes when its data does:
--   another value than the last time empties the cache.
-- * `sync = true`: the backend always calls back before `lookup` returns, so
--   it can also serve tasks that cannot wait.
-- * `kinds = { 'd', 'a' }`: the kinds of keys it has (all by default; the
--   option `kinds` of a configured backend narrows it further).
-- * `lookup_ip = function(task, ip)`: returns the value for an address
--   (`rspamd{ip}`) or nil, from memory.
-- * `configure = function(opts, ctx)`: called at configuration load with the
--   options of the entry of `backends`; returns a table with the fields
--   above for that entry, or nil and an error text, which stops the load.
--   `ctx` has `name`, `timeout` (of `identity`, seconds), `prefix`,
--   `flush(reason)` to empty the cache, and `redis_attrs` when the
--   directory is built by a tool and not by a server (see `setup`): a
--   backend that can answer without a scan to wait in should then do so
--   and say `sync = true`.
--
-- Data that a backend does not have yet (a map that was never read) is an
-- error and never a key that is not found, in a server and in a tool alike.
--
-- A backend that waits must hold a session event of the task until it calls
-- back (requests of `lua_redis`, `rspamd_http` and the like do), and must
-- give up within `identity.timeout` on its own: the scan waits for it in the
-- connect stage, where there is no symbol to keep the task for it.
-- @param {string} name `^[a-z][a-z0-9_]*$`, not `map` and not `redis`
-- @param {table} def
-- @return {boolean} true, or nil and an error text
--]]
exports.register_backend = function(name, def)
  if type(name) ~= 'string' or not name:find('^[a-z][a-z0-9_]*$') then
    return nil, 'bad backend name'
  elseif builtin_types[name] then
    return nil, string.format('the backend `%s` is built in', name)
  elseif type(def) ~= 'table' then
    return nil, 'a backend is a table'
  elseif type(def.lookup) ~= 'function' and type(def.lookup_ip) ~= 'function'
      and type(def.configure) ~= 'function' then
    return nil, 'a backend needs `lookup`, `lookup_ip` or `configure`'
  end

  backend_types[name] = def

  return true
end

local function get_backend_type(name)
  if builtin_types[name] then
    return require(builtin_types[name])
  end

  return backend_types[name]
end

local function as_list(v)
  if type(v) ~= 'table' then
    return { v }
  elseif v[1] == nil and next(v) ~= nil then
    -- One object where a list is expected
    return { v }
  end

  return v
end

local function parse_kinds(spec, where)
  local kinds = {}

  for _, name in ipairs(as_list(spec)) do
    local kind = type(name) == 'string' and kind_aliases[name]

    if not kind then
      return nil, string.format('%s: unknown kind `%s`', where, tostring(name))
    end

    kinds[kind] = true
  end

  return kinds
end

local function kinds_of(def_kinds, where)
  if def_kinds == nil then
    return all_kinds
  elseif type(def_kinds) ~= 'table' then
    return nil, where .. ': `kinds` must be a list'
  elseif def_kinds[1] ~= nil then
    return parse_kinds(def_kinds, where)
  end

  -- A set already
  return def_kinds
end

local function check_number(directory, name, min, max, whole)
  local v = directory[name]

  if v == nil then
    return defaults[name]
  elseif type(v) ~= 'number' or v ~= v or v < min or v > max or (whole and v ~= math.floor(v)) then
    -- Not `string.format`: it prints a limit as `86400.0` under Lua 5.3+
    return nil, logger.slog('`%s` must be a %snumber from %s to %s', name,
        whole and 'whole ' or '', min, max)
  end

  return v
end

local function flush_state(st, reason)
  st.gen = st.gen + 1
  local n = st.cache:flush()

  if n > 0 then
    logger.infox(rspamd_config, 'identity: directory: %s, %s cached entries are dropped',
        reason, n)
  end
end

--[[[
-- @function lua_identity.setup(cfg, directory[, opts])
-- Builds the directory from `identity.directory`. The core calls it when the
-- configuration is loaded; an error stops the load.
--
-- A tool that builds the directory outside of a server (`rspamadm`) passes
-- `redis_attrs`: the attributes of a Redis request that is made with no task
-- (`config`, `ev_base`, `session`). The `redis` backend then answers a
-- `lookup` that is made from the coroutine of the tool before it returns,
-- and fails one that is made from anywhere else: the resolver, which the
-- core calls outside of any coroutine, is such a place. The cache keeps
-- every answer of such a directory, so the tool looks the keys up itself
-- and lets the core resolve after that.
-- @param {rspamd_config} cfg
-- @param {table} directory the `directory` object of the configuration
-- @param {table} opts `timeout`: `identity.timeout` in seconds; `clock`: a function that returns the time in seconds (tests); `redis_attrs`: for a tool, see below
-- @return {boolean} true, or false and an error text
--]]
exports.setup = function(cfg, directory, opts)
  opts = opts or {}

  if type(directory) ~= 'table' then
    return false, '`directory` must be an object'
  end

  for option in pairs(directory) do
    if not directory_options[option] then
      return false, string.format('unknown option `%s`', tostring(option))
    end
  end

  local why
  local st = {
    backends = {},
    gen = 0,
    clock = opts.clock or clock_override or rspamd_util.get_ticks,
    timeout = opts.timeout or defaults.timeout,
    invalid = 0,
    invalid_logged = 0,
    invalid_suppressed = 0,
    -- A tool has built the directory, for the few questions of one run:
    -- nobody can make it remember addresses without end, so every key that
    -- is not found is remembered
    tool = opts.redis_attrs ~= nil,
    lookups = 0,
    errors = 0,
    requests = 0,
  }

  local cache_size, cache_ttl, negative_ttl
  cache_size, why = check_number(directory, 'cache_size', 1, max_cache_size, true)
  if not cache_size then
    return false, why
  end
  cache_ttl, why = check_number(directory, 'cache_ttl', 0, max_ttl)
  if not cache_ttl then
    return false, why
  end
  negative_ttl, why = check_number(directory, 'negative_ttl', 0, max_ttl)
  if not negative_ttl then
    return false, why
  end

  local prefix = directory.prefix
  if prefix == nil then
    prefix = defaults.prefix
  elseif type(prefix) ~= 'string' then
    return false, '`prefix` must be a string'
  end

  if type(directory.backends) ~= 'table' or next(directory.backends) == nil then
    return false, 'no backend is defined: `backends` must be a list of objects'
  end

  local names = {}

  for i, bopts in ipairs(as_list(directory.backends)) do
    if type(bopts) ~= 'table' then
      return false, string.format('backend #%s must be an object', i)
    end

    local btype = bopts.type

    if type(btype) ~= 'string' then
      return false, string.format('backend #%s has no `type`', i)
    end

    local name = bopts.name or btype

    if type(name) ~= 'string' or #name == 0 then
      return false, string.format('backend #%s: `name` must be a string', i)
    elseif names[name] then
      return false, string.format('two backends are named `%s`: give them different `name`s', name)
    end

    names[name] = true

    local where = string.format('backend `%s`', name)
    local def = get_backend_type(btype)

    if not def then
      return false, string.format('%s: unknown type `%s` (`map`, `redis` and what plugins ' ..
          'have registered are known)', where, btype)
    end

    local instance = def

    if type(def.configure) == 'function' then
      -- `kinds` is ours, the rest belongs to the backend
      local own = {}
      for k, v in pairs(bopts) do
        if k ~= 'kinds' then
          own[k] = v
        end
      end

      local ctx = {
        name = name,
        timeout = st.timeout,
        prefix = prefix,
        redis_attrs = opts.redis_attrs,
        flush = function(reason)
          flush_state(st, string.format('%s: %s', where, reason or 'flush'))
        end,
      }

      instance, why = def.configure(own, ctx)

      if type(instance) ~= 'table' then
        return false, string.format('%s: %s', where, tostring(why or 'cannot be configured'))
      end
    end

    local kinds
    kinds, why = kinds_of(instance.kinds, where)

    if not kinds then
      return false, why
    end

    if bopts.kinds ~= nil then
      local narrowed
      narrowed, why = parse_kinds(bopts.kinds, where)

      if not narrowed then
        return false, why
      end

      for kind in pairs(narrowed) do
        if not kinds[kind] then
          return false, string.format('%s: it has no keys of the kind `%s`', where, kind)
        end
      end

      kinds = narrowed
    end

    if type(instance.lookup) ~= 'function' and type(instance.lookup_ip) ~= 'function' then
      return false, string.format('%s: it has neither `lookup` nor `lookup_ip`', where)
    end

    st.backends[#st.backends + 1] = {
      name = name,
      type = btype,
      kinds = kinds,
      sync = instance.sync and true or false,
      lookup = instance.lookup,
      lookup_ip = instance.lookup_ip,
      instance = instance,
      requests = 0,
      errors = 0,
    }
  end

  st.cache = cache_lib.new({ size = cache_size, ttl = cache_ttl, negative_ttl = negative_ttl })
  state = st

  logger.infox(cfg, 'identity: directory: %s backends, cache of %s entries, ' ..
      'ttl %s s, negative ttl %s s', #st.backends, cache_size, cache_ttl, negative_ttl)

  return true
end

--[[[
-- @function lua_identity.find_backend(btype)
-- The first backend of a type that the directory has, for a tool that has
-- to write where the directory reads (`rspamadm identity import`)
-- @param {string} btype type of the backend (`redis`)
-- @return {table} what the backend has made of its options (for `redis`: `prefix`, and `store` when the directory was built with `redis_attrs`), and its name; nil if there is none
--]]
exports.find_backend = function(btype)
  for _, b in ipairs(state and state.backends or {}) do
    if b.type == btype then
      return b.instance, b.name
    end
  end

  return nil
end

--[[[
-- @function lua_identity.reset()
-- Drops the directory and the hooks of the resolver: `is_configured` is
-- false again
--]]
exports.reset = function()
  state = nil
  hooks = {}
end

--[[[
-- @function lua_identity.set_clock(clock)
-- Replaces the clock that the cache lives by: a function that returns the
-- time in seconds. The default is the monotonic clock of the process. This
-- is for tests, which move the time instead of waiting for it.
-- @param {function} clock or nil for the default one
--]]
exports.set_clock = function(clock)
  clock_override = clock

  if state then
    state.clock = clock or rspamd_util.get_ticks
  end
end

--[[[
-- @function lua_identity.is_configured()
-- @return {boolean} true if this configuration has a directory
--]]
exports.is_configured = function()
  return state ~= nil
end

--[[[
-- @function lua_identity.flush([reason])
-- Empties the cache of this worker
--]]
exports.flush = function(reason)
  if state then
    flush_state(state, reason or 'flush')
  end
end

--[[[
-- @function lua_identity.stats()
-- Counters of this worker since it has started
-- @return {table} `lookups`, `errors`, `requests` (to backends), `hits`, `negative_hits`, `misses` (keys in the cache), `flushes`, `cached`, `invalid` (bad values seen), and `backends`: name -> `{requests, errors}`; nil with no directory
--]]
exports.stats = function()
  local st = state

  if not st then
    return nil
  end

  local res = {
    lookups = st.lookups,
    errors = st.errors,
    requests = st.requests,
    hits = st.cache.hits,
    negative_hits = st.cache.negative_hits,
    misses = st.cache.misses,
    flushes = st.cache.flushes,
    cached = st.cache:size(),
    invalid = st.invalid,
    invalid_logged = st.invalid_logged,
    backends = {},
  }

  for _, b in ipairs(st.backends) do
    res.backends[b.name] = { requests = b.requests, errors = b.errors }
  end

  return res
end

-- A broken record is worth a line, a broken directory is not worth a flood
local function log_invalid(st, task, key, reason)
  local now = st.clock()

  st.invalid = st.invalid + 1

  if st.last_invalid_log and now - st.last_invalid_log < invalid_log_interval then
    st.invalid_suppressed = st.invalid_suppressed + 1

    return
  end

  logger.warnx(task, 'identity: directory: the value of `%s` cannot be used (%s), ' ..
      'the key is ambiguous; %s more of the kind since the last such line',
      key, reason, st.invalid_suppressed)
  st.last_invalid_log = now
  st.invalid_logged = st.invalid_logged + 1
  st.invalid_suppressed = 0
end

local function owner_in(found, st, key, now)
  local entry = found[key]

  if entry == nil then
    entry = st.cache:get(key, now, true)
  end

  return entry or nil
end

-- A mailbox that does not exist is remembered only where somebody owns the
-- domain: that the lookup itself or the cache must know already
local function domain_is_owned(st, found, domain, now)
  if owner_in(found, st, 'd:' .. domain, now) then
    return true
  end

  for _, parent in ipairs(keys.parent_domains(domain)) do
    local entry = owner_in(found, st, parent, now)

    if entry and entry.flags.subdomains then
      return true
    end
  end

  return false
end

local function may_cache_negative(st, found, key, now)
  if key:sub(1, 1) ~= 'a' then
    return true
  end

  local domain = keys.address_domain(key)

  return domain ~= nil and domain_is_owned(st, found, domain, now)
end

--[[[
-- @function lua_identity.lookup(task, keys, cb[, opts])
-- Looks keys up: in the cache first, then in the backends, all the missing
-- keys in one request per backend.
--
-- `cb(err, entries)` is called exactly once, maybe before the function
-- returns. Without an error `entries` is a table of the keys that were found
-- with their entries (`{tenant, account, flags, apply}`, see
-- `lua_identity.values`; never change an entry, it is shared); a key that is
-- not there is not in the directory. With an error (a text) nothing is
-- known: a backend has failed or has not answered in time, and that is not
-- the same as "not found".
-- @param {rspamd_task} task
-- @param {table} keys list of keys, see `lua_identity.keys`
-- @param {function} cb
-- @param {table} opts `sync = true`: the task cannot wait, so only the cache and the backends that answer at once are asked, and a key that needs another backend is an error
--]]
local function lookup(task, klist, cb, opts, retried)
  local st = state

  if not st then
    cb('no directory is configured')
    return
  end

  if type(klist) ~= 'table' then
    st.errors = st.errors + 1
    cb('keys must be a list')
    return
  end

  local sync = opts and opts.sync
  local now = st.clock()
  local found, missing, seen = {}, {}, {}

  st.lookups = st.lookups + 1

  for _, key in ipairs(klist) do
    if not seen[key] then
      seen[key] = true

      local kind, why = keys.split(key)

      if not kind then
        st.errors = st.errors + 1
        cb(string.format('bad key (%s)', why))
        return
      end

      local cached = st.cache:get(key, now)

      if cached == nil then
        missing[#missing + 1] = key
      elseif cached then
        found[key] = cached
      end
    end
  end

  if #missing == 0 then
    cb(nil, found)
    return
  end

  local lk = {
    gen = st.gen,
    pending = 0,
    armed = false,
    done = false,
    answers = {},
    asked = {},
  }

  local function complete()
    if lk.done then
      return
    end

    lk.done = true

    if lk.err then
      st.errors = st.errors + 1
      cb(lk.err)
      return
    end

    if lk.gen ~= st.gen then
      if opts and opts.replan then
        opts.replan()
      elseif retried then
        st.errors = st.errors + 1
        cb('directory changed during lookup')
      else
        lookup(task, klist, cb, opts, true)
      end
      return
    end

    local tnow = st.clock()

    for _, key in ipairs(missing) do
      local list = lk.answers[key]

      if list then
        local entry = list[1].entry

        for i = 2, #list do
          if not values.equal(entry, list[i].entry) then
            entry = values.invalid(string.format('the backends `%s` and `%s` disagree',
                list[1].backend, list[i].backend))
            break
          end
        end

        if entry.invalid then
          log_invalid(st, task, key, entry.invalid)
        end

        found[key] = entry
      end
    end

    for _, key in ipairs(missing) do
      if found[key] then
        st.cache:set(key, found[key], tnow)
      elseif lk.asked[key] and (st.tool or may_cache_negative(st, found, key, tnow)) then
        st.cache:set_negative(key, tnow)
      end
    end

    cb(nil, found)
  end

  for _, b in ipairs(st.backends) do
    local bkeys = {}

    if b.lookup then
      for _, key in ipairs(missing) do
        if b.kinds[key:sub(1, 1)] then
          bkeys[#bkeys + 1] = key
        end
      end
    end

    if #bkeys > 0 then
      if sync and not b.sync then
        lk.err = lk.err or string.format('the backend `%s` cannot answer at once', b.name)
      else
        local answered = false

        local function backend_cb(err, res, rev)
          if answered then
            logger.errx(task, 'identity: directory: the backend `%s` has answered twice', b.name)
            return
          end

          answered = true

          if err then
            b.errors = b.errors + 1
            lk.err = lk.err or string.format('the backend `%s` has failed: %s', b.name, tostring(err))
          elseif type(res) ~= 'table' then
            b.errors = b.errors + 1
            lk.err = lk.err or string.format('the backend `%s` has given no table', b.name)
          else
            if rev ~= nil and lk.gen == st.gen then
              rev = tostring(rev)

              if b.rev ~= nil and b.rev ~= rev then
                flush_state(st, string.format('the revision of the backend `%s` has changed', b.name))
              end

              b.rev = rev
            end

            for _, key in ipairs(bkeys) do
              local raw = res[key]

              if raw ~= nil then
                local kind, value = keys.split(key)
                local entry, why = values.parse(kind, value, raw)

                if not entry then
                  entry = values.invalid(why)
                end

                local list = lk.answers[key]

                if not list then
                  list = {}
                  lk.answers[key] = list
                end

                list[#list + 1] = { backend = b.name, entry = entry }
              end
            end
          end

          lk.pending = lk.pending - 1

          if lk.armed and lk.pending == 0 then
            complete()
          end
        end

        for _, key in ipairs(bkeys) do
          lk.asked[key] = true
        end

        lk.pending = lk.pending + 1
        st.requests = st.requests + 1
        b.requests = b.requests + 1

        local ok, lerr = pcall(b.lookup, task, bkeys, backend_cb)

        if not ok and not answered then
          backend_cb(tostring(lerr))
        end
      end
    end
  end

  lk.armed = true

  if lk.pending == 0 then
    complete()
  end
end

exports.lookup = lookup

--[[[
-- @function lua_identity.known(task, keys)
-- What can be told about keys at once: from the cache and from the backends
-- that never wait. Nothing is requested from anywhere.
-- @param {rspamd_task} task
-- @param {table} keys list of keys
-- @return {table} entries of the keys that are found
-- @return {table} list of the keys that only a backend that has to be waited for can tell about (they may or may not exist); every key if a backend has failed
--]]
exports.known = function(task, klist)
  local st = state

  if not st then
    return {}, klist
  end

  local now = st.clock()
  local askable, unknown = {}, {}

  for _, key in ipairs(klist) do
    local kind = keys.split(key)
    local waits = false

    if kind and st.cache:get(key, now, true) == nil then
      for _, b in ipairs(st.backends) do
        if b.lookup and b.kinds[kind] and not b.sync then
          waits = true
          break
        end
      end
    end

    if waits or not kind then
      unknown[#unknown + 1] = key
    else
      askable[#askable + 1] = key
    end
  end

  local res_err, res

  exports.lookup(task, askable, function(err, entries)
    res_err, res = err, entries
  end, { sync = true })

  if res_err or not res then
    return {}, klist
  end

  return res, unknown
end

--[[[
-- @function lua_identity.lookup_ip(task, ip)
-- Finds the entry of the network that an address belongs to (the most
-- specific one). Networks live in memory only: this never waits and never
-- costs a request.
-- @param {rspamd_task} task
-- @param {rspamd_ip|string} ip
-- @return {table} the entry, or nil when no network has the address; nil and an error text if a backend has failed
--]]
exports.lookup_ip = function(task, ip)
  local st = state

  if not st then
    return nil, 'no directory is configured'
  end

  if type(ip) == 'string' then
    ip = rspamd_ip.from_string(ip)
  end

  if not ip or not ip:is_valid() then
    return nil
  end

  local ip_str = ip:to_string()

  local entry, first

  for _, b in ipairs(st.backends) do
    if b.lookup_ip then
      local ok, raw = pcall(b.lookup_ip, task, ip)

      if not ok then
        b.errors = b.errors + 1
        st.errors = st.errors + 1

        return nil, string.format('the backend `%s` has failed: %s', b.name, tostring(raw))
      end

      if raw ~= nil then
        local parsed, why = values.parse('ip', ip_str, raw)

        if not parsed then
          parsed = values.invalid(why)
        end

        if not entry then
          entry, first = parsed, b.name
        elseif not values.equal(entry, parsed) then
          entry = values.invalid(string.format('the backends `%s` and `%s` disagree', first, b.name))
          break
        end
      end
    end
  end

  if entry and entry.invalid then
    log_invalid(st, task, 'ip:' .. ip_str, entry.invalid)
  end

  return entry
end

--[[[
-- @function lua_identity.prepare(facts[, task])
-- See `lua_identity.precedence.prepare`
--]]
exports.prepare = precedence.prepare

--[[[
-- @function lua_identity.plan(case[, known, unknown])
-- See `lua_identity.precedence.plan`
--]]
exports.plan = precedence.plan

--[[[
-- @function lua_identity.decide(facts, entries)
-- The rules that say who a scan is for, applied to plain tables: the facts
-- of a request and the answers of the directory. See
-- `lua_identity.precedence` for the facts and for the rules.
-- @param {table} facts
-- @param {table} entries entries by key, as `lookup` gives them
-- @return {table} the identity as the core takes it from a resolver
-- @return {table} evidence: what has decided and what came with it
--]]
exports.decide = precedence.decide

--[[[
-- @function lua_identity.add_hook(func)
-- Adds a function that `resolve` calls for every identity that the core has
-- accepted from it: `func(task, result, evidence)` with the two tables that
-- `decide` returns (for a directory that has failed: the status `error` and
-- `evidence.error`). It runs in the connect stage, right after the identity
-- is sealed, so `task:get_identity()` shows the same.
--
-- This is the way to carry something of the deciding directory entries to
-- the later stages of a scan, the settings in `evidence.layers` first of
-- all. The connect stage comes before the message is read, and what is put
-- into the Lua cache of the task there is dropped when the message appears:
-- pass things on with `lua_settings.collect_layer` (`task:add_settings_layer`)
-- or read them from the sealed identity, never from the task cache. The
-- tables are shared with the cache of the directory: never change them.
-- @param {function} func
--]]
exports.add_hook = function(func)
  assert(type(func) == 'function', 'a hook is a function')
  hooks[#hooks + 1] = func
end

local function run_hooks(task, result, evidence)
  for _, hook in ipairs(hooks) do
    local ok, err = pcall(hook, task, result, evidence)

    if not ok then
      logger.errx(task, 'identity: a hook of the resolver has failed: %s', err)
    end
  end
end

-- What a request has told, as `lua_identity.precedence` wants it. The core
-- passes only what the source is trusted for, so what is there is believed.
local function gather_facts(task, ctx)
  local facts = {
    lane = ctx.lane,
    directory = state ~= nil,
    trust = {
      identity = ctx.asserted ~= nil,
      user = ctx.login ~= nil or ctx.cert_subject ~= nil,
      deliver_to = ctx.deliver_to ~= nil,
      ip = ctx.ip ~= nil,
    },
    connector = ctx.connector,
    asserted = ctx.asserted,
    login = ctx.login,
    cert_subject = ctx.cert_subject,
    deliver_to = ctx.deliver_to,
    verify_tenant = ctx.verify_tenant,
    max_rcpts = ctx.max_rcpts,
  }

  -- The envelope as it was received: what a rewrite has put in place of an
  -- address is not asked about, and the headers of the message never are
  facts.rcpts = task:get_recipients({ 'smtp', 'orig' }) or {}

  local from = task:get_from({ 'smtp', 'orig' })

  facts.sender = from and from[1] or nil

  return facts
end

-- True if a key of the kind may have to be waited for
local function kind_waits(st, kind)
  for _, b in ipairs(st.backends) do
    if b.lookup and b.kinds[kind] and not b.sync then
      return true
    end
  end

  return false
end

local function describe(result, evidence)
  return string.format('status=%s, source=%s, rule=%s, key=%s', result.status, result.source,
      evidence.rule or '-', evidence.key or '-')
end

--[[[
-- @function lua_identity.resolve(task, ctx, done)
-- The resolver of scan identities over the directory: the function that
-- `rspamd_config:set_identity_resolver` takes. The core sets it by itself
-- when the configuration has a directory and nobody else has set a resolver
-- while the plugins and the Lua files of the configuration were loaded;
-- whoever sets one later replaces it, and may call this function from its
-- own resolver.
--
-- It gathers the facts of the request (`ctx`, the envelope sender and the
-- envelope recipients as they were received), asks the directory once for
-- all the keys that the rules can need, and answers with what
-- `lua_identity.decide` says. One lookup is always enough: the keys of
-- parent domains ride in it. A directory that fails gives the status
-- `error`, and so does a backend that would have to be waited for when the
-- task cannot wait (`ctx.sync`).
--
-- The answer is always given through `done`, before the function returns
-- when the cache and the backends that never wait have all the keys.
-- Without a directory the answer is the implicit identity, the same as the
-- core gives when it has no resolver.
-- @param {rspamd_task} task
-- @param {table} ctx what the core knows, see `rspamd_config:set_identity_resolver`
-- @param {function} done takes the result
--]]
local function resolve(task, ctx, done, retried)
  local st = state
  local facts = gather_facts(task, ctx)
  -- Somebody asks why (`/identity/resolve`, `rspamadm identity resolve`):
  -- what was asked and what was found is kept for `describe`
  local trace = ctx.explain and { ctx = ctx, facts = facts } or nil

  local function answer(result, evidence)
    if trace then
      trace.result = result
      trace.evidence = evidence
      -- Such a task never gets a message, so its cache is never dropped
      task:cache_set(explain_cache_key, trace)
    end

    if result.status == 'cross' then
      -- The only place where the tenants of such a scan are named
      logger.infox(task, 'identity: the recipients belong to %s tenants (%s) and %s have no owner',
          result.n_tenants, table.concat(evidence.tenants or {}, ', '), result.n_unowned)
    elseif result.status == 'ambiguous' or result.status == 'error' then
      logger.infox(task, 'identity: %s: %s', result.status,
          evidence.why or evidence.error or 'no reason')
    else
      lua_util.debugm(N, task, 'identity: %s%s%s', describe(result, evidence),
          evidence.why and ': ' or '', evidence.why or '')
    end

    if evidence.sender_tenant then
      logger.infox(task, 'identity: the scan is of the tenant %s and the domain of its envelope ' ..
          'sender is of the tenant %s', result.tenant, evidence.sender_tenant)
    end

    local ok, why = done(result)

    if ok then
      run_hooks(task, result, evidence)
    else
      lua_util.debugm(N, task, 'identity: the answer was not taken: %s', why)
    end
  end

  local function fail(err)
    answer({ status = 'error', lane = ctx.lane, source = 'none' }, { rule = 'error', layers = {}, error = err })
  end

  local function replan()
    if retried then
      fail('directory changed during resolution')
    else
      resolve(task, ctx, done, true)
    end
  end

  local gen = st and st.gen

  -- Only where the rules can use the answer: a directory that cannot tell
  -- the network of a client (a map of networks that was never read) must
  -- not fail a scan that is decided by its recipients or by an assertion
  if st and ctx.ip and precedence.uses_network(facts) then
    local entry, err = exports.lookup_ip(task, ctx.ip)

    if err then
      fail(err)

      return
    end

    facts.ip = entry

    if trace then
      trace.network = entry or false
    end
  end

  local case = precedence.prepare(facts, task)

  if not st then
    answer(precedence.decide(case, {}))

    return
  end

  -- Where mailboxes have to be waited for, what is known about their domains
  -- at once tells which of them have no entries of their own (`no_addrs`),
  -- and these are not asked about
  local klist, domain_keys, has_mailboxes = precedence.plan(case)

  if has_mailboxes and kind_waits(st, 'a') then
    local known, unknown = exports.known(task, domain_keys)

    if gen ~= st.gen then
      replan()
      return
    end

    klist = precedence.plan(case, known, unknown)
  end

  if trace then
    trace.keys = klist
  end

  if #klist == 0 then
    answer(precedence.decide(case, {}))

    return
  end

  exports.lookup(task, klist, function(err, entries)
    if err then
      fail(err)
    else
      if trace then
        trace.entries = entries
      end

      answer(precedence.decide(case, entries))
    end
  end, { sync = ctx.sync, replan = replan })
end

exports.resolve = resolve

local function sorted_names(set)
  local names = {}

  for name, on in pairs(set or {}) do
    if on then
      names[#names + 1] = name
    end
  end

  table.sort(names)

  return names
end

-- An entry of the directory as it is told to a human: never its settings,
-- only that it has some
local function describe_entry(key, entry)
  local res = { key = key, found = entry ~= nil }

  if entry then
    res.tenant = entry.tenant
    res.account = entry.account
    res.invalid = entry.invalid

    local flags = sorted_names(entry.flags)

    if #flags > 0 then
      res.flags = flags
    end

    if entry.apply ~= nil then
      res.settings = true
    end
  end

  return res
end

--[[[
-- @function lua_identity.describe(task)
-- Tells who a scan is for and why, for a human who debugs attribution: the
-- answer of the `/identity/resolve` command of the controller and of
-- `rspamadm identity resolve`. The identity of the task is resolved if it
-- was not yet.
--
-- The result is a table:
--
-- * `identity`: `status`, `lane`, `source`, `tenant`, `account`, `connector`,
--   `profile` (the settings id that the lane or the connector binds), `flags`
--   (a list of names), `n_tenants`, `n_unowned`;
-- * `principal_recipient`: the canonical recipient that statistics and
--   limits are keyed by, as the request alone names it (the `Deliver-To`,
--   else the envelope recipient). The tools read no message, so what a
--   message adds is never shown here: unless the request has a trusted
--   `Deliver-To`, a `Delivered-To` header of the scanned message goes
--   before the envelope recipient, and its To, Cc and Bcc headers stand in
--   when the request names nobody;
-- * `trust`: what the client of the request is trusted for, by the name of
--   the trust bit;
-- * `inputs`: what of the request has passed the trust gate and was used:
--   `user`, `deliver_to`, `ip`, `cert_subject`, `asserted`, `from`, `rcpts`.
--   An input that the client is not trusted for is not there, and with no
--   input at all there is no `inputs`;
-- * `directory`: whether a directory is configured;
-- * `evidence`: `rule` (which rules have decided: `inbound`, `outbound`,
--   `asserted`, `implicit`), `key` (the entry that has decided), `why`,
--   `error` (a directory that has failed), `tenants` (of a cross tenant
--   scan), `sender_tenant`, `keys` (every key that was looked up, in the
--   order of the lookup: `{ key, found, tenant, account, flags, settings }`),
--   `network` (the entry of the network of the client, when the rules of
--   the scan can look at it: outbound, with no asserted tenant), `layers` (the
--   settings layers that such a scan collects from the directory:
--   `{ name, level, rank }`) and `dropped_layers` (`{ name, reason }`).
--
-- The evidence is complete when the resolver of the directory
-- (`lua_identity.resolve`) has resolved a task that was told to explain
-- (`task:simulate_identity_peer`); otherwise only what the task itself
-- shows is told. Settings of the entries are never printed.
-- @param {rspamd_task} task
-- @return {table} see above
--]]
exports.describe = function(task)
  local id = task:get_identity()
  local trace = task:cache_get(explain_cache_key)
  local res = {
    identity = {
      status = id.status,
      lane = id.lane,
      source = id.source,
      tenant = id.tenant,
      account = id.account,
      connector = id.connector,
      profile = id.profile,
      n_tenants = id.n_tenants,
      n_unowned = id.n_unowned,
    },
    principal_recipient = task:get_principal_recipient(),
    trust = task:get_identity_trust(),
    directory = state ~= nil,
    inputs = {},
    evidence = {},
  }

  id.flags.sealed = nil
  local flags = sorted_names(id.flags)

  if #flags > 0 then
    res.identity.flags = flags
  end

  local inputs = res.inputs
  local from = task:get_from({ 'smtp', 'orig' })

  if from and from[1] then
    inputs.from = from[1].addr
  end

  local rcpts = {}

  for i, rcpt in ipairs(task:get_recipients({ 'smtp', 'orig' }) or {}) do
    if i > describe_max_rcpts then
      inputs.rcpts_more = true
      break
    end

    rcpts[#rcpts + 1] = rcpt.addr
  end

  if #rcpts > 0 then
    inputs.rcpts = rcpts
  end

  if trace then
    local ctx = trace.ctx

    inputs.user = ctx.login
    inputs.deliver_to = ctx.deliver_to
    inputs.cert_subject = ctx.cert_subject
    inputs.ip = ctx.ip and tostring(ctx.ip) or nil
    inputs.asserted = ctx.asserted
  else
    -- What the task holds has passed the gate when it was read
    local trust = res.trust
    local user = task:get_user()

    if user and trust.user then
      inputs.user = user
    end

    local deliver_to = task:get_request_header('Deliver-To')

    if deliver_to and trust.deliver_to then
      inputs.deliver_to = tostring(deliver_to)
    end

    local ip = task:get_from_ip()

    if ip and ip:is_valid() and trust.ip then
      inputs.ip = tostring(ip)
    end
  end

  local evidence = res.evidence

  if trace and trace.evidence then
    local ev = trace.evidence

    evidence.rule = ev.rule
    evidence.key = ev.key
    evidence.why = ev.why
    evidence.error = ev.error
    evidence.sender_tenant = ev.sender_tenant

    -- The one place besides the log where the tenants of such a scan are named
    if id.status == 'cross' and ev.tenants and #ev.tenants > 0 then
      evidence.tenants = ev.tenants
    end

    if trace.keys and #trace.keys > 0 then
      local entries = trace.entries or {}
      local list = {}

      for i, key in ipairs(trace.keys) do
        list[i] = describe_entry(key, entries[key])
      end

      evidence.keys = list
    end

    if trace.network then
      evidence.network = describe_entry('ip', trace.network)
    end

    -- The same function as the settings module collects them with
    local layers, dropped = settings_lib.directory_layers(id, ev.layers)

    if #layers > 0 then
      evidence.layers = {}

      for i, layer in ipairs(layers) do
        evidence.layers[i] = { name = layer.name, level = layer.level, rank = layer.rank }
      end
    end

    if #dropped > 0 then
      evidence.dropped_layers = dropped
    end
  else
    evidence.rule = id.status == 'implicit' and 'implicit' or 'core'
  end

  if next(inputs) == nil then
    -- Nothing has passed the gate: an empty table would not tell a list
    -- from an object when it is written as JSON
    res.inputs = nil
  end

  return res
end

return exports
