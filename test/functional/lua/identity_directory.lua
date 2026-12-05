-- A small resolver over the identity directory for 193_identity_directory.
-- It is not the resolver of rspamd: it looks up what a request header tells
-- it to (`Dir-Mode`) and takes the first entry it finds.
--
--   rcpt (default) - the first envelope recipient: its address keys, the keys
--                    of its domain and of the parents of that domain
--   domain         - the domain of the first envelope recipient only
--   login          - the authenticated user
--   cert           - the `Dir-Cert` header as a certificate subject
--   tenant         - the `Dir-Tenant` header as a tenant id
--   ip             - the address of the SMTP client, in the radix
--
-- The cache lives by a clock that stands still: `Clock-Advance: <seconds>`
-- moves it before the lookup, so no test waits for a time to live to pass.

local rspamd_logger = require "rspamd_logger"
local lua_util = require "lua_util"
local lua_identity = require "lua_identity"
local keys = lua_identity.keys

local fake_now = 100000.0

lua_identity.set_clock(function()
  return fake_now
end)

local sources = {
  a = 'rcpt_addr',
  d = 'rcpt_domain',
  u = 'auth',
  c = 'cert',
  t = 'asserted',
}

local function header(task, name)
  local hdr = task:get_request_header(name)

  return hdr and tostring(hdr) or nil
end

-- What the directory has done for one scan, for DIRECTORY_STATS
local function remember(task, before, err)
  local after = lua_identity.stats()
  local fields = {
    'requests=' .. (after.requests - before.requests),
    'redis=' .. (after.backends.redis.requests - before.backends.redis.requests),
    'hits=' .. (after.hits - before.hits),
    'negative_hits=' .. (after.negative_hits - before.negative_hits),
    'flushes=' .. (after.flushes - before.flushes),
    'error=' .. tostring(err ~= nil),
  }

  task:get_mempool():set_variable('directory_test', table.concat(fields, ','))
end

rspamd_config:set_identity_resolver(function(task, ctx, done)
  local advance = header(task, 'Clock-Advance')
  if advance then
    fake_now = fake_now + tonumber(advance)
  end

  local mode = header(task, 'Dir-Mode') or 'rcpt'
  local before = lua_identity.stats()

  if mode == 'ip' then
    local entry, err = lua_identity.lookup_ip(task, task:get_from_ip())

    remember(task, before, err)

    if err then
      return { status = 'error' }
    elseif not entry then
      return { status = 'unresolved' }
    elseif entry.flags.ambiguous then
      return { status = 'ambiguous' }
    end

    return {
      status = 'resolved',
      tenant = entry.tenant,
      source = 'ip_sender',
      flags = entry.flags.exclusive and { 'authoritative' } or nil,
    }
  end

  -- The keys in the order of their weight, and those that count only with
  -- the `subdomains` flag
  local order, parents = {}, {}
  local why

  local function add(list)
    for _, key in ipairs(list or {}) do
      order[#order + 1] = key
    end
  end

  if mode == 'rcpt' or mode == 'domain' then
    local rcpt = (task:get_recipients('smtp') or {})[1]

    if rcpt then
      local akeys, dkeys, wire

      if mode == 'rcpt' then
        local reason
        akeys, reason = keys.address(rcpt, task)
        add(akeys)

        if not akeys then
          why = reason
        end
      end

      dkeys, wire = keys.domain(rcpt.domain, task)
      add(dkeys)

      if not dkeys then
        -- The second result is the reason then
        why = why or wire
      elseif mode == 'rcpt' then
        for _, key in ipairs(keys.parent_domains(wire)) do
          order[#order + 1] = key
          parents[key] = true
        end
      end
    end
  elseif mode == 'login' then
    local key
    key, why = keys.login(ctx.login, ctx.connector and ctx.connector.auth_canon)
    add({ key })
  elseif mode == 'cert' then
    local key
    key, why = keys.cert(header(task, 'Dir-Cert'))
    add({ key })
  elseif mode == 'tenant' then
    local key
    key, why = keys.tenant(header(task, 'Dir-Tenant'))
    add({ key })
  else
    error('unknown directory test mode: ' .. mode)
  end

  rspamd_logger.infox(task, 'TEST_DIRECTORY keys: %s; %s', table.concat(order, ' '), why or 'all good')

  lua_identity.lookup(task, order, function(err, entries)
    remember(task, before, err)

    if err then
      rspamd_logger.infox(task, 'TEST_DIRECTORY error: %s', err)
      done({ status = 'error' })
      return
    end

    for _, key in ipairs(order) do
      local entry = entries[key]

      if entry and (not parents[key] or entry.flags.subdomains) then
        rspamd_logger.infox(task, 'TEST_DIRECTORY found: %s', key)

        if entry.flags.ambiguous or not entry.tenant then
          done({ status = 'ambiguous' })
        else
          done({
            status = 'resolved',
            tenant = entry.tenant,
            account = entry.account,
            source = sources[key:sub(1, 1)],
          })
        end

        return
      end
    end

    done({ status = 'unresolved' })
  end, { sync = ctx.sync })
end)

rspamd_config:register_symbol({
  name = 'DIRECTORY_STATS',
  score = 0.0,
  type = 'postfilter',
  flags = 'nostat,explicit_disable',
  callback = function(task)
    local fields = task:get_mempool():get_variable('directory_test')

    if fields then
      task:insert_result('DIRECTORY_STATS', 1.0, lua_util.str_split(fields, ','))
    end
  end
})
