-- Helpers of 194_identity_resolve. The resolver of that suite is the one of
-- rspamd: nothing here sets a resolver.

local rspamd_logger = require "rspamd_logger"
local lua_util = require "lua_util"
local lua_identity = require "lua_identity"

-- The cache of the directory lives by a clock that stands still. A scan with
-- `Clock-Advance: <seconds>` moves it for the scans that follow.
local fake_now = 100000.0

lua_identity.set_clock(function()
  return fake_now
end)

-- A backend that has nothing and fails when it is asked about a key that has
-- `broken-backend` in it
assert(lua_identity.register_backend('flaky', {
  sync = true,
  lookup = function(_, keys, cb)
    for _, key in ipairs(keys) do
      if key:find('broken-backend', 1, true) then
        cb('the test backend is down')

        return
      end
    end

    cb(nil, {})
  end,
}))

-- What the directory was asked for one scan: the counters since the hook of
-- the scan before. The hook runs in the connect stage, where the Lua cache of
-- the task is of no use: the pool of the task carries the line to the end.
local last = { requests = 0, redis = 0 }

lua_identity.add_hook(function(task, result, evidence)
  local stats = lua_identity.stats()
  local redis = stats.backends.redis.requests
  local layers = {}

  for _, layer in ipairs(evidence.layers or {}) do
    layers[#layers + 1] = layer.kind .. ':' .. tostring(layer.apply.subject)

    -- The way that settings of an entry take to the rest of the scan: the
    -- layers of the task (a copy, the entry is shared). The Lua cache of the
    -- task is written next to it, to show that it does not get there.
    local ok, err = task:add_settings_layer({
      level = 'per_user',
      rank = layer.kind == 'a' and 20 or 0,
      name = 'identity ' .. layer.key,
      apply = lua_util.deepcopy(layer.apply),
    })

    if not ok then
      rspamd_logger.errx(task, 'TEST_HOOK cannot collect a layer: %s', err)
    end

    task:cache_set('identity_resolve_test', layer.key)
  end

  task:get_mempool():set_variable('identity_resolve_test', table.concat({
    'requests=' .. (stats.requests - last.requests),
    'redis=' .. (redis - last.redis),
    'rule=' .. tostring(evidence.rule),
    'layers=' .. (#layers > 0 and table.concat(layers, '+') or '-'),
  }, ','))
  last.requests, last.redis = stats.requests, redis
  rspamd_logger.infox(task, 'TEST_HOOK status=%s sealed=%s key=%s', result.status,
      task:get_identity().flags.sealed, evidence.key or '-')
end)

-- The parts of the identity that IDENTITY_DUMP does not show. It runs for
-- scans with a pre-result as well: a deferred scan is one.
rspamd_config:register_symbol({
  name = 'IDENTITY_MORE',
  score = 0.0,
  type = 'postfilter',
  flags = 'nostat,explicit_disable,ignore_passthrough',
  callback = function(task)
    local id = task:get_identity()
    local flags = {}

    for _, name in ipairs({ 'authoritative', 'multi_account', 'disabled', 'sender_mismatch' }) do
      if id.flags[name] then
        flags[#flags + 1] = name
      end
    end

    local options = {
      'status=' .. id.status,
      'tenant=' .. (id.tenant or '-'),
      'flags=' .. (#flags > 0 and table.concat(flags, '+') or '-'),
      'n_tenants=' .. id.n_tenants,
      'n_unowned=' .. id.n_unowned,
      'collected=' .. tostring(task:has_settings_layers()),
      'cache=' .. (task:cache_get('identity_resolve_test') and 'kept' or 'lost'),
    }

    local asked = task:get_mempool():get_variable('identity_resolve_test')

    for _, field in ipairs(lua_util.str_split(asked or '', ',')) do
      options[#options + 1] = field
    end

    task:insert_result('IDENTITY_MORE', 1.0, options)

    local advance = task:get_request_header('Clock-Advance')

    if advance then
      fake_now = fake_now + tonumber(tostring(advance))
    end
  end
})
