-- Readers of the scan identity (190_identity): selectors, Redis key templates

local lua_selectors = require "lua_selectors"
local lua_redis = require "lua_redis"

-- name -> selector; a selector that gives nothing is reported as `name=-`
local selectors = {
  tenant = "tenant",
  account = "account",
  lane = "lane",
  status = "identity('status')",
  source = "identity('source')",
  connector = "identity('connector')",
  account_domain = "identity('account_domain')",
  authoritative = "identity('authoritative')",
  canon_rcpt = "rcpts('smtp'):addr.first.mailbox_identity",
  -- A key that is made of several parts: it is there only if all of them are
  key = "id('rs');tenant;lane",
}

local closures = {}
for name, sel in pairs(selectors) do
  closures[name] = assert(lua_selectors.create_selector_closure(rspamd_config, sel, ':'),
      'bad selector: ' .. sel)
end

rspamd_config:register_symbol({
  name = 'IDENTITY_SELECTORS',
  score = 0.0,
  type = 'normal',
  flags = 'nostat,explicit_disable',
  callback = function(task)
    local opts = {}

    for name, closure in pairs(closures) do
      local value = closure(task)

      if type(value) == 'table' then
        value = table.concat(value, '|')
      end

      opts[#opts + 1] = string.format('%s=%s', name, value == nil and '-' or tostring(value))
    end

    table.sort(opts)
    task:insert_result('IDENTITY_SELECTORS', 1.0, opts)
  end
})

-- Writes the value of the `Key-Template-Test` request header to a key that
-- lua_redis expands from a template. Requests with no such header do nothing.
local redis_params = lua_redis.parse_redis_server('identity_read')
assert(redis_params and redis_params.expand_keys, 'identity_read needs redis with expand_keys')

rspamd_config:register_symbol({
  name = 'IDENTITY_KEY_TEMPLATE',
  score = 0.0,
  type = 'normal',
  flags = 'nostat,explicit_disable',
  callback = function(task)
    local value = task:get_request_header('Key-Template-Test')

    if not value then
      return
    end

    local key = 'idread:${tenant}:${lane}:${account}:${account_domain}'

    local function set_cb(err)
      if err then
        task:insert_result('IDENTITY_KEY_TEMPLATE', 1.0, 'error=' .. tostring(err))
      else
        task:insert_result('IDENTITY_KEY_TEMPLATE', 1.0, 'stored')
      end
    end

    local ret = lua_redis.redis_make_request(task, redis_params, key, true, set_cb,
        'SET', { key, tostring(value) })

    if not ret then
      task:insert_result('IDENTITY_KEY_TEMPLATE', 1.0, 'error=no request')
    end
  end
})
