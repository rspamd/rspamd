-- A resolver for 191_identity_resolver. What it does with a request is chosen
-- by the `Resolver-Mode` request header or, for clients that cannot send one
-- (a milter session), by the tag of the first envelope recipient:
-- `user+mode-timer@example.com`.

local rspamd_logger = require "rspamd_logger"
local lua_redis = require "lua_redis"

local redis_params = lua_redis.parse_redis_server('identity_test')

local function request_mode(task)
  local hdr = task:get_request_header('Resolver-Mode')
  if hdr then
    return tostring(hdr)
  end

  local rcpts = task:get_recipients('smtp')
  if rcpts and rcpts[1] and rcpts[1].user then
    local mode = rcpts[1].user:match('%+mode%-(%w+)$')
    if mode then
      return mode
    end
  end

  return 'implicit'
end

rspamd_config:set_identity_resolver(function(task, ctx, done)
  local mode = request_mode(task)

  rspamd_logger.infox(task, 'TEST_RESOLVER called: mode=%s, lane=%s, account=%s, sync=%s',
      mode, ctx.lane, ctx.account or '-', ctx.sync)

  if mode == 'implicit' then
    -- What the core would have done on its own
    return { status = 'implicit', lane = ctx.lane, account = ctx.account }
  elseif mode == 'sync' then
    return {
      status = 'resolved',
      tenant = 'sync-tenant',
      account = ctx.account,
      source = 'rcpt_domain',
      flags = { 'authoritative' },
    }
  elseif mode == 'timer' then
    task:add_timer(0.05, function()
      done({ status = 'resolved', tenant = 'timer-tenant', account = ctx.account, source = 'rcpt_addr' })
    end)
  elseif mode == 'redis' then
    -- One round trip: the tenant is the value of a key that the suite has set
    local function redis_cb(err, data)
      if err or type(data) ~= 'string' then
        done({ status = 'error' })
      else
        done({ status = 'resolved', tenant = data, account = ctx.account, source = 'rcpt_addr' })
      end
    end

    local key = 'idtest:' .. (ctx.account or 'none')
    local ret = lua_redis.rspamd_redis_make_request(task, redis_params, key, false,
        redis_cb, 'GET', { key })
    if not ret then
      return { status = 'error' }
    end
  elseif mode == 'error' then
    error('test resolver failure')
  elseif mode == 'bad' then
    return { status = 'resolved', tenant = 'Not A Tenant', account = ctx.account }
  elseif mode == 'never' then
    -- No answer and nothing that keeps the task busy
    return
  elseif mode == 'late' then
    -- Answers when the core has given up already
    task:add_timer(0.6, function()
      local ok, why = done({ status = 'resolved', tenant = 'late-tenant' })
      rspamd_logger.infox(task, 'TEST_RESOLVER late answer: %s, %s', ok, why)
    end)
  elseif mode == 'twice' then
    task:add_timer(0.05, function()
      done({ status = 'resolved', tenant = 'first-tenant', account = ctx.account })
      local ok, why = done({ status = 'resolved', tenant = 'second-tenant' })
      rspamd_logger.infox(task, 'TEST_RESOLVER second answer: %s, %s', ok, why)
    end)
  elseif mode == 'connector' then
    -- Shows what the resolver is told about the transport
    local conn = ctx.connector
    return {
      status = 'unresolved',
      account = string.format('%s/%s/user=%s/deliver_to=%s/identity=%s',
          conn and conn.name or 'none', conn and conn.lane or 'nolane',
          ctx.trust.user, ctx.trust.deliver_to, ctx.trust.identity),
    }
  else
    error('unknown test resolver mode: ' .. mode)
  end
end)
