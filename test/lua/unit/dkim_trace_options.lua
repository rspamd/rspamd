-- Plugins that read `domain:result` from the options of DKIM_TRACE

local lua_util = require 'lua_util'
local compat_env = require 'compat_env'
local test_helper = require 'rspamd_test_helper'

local noop = function() return true end

local function load_plugin(name, config, mocks)
  mocks.rspamd_logger = { debugm = noop, infox = noop, warnx = noop, errx = noop }
  local env = setmetatable({
    rspamd_config = setmetatable(config, { __index = function() return noop end }),
    require = function(module) return mocks[module] or require(module) end,
  }, { __index = _G })
  -- The dynconf registry keeps its state per process, every load needs a fresh one
  package.loaded['lua_dynconf'] = nil
  package.loaded['lua_dynconf.redis'] = nil
  local file = lua_util.join_path(rspamd_paths.PLUGINSDIR, name .. '.lua')
  assert(compat_env.loadfile(file, 't', env))()
  package.loaded['lua_dynconf'] = nil
  package.loaded['lua_dynconf.redis'] = nil
end

context('DKIM_TRACE in the whitelist plugin', function()
  test_helper.init_url_parser()

  -- What a whitelist and a blacklist rule for good.com find
  local function check(options)
    local callbacks, found = {}, {}
    load_plugin('whitelist', {
      get_all_opt = function(_, name)
        if name == 'whitelist' then
          return {
            rules = {
              WHITELIST = { valid_dkim = true, domains = { 'good.com' } },
              BLACKLIST = { valid_dkim = true, blacklist = true, domains = { 'good.com' } },
            }
          }
        end
      end,
      register_symbol = function(_, symbol)
        callbacks[symbol.name] = symbol.callback
        return 1
      end,
    }, {})
    for _, name in ipairs({ 'WHITELIST', 'BLACKLIST' }) do
      callbacks[name]({
        has_symbol = function() return true end,
        get_symbol = function() return { { options = options } } end,
        get_ip = function() end,
        get_user = function() end,
        insert_result = function(_, symbol, _, opts)
          found[#found + 1] = symbol .. '=' .. table.concat(opts, ',')
        end,
      })
    end
    return table.concat(found, ' ')
  end

  local cases = {
    { 'a good signature', { 'good.com:+' }, 'WHITELIST=good.com:d:+' },
    { 'a good signature of a subdomain', { 'mail.good.com:+' }, 'WHITELIST=good.com:d:+' },
    { 'a failed signature', { 'good.com:-' }, 'BLACKLIST=good.com:d:-' },
    { 'signatures without a result', { 'good.com:~', 'good.com:?' }, '' },
    { 'a signature of another domain', { 'other.com:+' }, '' },
    { 'a colon in a domain', { 'mail:www.good.com:+' }, 'WHITELIST=good.com:d:+' },
    { 'a colon in a domain and a failed signature', { 'mail:www.good.com:-' }, 'BLACKLIST=good.com:d:-' },
    { 'a colon in a domain and no result', { 'mail:www.good.com:~' }, '' },
  }

  for _, case in ipairs(cases) do
    test(case[1], function()
      assert_equal(case[3], check(case[2]))
    end)
  end
end)

context('DKIM_TRACE in the reputation plugin', function()
  test_helper.init_url_parser()

  -- Keys that a DKIM rule asks for
  local function check(options, rule_opts)
    local callback
    local keys = {}
    local rule = { selector = { dkim = {} }, backend = { redis = {} }, symbol = 'TEST_REPUTATION' }
    for k, v in pairs(rule_opts or {}) do rule[k] = v end
    load_plugin('reputation', {
      get_all_opt = function(_, name)
        if name == 'reputation' then return { rules = { test = rule } } end
      end,
      register_symbol = function(_, symbol)
        if symbol.name == 'TEST_REPUTATION' then callback = symbol.callback end
        return 1
      end,
      add_on_load = function(config, on_load) on_load(config) end,
    }, {
      lua_redis = setmetatable({
        parse_redis_server = function() return { timeout = 1 } end,
        add_redis_script = function() return 1 end,
        exec_redis_script = function(_, _, _, script_keys)
          keys[#keys + 1] = script_keys[1]
          return true
        end,
      }, { __index = require 'lua_redis' }),
    })
    assert(callback, 'the rule must be registered')
    callback({
      get_symbol = function() return { { options = options } } end,
      get_from_ip = function() end,
      get_user = function() end,
    })
    table.sort(keys)
    return table.concat(keys, ' ')
  end

  local cases = {
    { 'a good signature', { 'mail.good.com:+' }, 'RR:good.com.a' },
    { 'a failed signature', { 'good.com:-' }, 'RR:good.com.r' },
    { 'signatures without a result', { 'good.com:~', 'other.com:?' },
      'RR:good.com.u RR:other.com.u' },
    { 'a colon in a domain', { 'mail:www.good.com:+' }, 'RR:good.com.a' },
    { 'a colon in a domain and no result', { 'mail:www.good.com:~' }, 'RR:good.com.u' },
  }

  for _, case in ipairs(cases) do
    test(case[1], function()
      assert_equal(case[3], check(case[2]))
    end)
  end

  -- A rule is skipped for a message with a valid signature of a domain from its whitelist
  local whitelist_cases = {
    { 'whitelist: a good signature', { 'good.com:+' }, '' },
    { 'whitelist: a good signature of a subdomain', { 'other.com:-', 'mail.good.com:+' }, '' },
    { 'whitelist: a failed signature', { 'good.com:-', 'other.com:+' }, 'RR:good.com.r RR:other.com.a' },
    { 'whitelist: signatures without a result', { 'good.com:~', 'good.com:?', 'other.com:+' },
      'RR:good.com.u RR:other.com.a' },
    { 'whitelist: a colon in a domain', { 'mail:www.good.com:~', 'other.com:+' }, 'RR:good.com.u RR:other.com.a' },
    { 'whitelist: another domain', { 'other.com:+' }, 'RR:other.com.a' },
  }

  for _, case in ipairs(whitelist_cases) do
    test(case[1], function()
      assert_equal(case[3], check(case[2], { whitelist = { 'good.com' } }))
    end)
  end
end)
