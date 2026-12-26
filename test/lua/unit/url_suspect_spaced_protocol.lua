-- The pattern for `h t t p s : / /` in src/plugins/lua/url_suspect.lua

local lua_util = require 'lua_util'
local compat_env = require 'compat_env'
local rspamd_regexp = require 'rspamd_regexp'

context('URL suspect: spaced protocol', function()
  local function load_pattern()
    local noop = function() end
    local patterns
    local mocks = {
      rspamd_logger = { infox = noop, warnx = noop, errx = noop, messagex = noop },
      rspamd_trie = {
        flags = { re = 1, icase = 2 },
        has_hyperscan = function() return false end,
        create = function(list)
          patterns = list
          return { match = noop }
        end,
      },
    }
    local config = setmetatable({
      get_all_opt = function() end,
      register_symbol = function() return 1 end,
    }, { __index = function() return noop end })
    local env = setmetatable({
      rspamd_config = config,
      require = function(name) return mocks[name] or require(name) end,
    }, { __index = _G })
    -- The dynconf registry keeps its state per process, every load needs a fresh one
    package.loaded['lua_dynconf'] = nil
    package.loaded['lua_dynconf.redis'] = nil
    local file = lua_util.join_path(rspamd_paths.PLUGINSDIR, 'url_suspect.lua')
    assert(compat_env.loadfile(file, 't', env))()
    package.loaded['lua_dynconf'] = nil
    package.loaded['lua_dynconf.redis'] = nil
    -- It is the first pattern of the list
    return assert(rspamd_regexp.create('/' .. patterns[1] .. '/i'))
  end

  local cases = {
    { 'h t t p : / / example.com', 'h t t p :' },
    { 'h t t p s : / / example.com', 'h t t p s :' },
    { 'see H  T T\tP  S  // example.com', 'H  T T\tP  S  /' },
    { 'h t t ps://example.com', 'h t t ps:' },
    { 'h t t p/', 'h t t p/' },
    { 'h t t p s s :', nil },
    { 'h t t p x :', nil },
    { 'http://example.com', nil },
  }

  for _, case in ipairs(cases) do
    test(case[1], function()
      local found = load_pattern():search(case[1])
      assert_equal(case[2], found and found[1])
    end)
  end

  test('long runs of spaces', function()
    local re = load_pattern()
    local spaces = string.rep(' ', 400000)
    local started = os.clock()
    assert_nil(re:search('h t t p' .. spaces .. 'x'))
    assert_not_nil(re:search('h t t p' .. spaces .. 's' .. spaces .. ':'))
    -- One pass over the spaces is far below this
    assert_true(os.clock() - started < 5)
  end)
end)
