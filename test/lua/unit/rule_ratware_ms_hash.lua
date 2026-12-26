-- The Message-ID pattern of RATWARE_MS_HASH, rules/regexp/headers.lua

local lua_util = require 'lua_util'
local compat_env = require 'compat_env'
local rspamd_regexp = require 'rspamd_regexp'

context('RATWARE_MS_HASH', function()
  local function load_pattern()
    local noop = function() end
    local rules = {}
    local env = setmetatable({
      config = { regexp = rules },
      rspamd_config = setmetatable({}, { __index = function() return noop end }),
    }, { __index = _G })
    local file = lua_util.join_path(rspamd_paths.RULESDIR, 'regexp/headers.lua')
    assert(compat_env.loadfile(file, 't', env))()
    local re = rules.RATWARE_MS_HASH.re:match('Message%-Id=(/.-/)H%)')
    assert(re, 'no Message-ID pattern in ' .. rules.RATWARE_MS_HASH.re)
    return assert(rspamd_regexp.create(re))
  end

  local cases = {
    { '<000801c8a5d0$01c8a5d0$abcd1234@pc>', true },
    { '<0001$01c8a5d0$abcd1234@pc>', true },
    { '<zz0001$0001$0001@pc>', true },
    { '0001$0001$0001@p', true },
    { '<001$01c8a5d0$abcd1234@pc>', false },
    { '<0001$01c$abcd1234@pc>', false },
    { '<0001$01c8a5d0$abc@pc>', false },
    { '<0001$01c8a5d0$abcd1234@', false },
    { '<0001$01c8a5d0$abcd1234@ pc>', false },
    { '<0001$01c8a5d0abcd1234@pc>', false },
    { '<0001-01c8a5d0$abcd1234@pc>', false },
    { '<000X$01c8a5d0$abcd1234@pc>', false },
  }

  for _, case in ipairs(cases) do
    test(case[1], function()
      assert_equal(case[2], load_pattern():match(case[1]) and true or false)
    end)
  end

  test('long runs of digits', function()
    local re = load_pattern()
    local digits = string.rep('0123456789abcdef', 25000)
    local started = os.clock()
    assert_false(re:match('<' .. digits .. '@pc>') and true or false)
    assert_true(re:match('<' .. digits .. '$' .. digits .. '$' .. digits .. '@pc>') and true or false)
    -- One pass over the digits is far below this
    assert_true(os.clock() - started < 5)
  end)
end)
