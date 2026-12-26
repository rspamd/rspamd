-- CHECK_MID of rules/mid.lua: addresses of the message in the Message-ID

local lua_util = require 'lua_util'
local compat_env = require 'compat_env'

context('CHECK_MID', function()
  local function load_rule()
    local callback
    local noop = function() return 1 end
    local config = setmetatable({
      register_symbol = function(_, symbol)
        if symbol.name == 'CHECK_MID' then callback = symbol.callback end
        return 1
      end,
    }, { __index = function() return noop end })
    local env = setmetatable({ rspamd_config = config }, { __index = _G })
    local file = lua_util.join_path(rspamd_paths.RULESDIR, 'mid.lua')
    assert(compat_env.loadfile(file, 't', env))()
    assert(callback, 'CHECK_MID must be registered')
    return callback
  end

  local function address(addr)
    if not addr then return nil end
    local user, domain = addr:match('^(.*)@(.*)$')
    return { { addr = addr, user = user, domain = domain } }
  end

  local function run(mid, from, to)
    local symbols = {}
    load_rule()({
      get_header = function() return mid end,
      get_from = function() return address(from) end,
      get_recipients = function() return address(to) end,
      insert_result = function(_, name) symbols[#symbols + 1] = name end,
    })
    table.sort(symbols)
    return table.concat(symbols, ',')
  end

  local cases = {
    { 'From address', '<1.ann@one.example.x@mx.example.net>', 'ann@one.example', 'bob@two.example', 'MID_CONTAINS_FROM' },
    { 'From address, other case', '<ANN@One.Example>', 'Ann@one.EXAMPLE', 'bob@two.example', 'MID_CONTAINS_FROM' },
    { 'To address', '<bob@TWO.example>', 'ann@one.example', 'Bob@two.example', 'MID_CONTAINS_TO' },
    { 'both addresses', '<ann@one.example-bob@two.example>', 'ann@one.example', 'bob@two.example',
      'MID_CONTAINS_FROM,MID_CONTAINS_TO' },
    { 'domain of From', '<1@one.example>', 'ann@one.example', 'bob@two.example', 'MID_RHS_MATCH_FROM' },
    { 'domain of To', '<1@two.example>', 'ann@one.example', 'bob@two.example', 'MID_RHS_MATCH_TO' },
    { 'the same domain in From and To', '<bob@one.example>', 'ann@one.example', 'bob@one.example',
      'MID_RHS_MATCH_FROM' },
    { 'an address is no pattern', '<axb@one.example>', 'a.b@one.example', nil, 'MID_RHS_MATCH_FROM' },
    { 'an address with pattern characters', '<a%.b-@one.example>', 'a%.b-@one.example', nil, 'MID_CONTAINS_FROM' },
    { 'no address', '<1@mx.example.net>', 'ann@one.example', 'bob@two.example', '' },
    { 'the Message-ID is the address', 'ann@one.example', 'ann@one.example', nil,
      'MID_CONTAINS_FROM,MID_MISSING_BRACKETS' },
  }

  for _, case in ipairs(cases) do
    test(case[1], function()
      assert_equal(case[5], run(case[2], case[3], case[4]))
    end)
  end

  test('long values', function()
    local n = 1000000
    local run_a = string.rep('a', n)
    local started = os.clock()
    assert_equal('', run('<' .. run_a .. run_a .. '@mx.example.net>', run_a .. 'b@one.example', 'bob@two.example'))
    assert_equal('MID_CONTAINS_TO', run('<' .. run_a .. run_a .. 'b@two.example>', 'ann@one.example',
      run_a .. 'b@two.example'))
    -- One pass over the Message-ID is far below this, also in a debug build
    assert_true(os.clock() - started < 5)
  end)
end)
