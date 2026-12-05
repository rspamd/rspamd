-- map:is_loaded(): a map that was never read is told from a map that was
-- read and is empty. The maps are read here as a server reads them before
-- its workers start: files and lists, with no event loop.
context("Maps - is_loaded", function()
  local lua_maps = require "lua_maps"
  local rspamd_util = require "rspamd_util"

  local function read_maps()
    rspamd_config:init_subsystem('maps')
  end

  -- Runs `body(dir, write)` with a directory of its own
  local function with_scratch(body)
    local dir = os.tmpname()
    os.remove(dir)
    assert(rspamd_util.mkdir(dir))

    local made = {}

    local function write(name, text)
      local f = assert(io.open(dir .. '/' .. name, 'wb'))
      f:write(text)
      f:close()
      made[#made + 1] = dir .. '/' .. name
    end

    local ok, err = pcall(body, dir, write)

    for i = #made, 1, -1 do
      os.remove(made[i])
    end
    os.remove(dir)

    if not ok then
      error(err, 0)
    end
  end

  test("a file that is there is loaded once the maps are read", function()
    with_scratch(function(dir, write)
      write('full.map', 'key value\n')
      write('empty.map', '')

      local full = assert(lua_maps.map_add_from_ucl(dir .. '/full.map', 'hash', 'is_loaded full'))
      local empty = assert(lua_maps.map_add_from_ucl(dir .. '/empty.map', 'hash', 'is_loaded empty'))
      local radix = assert(lua_maps.map_add_from_ucl(dir .. '/empty.map', 'radix', 'is_loaded radix'))

      assert_false(full:is_loaded())
      assert_false(empty:is_loaded())
      assert_false(radix:is_loaded())

      read_maps()

      assert_true(full:is_loaded())
      assert_equal('value', full:get_key('key'))
      -- Read and empty is not the same as never read
      assert_true(empty:is_loaded())
      assert_true(radix:is_loaded())
      -- A map says `false` for a key that it does not have
      assert_false(empty:get_key('key'))
    end)
  end)

  test("a file that does not exist is not loaded until it appears", function()
    with_scratch(function(dir, write)
      local map = assert(lua_maps.map_add_from_ucl(dir .. '/late.map', 'hash', 'is_loaded late'))

      read_maps()
      assert_false(map:is_loaded())
      assert_false(map:get_key('key'))

      write('late.map', 'key value\n')
      read_maps()
      assert_true(map:is_loaded())
      assert_equal('value', map:get_key('key'))
    end)
  end)

  test("a map that cannot be read again stays loaded and keeps its data", function()
    with_scratch(function(dir, write)
      write('kept.map', 'key value\n')

      local map = assert(lua_maps.map_add_from_ucl(dir .. '/kept.map', 'hash', 'is_loaded kept'))

      read_maps()
      assert_true(map:is_loaded())

      -- A directory in place of the file: it is there and cannot be read
      os.remove(dir .. '/kept.map')
      assert(rspamd_util.mkdir(dir .. '/kept.map'))
      write('kept.map/file', 'x')
      read_maps()

      assert_true(map:is_loaded())
      assert_equal('value', map:get_key('key'))

      os.remove(dir .. '/kept.map/file')
      os.remove(dir .. '/kept.map')
    end)
  end)

  test("a callback map is loaded when it is read, empty or not", function()
    with_scratch(function(dir, write)
      write('lines.map', 'one\ntwo\n')
      write('nothing.map', '')

      local got
      local lines = assert(rspamd_config:add_map({
        type = 'callback',
        url = dir .. '/lines.map',
        description = 'is_loaded callback',
        callback = function(text)
          got = tostring(text)
        end,
      }))
      local called = false
      -- The callback of a map that never had anything in it is not called
      local nothing = assert(rspamd_config:add_map({
        type = 'callback',
        url = dir .. '/nothing.map',
        description = 'is_loaded empty callback',
        callback = function()
          called = true
        end,
      }))
      local missing = assert(rspamd_config:add_map({
        type = 'callback',
        url = dir .. '/missing.map',
        description = 'is_loaded missing callback',
        callback = function()
        end,
      }))

      assert_false(lines:is_loaded())

      read_maps()

      assert_true(lines:is_loaded())
      assert_equal('one\ntwo\n', got)
      assert_true(nothing:is_loaded())
      assert_false(called)
      assert_false(missing:is_loaded())
    end)
  end)

  test("a list that starts with a flagged source is a list of sources", function()
    with_scratch(function(dir, write)
      write('spare.map', 'spare_key value\n')

      -- The spare file goes first: the url has no copy here and nobody
      -- serves it
      local first = 'fallback+file://' .. dir .. '/spare.map'
      local map = assert(lua_maps.map_add_from_ucl({
        first,
        'http://127.0.0.1:1/lua_maps_flagged_unit.map',
      }, 'hash', 'is_loaded flagged list'))

      -- Sources, not the keys of a map that is written in place
      assert_false(map:is_loaded())
      assert_false(map:get_key(first) and true or false)

      read_maps()

      assert_true(map:is_loaded())
      assert_equal('value', map:get_key('spare_key'))
      assert_false(map:get_key(first))

      -- A regexp map takes the same road
      local re = assert(lua_maps.map_add_from_ucl({
        'fallback+file://' .. dir .. '/spare.map',
        'http://127.0.0.1:1/lua_maps_flagged_unit_re.map',
      }, 'regexp', 'is_loaded flagged regexp list'))

      read_maps()
      assert_true(re:is_loaded())
      assert_equal('value', re:get_key('spare_key'))
    end)
  end)

  test("the flags of a source are told from a line of a map", function()
    local cases = {
      { 'sign+file:///etc/x.map', 'file:///etc/x.map' },
      { 'SIGN+Fallback+/etc/x.map', '/etc/x.map' },
      { 'fallback+https://example.com/x.map', 'https://example.com/x.map' },
      { 'sign+key=abcdefgh+file:///etc/x.map', 'file:///etc/x.map' },
      { 'key=' .. string.rep('0a', 32) .. 'https://example.com/x', 'https://example.com/x' },
      { 'key=' .. string.rep('0a', 32) .. ':/etc/x.map', '/etc/x.map' },
      -- Nothing to take off
      { '/etc/x.map', '/etc/x.map' },
      { 'https://example.com/x.map', 'https://example.com/x.map' },
      { 'example.com value', 'example.com value' },
      { 'signed.example value', 'signed.example value' },
      { 'key=short', 'key=short' },
      -- A regexp that starts like a key
      { 'key=[a-z]+/admin', 'key=[a-z]+/admin' },
      { 'key=' .. string.rep('.', 64) .. '/admin', 'key=' .. string.rep('.', 64) .. '/admin' },
      { '', '' },
    }

    for _, case in ipairs(cases) do
      assert_equal(case[2], lua_maps.strip_source_flags(case[1]), case[1])
    end
  end)

  test("lines of the configuration are always there", function()
    local map = assert(lua_maps.map_add_from_ucl({ 'is_loaded_key value', 'other' }, 'hash',
        'is_loaded lines'))

    assert_true(map:is_loaded())
    assert_equal('value', map:get_key('is_loaded_key'))
  end)
end)
