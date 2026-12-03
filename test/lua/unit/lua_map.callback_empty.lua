-- A callback map whose source has lost all its content: the callback holds
-- what an earlier read has given, so it must hear that the map is empty now.
-- The maps are read here as a server reads them before its workers start.
context("Maps - a callback map that is emptied", function()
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
      made[name] = true
    end

    local ok, err = pcall(body, dir, write)

    for name in pairs(made) do
      os.remove(dir .. '/' .. name)
    end
    os.remove(dir)

    if not ok then
      error(err, 0)
    end
  end

  test("the callback is told once that its map is empty now", function()
    with_scratch(function(dir, write)
      write('lines.map', 'one\ntwo\n')

      local got, calls = nil, 0
      assert(rspamd_config:add_map({
        type = 'callback',
        url = dir .. '/lines.map',
        description = 'emptied callback map',
        callback = function(text)
          got = text
          calls = calls + 1
        end,
      }))

      read_maps()
      assert_equal(1, calls)
      assert_equal('one\ntwo\n', got)

      write('lines.map', '')
      read_maps()
      assert_equal(2, calls)
      assert_equal('string', type(got))
      assert_equal('', got)

      -- It holds nothing now, and nothing is not told twice
      read_maps()
      assert_equal(2, calls)

      write('lines.map', 'three\n')
      read_maps()
      assert_equal(3, calls)
      assert_equal('three\n', got)
    end)
  end)

  test("a map that is empty from the start is not told", function()
    with_scratch(function(dir, write)
      write('nothing.map', '')

      local calls = 0
      local map = assert(rspamd_config:add_map({
        type = 'callback',
        url = dir .. '/nothing.map',
        description = 'empty callback map',
        callback = function()
          calls = calls + 1
        end,
      }))

      read_maps()
      read_maps()
      assert_true(map:is_loaded())
      assert_equal(0, calls)
    end)
  end)

  test("a read that fails tells nothing and keeps what the callback holds", function()
    with_scratch(function(dir, write)
      write('kept.map', 'kept\n')

      local got, calls = nil, 0
      assert(rspamd_config:add_map({
        type = 'callback',
        url = dir .. '/kept.map',
        description = 'kept callback map',
        callback = function(text)
          got = text
          calls = calls + 1
        end,
      }))

      read_maps()
      assert_equal(1, calls)

      -- A directory in place of the file: it is there and cannot be read
      os.remove(dir .. '/kept.map')
      assert(rspamd_util.mkdir(dir .. '/kept.map'))
      write('kept.map/file', 'x')
      read_maps()
      assert_equal(1, calls)
      assert_equal('kept\n', got)

      os.remove(dir .. '/kept.map/file')
      os.remove(dir .. '/kept.map')

      -- The file is back with nothing in it: that is a read
      write('kept.map', '')
      read_maps()
      assert_equal(2, calls)
      assert_equal('', got)
    end)
  end)

  test("opaque data: an empty text", function()
    with_scratch(function(dir, write)
      write('text.map', 'payload\n')

      local len, kind, calls = nil, nil, 0
      assert(rspamd_config:add_map({
        type = 'callback',
        url = dir .. '/text.map',
        description = 'emptied opaque callback map',
        opaque_data = true,
        callback = function(text)
          len = #text
          kind = type(text)
          calls = calls + 1
        end,
      }))

      read_maps()
      assert_equal(1, calls)
      assert_equal(8, len)

      write('text.map', '')
      read_maps()
      assert_equal(2, calls)
      assert_equal('userdata', kind)
      assert_equal(0, len)
    end)
  end)
end)
