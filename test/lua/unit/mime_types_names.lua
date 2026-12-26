-- Names of files in src/plugins/lua/mime_types.lua

local lua_util = require 'lua_util'
local compat_env = require 'compat_env'

context('MIME types: names of files', function()
  local function load_plugin(whitelist)
    local callback
    local noop = function() return 1 end
    local maps = {
      -- All types are neutral
      file = { get_key = function() return '0' end },
      filename_whitelist = whitelist and { get_key = function(_, key) return whitelist[key] end },
    }
    local config = setmetatable({
      get_all_opt = function(_, name)
        if name == 'mime_types' then return { file = 'map' } end
      end,
      register_symbol = function(_, symbol)
        if symbol.name == 'MIME_TYPES_CALLBACK' then callback = symbol.callback end
        return 1
      end,
    }, { __index = function() return noop end })
    local mocks = {
      lua_maps = { rspamd_map_add = function(_, option) return maps[option] end },
      -- The tasks here are tables
      rspamd_logger = { debugm = noop, infox = noop, warnx = noop, errx = noop },
    }
    local env = setmetatable({
      rspamd_config = config,
      require = function(name) return mocks[name] or require(name) end,
    }, { __index = _G })
    -- The dynconf registry keeps its state per process, every load needs a fresh one
    package.loaded['lua_dynconf'] = nil
    package.loaded['lua_dynconf.redis'] = nil
    local file = lua_util.join_path(rspamd_paths.PLUGINSDIR, 'mime_types.lua')
    assert(compat_env.loadfile(file, 't', env))()
    package.loaded['lua_dynconf'] = nil
    package.loaded['lua_dynconf.redis'] = nil
    assert(callback, 'MIME_TYPES_CALLBACK must be registered')
    return callback
  end

  -- Symbols with options for a zip archive with these files
  local function check_archive(names, whitelist)
    local files = {}
    for i, name in ipairs(names) do files[i] = { name = name } end
    local no = function() return false end
    local archive = {
      get_files_full = function() return files end,
      get_type = function() return 'zip' end,
      is_truncated = no,
      is_encrypted = no,
      is_unreadable = no,
      is_obfuscated = no,
    }
    local part = {
      get_id = function() return 1 end,
      get_type = function() return 'application', 'zip' end,
      get_filename = function() return 'files.zip' end,
      get_detected_ext = function() return 'zip' end,
      is_archive = function() return true end,
      get_archive = function() return archive end,
    }
    local found = {}
    load_plugin(whitelist)({
      get_parts = function() return { part } end,
      cache_get = function() end,
      insert_result = function(_, symbol, _, option)
        if symbol ~= 'MIME_TRACE' then found[#found + 1] = symbol .. ':' .. tostring(option) end
      end,
    })
    return table.concat(found, ' ')
  end

  -- With a second file, as a single file in an archive has more rules
  local function check_name(name, whitelist)
    return check_archive({ name, 'readme.txt' }, whitelist)
  end

  local cases = {
    { 'report.pif', 'MIME_BAD_EXTENSION:pif' },
    { 'report.PIF', 'MIME_BAD_EXTENSION:pif' },
    { 'report.pdf.pif', 'MIME_DOUBLE_BAD_EXTENSION:.pdf.pif' },
    { 'a.b.c.d.pdf.pif', 'MIME_DOUBLE_BAD_EXTENSION:.pdf.pif' },
    { 'report.2024.pif', 'MIME_BAD_EXTENSION:pif' },
    { 'report..pif', 'MIME_BAD_EXTENSION:pif' },
    { 'report.pif. . ', 'MIME_BAD_EXTENSION:pif' },
    { 'report.pif::$DATA', 'MIME_BAD_EXTENSION:pif' },
    { 'report.pif. ::$data .::$DATA', 'MIME_BAD_EXTENSION:pif' },
    { 'report.pif::$DATAx', '' },
    { 'report%2Epif', 'MIME_BAD_EXTENSION:pif' },
    { 'report.pif%20%2e', 'MIME_BAD_EXTENSION:pif' },
    { '100%.pif', 'MIME_BAD_EXTENSION:pif' },
    { 'report.%70%69%66', 'MIME_BAD_EXTENSION:pif' },
    { 'report.%4a%4A%6a%6A.pif', 'MIME_DOUBLE_BAD_EXTENSION:.jjjj.pif' },
    { 'report.%fF%0g.pif', 'MIME_DOUBLE_BAD_EXTENSION:.?%0g.pif' },
    -- It stays in the extension as '?'
    { 'report.pif\1', '' },
    { 'report.pif%00', '' },
    { 'report.p\1if.pif', 'MIME_DOUBLE_BAD_EXTENSION:.p?if.pif' },
    { 'report.pif.\1', 'MIME_DOUBLE_BAD_EXTENSION:.pif.?' },
    { '\228\184\128\228\184\128.pif', 'MIME_BAD_EXTENSION:pif' },
    { 'docs.zip', 'MIME_ARCHIVE_IN_ARCHIVE:zip' },
    { '.pif', 'MIME_BAD_EXTENSION:pif' },
    { 'pif', '' },
    { 'pif.', '' },
    { '...', '' },
    { '', '' },
  }

  for _, case in ipairs(cases) do
    test('name ' .. string.format('%q', case[1]), function()
      assert_equal(case[2], check_name(case[1]))
    end)
  end

  test('the whitelist gets the whole name without bad characters', function()
    local name = 'my\1 file%2e\200v2.pif'
    assert_equal('MIME_BAD_EXTENSION:pif', check_name('file.pif', { ['my? file.?v2.pif'] = true }))
    assert_equal('MIME_DOUBLE_BAD_EXTENSION:.?v2.pif', check_name(name, {}))
    assert_equal('', check_name(name, { ['my? file.?v2.pif'] = true }))
  end)

  test('every character can be written with its code', function()
    local seen = {}
    local whitelist = setmetatable({}, { __index = function(_, name) seen[#seen + 1] = name end })
    local names, expected = {}, {}

    for i = 0, 255 do
      for _, format in ipairs({ 'a%%%02x.txt', 'a%%%02X.txt' }) do
        names[#names + 1] = string.format(format, i)
        expected[#expected + 1] = ('a' .. string.char(i) .. '.txt'):gsub('[^%s%g]', '?')
      end
    end

    check_archive(names, whitelist)

    -- The first one is the name of the archive
    for i, name in ipairs(expected) do
      assert_equal(name, seen[i + 1])
    end
  end)

  test('only the extensions of a long name are changed', function()
    local names = {}
    for i = 1, 50 do names[i] = string.rep('\228\184\128', 300) .. '.txt.pif' end

    local length = 0
    local gsub = string.gsub
    string.gsub = function(s, ...)
      length = length + #s
      return gsub(s, ...)
    end
    local ok, res = pcall(check_archive, names)
    string.gsub = gsub

    assert_true(ok, res)
    assert_equal(string.rep('MIME_DOUBLE_BAD_EXTENSION:.txt.pif', 50, ' '), res)
    -- The names have 45400 bytes
    assert_true(length < 5000, 'bytes: ' .. length)
  end)
end)
