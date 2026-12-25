-- BOGUS_ENCRYPTED_AND_TEXT of rules/misc.lua on made-up trees of parts

local lua_util = require 'lua_util'
local compat_env = require 'compat_env'

context('BOGUS_ENCRYPTED_AND_TEXT', function()
  local function load_rule()
    local callback
    local noop = function() return 1 end
    local config = setmetatable({
      get_all_opt = function() end,
      register_symbol = function(_, symbol)
        if symbol.name == 'BOGUS_ENCRYPTED_AND_TEXT' then callback = symbol.callback end
        return 1
      end,
    }, { __index = function() return noop end })
    local env = setmetatable({ rspamd_config = config }, { __index = _G })
    local file = lua_util.join_path(rspamd_paths.RULESDIR, 'misc.lua')
    assert(compat_env.loadfile(file, 't', env))()
    assert(callback, 'BOGUS_ENCRYPTED_AND_TEXT must be registered')
    return callback
  end

  -- Number of calls of get_type
  local type_reads = 0

  local function leaf(type, subtype, is_text)
    return {
      is_multipart = function() return false end,
      is_text = function() return is_text end,
      get_type = function()
        type_reads = type_reads + 1
        return type, subtype
      end,
      get_type_full = function() return type, subtype, {} end,
    }
  end

  local function multipart(children)
    return {
      is_multipart = function() return true end,
      get_children = function() return children end,
      children = children,
    }
  end

  local function plain() return leaf('text', 'plain', true) end
  -- Is a text for rspamd, but its type is not `text`
  local function xhtml() return leaf('application', 'xhtml+xml', true) end
  local function smime() return leaf('application', 'pkcs7-mime', false) end
  local function pgp() return leaf('application', 'pgp-encrypted', false) end
  local function image() return leaf('image', 'png', false) end

  local function run(root)
    local parts = {}
    -- The same order as in task:get_parts(): a multipart is before its children
    local function add(part)
      parts[#parts + 1] = part
      for _, child in ipairs(part.children or {}) do add(child) end
    end
    add(root)

    local symbols = {}
    local task = {
      get_parts = function() return parts end,
      insert_result = function(_, name) symbols[name] = (symbols[name] or 0) + 1 end,
    }
    local res, _, opts = load_rule()(task)
    return res, opts, symbols
  end

  local cases = {
    { 'text and S/MIME', function() return multipart { plain(), smime() } end, true },
    { 'S/MIME and text', function() return multipart { smime(), plain() } end, true },
    { 'text and PGP', function() return multipart { plain(), pgp() } end, true },
    { 'text only', function() return multipart { plain(), image() } end, false },
    { 'S/MIME only', function() return multipart { smime(), image() } end, false },
    { 'S/MIME and a text of other type', function() return multipart { smime(), xhtml() } end, false },
    { 'S/MIME, a text of other type and text', function() return multipart { smime(), xhtml(), plain() } end, true },
    { 'S/MIME, text and a text of other type', function() return multipart { smime(), plain(), xhtml() } end, true },
    { 'texts of other types before S/MIME', function() return multipart { xhtml(), xhtml(), smime() } end, false },
    { 'S/MIME in an inner multipart', function() return multipart { plain(), multipart { smime() } } end, true },
    { 'text in an inner multipart', function() return multipart { smime(), multipart { image(), plain() } } end, true },
    { 'inner text, then a text of other type', function()
      return multipart { smime(), multipart { plain() }, xhtml() }
    end, true },
    { 'inner text of other type', function() return multipart { smime(), multipart { xhtml() } } end, false },
  }

  for _, case in ipairs(cases) do
    test(case[1], function()
      assert_equal(case[3], (run(case[2]())))
    end)
  end

  test('tells the kinds of encrypted parts', function()
    local res, opts, symbols = run(multipart { plain(), smime(), pgp() })
    assert_true(res)
    assert_rspamd_table_eq({ actual = opts, expect = { 'smime part', 'pgp part' } })
    assert_equal(1, symbols.ENCRYPTED_SMIME)
    assert_equal(1, symbols.ENCRYPTED_PGP)
  end)

  test('reads the type of each text part once', function()
    local children = { smime() }
    for i = 1, 2000 do children[i + 1] = xhtml() end
    local root = multipart(children)
    type_reads = 0
    assert_false((run(root)))
    assert_true(type_reads <= 2000, 'reads: ' .. type_reads)
  end)
end)
