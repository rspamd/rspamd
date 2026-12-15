context("Lua FFI SPF", function()
  local lua_ffi = require "lua_ffi"

  -- lua_ffi is empty when Lua has no ffi module (builds without LuaJIT)
  if not lua_ffi.spf then
    test("Skipped: lua_ffi needs the ffi module", function()
    end)
    return
  end

  test("spf_unref resolves the unref function", function()
    local ok, err = pcall(lua_ffi.spf.spf_unref, nil)
    assert_true(ok, err)
  end)
end)
