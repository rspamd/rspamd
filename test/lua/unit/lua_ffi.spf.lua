context("Lua FFI SPF", function()
  local lua_ffi = require "lua_ffi"

  test("spf_unref resolves the unref function", function()
    local ok, err = pcall(lua_ffi.spf.spf_unref, nil)
    assert_true(ok, err)
  end)
end)
