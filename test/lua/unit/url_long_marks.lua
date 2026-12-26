--[[
A row of more than 30 combining marks is kept as it is: the url is told by its
flags, and the text around the marks is still normalised.
]]

context("Long rows of combining marks in urls", function()
  local rspamd_task = require "rspamd_task"
  local rspamd_mempool = require "rspamd_mempool"
  local rspamd_url = require "rspamd_url"
  local test_helper = require "rspamd_test_helper"

  test_helper.init_url_parser()

  local ypogegrammeni, grave_below, fi = "\205\133", "\204\150", "\239\172\129"
  -- U+0345 goes after U+0316 in the normal form
  local function marks(n)
    return ypogegrammeni:rep(n) .. grave_below:rep(n)
  end
  local function sorted_marks(n)
    return grave_below:rep(n) .. ypogegrammeni:rep(n)
  end

  local function link_of(html)
    local msg = "From: a@example.com\r\nSubject: t\r\nMIME-Version: 1.0\r\n" ..
        "Content-Type: text/html; charset=utf-8\r\n" ..
        "Content-Transfer-Encoding: 8bit\r\n\r\n" .. html .. "\r\n"
    local res, task = rspamd_task.load_from_string(msg, rspamd_config)
    assert(res, "failed to load message")
    task:process_message()
    local u = task:get_urls()[1]
    local visible, flags, path = u:get_visible(), u:get_flags(), u:get_path()
    task:destroy()

    return visible, flags, path
  end

  test("path of a url", function()
    local pool = rspamd_mempool.create()

    local u = rspamd_url.create(pool, "http://example.com/" .. fi .. marks(15) .. fi)
    assert_equal("fi" .. sorted_marks(15) .. "fi", u:get_path())
    assert_nil(u:get_flags().obscured)

    u = rspamd_url.create(pool, "http://example.com/" .. fi .. marks(16) .. fi)
    assert_equal("fi" .. marks(16) .. "fi", u:get_path())
    assert_true(u:get_flags().obscured)
    assert_true(u:get_flags().unnormalised)

    pool:destroy()
  end)

  test("halfwidth voiced marks count as marks", function()
    local pool = rspamd_mempool.create()

    -- U+FF9E and U+FF9F become the marks U+3099 and U+309A, that go before U+0345
    for halfwidth, mark in pairs({ ["\239\190\158"] = "\227\130\153", ["\239\190\159"] = "\227\130\154" }) do
      local u = rspamd_url.create(pool, "http://example.com/a" .. (ypogegrammeni .. halfwidth):rep(15) .. fi)
      assert_equal("a" .. mark:rep(15) .. ypogegrammeni:rep(15) .. "fi", u:get_path())
      assert_nil(u:get_flags().obscured)

      local row = (ypogegrammeni .. halfwidth):rep(16)
      u = rspamd_url.create(pool, "http://example.com/a" .. row .. fi)
      assert_equal("a" .. row .. "fi", u:get_path())
      assert_true(u:get_flags().obscured)
      assert_true(u:get_flags().unnormalised)
    end

    pool:destroy()
  end)

  test("text of a link", function()
    local visible, flags = link_of('<a href="http://example.com/">' .. fi .. marks(15) .. fi .. '</a>')
    assert_equal("fi" .. sorted_marks(15) .. "fi", visible)
    assert_nil(flags.obscured)

    visible, flags = link_of('<a href="http://example.com/">' .. fi .. marks(16) .. fi .. '</a>')
    assert_equal("fi" .. marks(16) .. "fi", visible)
    assert_true(flags.obscured)
    assert_true(flags.unnormalised)
  end)

  test("links of a base with a long row", function()
    local _, flags, path = link_of('<base href="http://example.com/' .. marks(500) .. '/">' ..
        '<a href="' .. fi .. '">text</a>')
    assert_equal(marks(500) .. "/fi", path)
    assert_true(flags.obscured)
    assert_true(flags.unnormalised)
  end)
end)
