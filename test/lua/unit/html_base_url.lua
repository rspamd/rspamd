--[[
Links joined to the base url of an HTML part.
]]

context("HTML base url", function()
  local rspamd_task = require "rspamd_task"
  local rspamd_util = require "rspamd_util"
  local test_helper = require "rspamd_test_helper"

  local function config(max_urls, max_lua_urls)
    local cfg = test_helper.default_config()
    cfg.options.max_urls = max_urls
    cfg.options.max_lua_urls = max_lua_urls

    return rspamd_util.config_from_ucl(cfg, "INIT_URL,INIT_LIBS,INIT_SYMCACHE,INIT_VALIDATE,INIT_PRELOAD_MAPS")
  end

  local default_cfg = config()

  -- Urls of a message by their text, and the features of its HTML part
  local function scan(html, cfg)
    local msg = "From: a@example.org\r\nSubject: t\r\nMIME-Version: 1.0\r\n" ..
        "Content-Type: text/html; charset=utf-8\r\n\r\n" .. html .. "\r\n"
    local res, task = rspamd_task.load_from_string(msg, cfg or default_cfg)
    assert(res, "failed to load message")
    task:process_message()

    local urls, nurls = {}, 0
    for _, flags in ipairs({ "image", "special", "no_tld" }) do
      for _, u in ipairs(task:get_urls({ flags = { flags } }) or {}) do
        urls[u:get_text()] = u:get_count()
      end
    end
    for _, u in ipairs(task:get_urls(true) or {}) do
      urls[u:get_text()] = u:get_count()
    end
    for _ in pairs(urls) do
      nurls = nurls + 1
    end

    local features = task:get_text_parts()[1]:get_html():get_features()
    task:destroy()

    return urls, nurls, features
  end

  -- Checks what each link gives with a base, returns what is wrong
  local function check(base, links)
    for link, expected in pairs(links) do
      local urls = scan('<html><head><base href="' .. base .. '"></head><body>' ..
          '<a href="' .. link .. '">text</a></body></html>')
      if not urls[expected] then
        return string.format("%s with a base of %s bytes does not give %s", link, #base, expected)
      end
    end
  end

  test("links are joined to the parts of the base", function()
    assert_nil(check("http://user@example.com:8080/a/b?q=1", {
      ["x"] = "http://user@example.com:8080/a/x",
      ["/x"] = "http://user@example.com:8080/x",
      ["?x"] = "http://user@example.com:8080/a/b?x",
      ["#x"] = "http://user@example.com:8080/a/b?q=1#x",
      ["//example.net/x"] = "http://example.net/x",
      ["http:x"] = "http://user@example.com:8080/a/x",
      ["https://example.net/x"] = "https://example.net/x",
    }))
    assert_nil(check("http://example.com", {
      ["x"] = "http://example.com/x",
      ["?x"] = "http://example.com?x",
    }))
  end)

  test("links are joined to an IPv6 address", function()
    for _, base in ipairs({ "http://[2001:db8::1]", "http://[2001:db8::1]:8080" }) do
      assert_nil(check(base, {
        ["x"] = base .. "/x",
        ["/x"] = base .. "/x",
      }))
      assert_nil(check(base .. "/a/b", {
        ["x"] = base .. "/a/x",
        ["/x"] = base .. "/x",
        ["?x"] = base .. "/a/b?x",
      }))
    end
    assert_nil(check("http://" .. string.rep("u", 3000) .. "@[2001:db8::1]:8080/a/", {
      ["x"] = "http://[2001:db8::1]:8080/x",
    }))
  end)

  test("a path of 2048 bytes is joined", function()
    local base = "http://example.com/" .. string.rep("d", 2046) .. "/"
    assert_nil(check(base, {
      ["x"] = base .. "x",
      ["/x"] = "http://example.com/x",
      ["?x"] = base .. "?x",
      ["#x"] = base .. "#x",
    }))
  end)

  test("only the host is joined if the path is longer", function()
    local base = "http://example.com:8080/" .. string.rep("d", 2047) .. "/"
    assert_nil(check(base, {
      ["x"] = "http://example.com:8080/x",
      ["/x"] = "http://example.com:8080/x",
      ["?x"] = "http://example.com:8080?x",
      ["#x"] = "http://example.com:8080#x",
    }))

    -- The base is a url of the message then
    local urls = scan('<base href="' .. base .. '"><a href="x">text</a>')
    assert_not_nil(urls[base])
    urls = scan('<base href="http://example.com/d/"><a href="x">text</a>')
    assert_nil(urls["http://example.com/d/"])
  end)

  test("a long query of the base does not take away its path", function()
    assert_nil(check("http://example.com/a/b?" .. string.rep("q", 3000), {
      ["x"] = "http://example.com/a/x",
      ["#x"] = "http://example.com/a/b#x",
    }))
  end)

  test("only the host is joined if the text before it is long", function()
    assert_nil(check("http://" .. string.rep("u", 3000) .. "@example.com/a/", {
      ["x"] = "http://example.com/x",
    }))
    assert_nil(check("http://example.com:" .. string.rep("0", 3000) .. "8080/a/", {
      ["x"] = "http://example.com:8080/x",
    }))
  end)

  test("urls in the query of a long base are found", function()
    local query = "?q=http://example.net/login&x="
    for _, base in ipairs({
      "http://example.com/a/b" .. query .. string.rep("q", 3000),
      "http://example.com/" .. string.rep("d", 3000) .. query,
      "http://" .. string.rep("u", 3000) .. "@example.com/a/" .. query,
    }) do
      for _, tags in ipairs({ "", string.rep("<i>", 8200) }) do
        local urls = scan(tags .. '<base href="' .. base .. '"><a href="#x">text</a>')
        assert_not_nil(urls["http://example.net/login"], base:sub(1, 30) .. ", " .. #tags)
        assert_not_nil(urls[base], base:sub(1, 30) .. ", " .. #tags)
      end
    end
  end)

  test("each link with the query of the base knows the urls in it", function()
    local base = "http://example.com/a/b?u=http://example.net/login&v=http://example.org/"
    local msg = "From: a@example.org\r\nSubject: t\r\nMIME-Version: 1.0\r\n" ..
        "Content-Type: text/html; charset=utf-8\r\n\r\n" ..
        '<base href="' .. base .. '"><a href="#x">a</a><a href="y?z">b</a><a href="#z">c</a>' ..
        '<a href="?u=http://example.net/x">d</a><a href="#t">e</a>\r\n'
    local res, task = rspamd_task.load_from_string(msg, default_cfg)
    assert(res, "failed to load message")
    task:process_message()

    local embedded = {}
    for _, u in ipairs(task:get_urls(true)) do
      embedded[u:get_text()] = { u:get_query_embedded_urls(), u:get_count() }
    end
    task:destroy()

    assert_rspamd_table_eq({
      actual = embedded,
      expect = {
        [base .. "#x"] = { 2, 1 },
        [base .. "#z"] = { 2, 1 },
        [base .. "#t"] = { 2, 1 },
        ["http://example.com/a/y?z"] = { 0, 1 },
        ["http://example.com/a/b?u=http://example.net/x"] = { 1, 1 },
        ["http://example.net/login"] = { 0, 3 },
        ["http://example.org/"] = { 0, 3 },
        ["http://example.net/x"] = { 0, 1 },
      }
    })
  end)

  test("very many links to a long base have its host", function()
    local cfg = config(10000, 10000)

    local function links(base, n)
      local html = { '<base href="' .. base .. '">' }
      for i = 1, n do
        html[#html + 1] = '<a href="x' .. i .. '">text</a>'
      end
      html[#html + 1] = '<a href="/y">text</a><a href="?z">text</a><a href="#t">text</a>'
      return (scan(table.concat(html), cfg))
    end

    -- All of these links together are over 4 megabytes
    local base = "http://user@example.com:8080/" .. string.rep("d", 2000) .. "/"
    local urls = links(base, 3000)
    assert_not_nil(urls[base .. "x1"])
    assert_not_nil(urls[base .. "x2000"])
    assert_nil(urls[base .. "x3000"])
    assert_not_nil(urls["http://example.com:8080/x3000"])
    -- The authority with its user is short, so it is joined as before
    assert_not_nil(urls["http://user@example.com:8080/y"])
    assert_not_nil(urls["http://example.com:8080/?z"])
    assert_not_nil(urls["http://example.com:8080/#t"])

    -- A base of a usual length has no such limit
    base = "http://example.com/" .. string.rep("d", 200) .. "/"
    urls = links(base, 8000)
    assert_not_nil(urls[base .. "x1"])
    assert_not_nil(urls[base .. "x8000"])
  end)

  test("a long base has its place among the urls of the message", function()
    local base = "http://example.com/" .. string.rep("d", 3000)
    local part = "--x\r\nContent-Type: text/html; charset=utf-8\r\n\r\n" ..
        '<a href="http://example.org/">a</a><base href="' .. base .. '"><a href="/x">b</a>\r\n'
    local res, task = rspamd_task.load_from_string("From: a@example.org\r\nSubject: t\r\nMIME-Version: 1.0\r\n" ..
        "Content-Type: multipart/mixed; boundary=x\r\n\r\n" .. part .. part .. "--x--\r\n", default_cfg)
    assert(res, "failed to load message")
    task:process_message()

    local order = {}
    for _, u in ipairs(task:get_urls(true)) do
      order[u:get_text()] = { u:get_order(), u:get_part_order(), u:get_count() }
    end
    task:destroy()

    assert_rspamd_table_eq({
      actual = order,
      expect = {
        ["http://example.org/"] = { 0, 0, 2 },
        [base] = { 1, 1, 2 },
        ["http://example.com/x"] = { 2, 2, 2 },
      }
    })
  end)

  -- More tags than the parser keeps (8192)
  local many_tags = '<base href="http://example.com/d/">' .. string.rep("<i>", 8200)

  test("images past the tags limit are counted", function()
    local urls, _, features = scan(many_tags .. string.rep('<img src="x">', 5) ..
        '<img src="y"><img src="cid:z">')
    assert_equal(5, urls["http://example.com/d/x"])
    assert_equal(1, urls["http://example.com/d/y"])
    assert_equal(6, features.images_external)

    -- Another base starts anew
    urls = scan(string.rep("<i>", 8200) .. '<img src="http://example.net/x"><img src="/x">' ..
        '<base href="http://example.com/"><img src="/x"><img src="/x">')
    assert_equal(1, urls["http://example.net/x"])
    assert_equal(2, urls["http://example.com/x"])
  end)

  test("images past the tags limit stop at max_urls", function()
    local images = {}
    for i = 1, 20 do
      images[i] = string.format('<img src="x%d">', i)
    end

    local _, nurls, features = scan(many_tags .. table.concat(images), config(5))
    assert_equal(5, nurls)
    assert_equal(20, features.images_external)
  end)
end)
