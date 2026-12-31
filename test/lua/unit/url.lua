-- URL parser tests

context("URL check functions", function()
  local mpool = require("rspamd_mempool")
  local lua_urls_compose = require "lua_urls_compose"
  local url = require("rspamd_url")
  local lua_util = require("lua_util")
  local logger = require("rspamd_logger")
  local test_helper = require("rspamd_test_helper")
  local ok, ffi = pcall(require, "ffi")
  if not ok then
    ffi = require("cffi")
  end

  ffi.cdef [[
  void rspamd_normalize_path_inplace(char *path, size_t len, size_t *nlen);
  ]]

  test_helper.init_url_parser()

  local pool = mpool.create()

  local query_targets = {
    { 'http://wrap.com/', false },
    { 'http://wrap.com/?id=123', false },
    { 'http://wrap.com/?u=http://dest.com/', 'http://dest.com/' },
    { 'http://wrap.com/?u=http%3A%2F%2Fdest.com%2F&b=x', 'http://dest.com/' },
    { 'http://wrap.com/?u=http%3A%2F%2Fdest.com%2F%3Fa%3Dx%26b%3Dy&c=z',
      'http://dest.com/?a=x&b=y' },
    { 'http://wrap.com/?u=http%3A%2F%2Fmid.com%2F%3Fv%3Dhttp%253A%252F%252Fdest.com%252F',
      'http://dest.com/' },
    { 'http://wrap.com/?u=http://dest.com/&v=http://other.com/', false },
    { 'http://wrap.com/?u=http%3A%2F%2Fmid.com%2F%3Fa%3Dhttp%253A%252F%252Fdest.com%252F%26b%3Dhttp%253A%252F%252Fother.com%252F',
      false },
  }

  for i, case in ipairs(query_targets) do
    test('Unambiguous query target ' .. i, function()
      local u = url.create(pool, case[1])
      assert_not_nil(u)
      local target = u:get_query_target(pool)
      if case[2] then
        assert_not_nil(target)
        assert_equal(case[2], target:get_text())
      else
        assert_nil(target)
      end
    end)
  end

  test('Query target depth exhaustion does not return an intermediate match', function()
    local href = 'http://dest.com/'
    for i = 1, 6 do
      href = 'http://wrap' .. i .. '.com/?u=' .. href:gsub('[^%w]', function(c)
        return string.format('%%%02X', c:byte())
      end)
    end
    local u = url.create(pool, href)
    assert_not_nil(u)
    assert_nil(u:get_query_target(pool))
  end)

  local cases = {
    { "test.com", { "test.com", nil } },
    { " test.com", { "test.com", nil } },
    { "<test.com> text", { "test.com", nil } },
    { "test.com. text", { "test.com", nil } },
    { "mailto:A.User@example.com text", { "example.com", "A.User" } },
    { "http://Тест.Рф:18 text", { "тест.рф", nil } },
    { "http://user:password@тест2.РФ:18 text", { "тест2.рф", "user" } },
    { "somebody@example.com", { "example.com", "somebody" } },
    { "https://127.0.0.1/abc text", { "127.0.0.1", nil } },
    { "https:\\\\127.0.0.1/abc text", { "127.0.0.1", nil } },
    { "https:\\\\127.0.0.1", { "127.0.0.1", nil } },
    { "https://127.0.0.1 text", { "127.0.0.1", nil } },
    { "https://[::1]:1", { "::1", nil } },
    { "https://user:password@[::1]:1", { "::1", nil } },
    { "https://user:password@[::1]", { "::1", nil } },
    { "https://user:password@[::1]/1", { "::1", nil } },
  }

  for i, c in ipairs(cases) do
    local res = url.create(pool, c[1])

    test("Extract urls from text" .. i, function()
      assert_not_nil(res, "cannot parse " .. c[1])
      local t = res:to_table()
      --local s = logger.slog("%1 -> %2", c[1], t)
      --print(s)
      assert_not_nil(t, "cannot convert to table " .. c[1])
      assert_equal(c[2][1], t['host'],
          logger.slog('expected host "%s", but got "%s" in url %s => %s',
              c[2][1], t['host'], c[1], t))

      if c[2][2] then
        assert_equal(c[2][1], t['host'],
            logger.slog('expected user "%s", but got "%s" in url %s => %s',
                c[2][1], t['host'], c[1], t))
      end
    end)
  end

  cases = {
    { [[http://example.net/path/]], true, {
      host = 'example.net', path = 'path/'
    } },
    { 'http://example.net/hello%20world.php?arg=x#fragment', true, {
      host = 'example.net', fragment = 'fragment', query = 'arg=x',
      path = 'hello world.php',
    } },
    { 'http://example.net/?arg=%23#fragment', true, {
      host = 'example.net', fragment = 'fragment', query = 'arg=#',
    } },
    { "http:/\\[::eeee:192.168.0.1]/#test", true, {
      host = '::eeee:c0a8:1', fragment = 'test'
    } },
    { "http:/\\[::eeee:192.168.0.1]#test", true, {
      host = '::eeee:c0a8:1', fragment = 'test'
    } },
    { "http:/\\[::eeee:192.168.0.1]?test", true, {
      host = '::eeee:c0a8:1', query = 'test'
    } },
    { "http:\\\\%30%78%63%30%2e%30%32%35%30.01", true, { --0xc0.0250.01
      host = '192.168.0.1',
    } },
    { "http:/\\www.google.com/foo?bar=baz#", true, {
      host = 'www.google.com', path = 'foo', query = 'bar=baz', tld = 'google.com'
    } },
    { "http://[www.google.com]/", true, {
      host = 'www.google.com',
    } },
    { "<test.com", true, {
      host = 'test.com', tld = 'test.com',
    } },
    { "test.com>", false },
    { ",test.com text", false },
    { "ht\ttp:@www.google.com:80/;p?#", false },
    { "http://user:pass@/", false },
    { "http://foo:-80/", false },
    { "http:////////user:@google.com:99?foo", true, {
      host = 'google.com', user = 'user', port = 99, query = 'foo'
    } },
    { "http://%25DOMAIN:foobar@foodomain.com/", true, {
      host = 'foodomain.com', user = '%25DOMAIN'
    } },
    { "http://0.0xFFFFFF", true, {
      host = '0.255.255.255'
    } },
    --{"http:/\\030052000001", true, {
    --  host = '192.168.0.1'
    --}},
    { "http:\\/0xc0.052000001", true, {
      host = '192.168.0.1'
    } },
    { "http://192.168.0.1.?foo", true, {
      host = '192.168.0.1', query = 'foo',
    } },
    { "http://twitter.com#test", true, {
      host = 'twitter.com', fragment = 'test'
    } },
    { "http:www.twitter.com#test", true, {
      host = 'www.twitter.com', fragment = 'test'
    } },
    { "http://example。com#test", true, {
      host = 'example.com', fragment = 'test'
    } },
    { "http://hoho.example。com#test", true, {
      host = 'hoho.example.com', fragment = 'test'
    } },
    { "http://hoho。example。com#test", true, {
      host = 'hoho.example.com', fragment = 'test'
    } },
    { "http://hoho．example。com#test", true, {
      host = 'hoho.example.com', fragment = 'test'
    } },
    { "http://hehe｡example。com#test", true, {
      host = 'hehe.example.com', fragment = 'test'
    } },
    { "http:////$%^&****((@example.org//#f@f", true, {
      user = '$%^&****((', host = 'example.org', fragment = 'f@f'
    } },
    { "http://@@example.com", true, {
      user = "@", host = "example.com"
    } },
    { "https://example.com\\_Resources\\ClientImages\\UserData?ol\\o#ololo\\", true, {
      host = "example.com", path = "_Resources\\ClientImages\\UserData",
      query = "ol\\o", fragment = "ololo\\",
    } },
    {
      "http://0x3f8f29a4/pro/au.html", true, {
      host = "63.143.41.164",
      path = "pro/au.html",
    } },
    {
      "http://localhost", true, {
      host = "localhost",
      tld = "localhost",
    } },
    {
      "http://localhost.", true, {
      host = "localhost.",
      tld = "localhost",
    } },
  }

  -- Some cases from https://code.google.com/p/google-url/source/browse/trunk/src/url_canon_unittest.cc
  for i, c in ipairs(cases) do
    local res = url.create(pool, c[1])

    test("Parse url: " .. c[1], function()
      if c[2] then
        assert_not_nil(res, "we are able to parse url: " .. c[1])

        local uf = res:to_table()

        for k, v in pairs(c[3]) do
          assert_not_nil(uf[k], k .. ' is missing in url, must be ' .. v)
          assert_equal(uf[k], v, logger.slog('expected " %s ", for %s, but got " %s " in url %s => %s',
              v, k, uf[k], c[1], uf))
        end
        for k, v in pairs(uf) do
          if k ~= 'url' and k ~= 'protocol' and k ~= 'tld' then
            assert_not_nil(c[3][k], k .. ' should be absent but it is ' .. v .. ' in: ' .. c[1])
          end
        end
      else
        assert_nil(res, "should not parse " .. c[1] .. ' parsed to: ' .. tostring(res))
      end
    end)
  end

  -- Dot segments in a url are removed as in a browser: text and path
  cases = {
    { "http://example.com/foo/bar/..", "http://example.com/foo/", "foo/" },
    { "http://example.com/foo/..", "http://example.com/" },
    { "http://example.com/..", "http://example.com/" },
    { "http://example.com/./.", "http://example.com/" },
    { "http://example.com/../evil", "http://example.com/evil", "evil" },
    { "http://example.com/a/../evil", "http://example.com/evil", "evil" },
    { "http://example.com:8080/a/%2E%2e/evil", "http://example.com:8080/evil", "evil" },
    { "http://example.com/a//../evil", "http://example.com/a/evil", "a/evil" },
    { "http://example.com/a/..?q=/../x#/../f", "http://example.com/?q=/../x#/../f" },
    { "http://[2001:db8::1]//a/../evil", "http://[2001:db8::1]/evil", "evil" },
    { "http://example.com/foo./bar", "http://example.com/foo./bar", "foo./bar" },
    { "http://example.com/a.../b", "http://example.com/a.../b", "a.../b" },
    { "http://example.com/.well-known/x", "http://example.com/.well-known/x", ".well-known/x" },
    -- An encoded slash is a slash for us, and for some servers
    { "http://example.com/a%2f..%2fevil", "http://example.com/evil", "evil" },
    -- The unicode normalisation makes two dots of U+2025 and removes U+200B
    { "http://example.com/a/\226\128\165/b", "http://example.com/b", "b" },
    { "http://example.com/a/%E2%80%8B/b", "http://example.com/a/b", "a/b" },
  }

  for _, c in ipairs(cases) do
    test("Dot segments " .. c[1], function()
      local u = url.create(pool, c[1])
      assert_not_nil(u)
      assert_equal(c[2], u:get_text())
      assert_equal(c[3], u:get_path())
    end)
  end

  -- Escapes in a path and in a fragment: text, path, fragment
  cases = {
    { "https://example.com/+AbCdEf", "https://example.com/+AbCdEf", "+AbCdEf" },
    { "http://example.com/a+b%2Bc%20d", "http://example.com/a+b+c d", "a+b+c d" },
    { "http://example.com/ab%4zcd", "http://example.com/ab%4zcd", "ab%4zcd" },
    { "http://example.com/a%2/b", "http://example.com/a%2/b", "a%2/b" },
    { "http://example.com/a%%41", "http://example.com/a%A", "a%A" },
    { "http://example.com/100%", "http://example.com/100%", "100%" },
    { "http://example.com/100%2", "http://example.com/100%2", "100%2" },
    { "http://example.com/%2541", "http://example.com/%41", "%41" },
    { "http://example.com/x#user+tag@example.org", "http://example.com/x#user+tag@example.org", "x",
      "user+tag@example.org" },
    { "http://example.com/x#100%", "http://example.com/x#100%", "x", "100%" },
    -- A plus in a query is a space
    { "http://example.com/x?a+b", "http://example.com/x?a b", "x" },
  }

  for _, c in ipairs(cases) do
    test("Escapes " .. c[1], function()
      local u = url.create(pool, c[1])
      assert_not_nil(u)
      assert_equal(c[2], u:get_text())
      assert_equal(c[3], u:get_path())
      assert_equal(c[4], u:get_fragment())
    end)
  end

  test("A plus in a path stays in a request", function()
    assert_equal("https://example.com/+AbCdEf", url.create(pool, "https://example.com/+AbCdEf"):to_http())
  end)

  test("A zero width space in a removed segment is not forgotten", function()
    local u = url.create(pool, "http://example.com/a\226\128\139/../login")
    assert_equal("login", u:get_path())
    assert_true(u:get_flags().zw_spaces)
  end)

  -- Slashes between the host (or the port) and what follows them
  cases = {
    { "http://example.com//path", "http://example.com/path" },
    { "http://example.com/\\\\/path?q=//#//f", "http://example.com/path?q=//#//f" },
    { "http://example.com:8080//path", "http://example.com:8080/path" },
    { "http://example.com:8080///path//x?q=1#f", "http://example.com:8080/path/x?q=1#f" },
    { "http://user:pw@example.com:8080//path", "http://user:pw@example.com:8080/path" },
    { "http://[2001:db8::1]:8080//path", "http://[2001:db8::1]:8080/path" },
    { "http://example.com//", "http://example.com/" },
    { "http://example.com:8080//?q=1", "http://example.com:8080/?q=1" },
    { "http://example.com///#f", "http://example.com/#f" },
    { "http://example.com?q=1", "http://example.com?q=1" },
    -- With an empty query or fragment
    { "http://example.com//?", "http://example.com/?" },
    { "http://example.com:8080//#", "http://example.com:8080/#" },
    { "http://example.com//?#f", "http://example.com/?#f" },
  }

  for _, c in ipairs(cases) do
    test("Extra slashes " .. c[1], function()
      local u = url.create(pool, c[1])
      assert_not_nil(u)
      assert_equal(c[2], u:get_text())
      -- The parts must be the same as in the clean url
      local clean = url.create(pool, c[2])
      for _, method in ipairs({ 'get_path', 'get_query', 'get_fragment', 'get_host', 'get_port' }) do
        assert_equal(clean[method](clean), u[method](u), method)
      end
    end)
  end

  cases = {
    { "/././foo", "/foo" },
    { "/a/b/c/./../../g", "/a/g" },
    { "/./.foo", "/.foo" },
    { "/foo/.", "/foo/" },
    { "/foo/./", "/foo/" },
    { "/foo/bar/..", "/foo/" },
    { "/foo/bar/../", "/foo/" },
    { "/foo/..bar", "/foo/..bar" },
    { "/foo/bar/../ton", "/foo/ton" },
    { "/foo/bar/../ton/../../a", "/a" },
    { "/foo/../../..", "/" },
    { "/foo/../../../ton", "/ton" },
    { "////../..", "/" },
    { "./", "" },
    { "/./", "/" },
    { "/./././././././", "/" },
    { "/", "/" },
    { "/a/b", "/a/b" },
    { "/a/b/", "/a/b/" },
    { "..", ".." },
    { "/../", "/" },
    { "../", "../" },
    { "///foo", "/foo" },
  }

  -- Helper to convert cdata numbers to Lua numbers (cffi-lua compatibility)
  local function cdata_to_number(v)
    -- Try tonumber first (works in LuaJIT and for small values)
    local n = tonumber(v)
    if n then return n end
    -- For 64-bit integers in cffi-lua, convert via string
    return tonumber(tostring(v):match("^(%d+)"))
  end

  for i, v in ipairs(cases) do
    test(string.format("Normalize paths '%s'", v[1]), function()
      local buf = ffi.new("char[?]", #v[1])
      local sizbuf = ffi.new("size_t[1]")
      ffi.copy(buf, v[1], #v[1])
      ffi.C.rspamd_normalize_path_inplace(buf, #v[1], sizbuf)
      local res = ffi.string(buf, cdata_to_number(sizbuf[0]))
      assert_equal(v[2], res, 'expected ' .. v[2] .. ' but got ' .. res .. ' in path ' .. v[1])
    end)
  end

  cases = {
    { 'example.com', 'example.com' },
    { 'baz.example.com', 'baz.example.com' },
    { '3.baz.example.com', 'baz.example.com' },
    { 'bar.example.com', 'example.com' },
    { 'foo.example.com', 'foo.example.com' },
    { '3.foo.example.com', '3.foo.example.com' },
    { 'foo.com', 'foo.com' },
    { 'bar.foo.com', 'foo.com' },
  }

  local excl_rules1 = {
    'example.com',
    '*.foo.example.com',
    '!bar.example.com'
  }

  local comp_rules = lua_urls_compose.inject_composition_rules(rspamd_config, excl_rules1)

  for _, v in ipairs(cases) do
    test("URL composition " .. v[1], function()
      local u = url.create(pool, v[1])
      assert_not_nil(u, "we are able to parse url:" .. v[1])
      local res = comp_rules:process_url(nil, u:get_tld(), u:get_host())
      assert_equal(v[2], res, 'expected ' .. v[2] .. ' but got ' .. res .. ' in url ' .. v[1])
    end)
  end

  test("URL ending with an IPv6 host keeps its length", function()
    for _, u in ipairs({ "http://[::1]", "http://[2001:db8::1]" }) do
      local res = url.create(pool, u)
      assert_not_nil(res, "cannot parse " .. u)
      assert_equal(#res:get_raw(), #u, u)
      assert_equal(res:get_host(), u:match("%[(.+)%]"), u)
    end
  end)

  test("IPv4 mapped loopback is local", function()
    local rspamd_ip = require "rspamd_ip"
    assert_true(rspamd_ip.from_string("::ffff:127.0.0.1"):is_local())
    assert_true(rspamd_ip.from_string("::ffff:127.1.2.3"):is_local())
    assert_false(rspamd_ip.from_string("::ffff:128.0.0.1"):is_local())
  end)

  test("URL public suffix", function()
    local bit = require "bit"
    local tld_lookup = require "rspamd_tld_lookup"

    local u = url.create(pool, "http://mail.example.co.za/")
    assert_not_nil(u, "we are able to parse url")
    local suffix, flags = u:get_public_suffix()
    assert_equal(suffix, "co.za")
    assert_equal(flags, 0)

    -- Private section of the suffix list
    u = url.create(pool, "http://foo.bar.github.io/")
    assert_not_nil(u, "we are able to parse url")
    suffix, flags = u:get_public_suffix()
    assert_equal(suffix, "github.io")
    assert_true(bit.band(flags, tld_lookup.flags.private) ~= 0)

    -- Numeric hosts have no suffix
    u = url.create(pool, "http://127.0.0.1/")
    assert_not_nil(u, "we are able to parse url")
    assert_nil(u:get_public_suffix())
  end)

  test("Invisible characters in host are flagged and stripped", function()
    local obfuscated_cases = {
      -- U+2060 WORD JOINER
      "http://exa\226\129\160mple.com/path text",
      "exa\226\129\160mple.com text",
      -- U+FE0F VARIATION SELECTOR-16
      "http://exa\239\184\143mple.com/ text",
      -- U+E0041 TAG LATIN CAPITAL LETTER A (rejected by nameprep)
      "http://exa\243\160\129\129mple.com/ text",
      -- U+2061 FUNCTION APPLICATION, percent encoded (rejected by nameprep)
      "http://exa%E2%81%A1mple.com/ text",
    }

    for _, c in ipairs(obfuscated_cases) do
      local u = url.create(pool, c)
      assert_not_nil(u, "cannot parse " .. c)
      assert_equal("example.com", u:get_host(), c)
      assert_true(u:get_flags().zw_spaces, "no zw_spaces flag for " .. c)
    end

    -- Invisible characters do not count against the hostname length limit
    local u = url.create(pool, "http://e" .. string.rep("\226\129\160", 90) .. "vil.com/ text")
    assert_not_nil(u, "cannot parse padded url")
    assert_equal("evil.com", u:get_host())
    assert_true(u:get_flags().zw_spaces)

    -- A sharp s is kept, as browsers do (UTS #46 non-transitional processing)
    u = url.create(pool, "http://stra\239\184\143\195\159e.com/ text")
    assert_not_nil(u, "cannot parse url with sharp s")
    assert_equal("stra\195\159e.com", u:get_host())

    -- A host made of invisible characters only is not a host
    assert_nil(url.create(pool, "http://%E2%81%A0/path text"))

    -- Invisible characters after the hostname end the url and are not flagged
    local clean_cases = {
      "http://example.com\226\129\160 text",
      "http://example.com" .. string.rep("\226\129\160", 90) .. " text",
      -- Preheader filler: CGJ, ZWNJ, NBSP
      "https://example.com\205\143\226\128\140\194\160\205\143\226\128\140\194\160 text",
      -- Bidi controls terminate a URL in RTL text
      "\215\169\215\156\215\149\215\157 http://example.com\226\128\143 text",
      -- Punctuation after the url
      "Visit https://example.com\226\129\160. Next",
      "Visit https://example.com\226\129\160: great",
      "Visit https://example.com\226\129\160\226\128\148 next",
      "Visit https://example.com\226\129\160- next",
    }

    for _, c in ipairs(clean_cases) do
      u = url.create(pool, c)
      assert_not_nil(u, "cannot parse " .. c)
      assert_equal("example.com", u:get_host(), c)
      assert_nil(u:get_flags().zw_spaces, "unexpected zw_spaces flag for " .. c)
    end

    -- Invisible characters between the hostname and the path keep the url whole
    u = url.create(pool, "https://example.com\226\129\160/login now")
    assert_not_nil(u, "cannot parse url with invisible character before path")
    assert_equal("example.com", u:get_host())
    assert_equal("login", u:get_path())
    assert_nil(u:get_flags().zw_spaces)

    u = url.create(pool, "https://example.com\226\129\160:8080/ now")
    assert_not_nil(u, "cannot parse url with invisible character before port")
    assert_equal("example.com", u:get_host())
    assert_equal(8080, u:get_port())

    -- Before a dot inside the hostname
    u = url.create(pool, "http://example\226\129\160.com/ text")
    assert_not_nil(u, "cannot parse url with invisible character before a dot")
    assert_equal("example.com", u:get_host())
    assert_true(u:get_flags().zw_spaces)

    -- Runs longer than the raw hostname limit are rejected, whatever their alignment
    for _, lead in ipairs({ "a", "ab", "abc", "abcd" }) do
      for _, ch in ipairs({ "\226\129\160", "\243\160\129\129" }) do
        assert_nil(url.create(pool, "http://" .. lead .. string.rep(ch, 340) .. "b.com/p text"))
      end
    end

    -- Emoji presentation selector is a legitimate part of an emoji host
    u = url.create(pool, "http://ex\226\152\186\239\184\143ample.com/ text")
    assert_not_nil(u, "cannot parse emoji url")
    assert_equal("ex\226\152\186ample.com", u:get_host())
    assert_nil(u:get_flags().zw_spaces)

    -- U+FEFF ZERO WIDTH NO-BREAK SPACE outside of the host
    u = url.create(pool, "http://example.com/pa\239\187\191th text")
    assert_not_nil(u, "cannot parse url with BOM in path")
    assert_equal("path", u:get_path())
    assert_true(u:get_flags().zw_spaces, "no zw_spaces flag for BOM in path")

    -- Percent encoded zero width spaces outside of the host are just data
    local encoded_cases = {
      "https://www.google.com/maps/search/6560+Edenvale+Blvd+%0D%0A%E2%80%8BEden+Prairie,+MN+55346?entry=gmail&source=g",
      "http://example.com/path?q=a%E2%80%8Bb text",
      "http://example.com/path#a%EF%BB%BFb text",
      -- Along with other raw non-ASCII characters
      "http://example.com/caf\195\169/a%E2%80%8Bb text",
    }

    for _, c in ipairs(encoded_cases) do
      u = url.create(pool, c)
      assert_not_nil(u, "cannot parse " .. c)
      assert_nil(u:get_flags().zw_spaces, "unexpected zw_spaces flag for " .. c)
    end

    -- They are still dropped from the decoded parts
    u = url.create(pool, "http://example.com/pa%E2%80%8Bth text")
    assert_not_nil(u, "cannot parse url with encoded ZWSP in path")
    assert_equal("path", u:get_path())

    -- Raw ones are flagged in any part
    for _, c in ipairs({
      "http://example.com/path?q=a\226\128\139b text",
      "http://example.com/path#a\226\128\139b text",
    }) do
      u = url.create(pool, c)
      assert_not_nil(u, "cannot parse " .. c)
      assert_true(u:get_flags().zw_spaces, "no zw_spaces flag for " .. c)
    end

    -- In the host the encoded ones are flagged as well
    u = url.create(pool, "http://exa%E2%80%8Bmple.com/ text")
    assert_not_nil(u, "cannot parse url with encoded ZWSP in host")
    assert_equal("example.com", u:get_host())
    assert_true(u:get_flags().zw_spaces)
  end)

  test("URL regexp issue", function()
    local rspamd_regexp = require "rspamd_regexp"
    local u = url.create(pool,
        'https://cls21.bullhornstaffing.com/MailerUnsubscribe.cfm?privateLabelID=3D26028&email=xpto&updKey=3D%3B%28U%2B%2F%200T%3EI%3B%2FQEI%5E%29%25XR%3FZ%40%5B%2EGJY%3CF%23%3F%25%22%29%5D%2D%0A')
    assert_not_nil(u, "we are able to parse url")
    local re = rspamd_regexp.create_cached("^$|^[?].*|^[#].*|[^#?]+")
    assert_not_nil(re, "regexp is valid")
    local res = re:search('/' .. u:get_path() .. '?' .. u:get_query())
    assert_equal(res[#res], '')
  end)
end)

context("URL email canonicalisation and dedup", function()
  local rspamd_task = require "rspamd_task"
  local rspamd_util = require "rspamd_util"
  local test_helper = require "rspamd_test_helper"

  local cfg = rspamd_util.config_from_ucl(test_helper.default_config(),
      "INIT_URL,INIT_LIBS,INIT_SYMCACHE,INIT_VALIDATE,INIT_PRELOAD_MAPS")

  local function emails_of(mime_type, body, raw)
    local msg = string.format(
        "From: s@example.org\r\nTo: r@example.org\r\nSubject: t\r\n" ..
        "MIME-Version: 1.0\r\nContent-Type: %s\r\n\r\n%s\r\n", mime_type, body)
    local res, task = rspamd_task.load_from_string(msg, cfg)
    assert(res, "failed to load message")
    assert(task:process_message(), "failed to process message")
    local out = {}
    for _, u in ipairs(task:get_emails() or {}) do
      out[#out + 1] = raw and u or u:get_text()
    end
    return out
  end

  local function addresses_of(mime_type, body)
    local out, seen = {}, {}
    for _, u in ipairs(emails_of(mime_type, body, true)) do
      local addr = tostring(u)
      -- An address in a query is also found by the scan of that query
      if not seen[addr] then
        seen[addr] = true
        out[#out + 1] = addr
      end
    end
    table.sort(out)
    return out
  end

  -- A bare-text email and the same address inside an explicit mailto: URL must
  -- canonicalise to one mailto: form and deduplicate. Regression: the '@'
  -- matcher injected a literal "mailto://" prefix while a parsed mailto: URL is
  -- non-hierarchical (RFC 6068) and keeps no //, so the two string forms never
  -- collapsed and the address was extracted twice.
  test("bare email and explicit mailto dedupe (text/plain)", function()
    local em = emails_of("text/plain", "addr@example.com<mailto:addr@example.com>")
    assert_equal(1, #em, "expected a single email, got " .. #em)
    assert_equal("mailto:addr@example.com", em[1])
  end)

  test("bare email and mailto href dedupe (text/html)", function()
    local em = emails_of("text/html",
        '<html><body>addr@example.com or <a href="mailto:addr@example.com">x</a></body></html>')
    assert_equal(1, #em, "expected a single email, got " .. #em)
    assert_equal("mailto:addr@example.com", em[1])
  end)

  -- A link with a long query was rejected as a whole, so no rule saw its address
  test("mailto href with a long query", function()
    for _, len in ipairs({ 1, 250, 300, 319, 1000, 40000 }) do
      local em = emails_of("text/html", string.format(
          '<html><body><a href="mailto:addr@example.com?subject=%s">x</a></body></html>',
          string.rep('a', len)))
      assert_equal(1, #em, string.format("no email with a query of %s characters", len))
      assert_equal("mailto:addr@example.com", em[1]:match('^[^?]+'))
    end
  end)

  -- Links that mail clients open and that gave no address
  local mailto_hrefs = {
    { "mailto:addr@example.com,other@example.org", "addr@example.com" },
    { "mailto:addr@example.com;other@example.org?subject=a", "addr@example.com" },
    { "mailto:addr@example.com#fragment", "addr@example.com" },
    { "mailto:addr@example.com?subject=a,b;c#d", "addr@example.com" },
    { "mailto:addr@example.com?", "addr@example.com" },
    { "mailto:addr@example.com%2Cother@example.org", "addr@example.com" },
    { "mailto:addr@example.com%3b%20other@example.org?subject=a", "addr@example.com" },
    { "mailto:addr@,other@example.org" },
    { "mailto:?to=addr@example.com", "addr@example.com" },
    { "mailto:?to=addr@example.com&subject=a", "addr@example.com" },
    { "mailto:?subject=a&to=addr@example.com", "addr@example.com" },
    { "mailto:?subject=a&TO=addr@example.com&body=b", "addr@example.com" },
    { "mailto:?subject=a&cc=addr@example.com", "addr@example.com" },
    { "mailto:?to=&bcc=addr@example.com", "addr@example.com" },
    { "mailto:?to=addr%40example.com%2Cother%40example.org&subject=a", "addr@example.com" },
    { "mailto:?t%6F=addr@example.com", "addr@example.com" },
    { "mailto:?subject=a&%62%63c=addr@example.com", "addr@example.com" },
    -- One bad recipient does not hide another one
    { "mailto:?to=;&cc=addr@example.com&subject=a", "addr@example.com" },
    { "mailto:?to=[x]&cc=addr@example.com", "addr@example.com" },
    { "mailto:?to=foo@&cc=addr@example.com", "addr@example.com" },
    { "mailto:?to=foo@,bar&cc=addr@example.com", "addr@example.com" },
    { "mailto:?to=foo@%2Cbar&cc=addr@example.com", "addr@example.com" },
    { "mailto:?to=@foo&cc=addr@example.com", "addr@example.com" },
    { "mailto:?to=foo@ex(ample&cc=addr@example.com", "addr@example.com" },
    { "mailto:?to=" .. string.rep('a', 70) .. "&cc=addr@example.com", "addr@example.com" },
    { "mailto:?to=foo@&subject=a" },
    { "mailto:?title=addr@example.com" },
    { "mailto:?subject=a&body=b" },
    { "mailto:?to=" },
    { "mailto:?" },
  }

  for _, case in ipairs(mailto_hrefs) do
    test("mailto href: " .. case[1], function()
      local em = addresses_of("text/html",
          string.format('<html><body><a href="%s">x</a></body></html>', case[1]))
      assert_equal(case[2] or '', table.concat(em, ' '))
    end)
  end

  test("distinct emails are not over-deduped", function()
    local em = emails_of("text/plain", "a@example.com and b@example.org")
    assert_equal(2, #em, "expected two distinct emails, got " .. #em)
  end)
end)

context("Query-embedded URL extraction", function()
  local rspamd_task = require "rspamd_task"
  local rspamd_util = require "rspamd_util"
  local test_helper = require "rspamd_test_helper"

  local cfg = rspamd_util.config_from_ucl(test_helper.default_config(),
      "INIT_URL,INIT_LIBS,INIT_SYMCACHE,INIT_VALIDATE,INIT_PRELOAD_MAPS")

  local function urls_of(body)
    local msg = string.format(
        "From: s@example.org\r\nTo: r@example.org\r\nSubject: t\r\n" ..
        "MIME-Version: 1.0\r\nContent-Type: text/plain\r\n\r\n%s\r\n", body)
    local res, task = rspamd_task.load_from_string(msg, cfg)
    assert(res, "failed to load message")
    assert(task:process_message(), "failed to process message")
    local out = {}
    for _, u in ipairs(task:get_urls() or {}) do
      out[u:get_host()] = u:get_text()
    end
    return out
  end

  -- Regression: a bare URL parameter (no key=) whose path ends with base64
  -- padding was mistaken for "key=value" because of the '=' inside it, so only
  -- the text after the first '=' was scanned and the embedded URL was lost
  test("bare query parameter containing '=' is scanned whole", function()
    local urls = urls_of(
        "https://tracker.example.com/track?type=click&enid=" ..
        "ZWFzPTEmbXNpZD0mYXVpZD0mbWFpbGluZ2lkPTExMTExMSZtZXNzYWdlaWQ9MTExMTExJmRhdGFiYXNlaWQ9MTExMTExJnNlcmlhbD0xMTExMTExMSZlbWFpbGlkPXVzZXJAZXhhbXBsZS5jb20mdXNlcmlkPTExMTExMSZ0YXJnZXRpZD0mbW49JmZsPSZtdmlkPSZleHRyYT0mJiYmJg==" ..
        "&&&9999&&&https://dest.example.org/abcd/XyZpQ/dXNlckBleGFtcGxlLm5ldA==")
    assert_not_nil(urls["dest.example.org"],
        "embedded bare-parameter URL must be extracted")
  end)

  test("key=value parameter still scans only the value", function()
    local urls = urls_of("http://wrap.com/r?u=http%3A%2F%2Fdest.com%2F&b=x")
    assert_not_nil(urls["dest.com"], "escaped value URL must be extracted")
  end)

  test("schemaless www url in a value is still found", function()
    local urls = urls_of("http://wrap.com/r?u=www.dest2.com&b=x")
    assert_not_nil(urls["www.dest2.com"],
        "schemaless www url at value start must be extracted")
  end)
end)

context("Quoted URL extraction", function()
  local rspamd_task = require "rspamd_task"
  local rspamd_util = require "rspamd_util"
  local test_helper = require "rspamd_test_helper"

  local cfg = rspamd_util.config_from_ucl(test_helper.default_config(),
      "INIT_URL,INIT_LIBS,INIT_SYMCACHE,INIT_VALIDATE,INIT_PRELOAD_MAPS")

  local function urls_of(body)
    local msg = string.format(
        "From: s@example.org\r\nTo: r@example.org\r\nSubject: t\r\n" ..
        "MIME-Version: 1.0\r\nContent-Type: text/plain\r\n\r\n%s\r\n", body)
    local res, task = rspamd_task.load_from_string(msg, cfg)
    assert(res, "failed to load message")
    assert(task:process_message(), "failed to process message")
    local out = {}
    for _, u in ipairs(task:get_urls() or {}) do
      out[u:get_host()] = u:get_text()
    end
    return out
  end

  -- A url opened by a quote ends at the closing one: the quote is not part
  -- of the path, and markup after it must not make the url invalid
  local cases = {
    { 'say "http://dq.example.com/x" now', 'dq.example.com', 'http://dq.example.com/x' },
    { "say 'http://sq.example.com/x' now", 'sq.example.com', 'http://sq.example.com/x' },
    { '<a href="http://tag.example.com/">click</a>', 'tag.example.com', 'http://tag.example.com/' },
    { 'href="http://end.example.com/">', 'end.example.com', 'http://end.example.com/' },
    { '"www.schemeless.com/path"', 'www.schemeless.com', 'http://www.schemeless.com/path' },
    { 'see "www.dqschemeless.com" now', 'www.dqschemeless.com', 'http://www.dqschemeless.com' },
    -- Either quote ends a url in text, as it is never a part of one
    { 'http://bare.example.com/it"s', 'bare.example.com', 'http://bare.example.com/it' },
    { "http://bare2.example.com/it's", 'bare2.example.com', 'http://bare2.example.com/it' },
  }

  for i, c in ipairs(cases) do
    test("quoted url " .. i, function()
      local urls = urls_of(c[1])
      assert_equal(c[3], urls[c[2]],
          string.format("in %s: expected %s, got %s", c[1], c[3], tostring(urls[c[2]])))
    end)
  end
end)
