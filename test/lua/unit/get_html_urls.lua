context("HTML URL extraction", function()
  local rspamd_task = require("rspamd_task")
  local logger = require("rspamd_logger")
  local test_helper = require("rspamd_test_helper")

  -- Schemeless hrefs are dropped unless they resolve to a known TLD
  test_helper.init_url_parser()

  test("Basic URL extraction from simple HTML", function()
    local msg = [[
From: test@example.com
To: nobody@example.com
Subject: test
Content-Type: text/html

<html>
<body>
<a href="http://example.com/test">Click here</a>
</body>
</html>
]]
    local res, task = rspamd_task.load_from_string(msg, rspamd_config)
    assert_true(res, "failed to load message")

    task:process_message()

    local urls = task:get_html_urls()

    assert_not_nil(urls, "should extract URLs")

    -- Check structure
    local found_url = false
    for part_id, url_list in pairs(urls) do
      assert_true(type(url_list) == "table", "URL list should be a table")
      for i, url_info in ipairs(url_list) do
        assert_not_nil(url_info.url, "should have url field")
        assert_not_nil(url_info.attr, "should have attr field")
        assert_not_nil(url_info.tag, "should have tag field")

        if url_info.url == "http://example.com/test" then
          assert_equal(url_info.attr, "href", "should be href attribute")
          assert_equal(url_info.tag, "a", "should be <a> tag")
          found_url = true
        end
      end
    end

    assert_true(found_url, "should find the expected URL")

    task:destroy()
  end)

  test("Multiple URLs in same HTML part", function()
    local msg = [[
From: test@example.com
To: nobody@example.com
Subject: test
Content-Type: text/html

<html>
<body>
<a href="http://example.com/link1">Link 1</a>
<a href="http://example.com/link2">Link 2</a>
<img src="http://example.com/image.jpg">
</body>
</html>
]]
    local res, task = rspamd_task.load_from_string(msg, rspamd_config)
    assert_true(res, "failed to load message")

    task:process_message()

    local urls = task:get_html_urls()

    assert_not_nil(urls, "should extract URLs")

    -- Count URLs
    local url_count = 0
    local found_urls = {}
    for part_id, url_list in pairs(urls) do
      for i, url_info in ipairs(url_list) do
        url_count = url_count + 1
        found_urls[url_info.url] = url_info
      end
    end

    assert_equal(url_count, 3, "should have found 3 URLs")
    assert_not_nil(found_urls["http://example.com/link1"], "should find link1")
    assert_not_nil(found_urls["http://example.com/link2"], "should find link2")
    assert_not_nil(found_urls["http://example.com/image.jpg"], "should find image")

    -- Check attributes
    assert_equal(found_urls["http://example.com/link1"].attr, "href")
    assert_equal(found_urls["http://example.com/link1"].tag, "a")
    assert_equal(found_urls["http://example.com/image.jpg"].attr, "src")
    assert_equal(found_urls["http://example.com/image.jpg"].tag, "img")

    task:destroy()
  end)

  test("Non-HTML parts return nil", function()
    local msg = [[
From: test@example.com
To: nobody@example.com
Subject: test
Content-Type: text/plain

This is plain text with http://example.com/test
]]
    local res, task = rspamd_task.load_from_string(msg, rspamd_config)
    assert_true(res, "failed to load message")

    task:process_message()

    local urls = task:get_html_urls()

    -- Should return nil for plain text
    assert_nil(urls, "should return nil for non-HTML parts")

    task:destroy()
  end)

  test("Empty HTML returns nil", function()
    local msg = [[
From: test@example.com
To: nobody@example.com
Subject: test
Content-Type: text/html

]]
    local res, task = rspamd_task.load_from_string(msg, rspamd_config)
    assert_true(res, "failed to load message")

    task:process_message()

    local urls = task:get_html_urls()

    -- Should return nil for empty HTML
    assert_nil(urls, "should return nil for empty HTML")

    task:destroy()
  end)

  test("HTML without URLs returns nil", function()
    local msg = [[
From: test@example.com
To: nobody@example.com
Subject: test
Content-Type: text/html

<html>
<body>
<p>Just some text without any links</p>
</body>
</html>
]]
    local res, task = rspamd_task.load_from_string(msg, rspamd_config)
    assert_true(res, "failed to load message")

    task:process_message()

    local urls = task:get_html_urls()

    -- Should return nil when no URLs found
    assert_nil(urls, "should return nil when no URLs found")

    task:destroy()
  end)

  test("Data URI scheme is skipped", function()
    local msg = [[
From: test@example.com
To: nobody@example.com
Subject: test
Content-Type: text/html

<html>
<body>
<img src="data:image/png;base64,iVBORw0KG==">
<a href="http://example.com/test">Real link</a>
</body>
</html>
]]
    local res, task = rspamd_task.load_from_string(msg, rspamd_config)
    assert_true(res, "failed to load message")

    task:process_message()

    local urls = task:get_html_urls()

    assert_not_nil(urls, "should extract non-data URLs")

    -- Check that data: URIs are skipped
    local found_data_uri = false
    local found_http_url = false
    for part_id, url_list in pairs(urls) do
      for i, url_info in ipairs(url_list) do
        if url_info.url:find("^data:", 1, false) then
          found_data_uri = true
        end
        if url_info.url == "http://example.com/test" then
          found_http_url = true
        end
      end
    end

    assert_false(found_data_uri, "data: URIs should be skipped")
    assert_true(found_http_url, "should have found the http URL")

    task:destroy()
  end)

  test("CID scheme is skipped", function()
    local msg = [[
From: test@example.com
To: nobody@example.com
Subject: test
Content-Type: text/html

<html>
<body>
<img src="cid:image001@example.com">
<a href="http://example.com/test">Real link</a>
</body>
</html>
]]
    local res, task = rspamd_task.load_from_string(msg, rspamd_config)
    assert_true(res, "failed to load message")

    task:process_message()

    local urls = task:get_html_urls()

    assert_not_nil(urls, "should extract non-cid URLs")

    -- Check that cid: URIs are skipped
    local found_cid_uri = false
    local found_http_url = false
    for part_id, url_list in pairs(urls) do
      for i, url_info in ipairs(url_list) do
        if url_info.url:find("^cid:", 1, false) then
          found_cid_uri = true
        end
        if url_info.url == "http://example.com/test" then
          found_http_url = true
        end
      end
    end

    assert_false(found_cid_uri, "cid: URIs should be skipped")
    assert_true(found_http_url, "should have found the http URL")

    task:destroy()
  end)

  test("Multipart message with multiple HTML parts", function()
    local msg = [[
From: test@example.com
To: nobody@example.com
Subject: test
Content-Type: multipart/alternative; boundary="boundary123"

--boundary123
Content-Type: text/plain

Plain text part

--boundary123
Content-Type: text/html

<html><body><a href="http://example.com/part1">Part 1</a></body></html>

--boundary123
Content-Type: text/html

<html><body><a href="http://example.com/part2">Part 2</a></body></html>

--boundary123--
]]
    local res, task = rspamd_task.load_from_string(msg, rspamd_config)
    assert_true(res, "failed to load message")

    task:process_message()

    local urls = task:get_html_urls()

    assert_not_nil(urls, "should extract URLs from multipart HTML")

    -- Should have processed at least one HTML part
    local part_count = 0
    local total_urls = 0
    for part_id, url_list in pairs(urls) do
      part_count = part_count + 1
      total_urls = total_urls + #url_list
    end

    assert_true(part_count >= 1, "should have URLs from at least one HTML part")
    assert_true(total_urls >= 1, "should have found at least one URL")

    task:destroy()
  end)

  test("URL with special characters", function()
    local msg = [[
From: test@example.com
To: nobody@example.com
Subject: test
Content-Type: text/html

<html>
<body>
<a href="http://example.com/path?param=value&other=123#anchor">Link</a>
</body>
</html>
]]
    local res, task = rspamd_task.load_from_string(msg, rspamd_config)
    assert_true(res, "failed to load message")

    task:process_message()

    local urls = task:get_html_urls()

    assert_not_nil(urls, "should handle URLs with special chars")

    local found_url = false
    for part_id, url_list in pairs(urls) do
      for i, url_info in ipairs(url_list) do
        if url_info.url:find("example.com/path", 1, true) then
          found_url = true
          -- URL should contain the query parameters
          assert_true(url_info.url:find("param=value", 1, true) ~= nil,
                     "should preserve query parameters")
        end
      end
    end

    assert_true(found_url, "should have found the URL with special chars")

    task:destroy()
  end)

  test("Query-embedded URL extraction is bounded by its parameter", function()
    local msg = [[
From: test@example.com
To: nobody@example.com
Subject: test
Content-Type: text/html

<html><body>
<a href="http://wrap.com/r?u=http%3A%2F%2Fdest.com%2F&b=x&c=y">link</a>
</body></html>
]]
    local res, task = rspamd_task.load_from_string(msg, rspamd_config)
    assert_true(res, "failed to load message")

    task:process_message()

    local found
    for _, u in ipairs(task:get_urls() or {}) do
      if u:get_host() == "dest.com" then
        found = u:get_text()
      end
    end

    assert_not_nil(found, "embedded query URL should be extracted")
    assert_equal("http://dest.com/", found,
        "embedded URL must stop at the parameter boundary, not swallow &b=x&c=y")

    task:destroy()
  end)

  test("Query-embedded URL inherits CTA from its parent href", function()
    local msg = [[
From: test@example.com
To: nobody@example.com
Subject: test
Content-Type: text/html

<html><body>
<a href="http://wrap.com/r?u=http%3A%2F%2Fdest.com%2F">Click here to continue</a>
</body></html>
]]
    local res, task = rspamd_task.load_from_string(msg, rspamd_config)
    assert_true(res, "failed to load message")

    task:process_message()

    local found_cta = false
    for _, part in ipairs(task:get_text_parts() or {}) do
      if part:is_html() then
        for _, u in ipairs(part:get_cta_urls({ original = true }) or {}) do
          if u:get_host() == "dest.com" then
            found_cta = true
          end
        end
      end
    end

    assert_true(found_cta,
        "query-extracted destination should inherit CTA from its parent href")

    task:destroy()
  end)

  test("Nested query-embedded URLs are followed to the leaf", function()
    -- href wraps mid, whose (escaped) query wraps deep
    local msg = [[
From: test@example.com
To: nobody@example.com
Subject: test
Content-Type: text/html

<html><body>
<a href="http://wrap.com/r?u=http%3A%2F%2Fmid.com%2F%3Fv%3Dhttp%253A%252F%252Fdeep.com%252F">link</a>
</body></html>
]]
    local res, task = rspamd_task.load_from_string(msg, rspamd_config)
    assert_true(res, "failed to load message")

    task:process_message()

    local hosts = {}
    for _, u in ipairs(task:get_urls() or {}) do
      hosts[u:get_host()] = true
    end

    assert_true(hosts["mid.com"], "first-level embedded URL should be extracted")
    assert_true(hosts["deep.com"], "nested embedded URL should be extracted")

    task:destroy()
  end)

  -- A schemeless href is given a scheme by a heuristic in html_process_url().
  -- It used to stop at the first non-alphanumeric character, so a dot in an
  -- email local part (`user.name@...`) was decided before the `@` was ever
  -- seen: the address became `http://user.name@example.com`, i.e. a http
  -- url with userinfo, and tripped URL_USER_PASSWORD.
  local schemeless_cases = {
    -- href, expected url text
    { 'user.name@example.com', 'mailto:user.name@example.com' },
    { 'first.last+tag@example.com', 'mailto:first.last+tag@example.com' },
    { 'user@example.com', 'mailto:user@example.com' },
    { 'user-name@example.com', 'mailto:user-name@example.com' },
    { 'user_name@example.com', 'mailto:user_name@example.com' },
    -- bare hostnames must keep resolving to http://
    { 'www.example.com', 'http://www.example.com' },
    { 'www.example.com/path', 'http://www.example.com/path' },
    { 'www.example.com?a=b', 'http://www.example.com?a=b' },
    { '//example.com/x', 'http://example.com/x' },
    -- browsers drop tabs and line breaks and take backslashes as slashes
    { '\\\\example.com/x', 'http://example.com/x' },
    { '/\\example.com/x', 'http://example.com/x' },
    { '/&#9;/example.com/x', 'http://example.com/x' },
    { 'mai&#9;lto:x@y.com', 'mailto:x@y.com' },
    -- `://` later in the link does not make it absolute
    { '//example.com/#://', 'http://example.com/#://' },
    -- explicit schemes are not touched by the heuristic at all
    { 'http://user@host.com/', 'http://user@host.com/' },
    { 'mailto:x@y.com', 'mailto:x@y.com' },
  }

  for _, case in ipairs(schemeless_cases) do
    local href, expected = case[1], case[2]

    test("schemeless href: " .. href, function()
      local msg = string.format([[
From: test@example.com
To: nobody@example.com
Subject: test
Content-Type: text/html

<html><body><a href="%s">text</a></body></html>
]], href)
      local res, task = rspamd_task.load_from_string(msg, rspamd_config)
      assert_true(res, "failed to load message")

      task:process_message()

      local found = {}
      for _, u in ipairs(task:get_urls(true) or {}) do
        table.insert(found, u:get_text())
      end

      assert_equal(expected, found[1],
          string.format("href %s should be extracted as %s, got %s",
              href, expected, table.concat(found, ', ')))

      task:destroy()
    end)
  end

  test("schemeless email href is not parsed as http userinfo", function()
    local msg = [[
From: test@example.com
To: nobody@example.com
Subject: test
Content-Type: text/html

<html><body><a href="user.name@example.com">user.name@example.com</a></body></html>
]]
    local res, task = rspamd_task.load_from_string(msg, rspamd_config)
    assert_true(res, "failed to load message")

    task:process_message()

    -- Both gates that keep URL_USER_PASSWORD quiet (see
    -- user_password_analysis in src/plugins/lua/url_suspect.lua): the url is
    -- mailto, and it does not carry the has_user flag
    local rspamd_url = require "rspamd_url"
    local bit = require "bit"

    for _, u in ipairs(task:get_urls(true) or {}) do
      assert_equal("mailto", u:get_protocol(),
          "an email href must be a mailto url, not http")
      assert_equal(0, bit.band(u:get_flags_num(), rspamd_url.flags.has_user),
          string.format("the local part must not end up as http userinfo "
              .. "(URL_USER_PASSWORD): url=%s flags=%s has_user=%s",
              u:get_text(), tostring(u:get_flags_num()),
              tostring(rspamd_url.flags.has_user)))
    end

    task:destroy()
  end)

  -- Leading ambiguous characters are still rejected: `./page.html` and friends
  -- are relative hrefs, not hostnames
  for _, href in ipairs({ './page.html', '../page.html', '.hidden' }) do
    test("relative href is still rejected: " .. href, function()
      local msg = string.format([[
From: test@example.com
To: nobody@example.com
Subject: test
Content-Type: text/html

<html><body><a href="%s">text</a></body></html>
]], href)
      local res, task = rspamd_task.load_from_string(msg, rspamd_config)
      assert_true(res, "failed to load message")

      task:process_message()

      local found = {}
      for _, u in ipairs(task:get_urls(true) or {}) do
        table.insert(found, u:get_text())
      end

      assert_equal(0, #found,
          string.format("%s must not yield a url, got %s",
              href, table.concat(found, ', ')))

      task:destroy()
    end)
  end

  test("Nested query-embedded URLs stop at RSPAMD_URL_QUERY_MAX_NESTING", function()
    -- wrap?u=l1?v=l2?w=l3?x=l4?y=l5?z=l6, each level escaped one layer deeper.
    -- With the nesting cap at 5, l1..l5 are extracted but l6 (a 6th level) is not.
    local msg = [[
From: test@example.com
To: nobody@example.com
Subject: test
Content-Type: text/html

<html><body>
<a href="http://wrap.com/r?u=http%3A%2F%2Fl1.com%2F%3Fu%3Dhttp%253A%252F%252Fl2.com%252F%253Fv%253Dhttp%25253A%25252F%25252Fl3.com%25252F%25253Fw%25253Dhttp%2525253A%2525252F%2525252Fl4.com%2525252F%2525253Fx%2525253Dhttp%252525253A%252525252F%252525252Fl5.com%252525252F%252525253Fy%252525253Dhttp%25252525253A%25252525252F%25252525252Fl6.com%25252525252F">link</a>
</body></html>
]]
    local res, task = rspamd_task.load_from_string(msg, rspamd_config)
    assert_true(res, "failed to load message")

    task:process_message()

    local hosts = {}
    for _, u in ipairs(task:get_urls() or {}) do
      hosts[u:get_host()] = true
    end

    assert_true(hosts["l1.com"], "level-1 embedded URL should be extracted")
    assert_true(hosts["l2.com"], "level-2 embedded URL should be extracted")
    assert_true(hosts["l3.com"], "level-3 embedded URL should be extracted")
    assert_true(hosts["l4.com"], "level-4 embedded URL should be extracted")
    assert_true(hosts["l5.com"], "level-5 embedded URL should be extracted")
    assert_nil(hosts["l6.com"], "level-6 URL is past the nesting cap and must not be extracted")

    task:destroy()
  end)

  test('A matching query target does not erase the displayed domain mismatch', function()
    local res, task = rspamd_task.load_from_string(
        'Content-Type: text/html\r\n\r\n' ..
        '<a href="https://example.com/?url=https://example.org/">https://example.org/</a>',
        rspamd_config)
    assert_true(res)
    task:process_message()

    local found
    for _, u in ipairs(task:get_urls() or {}) do
      if u:get_host() == 'example.com' then
        found = true
        assert_true(u:is_phished())
        assert_equal('example.org', u:get_phished():get_host())
      end
    end
    assert_true(found)
    task:destroy()
  end)

  local padding_cases = {
    { 'no padding', '', 'https://example.org/', true },
    { 'zero-width padding', string.rep('\226\128\139', 1400), 'https://example.org/', true },
    { 'transparent padding', '<span style="color:transparent">' .. string.rep('x', 4200) .. '</span>',
      'https://example.org/', true },
    { 'nested padding', string.rep('<span>\226\128\139</span>', 1400), 'https://example.org/', true },
    { 'image alt after padding', string.rep('\226\128\139', 1400),
      '<img alt="https://example.org/">', true },
    { 'matching domain after padding', string.rep('\226\128\139', 1400), 'https://example.com/', false },
    { 'ordinary label before URL', 'Read this: ', 'https://example.org/', false },
  }

  for _, case in ipairs(padding_cases) do
    test('Displayed URL with ' .. case[1], function()
      local res, task = rspamd_task.load_from_string(
          'From: test@example.com\r\nContent-Type: text/html; charset=utf-8\r\n\r\n' ..
          '<a href="https://example.com/">' .. case[2] .. case[3] .. '</a>', rspamd_config)
      assert_true(res)
      task:process_message()
      local found, phished, visible
      for _, u in ipairs(task:get_urls() or {}) do
        if u:get_host() == 'example.com' then
          found = true
          phished = u:is_phished()
          visible = u:get_visible()
        end
      end
      task:destroy()
      assert_true(found)
      assert_equal(case[4], phished)
      if case[4] then
        assert_not_nil(visible:match('^https://example%.org/%s*$'))
      end
    end)
  end

  test('Unclosed links with long leading padding keep the displayed domain of the last one', function()
    -- A link start tag ends the open link, so the links are siblings
    local body = {}
    for i = 1, 50 do
      body[#body + 1] = '<a href="https://example.com/' .. i .. '">' ..
          string.rep('\226\128\139', 1400)
    end
    body[#body + 1] = 'https://example.org/'
    local res, task = rspamd_task.load_from_string(
        'Content-Type: text/html; charset=utf-8\r\n\r\n' .. table.concat(body), rspamd_config)
    assert_true(res)
    task:process_message()
    local nlinks, nphished = 0, 0
    for _, u in ipairs(task:get_urls() or {}) do
      if u:get_host() == 'example.com' then
        nlinks = nlinks + 1
        if u:is_phished() then
          nphished = nphished + 1
          assert_equal('https://example.com/50', tostring(u))
          assert_equal('https://example.org/', u:get_visible())
        end
      end
    end
    assert_equal(50, nlinks)
    assert_equal(1, nphished)
    task:destroy()
  end)

  test('Visible text truncation keeps whole UTF-8 characters', function()
    for _, ch in ipairs({ '\194\163', '\226\130\172', '\240\159\152\128' }) do
      local res, task = rspamd_task.load_from_string(
          'Content-Type: text/html; charset=utf-8\r\n\r\n<a href="https://example.com/">' ..
          string.rep('x', 4095) .. ch .. 'tail</a>', rspamd_config)
      assert_true(res)
      task:process_message()
      local visible
      for _, u in ipairs(task:get_urls() or {}) do
        if u:get_host() == 'example.com' then visible = u:get_visible() end
      end
      task:destroy()
      assert_equal(string.rep('x', 4095), visible)
    end
  end)

  test("Visible part of nested unclosed links is bounded", function()
    local links = {}
    for i = 1, 50 do
      links[#links + 1] = string.format('<a href="http://example.com/%d">link%d %s', i, i, string.rep('x', 10000))
    end
    local msg = [[
From: test@example.com
To: nobody@example.com
Subject: test
Content-Type: text/html

<html><body>
]] .. table.concat(links) .. [[
</body></html>
]]
    local res, task = rspamd_task.load_from_string(msg, rspamd_config)
    assert_true(res, "failed to load message")

    task:process_message()

    local nlinks = 0
    for _, u in ipairs(task:get_urls() or {}) do
      local visible = u:get_visible()
      if visible then
        nlinks = nlinks + 1
        assert_true(#visible <= 4096,
            string.format("visible part of %s is %d bytes", tostring(u), #visible))
        local n = tostring(u):match('/(%d+)$')
        assert_equal(visible:sub(1, 4 + #n), 'link' .. n)
      end
    end
    assert_equal(nlinks, 50)

    task:destroy()
  end)

  test("Links with the same internationalised host are all compared", function()
    -- A usual name and one that is not valid
    for _, case in ipairs({
      { 'xn--bcher-kva.com', 'http://b\195\188cher.com/', false },
      { 'xn--bcher-kva.com', 'http://xn--bcher-kva.com/', false },
      { 'xn--bcher-kva.com', 'http://example.org/', true },
      { 'xn--a-ecp.com', 'http://example.org/', true },
      { 'example.org', 'http://b\195\188cher.com/', true },
    }) do
      local host, displayed, is_phished = case[1], case[2], case[3]
      local links = {}
      for i = 1, 5 do
        links[i] = '<a href="http://' .. host .. '/' .. i .. '">' .. displayed .. '</a> '
      end
      -- Two parts, as the names are kept for the whole message
      local part = '--x\r\nContent-Type: text/html; charset=utf-8\r\n\r\n' .. table.concat(links) .. '\r\n'
      local res, task = rspamd_task.load_from_string(
          'MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=x\r\n\r\n' ..
          part .. part:gsub('/(%d)">', '/1%1">') .. '--x--\r\n', rspamd_config)
      assert_true(res)
      task:process_message()

      local nlinks = 0
      for _, u in ipairs(task:get_urls(true) or {}) do
        if u:get_text():find('/%d+$') then
          nlinks = nlinks + 1
          assert_equal(is_phished, u:is_phished(), tostring(u) .. ' shown as ' .. displayed)
        end
      end
      task:destroy()
      assert_equal(10, nlinks, host)
    end
  end)

  test("Displayed url of very many links with the same long text", function()
    -- All of these links show the same text
    local function scan(displayed)
      local links = {}
      for i = 1, 400 do
        links[#links + 1] = '<a href="http://example.com/' .. i .. '">'
      end
      local res, task = rspamd_task.load_from_string(
          'Content-Type: text/html; charset=utf-8\r\n\r\n<svg>' .. table.concat(links) ..
          displayed .. '</svg>', rspamd_config)
      assert_true(res)
      task:process_message()

      local nlinks, nphished, others = 0, 0, {}
      for _, u in ipairs(task:get_urls(true) or {}) do
        if u:get_host() == 'example.com' then
          nlinks = nlinks + 1
          if u:is_phished() then nphished = nphished + 1 end
          assert_equal(displayed, u:get_visible())
        else
          others[#others + 1] = #u:get_text()
        end
      end
      task:destroy()
      assert_equal(400, nlinks)

      return nphished, others
    end

    -- The displayed host is told for all of them, and no part of the url is an url of its own
    local nphished, others = scan('http://example.org/' .. string.rep('x', 3000))
    assert_equal(400, nphished)
    assert_rspamd_table_eq({ actual = others, expect = { 3019 } })

    -- A short text is checked for all of them
    nphished, others = scan('http://example.org/' .. string.rep('x', 200))
    assert_equal(400, nphished)
    assert_rspamd_table_eq({ actual = others, expect = { 219 } })

    -- A prefix without the end of the host says nothing about the host
    nphished = scan('http://' .. string.rep('x', 300) .. '@example.org/' .. string.rep('x', 3000))
    assert_true(nphished > 0 and nphished < 400, tostring(nphished))
  end)

  test('Long invisible runs in href hosts do not stall the parser', function()
    for _, lead in ipairs({ "a", "ab", "abc", "abcd" }) do
      for _, ch in ipairs({ '\226\129\160', '\243\160\129\129' }) do
        local res, task = rspamd_task.load_from_string(
            'Content-Type: text/html; charset=utf-8\r\n\r\n' ..
            '<a href="http://' .. lead .. string.rep(ch, 340) .. 'b.com/p">x</a>' ..
            '<a href="http://e' .. string.rep(ch, 80) .. 'vil.com/">y</a>', rspamd_config)
        assert_true(res)
        task:process_message()
        local hosts = {}
        for _, u in ipairs(task:get_urls() or {}) do
          hosts[u:get_host()] = u:get_flags().zw_spaces or false
        end
        task:destroy()
        assert_true(hosts['evil.com'], 'padded host must be found and flagged')
      end
    end
  end)

  test('Displayed and text urls ending with a zero width character and a dot are merged', function()
    for _, zw in ipairs({ '&#8203;', '&zwnj;', '&#8288;' }) do
      local res, task = rspamd_task.load_from_string(
          'Content-Type: text/html; charset=utf-8\r\n\r\n' ..
          '<p>Go to <a href="http://other.org/">http://example.com' .. zw .. '.</a> Next</p>', rspamd_config)
      assert_true(res)
      task:process_message()
      local nexample = 0
      for _, u in ipairs(task:get_urls(true) or {}) do
        if u:get_host() == 'example.com' then nexample = nexample + 1 end
      end
      task:destroy()
      assert_equal(1, nexample, zw)
    end
  end)

  test('Visible part is terminated after zero width characters are stripped', function()
    -- U+FEFF and U+200B inside the displayed text shrink it on normalisation
    for _, zw in ipairs({ '\239\187\191', '\226\128\139' }) do
      local res, task = rspamd_task.load_from_string(
          'Content-Type: text/html; charset=utf-8\r\n\r\n' ..
          '<a href="http://evil.example.net/r">https://pay' .. zw .. 'pal.com</a>', rspamd_config)
      assert_true(res)
      task:process_message()
      local visible
      for _, u in ipairs(task:get_urls() or {}) do
        if u:get_host() == 'evil.example.net' then visible = u:get_visible() end
      end
      task:destroy()
      assert_equal('https://paypal.com', visible)
    end
  end)

end)
