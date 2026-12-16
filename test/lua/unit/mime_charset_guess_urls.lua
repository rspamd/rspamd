--[[
A charset that is guessed from the data of a part (it declares none, or one
that its data does not fit) is chosen by the sender of the data. Where the
guessed charset is a multi-byte one, text around a link hides the link from
that read, while clients that do not guess read the bytes in a single-byte
charset and show it. The links of such a read are added and flagged.
]]

context("Links hidden by a guessed charset", function()
  local rspamd_task = require "rspamd_task"

  local function load(ct, body)
    local res, task = rspamd_task.load_from_string(table.concat({
      'From: a@example.com',
      'To: b@example.com',
      'Subject: t',
      'MIME-Version: 1.0',
      'Content-Type: ' .. ct,
      'Content-Transfer-Encoding: 8bit',
      '',
      body,
      '',
    }, '\n'), rspamd_config)
    assert(res, "cannot load the message")
    task:process_message()
    return task
  end

  local function find_url(task, host)
    for _, u in ipairs(task:get_urls(true) or {}) do
      if u:get_host() == host then
        return u
      end
    end
  end

  local function hidden_hosts(task)
    local res = {}
    for _, u in ipairs(task:get_urls_filtered({ 'charset_hidden' }) or {}) do
      res[#res + 1] = u:get_host()
    end
    return res
  end

  local function utf16le(s)
    return (s:gsub('.', function(c)
      return c .. '\0'
    end))
  end

  -- "お世話になっております。" in Shift_JIS
  local jp = '\130\168\144\162\152\98\130\201\130\200\130\193\130\196\130\168\130\232\130\220\130\183\129\66'
  local jp_pad = string.rep(jp, 50) .. '\n'
  -- 1200 bytes of French text in UTF-16LE
  local fr_pad = utf16le(string.rep('Bonjour, voici le compte rendu de la r\233union de ce matin. ', 11)):sub(1, 1200)

  test("a lead byte of the guessed charset does not hide a link", function()
    -- 0x82 takes the `h` in Shift_JIS, and is a comma in windows-1252
    local task = load('text/plain', jp_pad .. '\130https://evil.example.com/pay\n' .. jp_pad)
    local u = find_url(task, 'evil.example.com')
    assert_not_nil(u, 'no hidden url')
    assert_true(u:get_flags().charset_hidden)
    assert_true(u:get_flags().text)
    assert_equal('pay', u:get_path())
    task:destroy()
  end)

  test("text of another charset around a link does not hide it", function()
    -- Each of the samples that the charset is guessed from is UTF-16 text
    local ascii = string.rep('Please click http://evil.example.com/pay now. ', 87):sub(1, 4000) .. '\255'
    local task = load('text/plain', fr_pad .. ascii .. fr_pad .. ascii .. fr_pad)
    local u = find_url(task, 'evil.example.com')
    assert_not_nil(u, 'no hidden url')
    assert_true(u:get_flags().charset_hidden)
    -- Many times in the text, one url
    assert_equal(1, #hidden_hosts(task))
    task:destroy()
  end)

  test("the links of HTML are read as HTML", function()
    local html = string.rep('<p>Please <a href="http://evil.example.com/pay">click</a> now.</p>\n', 60) .. '\255'
    local task = load('text/html', fr_pad .. html .. fr_pad .. html .. fr_pad)
    local u = find_url(task, 'evil.example.com')
    assert_not_nil(u, 'no hidden url')
    assert_true(u:get_flags().charset_hidden)
    -- A link of the HTML, not text that looks like one
    assert_nil(u:get_flags().text)
    task:destroy()
  end)

  test("a declared charset that does not fit the data is a guess as well", function()
    local task = load('text/plain; charset=utf-8', jp_pad .. '\130https://evil.example.com/pay\n' .. jp_pad)
    local u = find_url(task, 'evil.example.com')
    assert_not_nil(u, 'no hidden url')
    assert_true(u:get_flags().charset_hidden)
    task:destroy()
  end)

  test("a charset that clients are told is read as they read it", function()
    -- Clients decode Shift_JIS as declared: they show no link either
    local task = load('text/plain; charset=Shift_JIS', jp_pad .. '\130https://evil.example.com/pay\n' .. jp_pad)
    assert_nil(find_url(task, 'evil.example.com'))
    assert_equal(0, #hidden_hosts(task))
    task:destroy()
  end)

  test("a link that both reads show is not hidden", function()
    -- Single-byte text: a byte before the link takes nothing from it
    local task = load('text/plain', string.rep('Caf\233 cr\232me br\251l\233e, voil\224. ', 60) ..
        '\n\130https://shown.example.com/pay\n')
    local u = find_url(task, 'shown.example.com')
    assert_not_nil(u)
    assert_nil(u:get_flags().charset_hidden)
    assert_equal(0, #hidden_hosts(task))
    task:destroy()

    -- Multi-byte text with a link between spaces: the same link in both reads
    task = load('text/plain', jp_pad .. jp .. ' https://shown.example.com/pay ' .. jp .. '\n' .. jp_pad)
    u = find_url(task, 'shown.example.com')
    assert_not_nil(u)
    assert_nil(u:get_flags().charset_hidden)
    assert_equal(1, u:get_count())
    assert_equal(0, #hidden_hosts(task))
    task:destroy()
  end)

  test("a link with text next to it keeps its host in both reads", function()
    -- No space around the link: its tail differs, its host does not
    local task = load('text/plain', jp_pad .. jp .. 'http://shown.example.com/path' .. jp .. '\n' .. jp_pad)
    local seen = false
    for _, u in ipairs(task:get_urls(true) or {}) do
      if not u:get_flags().charset_hidden then
        assert_equal('shown.example.com', u:get_host())
        seen = true
      end
    end
    assert_true(seen)
    for _, h in ipairs(hidden_hosts(task)) do
      assert_equal('shown.example.com', h)
    end
    task:destroy()
  end)

  test("the flag has a name", function()
    local rspamd_url = require "rspamd_url"
    assert_not_nil(rspamd_url.flags.charset_hidden)
    assert_not_nil(rspamd_url.flags.special)
  end)
end)
