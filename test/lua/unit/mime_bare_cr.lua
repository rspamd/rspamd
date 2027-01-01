--[[
A CR that is not followed by LF in headers.

Some readers take \r\r\n as one line break, others as an empty line, and a CR
alone or \r\r\r\n is read in even more ways. Whichever reading the parser has,
a sender can hide a part of a message from it, so the message must be flagged,
at any level of the MIME structure.
]]

context("Bare CR in MIME headers", function()
  local rspamd_task = require "rspamd_task"

  local function has_flag(msg, flag)
    local res, task = rspamd_task.load_from_string(msg, rspamd_config)
    assert(res, "failed to load message")
    task:process_message()
    local ret = task:has_flag(flag or 'broken_mime')
    task:destroy()

    return ret
  end

  -- @1..@6 are the line breaks that a test can replace
  local message = table.concat({
    'From: sender@example.com',
    'Subject: test@1X-Pad: y',
    'MIME-Version: 1.0',
    'Content-Type: multipart/mixed; boundary=XXX',
    '@2--XXX@3Content-Type: application/octet-stream; name=f.bin@4Content-Transfer-Encoding: base64',
    '',
    'SGVsbG8gd29ybGQ=',
    '--XXX',
    'Content-Type: message/rfc822',
    '',
    'Subject: embedded@5X-Pad: y',
    '',
    'text@6text',
    '--XXX--',
    '',
  }, '\n')

  local function build(eol, place, bad_eol)
    return (message:gsub('\n', eol):gsub('@(%d)', function(n)
      return tonumber(n) == place and bad_eol or eol
    end))
  end

  local function show(eol)
    return (eol:gsub('\r', 'CR'):gsub('\n', 'LF'))
  end

  local places = {
    'headers of the message',
    'the empty line after the headers',
    'a delimiter line',
    'headers of a part',
    'headers of an embedded message',
  }

  for _, eol in ipairs({ '\r\n', '\n' }) do
    for _, bad_eol in ipairs({ '\r\r\n', '\r\r\r\n', '\r\r', '\r' }) do
      for place, name in ipairs(places) do
        test(string.format('%s in %s, others are %s', show(bad_eol), name, show(eol)), function()
          local msg = build(eol, place, bad_eol)
          assert_true(has_flag(msg))
          assert_false(has_flag(msg, 'broken_headers'))
        end)
      end
    end

    test(string.format('CRs in the text only, others are %s', show(eol)), function()
      assert_false(has_flag(build(eol, 6, '\r\r\n')))
      assert_false(has_flag(build(eol, 6, '\r')))
    end)
  end

  for _, eol in ipairs({ '\r\n', '\n', '\r' }) do
    test(string.format('all line breaks are %s', show(eol)), function()
      assert_false(has_flag(build(eol)))
    end)
  end

  test('no end of headers', function()
    local part = 'Content-Type: multipart/mixed; boundary=X\r\n\r\n--X\r\n' ..
        'Content-Type: application/octet-stream; name=f.bin%sSGVsbG8gd29ybGQ=\r\n--X--\r\n'

    assert_true(has_flag(part:format('\r\r\n')))
    assert_false(has_flag(part:format('\r\n')))
    assert_false(has_flag('Subject: test\r\nFrom: sender@example.com\r\n \r\n'))
  end)

  test('part without headers', function()
    local part = 'Content-Type: multipart/mixed; boundary=X\r\n\r\n--X\r\n%stext\r\n--X--\r\n'

    assert_true(has_flag(part:format('\r\r\n')))
    assert_false(has_flag(part:format('\r\n')))
    -- The second line is the text already
    assert_false(has_flag(part:format('\r\n\r\r\n')))
  end)

  test('text after a line that only looks like a delimiter', function()
    local headers = 'Content-Type: multipart/mixed; boundary=X\r\n\r\n--X\r\n' ..
        'Content-Type: text/plain\r\n\r\ntext\r\n'

    assert_false(has_flag(headers .. '--X--\r\n--footer\r\nthis is a footer\r\r\nof a list\r\n'))
    assert_false(has_flag(headers .. '--- a/file.c\r\n+++ b/file.c\r\r\nmore\r\n'))
  end)

  test('any number of CRs before LF does not hide the next headers', function()
    for _, eol in ipairs({ '\r\n', '\r\r\n', '\r\r\r\n', '\r\r\r\r\n' }) do
      local _, task = rspamd_task.load_from_string('Content-Type: application/octet-stream; name=f.bin\r\n' ..
          'X-Pad: y' .. eol .. 'Content-Transfer-Encoding: base64\r\n\r\nSGVsbG8gd29ybGQ=\r\n', rspamd_config)
      task:process_message()
      local content = tostring(task:get_parts()[1]:get_content())
      task:destroy()
      assert_equal('Hello world', content, show(eol))
    end
  end)

  test('flag in the Lua API', function()
    local _, task = rspamd_task.load_from_string(build('\r\n', 1, '\r\r\n'), rspamd_config)
    task:process_message()
    local flags = table.concat(task:get_flags(), ',')
    task:set_flag('broken_mime', false)
    local cleared = not task:has_flag('broken_mime')
    task:destroy()

    assert_equal('broken_mime', flags:match('broken_%a+'))
    assert_true(cleared)
  end)
end)
