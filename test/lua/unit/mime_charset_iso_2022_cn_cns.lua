--[[
ICU before 78.1 crashes on input in ISO-2022-CN-CNS (ICU-23165): its converter
takes the designator of ISO-IR-165, ESC $ ) E, without the table loaded, and
the next double-byte character is read through a null pointer. No other charset
is affected, so this one is not converted with such ICU, as if it were unknown.

Whatever ICU is in use, none of these messages may crash the process.
]]

context("MIME charset ISO-2022-CN-CNS", function()
  local rspamd_task = require "rspamd_task"
  local rspamd_util = require "rspamd_util"

  -- ESC $ ) E, SO, two double-byte characters, SI, ASCII
  local crafted = '\027$)E\014ABCD\015Z!x'
  local crafted_b64 = 'GyQpRQ5BQkNED1oheA=='

  local function scan(lines)
    local res, task = rspamd_task.load_from_string(table.concat(lines, '\r\n'), rspamd_config)
    -- The assertions of telescope are only in the environment of a test
    assert(res, "failed to load message")
    task:process_message()

    return task
  end

  for _, charset in ipairs({ 'ISO-2022-CN-CNS', 'x-ISO-2022-CN-CNS', 'iso-2022-cn-cns' }) do
    test("a text part in " .. charset, function()
      local task = scan({
        'From: a@example.com',
        'To: b@example.com',
        'Subject: test',
        'MIME-Version: 1.0',
        'Content-Type: text/plain; charset=' .. charset,
        '',
        crafted,
        '',
      })
      assert_equal(1, #task:get_text_parts())
      task:destroy()
    end)

    test("an encoded word in " .. charset, function()
      local task = scan({
        'From: a@example.com',
        'To: b@example.com',
        'Subject: =?' .. charset .. '?B?' .. crafted_b64 .. '?=',
        'MIME-Version: 1.0',
        'Content-Type: text/plain',
        '',
        'test',
        '',
      })
      assert_not_nil(task:get_header('Subject'))
      task:destroy()
    end)

    test("an RFC 2231 parameter in " .. charset, function()
      local task = scan({
        'From: a@example.com',
        'To: b@example.com',
        'Subject: test',
        'MIME-Version: 1.0',
        'Content-Type: multipart/mixed; boundary=B',
        '',
        '--B',
        'Content-Type: application/octet-stream',
        "Content-Disposition: attachment; filename*=" .. charset .. "''%1B%24%29E%0EABCD%0FZ!x",
        '',
        'MZ',
        '--B--',
        '',
      })
      -- The multipart and the attachment
      assert_equal(2, #task:get_parts())
      task:destroy()
    end)
  end

  test("a text part of an attached message", function()
    local task = scan({
      'From: a@example.com',
      'To: b@example.com',
      'Subject: test',
      'MIME-Version: 1.0',
      'Content-Type: multipart/mixed; boundary=B',
      '',
      '--B',
      'Content-Type: message/rfc822',
      '',
      'From: c@example.com',
      'Subject: inner',
      'MIME-Version: 1.0',
      'Content-Type: text/plain; charset=ISO-2022-CN-CNS',
      '',
      crafted,
      '--B--',
      '',
    })
    assert_true(#task:get_text_parts() >= 1)
    task:destroy()
  end)

  test("a text part of an attached message in base64", function()
    local inner = table.concat({
      'From: c@example.com',
      'Subject: inner',
      'MIME-Version: 1.0',
      'Content-Type: text/plain; charset=ISO-2022-CN-CNS',
      '',
      crafted,
      '',
    }, '\r\n')
    local task = scan({
      'From: a@example.com',
      'To: b@example.com',
      'Subject: test',
      'MIME-Version: 1.0',
      'Content-Type: multipart/mixed; boundary=B',
      '',
      '--B',
      'Content-Type: message/rfc822',
      'Content-Transfer-Encoding: base64',
      '',
      tostring(rspamd_util.encode_base64(inner)),
      '--B--',
      '',
    })
    assert_true(#task:get_parts() >= 1)
    task:destroy()
  end)

  test("rspamd_util.to_utf8 with the charset and its option spellings", function()
    for _, name in ipairs({
      'ISO-2022-CN-CNS',
      'x-ISO-2022-CN-CNS',
      'ISO_2022,locale=zh,version=2',
      'ISO_2022,locale=zh_TW,version=2',
      'ISO_2022,version=2,locale=zh',
    }) do
      -- The result depends on ICU: nil before 78.1, text after it
      local res = rspamd_util.to_utf8(crafted, name)
      assert_true(res == nil or #res > 0, name)
    end
  end)

  test("the other ISO-2022-CN charsets are still converted", function()
    -- GB 2312 by ESC $ ) A: U+4E2D U+6587
    local gb = '\027$)A\014VPND\015'

    for _, name in ipairs({ 'ISO-2022-CN', 'ISO-2022-CN-EXT' }) do
      assert_equal('\228\184\173\230\150\135', tostring(rspamd_util.to_utf8(gb, name)), name)
    end

    local task = scan({
      'From: a@example.com',
      'To: b@example.com',
      'Subject: test',
      'MIME-Version: 1.0',
      'Content-Type: text/plain; charset=ISO-2022-CN-EXT',
      '',
      gb,
      '',
    })
    local content = tostring(task:get_text_parts()[1]:get_content())
    assert_not_nil(content:find('\228\184\173\230\150\135', 1, true), content)
    task:destroy()
  end)
end)
