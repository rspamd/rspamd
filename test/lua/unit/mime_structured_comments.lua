--[[
Comments and separators in the structured MIME headers must not change what is
read from them: a reader that follows RFC 5322/2045 skips comments (which can
be nested and can hold quoted pairs) between any tokens, so a parser that does
not would see another boundary, encoding or file name than that reader.
]]

context("Comments in structured MIME headers", function()
  local rspamd_task = require "rspamd_task"
  local rspamd_util = require "rspamd_util"
  local fun = require "fun"

  local function load(msg)
    local res, task = rspamd_task.load_from_string(msg, rspamd_config)
    assert(res, "cannot load the message")
    task:process_message()
    return task
  end

  -- Content-Type: {input, type, subtype, {attr = value}}
  local ct_cases = {
    -- Whitespace before `;' must not eat the next parameter
    { 'multipart/mixed; x=a ; boundary=real', 'multipart', 'mixed', { boundary = 'real' } },
    { 'multipart/mixed; x="a" ; boundary=real', 'multipart', 'mixed', { boundary = 'real' } },
    { 'multipart/mixed; x="a"\t; boundary=real', 'multipart', 'mixed', { boundary = 'real' } },
    { 'multipart/mixed; x="a" (c); boundary=real', 'multipart', 'mixed', { boundary = 'real' } },
    { 'multipart/mixed; a=b; boundary =real', 'multipart', 'mixed', { boundary = 'real' } },
    { 'text/plain; charset="utf-8" ; format=flowed', 'text', 'plain',
      { charset = 'utf-8' } },
    -- A parameter without a value ends at `;'
    { 'multipart/mixed; foo;boundary=real', 'multipart', 'mixed', { boundary = 'real' } },
    { 'multipart/mixed; foo ;boundary=real', 'multipart', 'mixed', { boundary = 'real' } },
    -- Comments: nested, with quoted pairs, between any tokens
    { 'multipart/mixed; ((a) boundary=evil) boundary=real', 'multipart', 'mixed', { boundary = 'real' } },
    { 'multipart/mixed; (a \\) boundary=evil) boundary=real', 'multipart', 'mixed', { boundary = 'real' } },
    { 'multipart/mixed; (a \\( ) boundary=real', 'multipart', 'mixed', { boundary = 'real' } },
    { 'multipart/mixed; (a \\\\) boundary=real', 'multipart', 'mixed', { boundary = 'real' } },
    { 'multipart/mixed; boundary=(c)real', 'multipart', 'mixed', { boundary = 'real' } },
    { 'multipart/mixed; boundary=((c)) real', 'multipart', 'mixed', { boundary = 'real' } },
    { 'multipart/mixed; boundary(c)=real', 'multipart', 'mixed', { boundary = 'real' } },
    { 'multipart/mixed; boundary (c) = (c) "real"', 'multipart', 'mixed', { boundary = 'real' } },
    { 'multipart/mixed (c) ; boundary=real', 'multipart', 'mixed', { boundary = 'real' } },
    { 'multipart(c)/mixed; boundary=real', 'multipart', 'mixed', { boundary = 'real' } },
    { 'multipart (c)/mixed; boundary=real', 'multipart', 'mixed', { boundary = 'real' } },
    { 'multipart(a)(b)/mixed; boundary=real', 'multipart', 'mixed', { boundary = 'real' } },
    { 'multipart (a) ((b)) (c) / (d) mixed; boundary=real', 'multipart', 'mixed', { boundary = 'real' } },
    { 'text (c)/html', 'text', 'html', {} },
    { 'text(a)(b)/html', 'text', 'html', {} },
    { 'text\t(a) /html; charset=utf-8', 'text', 'html', { charset = 'utf-8' } },
    { 'text /html', 'text', 'html', {} },
    -- Still a type without a subtype
    { 'text (c); charset=utf-8', 'text', nil, { charset = 'utf-8' } },
    { 'text (a)(b) charset=utf-8', 'text', nil, { charset = 'utf-8' } },
    { 'multipart/(c)mixed; boundary=real', 'multipart', 'mixed', { boundary = 'real' } },
    { 'multipart/mixed(c); boundary=real', 'multipart', 'mixed', { boundary = 'real' } },
    { '((c)) multipart/mixed; boundary=real', 'multipart', 'mixed', { boundary = 'real' } },
    { 'text/html(c)', 'text', 'html', {} },
    { 'text/html; charset=(c)utf-8', 'text', 'html', { charset = 'utf-8' } },
    -- A parenthesis in a quoted value is not a comment
    { 'multipart/mixed; boundary="re(a)l"', 'multipart', 'mixed', { boundary = 're(a)l' } },
    { 'multipart/mixed; x="(" ; boundary=real; y=")"', 'multipart', 'mixed', { boundary = 'real' } },
    { 'multipart/mixed; x="; boundary=evil"; boundary=real', 'multipart', 'mixed', { boundary = 'real' } },
    -- The first value given still wins
    { 'multipart/mixed; boundary=real ; boundary=evil', 'multipart', 'mixed', { boundary = 'real' } },
  }

  fun.each(function(case)
    test("Content-Type: " .. case[1], function()
      local pool = require("rspamd_mempool").create()
      local res = rspamd_util.parse_content_type(case[1], pool)
      assert_not_nil(res, 'should parse ' .. case[1])
      assert_equal(case[2], res.type)
      assert_equal(case[3], res.subtype)
      for k, v in pairs(case[4]) do
        assert_equal(v, res[k], string.format('attribute %s of %s', k, case[1]))
      end
      -- No stray parameter is made of the separators
      assert_nil(res[';'], 'stray `;` parameter in ' .. case[1])
      pool:destroy()
    end)
  end, ct_cases)

  -- The parts seen through a multipart whose boundary is next to a comment
  test("Multipart boundary after an escaped parenthesis in a comment", function()
    local task = load(table.concat({
      'From: <a@example.com>',
      'MIME-Version: 1.0',
      'Content-Type: multipart/mixed; (a \\) boundary=evil) boundary=real',
      '',
      '--real',
      'Content-Type: text/plain',
      '',
      'real part',
      '--real--',
      '',
    }, '\r\n'))
    local parts = task:get_parts()
    assert_equal('real', parts[1]:get_boundary())
    assert_equal(2, #parts)
    task:destroy()
  end)

  -- Content-Transfer-Encoding: {value, expected cte}
  local cte_cases = {
    { 'base64', 'base64' },
    { 'base64 (c)', 'base64' },
    { '(c) base64', 'base64' },
    { '((nested) c) base64', 'base64' },
    { 'base64 ((nested) c)', 'base64' },
    { '(a \\) b) base64', 'base64' },
    { '(7bit) base64', 'base64' },
    { '(' .. string.rep('x', 300) .. ') base64', 'base64' },
    -- Any number of leading comments and spaces takes no room
    { string.rep('(c)', 100) .. 'base64', 'base64' },
    { string.rep('(c) ', 100) .. 'base64', 'base64' },
    { string.rep('( ) \t', 100) .. 'base64 ' .. string.rep('(c) ', 100), 'base64' },
    { 'base64' .. string.rep(' (c)', 100), 'base64' },
    -- Separators between tokens are one space, the tokens stay apart
    { 'ba' .. string.rep('(c) ', 100) .. 'se64', 'unknown' },
    { 'quoted-printable(c)(c)  (c)', 'quoted-printable' },
    { 'base64 (unterminated', 'base64' },
    { '(base64) 7bit', '7bit' },
    -- A comment separates tokens, it does not join them
    { 'ba(c)se64', 'unknown' },
    { 'quoted-printable (c)', 'quoted-printable' },
  }
  local b64_payload = 'UEFZTE9BRCBQQVlMT0FEIFBBWUxPQUQgUEFZTE9BRA=='

  fun.each(function(case)
    test("Content-Transfer-Encoding: " .. case[1]:sub(1, 40), function()
      local task = load(table.concat({
        'From: <a@example.com>',
        'MIME-Version: 1.0',
        'Content-Type: text/plain',
        'Content-Transfer-Encoding: ' .. case[1],
        '',
        b64_payload,
        '',
      }, '\r\n'))
      local part = task:get_parts()[1]
      assert_equal(case[2], part:get_cte())
      if case[2] == 'base64' then
        assert_not_nil(tostring(part:get_content()):find('PAYLOAD PAYLOAD', 1, true),
            'the body must be decoded')
      end
      task:destroy()
    end)
  end, cte_cases)

  -- Content-Disposition: {value, expected file name}
  local cd_cases = {
    { 'attachment; filename="a.exe"', 'a.exe' },
    { 'attachment (c); filename="a.exe"', 'a.exe' },
    { 'attachment ((nested) c); filename="a.exe"', 'a.exe' },
    { '(c) attachment; filename=a.exe', 'a.exe' },
    { 'attachment; ((c)) filename="a.exe"', 'a.exe' },
    { 'attachment; (a \\) filename="a.txt") filename="a.exe"', 'a.exe' },
    { 'attachment; filename=(c)a.exe', 'a.exe' },
    { 'attachment; filename (c) = (c) "a.exe"', 'a.exe' },
    { 'attachment; x=a ; filename="a.exe"', 'a.exe' },
    { 'attachment; filename="a (not a comment).exe"', 'a (not a comment).exe' },
  }

  fun.each(function(case)
    test("Content-Disposition: " .. case[1], function()
      local task = load(table.concat({
        'From: <a@example.com>',
        'MIME-Version: 1.0',
        'Content-Type: application/octet-stream',
        'Content-Disposition: ' .. case[1],
        '',
        'body',
        '',
      }, '\r\n'))
      assert_equal(case[2], task:get_parts()[1]:get_filename())
      task:destroy()
    end)
  end, cd_cases)
end)
