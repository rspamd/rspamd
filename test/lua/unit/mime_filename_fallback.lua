--[[
A Content-Disposition filename that readers take no value from (pieces
without a first one) gives way to the name of Content-Type, as in Thunderbird;
an empty parameter does not hide the ones after it, nor does one that cannot
be read. An unquoted value is read as readers (and the Content-Type parser)
read it: up to a space, a semicolon or a comment.
]]

context("MIME filename fallback", function()
  local rspamd_task = require "rspamd_task"

  local function filename_of(ct, cd)
    local msg = table.concat({
      'From: a@example.com',
      'To: b@example.com',
      'Subject: test',
      'MIME-Version: 1.0',
      'Content-Type: multipart/mixed; boundary=B',
      '',
      '--B',
      'Content-Type: ' .. ct,
      'Content-Disposition: ' .. cd,
      '',
      'MZ',
      '--B--',
      '',
    }, '\r\n')
    local res, task = rspamd_task.load_from_string(msg, rspamd_config)
    assert(res, "failed to load message")
    task:process_message()
    local name
    for _, p in ipairs(task:get_parts()) do
      if p:get_type() == 'application' then
        name = p:get_filename()
      end
    end
    task:destroy()
    return name
  end

  test("pieces without a first one give way to the name of Content-Type", function()
    assert_equal('invoice.exe', filename_of('application/octet-stream; name="invoice.exe"',
        'attachment; filename*1=x.pdf'))
    -- With no name there, what the pieces hold
    assert_equal('x.pdf', filename_of('application/octet-stream', 'attachment; filename*1=x.pdf'))
  end)

  test("an empty parameter does not hide the filename after it", function()
    assert_equal('invoice.exe', filename_of('application/octet-stream', 'attachment; foo=; filename="invoice.exe"'))
  end)

  test("an unquoted filename is read up to a space or a semicolon", function()
    -- Readers do not stop at characters a token cannot have
    local cases = {
      { 'attachment; filename=invoice[1].exe', 'invoice[1].exe' },
      { 'attachment; filename=a@b.exe', 'a@b.exe' },
      { 'attachment; filename=a:b.exe', 'a:b.exe' },
      { 'attachment; filename=a/b.exe', 'a/b.exe' },
      { 'attachment; filename=a?b.exe', 'a?b.exe' },
      { 'attachment; filename=a=b.exe', 'a=b.exe' },
      { 'attachment; filename=a<b>.exe', 'a<b>.exe' },
      { 'attachment; filename=a\195\169.exe', 'a\195\169.exe' },
      { 'attachment; filename==?utf-8?B?aW52b2ljZS5leGU=?=', 'invoice.exe' },
      { 'attachment; filename=invoice[1].exe; size=5', 'invoice[1].exe' },
      { 'attachment; filename=invoice.exe (comment); size=5', 'invoice.exe' },
      { 'attachment; filename=invoice.exe ; size=5', 'invoice.exe' },
    }
    for _, c in ipairs(cases) do
      assert_equal(c[2], filename_of('application/octet-stream', c[1]), c[1])
    end
  end)

  test("a parameter that cannot be read does not hide the filename after it", function()
    local cases = {
      'attachment; foo; filename="invoice.exe"',
      'attachment; foo="a"b; filename="invoice.exe"',
      'attachment; =x; filename="invoice.exe"',
      'attachment;; filename="invoice.exe"',
      'attach ment; filename="invoice.exe"',
      'attachment' .. string.rep('; =x', 5000) .. '; filename="invoice.exe"',
    }
    for _, c in ipairs(cases) do
      assert_equal('invoice.exe', filename_of('application/octet-stream', c), c:sub(1, 60))
    end
  end)
end)
