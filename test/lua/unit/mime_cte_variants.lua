--[[
Content-Transfer-Encoding values that mail readers still decode: with
parameters after the mechanism, the `uue' name of uuencode, an encoded word.
A part that readers decode and the scanner does not is never scanned as the
file a user gets.
]]

context("Content-Transfer-Encoding as readers take it", function()
  local rspamd_task = require "rspamd_task"
  local rspamd_util = require "rspamd_util"

  local payload = "MZ first half of a file|second half of the file."

  -- Test assertions only exist inside test functions
  local function content_of(cte, body)
    local msg = table.concat({
      'From: a@example.com',
      'To: b@example.com',
      'Subject: test',
      'MIME-Version: 1.0',
      'Content-Type: multipart/mixed; boundary=B',
      '',
      '--B',
      'Content-Type: application/octet-stream',
      'Content-Transfer-Encoding: ' .. cte,
      '',
      body,
      '--B--',
      '',
    }, '\r\n')
    local res, task = rspamd_task.load_from_string(msg, rspamd_config)
    assert(res, "failed to load message")
    task:process_message()
    local content
    for _, p in ipairs(task:get_parts()) do
      if p:get_type() == 'application' then
        content = tostring(p:get_content())
      end
    end
    task:destroy()
    return content
  end

  local b64 = tostring(rspamd_util.encode_base64(payload))

  test("parameters after the mechanism are cut off", function()
    assert_equal(payload, content_of('base64; foo=bar', b64))
    assert_equal(payload, content_of('base64;', b64))
    assert_equal(payload, content_of('BASE64 ; x', b64))
    assert_equal('a=b', content_of('quoted-printable; x=y', 'a=3Db'))
  end)

  test("an encoded word names the mechanism", function()
    assert_equal(payload, content_of('=?utf-8?Q?base64?=', b64))
  end)

  test("another mechanism is not read into a value", function()
    assert_equal(b64, content_of('base64 junk', b64))
    assert_equal(b64, content_of('x-base64', b64))
    assert_equal(b64, content_of('7bit; base64', b64))
  end)

  test("uue is uuencode", function()
    -- 45 bytes on the first line, 3 on the second
    local uu = table.concat({
      'begin 644 file.bin',
      'M35H@9FER<W0@:&%L9B!O9B!A(&9I;&5\\<V5C;VYD(&AA;&8@;V8@=&AE(&9I',
      '#;&4N',
      '`',
      'end',
    }, '\r\n')
    assert_equal(payload, content_of('x-uuencode', uu))
    assert_equal(payload, content_of('uue', uu))
    assert_equal(payload, content_of('UUE', uu))
  end)

  test("base64 pieces one after another are decoded whole", function()
    local two = tostring(rspamd_util.encode_base64(payload:sub(1, 23))) ..
        tostring(rspamd_util.encode_base64(payload:sub(24)))
    assert_equal(payload, content_of('base64', two))
    local three = tostring(rspamd_util.encode_base64(payload:sub(1, 10))) .. '\r\n' ..
        tostring(rspamd_util.encode_base64(payload:sub(11, 21))) .. '\r\n' ..
        tostring(rspamd_util.encode_base64(payload:sub(22)))
    assert_equal(payload, content_of('base64', three))
  end)
end)
