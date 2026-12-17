--[[
Delimiter lines that only some readers accept.

The parser takes a bare CR as the line break before a delimiter and compares
the boundary without case, as some mail clients do. Readers that follow
RFC 2046 to the letter see no delimiter there and give the whole part to a
user, so a part that has such a line between two delimiters every reader
accepts is split and is also parsed whole: an attachment cannot be cut into
pieces for the scanner only. Messages that use such delimiters throughout have
one reading and are parsed once.

The other way round, RFC 2046 (5.1.1) lets a delimiter line only begin with
the boundary, and some readers take `--boundaryANYTHING' as a delimiter, while
this parser wants the whole line. The pieces that such lines cut a part into
are parsed as well, unless they are the delimiters of a nested multipart.
]]

context("MIME delimiters accepted by some readers", function()
  local rspamd_task = require "rspamd_task"
  local rspamd_util = require "rspamd_util"

  local function hdrs(boundary)
    return {
      "From: sender@example.com",
      "To: rcpt@example.com",
      "MIME-Version: 1.0",
      string.format("Content-Type: multipart/mixed; boundary=\"%s\"", boundary),
      "",
    }
  end

  -- Contents of all parts and the hosts of all urls. Test assertions only
  -- exist inside test functions
  local function parse(msg)
    local res, task = rspamd_task.load_from_string(msg, rspamd_config)
    assert(res, "failed to load message")
    task:process_message()

    local contents, hosts = {}, {}
    for _, p in ipairs(task:get_parts() or {}) do
      if not p:is_multipart() then
        contents[#contents + 1] = tostring(p:get_content() or '')
      end
    end
    for _, u in ipairs(task:get_urls() or {}) do
      hosts[u:get_host()] = true
    end
    local broken = task:has_flag('broken_headers')
    task:destroy()

    return contents, hosts, broken
  end

  local function count(contents, wanted)
    local n = 0
    for _, c in ipairs(contents) do
      if c == wanted then
        n = n + 1
      end
    end
    return n
  end

  -- Two halves of 24 bytes, so the encoded text is cut at a base64 quantum
  local payload = "MZ first half of a file|second half of the file."
  local encoded = tostring(rspamd_util.encode_base64(payload))
  local half1, half2 = encoded:sub(1, #encoded / 2), encoded:sub(#encoded / 2 + 1)

  test("a base64 attachment cut by a bare CR delimiter is also decoded whole", function()
    -- No character of this boundary is in the base64 alphabet
    local lines = hdrs(".:.")
    for _, l in ipairs({
      "--.:.",
      "Content-Type: application/octet-stream",
      "Content-Transfer-Encoding: base64",
      "",
      half1 .. "\r--.:.",
      "",
      half2,
      "--.:.--",
      "",
    }) do
      lines[#lines + 1] = l
    end

    local contents = parse(table.concat(lines, "\r\n"))
    assert_equal(1, count(contents, payload), "the whole attachment")
    -- What a reader that takes CR as a line break shows is still there
    assert_equal(1, count(contents, payload:sub(1, #payload / 2)), "the first piece")
    assert_equal(3, #contents, "parts")
  end)

  test("a part cut by a delimiter in another case is also parsed whole", function()
    local lines = hdrs("ABC")
    local inner = table.concat({
      "first",
      "--abc",
      "Content-Type: text/html",
      "",
      "<a href=\"http://lenient.example.org/\">x</a>",
    }, "\r\n")
    for _, l in ipairs({
      "--ABC",
      "Content-Type: application/octet-stream",
      "",
      inner,
      "--ABC",
      "Content-Type: text/plain",
      "",
      "see http://after.example.org/ now",
      "--ABC--",
      "",
    }) do
      lines[#lines + 1] = l
    end

    local contents, hosts = parse(table.concat(lines, "\r\n"))
    assert_equal(1, count(contents, inner), "the whole part")
    assert_equal(1, count(contents, "first"), "the first piece")
    assert_true(hosts["lenient.example.org"], "url of the split part is missing")
    assert_true(hosts["after.example.org"], "url of the next part is missing")
    assert_equal(4, #contents, "parts")
  end)

  test("a part without a close delimiter is also parsed whole", function()
    local lines = hdrs("ABC")
    local inner = "first\r--ABC\r\n\r\nsecond\r\n"
    for _, l in ipairs({
      "--ABC",
      "Content-Type: application/octet-stream",
      "",
      inner,
    }) do
      lines[#lines + 1] = l
    end

    local contents = parse(table.concat(lines, "\r\n"))
    assert_equal(1, count(contents, inner), "the whole part")
    assert_equal(1, count(contents, "first"), "the first piece")
  end)

  test("a message with bare CR line breaks only is parsed once", function()
    local msg = table.concat({
      "From: sender@example.com",
      "MIME-Version: 1.0",
      "Content-Type: multipart/mixed; boundary=\"ABC\"",
      "",
      "--ABC",
      "Content-Type: text/plain",
      "",
      "first",
      "--ABC",
      "Content-Type: text/html",
      "",
      "<b>second</b>",
      "--ABC--",
      "",
    }, "\r")

    local contents = parse(msg)
    assert_equal(2, #contents, "parts")
    assert_equal(1, count(contents, "first"), "the first part")
  end)

  test("a message with all delimiters in another case is parsed once", function()
    local lines = hdrs("ABC")
    for _, l in ipairs({
      "--abc",
      "Content-Type: text/plain",
      "",
      "first",
      "--abc",
      "Content-Type: text/html",
      "",
      "<b>second</b>",
      "--abc--",
      "",
    }) do
      lines[#lines + 1] = l
    end

    local contents = parse(table.concat(lines, "\r\n"))
    assert_equal(2, #contents, "parts")
    assert_equal(1, count(contents, "first"), "the first part")
  end)

  test("exact delimiters add no parts", function()
    local lines = hdrs("ABC")
    for _, l in ipairs({
      "--ABC",
      "Content-Type: text/plain",
      "",
      "first",
      "--ABC ",
      "Content-Type: text/plain",
      "",
      "second",
      "--ABC--",
      "",
    }) do
      lines[#lines + 1] = l
    end

    local contents, _, broken = parse(table.concat(lines, "\n"))
    assert_equal(2, #contents, "parts")
    assert_false(broken, "broken headers")
  end)

  -- RFC 2046, 5.1.1: a delimiter line only has to begin with the boundary
  local hidden = "hidden payload in a prefix part!"
  local hidden_part = {
    "Content-Type: application/octet-stream",
    "Content-Transfer-Encoding: base64",
    "",
    tostring(rspamd_util.encode_base64(hidden)),
  }

  local function with_hidden(delimiter, close)
    local lines = hdrs("ABC")
    for _, l in ipairs({
      "--ABC",
      "Content-Type: application/octet-stream",
      "Content-Transfer-Encoding: base64",
      "",
      half1,
      delimiter,
    }) do
      lines[#lines + 1] = l
    end
    for _, l in ipairs(hidden_part) do
      lines[#lines + 1] = l
    end
    lines[#lines + 1] = close
    lines[#lines + 1] = ""
    return table.concat(lines, "\r\n")
  end

  test("a part after a line that starts with the boundary is parsed", function()
    for _, delimiter in ipairs({ "--ABCx", "--ABC-", "--ABC\0", "--ABC=_junk here" }) do
      local contents = parse(with_hidden(delimiter, "--ABC--"))
      assert_equal(1, count(contents, hidden), "the part after " .. delimiter)
      -- The part before it as these readers cut it, and as the others do not
      assert_equal(1, count(contents, payload:sub(1, #payload / 2)), "the piece before " .. delimiter)
      assert_equal(3, #contents, "parts with " .. delimiter)
    end
  end)

  test("a part after such a line is parsed without a close delimiter", function()
    local contents = parse(with_hidden("--ABCx", ""))
    assert_true(count(contents, hidden) >= 1, "the hidden part")
  end)

  test("parts delimited only by such lines are parsed", function()
    local lines = hdrs("ABC")
    lines[#lines + 1] = "--ABCjunk"
    lines[#lines + 1] = "Content-Type: text/plain"
    lines[#lines + 1] = ""
    lines[#lines + 1] = "first"
    lines[#lines + 1] = "--ABCjunk"
    for _, l in ipairs(hidden_part) do
      lines[#lines + 1] = l
    end
    lines[#lines + 1] = "--ABC--"
    lines[#lines + 1] = ""

    local contents = parse(table.concat(lines, "\r\n"))
    assert_equal(1, count(contents, hidden), "the second part")
    assert_equal(1, count(contents, "first"), "the first part")
    assert_equal(2, #contents, "parts")
  end)

  test("a close delimiter of such readers ends what they show", function()
    local lines = hdrs("ABC")
    for _, l in ipairs({
      "--ABC",
      "Content-Type: text/plain",
      "",
      "first",
      "--ABC--junk",
      "second",
      "--ABCx",
      "third",
      "--ABC--",
      "",
    }) do
      lines[#lines + 1] = l
    end

    local contents = parse(table.concat(lines, "\r\n"))
    assert_equal(1, count(contents, "first"), "the part they show")
    assert_equal(1, count(contents, "first\r\n--ABC--junk\r\nsecond\r\n--ABCx\r\nthird"), "the whole part")
    assert_equal(2, #contents, "parts")
  end)

  test("a boundary of a nested multipart that starts with the outer one adds no parts", function()
    local function nested(inner_headers)
      local lines = hdrs("ABC")
      lines[#lines + 1] = "--ABC"
      for _, l in ipairs(inner_headers) do
        lines[#lines + 1] = l
      end
      for _, l in ipairs({
        "--ABCD",
        "Content-Type: multipart/related; boundary=\"ABCDE\"",
        "",
        "--ABCDE",
        "Content-Type: text/plain",
        "",
        "first",
        "--ABCDE",
        "Content-Type: text/html",
        "",
        "<b>second</b>",
        "--ABCDE--",
        "--ABCD--",
        "--ABC--",
        "",
      }) do
        lines[#lines + 1] = l
      end
      return table.concat(lines, "\r\n")
    end

    local contents = parse(nested({ "Content-Type: multipart/alternative; boundary=\"ABCD\"", "" }))
    assert_equal(2, #contents, "parts of nested multiparts")

    -- The same inside an embedded message, which has candidates of its own
    contents = parse(nested({ "Content-Type: message/rfc822", "", "Subject: inner",
                              "Content-Type: multipart/alternative; boundary=\"ABCD\"", "" }))
    assert_equal(1, count(contents, "first"), "the first part of the embedded message")
    assert_equal(1, count(contents, "<b>second</b>"), "the second part of the embedded message")
  end)

  test("a multipart declared with such a boundary elsewhere does not hide a part", function()
    local lines = hdrs("ABC")
    for _, l in ipairs({
      "--ABC",
      "Content-Type: multipart/mixed; boundary=\"ABCx\"",
      "",
      "nothing here",
    }) do
      lines[#lines + 1] = l
    end
    local contents = parse(table.concat(lines, "\r\n") .. "\r\n" ..
        with_hidden("--ABCx", "--ABC--"):match("\r\n\r\n(.*)$"))
    assert_equal(1, count(contents, hidden), "the hidden part")
  end)

  test("split parts are parsed whole a limited number of times", function()
    local lines = hdrs("ABC")
    for i = 1, 40 do
      lines[#lines + 1] = "--ABC"
      lines[#lines + 1] = "Content-Type: application/octet-stream"
      lines[#lines + 1] = ""
      lines[#lines + 1] = string.format("first %d\r--ABC", i)
      lines[#lines + 1] = ""
      lines[#lines + 1] = string.format("second %d", i)
    end
    lines[#lines + 1] = "--ABC--"
    lines[#lines + 1] = ""

    local contents, _, broken = parse(table.concat(lines, "\r\n"))
    assert_equal(1, count(contents, "first 1\r--ABC\r\n\r\nsecond 1"), "the first whole part")
    assert_equal(1, count(contents, "first 40"), "the last piece")
    -- Two pieces of each part and the whole of the first 16
    assert_equal(96, #contents, "parts")
    assert_true(broken, "the limit must be reported")
  end)

  test("nested split parts do not multiply the work", function()
    -- Each level is cut by a lenient delimiter of its parent
    local body = "Content-Type: text/plain\r\n\r\nleaf"
    for i = 1, 30 do
      local b = string.format("L%d", i)
      body = string.format("Content-Type: multipart/mixed; boundary=\"%s\"\r\n\r\n", b) ..
          string.format("--%s\r\n", b) ..
          body ..
          string.format("\r--%s\r\n\r\ncut %d\r\n--%s--", b, i, b)
    end

    local contents = parse("From: sender@example.com\r\nMIME-Version: 1.0\r\n" .. body)
    assert_true(count(contents, "leaf") >= 1, "the innermost part is missing")
    -- Two pieces per level and what the whole parts add within the limit
    assert_true(#contents < 200, "parts: " .. tostring(#contents))
  end)
end)
