-- A page can draw one stream, or one string, any number of times

context("PDF content that is drawn many times", function()
  local rspamd_text = require "rspamd_text"
  local pdf = require "lua_content/pdf"

  -- No test depends on how fast the machine is: the time limit is far away, and the
  -- tests that need it have a clock of their own
  local saved_process_timeout = pdf.config.pdf_process_timeout

  before(function()
    pdf.config.pdf_process_timeout = 100
  end)

  after(function()
    pdf.config.pdf_process_timeout = saved_process_timeout
  end)

  -- A file with the objects given, which have the numbers from 1 on
  local function build(objs)
    local out = { '%PDF-1.5\n' }

    for i, o in ipairs(objs) do
      out[#out + 1] = string.format('%d 0 obj\n%s\nendobj\n', i, o)
    end

    out[#out + 1] = 'trailer\n<< /Root 1 0 R >>\n%%EOF\n'

    return rspamd_text.fromstring(table.concat(out))
  end

  local function stream(data)
    return string.format('<< /Length %d >>\nstream\n%s\nendstream', #data, data)
  end

  local function text_of(res)
    local out = {}

    for _, t in ipairs(res.text_pages or {}) do
      out[#out + 1] = tostring(t)
    end

    return table.concat(out, '\f')
  end

  -- Gives what `f` returns when each look at the clock takes some of the time
  local function with_clock(step, f)
    local rspamd_util = require "rspamd_util"
    local get_ticks = rspamd_util.get_ticks
    local now = 0

    rspamd_util.get_ticks = function()
      now = now + step

      return now
    end

    local ok, res = pcall(f)
    rspamd_util.get_ticks = get_ticks

    if not ok then
      error(res)
    end

    return res, now
  end

  -- Gives what `f` returns when the option `name` of the module has another value
  local function with_option(name, value, f)
    local saved = pdf.config[name]
    pdf.config[name] = value
    local ok, res = pcall(f)
    pdf.config[name] = saved

    if not ok then
      error(res)
    end

    return res
  end

  -- A page that draws the same stream `n` times
  local function repeated(content, n)
    return pdf.process(build({
      '<< /Type /Catalog /Pages 2 0 R >>',
      '<< /Type /Pages /Kids [4 0 R 6 0 R] /Count 2 /Resources << /Font << /F1 3 0 R >> >> >>',
      '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>',
      '<< /Type /Page /Parent 2 0 R /Contents [' .. string.rep('5 0 R ', n) .. '] >>',
      stream(content),
      '<< /Type /Page /Parent 2 0 R /Contents 7 0 R >>',
      stream('BT /F1 12 Tf (the next page) Tj ET'),
    }), nil, {})
  end

  local function utf16(text)
    return (text:gsub('.', '\0%0'))
  end

  test("A stream that a page draws many times is all there", function()
    assert_equal(string.rep('some words \n', 100) .. '\fthe next page\n',
        text_of(repeated('BT /F1 12 Tf (some words ) Tj ET', 100)))
    assert_equal(string.rep('some words \n', 100) .. '\fthe next page\n',
        text_of(repeated('BT /F1 12 Tf (' .. utf16('some words ') .. ') Tj ET', 100)))
  end)

  test("A string in UTF-16 is decoded once", function()
    local rspamd_util = require "rspamd_util"
    local to_utf8 = rspamd_util.to_utf8
    local calls = 0

    rspamd_util.to_utf8 = function(...)
      calls = calls + 1

      return to_utf8(...)
    end

    local ok, res = pcall(repeated,
        'BT /F1 12 Tf (' .. utf16('some words ') .. ') Tj (' .. utf16('more words ') .. ') Tj ET', 100)
    rspamd_util.to_utf8 = to_utf8
    assert_true(ok)
    assert_equal(string.rep('some words more words \n', 100) .. '\fthe next page\n', text_of(res))
    assert_equal(2, calls)
  end)

  -- Many operators, long strings, long arrays: there are looks at the clock in all of
  -- them, though no stream has many operators here
  for name, content in pairs({
    ['a long string'] = 'BT /F1 12 Tf (' .. string.rep('some words ', 6000) .. ') Tj ET',
    ['a string without a text'] = 'BT /F1 12 Tf (' .. string.rep('\1\2', 33000) .. ') Tj ET',
    ['an array'] = 'BT /F1 12 Tf [' .. string.rep('(\1) -300 ', 2100) .. '] TJ ET',
    ['operators'] = 'BT ' .. string.rep('1 1 Td ', 4000) .. ' ET',
  }) do
    test("The time of the file ends in a stream that is drawn many times: " .. name, function()
      local res = with_clock(pdf.config.pdf_process_timeout / 30, function()
        return repeated(content, 40)
      end)
      assert_not_nil(res.timeout_processing)
      res = with_clock(pdf.config.pdf_process_timeout / 30, function()
        return repeated(content, 1)
      end)
      assert_nil(res.timeout_processing)
      assert_equal('the next page\n', text_of(res):sub(-14))
    end)
  end

  -- Pages with a stream that is drawn `n` times, and a line after it. The font F2 has
  -- no codes that read as a text
  local function line_after(content, n)
    return pdf.process(build({
      '<< /Type /Catalog /Pages 2 0 R >>',
      '<< /Type /Pages /Kids [4 0 R] /Count 1 /Resources << /Font << /F1 3 0 R /F2 7 0 R >> >> >>',
      '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>',
      '<< /Type /Page /Parent 2 0 R /Contents [' .. string.rep('5 0 R ', n) .. '6 0 R] >>',
      stream(content),
      stream("BT /F1 12 Tf (please read this line of a page) ' ET"),
      '<< /Type /Font /Subtype /Type1 /Encoding << /Differences [33 /uni0095] >> >>',
    }), nil, {})
  end

  test("A line is read after more bytes than the limit that are not a text", function()
    with_option('max_extracted_text_size', 100000, function()
      local lines = "BT /F2 12 Tf " .. string.rep('(' .. string.rep('!', 100) .. ") ' ", 100) .. ' ET'
      local res = line_after(lines, 20)
      assert_equal('please read this line of a page\n', text_of(res))
      assert_nil(res.flags.text_truncated)

      -- And of a text there is not more than the limit
      lines = "BT /F1 12 Tf " .. string.rep("(some words of a text) ' ", 100) .. ' ET'
      res = line_after(lines, 100)
      assert_equal(100000, #text_of(res))
      assert_true(res.flags.text_truncated)
    end)
  end)
end)
