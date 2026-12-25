-- Balanced brackets in a string are a part of it

context("PDF brackets in strings", function()
  local rspamd_text = require "rspamd_text"
  local pdf = require "lua_content/pdf"

  -- No test depends on how fast the machine is, so the time limit is far away
  local saved_process_timeout = pdf.config.pdf_process_timeout

  before(function()
    pdf.config.pdf_process_timeout = 100
  end)

  after(function()
    pdf.config.pdf_process_timeout = saved_process_timeout
  end)

  -- A file with the objects given, which have the numbers from 1 on; `extra` has more of
  -- them by their numbers
  local function build(objs, extra)
    local out = { '%PDF-1.5\n' }

    for i, o in ipairs(objs) do
      out[#out + 1] = string.format('%d 0 obj\n%s\nendobj\n', i, o)
    end

    for i, o in pairs(extra or {}) do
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

  -- A file with a page for each of the contents given; more objects, from number
  -- 100 on, are given by their numbers
  local function pages_file(contents, extra)
    local objs = {
      '<< /Type /Catalog /Pages 2 0 R >>', '',
      '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>',
    }
    local kids = {}

    for i, content in ipairs(contents) do
      kids[i] = string.format('%d 0 R', #objs + 1)
      objs[#objs + 1] = string.format('<< /Type /Page /Parent 2 0 R /Contents %d 0 R >>', #objs + 2)
      objs[#objs + 1] = stream(content)
    end

    objs[2] = string.format('<< /Type /Pages /Kids [%s] /Count %d /Resources << /Font << /F1 3 0 R >> >> >>',
        table.concat(kids, ' '), #kids)

    return build(objs, extra)
  end

  local function pages(contents, extra)
    return pdf.process(pages_file(contents, extra), nil, {})
  end

  local function nested(levels, text)
    return string.rep('(', levels) .. text .. string.rep(')', levels)
  end

  for _, levels in ipairs({ 1, 2, 99, 100, 101, 300, 5000, 50000 }) do
    test(string.format("Text around a string with %d levels of brackets is read", levels), function()
      local res = pages({ 'BT /F1 12 Tf (before the string) Tj T* ' .. nested(levels, 'inside') ..
                              ' Tj T* (after the string) Tj ET' })
      local text = text_of(res)
      assert_not_nil(text:find('before the string', 1, true))
      assert_not_nil(text:find('after the string', 1, true))
      assert_nil(res.flags.object_errors)
      assert_nil(res.flags.text_truncated)
    end)

    test(string.format("A string with %d levels of brackets keeps the inner ones", levels), function()
      local saved = pdf.config.text_quality_enabled
      pdf.config.text_quality_enabled = false
      local text = text_of(pages({ 'BT /F1 12 Tf ' .. nested(levels, 'a\\)b(c)\\(d') .. ' Tj (z) Tj ET' }))
      pdf.config.text_quality_enabled = saved
      assert_equal(nested(levels - 1, 'a)b(c)(d') .. 'z\n', text)
    end)

    test(string.format("An object that has a string with %d levels of brackets is read", levels), function()
      local js = "app.alert('hello');"
      local res = pages({}, { [100] = '<< /Type /Action /Pad ' .. nested(levels, 'x') ..
          ' /S /JavaScript /JS (' .. js .. ') >>' })
      assert_true(res.scripts)
      assert_nil(res.flags.unparsed_objects)
    end)
  end

  test("The text after a string that is not closed is read", function()
    for _, levels in ipairs({ 1, 3, 200 }) do
      local text = text_of(pages({ 'BT /F1 12 Tf (one) Tj ' .. string.rep('(', levels) .. ' (two) Tj ET' }))
      assert_equal('onetwo\n', text)
    end
  end)

  test("A string with many brackets inside is one string", function()
    local res = pages({ 'BT /F1 12 Tf (start ' .. string.rep('() ', 20000) .. 'end) Tj (after the string) Tj ET' })
    assert_nil(res.flags.object_errors)
    assert_not_nil(text_of(res):find('after the string', 1, true))
  end)

  test("The escapes in a string are replaced once, whatever its brackets are", function()
    local replaced = 0
    local string_char = string.char
    string.char = function(...)
      replaced = replaced + 1

      return string_char(...)
    end

    local ok, text = pcall(function()
      return text_of(pages({ 'BT /F1 12 Tf ' .. nested(50, string.rep('\\141', 100)) .. ' Tj ET' }))
    end)
    string.char = string_char
    assert_true(ok, text)
    assert_not_nil(text:find(string.rep('a', 100), 1, true))
    assert_equal(100, replaced)
  end)
end)
