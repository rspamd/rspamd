-- What is after digits that are not a number is read

context("PDF digits in a content stream", function()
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

  -- A file with a page for each of the contents given
  local function pages_file(contents)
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

    return build(objs)
  end

  local function pages(contents)
    return pdf.process(pages_file(contents), nil, {})
  end

  for _, junk in ipairs({ '12ab', '12', '1.5x', '1.2.3', '+12ab', '-.5x', '12BI', '7' .. string.rep('8', 50) .. 'k' }) do
    test("The text after digits is read: " .. junk, function()
      assert_equal('onetwo\n', text_of(pages({ 'BT /F1 12 Tf (one) Tj ' .. junk .. ' (two) Tj ET' })))
    end)
  end

  test("An operator right after digits is read", function()
    assert_equal('one\ntwo\n', text_of(pages({ 'BT /F1 12 Tf (one) Tj 12T* (two) Tj ET' })))
  end)

  test("A long run of digits is read once", function()
    local res = pages({ 'BT /F1 12 Tf (one) Tj ' .. string.rep('7', 150000) .. 'k (two) Tj ET',
                        'BT /F1 12 Tf (the next page) Tj ET' })
    assert_nil(res.timeout_processing)
    assert_equal('onetwo\n\fthe next page\n', text_of(res))
  end)
end)
