-- Only the operands of a text operator are of interest

context("PDF operands of text operators", function()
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

  test("An operator takes the last numbers before it", function()
    for _, n in ipairs({ 0, 1, 2, 5, 6, 7, 11, 12, 13, 14, 20, 1000 }) do
      local numbers = string.rep('3 ', n)

      -- To the next line, or on the same one
      for _, c in ipairs({ { '0 -20 Td', '\n' }, { '0 0 Td', '' }, { '1 0 0 1 0 -20 Tm', '\n' },
                           { '1 0 0 1 0 0 Tm', '' }, { '0 -20 TD', '\n' }, { '%x\n0 -20\nTd', '\n' } }) do
        assert_equal('one' .. c[2] .. 'two\n', text_of(pages({
          'BT /F1 12 Tf 1 0 0 1 0 0 Tm (one) Tj ' .. numbers .. c[1] .. ' (two) Tj ET',
        })))
      end

      -- Not visible, and visible
      local res = pages({ 'BT /F1 12 Tf (one) Tj ' .. numbers .. '3 Tr (two) Tj ' ..
                              numbers .. '0 Tr (three) Tj ET' })
      assert_equal(3, res.flags.invisible_text)
      assert_equal(text_of(pages({ 'BT /F1 12 Tf (one) Tj 3 Tr (two) Tj 0 Tr (three) Tj ET' })), text_of(res))
    end
  end)

  test("Arrays that are not text are walked over", function()
    for _, junk in ipairs({ '[1 2] 0 d', '[(no) 1 (no)] x', '[(no)] TJx', '[(no) /N] TJ', '[<4e>]', '[(no) [1]] TJ' }) do
      assert_equal('onetwo three\n', text_of(pages({
        'BT /F1 12 Tf (one) Tj ' .. junk .. ' [<74> -10 (wo) -300 (three)] TJ ET',
      })))
    end
  end)

  for name, content in pairs({
    numbers = string.rep('1 ', 490000),
    ['an array of numbers'] = '[ ' .. string.rep('1 ', 490000) .. '] x',
    ['an array that is not closed'] = '[ ' .. string.rep('1 ', 490000),
  }) do
    test("Operands without an operator take no memory: " .. name, function()
      local data = 'BT /F1 12 Tf (one) Tj ' .. content .. ' (two) Tj ET'
      collectgarbage()
      collectgarbage('stop')

      local before = collectgarbage('count')
      local ok, res = pcall(pages, { data })
      local used = collectgarbage('count') - before

      collectgarbage('restart')
      collectgarbage()
      assert_true(ok)
      assert_equal('onetwo\n', text_of(res))
      -- The file is there a few times as a string, and the values of the numbers
      -- would take over 30 megabytes
      assert_true(used < 10 * 1024)
    end)
  end
end)
