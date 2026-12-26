-- What is after a bracket that is never closed is read

context("PDF brackets that are not closed", function()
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

  local filler = string.rep('1 0 0 1 0 0 cm ', 10000)

  for _, open_bracket in ipairs({ '[ ', '( ', '<< ', '< ', '<', 'BI ', '[', '(', '[ (', '<< [ ', 'BI [ ( << ', '\\( ' }) do
    test("Text after many of " .. open_bracket .. " that are not closed is read", function()
      local res = pages({ 'BT /F1 12 Tf (one) Tj ' .. string.rep(open_bracket, 40) .. ' ' .. filler ..
                              ' (two) Tj ET', 'BT /F1 12 Tf (the next page) Tj ET' })
      assert_equal('onetwo\n\fthe next page\n', text_of(res))
      assert_nil(res.flags.object_errors)
    end)
  end

  test("Text after containers with many levels is read", function()
    for _, levels in ipairs({ 10, 255, 256, 257, 3000, 30000 }) do
      for _, c in ipairs({ { '[', ']' }, { '<</K ', '>>' }, { '[<</K', '>>]' }, { '[', '' }, { '<<', '' } }) do
        local res = pages({ 'BT /F1 12 Tf (one) Tj ' .. string.rep(c[1], levels) .. ' 1 ' ..
                                string.rep(c[2], levels) .. ' (two) Tj ET' })
        assert_equal('onetwo\n', text_of(res))
        assert_nil(res.flags.object_errors)
        assert_nil(res.flags.text_truncated)
      end
    end
  end)

  test("An array of text after brackets that are not closed is read", function()
    for _, levels in ipairs({ 1, 255, 256, 257, 1000 }) do
      assert_equal('onetwo three\n', text_of(pages({
        'BT /F1 12 Tf (one) Tj ' .. string.rep('[', levels) .. '[(two) -300 (three)] TJ ET',
      })))
    end
  end)

  test("Every operator of a long stream is read", function()
    for _, n in ipairs({ 63, 64, 65, 4095, 4096, 4097, 20000 }) do
      assert_equal(string.rep('word ', n) .. '\n', text_of(pages({
        '/F1 12 Tf ' .. string.rep('(word ) Tj ', n) .. ' ET',
      })))
    end
  end)

  test("A stream without operators is not an error", function()
    for _, content in ipairs({ ' ', '\n\n', '% nothing', ' % nothing\n ' }) do
      local res = pages({ content, 'BT /F1 12 Tf (the next page) Tj ET' })
      assert_equal('the next page\n', text_of(res))
      assert_nil(res.flags.object_errors)
      assert_nil(res.flags.text_truncated)
    end
  end)

  test("Text after images that have brackets in their data is read", function()
    for _, junk in ipairs({ 'BI % EI [ \n', 'BI ( EI [ (a) ', 'BI ] EI << ', '[ BI >> EI (', 'BI \\( EI ( [ ( ' }) do
      for _, n in ipairs({ 1, 40, 5000 }) do
        local res = pages({ 'BT /F1 12 Tf (one) Tj ' .. string.rep(junk, n) .. '\n [(two) -300 (three)] TJ ET',
                            'BT /F1 12 Tf (the next page) Tj ET' })
        assert_equal('onetwo three\n\fthe next page\n', text_of(res))
        assert_nil(res.timeout_processing)
      end
    end
  end)

  test("Text in closed brackets between the ones that are not closed is read", function()
    local res = pages({ 'BT /F1 12 Tf [ (one) Tj ( [(two)] TJ << [ (three) \' <</K [ (no) ] >> BDC [ (four) Tj ET' })
    assert_equal('onetwo\nthreefour\n', text_of(res))
    assert_nil(res.flags.text_truncated)
  end)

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

  test("The time of the file ends in the middle of a stream", function()
    local step = pdf.config.pdf_process_timeout / 40
    local res = with_clock(step, function()
      return pages({ 'BT /F1 12 Tf (the first page) Tj ET',
                     'BT /F1 12 Tf ' .. string.rep('1 0 0 rg ', 200000) .. '(the end) Tj ET',
                     'BT /F1 12 Tf (the next page) Tj ET' })
    end)
    assert_not_nil(res.timeout_processing)
    assert_equal('the first page\n', text_of(res))
  end)
end)
