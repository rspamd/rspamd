-- Fonts can share their encodings

context("PDF encodings of fonts", function()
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

  -- Gives what `f` returns and how many times the function `name` of the module
  -- `mod` was called
  local function count_calls(mod, name, f)
    local saved = mod[name]
    local n = 0

    mod[name] = function(...)
      n = n + 1

      return saved(...)
    end

    local ok, res = pcall(f)
    mod[name] = saved

    if not ok then
      error(res)
    end

    return res, n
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

  -- A page that shows the codes of `text` with each of the fonts. The text does
  -- not have to look like words
  local function fonts_page(fonts, text, extra)
    local names, content = {}, { 'BT' }

    for i, font in ipairs(fonts) do
      names[i] = string.format('/F%d %s', i, font)
      content[#content + 1] = string.format('/F%d 12 Tf (%s) Tj', i, text)
    end

    content[#content + 1] = 'ET'

    local objs = {
      '<</Type /Catalog /Pages 2 0 R>>',
      '<</Type /Pages /Kids [3 0 R] /Count 1>>',
      '<</Type /Page /Parent 2 0 R /Contents 4 0 R /Resources <</Font <<' ..
          table.concat(names, ' ') .. '>>>>>>',
      stream(table.concat(content, ' ')),
    }

    for _, obj in ipairs(extra) do
      objs[#objs + 1] = obj
    end

    return with_option('text_quality_enabled', false, function()
      return pdf.process(build(objs), nil, {})
    end)
  end

  test("Differences that fonts share are applied once", function()
    local rspamd_pdf_text = require "rspamd_pdf_text"
    local names, fonts = {}, {}

    for i = 1, 4000 do
      names[i] = string.format('%d /%s', i % 256, i % 256 == 97 and 'x' or 'y')
    end

    for i = 1, 200 do
      local encoding = i % 2 == 0 and '5 0 R' or '<</Type /Encoding /Differences 6 0 R>>'
      fonts[i] = '<</Type /Font /Subtype /Type1 /Encoding ' .. encoding .. '>>'
    end

    local res, n = count_calls(rspamd_pdf_text, 'encoding', function()
      return fonts_page(fonts, 'aba', {
        '<</Type /Encoding /Differences 6 0 R>>',
        '[' .. table.concat(names, ' ') .. ']',
      })
    end)
    assert_equal(string.rep('xyx', 200) .. '\n', text_of(res))
    assert_equal(1, n)
  end)

  test("The same differences with another base make another encoding", function()
    -- The code 0xE4 is `adieresis` in the encoding of Windows and `perthousand`
    -- in the one of Macintosh, and no character in the standard one
    local fonts = {}

    for i, base in ipairs({ '/WinAnsiEncoding', '/MacRomanEncoding', '/StandardEncoding', '', '/Unknown' }) do
      fonts[i] = '<</Type /Font /Subtype /Type1 /Encoding <<' ..
          (base ~= '' and '/BaseEncoding ' .. base or '') .. ' /Differences 5 0 R>>>>'
    end

    fonts[#fonts + 1] = '<</Type /Font /Subtype /Type1 /Encoding /WinAnsiEncoding>>'
    fonts[#fonts + 1] = '<</Type /Font /Subtype /Type1 /Encoding 6 0 R>>'

    assert_equal('\195\164x' .. '\226\128\176x' .. 'xxx' .. '\195\164a' .. '\195\164y' .. '\n',
        text_of(fonts_page(fonts, '\\344a', {
          '[97 /x]',
          '<</BaseEncoding /WinAnsiEncoding /Differences [97 /y]>>',
        })))
  end)

  test("An encoding is made once for all the names that are not known", function()
    local rspamd_pdf_text = require "rspamd_pdf_text"
    local fonts = {}

    for i = 1, 200 do
      fonts[i] = string.format('<</Type /Font /Subtype /Type1 /Encoding <</BaseEncoding /Unknown%d ' ..
          '/Differences 5 0 R>>>>', i % 100)
    end

    local applied = 0
    local res, n = count_calls(rspamd_pdf_text, 'encoding', function()
      return fonts_page(fonts, 'aba', { '[97 /x /y]' })
    end)

    for _ in text_of(res):gmatch('xyx') do
      applied = applied + 1
    end

    assert_equal(200, applied)
    -- A look for each of the names, and one encoding for all of them
    assert_equal(101, n)
  end)

  test("A name of an encoding can have a slash or a zero byte", function()
    for _, base in ipairs({ '/WinAnsiEncoding', '/#2FWinAnsiEncoding', '/WinAnsiEncoding#00', '/WinAnsiEncoding#00x' }) do
      assert_equal('\195\164a\n', text_of(fonts_page({
        '<</Type /Font /Subtype /Type1 /Encoding ' .. base .. '>>',
      }, '\\344a', {})))
      assert_equal('\195\164x\n', text_of(fonts_page({
        '<</Type /Font /Subtype /Type1 /Encoding <</BaseEncoding ' .. base .. ' /Differences [97 /x]>>>>',
      }, '\\344a', {})))
    end
  end)
end)
