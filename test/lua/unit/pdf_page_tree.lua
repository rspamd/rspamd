-- The nodes of the page tree can share their kids

context("PDF page tree", function()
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

  -- A tree from its nodes, which are given by their numbers; the root is 2.
  -- The pages 11, 12 and 13 have text
  local function tree(nodes)
    local objs = {
      '<< /Type /Catalog /Pages 2 0 R >>', '',
      '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>',
    }

    for i, word in ipairs({ 'one', 'two', 'three' }) do
      nodes[10 + i] = '<< /Type /Page /Resources << /Font << /F1 3 0 R >> >> /Contents ' .. (20 + i) .. ' 0 R >>'
      nodes[20 + i] = stream('BT /F1 12 Tf (page ' .. word .. ') Tj ET')
    end

    objs[2], nodes[2] = nodes[2], nil

    return text_of(pdf.process(build(objs, nodes), nil, {}))
  end

  test("Nodes that share their kids give each page once", function()
    assert_equal('page one\n\fpage two\n\fpage three\n', tree({
      [2] = '<< /Type /Pages /Kids [31 0 R 32 0 R 33 0 R] >>',
      [31] = '<< /Type /Pages /Kids 40 0 R >>',
      [32] = '<< /Type /Pages /Kids 40 0 R >>',
      [33] = '<< /Type /Pages /Kids [11 0 R 13 0 R] >>',
      [40] = '[11 0 R 12 0 R]',
    }))
  end)

  test("Kids that are too deep in one branch are found in another one", function()
    local nodes = {
      [2] = '<< /Type /Pages /Kids [100 0 R 50 0 R] >>',
      [50] = '<< /Type /Pages /Kids 40 0 R >>',
      [40] = '[11 0 R 12 0 R 13 0 R]',
    }

    -- The last node of the chain is the last one that is walked to
    for i = 0, 30 do
      nodes[100 + i] = string.format('<< /Type /Pages /Kids [%d 0 R] >>', 101 + i)
    end

    nodes[130] = '<< /Type /Pages /Kids 40 0 R >>'
    assert_equal('page one\n\fpage two\n\fpage three\n', tree(nodes))
  end)

  test("A shared array of kids is walked once", function()
    local nodes = {}
    local kids = {}

    for i = 1, 16000 do
      nodes[99 + i] = '<< /Kids 40 0 R >>'
      kids[i] = string.format('%d 0 R', 99 + i)
    end

    nodes[2] = '<< /Type /Pages /Kids [' .. table.concat(kids, ' ') .. ' 11 0 R] >>'
    nodes[40] = '[' .. string.rep('30 0 R ', 36000) .. ']'
    nodes[30] = '<< /Type /Pages >>'
    local saved = pdf.config.max_pdf_objects
    pdf.config.max_pdf_objects = 20000
    local text = tree(nodes)
    pdf.config.max_pdf_objects = saved
    assert_equal('page one\n', text)
  end)
end)
