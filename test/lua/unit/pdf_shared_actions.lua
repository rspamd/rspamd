-- Objects can share their actions, and actions their scripts

context("PDF actions that objects share", function()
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

  local cryptobox_hash = require "rspamd_cryptobox_hash"
  local script = string.rep('app.alert("hello"); ', 1000)

  test("Additional actions that objects share are read once", function()
    local objs = {
      '<</Type /Catalog /Pages 2 0 R>>',
      '<</Type /Pages /Kids [] /Count 0>>',
      stream(script),
      '<</O <</S /JavaScript /JS 3 0 R>> /C <</S /JavaScript /JS (' .. string.rep('other(1); ', 100) .. ')>>>>',
      '<</O <</S /JavaScript /JS (' .. string.rep('third(1); ', 100) .. ')>>>>',
    }

    for _ = 1, 300 do
      objs[#objs + 1] = '<</Type /Annot /AA 4 0 R>>'
    end

    objs[#objs + 1] = '<</Type /Annot /AA 5 0 R>>'

    local res, n = count_calls(cryptobox_hash, 'create', function()
      return pdf.process(build(objs), nil, {})
    end)
    assert_true(res.scripts)
    assert_equal(3, #res.fuzzy_hashes)
    assert_equal(3, n)
  end)

  test("A script that actions share is read once", function()
    local objs = {
      '<</Type /Catalog /Pages 2 0 R /OpenAction 4 0 R>>',
      '<</Type /Pages /Kids [] /Count 0>>',
      stream(script),
    }

    for i = 1, 300 do
      objs[#objs + 1] = '<</Type /Action /S /JavaScript /JS 3 0 R>>'
      objs[#objs + 1] = '<</S /JavaScript /JS 3 0 R>>'
      objs[#objs + 1] = '<</Type /Annot /A <</S /JavaScript /JS 3 0 R>>>>'
      -- The same bytes in another string are the same script
      objs[#objs + 1] = i == 1 and '<</Type /Action /S /JavaScript /JS (' .. script:gsub('[()]', '\\%0') .. ')>>' or nil
    end

    local res, n = count_calls(cryptobox_hash, 'create', function()
      return pdf.process(build(objs), nil, {})
    end)
    assert_true(res.scripts)
    assert_true(res.openaction)
    assert_equal(1, #res.fuzzy_hashes)
    assert_equal(2, n)

    local with_js = 0

    for _, obj in ipairs(res.objects) do
      if obj.js then
        assert_equal(tostring(rspamd_text.fromstring(script):oneline()), tostring(obj.js.data))
        with_js = with_js + 1
      end
    end

    assert_equal(601, with_js)
  end)

  test("A program name that actions share is read once", function()
    local objs = {
      '<</Type /Catalog /Pages 2 0 R /OpenAction 4 0 R>>',
      '<</Type /Pages /Kids [] /Count 0>>',
      '(cmd.exe ' .. string.rep('x', 1000) .. ')',
    }

    for _ = 1, 100 do
      objs[#objs + 1] = '<</Type /Action /S /Launch /F 3 0 R>>'
      objs[#objs + 1] = '<</Type /Action /S /Launch /Win <</F (another.exe)>>>>'
    end

    local res = pdf.process(build(objs), nil, {})
    assert_true(res.launch)

    local first, another

    for _, obj in ipairs(res.objects) do
      if obj.launch then
        if #obj.launch > 100 then
          first = first or obj.launch
          assert_true(rawequal(first, obj.launch))
          assert_equal('cmd.exe ' .. string.rep('x', 1000), tostring(obj.launch))
        else
          another = another or obj.launch
          assert_true(rawequal(another, obj.launch))
          assert_equal('another.exe', tostring(obj.launch))
        end
      end
    end

    assert_not_nil(first)
    assert_not_nil(another)
  end)
end)
