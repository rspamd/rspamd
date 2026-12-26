-- The members of an object stream are found by their offsets

context("PDF members of an object stream", function()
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

  local function stream(data, dict)
    return string.format('<< %s /Length %d >>\nstream\n%s\nendstream', dict or '', #data, data)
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

  -- `members` is a list of { number, offset }, where the offset can be the name
  -- of one of the `parts`, which are given as a list of { name, data }
  local function object_stream(members, parts)
    local offsets = {}
    local data = {}
    local header = {}
    local pos = 0

    for i, part in ipairs(parts) do
      offsets[part[1]] = pos
      data[i] = part[2] .. ' '
      pos = pos + #data[i]
    end

    for i, m in ipairs(members) do
      header[i] = string.format('%d %d ', m[1], offsets[m[2]] or m[2])
    end

    header = table.concat(header)

    return stream(header .. table.concat(data),
        string.format('/Type /ObjStm /N %d /First %d', #members, #header))
  end

  local function from_object_stream(members, parts)
    return pages({}, { [100] = object_stream(members, parts) })
  end

  local function member(res, number)
    for _, obj in ipairs(res.objects) do
      if obj.major == number then
        return obj.dict
      end
    end
  end

  local parts = {
    { 'a', '<< /Name /A /List [1 2 3] >>' },
    { 'b', '<< /Name /B /Text (some text) >>' },
    { 'c', '<< /Name /C /Inner << /Deep [ << /X /Y >> ] >> >>' },
  }

  -- The names in the members 201, 202 and 203, and what the last one has inside
  local function names(res)
    local out = {}

    for i = 1, 3 do
      local dict = member(res, 200 + i)
      out[i] = dict and dict.Name or '?'

      if dict and dict.Inner then
        out[i] = out[i] .. dict.Inner.Deep[1].X
      end
    end

    if res.flags.unparsed_objects or res.flags.object_errors then
      out[#out + 1] = 'errors'
    end

    return table.concat(out, ' ')
  end

  local a, b, c = { 201, 'a' }, { 202, 'b' }, { 203, 'c' }

  test("Members of an object stream are read in any order", function()
    for _, members in ipairs({ { a, b, c }, { c, b, a }, { b, a, c } }) do
      assert_equal('A B CY', names(from_object_stream(members, parts)))
    end
  end)

  test("A member is read when other pairs lead nowhere", function()
    local far = 1000000
    local members = { a, { 300, far }, b, { 301, far }, c, { 302, far } }
    assert_equal('A B CY', names(from_object_stream(members, parts)))
  end)

  test("A member is read when other pairs lead inside of it", function()
    local members = { a, { 300, 10 }, { 301, 20 }, b, { 302, 40 }, c, { 303, 75 }, { 304, 90 } }
    assert_equal('A B CY', names(from_object_stream(members, parts)))
    members = { { 300, 90 }, { 301, 75 }, { 302, 40 }, { 303, 20 }, { 304, 10 }, a, b, c }
    assert_equal('A B CY', names(from_object_stream(members, parts)))
  end)

  test("A member with white space before it is read when a pair leads into the space", function()
    local with_space = { { 'a', '  ' .. parts[1][2] }, { 'b', '\n\n' .. parts[2][2] }, parts[3] }

    for _, junk in ipairs({ 1, 2, 3 }) do
      assert_equal('A B CY', names(from_object_stream({ a, { 300, junk }, b, { 301, 40 }, c }, with_space)))
      assert_equal('A B CY', names(from_object_stream({ { 300, junk }, { 301, 40 }, a, b, c }, with_space)))
    end
  end)

  -- The value of the member 210 when a pair for the offset `at` inside of it is put
  -- before all the others (`first`), or in the order of the offsets
  local function value_of(value, at, first)
    local values = { parts[1], { 'v', value }, parts[2], parts[3] }
    local members = { a, { 210, 'v' }, b, c }

    if at then
      table.insert(members, first and 1 or 3, { 300, #parts[1][2] + 1 + at })
    end

    for _, obj in ipairs(from_object_stream(members, values).objects) do
      if obj.major == 210 then
        return tostring(obj.uncompressed)
      end
    end
  end

  test("A string is read when a pair leads inside of it", function()
    for _, value in ipairs({ '(a string)', '(with (brackets))', '<414243>' }) do
      local whole = value_of(value)
      assert_not_nil(whole)

      for i = 1, #value - 1 do
        assert_equal(whole, value_of(value, i, false))
        assert_equal(whole, value_of(value, i, true))
      end
    end
  end)

  test("A plain value ends at the next offset if the pairs are in order", function()
    -- There can be no white space between two members
    assert_equal('123', value_of('1234567', 3, false))
    assert_equal('Some', value_of('/SomeName', 5, false))

    for _, value in ipairs({ '1234567', '/SomeName', 'true', '-12.75' }) do
      for i = 1, #value - 1 do
        assert_equal(value_of(value), value_of(value, i, true))
      end
    end
  end)

  test("A member is read when others that are cut are much larger", function()
    -- They are never closed
    local large = { 'large', string.rep('[<</K ', 20000) }
    local members, all = {}, { large, parts[1], parts[2], parts[3] }

    for i = 1, 50 do
      members[i] = { 300 + i, i * 6 }
    end

    for _, offset in ipairs({ 10, 45, 80 }) do
      members[#members + 1] = { 400 + offset, #large[2] + 1 + offset }
    end

    members[#members + 1], members[#members + 2], members[#members + 3] = a, b, c
    local res = from_object_stream(members, all)
    assert_nil(res.timeout_processing)
    assert_equal('A B CY', names(res):sub(1, 6))
  end)

  test("The same bytes under many numbers are one object", function()
    local members = {}

    -- Again and again the same places, before the members and after them
    for i = 1, 300 do
      members[i] = { 1000 + i, ({ 'junk', 'a', 'b' })[i % 3 + 1] }
    end

    members[301], members[302], members[303] = a, b, c
    local with_junk = { { 'junk', '<< /Junk [' .. string.rep('[]', 1000) .. '] >>' }, parts[1], parts[2], parts[3] }
    local res = from_object_stream(members, with_junk)
    local count = 0

    for _, obj in ipairs(res.objects) do
      if obj.major > 200 then
        count = count + 1
      end
    end

    assert_equal(4, count)
    assert_equal('CY', names(res):sub(-2))
  end)

  test("An object is found by each of its numbers", function()
    local js = "app.alert('hello, this is a script');"
    local res = from_object_stream({ { 201, 'js' }, { 202, 'js' }, { 203, 'action' } }, {
      { 'js', '(' .. js .. ')' },
      { 'action', '<< /Type /Action /S /JavaScript /JS 202 0 R >>' },
    })
    assert_true(res.scripts)
    res = from_object_stream({ { 202, 'js' }, { 201, 'js' }, { 203, 'action' } }, {
      { 'js', '(' .. js .. ')' },
      { 'action', '<< /Type /Action /S /JavaScript /JS 202 0 R >>' },
    })
    assert_true(res.scripts)
  end)

  -- A member that other pairs cut, among many pairs for brackets
  for name, junk in pairs({
    ['are not closed'] = '[ ',
    ['are inside of each other'] = '[ ]',
  }) do
    for _, len in ipairs({ 10, 400 }) do
      test(string.format("A member of %s bytes is read when many pairs lead to brackets that %s", len, name), function()
        local n = 3000
        local brackets = string.rep(junk:sub(1, 2), n) .. junk:sub(3):rep(n)
        local value = string.format('<< /Name /A /Text (%s) >>', string.rep('t', len))
        local members = {}

        for i = 1, n do
          members[i] = { 1000 + i, (i - 1) * 2 }
        end

        -- The first pairs lead inside of the member, and the last one to its end
        for i = 1, 5 do
          table.insert(members, 1, { 300 + i, #brackets + 1 + i * 3 })
        end

        members[#members + 1] = { 201, 'a' }
        members[#members + 1] = { 310, #brackets + 1 + #value }

        local res = from_object_stream(members, { { 'junk', brackets }, { 'a', value } })
        assert_nil(res.timeout_processing)
        local dict = member(res, 201)
        assert_not_nil(dict)
        assert_equal('A', dict.Name)
        assert_equal(len, #tostring(dict.Text))
      end)
    end
  end

  -- Members that are inside of each other, each of them with a pair after it that leads to
  -- the end of the stream, and a member that is cut after them
  for name, junk in pairs({
    arrays = { '[', ']', 5000 },
    dictionaries = { '<</A', '>>', 5000, '/B' },
    ['arrays in strings'] = { '[(', ')]', 1000 },
  }) do
    test("A member is read after many members that are inside of each other: " .. name, function()
      local n = junk[3]
      local nested = string.rep(junk[1], n) .. (junk[4] or '') .. string.rep(junk[2], n) .. ' '
      local value = string.format('<< /Name /A /Text (%s) >>', string.rep('t', 5000))
      local data = nested:rep(3)
      local last = #data + 1 + #value + 1
      local members = {}

      for k = 0, 2 do
        for i = 0, n - 1 do
          members[#members + 1] = { 1000 + #members, k * #nested + i * #junk[1] }
          members[#members + 1] = { 900, last }
        end
      end

      members[#members + 1] = { 201, 'a' }
      members[#members + 1] = { 900, last }
      members[#members + 1] = { 310, #data + 1 + 5 }

      local res = from_object_stream(members, { { 'junk', data }, { 'a', value }, { 'last', '0' } })
      local dict = member(res, 201)
      assert_not_nil(dict)
      assert_equal('A', dict.Name)
      assert_equal(5000, #tostring(dict.Text))
      assert_nil(res.flags.decode_limit)
    end)
  end

  test("Members that are inside of each other have the same values", function()
    local outer = '<< /Name /Outer /List [ 1 (s(t)r) <4142> [2 << /Name /Inner /Last (x) >>] ] >>'
    local list = outer:find('[', 1, true) - 1
    local str = outer:find('(', 1, true) - 1
    local hex = outer:find('<41', 1, true) - 1
    local list2 = outer:find('[2', 1, true) - 1
    local inner = outer:find('<< /Name /Inner', 1, true) - 1
    local res = from_object_stream({
      { 201, 'outer' }, { 202, list }, { 203, str }, { 204, hex }, { 205, list2 }, { 206, inner },
      { 207, inner + 4 }, { 208, 'after' },
    }, { { 'outer', outer }, { 'after', '<< /Name /After >>' } })

    local function check_inner(dict)
      assert_equal('Inner', dict.Name)
      assert_equal('x', tostring(dict.Last))
    end

    local function check_list(value)
      assert_equal(4, #value)
      assert_equal(1, value[1])
      assert_equal('s(t)r', tostring(value[2]))
      assert_equal('AB', tostring(value[3]))
      assert_equal(2, value[4][1])
      check_inner(value[4][2])
    end

    assert_equal('Outer', member(res, 201).Name)
    check_list(member(res, 201).List)
    check_list(member(res, 202))
    check_inner(member(res, 205)[2])
    check_inner(member(res, 206))
    assert_equal('After', member(res, 208).Name)
  end)

  test("The time of the file ends in an object stream with many pairs", function()
    local rspamd_util = require "rspamd_util"
    local get_ticks = rspamd_util.get_ticks
    local now = 0
    local members = {}

    -- They are all for the same object, so there is nothing to parse for them
    for i = 1, 20000 do
      members[i] = { 1000 + i, 'a' }
    end

    rspamd_util.get_ticks = function()
      now = now + pdf.config.pdf_process_timeout / 100

      return now
    end

    local ok, res = pcall(from_object_stream, members, parts)
    rspamd_util.get_ticks = get_ticks
    assert_true(ok)
    assert_not_nil(res.timeout_processing)
  end)
end)
