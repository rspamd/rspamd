-- Test some UCL stuff

context("UCL manipulation", function()
  local ucl = require "ucl"

  test('UCL serializes URL userdata as a string', function()
    local pool = require('rspamd_mempool').create()
    local url = require('rspamd_url').create(pool, 'https://example.com/path')
    assert_not_nil(url)
    local encoded = ucl.to_format({ url = url }, 'json-compact')
    pool:destroy()
    assert_equal('{"url":"https://example.com/path"}', encoded)
  end)

  test('UCL still serializes text slices and empty text', function()
    local text = require('rspamd_text').fromstring('prefix hello suffix')
    local encoded = ucl.to_format({ text = text:span(8, 5), empty = text:span(1, 0) }, 'json-compact')
    local p = ucl.parser()
    assert_true(p:parse_string(encoded))
    local obj = p:get_object()
    assert_equal('hello', obj.text)
    assert_equal('', obj.empty)
  end)

  test('UCL serializes non-text userdata without reading a text layout', function()
    local file = io.tmpfile()
    local expected = tostring(file)
    local encoded = ucl.to_format({ file = file }, 'json-compact')
    file:close()
    local p = ucl.parser()
    assert_true(p:parse_string(encoded))
    assert_equal(expected, p:get_object().file)
  end)

  local parser = ucl.parser()
  local res, err = parser:parse_string('{"key":"val"}')
  assert(res)

  local reply = parser:get_object_wrapped()
  local expected = {
    key = 'ohlol',
    ololo = 'ohlol'
  }

  test("UCL transparent test: object", function()
    assert_equal(tostring(reply), '{"key":"val"}')
    assert_equal(reply:type(), 'object')
    assert_equal(reply:at('key'):unwrap(), 'val')
    reply.ololo = 'ohlol'
    reply.ololo = 'ohlol'
    reply.key = 'ohlol'
    assert_equal(reply:at('key'):unwrap(), 'ohlol')

    for k, v in reply:pairs() do
      assert_equal(expected[k], v:unwrap())
    end
  end)

  test("UCL transparent test: array", function()
    parser = ucl.parser()
    res, err = parser:parse_string('["e1","e2"]')
    assert(res)
    local ireply = parser:get_object_wrapped()

    assert_equal(tostring(ireply), '["e1","e2"]')
    assert_equal(ireply:type(), 'array')
    ireply[1] = 1
    ireply[1] = 1
    ireply[1] = 1
    ireply[1] = 1
    ireply[1] = 1
    ireply[ireply:len() + 1] = 100500
    local iexpected = { 1, "e2", 100500 }
    for k, v in ireply:ipairs() do
      assert_equal(v:unwrap(), iexpected[k])
    end
  end)

  test("UCL transparent test: concat", function()
    reply.tbl = ireply
    expected.tbl = iexpected
    for k, v in reply:pairs() do
      if type(expected[k]) == 'table' then
        for kk, vv in v:ipairs() do
          assert_equal(expected[k][kk], vv:unwrap())
        end
      else
        assert_equal(expected[k], v:unwrap())
      end
    end
  end)

  test("UCL transparent test: implicit conversion array->object", function()
    -- Assign empty table, so it'll be an array
    reply.t = {}
    assert_equal(reply.t:type(), 'array')
    -- We can convert empty table to object
    reply.t.test = 'test'
    assert_equal(reply.t:type(), 'object')
    assert_equal(reply.t.test:unwrap(), 'test')
  end)

  test("UCL untrusted parser: defaults are applied", function()
    local p = ucl.untrusted_parser()
    local limits = p:get_limits()

    assert_equal(limits.max_depth, 64)
    assert_equal(limits.max_nodes, 1000000)
    assert_equal(limits.max_alloc, 64 * 1024 * 1024)
    assert_equal(limits.max_key_length, 1024)
    assert_equal(limits.max_string_length, 16 * 1024 * 1024)
  end)

  test("UCL untrusted parser: rejects deep nesting", function()
    local p = ucl.untrusted_parser()
    local deep = string.rep('[', 1000) .. string.rep(']', 1000)
    local ok, err = p:parse_string(deep)

    assert_false(ok)
    assert_not_nil(err)
  end)

  test("UCL untrusted parser: accepts ordinary replies", function()
    local p = ucl.untrusted_parser()
    local ok = p:parse_string('{"verdict": "clean", "scores": [1, 2, 3]}')

    assert_true(ok)

    local obj = p:get_object()
    assert_equal(obj.verdict, 'clean')
    assert_equal(#obj.scores, 3)
  end)

  test("UCL untrusted parser: msgpack is bounded too", function()
    local p = ucl.untrusted_parser({ max_depth = 8 })
    -- 9 nested fixarrays, innermost holding int 1
    local deep = string.rep('\145', 9) .. '\1'
    local ok = p:parse_text(deep, 'msgpack')

    assert_false(ok)
  end)

  test("UCL untrusted parser: limits can be overridden", function()
    local p = ucl.untrusted_parser({ max_depth = 4, max_string_length = 8 })
    local limits = p:get_limits()

    -- Overridden fields change, the rest keep the untrusted defaults
    assert_equal(limits.max_depth, 4)
    assert_equal(limits.max_string_length, 8)
    assert_equal(limits.max_nodes, 1000000)

    assert_false(p:parse_string('[[[[[1]]]]]'))
  end)

  test("UCL untrusted parser: zero means unlimited", function()
    local p = ucl.untrusted_parser({ max_depth = 0 })
    local deep = string.rep('[', 2000) .. string.rep(']', 2000)

    assert_true(p:parse_string(deep))
  end)

  test("UCL parser: set_limits overlays without dropping the rest", function()
    local p = ucl.untrusted_parser()
    p:set_limits({ max_key_length = 4 })

    local limits = p:get_limits()
    assert_equal(limits.max_key_length, 4)
    assert_equal(limits.max_depth, 64)

    assert_false(p:parse_string('{"toolongkey": 1}'))
  end)

  test("UCL parser: default parser keeps the libucl defaults", function()
    local p = ucl.parser()
    local limits = p:get_limits()

    -- Only the depth guard is on by default, so existing callers are unchanged
    assert_equal(limits.max_depth, 1024)
    assert_equal(limits.max_nodes, 0)
    assert_equal(limits.max_alloc, 0)
  end)

  test("UCL parser: bad limit names are rejected", function()
    local p = ucl.parser()

    assert_false(pcall(function()
      p:set_limits({ max_dpeth = 4 })
    end))

    assert_false(pcall(function()
      p:set_limits({ max_depth = -1 })
    end))

    assert_false(pcall(function()
      p:set_limits({ max_depth = 'lots' })
    end))
  end)

  test("A wrapped object has one key and one place", function()
    local p = ucl.parser()
    assert_true(p:parse_string('{"a":{"x":1},"list":[{"y":2}],"dst":{}}'))
    local cfg = p:get_object_wrapped()

    cfg.b = cfg:at('a')
    cfg:at('dst').c = cfg:at('a')
    cfg:at('list')[2] = cfg:at('a')
    -- A table with a wrapped object in it
    assert_equal('{"t":{"x":1}}', ucl.to_format({ t = cfg:at('a') }, 'json-compact'))
    -- A copy does not see later changes
    cfg:at('a').x = 3

    assert_equal('{"a":{"x":3},"list":[{"y":2},{"x":1}],"dst":{"c":{"x":1}},"b":{"x":1}}',
        cfg:tostring('json-compact'))
  end)

  test("Binary strings are converted to Lua strings", function()
    -- {"a": "x\0yz", "b": ""} with `bin` values
    local doc = '\130\161a\196\004x\0yz\161b\196\0'
    local p = ucl.untrusted_parser()

    assert_true(p:parse_text(doc, 'msgpack'))
    local obj = p:get_object()
    assert_equal('x\0yz', obj.a)
    assert_equal('', obj.b)
  end)

  test("Nested data is converted in both directions", function()
    for _, brackets in ipairs({ { '{"a":', '}' }, { '[', ']' } }) do
      local depth = 60
      local str = brackets[1]:rep(depth) .. '1' .. brackets[2]:rep(depth)
      local p = ucl.untrusted_parser()

      assert_true(p:parse_string(str))
      assert_equal(str, ucl.to_format(p:get_object(), 'json-compact'))
    end
  end)

  test("Everything that the parser accepts by default is converted", function()
    local function roundtrip(s)
      -- No flags, to have repeated keys and not arrays
      local p = ucl.parser(0)
      assert_true(p:parse_string(s))
      return ucl.to_format(p:get_object(), 'json-compact')
    end

    local s = ('['):rep(1024) .. (']'):rep(1024)
    assert_equal(s, roundtrip(s))
    s = ('{"a":'):rep(1023) .. '{}' .. ('}'):rep(1023)
    assert_equal(s, roundtrip(s))
    -- Each level of these is an object and the values of its key
    assert_not_nil(roundtrip(('a {'):rep(1000) .. 'a = 1;' .. ('} a = 2;'):rep(999) .. '}'))
  end)

  test("Both conversions have the same limit of depth", function()
    for _, leaf in ipairs({ '', '1' }) do
      local s = ('['):rep(2048) .. leaf .. (']'):rep(2048)
      local p = ucl.untrusted_parser({ max_depth = 0 })
      assert_true(p:parse_string(s))
      assert_equal(s, ucl.to_format(p:get_object(), 'json-compact'))

      p = ucl.untrusted_parser({ max_depth = 0 })
      assert_true(p:parse_string('[' .. s .. ']'))
      assert_false(pcall(p.get_object, p))
    end

    local p = ucl.untrusted_parser({ max_depth = 0 })
    assert_true(p:parse_string(('['):rep(100000) .. (']'):rep(100000)))
    local ok, err = pcall(p.get_object, p)
    assert_false(ok)
    assert_not_nil(tostring(err):find('nested too deep', 1, true))
    assert_not_nil(p:get_object_wrapped())
  end)

  test("A table that contains itself is not converted", function()
    local t1, t2, t3 = {}, { 1, 2 }, {}
    t1.a = t1
    t2[3] = t2
    t3.a = { b = { 1, { c = t3 } }, d = 'x' }

    for _, t in ipairs({ t1, t2, t3 }) do
      assert_nil(ucl.to_format(t, 'json-compact'))
    end

    local p = ucl.parser()
    assert_true(p:parse_string('a = 1'))
    local o = p:get_object_wrapped()
    assert_false(pcall(function()
      o.a = t1
    end))
    assert_equal('{"a":1}', o:tostring())
  end)

  test("__gen_ucl gives the value to convert", function()
    local function gen(f)
      return setmetatable({}, { __gen_ucl = f })
    end
    local function json(t)
      return ucl.to_format(t, 'json-compact')
    end

    local x = gen(function(t)
      assert_equal('table', type(t))
      return { 'g' }
    end)
    assert_equal('[["g"],["g"],1]', json({ x, x, 1 }))
    assert_equal('{"a":{"b":["g"]}}', json({ a = { b = x } }))
    assert_equal('[["g"]]', json({ gen(function()
      return x
    end) }))
    assert_equal('[1]', json({ gen(true), 1 }))
    -- One that returns itself is stopped by the limit
    assert_nil(json({ gen(function(t)
      return t
    end) }))

    local e = {}
    local ok, err = pcall(json, { { 1 }, gen(function()
      error(e)
    end) })
    assert_false(ok)
    assert_true(err == e)
  end)

  test("All values of a repeated key are imported, with the key", function()
    local function parse(s)
      -- No flags, as the default ones make a plain array of a repeated key
      local p = ucl.parser(0)
      assert_true(p:parse_string(s))
      return p:get_object(), p:get_object_wrapped()
    end
    local function json(t)
      return ucl.to_format(t, 'json-compact')
    end

    local o, w = parse('a = 1; a = 2; a = 3')
    assert_equal('[1,2,3]', json(o.a))
    assert_equal('[[1,2,3],4]', json({ o.a, 4 }))
    assert_equal('{"x":[1,2,3]}', json({ x = o.a }))
    -- The same for a wrapped object
    assert_equal('[[1,2,3],4]', json({ w:at('a'), 4 }))
    assert_equal('{"x":[1,2,3]}', json({ x = w:at('a') }))

    w = select(2, parse('a = 1; a = 2; b = 3; list = [0]'))
    w.b = w:at('a')
    w.c = w:at('a')
    w:at('list')[2] = w:at('a')
    assert_rspamd_table_eq_sorted({
      actual = parse(w:tostring('config')),
      expect = { a = { 1, 2 }, b = { 1, 2 }, c = { 1, 2 }, list = { 0, { 1, 2 } } },
    })

    -- Each value is written with the key escaped
    local key = 'x = 1; y'
    o = parse(ucl.to_format(parse('{"x = 1; y": true, "x = 1; y": false}'), 'config'))
    assert_nil(o.x)
    assert_nil(o.y)
    assert_true(o[key][1])
    assert_false(o[key][2])

    assert_equal('{"a":[{"b":1},{"c":2}]}', json((parse('a { b = 1 } a { c = 2 }'))))
    assert_equal('{"x":1}', json({ [true] = { 1 }, x = 1 }))
  end)

  test("A value of a repeated key is one value when iterated", function()
    local p = ucl.parser(0)
    assert_true(p:parse_string('a = 1; a = x; a = 3; o { k = 1; k = 2 } o { m = 3 } list = [0]'))
    local w = p:get_object_wrapped()

    for _, name in ipairs({ 'pairs', 'ipairs' }) do
      local wrapped, plain = {}, {}
      local a = w:at('a')
      for _, v in a[name](a) do
        wrapped[#wrapped + 1] = v
        plain[#plain + 1] = v:unwrap()
      end
      assert_equal('[1,"x",3]', ucl.to_format(wrapped, 'json-compact'))
      assert_rspamd_table_eq({ actual = plain, expect = { 1, 'x', 3 } })
    end

    local list = w:at('list')
    for _, v in w:at('a'):ipairs() do
      list[list:len() + 1] = v
    end
    assert_equal('[0,1,"x",3]', list:tostring())

    -- But a key inside of an object has all its values
    local seen = {}
    for k, v in w:at('o'):pairs() do
      seen[k] = v
    end
    assert_equal('[1,2]', ucl.to_format(seen.k, 'json-compact'))
    assert_equal(3, seen.m:unwrap())
  end)

  test("The table of a repeated key stays one when it is stored", function()
    local p = ucl.parser(0)
    assert_true(p:parse_string('s { n = 1 } s { n = 2 }'))
    local o, w = p:get_object(), p:get_object_wrapped()
    w.x = o.s
    w.y = w:at('s')
    assert_equal('object', w:at('x'):type())
    assert_equal('object', w:at('y'):type())

    local conf = w:tostring('config'):gsub('%s+', ' ')
    assert_not_nil(conf:find('x { n = 1; } x { n = 2; }', 1, true))
    assert_not_nil(conf:find('y { n = 1; } y { n = 2; }', 1, true))
  end)

  test("Parsers and objects are released once", function()
    local p = ucl.parser()
    assert_true(p:parse_string('a = 1'))
    local o = p:get_object_wrapped()
    p:__gc()
    p:__gc()
    assert_equal('{"a":1}', o:tostring())
    assert_nil(p:get_object())
    assert_nil(p:get_object_wrapped())
    assert_false(p:parse_string('a = 1'))
    assert_false(p:validate({}))
    assert_false(pcall(p.get_limits, p))

    local ref = rawget(o, 0)
    local gc = getmetatable(ref).__gc
    gc(ref)
    gc(ref)
    assert_nil(o:tostring())
    assert_nil(o:unwrap())
    assert_equal(0, o:len())
    assert_false(pcall(o.pairs, o))
    assert_false(o:validate(o))

    p = ucl.parser()
    assert_true(p:parse_string('[1, 2]'))
    local f, it, s = p:get_object_wrapped():pairs()
    getmetatable(it).__gc(it)
    getmetatable(it).__gc(it)
    assert_nil(f(it, s))
  end)

  test("A parser can be released while its object is converted", function()
    local p = ucl.parser()
    assert_true(p:parse_string('{"a": [' .. ('{"b": 1},'):rep(20000) .. '1]}'))

    local done = false
    local function finalizer()
      if not done then
        done = true
        p:__gc()
      end
    end

    if newproxy then
      getmetatable(newproxy(true)).__gc = finalizer -- luacheck: ignore
    else
      setmetatable({}, { __gc = finalizer })
    end

    local o = p:get_object()
    assert_equal(20001, #o.a)
    assert_equal(1, o.a[20000].b)
    collectgarbage()
    assert_true(done)
  end)

  test("validate() returns one more reference to the external refs", function()
    local function wrap(s)
      local p = ucl.parser()
      assert_true(p:parse_string(s))
      return p:get_object_wrapped()
    end

    local obj, refs = wrap('{"a": 1}'), wrap('{"b": 2}')
    local function check(expect, ...)
      local res, _, out = obj:validate(...)
      assert_equal(expect, res)
      assert_equal('{"b":2}', out:tostring())
      out = nil -- luacheck: ignore
      collectgarbage()
      collectgarbage()
      assert_equal('{"b":2}', refs:tostring())
    end

    check(true, wrap('{"type": "object"}'), refs)
    check(false, wrap('{"type": "array"}'), refs)
    check(false, wrap('{"type": "object"}'), '#/none', refs)
  end)

  test("validate() tells why a schema file cannot be parsed", function()
    local p = ucl.parser()
    assert_true(p:parse_string('a = 1'))
    local res, err = p:validate('/nonexistent/schema.json')
    assert_false(res)
    assert_not_nil(err:find('cannot open file', 1, true))
  end)

  test("Objects of other types are not taken for wrapped ones or for texts", function()
    local p = ucl.parser()
    assert_true(p:parse_string('a = [1, {b = c}]'))
    local o = p:get_object_wrapped()
    local str = '{"a":[1,{"b":"c"}]}'

    assert_equal(str, ucl.to_format(o, 'json-compact'))
    assert_equal('[' .. str .. ',' .. str .. ']', ucl.to_format({ o, o }, 'json-compact'))
    assert_equal('{"x":' .. str .. '}', ucl.to_format({ x = o }, 'json-compact'))
    assert_equal('[null,1]', ucl.to_format({ p, 1 }, 'json-compact'))
    assert_false(pcall(p.parse_text, p, io.stdout))
    -- Nothing but our own userdata makes a wrapped object
    assert_not_nil(ucl.to_format({ [0] = io.stdout, x = 1 }, 'json-compact'):find('"x":1', 1, true))
    assert_nil(o.tostring({ [0] = io.stdout }))
    assert_false(pcall(o.pairs, { [0] = p }))

    local f, it = o:pairs()
    assert_false(pcall(f))
    assert_false(pcall(f, io.stdout, 1))
    assert_false(pcall(getmetatable(it).__gc, {}))

    local ref = rawget(o, 0)
    getmetatable(ref).__gc(ref)
    assert_equal('[null]', ucl.to_format({ o }, 'json-compact'))
  end)

  test("ucl.null of any copy of the module is null", function()
    local other = ucl.null
    package.loaded.ucl = nil
    local again = require "ucl"
    package.loaded.ucl = ucl
    -- The objects converted later have the one from there
    debug.getregistry()['ucl.null'] = other
    assert_equal('[null,null]', ucl.to_format({ other, again.null }, 'json-compact'))
  end)

  test("A function outlives the coroutine it was imported in", function()
    local p = ucl.parser()
    assert_true(p:parse_string('{}'))
    local o = p:get_object_wrapped()

    local threads = setmetatable({}, { __mode = 'k' })

    local function import()
      local co = coroutine.create(function()
        o.fn = function()
          return 'res'
        end
      end)
      threads[co] = true
      assert_true(coroutine.resume(co))
    end

    import()
    collectgarbage()
    collectgarbage()
    assert_not_nil(next(threads))
    assert_equal('{"fn":"res"}', o:tostring())

    -- And not longer than it is needed
    o.fn = nil
    collectgarbage()
    collectgarbage()
    assert_nil(next(threads))
  end)

  test("Tables of get_object() have a string form", function()
    -- No flags, to have a repeated key and not an array
    local p = ucl.parser(0)
    assert_true(p:parse_string('a = 1; a = 2; b = [3]'))
    local o = p:get_object()

    assert_equal('[1,2]', tostring(o.a))
    assert_equal('[3]', tostring(o.b))
    o.a = nil
    assert_equal('{"b":[3]}', tostring(o))
    o.o = o
    assert_not_nil(tostring(o):find('^table: '))
  end)

  test("A key with a NUL is not cut", function()
    local p = ucl.parser()
    assert_true(p:parse_string(ucl.to_format({ ['a\0b'] = 1, ['a\0c'] = 2, a = 3 }, 'json-compact')))
    local o = p:get_object()
    assert_equal(1, o['a\0b'])
    assert_equal(2, o['a\0c'])
    assert_equal(3, o.a)
  end)

  collectgarbage() -- To ensure we don't crash with asan
end)
