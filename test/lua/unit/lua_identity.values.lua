-- Values of the identity directory: what a backend stores under a key and
-- what is made of it

context("Identity directory values", function()
  local values = require "lua_identity.values"

  local function flags_of(entry)
    local list = {}
    for name in pairs(entry.flags) do
      list[#list + 1] = name
    end
    table.sort(list)
    return table.concat(list, ',')
  end

  test("A bare string is a tenant id", function()
    local e = values.parse('d', 'example.com', 'acme')
    assert_equal('acme', e.tenant)
    assert_nil(e.account)
    assert_nil(e.apply)
    assert_equal('', flags_of(e))
    -- Spaces around are not a part of it
    e = values.parse('d', 'example.com', '  acme \r\n')
    assert_equal('acme', e.tenant)
  end)

  test("A bad tenant id is refused", function()
    for _, bad in ipairs({ '', '   ', 'Acme', 'ac me', '-acme', 'default', string.rep('a', 65),
                           'acme.org', 'acme,other' }) do
      local e, why = values.parse('d', 'example.com', bad)
      assert_nil(e, 'an entry for ' .. string.format('%q', bad))
      assert_equal('string', type(why))
    end
    local e, why = values.parse('d', 'example.com', 'default')
    assert_nil(e)
    assert_equal('reserved tenant id', why)
  end)

  test("An object in JSON", function()
    local e = values.parse('a', 'user@example.com',
        '{"tenant": "acme", "account": "real@example.com", "flags": ["disabled"], ' ..
            '"apply": {"actions": {"reject": 20}}}')
    assert_equal('acme', e.tenant)
    assert_equal('real@example.com', e.account)
    assert_equal('disabled', flags_of(e))
    assert_equal(20, e.apply.actions.reject)
  end)

  test("An object that is a table already", function()
    local apply = { symbols_disabled = { 'A' } }
    local e = values.parse('d', 'example.com',
        { tenant = 'acme', flags = { 'subdomains', 'no_addrs' }, apply = apply })
    assert_equal('acme', e.tenant)
    assert_equal('no_addrs,subdomains', flags_of(e))
    assert_equal(apply, e.apply)
  end)

  test("Every field is optional but one must be there", function()
    assert_equal('real@example.com', values.parse('a', 'alias@example.com',
        '{"account": "real@example.com"}').account)
    assert_equal('ambiguous', flags_of(values.parse('d', 'example.com', '{"flags": ["ambiguous"]}')))
    assert_equal(1, values.parse('d', 'example.com', '{"apply": {"x": 1}}').apply.x)

    local e, why = values.parse('d', 'example.com', '{}')
    assert_nil(e)
    assert_equal('empty object', why)
    e, why = values.parse('d', 'example.com', {})
    assert_nil(e)
    assert_equal('empty object', why)
    e, why = values.parse('d', 'example.com', '{"flags": []}')
    assert_nil(e)
    assert_equal('empty object', why)
  end)

  test("Every known flag, and no other", function()
    local e = values.parse('ip', '192.0.2.1',
        '{"tenant":"acme","flags":["disabled","ambiguous","no_addrs","subdomains","exclusive"]}')
    assert_equal('ambiguous,disabled,exclusive,no_addrs,subdomains', flags_of(e))

    local why
    e, why = values.parse('d', 'example.com', '{"tenant":"acme","flags":["disabled","bogus"]}')
    assert_nil(e)
    assert_equal('unknown flag (bogus)', why)
    e, why = values.parse('d', 'example.com', '{"tenant":"acme","flags":"disabled"}')
    assert_nil(e)
    assert_equal('flags is not a list', why)
    e, why = values.parse('d', 'example.com', '{"tenant":"acme","flags":{"disabled":true}}')
    assert_nil(e)
    assert_equal('flags is not a list', why)
    e = values.parse('d', 'example.com', '{"tenant":"acme","flags":[1]}')
    assert_nil(e)
  end)

  test("A value never names a settings id", function()
    for _, field in ipairs({ 'settings_id', 'profile', 'id' }) do
      local e, why = values.parse('d', 'example.com',
          string.format('{"tenant":"acme","%s":"outbound"}', field))
      assert_nil(e)
      assert_equal(string.format('names a settings id (%s)', field), why)

      e, why = values.parse('d', 'example.com',
          string.format('{"tenant":"acme","apply":{"%s":"outbound"}}', field))
      assert_nil(e)
      assert_equal(string.format('apply names a settings id (%s)', field), why)

      e, why = values.parse('d', 'example.com', { tenant = 'acme', [field] = 'outbound' })
      assert_nil(e)
      assert_equal(string.format('names a settings id (%s)', field), why)
    end
  end)

  test("Unknown fields and wrong types are refused", function()
    local cases = {
      { '{"tenant":"acme","owner":"x"}', 'unknown field (owner)' },
      { '{"tenant":"Acme"}', 'bad tenant id' },
      { '{"tenant":"default"}', 'reserved tenant id' },
      { '{"tenant":7}', 'not a string' },
      { '{"tenant":"acme","account":""}', 'bad account' },
      { '{"tenant":"acme","account":7}', 'bad account' },
      { '{"tenant":"acme","account":"a\\nb"}', 'bad account' },
      { '{"tenant":"acme","account":"' .. string.rep('a', 513) .. '"}', 'bad account' },
      { '{"tenant":"acme","apply":"x"}', 'apply is not an object' },
      { '{"tenant":"acme","apply":[1,2]}', 'apply is not an object' },
    }
    for _, case in ipairs(cases) do
      local e, why = values.parse('d', 'example.com', case[1])
      assert_nil(e, 'an entry for ' .. case[1])
      assert_equal(case[2], why)
    end
  end)

  test("Broken text is refused", function()
    local e, why = values.parse('d', 'example.com', '{"tenant":"acme"')
    assert_nil(e)
    assert_match('^bad JSON', why)
    e = values.parse('d', 'example.com', '{"tenant":')
    assert_nil(e)
    e, why = values.parse('d', 'example.com', string.rep('a', 70000))
    assert_nil(e)
    assert_equal('too long', why)
    e, why = values.parse('d', 'example.com', 42)
    assert_nil(e)
    assert_equal('neither a string nor an object', why)
    e, why = values.parse('d', 'example.com', true)
    assert_nil(e)
    assert_equal('neither a string nor an object', why)
    e, why = values.parse('d', 'example.com', { 'acme' })
    assert_nil(e)
    assert_equal('not an object', why)
  end)

  test("JSON is data: nothing in it is executed or included", function()
    local e = values.parse('d', 'example.com', '{.include "/etc/passwd"\n"tenant":"acme"}')
    if e then
      -- A macro is a comment for this parser
      assert_equal('acme', e.tenant)
      assert_nil(e.apply)
    end
  end)

  test("The value of a tenant key belongs to that tenant", function()
    assert_equal('acme', values.parse('t', 'acme', 'acme').tenant)
    assert_equal('acme', values.parse('t', 'acme', '{"apply":{"x":1}}').tenant)
    assert_equal('acme', values.parse('t', 'acme', '{"tenant":"acme","flags":["disabled"]}').tenant)

    local e, why = values.parse('t', 'acme', 'other')
    assert_nil(e)
    assert_equal('tenant differs from the key', why)
    e, why = values.parse('t', 'acme', '{"tenant":"other"}')
    assert_nil(e)
    assert_equal('tenant differs from the key', why)
  end)

  test("An invalid value is an ambiguous entry and nothing else", function()
    local e = values.invalid('bad tenant id')
    assert_equal('ambiguous', flags_of(e))
    assert_equal('bad tenant id', e.invalid)
    assert_nil(e.tenant)
    assert_nil(e.account)
    assert_nil(e.apply)
  end)

  test("Entries are compared by what they say", function()
    local function p(raw)
      return values.parse('d', 'example.com', raw)
    end
    assert_true(values.equal(p('acme'), p('{"tenant":"acme"}')))
    assert_true(values.equal(p('{"tenant":"acme","flags":["disabled","subdomains"]}'),
        p('{"flags":["subdomains","disabled"],"tenant":"acme"}')))
    assert_true(values.equal(p('{"tenant":"acme","apply":{"a":{"b":[1,2]}}}'),
        p('{"tenant":"acme","apply":{"a":{"b":[1,2]}}}')))
    assert_false(values.equal(p('acme'), p('other')))
    assert_false(values.equal(p('acme'), p('{"tenant":"acme","account":"a@example.com"}')))
    assert_false(values.equal(p('acme'), p('{"tenant":"acme","flags":["disabled"]}')))
    assert_false(values.equal(p('acme'), p('{"tenant":"acme","apply":{"a":1}}')))
    assert_false(values.equal(p('{"tenant":"acme","apply":{"a":1}}'),
        p('{"tenant":"acme","apply":{"a":2}}')))
    assert_false(values.equal(p('{"tenant":"acme","apply":{"a":1}}'),
        p('{"tenant":"acme","apply":{"a":1,"b":2}}')))
    assert_false(values.equal(p('acme'), values.invalid('x')))
    assert_true(values.equal(values.invalid('x'), values.invalid('x')))
  end)
end)
