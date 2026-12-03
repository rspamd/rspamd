-- The helpers of the settings plugin (lualib/plugins/settings.lua): what a
-- rule compares with the identity of a scan and with its addresses

context("Settings plugin helpers: conditions on the scan identity", function()
  local lib = require "plugins/settings"

  test("A value of the identity as an address condition sees it", function()
    local cases = {
      { 'acme', { { addr = 'acme', user = 'acme' } } },
      { 'inbound', { { addr = 'inbound', user = 'inbound' } } },
      { 'user@example.com', { { addr = 'user@example.com', user = 'user', domain = 'example.com' } } },
      -- The last `@` is the one of a mailbox
      { 'a@b@example.com', { { addr = 'a@b@example.com', user = 'a@b', domain = 'example.com' } } },
      -- No local part, no domain: not a mailbox
      { '@example.com', { { addr = '@example.com', user = '@example.com' } } },
      { 'user@', { { addr = 'user@', user = 'user@' } } },
    }

    for _, case in ipairs(cases) do
      assert_rspamd_table_eq({ expect = case[2], actual = lib.identity_value(case[1]) })
    end

    -- A scan with no tenant or no account has nothing to compare
    assert_nil(lib.identity_value(nil))
    assert_nil(lib.identity_value(''))
    assert_nil(lib.identity_value(false))
    assert_nil(lib.identity_value({}))
  end)

  test("Conditions that can match are accepted", function()
    local good = {
      { 'tenant', 'acme' },
      { 'tenant', { 'acme', 'other-1', 'x_y' } },
      { 'tenant', '/^ac/' },
      { 'tenant', 'map:tenants' },
      { 'tenant', { 'acme', '/^test-/', 'map:tenants' } },
      { 'lane', 'inbound' },
      { 'lane', { 'outbound', 'unknown' } },
      { 'lane', '/bound$/' },
      { 'account', 'user@example.com' },
      { 'account', '@example.com' },
      { 'account', 'user' },
      { 'account', { 'User@Example.com', '/@example\\.com$/', 'map:accounts' } },
    }

    for _, case in ipairs(good) do
      local ok, err = lib.check_identity_condition(case[1], case[2])
      assert_true(ok, string.format('%s: %s', case[1], tostring(err)))
    end
  end)

  test("Conditions that can never match are errors", function()
    local bad = {
      { 'tenant', 'Acme', 'cannot be a tenant' },
      { 'tenant', 'default', 'reserved' },
      { 'tenant', '@acme', 'cannot be a tenant' },
      { 'tenant', 'acme@example.com', 'cannot be a tenant' },
      { 'tenant', { 'acme', 'no good' }, '`no good` cannot be a tenant' },
      { 'tenant', string.rep('a', 65), 'cannot be a tenant' },
      { 'tenant', '/[/', 'bad regexp' },
      { 'tenant', '', 'a string is expected' },
      { 'tenant', {}, 'the list is empty' },
      { 'tenant', { 'acme', 1 }, 'a string is expected, got number' },
      { 'tenant', true, 'got boolean' },
      { 'tenant', 1, 'got number' },
      { 'lane', 'outbund', '`outbund` is not a lane' },
      { 'lane', 'Inbound', 'is not a lane' },
      { 'lane', { 'inbound', 'both' }, '`both` is not a lane (inbound, outbound, unknown)' },
      { 'lane', '/(/', 'bad regexp' },
      { 'account', '/[/', 'bad regexp' },
      { 'account', { 'a@b', {} }, 'got table' },
    }

    for _, case in ipairs(bad) do
      local ok, err = lib.check_identity_condition(case[1], case[2])
      assert_nil(ok, case[1])
      assert_not_nil(tostring(err):find(case[3], 1, true),
          string.format('%s: `%s` has no `%s`', case[1], tostring(err), case[3]))
    end
  end)

  test("Statuses of an identity_status condition", function()
    assert_rspamd_table_eq({ expect = { resolved = true }, actual = lib.parse_identity_statuses('resolved') })
    assert_rspamd_table_eq({
      expect = { cross = true, unresolved = true, ambiguous = true, error = true, implicit = true },
      actual = lib.parse_identity_statuses({ 'cross', 'unresolved', 'ambiguous', 'error', 'implicit' }),
    })

    local bad = {
      { 'Resolved', '`Resolved` is not a status' },
      { 'crossed', 'is not a status (ambiguous, cross, error, implicit, resolved, unresolved)' },
      { { 'cross', 'nope' }, '`nope` is not a status' },
      { { 'cross', 3 }, '`3` is not a status' },
      { {}, 'the list is empty' },
      { '/cross/', 'is not a status' },
      { true, 'got boolean' },
    }

    for _, case in ipairs(bad) do
      local set, err = lib.parse_identity_statuses(case[1])
      assert_nil(set)
      assert_not_nil(tostring(err):find(case[2], 1, true),
          string.format('`%s` has no `%s`', tostring(err), case[2]))
    end
  end)
end)

context("Settings plugin helpers: addresses as received and their canonical forms", function()
  local lib = require "plugins/settings"
  local rspamd_util = require "rspamd_util"

  -- The canonicaliser of rspamd with its defaults: `+` tags, gmail dots
  local function canon(addr)
    local canonical, _, user, domain = rspamd_util.mailbox_identity(addr, {})

    return canonical, user, domain
  end

  local function addr(user, domain)
    return { addr = user .. '@' .. domain, user = user, domain = domain }
  end

  -- What the plugin compares a configured value with: the whole address,
  -- `@domain` or a local part
  local function match(value, forms)
    for _, form in ipairs(forms) do
      if value == form.addr or value == '@' .. tostring(form.domain) or value == form.user then
        return true
      end
    end

    return false
  end

  test("Every address has its wire form and, if another one, its canonical form", function()
    local groups = lib.address_forms({
      addr('User+folder', 'Example.com'),
      addr('plain', 'example.com'),
      addr('First.Last+x', 'gmail.com'),
    }, canon)

    assert_equal(3, #groups)
    assert_rspamd_table_eq({
      expect = {
        { addr = 'User+folder@Example.com', user = 'User+folder', domain = 'Example.com' },
        { addr = 'user@example.com', user = 'user', domain = 'example.com' },
      },
      actual = groups[1],
    })
    -- Canonical already: one form
    assert_rspamd_table_eq({
      expect = { { addr = 'plain@example.com', user = 'plain', domain = 'example.com' } },
      actual = groups[2],
    })
    assert_equal('firstlast@gmail.com', groups[3][2].addr)
    assert_equal('firstlast', groups[3][2].user)
  end)

  test("No address, no forms; an address with no domain has one form", function()
    assert_nil(lib.address_forms(nil, canon))
    assert_nil(lib.address_forms({}, canon))
    assert_nil(lib.address_forms('user@example.com', canon))

    local calls = 0
    local groups = lib.address_forms({ { addr = '', user = '', domain = '' },
                                       { addr = 'local', user = 'local' } }, function(a)
      calls = calls + 1

      return canon(a)
    end)

    assert_equal(2, #groups)
    assert_equal(1, #groups[1])
    assert_equal(1, #groups[2])
    assert_equal(0, calls)

    -- A canonicaliser that has nothing to say
    groups = lib.address_forms({ addr('a', 'example.com') }, function()
      return nil
    end)
    assert_equal(1, #groups[1])
  end)

  test("rcpt_match: any and all", function()
    assert_equal('any', lib.parse_rcpt_match(nil))
    assert_equal('any', lib.parse_rcpt_match('any'))
    assert_equal('all', lib.parse_rcpt_match('all'))

    for _, bad in ipairs({ 'ALL', 'both', '', true, 1, {} }) do
      local mode, err = lib.parse_rcpt_match(bad)
      assert_nil(mode)
      assert_not_nil(tostring(err):find('`any` or `all` is expected', 1, true))
    end
  end)

  test("A condition matches an address by any of its forms", function()
    local tagged = lib.address_forms({ addr('user+folder', 'example.com') }, canon)

    -- The canonical form: what issue 5768 is about
    assert_true(lib.match_addresses(tagged, { 'user@example.com' }, 'any', match))
    -- The wire form is still there
    assert_true(lib.match_addresses(tagged, { 'user+folder@example.com' }, 'any', match))
    assert_true(lib.match_addresses(tagged, { 'user+folder' }, 'any', match))
    assert_true(lib.match_addresses(tagged, { 'user' }, 'any', match))
    assert_true(lib.match_addresses(tagged, { 'nobody@example.com', '@example.com' }, 'any', match))
    assert_false(lib.match_addresses(tagged, { 'other@example.com', '@example.org' }, 'any', match))
    assert_false(lib.match_addresses(tagged, {}, 'any', match))
  end)

  test("any: one recipient is enough; all: every recipient, and at least one", function()
    local groups = lib.address_forms({
      addr('a+tag', 'one.example'),
      addr('b', 'one.example'),
      addr('c', 'two.example'),
    }, canon)

    assert_true(lib.match_addresses(groups, { '@two.example' }, 'any', match))
    assert_false(lib.match_addresses(groups, { '@two.example' }, 'all', match))
    assert_false(lib.match_addresses(groups, { '@one.example' }, 'all', match))
    -- Each recipient by one of the values, and by any of its forms
    assert_true(lib.match_addresses(groups, { '@one.example', '@two.example' }, 'all', match))
    assert_true(lib.match_addresses(groups, { 'a@one.example', 'b', 'c@two.example' }, 'all', match))
    assert_false(lib.match_addresses(groups, { 'a@one.example', 'b' }, 'all', match))

    -- No recipient at all satisfies nothing
    assert_false(lib.match_addresses(nil, { '@one.example' }, 'all', match))
    assert_false(lib.match_addresses({}, { '@one.example' }, 'all', match))
    assert_false(lib.match_addresses(nil, { '@one.example' }, 'any', match))
    assert_false(lib.match_addresses(groups, {}, 'all', match))
  end)
end)
