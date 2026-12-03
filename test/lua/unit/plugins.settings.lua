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
