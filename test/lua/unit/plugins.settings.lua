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

  test("An account is compared in lower case, whatever the rule has written", function()
    -- The words of a condition are compared with the lowercased value of the
    -- scan: `User@Example.com` as it is written would match no account
    assert_equal('user@example.com', lib.fold_identity_condition('account', 'User@Example.com'))
    assert_equal('@example.com', lib.fold_identity_condition('account', '@Example.COM'))
    assert_equal('bob', lib.fold_identity_condition('account', 'Bob'))
    assert_rspamd_table_eq({
      expect = { 'user@example.com', '/@Example\\.com$/', 'map:Accounts' },
      actual = lib.fold_identity_condition('account',
          { 'User@Example.com', '/@Example\\.com$/', 'map:Accounts' }),
    })

    -- The list of the rule is not written to
    local spec = { 'A@B.example' }
    local folded = lib.fold_identity_condition('account', spec)
    assert_equal('A@B.example', spec[1])
    assert_equal('a@b.example', folded[1])

    -- Tenants and lanes have one spelling, which is checked and not changed
    assert_equal('acme', lib.fold_identity_condition('tenant', 'acme'))
    assert_equal('inbound', lib.fold_identity_condition('lane', 'inbound'))
    spec = { 'acme' }
    assert_true(rawequal(spec, lib.fold_identity_condition('tenant', spec)))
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

context("Settings plugin helpers: layers that come with an identity", function()
  local lib = require "plugins/settings"

  test("The consistency rule: a layer of a tenant is for that tenant only", function()
    assert_true(lib.check_layer_tenant({ actions = {} }, 'acme'))
    assert_true(lib.check_layer_tenant({ actions = {} }, nil))
    assert_true(lib.check_layer_tenant({ tenant = 'acme' }, 'acme'))
    -- The old `default` wrapper: what is inside is what gets applied
    assert_true(lib.check_layer_tenant({ default = { tenant = 'acme', actions = {} } }, 'acme'))
    assert_true(lib.check_layer_tenant({ default = { actions = {} } }, nil))
    assert_true(lib.check_layer_tenant({ tenant = 'acme', default = { tenant = 'acme' } }, 'acme'))
    -- A setting that happens to be called `default` is no wrapper
    assert_true(lib.check_layer_tenant({ default = 'text' }, 'acme'))

    local cases = {
      { { default = { tenant = 'other', actions = {} } }, 'acme',
        'it is of the tenant `other` and the scan is of the tenant `acme`' },
      { { default = { tenant = 'acme' } }, nil, 'it is of the tenant `acme` and the scan is of no tenant' },
      { { tenant = 'acme', default = { tenant = 'other' } }, 'acme', 'it is of the tenant `other`' },
      { { tenant = 'other', default = { tenant = 'acme' } }, 'acme', 'it is of the tenant `other`' },
      { { default = { tenant = 1 } }, 'acme', 'its `tenant` is a number' },
      { { tenant = 'other' }, 'acme', 'it is of the tenant `other` and the scan is of the tenant `acme`' },
      { { tenant = 'acme' }, nil, 'it is of the tenant `acme` and the scan is of no tenant' },
      { { tenant = 'Acme' }, 'acme', 'it is of the tenant `Acme`' },
      { { tenant = '' }, nil, 'the scan is of no tenant' },
      { { tenant = 1 }, 'acme', 'its `tenant` is a number' },
      { { tenant = { 'acme' } }, 'acme', 'its `tenant` is a table' },
      { { tenant = true }, 'acme', 'its `tenant` is a boolean' },
    }

    for _, case in ipairs(cases) do
      local ok, why = lib.check_layer_tenant(case[1], case[2])
      assert_false(ok)
      assert_not_nil(tostring(why):find(case[3], 1, true),
          string.format('`%s` has no `%s`', tostring(why), case[3]))
    end
  end)

  test("Directory entries: tenant layer 0, domain layer 10, mailbox layer 20", function()
    local tenant_apply = { subject = 'tenant' }
    local domain_apply = { subject = 'domain' }
    local mailbox_apply = { subject = 'mailbox' }
    local resolved = { status = 'resolved', tenant = 'acme' }

    local layers, dropped = lib.directory_layers(resolved, {
      { kind = 'd', key = 'd:acme.example', tenant = 'acme', apply = domain_apply },
      { kind = 'a', key = 'a:boss@acme.example', tenant = 'acme', apply = mailbox_apply },
    })

    assert_equal(0, #dropped)
    assert_rspamd_table_eq({
      expect = {
        { level = 'per_user', rank = 10, name = 'identity:d:acme.example', apply = domain_apply },
        { level = 'per_user', rank = 20, name = 'identity:a:boss@acme.example', apply = mailbox_apply },
      },
      actual = layers,
    })
    -- The settings of the entry itself, to be read only: no copy is made here
    assert_true(rawequal(layers[1].apply, domain_apply))

    -- What stands for the tenant as such
    for _, kind in ipairs({ 't', 'u', 'c', 'ip' }) do
      layers = lib.directory_layers(resolved, {
        { kind = kind, key = kind .. ':x', tenant = 'acme', apply = tenant_apply },
      })
      assert_equal(1, #layers)
      assert_equal(0, layers[1].rank, kind)
      assert_equal('per_user', layers[1].level)
    end

    -- A network and the domain of the sender, an outbound scan
    layers = lib.directory_layers(resolved, {
      { kind = 'ip', key = 'ip', tenant = 'acme', apply = tenant_apply },
      { kind = 'd', key = 'd:acme.example', tenant = 'acme', apply = domain_apply },
    })
    assert_equal(0, layers[1].rank)
    assert_equal('identity:ip', layers[1].name)
    assert_equal(10, layers[2].rank)

    -- An entry that names no tenant (an alias of a mailbox) is of the scan
    layers = lib.directory_layers(resolved, {
      { kind = 'a', key = 'a:sales@acme.example', apply = mailbox_apply },
    })
    assert_equal(1, #layers)
  end)

  test("Only a resolved scan gets the layers of the directory", function()
    local entries = { { kind = 'd', key = 'd:acme.example', tenant = 'acme', apply = { subject = 'x' } } }

    for _, status in ipairs({ 'implicit', 'unresolved', 'cross', 'ambiguous', 'error' }) do
      local layers, dropped = lib.directory_layers({ status = status, tenant = 'acme' }, entries)
      assert_equal(0, #layers, status)
      assert_equal(0, #dropped, status)
    end

    -- No tenant, whatever the status says
    assert_equal(0, #lib.directory_layers({ status = 'resolved' }, entries))
    assert_equal(0, #lib.directory_layers({ status = 'resolved', tenant = 'acme' }, nil))
    assert_equal(0, #lib.directory_layers({ status = 'resolved', tenant = 'acme' }, {}))
  end)

  test("Directory entries: what names another tenant is dropped", function()
    local resolved = { status = 'resolved', tenant = 'acme' }
    local layers, dropped = lib.directory_layers(resolved, {
      { kind = 'd', key = 'd:acme.example', tenant = 'acme', apply = { tenant = 'other', subject = 'foreign' } },
      { kind = 'a', key = 'a:x@acme.example', tenant = 'other', apply = { subject = 'entry' } },
      { kind = 'a', key = 'a:y@acme.example', tenant = 'acme', apply = { tenant = 'acme', subject = 'own' } },
      { kind = 'q', key = 'q:what', tenant = 'acme', apply = { subject = 'kind' } },
      { kind = 'd', key = 'd:bad.example', tenant = 'acme', apply = 'text' },
      { kind = 'a', key = 'a:z@acme.example', tenant = 'acme',
        apply = { default = { tenant = 'other', subject = 'wrapped' } } },
    })

    assert_equal(1, #layers)
    assert_equal('identity:a:y@acme.example', layers[1].name)
    assert_equal(5, #dropped)
    assert_equal('identity:a:z@acme.example', dropped[5].name)
    assert_not_nil(dropped[5].reason:find('it is of the tenant `other`', 1, true))
    assert_equal('identity:d:acme.example', dropped[1].name)
    assert_not_nil(dropped[1].reason:find('it is of the tenant `other` and the scan is of the tenant `acme`', 1, true))
    assert_not_nil(dropped[2].reason:find('the entry is of the tenant `other`', 1, true))
    assert_not_nil(dropped[3].reason:find('entries of the kind `q` carry no settings', 1, true))
    assert_not_nil(dropped[4].reason:find('not an object', 1, true))
  end)
end)

context("Settings plugin helpers: templated Redis layers", function()
  local lib = require "plugins/settings"
  local lua_redis = require "lua_redis"
  local rspamd_task = require "rspamd_task"

  local msg = table.concat({
    'From: Sender <sender@example.com>',
    'To: Header Rcpt <header-rcpt@example.com>',
    'Subject: test',
    'Content-Type: text/plain',
    '',
    'Test.',
    '',
  }, '\r\n')

  local function load_task()
    local res, task = rspamd_task.load_from_string(msg, rspamd_config)
    assert(res, "failed to load message")
    task:process_message()
    return task
  end

  local function with_resolver(resolver, body)
    rspamd_config:set_identity_resolver(resolver)
    local ok, err = pcall(body)
    rspamd_config:set_identity_resolver(nil)
    if not ok then
      error(err, 0)
    end
  end

  local spec = {
    { level = 'per_user', rank = 0, key = 'rs:set:t:${tenant}:${lane}' },
    { level = 'per_user', rank = 10, key = 'rs:set:d:${account_domain}' },
    { level = 'per_user', rank = 20, key = 'rs:set:a:${account}' },
    { level = 'config', key = 'rs:set:all' },
  }

  test("The option as the specification writes it", function()
    local layers, err = lib.parse_redis_layers(spec, lua_redis.key_variables)

    assert_nil(err)
    assert_rspamd_table_eq({
      expect = {
        { level = 'per_user', rank = 0, key = 'rs:set:t:${tenant}:${lane}',
          name = 'redis:rs:set:t:${tenant}:${lane}', owned = true },
        { level = 'per_user', rank = 10, key = 'rs:set:d:${account_domain}',
          name = 'redis:rs:set:d:${account_domain}', owned = true },
        { level = 'per_user', rank = 20, key = 'rs:set:a:${account}', name = 'redis:rs:set:a:${account}',
          owned = true },
        { level = 'config', rank = 0, key = 'rs:set:all', name = 'redis:rs:set:all', owned = false },
      },
      actual = layers,
    })

    -- The defaults, and one layer that is written without a list
    layers = lib.parse_redis_layers({ key = 'rs:${account}' }, lua_redis.key_variables)
    assert_rspamd_table_eq({
      expect = { { level = 'per_user', rank = 0, key = 'rs:${account}', name = 'redis:rs:${account}',
                   owned = true } },
      actual = layers,
    })

    -- The lane and the facts of the message say nothing about an owner
    layers = lib.parse_redis_layers({ { key = 'rs:${lane}:${ip}:${from_domain}' }, { key = 'rs:$Tenant' } },
        lua_redis.key_variables)
    assert_false(layers[1].owned)
    assert_true(layers[2].owned)

    for _, level in ipairs({ 'config', 'profile', 'rule', 'per_user', 'http' }) do
      layers = lib.parse_redis_layers({ { level = level, rank = -5, key = 'k' } }, lua_redis.key_variables)
      assert_equal(level, layers[1].level)
      assert_equal(-5, layers[1].rank)
    end
  end)

  test("What is wrong with the option is told when it is read", function()
    local bad = {
      { 'rs:${tenant}', 'a list of layers is expected, got string' },
      { true, 'got boolean' },
      { {}, 'the list of layers is empty' },
      { { level = 'per_user' }, 'a list of layers is expected' },
      { { { key = 'a' }, extra = { key = 'b' } }, 'a list of layers is expected' },
      { { 'rs:${tenant}' }, 'layer 1: an object is expected, got string' },
      { { { level = 'per_user' } }, 'layer 1: `key` is required' },
      { { { key = '' } }, 'layer 1: `key` is required' },
      { { { key = 1 } }, 'layer 1: `key` is required' },
      { { { key = 'a' }, { key = 'rs:${tenent}' } }, 'layer 2: the key `rs:${tenent}` has variables that do not exist: tenent' },
      { { { key = 'rs:$user:${nope}' } }, 'variables that do not exist: user, nope' },
      { { { key = 'a', level = 'user' } }, 'layer 1: `user` is not a level (config, http, per_user, profile, rule)' },
      { { { key = 'a', level = 3 } }, '`3` is not a level' },
      { { { key = 'a', rank = 1.5 } }, 'layer 1: `rank` must be an integer, got `1.5`' },
      { { { key = 'a', rank = '10' } }, '`rank` must be an integer' },
      { { { key = 'a', rank = 1e12 } }, '`rank` must be an integer' },
      { { { key = 'a', name = 'x' } }, 'layer 1: unknown option `name`' },
      { { { key = 'a', settings_id = 'x' } }, 'unknown option `settings_id`' },
    }

    for _, case in ipairs(bad) do
      local layers, err = lib.parse_redis_layers(case[1], lua_redis.key_variables)
      assert_nil(layers)
      assert_not_nil(tostring(err):find(case[2], 1, true),
          string.format('`%s` has no `%s`', tostring(err), case[2]))
    end
  end)

  test("A resolved scan asks for every key", function()
    local layers = lib.parse_redis_layers(spec, lua_redis.key_variables)

    with_resolver(function(_, ctx)
      return { status = 'resolved', tenant = 'unit-tenant', account = ctx.account }
    end, function()
      local task = load_task()
      task:set_recipients('smtp', { { user = 'Rcpt+tag', domain = 'Example.com' } })

      local keys, used, skipped = lib.expand_redis_layers(layers, function(key)
        return lua_redis.expand_key(task, key)
      end)

      assert_rspamd_table_eq({
        expect = {
          'rs:set:t:unit-tenant:inbound',
          'rs:set:d:example.com',
          'rs:set:a:rcpt@example.com',
          'rs:set:all',
        },
        actual = keys,
      })
      assert_equal(4, #used)
      assert_equal(0, #skipped)
      assert_true(rawequal(used[3], layers[3]))
      task:destroy()
    end)
  end)

  test("A key with a variable that has no value is never asked for", function()
    local layers = lib.parse_redis_layers(spec, lua_redis.key_variables)

    -- A scan with an account and no tenant (no directory: the implicit identity)
    local task = load_task()
    task:set_recipients('smtp', { { user = 'rcpt', domain = 'example.com' } })

    local function expand(key)
      return lua_redis.expand_key(task, key)
    end

    local keys, used, skipped = lib.expand_redis_layers(layers, expand)

    -- Neither `rs:set:t::inbound` nor `rs:set:t:tenant:inbound`
    assert_rspamd_table_eq({
      expect = { 'rs:set:d:example.com', 'rs:set:a:rcpt@example.com', 'rs:set:all' },
      actual = keys,
    })
    assert_equal(3, #used)
    assert_equal(20, used[2].rank)
    assert_equal(1, #skipped)
    assert_true(rawequal(skipped[1].layer, layers[1]))
    assert_rspamd_table_eq({ expect = { 'tenant' }, actual = skipped[1].unset })
    task:destroy()

    -- A scan with nothing: two recipients, so no account either
    with_resolver(function()
      return { status = 'cross', n_tenants = 2 }
    end, function()
      task = load_task()
      task:set_recipients('smtp', { { user = 'a', domain = 'one.example' },
                                    { user = 'b', domain = 'two.example' } })

      keys, used, skipped = lib.expand_redis_layers(layers, expand)
      assert_rspamd_table_eq({ expect = { 'rs:set:all' }, actual = keys })
      assert_equal(1, #used)
      assert_equal(3, #skipped)

      for _, key in ipairs(keys) do
        assert_nil(key:find('::', 1, true))
      end
      task:destroy()
    end)
  end)

  test("Skipping does not depend on what the expansion leaves in the key", function()
    local layers = lib.parse_redis_layers({
      { key = 'a:${tenant}' },
      { key = 'b:${ip}' },
      { key = 'c' },
    }, lua_redis.key_variables)

    -- An expander that puts a word, or nothing, where a value is missing
    local keys, used, skipped = lib.expand_redis_layers(layers, function(key)
      if key == 'a:${tenant}' then
        return 'a:', { 'tenant' }
      elseif key == 'b:${ip}' then
        return 'b:ip', { 'ip' }
      end

      return key
    end)

    assert_rspamd_table_eq({ expect = { 'c' }, actual = keys })
    assert_equal(1, #used)
    assert_equal(2, #skipped)

    -- A key that has become empty is no key
    keys = lib.expand_redis_layers(layers, function()
      return ''
    end)
    assert_equal(0, #keys)
  end)

  test("Only a scan that is somebody's asks for the keys of a tenant and of an account", function()
    local layers = lib.parse_redis_layers(spec, lua_redis.key_variables)

    -- A resolver of the configuration that gives an account to a scan it
    -- has found no owner for: every variable has a value
    local function expand(key)
      return (key:gsub('%${account}', 'x@example.com'):gsub('%${account_domain}', 'example.com')
          :gsub('%${tenant}', 'acme'):gsub('%${lane}', 'inbound'))
    end

    for _, status in ipairs({ 'unresolved', 'cross', 'ambiguous', 'error' }) do
      local keys, used, skipped = lib.expand_redis_layers(layers, expand, status)

      -- What is for every scan, and nothing else
      assert_rspamd_table_eq({ expect = { 'rs:set:all' }, actual = keys })
      assert_equal(1, #used, status)
      assert_equal(3, #skipped, status)

      for _, skip in ipairs(skipped) do
        assert_equal(status, skip.status)
        assert_equal(0, #skip.unset)
      end
    end

    for _, status in ipairs({ 'resolved', 'implicit' }) do
      local keys, _, skipped = lib.expand_redis_layers(layers, expand, status)

      assert_rspamd_table_eq({
        expect = { 'rs:set:t:acme:inbound', 'rs:set:d:example.com', 'rs:set:a:x@example.com', 'rs:set:all' },
        actual = keys,
      })
      assert_equal(0, #skipped, status)
    end

    -- A variable with no value is the reason that is told first
    local _, _, skipped = lib.expand_redis_layers(layers, function(key)
      if key:find('${tenant}', 1, true) then
        return 'rs:set:t::inbound', { 'tenant' }
      end

      return expand(key)
    end, 'unresolved')

    assert_equal(3, #skipped)
    assert_nil(skipped[1].status)
    assert_rspamd_table_eq({ expect = { 'tenant' }, actual = skipped[1].unset })
    assert_equal('unresolved', skipped[2].status)
  end)

  test("A variable that is empty is a variable with no value: the null sender", function()
    local layers = lib.parse_redis_layers({
      { rank = 10, key = 'rs:set:s:${from_domain}' },
      { rank = 20, key = 'rs:set:f:${from}' },
      { level = 'config', key = 'rs:set:all' },
    }, lua_redis.key_variables)

    local task = load_task()
    -- `MAIL FROM:<>` as the SMTP parser leaves it
    task:set_from('smtp', { user = '', domain = '', addr = '' })

    local keys, used, skipped = lib.expand_redis_layers(layers, function(key)
      return lua_redis.expand_key(task, key)
    end)

    -- Neither `rs:set:s:` nor `rs:set:f:`
    assert_rspamd_table_eq({ expect = { 'rs:set:all' }, actual = keys })
    assert_equal(1, #used)
    assert_equal(2, #skipped)
    assert_rspamd_table_eq({ expect = { 'from_domain' }, actual = skipped[1].unset })
    assert_rspamd_table_eq({ expect = { 'from' }, actual = skipped[2].unset })
    task:destroy()

    -- A sender that has an address
    task = load_task()
    task:set_from('smtp', { user = 'sender', domain = 'example.org' })
    keys = lib.expand_redis_layers(layers, function(key)
      return lua_redis.expand_key(task, key)
    end)
    assert_rspamd_table_eq({
      expect = { 'rs:set:s:example.org', 'rs:set:f:sender@example.org', 'rs:set:all' },
      actual = keys,
    })
    task:destroy()
  end)
end)
