-- Key templates of lua_redis (`expand_keys`): the variables of the scan
-- identity

context("Redis key templates and the scan identity", function()
  local rspamd_task = require "rspamd_task"
  local lua_redis = require "lua_redis"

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

  test("Every identity variable of a resolved scan", function()
    with_resolver(function(_, ctx)
      return { status = 'resolved', tenant = 'unit-tenant', account = ctx.account }
    end, function()
      local task = load_task()
      task:set_recipients('smtp', { { user = 'Rcpt+tag', domain = 'Example.com' } })

      local key, unset = lua_redis.expand_key(task,
          'rs:${tenant}:${lane}:${account}:${account_domain}')
      assert_equal('rs:unit-tenant:inbound:rcpt@example.com:example.com', key)
      assert_nil(unset)

      -- The short form and any case of the name
      key, unset = lua_redis.expand_key(task, 'rs:$tenant:${TENANT}:${Lane}')
      assert_equal('rs:unit-tenant:unit-tenant:inbound', key)
      assert_nil(unset)
      task:destroy()
    end)
  end)

  test("An unset tenant is never the word tenant and never default", function()
    local task = load_task()
    task:set_recipients('smtp', { { user = 'rcpt', domain = 'example.com' } })

    local key, unset = lua_redis.expand_key(task, 'rs:set:t:${tenant}:${lane}')
    assert_equal('rs:set:t::inbound', key)
    assert_rspamd_table_eq({ expect = { 'tenant' }, actual = unset })

    key, unset = lua_redis.expand_key(task, 'rs:$tenant')
    assert_equal('rs:', key)
    assert_rspamd_table_eq({ expect = { 'tenant' }, actual = unset })
    task:destroy()
  end)

  test("An unset account and its domain", function()
    local task = load_task()

    -- No envelope: no account
    local key, unset = lua_redis.expand_key(task,
        'rs:set:a:${account}|${account_domain}|${tenant}|${account}')
    assert_equal('rs:set:a:|||', key)
    -- Each name once, in the order of the template
    assert_rspamd_table_eq({ expect = { 'account', 'account_domain', 'tenant' }, actual = unset })
    task:destroy()

    -- A login that is not a mailbox: an account with no domain
    task = load_task()
    task:set_user('BobSmith')
    key, unset = lua_redis.expand_key(task, 'rs:${lane}:${account}:${account_domain}')
    assert_equal('rs:outbound:bobsmith:', key)
    assert_rspamd_table_eq({ expect = { 'account_domain' }, actual = unset })
    task:destroy()
  end)

  test("A scan that is not resolved has no tenant in its keys", function()
    for _, status in ipairs({ 'unresolved', 'cross', 'ambiguous', 'error' }) do
      with_resolver(function()
        return { status = status, n_tenants = status == 'cross' and 2 or nil }
      end, function()
        local task = load_task()
        task:set_recipients('smtp', { { user = 'rcpt', domain = 'example.com' } })

        local key, unset = lua_redis.expand_key(task, 't:${tenant}:a:${account}')
        assert_equal('t::a:', key, status)
        assert_rspamd_table_eq({ expect = { 'tenant', 'account' }, actual = unset })
        task:destroy()
      end)
    end
  end)

  test("The other variables expand as they did", function()
    local task = load_task()
    task:set_from('smtp', { user = 'sender', domain = 'example.org' })
    task:set_from_ip('192.0.2.1')

    local key, unset = lua_redis.expand_key(task, '${ip}.${from_domain}:$from')
    assert_equal('192.0.2.1.example.org:sender@example.org', key)
    assert_nil(unset)

    -- A key with no variable
    key, unset = lua_redis.expand_key(task, 'plain:key')
    assert_equal('plain:key', key)
    assert_nil(unset)
    task:destroy()

    -- An unset or unknown variable that is not of the identity keeps its
    -- historic expansion (the bare name) and is reported
    task = load_task()
    key, unset = lua_redis.expand_key(task, 'x:${from}:${nosuchvar}:${lane}')
    assert_equal('x:from:nosuchvar:inbound', key)
    assert_rspamd_table_eq({ expect = { 'from', 'nosuchvar' }, actual = unset })
    task:destroy()
  end)

  test("An empty value is no value: the null sender", function()
    local task = load_task()
    -- `MAIL FROM:<>` as the SMTP parser leaves it
    task:set_from('smtp', { user = '', domain = '', addr = '' })

    -- What the template is given for such a sender
    local from = task:get_from('smtp')[1]
    assert_equal('', from.addr)
    assert_equal('', from.domain)

    -- The expansion is the historic one, and the variables are reported
    local key, unset = lua_redis.expand_key(task, 'rs:set:s:${from_domain}')
    assert_equal('rs:set:s:', key)
    assert_rspamd_table_eq({ expect = { 'from_domain' }, actual = unset })

    key, unset = lua_redis.expand_key(task, 'k:${from}:${from_domain}:$from:${lane}')
    assert_equal('k::::inbound', key)
    assert_rspamd_table_eq({ expect = { 'from', 'from_domain' }, actual = unset })
    task:destroy()
  end)

  test("The variables of a template are known without a task", function()
    local names, unknown = lua_redis.key_variables('rs:set:t:${tenant}:${Lane}:$tenant:${account_domain}')
    assert_rspamd_table_eq({ expect = { 'tenant', 'lane', 'account_domain' }, actual = names })
    assert_nil(unknown)

    names, unknown = lua_redis.key_variables('rs:${tennant}:${ip}:$nosuchvar:${tennant}')
    assert_rspamd_table_eq({ expect = { 'tennant', 'ip', 'nosuchvar' }, actual = names })
    assert_rspamd_table_eq({ expect = { 'tennant', 'nosuchvar' }, actual = unknown })

    names, unknown = lua_redis.key_variables('plain:key')
    assert_rspamd_table_eq({ expect = {}, actual = names })
    assert_nil(unknown)

    -- Every variable that expand_key reports as known to have no value for a
    -- task with nothing in it is a variable here
    for _, name in ipairs({ 'principal_recipient', 'principal_recipient_domain', 'ip', 'from',
                            'from_domain', 'from_domain_or_helo_domain', 'mime_from',
                            'mime_from_domain', 'smtp_from', 'esld_from_domain', 'tenant',
                            'account', 'account_domain', 'lane' }) do
      names, unknown = lua_redis.key_variables('k:${' .. name .. '}')
      assert_rspamd_table_eq({ expect = { name }, actual = names })
      assert_nil(unknown, name)
    end
  end)
end)
