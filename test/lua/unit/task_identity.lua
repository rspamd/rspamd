-- task:get_identity() on tasks that are built from Lua: they never pass the
-- connect stage, so the identity is resolved by the first call, from what is
-- known at that moment, and sealed

context("Task identity", function()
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

  local all_flags = { 'authoritative', 'multi_account', 'disabled', 'sender_mismatch', 'sealed' }

  test("A task with no envelope has an implicit inbound identity", function()
    local task = load_task()
    local id = task:get_identity()

    assert_equal('table', type(id))
    assert_equal('implicit', id.status)
    assert_equal('implicit', id.source)
    assert_equal('inbound', id.lane)
    assert_nil(id.tenant)
    -- The recipients of the headers are never used
    assert_nil(id.account)
    assert_nil(id.connector)
    assert_equal(0, id.n_tenants)
    assert_equal(0, id.n_unowned)
    assert_equal('table', type(id.flags))
    for _, f in ipairs(all_flags) do
      assert_equal(f == 'sealed', id.flags[f], 'flag ' .. f)
    end
    task:destroy()
  end)

  test("The account is the first envelope recipient in canonical form", function()
    local task = load_task()
    task:set_recipients('smtp', {
      { user = 'First.Last+tag', domain = 'GMail.com' },
      { user = 'second', domain = 'example.com' },
    })
    local id = task:get_identity()

    assert_equal('inbound', id.lane)
    assert_equal('firstlast@gmail.com', id.account)
    assert_equal('implicit', id.status)
    assert_nil(id.tenant)
    -- Nothing is rewritten: the address is still the one that was set
    assert_equal('First.Last+tag@GMail.com', task:get_recipients('smtp')[1].addr)
    task:destroy()
  end)

  test("A user makes the identity outbound and gives the account", function()
    local task = load_task()
    task:set_recipients('smtp', { { user = 'rcpt', domain = 'example.net' } })
    task:set_user('Some.User+box@Example.COM')
    local id = task:get_identity()

    assert_equal('outbound', id.lane)
    assert_equal('some.user@example.com', id.account)
    assert_equal('implicit', id.status)
    task:destroy()
  end)

  test("A user name that is not an address is lowercased", function()
    local task = load_task()
    task:set_user('Cool User Name')
    local id = task:get_identity()

    assert_equal('outbound', id.lane)
    assert_equal('cool user name', id.account)
    task:destroy()
  end)

  test("The identity is sealed by the first call", function()
    local task = load_task()
    task:set_recipients('smtp', { { user = 'first', domain = 'example.com' } })
    local before = task:get_identity()

    assert_true(before.flags.sealed)
    assert_equal('first@example.com', before.account)

    -- Later changes of the task do not reach it
    task:set_user('late@example.com')
    task:set_recipients('smtp', { { user = 'other', domain = 'example.org' } }, 'rewrite')
    local after = task:get_identity()

    assert_equal('inbound', after.lane)
    assert_equal('first@example.com', after.account)
    task:destroy()
  end)

  test("The returned table is a copy", function()
    local task = load_task()
    task:set_recipients('smtp', { { user = 'first', domain = 'example.com' } })
    local id = task:get_identity()

    id.tenant = 'forged'
    id.account = 'forged@example.com'
    id.lane = 'outbound'
    id.flags.authoritative = true

    local again = task:get_identity()
    assert_nil(again.tenant)
    assert_equal('first@example.com', again.account)
    assert_equal('inbound', again.lane)
    assert_false(again.flags.authoritative)
    task:destroy()
  end)

  test("The address as it was received counts after an alias rewrite", function()
    local task = load_task()
    task:set_recipients('smtp', { { user = 'alias+tag', domain = 'example.com' } })
    -- What the aliases rewrite does: the old address is kept as the original
    task:set_recipients('smtp', { { user = 'target', domain = 'example.net' } }, 'alias')
    local id = task:get_identity()

    assert_equal('alias@example.com', id.account)
    task:destroy()
  end)

  -- Runs body with a resolver set and always removes it: the configuration
  -- is shared by every unit test
  local function with_resolver(resolver, body)
    rspamd_config:set_identity_resolver(resolver)
    local ok, err = pcall(body)
    rspamd_config:set_identity_resolver(nil)
    if not ok then
      error(err, 0)
    end
  end

  test("A resolver answers for a task built from Lua", function()
    local seen
    with_resolver(function(_, ctx, done)
      seen = { lane = ctx.lane, account = ctx.account, sync = ctx.sync, done = type(done),
               connector = ctx.connector, trust_user = ctx.trust.user }
      return { status = 'resolved', tenant = 'unit-tenant', account = ctx.account,
               source = 'rcpt_domain', flags = { 'authoritative' } }
    end, function()
      local task = load_task()
      task:set_recipients('smtp', { { user = 'Rcpt+tag', domain = 'Example.com' } })
      local id = task:get_identity()

      assert_equal('resolved', id.status)
      assert_equal('unit-tenant', id.tenant)
      assert_equal('rcpt@example.com', id.account)
      assert_equal('rcpt_domain', id.source)
      assert_equal('inbound', id.lane)
      assert_true(id.flags.authoritative)
      assert_true(id.flags.sealed)
      -- The task cannot wait and the resolver is told so
      assert_equal(true, seen.sync)
      assert_equal('inbound', seen.lane)
      assert_equal('rcpt@example.com', seen.account)
      assert_equal('function', seen.done)
      assert_nil(seen.connector)
      assert_equal(true, seen.trust_user)
      task:destroy()
    end)
  end)

  test("A resolver that would answer later gives an error identity", function()
    local calls = 0
    with_resolver(function()
      calls = calls + 1
      -- Nothing returned: an answer is promised for later
    end, function()
      local task = load_task()
      task:set_recipients('smtp', { { user = 'rcpt', domain = 'example.com' } })
      local id = task:get_identity()

      assert_equal('error', id.status)
      assert_nil(id.tenant)
      assert_nil(id.account)
      assert_equal('inbound', id.lane)
      assert_true(id.flags.sealed)
      -- Sealed: the resolver is not asked again
      assert_equal('error', task:get_identity().status)
      assert_equal(1, calls)
      task:destroy()
    end)
  end)

  test("A bad result and a Lua error give an error identity", function()
    for _, resolver in ipairs({
      function() return { status = 'resolved', tenant = 'Not A Tenant' } end,
      function() return { status = 'unresolved', tenant = 'acme' } end,
      function() return 'resolved' end,
      function() error('no directory') end,
    }) do
      with_resolver(resolver, function()
        local task = load_task()
        task:set_user('user@example.com')
        local id = task:get_identity()

        assert_equal('error', id.status)
        assert_nil(id.tenant)
        assert_nil(id.account)
        assert_equal('none', id.source)
        assert_equal('outbound', id.lane)
        task:destroy()
      end)
    end
  end)

  test("With the resolver removed the identity is implicit again", function()
    with_resolver(function() return { status = 'unresolved' } end, function()
      local task = load_task()
      assert_equal('unresolved', task:get_identity().status)
      task:destroy()
    end)

    local task = load_task()
    assert_equal('implicit', task:get_identity().status)
    task:destroy()
  end)

  test("The accessors give the fields of the identity", function()
    local task = load_task()
    task:set_recipients('smtp', { { user = 'First.Last+tag', domain = 'GMail.com' } })

    -- Nothing has asked for the identity yet: an accessor resolves it too
    assert_equal('firstlast@gmail.com', task:get_account())
    assert_equal('inbound', task:get_lane())
    assert_nil(task:get_tenant())

    local id = task:get_identity()
    assert_true(id.flags.sealed)
    assert_equal(id.account, task:get_account())
    assert_equal(id.lane, task:get_lane())
    task:destroy()
  end)

  test("An accessor seals the identity as get_identity does", function()
    local task = load_task()
    task:set_recipients('smtp', { { user = 'first', domain = 'example.com' } })
    assert_equal('inbound', task:get_lane())

    task:set_user('late@example.com')
    assert_equal('inbound', task:get_lane())
    assert_equal('first@example.com', task:get_account())
    task:destroy()
  end)

  test("Unset fields are nil, never a placeholder", function()
    local task = load_task()

    -- One result each, and it is nil: not 'default', not an empty string
    assert_equal(1, select('#', task:get_tenant()))
    assert_equal(1, select('#', task:get_account()))
    assert_nil(task:get_tenant())
    assert_nil(task:get_account())
    assert_equal('inbound', task:get_lane())
    task:destroy()
  end)

  test("The accessors of an outbound scan", function()
    local task = load_task()
    task:set_recipients('smtp', { { user = 'rcpt', domain = 'example.net' } })
    task:set_user('Some.User+box@Example.COM')

    assert_equal('outbound', task:get_lane())
    assert_equal('some.user@example.com', task:get_account())
    assert_nil(task:get_tenant())
    task:destroy()
  end)

  test("The accessors give what a resolver has answered", function()
    with_resolver(function(_, ctx)
      return { status = 'resolved', tenant = 'unit-tenant', account = ctx.account,
               source = 'rcpt_domain' }
    end, function()
      local task = load_task()
      task:set_recipients('smtp', { { user = 'Rcpt+tag', domain = 'Example.com' } })

      assert_equal('unit-tenant', task:get_tenant())
      assert_equal('rcpt@example.com', task:get_account())
      assert_equal('inbound', task:get_lane())
      task:destroy()
    end)

    -- A scan that is not resolved has no tenant and no account
    for _, status in ipairs({ 'unresolved', 'cross', 'ambiguous', 'error' }) do
      with_resolver(function()
        return { status = status, lane = 'unknown',
                 n_tenants = status == 'cross' and 2 or nil }
      end, function()
        local task = load_task()
        task:set_recipients('smtp', { { user = 'rcpt', domain = 'example.com' } })

        assert_nil(task:get_tenant(), status)
        assert_nil(task:get_account(), status)
        assert_equal('unknown', task:get_lane(), status)
        assert_equal(status, task:get_identity().status)
        task:destroy()
      end)
    end
  end)

  test("The shape of the identity table", function()
    local task = load_task()
    local id = task:get_identity()
    local expected = {
      lane = 'string', status = 'string', source = 'string', flags = 'table',
      n_tenants = 'number', n_unowned = 'number',
    }

    -- What is always there, and nothing else for a task with no envelope
    for k, v in pairs(id) do
      assert_equal(expected[k], type(v), 'field ' .. k)
    end
    for k in pairs(expected) do
      assert_not_nil(id[k], 'field ' .. k)
    end

    local n = 0
    for k, v in pairs(id.flags) do
      assert_equal('boolean', type(v), 'flag ' .. k)
      n = n + 1
    end
    assert_equal(#all_flags, n)
    task:destroy()

    -- The optional fields are strings when they are there
    with_resolver(function(_, ctx)
      return { status = 'resolved', tenant = 'unit-tenant', account = ctx.account }
    end, function()
      local t = load_task()
      t:set_recipients('smtp', { { user = 'rcpt', domain = 'example.com' } })
      local rid = t:get_identity()

      assert_equal('string', type(rid.tenant))
      assert_equal('string', type(rid.account))
      t:destroy()
    end)
  end)

  test("There is no setter", function()
    local task = load_task()

    assert_nil(task.set_identity)
    assert_nil(task.set_tenant)
    assert_nil(task.set_account)
    assert_nil(task.set_lane)
    task:destroy()
  end)
end)
