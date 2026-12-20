-- Selectors of the scan identity: `tenant`, `account`, `lane`,
-- `identity(field)` and the transform `mailbox_identity`

context("Selectors of the scan identity", function()
  local rspamd_task = require "rspamd_task"
  local lua_selectors = require "lua_selectors"
  local cfg = rspamd_config

  local msg = table.concat({
    'From: Sender <Sender+tag@Example.com>',
    'To: Header Rcpt <header-rcpt@example.com>',
    'Subject: Quoted.Local+tag@GMail.com',
    'Content-Type: text/plain',
    '',
    'Test.',
    '',
  }, '\r\n')

  local function load_task()
    local res, task = rspamd_task.load_from_string(msg, cfg)
    assert(res, "failed to load message")
    task:process_message()
    return task
  end

  -- A string for a selector that gives one value, a list for one that gives
  -- several, nil for one that gives nothing
  local function select_plain(task, selector_string, delimiter)
    local sel = lua_selectors.create_selector_closure(cfg, selector_string, delimiter)
    assert(sel, 'selector does not compile: ' .. selector_string)
    return sel(task)
  end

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

  local function resolved(_, ctx)
    return { status = 'resolved', tenant = 'unit-tenant', account = ctx.account,
             source = 'rcpt_domain', flags = { 'authoritative' } }
  end

  test("An unset tenant and an unset account produce nothing", function()
    local task = load_task()

    assert_nil(select_plain(task, 'tenant'))
    assert_nil(select_plain(task, 'account'))
    assert_nil(select_plain(task, "identity('tenant')"))
    assert_nil(select_plain(task, "identity('account')"))
    assert_nil(select_plain(task, "identity('account_domain')"))
    assert_nil(select_plain(task, "identity('connector')"))
    -- A transform after nothing is still nothing
    assert_nil(select_plain(task, 'tenant.lower'))
    assert_nil(select_plain(task, "account.prepend('a:')"))
    task:destroy()
  end)

  test("The lane is always there", function()
    local task = load_task()
    assert_equal('inbound', select_plain(task, 'lane'))
    assert_equal('inbound', select_plain(task, "identity('lane')"))
    task:destroy()

    task = load_task()
    task:set_user('user@example.com')
    assert_equal('outbound', select_plain(task, 'lane'))
    task:destroy()
  end)

  test("The account of an implicit identity", function()
    local task = load_task()
    task:set_recipients('smtp', {
      { user = 'First.Last+tag', domain = 'GMail.com' },
      { user = 'second', domain = 'example.com' },
    })

    assert_equal('firstlast@gmail.com', select_plain(task, 'account'))
    assert_equal('firstlast@gmail.com', select_plain(task, "identity('account')"))
    assert_equal('gmail.com', select_plain(task, "identity('account_domain')"))
    assert_nil(select_plain(task, 'tenant'))
    assert_equal('implicit', select_plain(task, "identity('status')"))
    assert_equal('implicit', select_plain(task, "identity('source')"))
    assert_equal('0', select_plain(task, "identity('n_tenants')"))
    assert_equal('0', select_plain(task, "identity('n_unowned')"))
    assert_equal('true', select_plain(task, "identity('sealed')"))
    assert_equal('false', select_plain(task, "identity('authoritative')"))
    assert_equal('false', select_plain(task, "identity('multi_account')"))
    assert_equal('false', select_plain(task, "identity('disabled')"))
    assert_equal('false', select_plain(task, "identity('sender_mismatch')"))
    task:destroy()
  end)

  test("An account that is a login has no domain", function()
    local task = load_task()
    task:set_user('BobSmith')

    assert_equal('bobsmith', select_plain(task, 'account'))
    assert_nil(select_plain(task, "identity('account_domain')"))
    task:destroy()
  end)

  test("A resolved identity", function()
    with_resolver(resolved, function()
      local task = load_task()
      task:set_recipients('smtp', { { user = 'Rcpt+tag', domain = 'Example.com' } })

      assert_equal('unit-tenant', select_plain(task, 'tenant'))
      assert_equal('unit-tenant', select_plain(task, "identity('tenant')"))
      assert_equal('rcpt@example.com', select_plain(task, 'account'))
      assert_equal('example.com', select_plain(task, "identity('account_domain')"))
      assert_equal('resolved', select_plain(task, "identity('status')"))
      assert_equal('rcpt_domain', select_plain(task, "identity('source')"))
      assert_equal('true', select_plain(task, "identity('authoritative')"))
      assert_equal('t:unit-tenant', select_plain(task, "tenant.prepend('t:')"))
      task:destroy()
    end)
  end)

  test("A cross tenant scan has counts and no tenant", function()
    with_resolver(function()
      return { status = 'cross', n_tenants = 2, n_unowned = 1, flags = { 'multi_account' } }
    end, function()
      local task = load_task()
      task:set_recipients('smtp', { { user = 'rcpt', domain = 'example.com' } })

      assert_nil(select_plain(task, 'tenant'))
      assert_nil(select_plain(task, 'account'))
      assert_equal('cross', select_plain(task, "identity('status')"))
      assert_equal('2', select_plain(task, "identity('n_tenants')"))
      assert_equal('1', select_plain(task, "identity('n_unowned')"))
      assert_equal('true', select_plain(task, "identity('multi_account')"))
      task:destroy()
    end)
  end)

  test("identity() takes a known field only", function()
    for _, bad in ipairs({ "identity('nosuchfield')", "identity", "identity('flags')",
                           "identity('Tenant')" }) do
      assert_nil(lua_selectors.create_selector_closure(cfg, bad), bad)
    end
  end)

  test("A combined selector with an unset tenant gives nothing", function()
    local task = load_task()
    task:set_recipients('smtp', { { user = 'rcpt', domain = 'example.com' } })

    -- No key with a hole or a placeholder in it: there is no key at all
    assert_nil(select_plain(task, "tenant;lane", ':'))
    assert_nil(select_plain(task, "id('rs');tenant;account", ':'))
    assert_equal('inbound:rcpt@example.com', select_plain(task, "lane;account", ':'))
    task:destroy()

    with_resolver(resolved, function()
      local t = load_task()
      t:set_recipients('smtp', { { user = 'rcpt', domain = 'example.com' } })

      assert_equal('rs:unit-tenant:inbound:rcpt@example.com',
          select_plain(t, "id('rs');tenant;lane;account", ':'))
      t:destroy()
    end)
  end)

  test("mailbox_identity gives the form that an account has", function()
    local task = load_task()
    task:set_recipients('smtp', {
      { user = 'First.Last+tag', domain = 'GMail.com' },
      { user = 'Second+x', domain = 'Example.COM' },
    })
    task:set_from('smtp', { user = 'Bounce+verp', domain = 'Example.ORG' })

    assert_equal(select_plain(task, 'account'),
        select_plain(task, "rcpts('smtp'):addr.first.mailbox_identity"))
    assert_rspamd_table_eq({
      expect = { 'firstlast@gmail.com', 'second@example.com' },
      actual = select_plain(task, "rcpts('smtp'):addr.mailbox_identity"),
    })
    -- Address tables are taken as they are, by their parts
    assert_rspamd_table_eq({
      expect = { 'firstlast@gmail.com', 'second@example.com' },
      actual = select_plain(task, "rcpts('smtp').mailbox_identity"),
    })
    assert_equal('bounce@example.org', select_plain(task, "from('smtp').mailbox_identity"))
    assert_equal('bounce@example.org', select_plain(task, "from('smtp'):addr.mailbox_identity"))
    -- A string from anywhere
    assert_equal('quotedlocal@gmail.com', select_plain(task, "header('Subject').mailbox_identity"))
    assert_equal('m:quotedlocal@gmail.com',
        select_plain(task, "header('Subject').mailbox_identity.prepend('m:')"))
    assert_equal('x.y@example.com', select_plain(task, "id('X.Y+Tag@Example.Com').mailbox_identity"))
    -- Nothing is rewritten
    assert_equal('First.Last+tag@GMail.com', task:get_recipients('smtp')[1].addr)
    task:destroy()
  end)

  test("mailbox_identity of what is not a mailbox", function()
    local task = load_task()
    task:set_user('Bob.Smith')

    -- No domain: the local part alone, as an account has it
    assert_equal('bob.smith', select_plain(task, 'user.mailbox_identity'))
    assert_equal(select_plain(task, 'account'), select_plain(task, 'user.mailbox_identity'))
    -- No local part: nothing
    assert_nil(select_plain(task, "id('@example.com').mailbox_identity"))
    assert_nil(select_plain(task, "id('').mailbox_identity"))
    -- No value at all
    assert_nil(select_plain(task, "header('X-No-Such-Header').mailbox_identity"))
    task:destroy()
  end)

  test("The selectors are described", function()
    local extractors = require "lua_selectors/extractors"
    local transforms = require "lua_selectors/transforms"

    for _, name in ipairs({ 'tenant', 'account', 'lane', 'identity' }) do
      assert_equal('table', type(extractors[name]), name)
      assert_equal('function', type(extractors[name].get_value), name)
      assert_equal('string', type(extractors[name].description), name)
    end
    assert_equal('function', type(transforms.mailbox_identity.process))
    assert_equal('string', type(transforms.mailbox_identity.description))
  end)
end)
