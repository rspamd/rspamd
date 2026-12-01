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

  test("There is no setter", function()
    local task = load_task()

    assert_nil(task.set_identity)
    assert_nil(task.set_tenant)
    assert_nil(task.set_account)
    assert_nil(task.set_lane)
    task:destroy()
  end)
end)
