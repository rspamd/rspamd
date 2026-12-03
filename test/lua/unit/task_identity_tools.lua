-- What the tools that ask "who would this scan be for" are made of: a task
-- that stands for a made-up client and request headers that go through the
-- trust gate. The configuration of the
-- unit tests has no connectors, so the gate is in its legacy mode here; the
-- connectors are covered by the C++ tests and by the functional suites.

context("Identity tools", function()
  local rspamd_task = require "rspamd_task"

  local function new_task()
    return rspamd_task.create(rspamd_config)
  end

  local bits = { 'identity', 'user', 'ip', 'deliver_to', 'settings' }

  test("A task of Lua is trusted for everything", function()
    local task = new_task()
    local trust = task:get_identity_trust()

    for _, bit in ipairs(bits) do
      assert_true(trust[bit], bit)
    end
    task:destroy()
  end)

  test("A made-up client of no connector", function()
    local task = new_task()

    assert_true(task:simulate_identity_peer())

    local trust = task:get_identity_trust()

    -- No assertion is taken from a stranger, in any mode
    assert_false(trust.identity)
    -- No connectors are configured: the legacy inputs are open to everyone
    for _, bit in ipairs({ 'user', 'ip', 'deliver_to', 'settings' }) do
      assert_true(trust[bit], bit)
    end
    task:destroy()
  end)

  test("A connector that is not configured", function()
    local task = new_task()
    local ok, err = task:simulate_identity_peer('nobody')

    assert_nil(ok)
    assert_equal('no connector is named `nobody`', err)
    -- The task is what it was
    assert_true(task:get_identity_trust().identity)
    assert_error(function()
      task:simulate_identity_peer({})
    end)
    task:destroy()
  end)

  test("A unix socket that no connector takes", function()
    local task = new_task()

    assert_true(task:simulate_identity_peer('(unix)'))
    assert_true(task:get_identity_trust().identity)
    assert_equal('unix', task:get_identity().connector)
    task:destroy()
  end)

  test("Not after the identity is resolved", function()
    local task = new_task()

    task:get_identity()

    local ok, err = task:simulate_identity_peer()

    assert_nil(ok)
    assert_equal('the identity of the task is resolved already', err)
    task:destroy()
  end)

  test("Request headers are read as a scan reads them", function()
    local task = new_task()

    assert_true(task:load_request_headers({
      From = 'Sender@Example.com',
      Rcpt = { 'First.Last+tag@Example.com', 'second@example.com' },
      User = 'bob@example.com',
      Helo = 'mail.example.com',
      IP = '192.0.2.1',
      ['Deliver-To'] = 'Box+x@Example.com',
      ['X-Something'] = 'kept',
      -- Neither a string nor a list of strings
      Ignored = 42,
    }))
    assert_equal('Sender@Example.com', task:get_from('smtp')[1].addr)
    assert_equal(2, #task:get_recipients('smtp'))
    assert_equal('bob@example.com', task:get_user())
    assert_equal('mail.example.com', task:get_helo())
    assert_equal('192.0.2.1', tostring(task:get_from_ip()))
    assert_equal('kept', tostring(task:get_request_header('X-Something')))
    assert_nil(task:get_request_header('Ignored'))
    assert_equal('box@example.com', task:get_principal_recipient())

    local id = task:get_identity()

    assert_equal('outbound', id.lane)
    assert_equal('bob@example.com', id.account)
    task:destroy()
  end)

  test("An assertion of a local task is taken", function()
    local task = new_task()

    assert_true(task:load_request_headers({
      Rcpt = 'user@example.com',
      ['Identity-Tenant'] = 'acme',
      ['Identity-Lane'] = 'outbound',
    }))

    local id = task:get_identity()

    assert_equal('resolved', id.status)
    assert_equal('asserted', id.source)
    assert_equal('acme', id.tenant)
    assert_equal('outbound', id.lane)
    task:destroy()
  end)

  test("An assertion of a made-up stranger is dropped at the gate", function()
    local task = new_task()

    assert_true(task:simulate_identity_peer())
    assert_true(task:load_request_headers({
      Rcpt = 'User+tag@Example.com',
      ['Identity-Tenant'] = 'acme',
      ['Identity-Lane'] = 'outbound',
      ['Identity-Connector'] = 'api',
    }))
    -- It never reaches the task: no rule can read around the gate
    assert_nil(task:get_request_header('Identity-Tenant'))

    local id = task:get_identity()

    assert_equal('implicit', id.status)
    assert_nil(id.tenant)
    assert_nil(id.connector)
    assert_equal('inbound', id.lane)
    assert_equal('user@example.com', id.account)
    task:destroy()
  end)
end)
