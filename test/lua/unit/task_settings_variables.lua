-- Settings `variables` become task mempool variables. The names that the
-- core uses for scan attribution (principal recipient, per user statistics,
-- the scan identity) must not be settable this way, on either path

context("Task settings variables", function()
  local rspamd_task = require "rspamd_task"

  local msg = table.concat({
    'From: Sender <sender@example.com>',
    'To: Header <header@example.org>',
    'Subject: test',
    'Content-Type: text/plain',
    '',
    'Test.',
    '',
  }, '\r\n')

  local function load_task()
    local res, task = rspamd_task.load_from_string(msg, rspamd_config)
    assert(res, "failed to load message")
    -- The principal recipient comes from the envelope, in its canonical form
    task:set_recipients('smtp', { { user = 'First+tag', domain = 'Example.com' } })
    task:process_message()
    return task
  end

  local reserved = {
    principal_recipient = 'other@example.net',
    stat_user = 'other@example.net',
    identity_tenant = 'other',
    identity_ = 'other',
  }

  local function vars_with(extra)
    local out = {}
    for k, v in pairs(reserved) do
      out[k] = v
    end
    for k, v in pairs(extra) do
      out[k] = v
    end
    return out
  end

  -- What the task holds after the settings; helpers run outside the test
  -- environment, so the comparison is left to the test body
  local function observe(task, plain_name)
    local pool = task:get_mempool()

    return {
      principal_recipient = task:get_principal_recipient() or 'nil',
      stat_user = pool:get_variable('stat_user') or 'nil',
      identity_tenant = pool:get_variable('identity_tenant') or 'nil',
      identity_ = pool:get_variable('identity_') or 'nil',
      [plain_name] = pool:get_variable(plain_name) or 'nil',
    }
  end

  local function expected(plain_name, plain_value)
    return {
      principal_recipient = 'first@example.com',
      stat_user = 'nil',
      identity_tenant = 'nil',
      identity_ = 'nil',
      -- Not reserved: the prefix is matched literally
      [plain_name] = plain_value,
    }
  end

  test("set_settings refuses reserved variables", function()
    local task = load_task()

    -- The principal recipient is fixed with the identity of the task
    assert_equal(task:get_principal_recipient(), 'first@example.com')
    task:set_settings({
      variables = vars_with({ identityx = 'kept' }),
    })
    assert_rspamd_table_eq({
      actual = observe(task, 'identityx'),
      expect = expected('identityx', 'kept'),
    })
    task:destroy()
  end)

  test("set_settings refuses a reserved variable before the memo", function()
    local task = load_task()

    task:set_settings({
      variables = vars_with({ dkim_selector = 'sel' }),
    })
    assert_rspamd_table_eq({
      actual = observe(task, 'dkim_selector'),
      expect = expected('dkim_selector', 'sel'),
    })
    task:destroy()
  end)

  test("merged settings refuse reserved variables", function()
    local task = load_task()

    assert_true(task:merge_and_apply_settings({
      {
        level = 2,
        name = 'rule',
        settings_id = 0,
        apply = { variables = { stat_user = 'low', kept_low = 'low' } },
      },
      {
        level = 3,
        name = 'user',
        settings_id = 0,
        apply = { variables = vars_with({ kept_high = 'high' }) },
      },
    }))
    assert_rspamd_table_eq({
      actual = observe(task, 'kept_high'),
      expect = expected('kept_high', 'high'),
    })
    assert_equal(task:get_mempool():get_variable('kept_low'), 'low')
    task:destroy()
  end)
end)
