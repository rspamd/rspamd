context("Hang blacklist Lua API", function()
  local rspamd_task = require("rspamd_task")

  test("task:get_hang_fingerprint is nil when it was not computed", function()
    local msg = [[
From: <>
To: <nobody@example.com>
Subject: test
Content-Type: text/plain

Test.
]]
    local res, task = rspamd_task.load_from_string(msg, rspamd_config)
    assert_true(res, "failed to load message")
    assert_nil(task:get_hang_fingerprint())
    task:destroy()
  end)

  test("hang_blocked symbol flag is parsed and reported", function()
    rspamd_config:register_symbol({
      name = 'HANG_BLOCKED_FLAG_TEST',
      type = 'idempotent',
      callback = function() end,
      flags = 'empty,ignore_passthrough,hang_blocked',
    })
    rspamd_config:register_symbol({
      name = 'HANG_BLOCKED_FLAG_TEST_OFF',
      type = 'idempotent',
      callback = function() end,
      flags = 'empty,ignore_passthrough',
    })

    local flags = rspamd_config:get_symbol_flags('HANG_BLOCKED_FLAG_TEST')
    assert_not_nil(flags)
    local seen = {}
    for _, f in ipairs(flags) do
      seen[f] = true
    end
    assert_true(seen.hang_blocked, "hang_blocked flag is missing")
    assert_true(seen.ignore_passthrough, "ignore_passthrough flag is missing")

    local flags_off = rspamd_config:get_symbol_flags('HANG_BLOCKED_FLAG_TEST_OFF')
    assert_not_nil(flags_off)
    for _, f in ipairs(flags_off) do
      assert_not_equal(f, 'hang_blocked')
    end
  end)
end)
