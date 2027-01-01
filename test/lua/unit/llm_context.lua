-- Frequency of the sender that the user context gives to the LLM

context('LLM context: sender frequency', function()
  local lua_util = require 'lua_util'
  local compat_env = require 'compat_env'
  local rspamd_task = require 'rspamd_task'

  -- Returns the frequency that is in the prompt for each message, in order
  local function frequencies(messages)
    local stored
    local mocks = {
      lua_redis = {
        redis_make_request = function(_, _, _, _, cb, cmd, args)
          if cmd == 'SETEX' then stored = args[3] end
          cb(nil, stored)
          return true
        end,
      },
    }
    local env = setmetatable({
      require = function(name) return mocks[name] or require(name) end,
    }, { __index = _G })
    local file = lua_util.join_path(rspamd_paths.LUALIBDIR, 'llm_context.lua')
    local llm_context = assert(compat_env.loadfile(file, 't', env))()

    local opts = { enabled = true, min_messages = 0 }
    local found = {}
    for _, message in ipairs(messages) do
      local ok, task = rspamd_task.load_from_string(table.concat({
        'To: <user@example.com>',
        message.from and 'From: ' .. message.from or 'X-No-From: 1',
        'Content-Type: text/plain',
        '',
        'Hello',
        '',
      }, '\r\n'), rspamd_config)
      assert(ok, 'cannot load the message')
      task:process_message()
      task:set_from('smtp', {
        addr = message.envelope .. '@example.net',
        user = message.envelope,
        domain = 'example.net',
      })
      llm_context.fetch(task, {}, opts, function(_, _, prompt)
        found[#found + 1] = prompt:match('Current sender: (%w+)')
      end)
      llm_context.update_after_classification(task, {}, opts)
      task:destroy()
    end
    return table.concat(found, ' ')
  end

  test('the address in the From header is counted', function()
    assert_equal('new occasional occasional new known', frequencies({
      { from = 'Alice <alice@example.com>', envelope = 'bounce-1' },
      { from = 'Alice <alice@example.com>', envelope = 'bounce-2' },
      { from = 'Alice via List <Alice@Example.com>', envelope = 'bounce-3' },
      { from = 'Bob <bob@example.com>', envelope = 'bounce-3' },
      { from = 'Alice <alice@example.com>', envelope = 'bounce-4' },
    }))
  end)

  test('senders are counted after a message without a From header', function()
    assert_equal('new new occasional', frequencies({
      { envelope = 'bounce-1' },
      { from = 'Alice <alice@example.com>', envelope = 'bounce-2' },
      { from = 'Alice <alice@example.com>', envelope = 'bounce-3' },
    }))
  end)
end)
