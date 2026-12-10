local envelope = { 'connection', 'helo', 'sender', 'recipients' }

-- An envelope sender the SMTP grammar rejects never reaches the task
local function sender_user(task)
  local from = task:get_from('smtp')
  return from and from[1] and from[1].user or 'unparsed'
end

local id = rspamd_config:register_symbol {
  name = 'DATA_PRODUCER',
  required_inputs = envelope,
  replay_version = 1,
  callback = function(task)
    local sender = sender_user(task)
    task:get_mempool():set_variable('data_callback_ran', true)
    task:insert_result('DATA_PRODUCER', 1.0, sender)
    task:set_check_fact('sender', sender)
    if sender == 'reject' or sender == 'stall' then
      task:insert_result('DATA_REJECT', 1.0)
    elseif sender == 'defer' then
      task:insert_result('DATA_DEFER', 1.0)
    elseif sender == 'async' or sender == 'timeout' then
      task:add_timer(sender == 'timeout' and 0.5 or 0.05, function() end)
    end
  end,
}
for _, name in ipairs({ 'DATA_REJECT', 'DATA_DEFER' }) do
  rspamd_config:register_symbol { name = name, type = 'virtual', parent = id }
end

-- An unrelated envelope check whose lookup is never answered: the harness
-- listens on this port without accepting
local stalled_url = string.format('http://%s:%s/stalled',
    rspamd_env and rspamd_env.LOCAL_ADDR or '127.0.0.1',
    rspamd_env and rspamd_env.PORT_DUMMY_HTTP or 18080)

rspamd_config:register_symbol {
  name = 'DATA_STALLED',
  required_inputs = envelope,
  replay_version = 1,
  callback = function(task)
    if sender_user(task) == 'stall' then
      require('rspamd_http').request({
        task = task,
        url = stalled_url,
        timeout = 5.0,
        callback = function() end,
      })
    end
  end,
}

-- Needs no sender: decided at DATA whatever the client put into MAIL FROM
rspamd_config:register_symbol {
  name = 'DATA_HELO_BLOCK',
  required_inputs = { 'helo' },
  replay_version = 1,
  callback = function(task)
    if task:get_helo() == 'blocked.example.com' then
      task:insert_result('DATA_HELO_BLOCK', 1.0)
    end
  end,
}

rspamd_config:register_symbol {
  name = 'EOM_CONSUMER',
  callback = function(task)
    assert(task:get_content():len() > 0)
    local mode = task:get_mempool():get_variable('data_callback_ran', 'bool') and 'full' or 'replayed'
    assert(task:get_check_fact('DATA_PRODUCER', 'sender') == sender_user(task))
    task:set_milter_reply {
      add_headers = { ['X-Multistage-Test'] = { value = mode, order = -1 } },
    }
  end,
}
rspamd_config:register_dependency('EOM_CONSUMER', 'DATA_PRODUCER')

rspamd_config:register_symbol {
  name = 'DATA_OBSERVER',
  type = 'idempotent',
  required_inputs = envelope,
  terminal_observer = true,
  callback = function(task)
    local event = task:get_terminal_event()
    if event then
      assert(event.decision_stage == 'data' and not event.has_body)
    end
  end,
}
