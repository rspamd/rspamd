local rspamd_ip = require 'rspamd_ip'
local ucl = require 'ucl'
local plugins = rspamd_paths.CONFDIR .. '/../src/plugins/lua/'
local relay = rspamd_config:get_all_opt('external_relay')

if relay.enabled then
  dofile(plugins .. 'external_relay.lua')
end

dofile(plugins .. 'rbl.lua')

rspamd_config:register_symbol {
  name = 'RBL_TEST_REQUIRED',
  callback = function(task)
    if task:get_header('X-RBL-Required') then
      task:insert_result('RBL_TEST_REQUIRED', 1)
    end
  end,
}

rspamd_config:register_symbol {
  name = 'RBL_TEST_PREFILTER',
  type = 'prefilter',
  callback = function(task)
    local change = task:get_header('X-RBL-Change')

    if change == 'ip' then
      task:set_from_ip(rspamd_ip.from_string('192.0.2.2'))
    elseif change == 'white' then
      task:set_from_ip(rspamd_ip.from_string('192.0.2.3'))
    elseif change == 'disable' then
      task:disable_symbol('RBL_MIXED')
    elseif change == 'nowhite' then
      -- The switch of all whitelisting, as `symbols_disabled` has it
      task:disable_symbol('RBL_CALLBACK_WHITE')
    end
  end,
}

-- The rules are timed in every scan, so every record has the runs of the
-- checks it replays
rspamd_config:register_profiled_symbols({ groups = { 'rbl' } })

-- What a replay of the rbl checks is validated with and restored from, by
-- producer. These facts are for the replay alone: they are stored where a
-- record is made, in a DATA checkpoint, and come back with a replayed record
local replay_facts = {
  RBL_MIXED_ENVELOPE = { 'plan', 'answers', 'complete' },
  RBL_WHITE_ENVELOPE = { 'plan', 'answers', 'complete' },
  RBL_SELECTED_ENVELOPE = { 'plan', 'answers', 'complete' },
  RBL_BUDGETED_ENVELOPE = { 'plan', 'answers', 'complete', 'budget' },
  RBL_ENVELOPE_WHITE = { 'whitelist' },
}

rspamd_config:register_symbol {
  name = 'RBL_TEST_OBSERVER',
  type = 'postfilter',
  callback = function(task)
    local state = { symbols = {}, facts = {} }

    for _, symbol in ipairs(task:get_symbols_all()) do
      if symbol.name:match('^RBL_') then
        state.symbols[symbol.name] = { score = symbol.score, options = symbol.options }
      end
    end

    -- The facts each producer has in this task: 'plan,answers,complete' for
    -- a part with all of them, '' for one with none
    for producer, keys in pairs(replay_facts) do
      local stored = {}

      for _, key in ipairs(keys) do
        local value = task:get_check_fact(producer, key)

        if value ~= nil then
          stored[#stored + 1] = value == false and key .. '=false' or key
        end
      end

      state.facts[producer] = table.concat(stored, ',')
    end

    -- The profile of the rules: milliseconds, synchronous milliseconds, flags
    local profile = task:get_symbols_profile() or { names = {} }
    state.profile = {}

    for i, name in ipairs(profile.names) do
      state.profile[name] = { profile.times[i], profile.sync_times[i], profile.flags[i] }
    end

    task:set_milter_reply {
      add_headers = { ['X-RBL-Test'] = { value = ucl.to_format(state, 'json-compact'), order = -1 } },
    }
  end,
}

local policy = rspamd_config:register_symbol {
  name = 'RBL_TEST_POLICY',
  required_inputs = { 'connection', 'helo', 'sender' },
  replay_version = 1,
  callback = function(task)
    -- Replay facts of the rbl part: there in a DATA checkpoint, where this
    -- policy decides, and not in an ordinary scan
    local plan = task:get_check_fact('RBL_MIXED_ENVELOPE', 'plan')
    local answers = task:get_check_fact('RBL_MIXED_ENVELOPE', 'answers')

    if plan and answers and task:get_from('smtp')[1].user == 'reject' then
      for _, answer in pairs(answers) do
        if answer.results[1] == '127.0.0.2' then
          task:insert_result('DATA_REJECT', 1)
          break
        end
      end
    end
  end,
}

rspamd_config:register_symbol { name = 'DATA_REJECT', type = 'virtual', parent = policy }
rspamd_config:register_dependency('RBL_TEST_POLICY', 'RBL_MIXED_ENVELOPE')

rspamd_config:register_settings_id('rbl_only_virtual', {
  RBL_MIXED_HIT = true,
  RBL_TEST_OBSERVER = true,
}, nil)

rspamd_config:register_settings_id('rbl_disable_public', nil, { RBL_MIXED = true })

-- RBL_CALLBACK_WHITE is the switch of the whitelisting in settings, selected
-- with the rules or disabled. The callback of the envelope whitelist is named
-- in neither
rspamd_config:register_settings_id('rbl_select_whitelist', {
  RBL_MIXED = true,
  RBL_MIXED_HIT = true,
  RBL_WHITE = true,
  RBL_WHITE_HIT = true,
  RBL_CALLBACK_WHITE = true,
  RBL_TEST_OBSERVER = true,
}, nil)

rspamd_config:register_settings_id('rbl_disable_whitelist', nil, { RBL_CALLBACK_WHITE = true })
