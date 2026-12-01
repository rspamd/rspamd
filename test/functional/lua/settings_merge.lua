-- Test symbols for settings merge functional tests

-- Basic symbol that always fires
rspamd_config:register_symbol({
  name = 'MERGE_TEST_BASIC',
  score = 1.0,
  group = 'merge_test',
  callback = function()
    return true, 'basic'
  end
})

-- Symbol with a HARD dependency on MERGE_TEST_BASIC
rspamd_config:register_symbol({
  name = 'MERGE_HARD_DEP',
  score = 1.0,
  group = 'merge_test',
  callback = function()
    return true, 'hard_dep'
  end
})
rspamd_config:register_dependency('MERGE_HARD_DEP', 'MERGE_TEST_BASIC', true)

-- Symbol with a WEAK (default) dependency on MERGE_TEST_BASIC
rspamd_config:register_symbol({
  name = 'MERGE_WEAK_DEP',
  score = 1.0,
  group = 'merge_test',
  callback = function()
    return true, 'weak_dep'
  end
})
rspamd_config:register_dependency('MERGE_WEAK_DEP', 'MERGE_TEST_BASIC')

-- Symbol in a separate group for group enable/disable tests
rspamd_config:register_symbol({
  name = 'MERGE_GROUP_SYM',
  score = 2.0,
  group = 'merge_group',
  callback = function()
    return true, 'group_sym'
  end
})

-- Another symbol in the merge_group
rspamd_config:register_symbol({
  name = 'MERGE_GROUP_SYM2',
  score = 3.0,
  group = 'merge_group',
  callback = function()
    return true, 'group_sym2'
  end
})

-- A prefilter for testing settings deps
rspamd_config:register_symbol({
  name = 'MERGE_PRE',
  score = 0.5,
  type = 'prefilter',
  priority = 9,
  group = 'merge_test',
  flags = 'empty',
  callback = function()
    return true, 'pre'
  end
})

-- Reports the custom (non-builtin) keys of the effective settings object so
-- that the functional tests can assert they survived a multi-layer merge.
-- explicit_disable keeps it running under a Settings-ID that lists symbols.
rspamd_config:register_symbol({
  name = 'MERGE_CUSTOM_KEYS',
  score = 0.0,
  type = 'postfilter',
  flags = 'nostat,explicit_disable',
  callback = function(task)
    local s = task:get_settings()

    if not s then
      return
    end

    local opts = {}

    for _, k in ipairs({ 'tenant', 'mode', 'shared' }) do
      if s[k] then
        opts[#opts + 1] = string.format('%s=%s', k, tostring(s[k]))
      end
    end

    if #opts > 0 then
      task:insert_result('MERGE_CUSTOM_KEYS', 1.0, opts)
    end
  end
})

local lua_settings = require "lua_settings"

-- Stands for a plugin other than settings.lua that collects a layer of its
-- own through the `settings_layers` task cache, before SETTINGS_CHECK runs.
-- The request header `Merge-Extra-Layer: <level>:<settings id name>` says
-- what to collect.
rspamd_config:register_symbol({
  name = 'MERGE_EXTRA_LAYER',
  type = 'prefilter',
  priority = 11, -- before SETTINGS_CHECK
  flags = 'empty,nostat,explicit_disable,ignore_passthrough',
  callback = function(task)
    local hdr = task:get_request_header('Merge-Extra-Layer')

    if not hdr then
      return
    end

    local level, id_name = tostring(hdr):match('^(%d+):(.+)$')

    if not level then
      return
    end

    local layers = task:cache_get('settings_layers') or {}
    layers[#layers + 1] = {
      level = tonumber(level),
      name = 'extra',
      settings_id = lua_settings.numeric_settings_id(id_name),
      apply = { mode = 'extra' },
    }
    task:cache_set('settings_layers', layers)
  end
})

-- Reports the name of the settings id the task ends up with
rspamd_config:register_symbol({
  name = 'MERGE_EFFECTIVE_ID',
  score = 0.0,
  type = 'postfilter',
  flags = 'nostat,explicit_disable',
  callback = function(task)
    local id = task:get_settings_id()

    if id then
      local known = lua_settings.settings_by_id(id)
      task:insert_result('MERGE_EFFECTIVE_ID', 1.0,
          known and known.name or tostring(id))
    end
  end
})
