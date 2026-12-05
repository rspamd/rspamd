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

-- The same keys of the `settings` task cache key: that is where the plugins
-- with per-scan options (`plugins { ... }` in the settings) read them from
rspamd_config:register_symbol({
  name = 'MERGE_CACHED_KEYS',
  score = 0.0,
  type = 'postfilter',
  flags = 'nostat,explicit_disable',
  callback = function(task)
    local s = task:cache_get('settings')

    if type(s) ~= 'table' then
      return
    end

    local opts = {}

    for _, k in ipairs({ 'tenant', 'mode', 'shared' }) do
      if s[k] then
        opts[#opts + 1] = string.format('%s=%s', k, tostring(s[k]))
      end
    end

    if #opts > 0 then
      task:insert_result('MERGE_CACHED_KEYS', 1.0, opts)
    end
  end
})

local lua_settings = require "lua_settings"
local rspamd_logger = require "rspamd_logger"
local ucl = require "ucl"

-- Stands for a plugin other than settings.lua that collects layers of its own
-- before SETTINGS_CHECK runs. What it collects comes from request headers:
--
-- * `Merge-Extra-Layer: <level>:<settings id name>` collects one layer with
--   that id through lua_settings.collect_layer;
-- * `Merge-Layers: <JSON array of layers>` collects each of them through
--   lua_settings.collect_layer, in the order of the array;
-- * `Merge-Legacy-Layer: <level>:<settings id name>` appends one layer to the
--   deprecated `settings_layers` task cache key, as plugins had to do before
--   lua_settings.collect_layer existed.
--
-- Nothing here applies settings: that is left to SETTINGS_APPLY.
local function parse_extra_layer(hdr)
  local level, id_name = tostring(hdr):match('^(%d+):(.+)$')

  if not level then
    return nil
  end

  return {
    level = tonumber(level),
    name = 'extra',
    settings_id = lua_settings.numeric_settings_id(id_name),
    apply = { mode = 'extra' },
  }
end

rspamd_config:register_symbol({
  name = 'MERGE_EXTRA_LAYER',
  type = 'prefilter',
  priority = 11, -- before SETTINGS_CHECK
  flags = 'empty,nostat,explicit_disable,ignore_passthrough',
  callback = function(task)
    local function collect(layer)
      local ok, err = lua_settings.collect_layer(task, layer)

      if not ok then
        rspamd_logger.errx(task, 'cannot collect the test layer: %s', err)
      end
    end

    local hdr = task:get_request_header('Merge-Extra-Layer')
    local layer = hdr and parse_extra_layer(hdr)

    if layer then
      collect(layer)
    end

    hdr = task:get_request_header('Merge-Layers')

    if hdr then
      local parser = ucl.parser()
      local res, err = parser:parse_text(tostring(hdr))

      if res then
        for _, l in ipairs(parser:get_object()) do
          collect(l)
        end
      else
        rspamd_logger.errx(task, 'cannot parse Merge-Layers: %s', err)
      end
    end

    hdr = task:get_request_header('Merge-Legacy-Layer')
    layer = hdr and parse_extra_layer(hdr)

    if layer then
      local layers = task:cache_get('settings_layers') or {}
      layers[#layers + 1] = layer
      task:cache_set('settings_layers', layers)
    end
  end
})

-- Collects a layer before the message is parsed (`Merge-Conn-Layer: <mode>`),
-- when a task has no message yet and so nothing kept in the task cache
-- survives until the prefilters
rspamd_config:register_symbol({
  name = 'MERGE_CONN_LAYER',
  type = 'connfilter',
  flags = 'empty,nostat,explicit_disable',
  callback = function(task)
    local hdr = task:get_request_header('Merge-Conn-Layer')

    if hdr then
      local ok, err = lua_settings.collect_layer(task, {
        level = 'config',
        name = 'connfilter',
        apply = { mode = tostring(hdr), shared = 'from_connfilter' },
      })

      if not ok then
        rspamd_logger.errx(task, 'cannot collect the connfilter layer: %s', err)
      end

      -- What the old way of collecting would have relied on
      task:cache_set('merge_conn_cache', 'kept')
    end
  end
})

-- Gets in the way of the settings symbols before they run: sets a passthrough
-- result (`Merge-Passthrough: yes`) or disables a symbol by its name
-- (`Merge-Disable: <symbol>`)
rspamd_config:register_symbol({
  name = 'MERGE_OBSTACLE',
  type = 'prefilter',
  priority = 11,
  flags = 'empty,nostat,explicit_disable',
  callback = function(task)
    if task:get_request_header('Merge-Passthrough') then
      task:set_pre_result('no action', 'merge test passthrough', 'merge_test')
    end

    local sym = task:get_request_header('Merge-Disable')

    if sym then
      task:disable_symbol(tostring(sym))
    end
  end
})

-- Probes that only leave a trace of having been executed: they insert nothing,
-- so "disabled by the settings" cannot be confused with "result not inserted"
local function register_probe(name, opts)
  opts.name = name
  opts.flags = 'empty,nostat'
  opts.callback = function(task)
    task:get_mempool():set_variable(name:lower(), '1')
  end
  rspamd_config:register_symbol(opts)
end

-- A prefilter of a lower priority than the settings symbols
register_probe('MERGE_PROBE_PRE', { type = 'prefilter', priority = 9 })
-- A prefilter of the same priority as the settings symbols that is not ordered
-- against them
register_probe('MERGE_PROBE_SAME', { type = 'prefilter', priority = 10 })
-- A prefilter of the same priority that asks to run after the settings
register_probe('MERGE_PROBE_DEP', { type = 'prefilter', priority = 10 })
rspamd_config:register_dependency('MERGE_PROBE_DEP', 'SETTINGS_APPLY')
-- A normal filter
register_probe('MERGE_PROBE_FILTER', { type = 'normal' })

-- Reports which probes have been executed, and a settings variable
rspamd_config:register_symbol({
  name = 'MERGE_PROBES',
  score = 0.0,
  type = 'postfilter',
  flags = 'nostat,explicit_disable,ignore_passthrough',
  callback = function(task)
    local pool = task:get_mempool()
    local opts = {}

    for _, n in ipairs({ 'pre', 'same', 'dep', 'filter' }) do
      opts[#opts + 1] = string.format('%s=%s', n,
          pool:get_variable('merge_probe_' .. n) and 'run' or 'off')
    end

    opts[#opts + 1] = string.format('var=%s',
        pool:get_variable('merge_plain_var') or 'unset')

    if task:get_request_header('Merge-Conn-Layer') then
      opts[#opts + 1] = string.format('conn_cache=%s',
          task:cache_get('merge_conn_cache') or 'lost')
    end

    task:insert_result('MERGE_PROBES', 1.0, opts)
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
