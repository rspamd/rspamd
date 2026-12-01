-- Settings layers are collected in the task itself with
-- task:add_settings_layer and merged once by task:apply_settings_layers,
-- in the order of (level, rank) and then of collection

context("Task settings layers", function()
  local rspamd_task = require "rspamd_task"
  local lua_settings = require "lua_settings"

  local msg = table.concat({
    'From: Sender <sender@example.com>',
    'To: First <first@example.com>',
    'Subject: test',
    'Content-Type: text/plain',
    '',
    'Test.',
    '',
  }, '\r\n')

  -- A task that has no message yet: what a connection filter sees
  local function new_task()
    local res, task = rspamd_task.load_from_string(msg, rspamd_config)
    assert(res, "failed to load message")
    return task
  end

  local function load_task()
    local task = new_task()
    task:process_message()
    return task
  end

  -- Settings ids have to be registered to be named by a layer
  local id_names = { 'unit_layers_low', 'unit_layers_mid', 'unit_layers_high' }
  local ids = {}
  for _, name in ipairs(id_names) do
    rspamd_config:register_settings_id(name, nil, nil)
    ids[name] = lua_settings.numeric_settings_id(name)
  end

  -- "level:rank:name" of each merged layer, in merge order
  local function merge_order(task)
    local out = {}
    for _, l in ipairs(task:get_settings()._merge_info or {}) do
      out[#out + 1] = string.format('%d:%d:%s', l.layer, l.rank, l.name)
    end
    return out
  end

  -- Returns what add_settings_layer says about a bad layer and whether the
  -- task has collected anything
  local function refused(layer)
    local task = load_task()
    local ok, err = task:add_settings_layer(layer)
    local collected = task:has_settings_layers()
    task:destroy()
    return { ok = ok == nil and 'nil' or ok, err = tostring(err), collected = collected }
  end

  local function refusal(err)
    return { ok = 'nil', err = 'add_settings_layer: ' .. err, collected = false }
  end

  test("a task starts with no layers and applying nothing changes nothing", function()
    local task = load_task()

    assert_false(task:has_settings_layers())
    assert_false(task:apply_settings_layers())
    assert_nil(task:get_settings())
    assert_nil(task:get_settings_id())
    task:destroy()
  end)

  test("levels are accepted by number and by name", function()
    local task = load_task()
    local levels = { 'config', 'profile', 'rule', 'per_user', 'http' }

    -- Collected from the highest level down, once by name and once by number
    for i = #levels, 1, -1 do
      assert_true(task:add_settings_layer({
        level = levels[i], name = 'name-' .. levels[i], apply = { tenant = levels[i] },
      }))
      assert_true(task:add_settings_layer({
        level = i - 1, name = 'number-' .. levels[i], apply = { tenant = i - 1 },
      }))
    end
    assert_true(task:add_settings_layer({ level = 'PER_USER', name = 'upper', apply = {} }))
    assert_true(task:add_settings_layer({ level = '3', name = 'string', apply = {} }))
    assert_true(task:has_settings_layers())

    local applied, nlayers = task:apply_settings_layers()
    assert_true(applied)
    assert_equal(nlayers, 12)
    assert_rspamd_table_eq({
      actual = merge_order(task),
      expect = {
        '0:0:name-config', '0:0:number-config',
        '1:0:name-profile', '1:0:number-profile',
        '2:0:name-rule', '2:0:number-rule',
        '3:0:name-per_user', '3:0:number-per_user', '3:0:upper', '3:0:string',
        '4:0:name-http', '4:0:number-http',
      },
    })
    -- The later collected of the two http layers
    assert_equal(task:get_settings().tenant, 4)
    task:destroy()
  end)

  test("rank orders the layers of a level and defaults to zero", function()
    local task = load_task()

    assert_true(task:add_settings_layer({
      level = 'per_user', rank = 20, name = 'account',
      apply = { actions = { reject = 20 }, symbols_enabled = { 'SYM_A' } },
    }))
    assert_true(task:add_settings_layer({
      level = 'per_user', name = 'tenant',
      apply = { actions = { reject = 1, greylist = 1 }, symbols_disabled = { 'SYM_A', 'SYM_B' } },
    }))
    assert_true(task:add_settings_layer({
      level = 'per_user', rank = '10', name = 'domain',
      apply = { actions = { reject = 10, greylist = 10 } },
    }))
    assert_true(task:add_settings_layer({
      level = 'per_user', rank = -1, name = 'below', apply = { actions = { greylist = -1 } },
    }))
    -- A rank never lifts a layer over a higher level
    assert_true(task:add_settings_layer({
      level = 'rule', rank = 1000, name = 'rule', apply = { actions = { reject = 1000 } },
    }))

    assert_true(task:apply_settings_layers())
    local settings = task:get_settings()
    assert_rspamd_table_eq({
      actual = merge_order(task),
      expect = { '2:1000:rule', '3:-1:below', '3:0:tenant', '3:10:domain', '3:20:account' },
    })
    assert_rspamd_table_eq({
      actual = settings.actions,
      expect = { reject = 20, greylist = 10 },
    })
    -- An enable of a higher rank wins over a disable of the same level
    assert_rspamd_table_eq({ actual = settings.symbols_enabled, expect = { 'SYM_A' } })
    assert_rspamd_table_eq({ actual = settings.symbols_disabled, expect = { 'SYM_B' } })
    task:destroy()
  end)

  test("a single layer is applied as task:set_settings applies it", function()
    local task = load_task()

    assert_true(task:add_settings_layer({
      level = 'rule',
      name = 'only',
      apply = {
        actions = { reject = 33 },
        variables = { unit_layers_var = 'set', stat_user = 'refused' },
        custom = { key = 'value' },
      },
    }))
    local applied, nlayers = task:apply_settings_layers()
    assert_true(applied)
    assert_equal(nlayers, 1)

    assert_rspamd_table_eq({
      actual = task:get_settings(),
      expect = {
        actions = { reject = 33 },
        variables = { unit_layers_var = 'set', stat_user = 'refused' },
        custom = { key = 'value' },
      },
    })
    assert_equal(task:get_mempool():get_variable('unit_layers_var'), 'set')
    -- Reserved names are refused on this path as well
    assert_nil(task:get_mempool():get_variable('stat_user'))
    -- No layer has an id
    assert_nil(task:get_settings_id())
    task:destroy()
  end)

  test("the default wrapper is taken off a layer", function()
    local task = load_task()

    assert_true(task:add_settings_layer({
      level = 'rule', name = 'wrapped',
      apply = { default = { actions = { reject = 5, greylist = 5 } } },
    }))
    assert_true(task:add_settings_layer({
      level = 'http', name = 'plain', apply = { actions = { reject = 7 } },
    }))
    assert_true(task:apply_settings_layers())
    assert_rspamd_table_eq({
      actual = task:get_settings().actions,
      expect = { reject = 7, greylist = 5 },
    })
    assert_nil(task:get_settings().default)
    task:destroy()
  end)

  test("the settings id is the one of the highest level and rank", function()
    local cases = {
      {
        name = 'higher level, collected first',
        layers = {
          { level = 'rule', settings_id = ids.unit_layers_high },
          { level = 'profile', rank = 100, settings_id = ids.unit_layers_low },
        },
        expect = ids.unit_layers_high,
      },
      {
        name = 'higher rank, collected first',
        layers = {
          { level = 'rule', rank = 10, settings_id = ids.unit_layers_high },
          { level = 'rule', settings_id = ids.unit_layers_low },
          { level = 'rule', rank = 5, settings_id = ids.unit_layers_mid },
        },
        expect = ids.unit_layers_high,
      },
      {
        name = 'equal level and rank, collected last',
        layers = {
          { level = 'rule', rank = 10, settings_id = ids.unit_layers_low },
          { level = 'rule', rank = 10, settings_id = ids.unit_layers_high },
          { level = 'rule', rank = 9, settings_id = ids.unit_layers_mid },
        },
        expect = ids.unit_layers_high,
      },
      {
        name = 'higher layers without an id',
        layers = {
          { level = 'profile', settings_id = ids.unit_layers_mid },
          { level = 'per_user', rank = 20 },
          { level = 'http', settings_id = 0 },
        },
        expect = ids.unit_layers_mid,
      },
      {
        name = 'a single layer',
        layers = {
          { level = 'profile', settings_id = ids.unit_layers_low },
        },
        expect = ids.unit_layers_low,
      },
    }

    for _, case in ipairs(cases) do
      local task = load_task()
      for i, layer in ipairs(case.layers) do
        layer.name = 'l' .. i
        layer.apply = { subject = 'l' .. i }
        assert_true(task:add_settings_layer(layer))
      end
      assert_true(task:apply_settings_layers())
      assert_equal(task:get_settings_id(), case.expect)
      task:destroy()
    end
  end)

  test("layers without an id leave the settings id of the task alone", function()
    local task = load_task()

    task:set_settings_id(ids.unit_layers_mid)
    assert_true(task:add_settings_layer({ level = 'rule', apply = { subject = 'a' } }))
    assert_true(task:add_settings_layer({ level = 'http', apply = { subject = 'b' } }))
    assert_true(task:apply_settings_layers())
    assert_equal(task:get_settings_id(), ids.unit_layers_mid)

    -- A layer with an id replaces it
    assert_true(task:add_settings_layer({
      level = 'config', settings_id = ids.unit_layers_low, apply = { subject = 'c' },
    }))
    assert_true(task:apply_settings_layers())
    assert_equal(task:get_settings_id(), ids.unit_layers_low)
    task:destroy()
  end)

  test("layers survive the point where the message appears", function()
    local task = new_task()

    -- No message yet: the Lua cache of the task is bound to the message, so
    -- what is cached now is gone once the message is parsed
    task:cache_set('unit_layers_cached', { 'layer' })
    assert_rspamd_table_eq({ actual = task:cache_get('unit_layers_cached'), expect = { 'layer' } })
    assert_true(task:add_settings_layer({
      level = 'profile', name = 'early', settings_id = ids.unit_layers_low,
      apply = { actions = { reject = 11 }, early = true },
    }))

    assert_true(task:process_message())

    assert_nil(task:cache_get('unit_layers_cached'))
    assert_true(task:has_settings_layers())
    assert_true(task:add_settings_layer({
      level = 'rule', name = 'late', apply = { actions = { greylist = 4 }, late = true },
    }))

    local applied, nlayers = task:apply_settings_layers()
    assert_true(applied)
    assert_equal(nlayers, 2)
    assert_rspamd_table_eq({
      actual = merge_order(task),
      expect = { '1:0:early', '2:0:late' },
    })
    local settings = task:get_settings()
    assert_rspamd_table_eq({ actual = settings.actions, expect = { reject = 11, greylist = 4 } })
    assert_true(settings.early)
    assert_true(settings.late)
    assert_equal(task:get_settings_id(), ids.unit_layers_low)
    task:destroy()
  end)

  test("layers stay collected and are merged again with later ones", function()
    local task = load_task()

    assert_true(task:add_settings_layer({
      level = 'per_user', rank = 10, name = 'first', apply = { subject = 'first', a = 1 },
    }))
    assert_true(task:add_settings_layer({
      level = 'rule', name = 'second', apply = { subject = 'second', b = 2 },
    }))
    assert_true(task:apply_settings_layers())
    assert_equal(task:get_settings().subject, 'first')

    -- Equal to the current winner in level and rank, collected later
    assert_true(task:add_settings_layer({
      level = 'per_user', rank = 10, name = 'third', apply = { subject = 'third', c = 3 },
    }))
    local applied, nlayers = task:apply_settings_layers()
    assert_true(applied)
    assert_equal(nlayers, 3)
    assert_rspamd_table_eq({
      actual = merge_order(task),
      expect = { '2:0:second', '3:10:first', '3:10:third' },
    })
    local settings = task:get_settings()
    assert_equal(settings.subject, 'third')
    assert_equal(settings.a, 1)
    assert_equal(settings.b, 2)
    assert_equal(settings.c, 3)
    task:destroy()
  end)

  test("layers belong to their task", function()
    local task = load_task()
    local other = load_task()

    assert_true(task:add_settings_layer({ level = 'rule', apply = { subject = 'mine' } }))
    assert_true(task:has_settings_layers())
    assert_false(other:has_settings_layers())
    assert_false(other:apply_settings_layers())
    assert_nil(other:get_settings())
    task:destroy()
    other:destroy()
  end)

  test("set_settings and merge_and_apply_settings do not use collected layers", function()
    local task = load_task()

    assert_true(task:add_settings_layer({
      level = 'http', name = 'collected', apply = { subject = 'collected' },
    }))

    -- Replaces, as before
    task:set_settings({ subject = 'set' })
    assert_rspamd_table_eq({ actual = task:get_settings(), expect = { subject = 'set' } })

    -- Merges what it is given, with ranks and level names understood
    assert_true(task:merge_and_apply_settings({
      { level = 'per_user', rank = 5, name = 'high', apply = { subject = 'high', a = 1 } },
      { level = 3, name = 'low', settings_id = ids.unit_layers_high, apply = { subject = 'low', b = 2 } },
      { level = 2, rank = 50, name = 'rule', apply = { subject = 'rule' } },
    }))
    assert_rspamd_table_eq({
      actual = merge_order(task),
      expect = { '2:50:rule', '3:0:low', '3:5:high' },
    })
    assert_equal(task:get_settings().subject, 'high')
    -- This method leaves the settings id alone
    assert_nil(task:get_settings_id())

    -- The collected layer is still there for the applier
    assert_true(task:has_settings_layers())
    assert_true(task:apply_settings_layers())
    assert_rspamd_table_eq({ actual = task:get_settings(), expect = { subject = 'collected' } })
    task:destroy()
  end)

  test("an empty apply is a layer", function()
    local task = load_task()

    assert_true(task:add_settings_layer({
      level = 'profile', settings_id = ids.unit_layers_mid, apply = {},
    }))
    assert_true(task:apply_settings_layers())
    assert_rspamd_table_eq({ actual = task:get_settings(), expect = {} })
    assert_equal(task:get_settings_id(), ids.unit_layers_mid)
    task:destroy()
  end)

  local bad_layers = {
    { 'not a table', 'layer', 'a table is expected, got string' },
    { 'nil', nil, 'a table is expected, got nil' },
    { 'no level', { apply = {} }, "'level' is required" },
    { 'unknown level name', { level = 'user', apply = {} },
      "unknown 'level' name 'user': use config, profile, rule, per_user or http" },
    { 'empty level name', { level = '', apply = {} },
      "unknown 'level' name '': use config, profile, rule, per_user or http" },
    { 'level above the range', { level = 5, apply = {} },
      "'level' 5 is not a level: use 0 (config) to 4 (http)" },
    { 'level below the range', { level = -1, apply = {} },
      "'level' -1 is not a level: use 0 (config) to 4 (http)" },
    { 'fractional level', { level = 2.5, apply = {} },
      "'level' 2.5 is not a level: use 0 (config) to 4 (http)" },
    { 'huge level', { level = 2 ^ 40, apply = {} },
      "'level' 1099511627776 is not a level: use 0 (config) to 4 (http)" },
    { 'infinite level', { level = -math.huge, apply = {} },
      "'level' -inf is not a level: use 0 (config) to 4 (http)" },
    { 'level of a wrong type', { level = true, apply = {} },
      "'level' must be a number or a name, got boolean" },
    { 'level as a table', { level = { 2 }, apply = {} },
      "'level' must be a number or a name, got table" },
    { 'rank as a word', { level = 2, rank = 'high', apply = {} }, "'rank' must be an integer" },
    { 'fractional rank', { level = 2, rank = 1.5, apply = {} }, "'rank' must be an integer" },
    { 'rank out of range', { level = 2, rank = 2 ^ 40, apply = {} }, "'rank' must be an integer" },
    { 'infinite rank', { level = 2, rank = math.huge, apply = {} }, "'rank' must be an integer" },
    { 'rank as a table', { level = 2, rank = {}, apply = {} }, "'rank' must be an integer" },
    { 'name of a wrong type', { level = 2, name = { 'x' }, apply = {} },
      "'name' must be a string, got table" },
    { 'numeric name', { level = 2, name = 42, apply = {} },
      "'name' must be a string, got number" },
    { 'negative settings id', { level = 2, settings_id = -1, apply = {} },
      "'settings_id' must be a numeric settings id" },
    { 'fractional settings id', { level = 2, settings_id = 1.5, apply = {} },
      "'settings_id' must be a numeric settings id" },
    { 'settings id over 32 bits', { level = 2, settings_id = 2 ^ 32, apply = {} },
      "'settings_id' must be a numeric settings id" },
    { 'settings id as a name', { level = 2, settings_id = 'unit_layers_low', apply = {} },
      "'settings_id' must be a numeric settings id" },
    { 'unregistered settings id', { level = 2, settings_id = 12345, apply = {} },
      "'settings_id' 12345 is not registered" },
    { 'unregistered settings id over 31 bits', { level = 2, settings_id = 4294967295, apply = {} },
      "'settings_id' 4294967295 is not registered" },
    { 'no apply', { level = 2 }, "'apply' must be a table, got nil" },
    { 'apply as a string', { level = 2, apply = 'actions { reject = 1; }' },
      "'apply' must be a table, got string" },
    { 'apply as an array', { level = 2, apply = { 'a', 'b' } },
      "'apply' must be a table of settings, not an array" },
    { 'unknown field', { level = 2, apply = {}, priority = 3 }, "unknown field 'priority'" },
    { 'positional value', { 'rule', level = 2, apply = {} }, "unexpected number key" },
  }

  for _, case in ipairs(bad_layers) do
    test("a bad layer is refused: " .. case[1], function()
      assert_rspamd_table_eq({
        actual = refused(case[2]),
        expect = refusal(case[3]),
      })
    end)
  end

  test("a refused layer does not disturb the collected ones", function()
    local task = load_task()

    assert_true(task:add_settings_layer({ level = 'rule', name = 'good', apply = { subject = 'good' } }))
    assert_nil(task:add_settings_layer({ level = 'nope', name = 'bad', apply = { subject = 'bad' } }))
    assert_nil(task:add_settings_layer({ level = 'http', name = 'bad', apply = 'bad' }))

    local applied, nlayers = task:apply_settings_layers()
    assert_true(applied)
    assert_equal(nlayers, 1)
    assert_rspamd_table_eq({ actual = task:get_settings(), expect = { subject = 'good' } })
    task:destroy()
  end)
end)
