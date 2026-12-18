-- lua_settings.collect_layer is what a plugin calls to add settings of its
-- own to a scan: a validated wrapper over task:add_settings_layer that also
-- takes a settings id by its name

context("lua_settings.collect_layer", function()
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

  local function load_task()
    local res, task = rspamd_task.load_from_string(msg, rspamd_config)
    assert(res, "failed to load message")
    task:process_message()
    return task
  end

  local id_names = { 'unit_collect_low', 'unit_collect_high' }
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

  -- What collect_layer says about a bad call and whether anything is collected
  local function refused(layer, no_task)
    local task = load_task()
    local ok, err

    if no_task then
      ok, err = lua_settings.collect_layer(no_task.value, layer)
    else
      ok, err = lua_settings.collect_layer(task, layer)
    end

    local collected = task:has_settings_layers()
    task:destroy()
    return { ok = ok == nil and 'nil' or ok, err = tostring(err), collected = collected }
  end

  local function refusal(err)
    return { ok = 'nil', err = err, collected = false }
  end

  test("collects and applies nothing", function()
    local task = load_task()

    assert_true(lua_settings.collect_layer(task, {
      level = 'per_user', name = 'only', apply = { actions = { reject = 42 } },
    }))
    assert_true(task:has_settings_layers())
    -- Nothing is applied until the layers are merged
    assert_nil(task:get_settings())

    local applied, nlayers = task:apply_settings_layers()
    assert_true(applied)
    assert_equal(nlayers, 1)
    assert_rspamd_table_eq({
      actual = task:get_settings(),
      expect = { actions = { reject = 42 } },
    })
    task:destroy()
  end)

  test("layers are merged by level and rank", function()
    local task = load_task()

    assert_true(lua_settings.collect_layer(task, {
      level = 'per_user', rank = 20, name = 'account', apply = { key = 'account' },
    }))
    assert_true(lua_settings.collect_layer(task, {
      level = 3, name = 'tenant', apply = { key = 'tenant', other = 'tenant' },
    }))
    assert_true(lua_settings.collect_layer(task, {
      level = 'rule', rank = 100, name = 'rule', apply = { key = 'rule' },
    }))

    assert_true(task:apply_settings_layers())
    assert_rspamd_table_eq({
      actual = merge_order(task),
      expect = { '2:100:rule', '3:0:tenant', '3:20:account' },
    })
    assert_equal(task:get_settings().key, 'account')
    assert_equal(task:get_settings().other, 'tenant')
    task:destroy()
  end)

  test("a settings id is taken by its name or by its number", function()
    local task = load_task()
    local by_name = {
      level = 'per_user', rank = 10, name = 'named',
      settings_id = 'unit_collect_high', apply = { key = 'named' },
    }

    assert_true(lua_settings.collect_layer(task, by_name))
    -- The table of the caller is not rewritten
    assert_equal(by_name.settings_id, 'unit_collect_high')
    assert_true(lua_settings.collect_layer(task, {
      level = 'per_user', name = 'numbered',
      settings_id = ids.unit_collect_low, apply = { key = 'numbered' },
    }))

    assert_true(task:apply_settings_layers())
    -- The id of the highest (level, rank) layer
    assert_equal(task:get_settings_id(), ids.unit_collect_high)
    task:destroy()

    task = load_task()
    assert_true(lua_settings.collect_layer(task, {
      level = 'rule', settings_id = tostring(ids.unit_collect_low), apply = {},
    }))
    assert_true(task:apply_settings_layers())
    assert_equal(task:get_settings_id(), ids.unit_collect_low)
    task:destroy()
  end)

  test("a bad call is refused with a message and collects nothing", function()
    assert_rspamd_table_eq({
      actual = refused({ level = 'rule', apply = {} }, { value = nil }),
      expect = refusal('collect_layer: a task is expected, got nil'),
    })
    assert_rspamd_table_eq({
      actual = refused({ level = 'rule', apply = {} }, { value = 'task' }),
      expect = refusal('collect_layer: a task is expected, got string'),
    })
    assert_rspamd_table_eq({
      actual = refused(nil),
      expect = refusal('collect_layer: a layer table is expected, got nil'),
    })
    assert_rspamd_table_eq({
      actual = refused('per_user'),
      expect = refusal('collect_layer: a layer table is expected, got string'),
    })
    -- Whatever task:add_settings_layer refuses comes back as it is
    assert_rspamd_table_eq({
      actual = refused({ apply = {} }),
      expect = refusal("add_settings_layer: 'level' is required"),
    })
    assert_rspamd_table_eq({
      actual = refused({ level = 'rule', priority = 1, apply = {} }),
      expect = refusal("add_settings_layer: unknown field 'priority'"),
    })
    assert_rspamd_table_eq({
      actual = refused({ level = 'rule', apply = 'reject' }),
      expect = refusal("add_settings_layer: 'apply' must be a table, got string"),
    })
  end)

  test("an unknown settings id name is reported by the name", function()
    local res = refused({
      level = 'rule', settings_id = 'unit_collect_missing', apply = {},
    })

    assert_equal(res.ok, 'nil')
    assert_false(res.collected)
    assert_not_nil(res.err:find("is not registered (settings id 'unit_collect_missing')", 1, true),
        res.err)
  end)
end)
