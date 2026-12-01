-- `expand_keys` of a Redis definition: the section of a module, the entry of
-- the module in the global `redis` section, then the global section itself.
-- The first one that sets the option decides.

context("lua_redis expand_keys option", function()
  local lua_redis = require "lua_redis"

  local n = 0

  -- Parses the Redis definition of a module from a configuration made of
  -- `sections`. Every call uses servers of its own, as results are cached.
  local function load(sections, module_opts)
    local saved_config = rspamd_config
    local saved_upstreams = package.loaded.rspamd_upstream_list

    n = n + 1
    local servers = string.format('192.0.2.%d:6379', n)
    for _, section in pairs(sections) do
      if section.servers then
        section.servers = servers
      end
      if type(section.redis) == 'table' and section.redis.servers then
        section.redis.servers = servers
      end
    end
    if module_opts and module_opts.servers then
      module_opts.servers = servers
    end

    _G.rspamd_config = {
      get_all_opt = function(_, name)
        return sections[name]
      end,
      add_on_load = function() end,
      add_periodic = function() end,
    }
    package.loaded.rspamd_upstream_list = {
      create = function(_, def)
        return { def = def }
      end,
    }

    local ok, res = pcall(lua_redis.parse_redis_server, 'unit_module', module_opts)

    package.loaded.rspamd_upstream_list = saved_upstreams
    _G.rspamd_config = saved_config

    assert(ok, tostring(res))
    assert(res, 'no redis definition')

    return res
  end

  test("the option of a module is not lost to a global section that has none", function()
    local res = load({
      unit_module = { servers = true, expand_keys = true },
      redis = { servers = true },
    })
    assert_equal(true, res.expand_keys)

    -- The same with a timeout in the global section, which is taken from there
    res = load({
      unit_module = { servers = true, expand_keys = true },
      redis = { servers = true, timeout = 5 },
    })
    assert_equal(true, res.expand_keys)
    assert_equal(5, res.timeout)
  end)

  test("the option of a module wins over the global one", function()
    local res = load({
      unit_module = { servers = true, expand_keys = false },
      redis = { servers = true, expand_keys = true },
    })
    assert_equal(false, res.expand_keys)

    res = load({
      unit_module = { servers = true, expand_keys = true },
      redis = { servers = true, expand_keys = false },
    })
    assert_equal(true, res.expand_keys)
  end)

  test("the global option is the default of a module", function()
    local res = load({
      unit_module = { servers = true },
      redis = { servers = true, expand_keys = true },
    })
    assert_equal(true, res.expand_keys)

    -- A module that has no servers of its own
    res = load({
      unit_module = { some_option = 1 },
      redis = { servers = true, expand_keys = true },
    })
    assert_equal(true, res.expand_keys)

    -- No section of the module at all
    res = load({
      redis = { servers = true, expand_keys = true },
    })
    assert_equal(true, res.expand_keys)
  end)

  test("a module with no servers of its own keeps its option", function()
    local res = load({
      unit_module = { expand_keys = true },
      redis = { servers = true },
    })
    assert_equal(true, res.expand_keys)
  end)

  test("the entry of the module in the global section", function()
    local res = load({
      unit_module = { servers = true },
      redis = { servers = true, unit_module = { expand_keys = true } },
    })
    assert_equal(true, res.expand_keys)

    res = load({
      unit_module = { servers = true },
      redis = { servers = true, expand_keys = true, unit_module = { expand_keys = false } },
    })
    assert_equal(false, res.expand_keys)
  end)

  test("the redis subsection of a module and options given by the caller", function()
    local res = load({
      unit_module = { redis = { servers = true, expand_keys = true } },
      redis = { servers = true },
    })
    assert_equal(true, res.expand_keys)

    res = load({ redis = { servers = true } }, { servers = true, expand_keys = true })
    assert_equal(true, res.expand_keys)
  end)

  test("nobody sets it: keys are not expanded", function()
    local res = load({
      unit_module = { servers = true },
      redis = { servers = true },
    })
    assert_equal(false, res.expand_keys)

    res = load({ unit_module = { servers = true } })
    assert_equal(false, res.expand_keys)

    -- Only a boolean is a setting
    res = load({
      unit_module = { servers = true, expand_keys = 'yes' },
      redis = { servers = true },
    })
    assert_equal(false, res.expand_keys)
  end)
end)
