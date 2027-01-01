context("Settings symbols", function()
  local real_config = rspamd_config
  local all_symbols = {
    SYM_A = { flags = {}, allowed_ids = {} },
    SYM_B = { flags = {}, allowed_ids = {} },
    SYM_OTHER = { flags = {}, allowed_ids = {} },
    SYM_EXPLICIT_DISABLE = { flags = { explicit_disable = true }, allowed_ids = {} },
    SYM_EXPLICIT_ENABLE = { flags = { explicit_enable = true }, allowed_ids = {} },
  }
  local groups = { grp = { 'SYM_A', 'SYM_B' } }

  local function settings_symbols(apply)
    local saved = package.loaded['lua_settings']
    package.loaded['lua_settings'] = nil
    _G.rspamd_config = {
      get_symbols = function() return all_symbols end,
      get_group_symbols = function(_, name) return groups[name] end,
      register_settings_id = function() end,
      add_post_init = function() end,
      add_config_unload = function() end,
    }
    local ok, res = pcall(function()
      local lua_settings = require "lua_settings"
      local id = lua_settings.register_settings_id('test', { apply = apply })
      return lua_settings.settings_by_id(id).symbols
    end)
    _G.rspamd_config = real_config
    package.loaded['lua_settings'] = saved
    assert(ok, res)
    return res
  end

  local cases = {
    {
      name = "symbols_enabled",
      apply = { symbols_enabled = { 'SYM_A', 'SYM_B' } },
      expected = { 'SYM_A', 'SYM_B', 'SYM_EXPLICIT_DISABLE' },
    },
    {
      name = "groups_enabled",
      apply = { groups_enabled = { 'grp' } },
      expected = { 'SYM_A', 'SYM_B', 'SYM_EXPLICIT_DISABLE' },
    },
    {
      name = "empty groups_enabled",
      apply = { groups_enabled = {} },
      expected = { 'SYM_EXPLICIT_DISABLE' },
    },
    {
      name = "groups_enabled with symbols_disabled",
      apply = { groups_enabled = { 'grp' }, symbols_disabled = { 'SYM_B' } },
      expected = { 'SYM_A', 'SYM_EXPLICIT_DISABLE' },
    },
    {
      name = "groups_enabled with the implicit_allow policy",
      apply = { policy = 'implicit_allow', groups_enabled = { 'grp' } },
      expected = { 'SYM_A', 'SYM_B', 'SYM_EXPLICIT_DISABLE', 'SYM_OTHER' },
    },
    {
      name = "groups_disabled",
      apply = { groups_disabled = { 'grp' } },
      expected = { 'SYM_EXPLICIT_DISABLE', 'SYM_OTHER' },
    },
  }

  for _, case in ipairs(cases) do
    test("Symbols for " .. case.name, function()
      assert_rspamd_table_eq({ actual = settings_symbols(case.apply), expect = case.expected })
    end)
  end
end)
