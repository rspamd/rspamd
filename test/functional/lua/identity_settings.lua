-- Helpers of 195_identity_settings: what the settings of a scan are at its
-- end, and symbols to tell a settings id that lists its symbols by

local lua_settings = require "lua_settings"

-- The custom keys that the `apply` blocks of the suite carry
local keys = {
  'who', 'mid', 'tenant', 'profile',
  'l_tenant', 'l_domain', 'l_account', 'l_foreign',
  'r_lane', 'r_tenant', 'r_account', 'r_foreign', 'r_sender', 'planted',
  'h', 'h2', 's_header',
  'm_tenant', 'm_tenant_re', 'm_tenant_map', 'm_not_other', 'm_expression', 'm_lane', 'm_account',
  'm_status', 'm_bad',
  'm_rcpt', 'm_rcpt_wire', 'm_rcpt_all', 'm_from', 'm_rcpt_mime', 'm_from_mime',
}

-- The named map of the rule `tenant_map` (`tenant = "map:suite_tenants"`)
require("lua_extras").register_map(rspamd_config, 'suite_tenants', {
  type = 'set',
  description = 'tenants of 195_identity_settings',
  url = rspamd_env.TESTDIR .. '/configs/maps/identity_settings_tenants.map',
})

rspamd_config:register_symbol({
  name = 'SETTINGS_DUMP',
  score = 0.0,
  type = 'postfilter',
  flags = 'nostat,explicit_disable,ignore_passthrough',
  callback = function(task)
    local s = task:get_settings() or {}
    local options = {}

    for _, k in ipairs(keys) do
      if s[k] ~= nil then
        options[#options + 1] = string.format('%s=%s', k, tostring(s[k]))
      end
    end

    -- The layers of the scan from the lowest to the highest, each one as
    -- `level.rank:name`
    local order = {}

    for _, layer in ipairs(s._merge_info or {}) do
      order[#order + 1] = string.format('%s.%s:%s', layer.layer, layer.rank, layer.name)
    end

    options[#options + 1] = 'order=' .. (#order > 0 and table.concat(order, ' > ') or '-')

    local id = task:get_settings_id()
    local elt = id and lua_settings.settings_by_id(id)

    options[#options + 1] = 'id=' .. (elt and elt.name or '-')

    -- The first envelope recipient as the scan has it now: rewritten or not
    local rcpts = task:get_recipients('smtp')

    options[#options + 1] = 'rcpt=' .. (rcpts and rcpts[1] and rcpts[1].addr or '-')

    task:insert_result('SETTINGS_DUMP', 1.0, options)
  end
})

-- In the list of the settings id of the outbound lane
rspamd_config:register_symbol({
  name = 'PROFILE_SYM',
  score = 0.0,
  type = 'normal',
  flags = 'empty,nostat',
  callback = function()
    return true
  end
})

-- In no list
rspamd_config:register_symbol({
  name = 'GATED_SYM',
  score = 0.0,
  type = 'normal',
  flags = 'empty,nostat',
  callback = function()
    return true
  end
})
