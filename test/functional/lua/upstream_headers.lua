-- Reporters for the request changes a proxy upstream makes (141_proxy_upstream_headers)
local lua_settings = require "lua_settings"

-- The value of the extra header that the upstream configuration sets
rspamd_config:register_symbol({
  name = 'UPSTREAM_TAG',
  score = 0.0,
  flags = 'nostat,explicit_disable',
  callback = function(task)
    local tag = task:get_request_header('X-Upstream-Tag')

    if tag then
      return true, tostring(tag)
    end
  end
})

-- The sender IP that the scan ended up with
rspamd_config:register_symbol({
  name = 'EFFECTIVE_FROM_IP',
  score = 0.0,
  flags = 'nostat,explicit_disable',
  callback = function(task)
    local ip = task:get_from_ip()

    if ip and ip:is_valid() then
      return true, ip:to_string()
    end

    return true, 'none'
  end
})

-- The name of the settings id that the scan ended up with
rspamd_config:register_symbol({
  name = 'EFFECTIVE_SETTINGS_ID',
  score = 0.0,
  type = 'postfilter',
  flags = 'nostat,explicit_disable',
  callback = function(task)
    local id = task:get_settings_id()
    local name = 'none'

    if id then
      local known = lua_settings.settings_by_id(id)
      name = known and known.name or tostring(id)
    end

    task:insert_result('EFFECTIVE_SETTINGS_ID', 1.0, name)
  end
})
