-- Reporters for the trust gate (191_identity_trust, 192_identity_trust_legacy):
-- what of the request has reached the task and what a rule can read of it

local lua_selectors = require "lua_selectors"
local lua_settings = require "lua_settings"

-- The request headers that the gate guards, and one that it does not
-- The log keeps the first options of a symbol only: what the mirror test
-- reads there comes first
local watched_headers = {
  'X-Upstream-Tag',
  'User',
  'Settings-ID',
  'Identity-Tenant',
  'Identity-Connector',
  'Identity-Lane',
  'Settings',
  'Maxscore',
  'Softscore',
  'Settings-ID-Override',
  'TLS-Cert-Subject',
  'Identity-Account',
  'Identity-Custom',
  'IP',
  'Deliver-To',
}

-- The same for the /checkv3 metadata
local watched_meta = {
  'user',
  'ip',
  'deliver_to',
  'settings_id',
  'settings',
  'identity',
}

local tenant_selector = lua_selectors.create_selector_closure(rspamd_config,
    "request_header('Identity-Tenant')", '')
local user_selector = lua_selectors.create_selector_closure(rspamd_config,
    "request_header('User')", '')

local function short(value)
  -- A settings object is long and full of commas: its presence is enough
  local str = tostring(value)

  if #str > 48 or str:find('[{},]') then
    return '+'
  end

  return str
end

local function task_fields(task)
  local ip = task:get_from_ip()
  local sid = task:get_settings_id()
  local sid_name = '-'

  if sid then
    local known = lua_settings.settings_by_id(sid)
    sid_name = known and known.name or tostring(sid)
  end

  return {
    'user=' .. (task:get_user() or '-'),
    'ip=' .. ((ip and ip:is_valid()) and ip:to_string() or '-'),
    'principal=' .. (task:get_principal_recipient() or '-'),
    'sid=' .. sid_name,
  }
end

-- What the task has ended up with. A milter client gets it as a header.
rspamd_config:register_symbol({
  name = 'TRUST_TASK',
  score = 0.0,
  type = 'postfilter',
  flags = 'nostat,explicit_disable',
  callback = function(task)
    local fields = task_fields(task)

    task:insert_result('TRUST_TASK', 1.0, fields)
    task:set_milter_reply({
      add_headers = { ['X-Trust'] = table.concat(fields, ';') }
    })
  end
})

-- What task:get_request_header() and the request_header selector give
rspamd_config:register_symbol({
  name = 'TRUST_HEADERS',
  score = 0.0,
  type = 'postfilter',
  flags = 'nostat,explicit_disable',
  callback = function(task)
    local opts = {}

    for _, name in ipairs(watched_headers) do
      local value = task:get_request_header(name)

      opts[#opts + 1] = string.format('%s=%s', name, value and short(value) or '-')
    end

    opts[#opts + 1] = 'sel:Identity-Tenant=' .. short(tenant_selector(task) or '-')
    opts[#opts + 1] = 'sel:User=' .. short(user_selector(task) or '-')

    task:insert_result('TRUST_HEADERS', 1.0, opts)
  end
})

-- What task:get_metadata() gives on /checkv3
rspamd_config:register_symbol({
  name = 'TRUST_META',
  score = 0.0,
  type = 'postfilter',
  flags = 'nostat,explicit_disable',
  callback = function(task)
    local meta = task:get_metadata()

    if type(meta) ~= 'table' then
      return
    end

    local opts = {}

    for _, key in ipairs(watched_meta) do
      opts[#opts + 1] = string.format('%s=%s', key, meta[key] ~= nil and '+' or '-')
    end

    if type(meta.headers) == 'table' then
      for name in pairs(meta.headers) do
        opts[#opts + 1] = 'headers.' .. name
      end
    end

    task:insert_result('TRUST_META', 1.0, opts)
  end
})
