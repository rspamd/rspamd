-- Reporter for 192_identity_edge: what an edge (a milter session, rspamc) has
-- put into the request that the scan was made from

-- Request headers that a milter session or a client option may set
local watched_headers = {
  'User',
  'TLS-Cert-Subject',
  'TLS-Cert-Issuer',
  'TLS-Version',
  'Identity-Tenant',
  'Identity-Account',
  'Identity-Lane',
  'MTA-Tag',
  'MTA-Name',
  'Mailer',
  'Queue-ID',
  'X-Edge-Note',
  'X-Edge-Rcpt',
}

rspamd_config:register_symbol({
  name = 'EDGE_REQUEST',
  score = 0.0,
  type = 'postfilter',
  flags = 'nostat,explicit_disable',
  callback = function(task)
    local fields = {}

    for _, name in ipairs(watched_headers) do
      local value = task:get_request_header(name)

      fields[#fields + 1] = string.format('%s=%s', name, value and tostring(value) or '-')
    end

    -- The login that the task has ended up with
    fields[#fields + 1] = 'user=' .. (task:get_user() or '-')
    -- What a resolver was told about the client certificate; `none` when the
    -- configuration has no resolver
    fields[#fields + 1] = 'ctx_cert=' ..
        (task:get_mempool():get_variable('edge_ctx_cert') or 'none')

    task:insert_result('EDGE_REQUEST', 1.0, fields)
    -- A milter client gets the same as a header
    task:set_milter_reply({
      add_headers = { ['X-Edge'] = table.concat(fields, ';') }
    })
  end
})
