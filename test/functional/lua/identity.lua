-- Reporters for the scan identity (190_identity, 191_identity_resolver)

local rspamd_logger = require "rspamd_logger"

local function identity_fields(task)
  local id = task:get_identity()

  return {
    'status=' .. id.status,
    'lane=' .. id.lane,
    'source=' .. id.source,
    'tenant=' .. (id.tenant or '-'),
    'account=' .. (id.account or '-'),
    'connector=' .. (id.connector or '-'),
    'sealed=' .. tostring(id.flags.sealed),
  }
end

-- The identity as the first symbols of a scan see it: connection filters run
-- right after the connect stage, before the message is even parsed
rspamd_config:register_symbol({
  name = 'IDENTITY_EARLY',
  score = 0.0,
  type = 'connfilter',
  flags = 'nostat,explicit_disable',
  callback = function(task)
    -- Written before the first look at the identity. task:get_identity()
    -- resolves a task that has no identity yet, so the options below cannot
    -- tell the connect stage from that; the order of the log lines can.
    rspamd_logger.infox(task, 'identity_early: first look')
    task:insert_result('IDENTITY_EARLY', 1.0, identity_fields(task))
  end
})

-- The identity at the end of a scan; a milter client gets it as a header
rspamd_config:register_symbol({
  name = 'IDENTITY_DUMP',
  score = 0.0,
  type = 'postfilter',
  flags = 'nostat,explicit_disable',
  callback = function(task)
    local fields = identity_fields(task)

    task:insert_result('IDENTITY_DUMP', 1.0, fields)
    task:set_milter_reply({
      add_headers = { ['X-Identity'] = table.concat(fields, ';') }
    })
  end
})
