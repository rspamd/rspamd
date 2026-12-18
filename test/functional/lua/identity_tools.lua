-- Helpers of 197_identity_tools

local rspamd_logger = require "rspamd_logger"

-- Every scan and every learn request leaves this line; a request that only
-- asks who a scan would be for must not
rspamd_config:register_symbol({
  name = 'TOOLS_PROBE',
  score = 0.0,
  type = 'connfilter',
  flags = 'nostat,explicit_disable',
  callback = function(task)
    rspamd_logger.infox(task, 'tools_probe: a symbol runs')
    task:insert_result('TOOLS_PROBE', 1.0)
  end
})
