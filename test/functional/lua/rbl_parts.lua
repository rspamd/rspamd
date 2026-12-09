local lua_selectors = require "lua_selectors"
local T = require "lua_shape.core"

-- Tells the message part of an RBL rule whether a symbol of the rule is
-- already there when the part starts: the envelope part has scored its
-- answers by then, or its queries are still in flight
lua_selectors.register_extractor(rspamd_config, 'rbl_part_started', {
  get_value = function(task, args)
    return task:has_symbol(args[1]) and 'after-answers' or 'before-answers', 'string'
  end,
  description = 'Whether a symbol is present when the selector runs',
  args_schema = { T.string() },
})

-- Reports the number of DNS requests of the task
rspamd_config:register_symbol {
  name = 'RBL_PARTS_DNS',
  type = 'postfilter',
  score = 0.0,
  callback = function(task)
    task:insert_result('RBL_PARTS_DNS', 1.0, tostring(task:get_dns_req()))
  end,
}
