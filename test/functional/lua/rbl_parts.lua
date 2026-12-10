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

-- Disables the symbol that the request names, as a plugin does for a task
rspamd_config:register_symbol {
  name = 'RBL_PARTS_DISABLE',
  type = 'prefilter',
  priority = 5,
  callback = function(task)
    local name = task:get_request_header('X-Rbl-Parts-Disable')

    if name then
      task:disable_symbol(tostring(name))
    end
  end,
}

-- The same from the last level of the prefilters, below the default priority
-- of a prefilter, and it can enable a symbol as well. explicit_disable: it
-- also runs where the settings select symbols
rspamd_config:register_symbol {
  name = 'RBL_PARTS_LATE',
  type = 'prefilter',
  priority = -1,
  flags = 'explicit_disable',
  callback = function(task)
    local enable = task:get_request_header('X-Rbl-Parts-Late-Enable')
    local disable = task:get_request_header('X-Rbl-Parts-Late-Disable')

    if enable then
      task:enable_symbol(tostring(enable))
    end

    if disable then
      task:disable_symbol(tostring(disable))
    end
  end,
}

-- Reports the number of DNS requests of the task
rspamd_config:register_symbol {
  name = 'RBL_PARTS_DNS',
  type = 'postfilter',
  score = 0.0,
  callback = function(task)
    task:insert_result('RBL_PARTS_DNS', 1.0, tostring(task:get_dns_req()))
  end,
}

-- Reports the internal callbacks of the rbl module that are symbols of the
-- metric: none of them inserts a result under its own name
rspamd_config:register_symbol {
  name = 'RBL_PARTS_METRIC',
  type = 'postfilter',
  score = 0.0,
  callback = function(task)
    local internal = {}

    for name in pairs(rspamd_config:get_symbols()) do
      if name:match('_ENVELOPE$') or name:match('_MESSAGE$') or name:match('^RBL_.*_WHITE$') then
        internal[#internal + 1] = name
      end
    end

    table.sort(internal)
    task:insert_result('RBL_PARTS_METRIC', 1.0, #internal > 0 and internal or 'none')
  end,
}
