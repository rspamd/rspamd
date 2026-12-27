--[[
A rule that passes a part of the config to `task:set_milter_reply`: a repeated
key has all its values there
]]
local reply = rspamd_config:get_all_opt('milter_repeated_headers')

rspamd_config:register_symbol({
  name = 'MILTER_REPEATED_HEADERS',
  score = 0.0,
  callback = function(task)
    task:set_milter_reply({ add_headers = { ['X-Single'] = 'zero' } })
    task:set_milter_reply(reply)
    task:set_milter_reply(reply)
    return true, 'Fires always'
  end,
})
