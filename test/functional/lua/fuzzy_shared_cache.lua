--[[
Reports the hashes of a message for each fuzzy rule as `rule:digest:size`,
where size is the size of the command that would be sent to a storage
]] --

local FLAG = 50

rspamd_config:register_symbol({
  name = 'FUZZY_SHARED_CACHE',
  score = 0.0,
  callback = function(task)
    local fuzzy_check = rspamd_plugins.fuzzy_check
    local commands = fuzzy_check.gen_hashes(task, FLAG)
    local digests = fuzzy_check.hex_hashes(task, FLAG)
    local res = {}

    for rule, cmds in pairs(commands) do
      if cmds[1] and digests[rule] and digests[rule][1] then
        table.insert(res, string.format('%s:%s:%d', rule, digests[rule][1], #cmds[1]))
      end
    end

    return true, 1.0, res
  end
})
