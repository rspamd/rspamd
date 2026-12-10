-- Selects RBL rules for precise timing, by the group or by symbols of three
-- kinds, and reports what the profile of a scan has for them

local selection = (rspamd_env or {}).RBL_PROFILE or 'group'

if selection == 'group' then
  rspamd_config:register_profiled_symbols({ groups = { 'rbl' } })
else
  rspamd_config:register_profiled_symbols({
    symbols = {
      'RPROF_SPLIT', -- the symbol of a rule
      'RPROF_CODES_HIT', -- a result symbol of a rule
      'RPROF_HELO_RPROF_PREFIXED', -- a prefix symbol of a rule
    },
  })
end

-- One option per entry of the profile: the name and whether the entry is
-- asynchronous. An RBL rule waits for DNS, so its entry is; the callback that
-- carries the name of a rule does nothing and would be a synchronous one
rspamd_config:register_symbol {
  name = 'RBL_PROFILE',
  type = 'postfilter',
  score = 0.0,
  callback = function(task)
    local prof = task:get_symbols_profile()
    local rows = {}

    if prof then
      for i, name in ipairs(prof.names) do
        local flags = prof.flags[i]
        local row = name .. (flags % 2 == 1 and '=async' or '=sync')

        if flags >= 2 then
          -- Unfinished or aborted
          row = row .. '/flags=' .. tostring(flags)
        end
        if prof.times[i] < prof.sync_times[i] then
          -- The wait is a part of the time
          row = row .. '/time=' .. tostring(prof.times[i]) .. '<' .. tostring(prof.sync_times[i])
        end

        rows[#rows + 1] = row
      end
    end

    table.sort(rows)
    task:insert_result('RBL_PROFILE', 1.0, #rows > 0 and rows or 'none')
  end,
}
