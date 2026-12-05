-- ADDR_VIEW: the addresses of a message as a rule sees them by default
-- (no flavour asked for), one option per address:
--   smtp_from=, smtp_rcpt=, mime_from=, mime_rcpt=
-- and `rewritten=<kind>` for every kind whose default view is not the
-- addresses that were received (the `orig` flavour)
local kinds = {
  { 'smtp_from', 'get_from', 'smtp' },
  { 'smtp_rcpt', 'get_recipients', 'smtp' },
  { 'mime_from', 'get_from', 'mime' },
  { 'mime_rcpt', 'get_recipients', 'mime' },
}

local function addrs_of(list)
  local res = {}
  for _, a in ipairs(list or {}) do
    res[#res + 1] = a.addr or ''
  end
  return res
end

rspamd_config:register_symbol({
  name = 'ADDR_VIEW',
  score = 0.0,
  callback = function(task)
    local opts = {}

    for _, kind in ipairs(kinds) do
      local name, method, atype = kind[1], kind[2], kind[3]
      local seen = addrs_of(task[method](task, atype))
      local wire = addrs_of(task[method](task, { atype, 'orig' }))

      for _, addr in ipairs(seen) do
        opts[#opts + 1] = string.format('%s=%s', name, addr)
      end

      if table.concat(seen, ',') ~= table.concat(wire, ',') then
        opts[#opts + 1] = string.format('rewritten=%s', name)
      end
    end

    return true, 1.0, opts
  end
})
