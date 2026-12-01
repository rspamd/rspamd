print('Check what one milter transaction puts into the scan request')

dofile './edge_lib.lua'

-- Passed with -D, all optional: the macros of each stage as
-- `name=value|name=value` (`connect`, `helo`, `mail`, `rcpt`, `eom`), and the
-- fields that the X-Edge and X-Identity headers of the scan must have as
-- `field=value;field=value` (`expect_edge`, `expect_identity`)

local function macro_list(str)
  local res = {}

  for item in (str or ''):gmatch('[^|]+') do
    local name, value = item:match('^([^=]+)=(.*)$')

    if not name then
      edge_fail('bad macro definition: ' .. item)
    end

    res[#res + 1] = name
    res[#res + 1] = value
  end

  return res
end

local mail_macros = macro_list(mail)

if #mail_macros == 0 then
  mail_macros = { 'i', 'edge-request' }
end

edge_connect(macro_list(connect), macro_list(helo))
edge_transaction(mail_macros, macro_list(rcpt), macro_list(eom))

if expect_edge then
  edge_expect_string('X-Edge', expect_edge)
end

if expect_identity then
  edge_expect_string('X-Identity', expect_identity)
end

edge_disconnect()
