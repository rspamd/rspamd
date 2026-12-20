-- Helpers for the milter sessions of 192_identity_edge. Unlike lib.lua they
-- let a script send macros with every stage of a session and run several
-- transactions over one connection.
--
-- Passed with -D: `port` and `host`, or `sock` (a unix socket path)

dofile './data.lua'

local unpack_args = table.unpack or unpack

-- miltertest does not print the message of a Lua error
function edge_fail(msg)
  print('FAILED: ' .. msg)
  error(msg)
end

-- Stages that miltertest has no names for
SMFIC_DATA_STAGE = string.byte('T')
SMFIC_EOH_STAGE = string.byte('N')
SMFIC_EOM_STAGE = string.byte('E')

local function send_macros(stage, macros)
  if macros and #macros > 0 then
    mt.macro(conn, stage, unpack_args(macros))
  end
end

-- Opens a connection and goes through CONNECT and HELO; both macro lists are
-- flat: { name, value, name, value }
function edge_connect(connect_macros, helo_macros)
  if sock and sock ~= '' then
    conn = mt.connect('unix:' .. sock)
  else
    conn = mt.connect('inet:' .. port .. '@' .. host)
  end
  if conn == nil then
    edge_fail 'mt.connect() failed'
  end

  send_macros(SMFIC_CONNECT, connect_macros)
  if mt.conninfo(conn, 'localhost', '192.0.2.50') then
    edge_fail 'mt.conninfo() failed'
  end
  if mt.getreply(conn) ~= SMFIR_CONTINUE then
    edge_fail 'mt.conninfo() unexpected reply'
  end

  send_macros(SMFIC_HELO, helo_macros)
  if mt.helo(conn, 'edge.example.net') then
    edge_fail 'mt.helo() failed'
  end
  if mt.getreply(conn) ~= SMFIR_CONTINUE then
    edge_fail 'mt.helo() unexpected reply'
  end
end

function edge_disconnect()
  if conn then
    mt.disconnect(conn)
  end
  conn = nil
end

-- MAIL FROM and one RCPT TO, each with the macros of its stage. With
-- `mail_macros == false` no macro command is sent before MAIL at all.
function edge_envelope(mail_macros, rcpt_macros)
  if mail_macros ~= false then
    send_macros(SMFIC_MAIL, mail_macros)
  end
  if mt.mailfrom(conn, 'sender@example.org') then
    edge_fail 'mt.mailfrom() failed'
  end
  if mt.getreply(conn) ~= SMFIR_CONTINUE then
    edge_fail 'mt.mailfrom() unexpected reply'
  end

  send_macros(SMFIC_RCPT, rcpt_macros)
  if mt.rcptto(conn, 'Edge.Rcpt+tag@example.org') then
    edge_fail 'mt.rcptto() failed'
  end
  if mt.getreply(conn) ~= SMFIR_CONTINUE then
    edge_fail 'mt.rcptto() unexpected reply'
  end
end

-- The rest of a transaction, up to the reply to the end of the message
function edge_message(eom_macros)
  for k, v in pairs(innocuous_hdrs) do
    if mt.header(conn, k, v) then
      edge_fail(string.format('mt.header(%s) failed', k))
    end
  end

  if mt.eoh(conn) then
    edge_fail 'mt.eoh() failed'
  end
  if mt.getreply(conn) ~= SMFIR_CONTINUE then
    edge_fail 'mt.eoh() unexpected reply'
  end
  if mt.bodystring(conn, innocuous_msg .. '\r\n') then
    edge_fail 'mt.bodystring() failed'
  end
  if mt.getreply(conn) ~= SMFIR_CONTINUE then
    edge_fail 'mt.bodystring() unexpected reply'
  end

  send_macros(SMFIC_EOM_STAGE, eom_macros)
  if mt.eom(conn) then
    edge_fail 'mt.eom() failed'
  end
end

-- A whole transaction
function edge_transaction(mail_macros, rcpt_macros, eom_macros)
  edge_envelope(mail_macros, rcpt_macros)
  edge_message(eom_macros)
end

-- The `name=value;...` header that a reporter symbol has added to the last
-- message, as a table
function edge_report(header)
  local value = mt.getheader(conn, header, 0)

  if not value then
    edge_fail(string.format('the scan has added no %s header', header))
  end

  local fields = {}

  -- With SMFIP_HDR_LEADSPC negotiated the value comes with its leading space
  for field in value:gsub('^%s+', ''):gmatch('[^;]+') do
    local k, v = field:match('^([^=]+)=(.*)$')

    if k then
      fields[k] = v
    end
  end

  return fields, value
end

-- Every field of `expected` must be in the report header of the last message
function edge_expect(header, expected)
  local fields, value = edge_report(header)

  for k, v in pairs(expected) do
    if fields[k] ~= v then
      edge_fail(string.format('%s: expected %s=%s, got %s=%s (the whole header: %s)',
          header, k, v, k, tostring(fields[k]), value))
    end
  end
end

-- The same for a flat `name=value;...` string, as -D passes it
function edge_expect_string(header, str)
  local expected = {}

  for field in (str or ''):gmatch('[^;]+') do
    local k, v = field:match('^([^=]+)=(.*)$')

    if not k then
      edge_fail('bad expectation: ' .. field)
    end

    expected[k] = v
  end

  edge_expect(header, expected)
end
