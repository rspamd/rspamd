print('Check what a milter session is trusted for')

dofile './lib.lua'
dofile './data.lua'

-- Passed with -D: the address that the MTA reports for its client, the name
-- of the MTA service, the login that the MTA reports, and the X-Trust and
-- X-Identity values that the scan must end with
local reported_ip = client_ip
local service = daemon_name
local login = auth
local expected_trust = expect_trust
local expected_identity = expect_identity

if not expected_trust or not expected_identity then
  error 'no expected values'
end

setup(reported_ip)

local macros = { 'i', 'test-id' }

if service and service ~= '' then
  macros[#macros + 1] = '{daemon_name}'
  macros[#macros + 1] = service
end

if login and login ~= '' then
  macros[#macros + 1] = '{auth_authen}'
  macros[#macros + 1] = login
end

mt.macro(conn, SMFIC_MAIL, (table.unpack or unpack)(macros))

if mt.mailfrom(conn, 'sender@example.org') then
  error 'mt.mailfrom() failed'
end
if mt.getreply(conn) ~= SMFIR_CONTINUE then
  error 'mt.mailfrom() unexpected reply'
end

mt.rcptto(conn, 'Milter.Rcpt+tag@example.org')

for k, v in pairs(innocuous_hdrs) do
  if mt.header(conn, k, v) then
    error(string.format('mt.header(%s) failed', k))
  end
end

if mt.eoh(conn) then
  error 'mt.eoh() failed'
end
if mt.getreply(conn) ~= SMFIR_CONTINUE then
  error 'mt.eoh() unexpected reply'
end
if mt.bodystring(conn, innocuous_msg .. '\r\n') then
  error 'mt.bodystring() failed'
end
if mt.getreply(conn) ~= SMFIR_CONTINUE then
  error 'mt.bodystring() unexpected reply'
end
if mt.eom(conn) then
  error 'mt.eom() failed'
end

-- With SMFIP_HDR_LEADSPC negotiated the value comes with its leading space
local function check_header(name, value)
  if not mt.eom_check(conn, MT_HDRADD, name, value) and
      not mt.eom_check(conn, MT_HDRADD, name, ' ' .. value) then
    error(string.format('unexpected %s, wanted %s', name, value))
  end
end

check_header('X-Trust', expected_trust)
check_header('X-Identity', expected_identity)

teardown()
