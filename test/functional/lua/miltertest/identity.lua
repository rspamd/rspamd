print('Check the identity of a scan that a milter session makes')

dofile './lib.lua'
dofile './data.lua'

-- Passed with -D: the address that the MTA reports for its client, the name
-- of the MTA service, the identity that the scan must end with and,
-- optionally, the envelope recipient
local reported_ip = client_ip
local service = daemon_name
local expected = expect

if not expected then
  error 'no expected identity'
end

setup(reported_ip)

-- The macros of the transaction: the queue id as usual and, when asked for,
-- the service name that an MTA sets per listener
if service and service ~= '' then
  mt.macro(conn, SMFIC_MAIL, 'i', 'test-id', '{daemon_name}', service)
else
  mt.macro(conn, SMFIC_MAIL, 'i', 'test-id')
end

if mt.mailfrom(conn, 'sender@example.org') then
  error 'mt.mailfrom() failed'
end
if mt.getreply(conn) ~= SMFIR_CONTINUE then
  error 'mt.mailfrom() unexpected reply'
end

mt.rcptto(conn, rcpt or 'Milter.Rcpt+tag@example.org')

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
if not mt.eom_check(conn, MT_HDRADD, 'X-Identity', expected) and
    not mt.eom_check(conn, MT_HDRADD, 'X-Identity', ' ' .. expected) then
  error('unexpected identity, wanted ' .. expected)
end

teardown()
