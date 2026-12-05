print('Check that the macros of one transaction do not reach the next one')

dofile './edge_lib.lua'

-- Passed with -D: the scenario to play. Each one runs two transactions over
-- one connection. The first has a login ({auth_authen}), a recipient mailer
-- ({rcpt_mailer}), the queue id `first` and two macros that the proxy is
-- configured to pass on, one of them as the tenant of the scan; the second
-- has none of these, and neither must have the scan of the second.
local what = scenario

-- What the MTA says once per connection: these must be there for every
-- transaction
local connect_macros = { '{daemon_name}', 'edge-mta.example.com', 'j', 'mx.example.com' }
local helo_macros = { '{tls_version}', 'TLSv1.3', '{cipher}', 'TLS_AES_256_GCM_SHA384' }

local first_mail = {
  'i', 'first',
  '{auth_authen}', 'alice@example.org',
  '{edge_tenant}', 'acme',
  '{edge_note}', 'of the first',
}
local first_rcpt = { '{rcpt_mailer}', 'local' }
local second_mail = { 'i', 'second' }

-- What every scenario wants from the scan of the second transaction
local expected = {
  ['Queue-ID'] = 'second',
  ['User'] = '-',
  ['user'] = '-',
  ['Mailer'] = '-',
  ['Identity-Tenant'] = '-',
  ['X-Edge-Note'] = '-',
  ['MTA-Name'] = 'edge-mta.example.com',
  ['TLS-Version'] = 'TLSv1.3',
}
-- And of its identity
local expected_identity = {
  status = 'implicit',
  tenant = '-',
  lane = 'inbound',
  account = 'edge.rcpt@example.org',
}

if what == 'abort' then
  -- SMFIC_ABORT in the middle of a transaction: what an MTA sends for RSET,
  -- for a lost client and after every message
  edge_connect(connect_macros, helo_macros)
  edge_envelope(first_mail, first_rcpt)
  mt.abort(conn)
  edge_transaction(second_mail)
elseif what == 'mail' then
  -- A second MAIL FROM with no SMFIC_ABORT before it
  edge_connect(connect_macros, helo_macros)
  edge_envelope(first_mail, first_rcpt)
  edge_transaction(second_mail)
elseif what == 'mail_bare' then
  -- The same, and the second MAIL FROM comes with no macros at all
  edge_connect(connect_macros, helo_macros)
  edge_envelope(first_mail, first_rcpt)
  edge_transaction(false)
  expected['Queue-ID'] = '-'
elseif what == 'completed' then
  -- The first transaction is scanned, the second follows with no SMFIC_ABORT
  edge_connect(connect_macros, helo_macros)
  edge_transaction(first_mail, first_rcpt)
  edge_expect('X-Edge', {
    ['Queue-ID'] = 'first',
    ['User'] = 'alice@example.org',
    ['Mailer'] = 'local',
    ['Identity-Tenant'] = 'acme',
    ['X-Edge-Note'] = 'of the first',
    ['MTA-Name'] = 'edge-mta.example.com',
  })
  edge_expect('X-Identity', { status = 'resolved', tenant = 'acme', lane = 'outbound' })
  edge_transaction(second_mail)
elseif what == 'fresh' then
  -- The macros that the second transaction does send are the ones it gets
  edge_connect(connect_macros, helo_macros)
  edge_envelope(first_mail, first_rcpt)
  mt.abort(conn)
  edge_transaction({ 'i', 'second', '{auth_authen}', 'bob@example.org' },
      { '{rcpt_mailer}', 'relay' })
  expected['User'] = 'bob@example.org'
  expected['user'] = 'bob@example.org'
  expected_identity.lane = 'outbound'
  expected_identity.account = 'bob@example.org'
  expected['Mailer'] = 'relay'
elseif what == 'connection' then
  -- A macro that the MTA sends with CONNECT belongs to the connection, the
  -- login included: a value of one transaction hides it for that transaction
  -- only
  connect_macros[#connect_macros + 1] = '{auth_authen}'
  connect_macros[#connect_macros + 1] = 'carol@example.org'
  edge_connect(connect_macros, helo_macros)
  edge_envelope(first_mail, first_rcpt)
  mt.abort(conn)
  edge_transaction(second_mail)
  expected['User'] = 'carol@example.org'
  expected['user'] = 'carol@example.org'
  expected_identity.lane = 'outbound'
  expected_identity.account = 'carol@example.org'
elseif what == 'split' then
  -- Two macro commands before one MAIL FROM add up
  edge_connect(connect_macros, helo_macros)
  edge_envelope(first_mail, first_rcpt)
  mt.abort(conn)
  mt.macro(conn, SMFIC_MAIL, 'i', 'second')
  edge_transaction({ '{auth_authen}', 'bob@example.org' })
  expected['User'] = 'bob@example.org'
  expected['user'] = 'bob@example.org'
  expected_identity.lane = 'outbound'
  expected_identity.account = 'bob@example.org'
else
  edge_fail('unknown scenario: ' .. tostring(what))
end

edge_expect('X-Edge', expected)
edge_expect('X-Identity', expected_identity)
edge_disconnect()
