*** Settings ***
Documentation   What the edges put into a scan request (spec 3.3): the macros
...             of a milter session and how long they live, and the client
...             certificate that an MTA reports. Most cases run with
...             connectors configured; the ones that are about the legacy
...             mode restart rspamd with a configuration that has none.
Suite Setup     Edge Setup
Suite Teardown  Edge Teardown
Test Setup      Edge Mode  connectors
Library         Process
Library         ${RSPAMD_TESTDIR}/lib/rspamd.py
Resource        ${RSPAMD_TESTDIR}/lib/rspamd.robot
Variables       ${RSPAMD_TESTDIR}/lib/vars.py

*** Variables ***
${CERT_MACROS}        {cert_issuer}=Edge Test CA|{cert_subject}=mta-client.example.org
${CONFIG}             ${RSPAMD_TESTDIR}/configs/identity_edge.conf
${CONFIG_CONNECTORS}  ${RSPAMD_TESTDIR}/configs/identity_edge.conf
${CONFIG_LEGACY}      ${RSPAMD_TESTDIR}/configs/identity_edge_legacy.conf
${CONTROLLER_ERRORS}  False
${MESSAGE}            ${RSPAMD_TESTDIR}/messages/spam_message.eml
${RSPAMD_SCOPE}       Suite
${RSPAMD_URL_TLD}     ${RSPAMD_TESTDIR}/../lua/unit/test_tld.dat

*** Test Cases ***
# ---------------------------------------------------------------------------
# Milter macros belong to a connection or to one transaction of it
# ---------------------------------------------------------------------------
MACROS - AN ABORTED TRANSACTION LEAVES NOTHING TO THE NEXT ONE
  [Documentation]  SMFIC_ABORT is what an MTA sends for RSET. The login and
  ...  the mailer of the aborted transaction are gone, the macros that came
  ...  with CONNECT and HELO are still there.
  Milter Edge  edge_abort.lua  ${RSPAMD_PORT_PROXY}  scenario=abort

MACROS - A SECOND MAIL FROM WITH NO ABORT STARTS FROM NOTHING AS WELL
  Milter Edge  edge_abort.lua  ${RSPAMD_PORT_PROXY}  scenario=mail

MACROS - A SECOND MAIL FROM THAT COMES WITH NO MACROS AT ALL
  Milter Edge  edge_abort.lua  ${RSPAMD_PORT_PROXY}  scenario=mail_bare

MACROS - A SCANNED TRANSACTION LEAVES NOTHING TO THE NEXT ONE
  Milter Edge  edge_abort.lua  ${RSPAMD_PORT_PROXY}  scenario=completed

MACROS - THE NEXT TRANSACTION GETS ITS OWN
  Milter Edge  edge_abort.lua  ${RSPAMD_PORT_PROXY}  scenario=fresh

MACROS - WHAT COMES WITH CONNECT STAYS FOR THE CONNECTION
  [Documentation]  The MTA decides what belongs to the connection: a login
  ...  that it sends with CONNECT outlives a transaction that had another one
  Milter Edge  edge_abort.lua  ${RSPAMD_PORT_PROXY}  scenario=connection

MACROS - TWO MACRO COMMANDS OF ONE STAGE ADD UP
  Milter Edge  edge_abort.lua  ${RSPAMD_PORT_PROXY}  scenario=split

# ---------------------------------------------------------------------------
# The client certificate that an MTA reports
# ---------------------------------------------------------------------------
CERT - A CERTIFICATE OF OUR CA GETS ITS OWN HEADER
  [Documentation]  The MTA is trusted for credentials: the subject is one,
  ...  the lane is outbound and a resolver is told about it. The login header
  ...  is written as before.
  Milter Edge  edge_request.lua  ${RSPAMD_PORT_PROXY}  helo=${CERT_MACROS}
  ...  expect_edge=TLS-Cert-Subject=mta-client.example.org;TLS-Cert-Issuer=Edge Test CA;User=mta-client.example.org;user=mta-client.example.org;ctx_cert=mta-client.example.org
  ...  expect_identity=status=implicit;lane=outbound;connector=api

CERT - A CERTIFICATE AND A LOGIN ARE TOLD APART
  [Documentation]  The login header has both values, as it always had (the
  ...  task takes the last one); the certificate header has the subject alone
  Milter Edge  edge_request.lua  ${RSPAMD_PORT_PROXY}  helo=${CERT_MACROS}
  ...  mail=i=edge-request|{auth_authen}=alice@example.org
  ...  expect_edge=TLS-Cert-Subject=mta-client.example.org;User=alice@example.org;user=mta-client.example.org;ctx_cert=mta-client.example.org
  ...  expect_identity=lane=outbound;connector=api

CERT - A CERTIFICATE OF ANOTHER CA IS NO CREDENTIAL
  [Documentation]  Many SMTP clients present a certificate of a public CA
  ...  when they deliver mail: that makes no login and no outbound lane
  Milter Edge  edge_request.lua  ${RSPAMD_PORT_PROXY}
  ...  helo={cert_issuer}=Some Public CA|{cert_subject}=mta-client.example.org
  ...  expect_edge=TLS-Cert-Subject=-;TLS-Cert-Issuer=Some Public CA;User=-;user=-;ctx_cert=-
  ...  expect_identity=lane=inbound;account=edge.rcpt@example.org;connector=api

CERT - NO CERTIFICATE AT ALL
  Milter Edge  edge_request.lua  ${RSPAMD_PORT_PROXY}
  ...  expect_edge=TLS-Cert-Subject=-;TLS-Cert-Issuer=-;User=-;ctx_cert=-
  ...  expect_identity=lane=inbound;connector=api

CERT - FROM AN MTA THAT IS NOT TRUSTED FOR CREDENTIALS
  [Documentation]  The connector of this MTA has no `user` bit: neither the
  ...  certificate nor the login that is made of it reaches the scan
  Milter Edge  edge_request.lua  ${RSPAMD_PORT_FUZZY}  helo=${CERT_MACROS}
  ...  expect_edge=TLS-Cert-Subject=-;User=-;user=-;ctx_cert=-;TLS-Cert-Issuer=Edge Test CA
  ...  expect_identity=lane=inbound;account=edge.rcpt@example.org;connector=mx

CERT - A SESSION THAT IS PASSED ON TO A WORKER
  Milter Edge  edge_request.lua  ${RSPAMD_PORT_FUZZY_SLAVE}  helo=${CERT_MACROS}
  ...  expect_edge=TLS-Cert-Subject=mta-client.example.org;User=mta-client.example.org;ctx_cert=mta-client.example.org
  ...  expect_identity=lane=outbound;connector=api

CERT - A SESSION OF AN UNTRUSTED MTA THAT IS PASSED ON TO A WORKER
  Milter Edge  edge_request.lua  ${RSPAMD_PORT_CONTROLLER_SLAVE}  helo=${CERT_MACROS}
  ...  expect_edge=TLS-Cert-Subject=-;User=-;user=-;ctx_cert=-
  ...  expect_identity=lane=inbound;connector=mx

CERT - THE HEADER OF AN HTTP CLIENT IS GATED AS A LOGIN IS
  [Documentation]  `msa` is trusted for credentials, `mx` is not
  Scan File Via  ${MESSAGE}  port=${RSPAMD_PORT_NORMAL}  Rcpt=rcpt@example.com
  ...  MTA-Tag=msa  TLS-Cert-Subject=mta-client.example.org
  Expect Symbol With Option  EDGE_REQUEST  TLS-Cert-Subject=mta-client.example.org
  Expect Symbol With Option  EDGE_REQUEST  ctx_cert=mta-client.example.org
  Expect Symbol With Option  IDENTITY_DUMP  lane=outbound
  Expect Symbol With Option  IDENTITY_DUMP  connector=msa
  Scan File Via  ${MESSAGE}  port=${RSPAMD_PORT_NORMAL}  Rcpt=rcpt@example.com
  ...  TLS-Cert-Subject=mta-client.example.org
  Expect Symbol With Option  EDGE_REQUEST  TLS-Cert-Subject=-
  Expect Symbol With Option  EDGE_REQUEST  ctx_cert=-
  Expect Symbol With Option  IDENTITY_DUMP  lane=inbound
  Expect Symbol With Option  IDENTITY_DUMP  connector=mx

CERT - LEGACY MODE BELIEVES THE MTA
  [Documentation]  With no connectors a certificate is believed from any
  ...  MTA, as its login is
  [Setup]  Edge Mode  legacy
  Milter Edge  edge_request.lua  ${RSPAMD_PORT_PROXY}  helo=${CERT_MACROS}
  ...  expect_edge=TLS-Cert-Subject=mta-client.example.org;User=mta-client.example.org;user=mta-client.example.org
  ...  expect_identity=status=implicit;lane=outbound;connector=-

CERT - A PROXY THAT KNOWS NO CA
  [Documentation]  Without `client_ca_name` no certificate is a credential;
  ...  the issuer is passed on for the rules, as before
  [Setup]  Edge Mode  legacy
  Milter Edge  edge_request.lua  ${RSPAMD_PORT_FUZZY}  helo=${CERT_MACROS}
  ...  expect_edge=TLS-Cert-Subject=-;User=-;user=-;TLS-Cert-Issuer=Edge Test CA
  ...  expect_identity=lane=inbound;connector=-

*** Keywords ***
Edge Setup
  Start Edge  connectors

Start Edge
  [Documentation]  Starts rspamd with connectors configured or without them
  [Arguments]  ${mode}
  IF  '${mode}' == 'legacy'
    Set Suite Variable  ${CONFIG}  ${CONFIG_LEGACY}
    @{ports} =  Create List  ${RSPAMD_PORT_PROXY}  ${RSPAMD_PORT_FUZZY}
    ...  ${RSPAMD_PORT_CONTROLLER}
    @{sockets} =  Create List  scan.sock  milter.sock
  ELSE
    Set Suite Variable  ${CONFIG}  ${CONFIG_CONNECTORS}
    @{ports} =  Create List  ${RSPAMD_PORT_PROXY}  ${RSPAMD_PORT_FUZZY}
    ...  ${RSPAMD_PORT_FUZZY_SLAVE}  ${RSPAMD_PORT_CONTROLLER_SLAVE}
    ...  ${RSPAMD_PORT_CONTROLLER}
    @{sockets} =  Create List  scan.sock
  END
  Rspamd Setup
  Set Suite Variable  ${EDGE_MODE}  ${mode}
  Set Suite Variable  @{EXTRA_PORTS}  @{ports}
  Set Suite Variable  ${SCAN_SOCKET}  ${RSPAMD_TMPDIR}/scan.sock
  Set Suite Variable  ${MILTER_SOCKET}  ${RSPAMD_TMPDIR}/milter.sock
  # Rspamd Startup Check only pings the TCP port of the normal worker
  FOR  ${sock}  IN  @{sockets}
    Wait Until Keyword Succeeds  30x  0.2s  Unix Socket Connect  ${RSPAMD_TMPDIR}/${sock}
  END
  FOR  ${port}  IN  @{EXTRA_PORTS}
    Wait Until Keyword Succeeds  30x  0.2s  TCP Connect  ${RSPAMD_LOCAL_ADDR}  ${port}
  END

Edge Mode
  [Documentation]  Restarts rspamd if it does not run in the wanted mode
  [Arguments]  ${mode}
  IF  '${EDGE_MODE}' != '${mode}'
    Edge Teardown
    Start Edge  ${mode}
  END

Edge Teardown
  Rspamd Teardown
  # Ports that Wait For Rspamd Ports Released does not know about, and that
  # the next suite on this pabot worker may bind
  FOR  ${port}  IN  @{EXTRA_PORTS}
    Run Keyword And Warn On Failure  Wait Until Keyword Succeeds  30x  1s
    ...  Port Is Free  ${RSPAMD_LOCAL_ADDR}  ${port}
  END

Milter Edge
  [Documentation]  One miltertest script against the milter proxy at `port`;
  ...  the other arguments reach the script as its -D variables. The script
  ...  checks the X-Edge and X-Identity headers that the scan adds.
  [Arguments]  ${script}  ${port}  &{vars}
  Skip If  not ${HAVE_MILTERTEST}  msg=miltertest not installed
  @{defs} =  Create List
  FOR  ${name}  ${value}  IN  &{vars}
    Append To List  ${defs}  -D${name}\=${value}
  END
  ${result} =  Run Process  miltertest
  ...  -Dport\=${port}  -Dhost\=${RSPAMD_LOCAL_ADDR}  @{defs}
  ...  -s  ${RSPAMD_TESTDIR}/lua/miltertest/${script}
  ...  cwd=${RSPAMD_TESTDIR}/lua/miltertest
  Log  ${result.rc}
  Log  ${result.stdout}
  Log  ${result.stderr}
  Should Be Equal As Integers  ${result.rc}  0  msg=${result.stdout} ${result.stderr}  values=false
