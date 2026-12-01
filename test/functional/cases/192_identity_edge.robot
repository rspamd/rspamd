*** Settings ***
Documentation   What the edges put into a scan request (spec 3.3): the macros
...             of a milter session and how long they live, the client
...             certificate that an MTA reports, and the macros that a proxy
...             is configured to pass on (`milter_macros`), identity
...             assertions included. Most cases run with connectors
...             configured; the ones that are about the legacy mode restart
...             rspamd with a configuration that has none.
Suite Setup     Edge Setup
Suite Teardown  Edge Teardown
Test Setup      Edge Mode  connectors
Library         Process
Library         ${RSPAMD_TESTDIR}/lib/rspamd.py
Resource        ${RSPAMD_TESTDIR}/lib/rspamd.robot
Variables       ${RSPAMD_TESTDIR}/lib/vars.py

*** Variables ***
${ASSERT_MACROS}      {edge_tenant}=acme|{edge_account}=Bob+x@Example.com|{edge_lane}=outbound|{edge_note}=hello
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
  [Documentation]  SMFIC_ABORT is what an MTA sends for RSET. The login, the
  ...  mailer and the tenant of the aborted transaction are gone, the macros
  ...  that came with CONNECT and HELO are still there.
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

# ---------------------------------------------------------------------------
# milter_macros: more macros as request headers
# ---------------------------------------------------------------------------
MILTER MACROS - A MACRO BECOMES A REQUEST HEADER
  [Documentation]  Of any stage of the session, after the fixed table
  Milter Edge  edge_request.lua  ${RSPAMD_PORT_PROXY}
  ...  mail=i=edge-request|{edge_note}=hello|{unmapped}=nothing
  ...  rcpt={rcpt_addr}=edge.rcpt+tag@example.org
  ...  expect_edge=X-Edge-Note=hello;X-Edge-Rcpt=edge.rcpt+tag@example.org;Queue-ID=edge-request;Identity-Tenant=-
  ...  expect_identity=status=implicit;tenant=-;lane=inbound;connector=api

MILTER MACROS - AN MTA THAT MAY ASSERT NAMES THE TENANT
  [Documentation]  The connector of this MTA has the `identity` bit
  Milter Edge  edge_request.lua  ${RSPAMD_PORT_PROXY}  mail=${ASSERT_MACROS}
  ...  expect_edge=Identity-Tenant=acme;Identity-Account=Bob+x@Example.com;Identity-Lane=outbound;X-Edge-Note=hello
  ...  expect_identity=status=resolved;source=asserted;tenant=acme;account=bob@example.com;lane=outbound;connector=api

MILTER MACROS - AN MTA THAT MAY NOT ASSERT IS NOT BELIEVED
  [Documentation]  The operator has mapped the macros, but the connector of
  ...  this MTA has no `identity` bit: the assertions are dropped before the
  ...  scan, a header that nothing guards is not
  Milter Edge  edge_request.lua  ${RSPAMD_PORT_FUZZY}  mail=${ASSERT_MACROS}
  ...  expect_edge=Identity-Tenant=-;Identity-Account=-;Identity-Lane=-;X-Edge-Note=hello
  ...  expect_identity=status=implicit;source=implicit;tenant=-;account=edge.rcpt@example.org;lane=inbound;connector=mx
  # The session did have the header: it was the gate that took it away
  Rspamd Log Should Contain  drop request header Identity-Tenant: the source is not trusted for identity

MILTER MACROS - ASSERTIONS OF A SESSION THAT IS PASSED ON TO A WORKER
  Milter Edge  edge_request.lua  ${RSPAMD_PORT_FUZZY_SLAVE}  mail=${ASSERT_MACROS}
  ...  expect_edge=Identity-Tenant=acme;X-Edge-Note=hello
  ...  expect_identity=status=resolved;source=asserted;tenant=acme;account=bob@example.com;lane=outbound;connector=api

MILTER MACROS - ASSERTIONS OF AN UNTRUSTED MTA ARE NOT PASSED ON
  Milter Edge  edge_request.lua  ${RSPAMD_PORT_CONTROLLER_SLAVE}  mail=${ASSERT_MACROS}
  ...  expect_edge=Identity-Tenant=-;Identity-Account=-;Identity-Lane=-;X-Edge-Note=hello
  ...  expect_identity=status=implicit;tenant=-;account=edge.rcpt@example.org;lane=inbound;connector=mx

MILTER MACROS - A TAG FROM A MACRO CHOOSES AMONG THE CONNECTORS OF THE MTA
  [Documentation]  As an MTA-Tag header of an HTTP client does: `msa` lists
  ...  this MTA and is trusted for logins, but not for assertions
  Milter Edge  edge_request.lua  ${RSPAMD_PORT_FUZZY}
  ...  mail={edge_tag}=msa|{auth_authen}=alice@example.org|{edge_tenant}=acme
  ...  expect_edge=MTA-Tag=msa;User=alice@example.org;user=alice@example.org;Identity-Tenant=-
  ...  expect_identity=status=implicit;tenant=-;account=alice@example.org;lane=outbound;connector=msa

MILTER MACROS - THE TAG OF THE OPERATOR WINS OVER THE ONE OF A MACRO
  Milter Edge  edge_request.lua  ${RSPAMD_PORT_PROXY}
  ...  mail={edge_tag}=msa|{edge_tenant}=acme
  ...  expect_edge=MTA-Tag=api;Identity-Tenant=acme
  ...  expect_identity=status=resolved;tenant=acme;connector=api

MILTER MACROS - A BAD ENTRY FAILS THE CONFIGURATION LOAD
  [Template]  Milter Macros Are Refused
  "daemon_port" = "MTA-Tag";              write it as the MTA sends it
  "{daemon port}" = "MTA-Tag";            a name is made of letters, digits
  "{note}" = "X Note";                    invalid header name
  "{note}" = "User";                      cannot be passed as the header User: a milter session sets it itself
  "{note}" = "ip";                        cannot be passed as the header IP: a milter session sets it itself
  "{note}" = "Host";                      it belongs to the HTTP transport
  "{note}" = "File";                      it names another source of the message
  "{note}" = "Identity-Connector";        a proxy writes it itself
  "{note}" = ["X-Note", "Rcpt"];          cannot be passed as the header Rcpt
  "{note}" = 5;                           must be a string
  "{a}" = "X-A"; "{b}" { c = "X-B"; }     must be a string

MILTER MACROS - A GOOD OPTION PASSES THE CONFIGURATION TEST
  ${result} =  Milter Macros Config Test
  ...  "{daemon_port}" = "MTA-Tag"; "{rspamd_tenant}" = "Identity-Tenant"; i = ["X-Queue", "X-Id"]; "{note}" = "Deliver-To"; "{note}" = "Settings-ID";
  Should Be Equal As Integers  ${result.rc}  0  msg=${result.stdout} ${result.stderr}  values=false
  Should Contain  ${result.stdout}  syntax OK

# ---------------------------------------------------------------------------
# Legacy mode: no connectors are configured. Kept together, as rspamd is
# restarted for them.
# ---------------------------------------------------------------------------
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

MILTER MACROS - LEGACY MODE GATES THE ASSERTIONS AS WELL
  [Documentation]  An MTA that connects over TCP has no connector and may
  ...  not assert; what legacy mode has always believed is still believed
  [Setup]  Edge Mode  legacy
  Milter Edge  edge_request.lua  ${RSPAMD_PORT_PROXY}
  ...  mail=${ASSERT_MACROS}|{auth_authen}=alice@example.org
  ...  expect_edge=Identity-Tenant=-;Identity-Account=-;Identity-Lane=-;X-Edge-Note=hello;User=alice@example.org
  ...  expect_identity=status=implicit;tenant=-;account=alice@example.org;lane=outbound;connector=-

MILTER MACROS - AN MTA ON A UNIX SOCKET MAY ASSERT IN LEGACY MODE
  [Documentation]  A unix socket peer is trusted for everything
  [Setup]  Edge Mode  legacy
  Milter Edge  edge_request.lua  ${RSPAMD_PORT_PROXY}  sock=${MILTER_SOCKET}
  ...  mail=${ASSERT_MACROS}
  ...  expect_edge=Identity-Tenant=acme;X-Edge-Note=hello
  ...  expect_identity=status=resolved;source=asserted;tenant=acme;account=bob@example.com;lane=outbound;connector=unix

*** Keywords ***
Milter Macros Config Test
  [Documentation]  `rspamadm configtest` of a milter proxy with this content
  ...  of the `milter_macros` option
  [Arguments]  ${entries}
  ${conf} =  Catenate  SEPARATOR=\n
  ...  options { pidfile = "${RSPAMD_TMPDIR}/configtest.pid"; }
  ...  worker "rspamd_proxy" {
  ...    bind_socket = "${RSPAMD_LOCAL_ADDR}:${RSPAMD_PORT_PROXY}";
  ...    milter = true;
  ...    milter_macros { ${entries} }
  ...    upstream { local { self_scan = true; default = true; } }
  ...  }
  Create File  ${RSPAMD_TMPDIR}/milter_macros.conf  ${conf}
  ${result} =  Run Process  ${RSPAMADM}  configtest  -c  ${RSPAMD_TMPDIR}/milter_macros.conf
  Log  ${result.stdout}
  Log  ${result.stderr}
  RETURN  ${result}

Milter Macros Are Refused
  [Arguments]  ${entries}  ${why}
  ${result} =  Milter Macros Config Test  ${entries}
  Should Not Be Equal As Integers  ${result.rc}  0  msg=accepted: ${entries}  values=false
  Should Contain  ${result.stdout}${result.stderr}  ${why}
  Should Contain  ${result.stdout}${result.stderr}  syntax BAD

Rspamd Log Should Contain
  [Arguments]  ${text}
  ${log} =  Get File  ${RSPAMD_TMPDIR}/rspamd.log  encoding_errors=ignore
  Should Contain  ${log}  ${text}  msg=no '${text}' in rspamd.log  values=false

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
