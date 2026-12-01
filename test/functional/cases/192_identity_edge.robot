*** Settings ***
Documentation   What the edges put into a scan request (spec 3.3): the macros
...             of a milter session and how long they live.
Suite Setup     Edge Setup
Suite Teardown  Edge Teardown
Library         Process
Library         ${RSPAMD_TESTDIR}/lib/rspamd.py
Resource        ${RSPAMD_TESTDIR}/lib/rspamd.robot
Variables       ${RSPAMD_TESTDIR}/lib/vars.py

*** Variables ***
${CONFIG}             ${RSPAMD_TESTDIR}/configs/identity_edge.conf
${CONTROLLER_ERRORS}  False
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

*** Keywords ***
Edge Setup
  Rspamd Setup
  # Rspamd Startup Check only pings the TCP port of the normal worker
  @{ports} =  Create List  ${RSPAMD_PORT_PROXY}  ${RSPAMD_PORT_CONTROLLER}
  Set Suite Variable  @{EXTRA_PORTS}  @{ports}
  FOR  ${port}  IN  @{EXTRA_PORTS}
    Wait Until Keyword Succeeds  30x  0.2s  TCP Connect  ${RSPAMD_LOCAL_ADDR}  ${port}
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
