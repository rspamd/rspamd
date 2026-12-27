*** Settings ***
Suite Setup     Proxy Keepalive Setup
Suite Teardown  Proxy Keepalive Teardown
Library         String
Library         ${RSPAMD_TESTDIR}/lib/rspamd.py
Resource        ${RSPAMD_TESTDIR}/lib/rspamd.robot
Variables       ${RSPAMD_TESTDIR}/lib/vars.py

*** Variables ***
# There is no controller
${CONTROLLER_ERRORS}  False
${CONFIG}          ${RSPAMD_TESTDIR}/configs/proxy_keepalive.conf
${MESSAGE}         ${RSPAMD_TESTDIR}/messages/spam_message.eml
${RSPAMD_SCOPE}    Suite
${RSPAMD_URL_TLD}  ${RSPAMD_TESTDIR}/../lua/unit/test_tld.dat
${SCANS}           ${8}

*** Test Cases ***
Mirror connections are kept or closed
  [Documentation]  A mirror with keepalive gets all messages through one
  ...              connection. The worker used to crash on the second message.
  ...              A mirror without keepalive gets a new connection for each
  ...              message, and the proxy closes it: these sockets used to stay
  ...              open if the upstream had keepalive.
  Set Test Variable  ${RSPAMD_PORT_NORMAL}  ${RSPAMD_PORT_PROXY}
  Scan And Wait For Mirrors
  ${before} =  Wait Until Keyword Succeeds  10x  0.1s  Settled Open Files
  Repeat Keyword  ${SCANS - 1} times  Scan And Wait For Mirrors
  Client Ports Are  kept  ${1}
  Client Ports Are  closed  ${SCANS}
  # The same process with the same number of open files
  Wait Until Keyword Succeeds  10x  0.2s  Open Files Are  ${before}

*** Keywords ***
Messages Of
  [Arguments]  ${backend}
  ${log} =  Get File  ${DUMMY_HTTP_LOG}
  ${ports} =  Get Regexp Matches  ${log}  ${backend} got a message from port (\\d+)  1
  RETURN  ${ports}

Mirrors Have Finished
  ${log} =  Get File  ${RSPAMD_TMPDIR}/rspamd.log
  ${sent} =  Get Regexp Matches  ${log}  send request to (kept|closed)\\b
  ${finished} =  Get Regexp Matches  ${log}  finished mirror connection to (kept|closed);
  Length Should Be  ${finished}  ${{len($sent)}}

Scan And Wait For Mirrors
  [Documentation]  A connection gets to the keepalive pool at the end of the
  ...              reply, and the client may have its own reply before that.
  Scan File  ${MESSAGE}
  Wait Until Keyword Succeeds  50x  0.1s  Mirrors Have Finished

Client Ports Are
  [Arguments]  ${backend}  ${count}
  ${ports} =  Messages Of  ${backend}
  ${unique} =  Evaluate  set($ports)
  Length Should Be  ${unique}  ${count}

Settled Open Files
  [Documentation]  The proxy closes the sockets of a scan after the client has
  ...              got its reply.
  ${first} =  Worker Open Files  ${RSPAMD_TMPDIR}  rspamd_proxy
  Sleep  0.2s
  ${second} =  Worker Open Files  ${RSPAMD_TMPDIR}  rspamd_proxy
  Should Be Equal  ${first}  ${second}
  RETURN  ${second}

Open Files Are
  [Arguments]  ${expected}
  ${now} =  Worker Open Files  ${RSPAMD_TMPDIR}  rspamd_proxy
  Should Be Equal  ${now}  ${expected}

Proxy Keepalive Setup
  Run Dummy Http
  Rspamd Setup  check_port=${RSPAMD_PORT_PROXY}

Proxy Keepalive Teardown
  Rspamd Teardown
  Dummy Http Teardown
