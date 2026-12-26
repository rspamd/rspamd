*** Settings ***
Suite Setup     Tcp Frame Length Setup
Suite Teardown  Tcp Frame Length Teardown
Library         ${RSPAMD_TESTDIR}/lib/rspamd.py
Resource        ${RSPAMD_TESTDIR}/lib/rspamd.robot
Variables       ${RSPAMD_TESTDIR}/lib/vars.py

*** Variables ***
${CONFIG}       ${RSPAMD_TESTDIR}/configs/fuzzy-tcp-frames.conf
${DUMMY_LOG}    ${RSPAMD_TMP_PREFIX}/dummy_fuzzy_tcp-${RSPAMD_PORT_FUZZY}.log
${DUMMY_PID}    ${RSPAMD_TMP_PREFIX}/dummy_fuzzy_tcp-${RSPAMD_PORT_FUZZY}.pid
${MESSAGE}      ${RSPAMD_TESTDIR}/messages/spam_message.eml
${RSPAMD_SCOPE}  Suite

*** Test Cases ***
Connection Is Closed On A Wrong Frame Length
  # A scan opens a connection, the next one sends a command over it
  Wait Until Keyword Succeeds  60s  0.2s  Scan And Check That Dummy Is Done
  ${log} =  Get File  ${DUMMY_LOG}
  Should Contain  ${log}  none: alive
  Should Contain  ${log}  0x0: closed
  Should Contain  ${log}  0x4000: closed
  Should Contain  ${log}  0x8090: closed
  Should Contain  ${log}  0x200: closed

*** Keywords ***
Scan And Check That Dummy Is Done
  Scan File  ${MESSAGE}
  Process Should Be Stopped  ${DUMMY_PROC}

Tcp Frame Length Setup
  ${proc} =  Start Dummy Service  dummy_fuzzy_tcp.py  ${DUMMY_PID}  ${DUMMY_LOG}
  ...  ${RSPAMD_TESTDIR}/util/dummy_fuzzy_tcp.py  ${RSPAMD_PORT_FUZZY}  ${DUMMY_PID}
  Set Suite Variable  ${DUMMY_PROC}  ${proc}
  Rspamd Setup

Tcp Frame Length Teardown
  Rspamd Teardown
  Terminate Process  ${DUMMY_PROC}
