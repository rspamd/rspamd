*** Settings ***
Suite Setup     Fuzzy Setup TCP Boolean
Suite Teardown  Rspamd Redis Teardown
Resource        lib.robot

*** Variables ***
${MESSAGE}      ${RSPAMD_TESTDIR}/messages/spam_message.eml

*** Test Cases ***
Boolean Option Enables TCP With The Default Timeout
  Fuzzy Add Test  ${MESSAGE}
  Wait Until Keyword Succeeds  10x  0.2s
  ...  Rspamd Log Should Contain  fuzzy_tcp: connection established to
  # This one goes over the connection
  Scan File  ${MESSAGE}
  Expect Symbol  ${FLAG1_SYMBOL}
  Rspamd Log Should Contain  via TCP
  # The storage keeps an idle connection for longer than the client
  Wait Until Keyword Succeeds  10s  0.5s
  ...  Rspamd Log Should Contain  fuzzy_tcp: connection timeout for rule

*** Keywords ***
Fuzzy Setup TCP Boolean
  Set Suite Variable  ${RSPAMD_FUZZY_ALGORITHM}  siphash
  Set Suite Variable  ${RSPAMD_SETTINGS_FUZZY_WORKER}  tcp_timeout = 60s;
  Set Suite Variable  ${RSPAMD_SETTINGS_FUZZY_CHECK}  tcp = true;
  Rspamd Redis Setup

Rspamd Log Should Contain
  [Arguments]  ${text}
  ${log} =  Get File  ${RSPAMD_TMPDIR}/rspamd.log  encoding_errors=ignore
  Should Contain  ${log}  ${text}
