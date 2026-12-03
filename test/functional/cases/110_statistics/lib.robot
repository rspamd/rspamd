*** Settings ***
Library         Collections
Library         String
Library         ${RSPAMD_TESTDIR}/lib/rspamd.py
Resource        ${RSPAMD_TESTDIR}/lib/rspamd.robot
Variables       ${RSPAMD_TESTDIR}/lib/vars.py

*** Variables ***
${CONFIG}                 ${RSPAMD_TESTDIR}/configs/stats.conf
${MESSAGE_HAM}            ${RSPAMD_TESTDIR}/messages/ham.eml
${MESSAGE_SPAM}           ${RSPAMD_TESTDIR}/messages/spam_message.eml
${REDIS_SCOPE}            Suite
${RSPAMD_REDIS_SERVER}    null
${RSPAMD_SCOPE}           Suite
${RSPAMD_STATS_BACKEND}   redis
${RSPAMD_STATS_HASH}      null
${RSPAMD_STATS_KEY}       null
${RSPAMD_STATS_PER_USER}  ${EMPTY}
${RSPAMD_STATS_PREFIX}    ${EMPTY}
${RSPAMD_STATS_DIRECTORY}  ${EMPTY}

*** Keywords ***
Broken Learn Test
  ${result} =  Run Rspamc  -h  ${RSPAMD_LOCAL_ADDR}:${RSPAMD_PORT_CONTROLLER}  learn_spam  ${MESSAGE_SPAM}
  Check Rspamc  ${result}  Unknown statistics error

Empty Part Test
  Set Test Variable  ${MESSAGE}  ${RSPAMD_TESTDIR}/messages/empty_part.eml
  ${result} =  Run Rspamc  -h  ${RSPAMD_LOCAL_ADDR}:${RSPAMD_PORT_CONTROLLER}  learn_spam  ${MESSAGE}
  Check Rspamc  ${result}
  Scan File  ${MESSAGE}
  Expect Symbol  BAYES_SPAM

Learn
  [Arguments]  ${user}  ${class}  ${message}
  IF  "${user}"
    ${result} =  Run Rspamc  -d  ${user}  -h  ${RSPAMD_LOCAL_ADDR}:${RSPAMD_PORT_CONTROLLER}  learn_${class}  ${message}
  ELSE
    ${result} =  Run Rspamc  -h  ${RSPAMD_LOCAL_ADDR}:${RSPAMD_PORT_CONTROLLER}  learn_${class}  ${message}
  END
  Check Rspamc  ${result}

Learn Test
  [Arguments]  ${user}=${EMPTY}
  Set Suite Variable  ${RSPAMD_STATS_LEARNTEST}  0
  Set Test Variable  ${kwargs}  &{EMPTY}
  IF  "${user}"
    Set To Dictionary  ${kwargs}  Deliver-To=${user}
  END
  Learn  ${user}  spam  ${MESSAGE_SPAM}
  Learn  ${user}  ham  ${MESSAGE_HAM}
  Scan File  ${MESSAGE_SPAM}  &{kwargs}
  Expect Symbol  BAYES_SPAM
  Scan File  ${MESSAGE_HAM}  &{kwargs}
  Expect Symbol  BAYES_HAM
  Set Suite Variable  ${RSPAMD_STATS_LEARNTEST}  1

Learn For Recipient
  [Documentation]  A learn request with an envelope recipient; extra rspamc
  ...  options go first
  [Arguments]  ${rcpt}  ${class}  ${message}  @{options}
  ${result} =  Run Rspamc  @{options}  -r  ${rcpt}
  ...  -h  ${RSPAMD_LOCAL_ADDR}:${RSPAMD_PORT_CONTROLLER}  learn_${class}  ${message}
  RETURN  ${result}

Redis Reply
  [Documentation]  One Redis command, its reply as redis-cli prints it
  [Arguments]  @{command}
  ${result} =  Run Process  redis-cli  -h  ${RSPAMD_REDIS_ADDR}  -p  ${RSPAMD_REDIS_PORT}
  ...  @{command}
  Log  ${result.stdout}
  Log  ${result.stderr}
  Should Be Equal As Integers  ${result.rc}  0
  RETURN  ${result.stdout}

Rspamd Log Should Contain
  [Arguments]  ${text}
  Wait Until Keyword Succeeds  30x  1s  Rspamd Log Has  ${text}

Rspamd Log Has
  [Arguments]  ${text}
  ${log} =  Get File  ${RSPAMD_TMPDIR}/rspamd.log  encoding_errors=ignore
  Should Contain  ${log}  ${text}

Statistics Keys Should Be
  [Documentation]  The users that a statfile has statistics of, whatever
  ...  their order is
  [Arguments]  ${symbol}  @{keys}
  ${reply} =  Redis Reply  SMEMBERS  ${symbol}_keys
  @{got} =  Split To Lines  ${reply}
  Sort List  ${got}
  @{want} =  Copy List  ${keys}
  Sort List  ${want}
  Lists Should Be Equal  ${got}  ${want}

Statistics Dump
  [Arguments]  @{args}
  ${result} =  Run Process  ${RSPAMADM}
  ...  --var\=TMPDIR\=${RSPAMD_TMPDIR}
  ...  --var\=DBDIR\=${RSPAMD_TMPDIR}
  ...  --var\=LOCAL_CONFDIR\=/non-existent
  ...  --var\=CONFDIR\=${RSPAMD_TESTDIR}/../../conf/
  ...  statistics_dump  -c  ${CONFIG}  @{args}
  ...  env:RSPAMD_LOCAL_CONFDIR=/non-existent
  ...  env:RSPAMD_TMPDIR=${RSPAMD_TMPDIR}
  ...  env:RSPAMD_CONFDIR=${RSPAMD_TESTDIR}/../../conf/
  Log  ${result.stderr}
  Should Be Equal As Integers  ${result.rc}  0
  RETURN  ${result}

Relearn Test
  [Arguments]  ${user}=${EMPTY}
  IF  ${RSPAMD_STATS_LEARNTEST} == 0
    Fail  "Learn test was not run"
  END
  Learn  ${user}  ham  ${MESSAGE_SPAM}
  Set Test Variable  ${kwargs}  &{EMPTY}
  IF  "${user}"
    Set To Dictionary  ${kwargs}  Deliver-To=${user}
  END
  Scan File  ${MESSAGE_SPAM}  &{kwargs}
  ${pass} =  Run Keyword And Return Status  Expect Symbol  BAYES_HAM
  IF  ${pass}
    Pass Execution  What Me Worry
  END
  Do Not Expect Symbol  BAYES_SPAM
