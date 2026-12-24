*** Settings ***
Documentation    Regression test for history reset over the Redis backend
...              (issue #2910). Reset must clear ALL rows, including the
...              newest one that LPUSH places at list index 0. Errors of Redis
...              must give a reply that is valid JSON.
Suite Setup      Rspamd Redis Setup
Suite Teardown   Rspamd Redis Teardown
Library          Process
Library          ${RSPAMD_TESTDIR}/lib/rspamd.py
Resource         ${RSPAMD_TESTDIR}/lib/rspamd.robot
Variables        ${RSPAMD_TESTDIR}/lib/vars.py


*** Variables ***
${CONFIG}             ${RSPAMD_TESTDIR}/configs/history_redis.conf
${MESSAGE}            ${RSPAMD_TESTDIR}/messages/spam_message.eml
${REDIS_SCOPE}        Suite
${RSPAMD_SCOPE}       Suite
${RSPAMD_URL_TLD}     ${RSPAMD_TESTDIR}/../lua/unit/test_tld.dat


*** Test Cases ***
Reset clears all Redis history rows
  Scan File  ${MESSAGE}
  # LPUSH is async — wait until the scan's row is visible before resetting
  Wait Until Keyword Succeeds  10x  0.5s  History Should Have Rows  1
  ${result} =  HTTP  POST  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_CONTROLLER}  /historyreset
  Should Be Equal As Integers  ${result}[0]  200
  Check JSON  ${result}[1]
  # Regression: must be 0, not 1. Before the DEL fix LTRIM kept index 0.
  Wait Until Keyword Succeeds  10x  0.5s  History Should Have Rows  0

Redis errors are reported as a text in JSON
  Scan File  ${MESSAGE}
  Wait Until Keyword Succeeds  10x  0.5s  History Should Have Rows  1
  ${key} =  Redis Command  --scan  --pattern  rs_history*
  # LRANGE does not work for a string
  Redis Command  SET  ${key}  not a list
  History Request Should Fail  GET  /history  WRONGTYPE
  Redis Command  ACL  SETUSER  default  -del
  History Request Should Fail  POST  /historyreset  NOPERM
  [Teardown]  Redis Command  ACL  SETUSER  default  +del


*** Keywords ***
Redis Command
  [Arguments]  @{args}
  ${result} =  Run Process  redis-cli  -h  ${RSPAMD_REDIS_ADDR}  -p  ${RSPAMD_REDIS_PORT}  @{args}
  Should Be Equal As Integers  ${result.rc}  0  ${result.stderr}
  RETURN  ${result.stdout}

History Request Should Fail
  [Arguments]  ${method}  ${path}  ${error}
  @{result} =  HTTP  ${method}  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_CONTROLLER}  ${path}
  Should Be Equal As Integers  ${result}[0]  504
  ${reply} =  Evaluate  json.loads($result[1])  modules=json
  Should Start With  ${reply}[error]  ${error}

History Should Have Rows
  [Arguments]  ${expected}
  @{result} =  HTTP  GET  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_CONTROLLER}  /history
  ${history} =  Check JSON  ${result}[1]
  ${n} =  Get Length  ${history}[rows]
  Should Be Equal As Integers  ${n}  ${expected}
