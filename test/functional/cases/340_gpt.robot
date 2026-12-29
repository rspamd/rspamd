*** Settings ***
Test Teardown   Run Keywords  Dummy Http Teardown  AND  Rspamd Redis Teardown
Library         ${RSPAMD_TESTDIR}/lib/rspamd.py
Resource        ${RSPAMD_TESTDIR}/lib/rspamd.robot
Variables       ${RSPAMD_TESTDIR}/lib/vars.py

*** Variables ***
${CONFIG}          ${RSPAMD_TESTDIR}/configs/gpt.conf
${MESSAGE}         ${RSPAMD_TESTDIR}/messages/spam_message.eml
${REDIS_SCOPE}     Test
${RSPAMD_SCOPE}    Test
${RSPAMD_URL_TLD}  ${RSPAMD_TESTDIR}/../lua/unit/test_tld.dat
${SETTINGS}        {symbols_enabled = [GPT_CHECK]}

*** Test Cases ***
The next scan gets a verdict after a failed OpenAI reply
  Verdict Follows Failed Reply  openai

The next scan gets a verdict after a failed Ollama reply
  Verdict Follows Failed Reply  ollama

A verdict counts once after waiting for a scan that never ends
  [Setup]  Gpt Setup  /request  openai  1s
  Scan File  ${MESSAGE}  Settings=${SETTINGS}
  Expect Symbol With Score  GPT_SPAM  2.4
  ${result} =  Run Process  redis-cli  -h  ${RSPAMD_REDIS_ADDR}  -p  ${RSPAMD_REDIS_PORT}  KEYS  rsllm_*
  Redis SET  ${result.stdout}  PENDING:{"hostname": "other"}
  Scan File  ${MESSAGE}  Settings=${SETTINGS}
  Expect Symbol With Score  GPT_SPAM  2.4

*** Keywords ***
Verdict Follows Failed Reply
  [Arguments]  ${type}
  # A scan that waits for the failed one runs into the task timeout
  Gpt Setup  /error_once  ${type}  10s
  Scan File  ${MESSAGE}  Settings=${SETTINGS}
  Expect Symbol With Score  GPT_UNCERTAIN  1.0
  Scan File  ${MESSAGE}  Settings=${SETTINGS}
  Expect Symbol With Score  GPT_SPAM  2.4

Gpt Setup
  [Arguments]  ${path}  ${type}  ${timeout}
  Set Test Variable  ${RSPAMD_GPT_PATH}  ${path}
  Set Test Variable  ${RSPAMD_GPT_TYPE}  ${type}
  Set Test Variable  ${RSPAMD_GPT_TIMEOUT}  ${timeout}
  Run Dummy Http
  Rspamd Redis Setup
