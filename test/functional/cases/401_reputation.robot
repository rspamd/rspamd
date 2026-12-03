*** Settings ***
Suite Setup     Rspamd Redis Setup
Suite Teardown  Rspamd Redis Teardown
Library         ${RSPAMD_TESTDIR}/lib/rspamd.py
Resource        ${RSPAMD_TESTDIR}/lib/rspamd.robot
Variables       ${RSPAMD_TESTDIR}/lib/vars.py

*** Variables ***
${CONFIG}          ${RSPAMD_TESTDIR}/configs/reputation.conf
${REDIS_SCOPE}     Suite
${RSPAMD_SCOPE}    Suite

*** Test Cases ***
Generic exclusion applies to previously stored reputation
  FOR  ${ip}  IN  198.51.100.7  203.0.113.9
    Redis HSET  RR:${ip}  n  100
    Redis HSET  RR:${ip}  v1m  20
  END
  Scan File  ${RSPAMD_TESTDIR}/messages/spam_message.eml
  ...  IP=198.51.100.7  Settings={symbols_enabled = [GENERIC_REPUTATION]}
  Expect Symbol  GENERIC_REPUTATION
  Scan File  ${RSPAMD_TESTDIR}/messages/spam_message.eml
  ...  IP=203.0.113.9  Settings={symbols_enabled = [GENERIC_REPUTATION]}
  Do Not Expect Symbol  GENERIC_REPUTATION
