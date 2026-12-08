*** Settings ***
Library         ${RSPAMD_TESTDIR}/lib/rspamd.py
Resource        ${RSPAMD_TESTDIR}/lib/rspamd.robot
Variables       ${RSPAMD_TESTDIR}/lib/vars.py

*** Test Cases ***
Generic exclusion applies to previously stored reputation
  FOR  ${token}  IN  allowed  excluded
    Redis HSET  RR:${token}  n  100
    Redis HSET  RR:${token}  v1m  20
  END
  Scan File  ${RSPAMD_TESTDIR}/messages/spam_message.eml
  ...  X-Test-Reputation=allowed  Settings={symbols_enabled = [GENERIC_REPUTATION]}
  Expect Symbol  GENERIC_REPUTATION
  Scan File  ${RSPAMD_TESTDIR}/messages/spam_message.eml
  ...  X-Test-Reputation=excluded  Settings={symbols_enabled = [GENERIC_REPUTATION]}
  Do Not Expect Symbol  GENERIC_REPUTATION
