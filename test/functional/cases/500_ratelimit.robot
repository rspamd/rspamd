*** Settings ***
Suite Setup     Rspamd Redis Setup
Suite Teardown  Rspamd Redis Teardown
Library         ${RSPAMD_TESTDIR}/lib/rspamd.py
Resource        ${RSPAMD_TESTDIR}/lib/rspamd.robot
Variables       ${RSPAMD_TESTDIR}/lib/vars.py

*** Variables ***
${CONFIG}               ${RSPAMD_TESTDIR}/configs/ratelimit.conf
${MESSAGE}              ${RSPAMD_TESTDIR}/messages/zip.eml
${REDIS_SCOPE}          Suite
${RSPAMD_SCOPE}         Suite
${RSPAMD_URL_TLD}       ${RSPAMD_TESTDIR}/../lua/unit/test_tld.dat
${SETTINGS_RATELIMIT}   {symbols_enabled = [RATELIMIT_CHECK, RATELIMIT_UPDATE]}

*** Keywords ***
Basic Test Scan
  [Arguments]  ${from}  ${rcpt}
  Scan File  ${MESSAGE}
  ...  From=${from}
  ...  IP=1.1.1.1
  ...  Settings=${SETTINGS_RATELIMIT}
  ...  Rcpt=${rcpt}

Basic Test
  [Arguments]  ${from}  ${rcpt}  ${howmany}
  # Should be able to send up to burst
  FOR  ${index}  IN RANGE  ${howmany}
    Basic Test Scan  ${from}  ${rcpt}
    Expect Action  no action
  END
  # Should then be ratelimited
  Basic Test Scan  ${from}  ${rcpt}
  Expect Action  soft reject
  # Should be able to send 1 message 1 second later
  Sleep  1s
  Basic Test Scan  ${from}  ${rcpt}
  Expect Action  no action
  # Ratelimited again
  Basic Test Scan  ${from}  ${rcpt}
  Expect Action  soft reject

Buckets Without TTL
  # "<number of buckets>:<number of them that have no ttl>"
  ${script} =  Catenate  SEPARATOR=${SPACE}
  ...  local n, bad = 0, 0
  ...  for _, k in ipairs(redis.call('KEYS', 'RL*')) do
  ...  if redis.call('TYPE', k).ok == 'hash' then
  ...  n = n + 1
  ...  if redis.call('TTL', k) < 0 then bad = bad + 1 end
  ...  end
  ...  end
  ...  return n .. ':' .. bad
  ${result} =  Run Process  redis-cli  -h  ${RSPAMD_REDIS_ADDR}  -p  ${RSPAMD_REDIS_PORT}
  ...  EVAL  ${script}  0
  Should Be Equal As Integers  ${result.rc}  0
  RETURN  ${result.stdout}

*** Test Cases ***
RATELIMIT CHECK BUILTIN
  Basic Test  ${EMPTY}  foobar@example.net  4

RATELIMIT CHECK SELECTOR
  Basic Test  foo@example.net  special@example.net  2

RATELIMIT CHECK MULTIPLE BUCKETS
  # Regression for #6059: with two buckets (burst 2 and burst 20) the most
  # restrictive one must fire. Before the fix only the last bucket (burst 20)
  # was tracked, so a soft reject would never happen at the third message.
  Basic Test  bar@example.net  multi@example.net  2

RATELIMIT BUCKETS EXPIRE
  # `expire` is a time in the config, which is a float in Lua. Printed as
  # `86400.0` it is refused by EXPIRE and the buckets stay forever
  ${counts} =  Buckets Without TTL
  Should Match Regexp  ${counts}  ^[1-9][0-9]*:0$
