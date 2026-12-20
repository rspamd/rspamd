*** Settings ***
Documentation   A key pattern that expands to nothing for a request: such a
...             request has no key and no backend runtime, and the statistics
...             of the server must still be told.
Suite Setup     Rspamd Redis Setup
Suite Teardown  Rspamd Redis Teardown
Resource        lib.robot

*** Variables ***
${RSPAMD_REDIS_SERVER}  ${RSPAMD_REDIS_ADDR}:${RSPAMD_REDIS_PORT}
${RSPAMD_STATS_PREFIX}  %r

*** Test Cases ***
THE STATISTICS OF THE SERVER NEED NO KEY
  ${result} =  Learn For Recipient  user@example.com  spam  ${MESSAGE_SPAM}
  Check Rspamc  ${result}
  ${result} =  Learn For Recipient  user@example.com  ham  ${MESSAGE_HAM}
  Check Rspamc  ${result}
  Statistics Keys Should Be  BAYES_SPAM  user@example.com
  # The ham message carries `Delivered-To: cfrg@ietfa.amsl.com`: that header
  # goes before the envelope recipient of the learn request
  Statistics Keys Should Be  BAYES_HAM  cfrg@ietfa.amsl.com
  # `rspamc stat` has no recipient: the pattern gives no key for it
  ${result} =  Run Rspamc  -h  ${RSPAMD_LOCAL_ADDR}:${RSPAMD_PORT_CONTROLLER}  stat
  Should Be Equal As Integers  ${result.rc}  0
  Should Contain  ${result.stdout}  Statfile: BAYES_SPAM
  Should Contain  ${result.stdout}  Statfile: BAYES_HAM
  # The controller is still there
  ${result} =  Run Rspamc  -h  ${RSPAMD_LOCAL_ADDR}:${RSPAMD_PORT_CONTROLLER}  stat
  Should Contain  ${result.stdout}  Statfile: BAYES_SPAM
  Scan File  ${MESSAGE_SPAM}  Rcpt=user@example.com
  Expect Symbol  BAYES_SPAM
