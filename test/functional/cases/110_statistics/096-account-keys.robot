*** Settings ***
Documentation   Statistics of an account on an installation with no
...             directory: `%a` in the key pattern is the canonical recipient
...             of an inbound scan and the login of an outbound one.
Suite Setup     Rspamd Redis Setup
Suite Teardown  Rspamd Redis Teardown
Resource        lib.robot

*** Variables ***
${RSPAMD_REDIS_SERVER}  ${RSPAMD_REDIS_ADDR}:${RSPAMD_REDIS_PORT}
${RSPAMD_STATS_PREFIX}  %s%l%a

*** Test Cases ***
A TAGGED AND A PLAIN RECIPIENT ARE ONE ACCOUNT
  ${result} =  Learn For Recipient  First.Last+spam@GMail.com  spam  ${MESSAGE_SPAM}
  Check Rspamc  ${result}
  ${result} =  Learn For Recipient  firstlast@gmail.com  ham  ${MESSAGE_HAM}
  Check Rspamc  ${result}
  Statistics Keys Should Be  BAYES_SPAM  RSfirstlast@gmail.com
  Statistics Keys Should Be  BAYES_HAM  RSfirstlast@gmail.com
  Scan File  ${MESSAGE_SPAM}  Rcpt=f.irstlast+x@gmail.com
  Expect Symbol  BAYES_SPAM
  Scan File  ${MESSAGE_HAM}  Rcpt=firstlast@gmail.com
  Expect Symbol  BAYES_HAM

DELIVER-TO NAMES THE ACCOUNT
  Scan File  ${MESSAGE_SPAM}  Rcpt=list@example.com  Deliver-To=FirstLast+inbox@gmail.com
  Expect Symbol  BAYES_SPAM
  Scan File  ${MESSAGE_SPAM}  Rcpt=list@example.com
  Do Not Expect Symbol  BAYES_SPAM

THE LOGIN IS THE ACCOUNT OF AN OUTBOUND SCAN
  [Documentation]  The statistics of the sender, whoever the recipient is
  ${result} =  Learn For Recipient  stranger@example.net  spam  ${MESSAGE_SPAM}
  ...  -u  Sender+app@Example.org
  Check Rspamc  ${result}
  ${result} =  Learn For Recipient  stranger@example.net  ham  ${MESSAGE_HAM}
  ...  -u  sender@example.org
  Check Rspamc  ${result}
  Statistics Keys Should Be  BAYES_SPAM  RSfirstlast@gmail.com  RSsender@example.org
  Scan File  ${MESSAGE_SPAM}  Rcpt=another@example.net  User=sender@example.org
  Expect Symbol  BAYES_SPAM
  # The recipient of that mail has no statistics of its own
  Scan File  ${MESSAGE_SPAM}  Rcpt=stranger@example.net
  Do Not Expect Symbol  BAYES_SPAM

NO ACCOUNT - NO KEY
  [Documentation]  No recipient and no login: nothing is classified and a
  ...  learn request is refused, no shared key appears
  Scan File  ${MESSAGE_SPAM}
  Do Not Expect Symbol  BAYES_SPAM
  Do Not Expect Symbol  BAYES_HAM
  ${result} =  Run Rspamc  -h  ${RSPAMD_LOCAL_ADDR}:${RSPAMD_PORT_CONTROLLER}  learn_spam  ${MESSAGE_SPAM}
  Should Not Contain  ${result.stdout}  success = true
  Should Contain  ${result.stdout}  the statistics are kept for each account and the request has none
  Statistics Keys Should Be  BAYES_SPAM  RSfirstlast@gmail.com  RSsender@example.org
  ${exists} =  Redis Reply  EXISTS  RS
  Should Be Equal As Strings  ${exists}  0
