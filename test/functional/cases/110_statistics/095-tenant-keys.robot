*** Settings ***
Documentation   Statistics that are kept for each tenant and account: `%t`
...             and `%a` in the key pattern. The tenant comes from a directory
...             (the domain of the recipient), for scans and for learn
...             requests alike.
Suite Setup     Rspamd Redis Setup
Suite Teardown  Rspamd Redis Teardown
Resource        lib.robot

*** Variables ***
${RSPAMD_REDIS_SERVER}     ${RSPAMD_REDIS_ADDR}:${RSPAMD_REDIS_PORT}
${RSPAMD_STATS_DIRECTORY}  true
${RSPAMD_STATS_PREFIX}     %s%l%t:%a

*** Test Cases ***
LEARN AND SCAN USE ONE KEY
  [Documentation]  The learn request names a tagged recipient in capital
  ...  letters, the scan a plain one: both are the account bob@acme.example
  ...  of the tenant acme
  ${result} =  Learn For Recipient  Bob+Lists@ACME.example  spam  ${MESSAGE_SPAM}
  Check Rspamc  ${result}
  ${result} =  Learn For Recipient  bob@acme.example  ham  ${MESSAGE_HAM}
  Check Rspamc  ${result}
  Statistics Keys Should Be  BAYES_SPAM  RSacme:bob@acme.example
  Statistics Keys Should Be  BAYES_HAM  RSacme:bob@acme.example
  ${learns} =  Redis Reply  HGET  RSacme:bob@acme.example  learns_spam
  Should Be Equal As Strings  ${learns}  1
  Scan File  ${MESSAGE_SPAM}  Rcpt=bob@acme.example
  Expect Symbol  BAYES_SPAM
  Scan File  ${MESSAGE_SPAM}  Rcpt=BOB+other@acme.example
  Expect Symbol  BAYES_SPAM
  Scan File  ${MESSAGE_HAM}  Rcpt=bob@acme.example
  Expect Symbol  BAYES_HAM

ANOTHER ACCOUNT OF THE TENANT HAS ITS OWN KEY
  Scan File  ${MESSAGE_SPAM}  Rcpt=alice@acme.example
  Do Not Expect Symbol  BAYES_SPAM
  Do Not Expect Symbol  BAYES_HAM

TWO TENANTS DO NOT SHARE TOKENS
  [Documentation]  The same mailbox name in another tenant: nothing that acme
  ...  has learned is seen there
  Scan File  ${MESSAGE_SPAM}  Rcpt=bob@globex.example
  Do Not Expect Symbol  BAYES_SPAM
  Do Not Expect Symbol  BAYES_HAM
  Statistics Keys Should Be  BAYES_SPAM  RSacme:bob@acme.example

WHAT ONE TENANT HAS LEARNED IS NEW TO ANOTHER
  [Documentation]  The cache of learned messages is kept for each key: the
  ...  message that acme has learned is not "already learned" for globex
  ${result} =  Learn For Recipient  bob@globex.example  spam  ${MESSAGE_SPAM}
  Check Rspamc  ${result}
  ${result} =  Learn For Recipient  bob@globex.example  ham  ${MESSAGE_HAM}
  Check Rspamc  ${result}
  Statistics Keys Should Be  BAYES_SPAM  RSacme:bob@acme.example  RSglobex:bob@globex.example
  Scan File  ${MESSAGE_SPAM}  Rcpt=bob@globex.example
  Expect Symbol  BAYES_SPAM
  # And for the one that has learned it, it is
  ${result} =  Learn For Recipient  bob+again@acme.example  spam  ${MESSAGE_SPAM}
  Should Contain  ${result.stdout}  already learned
  ${learns} =  Redis Reply  HGET  RSacme:bob@acme.example  learns_spam
  Should Be Equal As Strings  ${learns}  1

A SCAN WITH NO TENANT HAS NO KEY
  [Documentation]  Nobody owns the recipient: the classifier is not used and
  ...  no shared key is read
  Scan File  ${MESSAGE_SPAM}  Rcpt=bob@nobody.example
  Do Not Expect Symbol  BAYES_SPAM
  Do Not Expect Symbol  BAYES_HAM
  Rspamd Log Should Contain  no statistics key for classifying BAYES_

A SCAN FOR TWO TENANTS HAS NO KEY
  Scan File  ${MESSAGE_SPAM}  Rcpt=bob@acme.example,bob@globex.example
  Do Not Expect Symbol  BAYES_SPAM
  Do Not Expect Symbol  BAYES_HAM

A LEARN REQUEST WITH NO TENANT IS REFUSED
  ${result} =  Learn For Recipient  bob@nobody.example  spam  ${MESSAGE_SPAM}
  Should Not Contain  ${result.stdout}  success = true
  Should Contain  ${result.stdout}  the statistics are kept for each tenant and the request has none
  # Without a recipient at all as well
  ${result} =  Run Rspamc  -h  ${RSPAMD_LOCAL_ADDR}:${RSPAMD_PORT_CONTROLLER}  learn_spam  ${MESSAGE_SPAM}
  Should Not Contain  ${result.stdout}  success = true
  Should Contain  ${result.stdout}  the statistics are kept for each tenant and the request has none
  # Nothing was written: no shared key, no key of the unowned recipient
  Statistics Keys Should Be  BAYES_SPAM  RSacme:bob@acme.example  RSglobex:bob@globex.example
  ${keys} =  Redis Reply  KEYS  RS:*
  Should Be Empty  ${keys}
  ${exists} =  Redis Reply  EXISTS  RS
  Should Be Equal As Strings  ${exists}  0

AN ASSERTED TENANT AND ACCOUNT
  [Documentation]  A source that is trusted for it names the tenant and the
  ...  account itself: the learn request and the scan agree again
  ${result} =  Learn For Recipient  stranger@nobody.example  spam  ${MESSAGE_SPAM}
  ...  --identity-tenant  acme  --identity-account  Carol+x@acme.example
  Check Rspamc  ${result}
  ${result} =  Learn For Recipient  stranger@nobody.example  ham  ${MESSAGE_HAM}
  ...  --identity-tenant  acme  --identity-account  carol@acme.example
  Check Rspamc  ${result}
  Statistics Keys Should Be  BAYES_SPAM  RSacme:bob@acme.example  RSglobex:bob@globex.example
  ...  RSacme:carol@acme.example
  Scan File  ${MESSAGE_SPAM}  Rcpt=whoever@nobody.example
  ...  Identity-Tenant=acme  Identity-Account=carol@acme.example
  Expect Symbol  BAYES_SPAM

THE STATISTICS OF THE SERVER ARE STILL TOLD
  [Documentation]  The request has no identity and so no key: the totals of
  ...  the backend do not need one
  ${result} =  Run Rspamc  -h  ${RSPAMD_LOCAL_ADDR}:${RSPAMD_PORT_CONTROLLER}  stat
  Should Be Equal As Integers  ${result.rc}  0
  Should Contain  ${result.stdout}  Statfile: BAYES_SPAM
  Should Contain  ${result.stdout}  Statfile: BAYES_HAM
  Scan File  ${MESSAGE_SPAM}  Rcpt=bob@acme.example
  Expect Symbol  BAYES_SPAM
