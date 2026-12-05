*** Settings ***
Documentation   The scan identity with a Lua resolver: the core calls it in the
...             connect stage of scans and learn requests, takes an answer that
...             is returned at once or that comes later, and turns a Lua error,
...             a bad result and a missing answer into the `error` status
Suite Setup     Identity Resolver Setup
Suite Teardown  Rspamd Redis Teardown
Library         Process
Library         ${RSPAMD_TESTDIR}/lib/rspamd.py
Resource        ${RSPAMD_TESTDIR}/lib/rspamd.robot
Variables       ${RSPAMD_TESTDIR}/lib/vars.py

*** Variables ***
${CONFIG}             ${RSPAMD_TESTDIR}/configs/identity_resolver.conf
${CONTROLLER_ERRORS}  False
${ENABLE_PASSWORD}    identity-enable
${MESSAGE}            ${RSPAMD_TESTDIR}/messages/spam_message.eml
${READ_PASSWORD}      identity-read
${REDIS_SCOPE}        Suite
${RSPAMD_SCOPE}       Suite
${RSPAMD_URL_TLD}     ${RSPAMD_TESTDIR}/../lua/unit/test_tld.dat

*** Test Cases ***
RESOLVER GIVES THE IMPLICIT IDENTITY BACK
  Scan File  ${MESSAGE}  Rcpt=Rcpt+tag@example.com
  Expect Identity  status=implicit  lane=inbound  source=implicit  tenant=-
  ...  account=rcpt@example.com  connector=mx  sealed=true

SYNCHRONOUS ANSWER
  Scan File  ${MESSAGE}  Rcpt=rcpt@example.com  Resolver-Mode=sync
  Expect Identity  status=resolved  tenant=sync-tenant  account=rcpt@example.com
  ...  source=rcpt_domain  lane=inbound  connector=mx  sealed=true

ASYNCHRONOUS ANSWER FROM A TIMER
  [Documentation]  The connect stage waits: the first symbol of the scan
  ...  already sees the sealed identity
  Scan File  ${MESSAGE}  Rcpt=rcpt@example.com  Resolver-Mode=timer
  Expect Identity  status=resolved  tenant=timer-tenant  account=rcpt@example.com
  ...  source=rcpt_addr  connector=mx  sealed=true
  Expect Symbol With Option  IDENTITY_EARLY  tenant=timer-tenant
  Expect Symbol With Option  IDENTITY_EARLY  sealed=true

ASYNCHRONOUS ANSWER FROM REDIS
  Scan File  ${MESSAGE}  Rcpt=Redis.Rcpt+tag@example.com  Resolver-Mode=redis
  Expect Identity  status=resolved  tenant=redis-tenant  account=redis.rcpt@example.com
  ...  sealed=true
  Expect Symbol With Option  IDENTITY_EARLY  tenant=redis-tenant

ASYNCHRONOUS ANSWER WITH A MISSING REDIS KEY
  Scan File  ${MESSAGE}  Rcpt=nokey@example.com  Resolver-Mode=redis
  Expect Identity  status=error  tenant=-  account=-  sealed=true

LUA ERROR IN THE RESOLVER
  [Documentation]  The scan goes on with an error identity
  Scan File  ${MESSAGE}  Rcpt=rcpt@example.com  Resolver-Mode=error
  Expect Identity  status=error  tenant=-  account=-  source=none  lane=inbound
  ...  connector=mx  sealed=true
  Rspamd Log Should Contain  identity: the resolver has failed

BAD RESULT OF THE RESOLVER
  Scan File  ${MESSAGE}  Rcpt=rcpt@example.com  Resolver-Mode=bad
  Expect Identity  status=error  tenant=-  account=-  sealed=true
  Rspamd Log Should Contain  identity: the resolver has given a bad result (bad tenant id)

RESOLVER THAT NEVER ANSWERS
  [Documentation]  The core gives up after identity.timeout (200 ms here) and
  ...  the scan completes long before the task timeout (20 s). The sandbox can
  ...  freeze for a while, hence the attempts.
  Wait Until Keyword Succeeds  3x  1s  Silent Resolver Scan Is Quick
  Rspamd Log Should Contain  identity: the resolver has not answered in 0.200 seconds

RESOLVER THAT ANSWERS AFTER THE TIMEOUT
  [Documentation]  The late answer is refused and the identity stays an error
  Scan File  ${MESSAGE}  Rcpt=rcpt@example.com  Resolver-Mode=late
  Expect Identity  status=error  tenant=-  account=-  sealed=true
  Expect Symbol With Option  IDENTITY_EARLY  status=error
  Wait Until Keyword Succeeds  30x  1s
  ...  Rspamd Log Should Contain  TEST_RESOLVER late answer: false, the identity is sealed already

RESOLVER THAT ANSWERS TWICE
  Scan File  ${MESSAGE}  Rcpt=rcpt@example.com  Resolver-Mode=twice
  Expect Identity  status=resolved  tenant=first-tenant  account=rcpt@example.com
  Wait Until Keyword Succeeds  30x  1s
  ...  Rspamd Log Should Contain  TEST_RESOLVER second answer: false, the identity is sealed already

RESOLVER IS TOLD ABOUT THE TRANSPORT
  Scan File  ${MESSAGE}  Rcpt=rcpt@example.com  Resolver-Mode=connector
  Expect Identity  status=unresolved  tenant=-
  ...  account=mx/inbound/user=false/deliver_to=true/identity=false
  Scan File  ${MESSAGE}  Rcpt=rcpt@example.com  Resolver-Mode=connector  MTA-Tag=msa
  Expect Identity  account=msa/outbound/user=true/deliver_to=false/identity=false
  Scan File Over Unix Socket  ${SCAN_SOCKET}  ${MESSAGE}  Resolver-Mode=connector
  Expect Identity  account=unix/nolane/user=true/deliver_to=true/identity=true

UNIX SOCKET - ASYNCHRONOUS ANSWER
  Scan File Over Unix Socket  ${SCAN_SOCKET}  ${MESSAGE}
  ...  Rcpt=rcpt@example.com  User=user@example.com  Resolver-Mode=timer
  Expect Identity  status=resolved  tenant=timer-tenant  lane=outbound
  ...  account=user@example.com  connector=unix

PROXY SELF-SCAN - ASYNCHRONOUS ANSWER
  [Documentation]  The fin callback of the proxy enters the connect stage again
  Set Test Variable  ${RSPAMD_PORT_NORMAL}  ${RSPAMD_PORT_PROXY}
  Scan File  ${MESSAGE}  Rcpt=rcpt@example.com  Resolver-Mode=timer
  Expect Identity  status=resolved  tenant=timer-tenant  account=rcpt@example.com
  ...  connector=mx  sealed=true
  Expect Symbol With Option  IDENTITY_EARLY  tenant=timer-tenant

PROXY SELF-SCAN - RESOLVER THAT NEVER ANSWERS
  Set Test Variable  ${RSPAMD_PORT_NORMAL}  ${RSPAMD_PORT_PROXY}
  Scan File  ${MESSAGE}  Rcpt=rcpt@example.com  Resolver-Mode=never
  Expect Identity  status=error  tenant=-  connector=mx  sealed=true

MILTER - ASYNCHRONOUS ANSWER
  Milter Identity  192.0.2.99  ${EMPTY}  Milter.Rcpt+mode-timer@example.org
  ...  status\=resolved;lane\=inbound;source\=rcpt_addr;tenant\=timer-tenant;account\=milter.rcpt@example.org;connector\=mx;sealed\=true

MILTER - RESOLVER THAT NEVER ANSWERS
  Milter Identity  192.0.2.99  ${EMPTY}  Milter.Rcpt+mode-never@example.org
  ...  status\=error;lane\=inbound;source\=none;tenant\=-;account\=-;connector\=mx;sealed\=true

CONTROLLER SCAN - ASYNCHRONOUS ANSWER
  [Documentation]  The fin callback of the controller scan enters the connect
  ...  stage again
  Set Test Variable  ${RSPAMD_PORT_NORMAL}  ${RSPAMD_PORT_CONTROLLER}
  Scan File  ${MESSAGE}  Password=${READ_PASSWORD}  Rcpt=rcpt@example.com  Resolver-Mode=timer
  Expect Identity  status=resolved  tenant=timer-tenant  account=rcpt@example.com
  ...  connector=mx  sealed=true

LEARN - ASYNCHRONOUS ANSWER
  [Documentation]  A learn request waits for the resolver in the connect stage
  ...  and goes on with the learn stages only: its fin callback keeps the
  ...  learn stage mask
  ${result} =  Run Rspamc  -h  ${RSPAMD_LOCAL_ADDR}:${RSPAMD_PORT_CONTROLLER}
  ...  -P  ${ENABLE_PASSWORD}  -d  Learner+tag@example.com  --header  Resolver-Mode\=timer
  ...  learn_spam  ${MESSAGE}
  Check Rspamc  ${result}
  Wait Until Keyword Succeeds  30x  1s
  ...  Rspamd Log Should Contain  TEST_RESOLVER called: mode=timer, lane=inbound, account=learner@example.com
  Wait Until Keyword Succeeds  30x  1s
  ...  Rspamd Log Should Contain  source=rcpt_addr, tenant=timer-tenant, account=learner@example.com, connector=mx
  Scan File  ${MESSAGE}
  Expect Symbol  BAYES_SPAM

LEARN - SYNCHRONOUS ANSWER
  ${result} =  Run Rspamc  -h  ${RSPAMD_LOCAL_ADDR}:${RSPAMD_PORT_CONTROLLER}
  ...  -P  ${ENABLE_PASSWORD}  -d  sync-learner@example.com  --header  Resolver-Mode\=sync
  ...  learn_ham  ${RSPAMD_TESTDIR}/messages/ham.eml
  Check Rspamc  ${result}
  Wait Until Keyword Succeeds  30x  1s
  ...  Rspamd Log Should Contain  tenant=sync-tenant, account=sync-learner@example.com, connector=mx

LEARN - RESOLVER THAT NEVER ANSWERS
  [Documentation]  The learn request is not stuck: the timeout lets it go on.
  ...  Its identity is an error then, so nothing is learned
  ...  (identity.learn_on_error is off) and the client is told why
  ${result} =  Run Rspamc  -h  ${RSPAMD_LOCAL_ADDR}:${RSPAMD_PORT_CONTROLLER}
  ...  -P  ${ENABLE_PASSWORD}  -d  silent-learner@example.com  --header  Resolver-Mode\=never
  ...  learn_spam  ${RSPAMD_TESTDIR}/messages/spam.eml
  Should Not Contain  ${result.stdout}  success = true
  Should Contain  ${result.stdout}${result.stderr}
  ...  the identity of the request could not be resolved, nothing is learned
  Wait Until Keyword Succeeds  30x  1s
  ...  Rspamd Log Should Contain  TEST_RESOLVER called: mode=never, lane=inbound, account=silent-learner@example.com
  Wait Until Keyword Succeeds  30x  1s
  ...  Rspamd Log Should Contain  learn error: the identity of the request could not be resolved

PING DOES NOT CALL THE RESOLVER
  ${before} =  Count In Rspamd Log  TEST_RESOLVER called
  ${pong} =  Ping Rspamd  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_NORMAL}
  Should Contain  ${pong}  pong
  ${pong} =  Ping Rspamd  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_PROXY}
  Should Contain  ${pong}  pong
  Scan File  ${MESSAGE}  Rcpt=after-ping@example.com
  Expect Identity  account=after-ping@example.com  sealed=true
  Wait Until Keyword Succeeds  30x  1s
  ...  Rspamd Log Should Contain  TEST_RESOLVER called: mode=implicit, lane=inbound, account=after-ping@example.com
  ${after} =  Count In Rspamd Log  TEST_RESOLVER called
  Should Be Equal As Integers  ${after}  ${before + 1}

RESOLVER IS CALLED ONCE PER SCAN
  [Documentation]  Entering the connect stage again after an asynchronous
  ...  answer must not start the resolver again
  ${before} =  Count In Rspamd Log  TEST_RESOLVER called
  Scan File  ${MESSAGE}  Rcpt=once@example.com  Resolver-Mode=timer
  Expect Identity  tenant=timer-tenant  account=once@example.com
  Scan File  ${MESSAGE}  Rcpt=once@example.com  Resolver-Mode=redis
  Expect Identity  status=error
  ${after} =  Count In Rspamd Log  TEST_RESOLVER called
  Should Be Equal As Integers  ${after}  ${before + 2}

*** Keywords ***
Identity Resolver Setup
  Rspamd Redis Setup
  Set Suite Variable  ${SCAN_SOCKET}  ${RSPAMD_TMPDIR}/scan.sock
  Wait Until Keyword Succeeds  30x  0.2s  Unix Socket Connect  ${SCAN_SOCKET}
  Wait Until Keyword Succeeds  30x  0.2s  TCP Connect  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_PROXY}
  Wait Until Keyword Succeeds  30x  0.2s  TCP Connect  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_NORMAL_SLAVE}
  Wait Until Keyword Succeeds  30x  0.2s  TCP Connect  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_CONTROLLER}
  Redis SET  idtest:redis.rcpt@example.com  redis-tenant

Expect Identity
  [Documentation]  Every `field=value` must be an option of IDENTITY_DUMP
  [Arguments]  @{fields}
  FOR  ${field}  IN  @{fields}
    Expect Symbol With Option  IDENTITY_DUMP  ${field}
  END

Silent Resolver Scan Is Quick
  ${started} =  Evaluate  time.monotonic()  modules=time
  Scan File  ${MESSAGE}  Rcpt=rcpt@example.com  Resolver-Mode=never
  ${elapsed} =  Evaluate  time.monotonic() - ${started}  modules=time
  Expect Identity  status=error  tenant=-  account=-  source=none  lane=inbound
  ...  connector=mx  sealed=true
  Expect Symbol With Option  IDENTITY_EARLY  status=error
  Should Be True  ${elapsed} < 10  msg=the scan took ${elapsed} seconds

Rspamd Log Should Contain
  [Arguments]  ${text}
  ${log} =  Get File  ${RSPAMD_TMPDIR}/rspamd.log  encoding_errors=ignore
  Should Contain  ${log}  ${text}  msg=no '${text}' in rspamd.log  values=false

Count In Rspamd Log
  [Arguments]  ${text}
  ${log} =  Get File  ${RSPAMD_TMPDIR}/rspamd.log  encoding_errors=ignore
  ${count} =  Get Count  ${log}  ${text}
  RETURN  ${count}

Milter Identity
  [Documentation]  One milter transaction against the self-scanning milter
  ...  proxy; the scan reports its identity in the X-Identity header
  [Arguments]  ${client_ip}  ${daemon_name}  ${rcpt}  ${expect}
  Skip If  not ${HAVE_MILTERTEST}  msg=miltertest not installed
  ${result} =  Run Process  miltertest
  ...  -Dport\=${RSPAMD_PORT_NORMAL_SLAVE}  -Dhost\=${RSPAMD_LOCAL_ADDR}
  ...  -Dclient_ip\=${client_ip}  -Ddaemon_name\=${daemon_name}
  ...  -Drcpt\=${rcpt}  -Dexpect\=${expect}
  ...  -s  ${RSPAMD_TESTDIR}/lua/miltertest/identity.lua
  ...  cwd=${RSPAMD_TESTDIR}/lua/miltertest
  Log  ${result.rc}
  Log  ${result.stdout}
  Log  ${result.stderr}
  Should Be Equal As Integers  ${result.rc}  0  msg=${result.stdout} ${result.stderr}  values=false
