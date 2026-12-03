*** Settings ***
Documentation   The resolver of scan identities (lua_identity.resolve) end to
...             end: a directory with a map backend, a Redis backend and a
...             backend that fails on demand, the precedence rules for
...             inbound, outbound and asserted scans, what happens when the
...             directory fails, and the symbols of the policy module. The
...             cache of the directory lives by a clock that only the
...             `Clock-Advance` header moves.
Suite Setup     Identity Resolve Setup
Suite Teardown  Rspamd Redis Teardown
Library         Process
Library         ${RSPAMD_TESTDIR}/lib/rspamd.py
Resource        ${RSPAMD_TESTDIR}/lib/rspamd.robot
Variables       ${RSPAMD_TESTDIR}/lib/vars.py

*** Variables ***
${CONFIG}                  ${RSPAMD_TESTDIR}/configs/identity_resolve.conf
${CONTROLLER_ERRORS}       False
${ENABLE_PASSWORD}         identity-enable
${HAM}                     ${RSPAMD_TESTDIR}/messages/ham.eml
${HEADERS_MESSAGE}         ${RSPAMD_TESTDIR}/messages/identity_headers.eml
${LATE_MAPS_CONFIG}        ${RSPAMD_TESTDIR}/configs/identity_map_late.conf
${MESSAGE}                 ${RSPAMD_TESTDIR}/messages/spam_message.eml
${REDIS_SCOPE}             Suite
${RSPAMD_LEARN_ON_ERROR}   false
${RSPAMD_SCOPE}            Suite
${RSPAMD_URL_TLD}          ${RSPAMD_TESTDIR}/../lua/unit/test_tld.dat
${SPAM}                    ${RSPAMD_TESTDIR}/messages/spam.eml

*** Test Cases ***
THE RESOLVER OF THE DIRECTORY IS IN USE
  [Documentation]  Nothing in the configuration sets a resolver: the core
  ...  does, because there is a directory
  Rspamd Log Should Contain  identity: identities are resolved through the directory

INBOUND - A DOMAIN OF THE MAP
  Scan File  ${MESSAGE}  Rcpt=Any.One+tag@Acme.Example
  Expect Identity  status=resolved  tenant=acme  source=rcpt_domain
  ...  account=any.one@acme.example  lane=inbound  connector=mx  sealed=true
  # The first symbol of the scan sees it
  Expect Symbol With Option  IDENTITY_EARLY  tenant=acme
  Expect Symbol With Option  IDENTITY_EARLY  sealed=true
  Expect More  flags=-  n_tenants=1  n_unowned=0  rule=inbound
  No Policy Symbols

INBOUND - A DOMAIN OF REDIS, ONE REQUEST AND THEN THE CACHE
  Scan File  ${MESSAGE}  Rcpt=First.Last+tag@Redis.Example
  Expect Identity  status=resolved  tenant=redis-tenant  source=rcpt_domain
  ...  account=first.last@redis.example
  # Both forms of the mailbox and the domain: one request to every backend
  Expect More  requests=3  redis=1
  Scan File  ${MESSAGE}  Rcpt=First.Last+tag@Redis.Example
  Expect Identity  status=resolved  tenant=redis-tenant
  Expect More  requests=0  redis=0

INBOUND - A MAILBOX ENTRY AND WHAT COMES WITH IT
  Scan File  ${MESSAGE}  Rcpt=Boss+x@Acme.Example
  Expect Identity  status=resolved  tenant=acme  source=rcpt_addr  account=ceo@acme.example
  # The settings of the entry reach the hooks of the resolver
  Expect More  layers=a:boss
  Rspamd Log Should Contain  TEST_HOOK status=resolved sealed=true key=a:boss@acme.example
  # A hook runs in the connect stage, before the message is read. A settings
  # layer that it collects is still there at the end of the scan; what it
  # puts into the Lua cache of the task is not.
  Expect More  collected=true  cache=lost
  Scan File  ${MESSAGE}  Rcpt=nolayers@acme.example
  Expect More  layers=-  collected=false

INBOUND - A MAILBOX ENTRY THAT NAMES NO TENANT
  [Documentation]  An alias: the account of the entry, the tenant of the domain
  Scan File  ${MESSAGE}  Rcpt=sales@acme.example
  Expect Identity  status=resolved  tenant=acme  source=rcpt_domain  account=bob@acme.example

INBOUND - EQUIVALENT DOMAIN OF THE OPERATOR
  Scan File  ${MESSAGE}  Rcpt=any@alias.example
  Expect Identity  status=resolved  tenant=acme  account=any@acme.example
  Scan File  ${MESSAGE}  Rcpt=boss@alias.example
  Expect Identity  status=resolved  tenant=acme  source=rcpt_addr  account=ceo@acme.example

INBOUND - A PARENT DOMAIN WITH SUBDOMAINS, IN THE SAME REQUEST
  Scan File  ${MESSAGE}  Rcpt=user@a.b.wide.example
  Expect Identity  status=resolved  tenant=wide  source=rcpt_domain  account=user@a.b.wide.example
  Expect More  redis=1
  # A parent without the flag covers nothing
  Scan File  ${MESSAGE}  Rcpt=user@sub.other.example
  Expect Identity  status=unresolved  tenant=-

INBOUND - NO_ADDRS
  [Documentation]  Redis has a mailbox entry under the domain that names
  ...  another tenant: it is not looked at, and once the flag of the domain is
  ...  known the mailboxes are not even asked about
  Scan File  ${MESSAGE}  Rcpt=hidden@quiet.example
  Expect Identity  status=resolved  tenant=acme  source=rcpt_domain  account=hidden@quiet.example
  Expect More  redis=1
  Scan File  ${MESSAGE}  Rcpt=hidden@quiet.example,nobody@quiet.example,third@quiet.example
  Expect Identity  status=resolved  tenant=acme  source=rcpt_domain
  Expect More  requests=0  redis=0

INBOUND - NOBODY
  Scan File  ${MESSAGE}  Rcpt=stranger@nowhere.example
  Expect Identity  status=unresolved  tenant=-  account=-  source=none
  Expect Symbol With Exact Options  IDENTITY_UNRESOLVED  unowned=1
  Do Not Expect Symbol  IDENTITY_CROSS
  Do Not Expect Symbol  IDENTITY_ERROR
  Expect Action  no action

INBOUND - A RECIPIENT IN EACH OF TWO TENANTS
  [Documentation]  No tenant is "the first": the scan has none. The symbol
  ...  tells how many, the log tells who.
  Scan File  ${MESSAGE}  Rcpt=a@acme.example,b@other.example
  Expect Identity  status=cross  tenant=-  account=-  source=none
  Expect Symbol With Exact Options  IDENTITY_CROSS  tenants=2  unowned=0
  Expect More  n_tenants=2  n_unowned=0
  Rspamd Log Should Contain  identity: the recipients belong to 2 tenants (acme, other) and 0 have no owner
  # The other way round is the same
  Scan File  ${MESSAGE}  Rcpt=b@other.example,a@acme.example
  Expect Identity  status=cross  tenant=-  account=-

INBOUND - AN OWNED RECIPIENT AND ONE THAT NOBODY OWNS
  Scan File  ${MESSAGE}  Rcpt=a@acme.example,c@nowhere.example
  Expect Identity  status=cross  tenant=-  account=-
  Expect Symbol With Exact Options  IDENTITY_CROSS  tenants=1  unowned=1
  Do Not Expect Symbol  IDENTITY_UNRESOLVED

INBOUND - A MAILBOX AGAINST THE OWNER OF ITS DOMAIN
  Scan File  ${MESSAGE}  Rcpt=mole@acme.example
  Expect Identity  status=ambiguous  tenant=-  account=-
  Expect Symbol  IDENTITY_AMBIGUOUS
  Rspamd Log Should Contain  identity: ambiguous: `a:mole@acme.example` and `d:acme.example` name different tenants
  # Next to a good recipient it still decides
  Scan File  ${MESSAGE}  Rcpt=boss@acme.example,mole@acme.example
  Expect Identity  status=ambiguous  tenant=-

INBOUND - AMBIGUOUS AND BROKEN ENTRIES
  Scan File  ${MESSAGE}  Rcpt=user@contested.example
  Expect Identity  status=ambiguous  tenant=-  account=-
  Expect Symbol  IDENTITY_AMBIGUOUS
  Scan File  ${MESSAGE}  Rcpt=user@broken-value.example
  Expect Identity  status=ambiguous  tenant=-
  Rspamd Log Should Contain  the value of `d:broken-value.example` cannot be used (bad tenant id)

INBOUND - A DISABLED ENTRY
  Scan File  ${MESSAGE}  Rcpt=user@closed.example
  Expect Identity  status=resolved  tenant=acme  account=user@closed.example
  Expect More  flags=disabled

INBOUND - SEVERAL ACCOUNTS OF ONE TENANT
  Scan File  ${MESSAGE}  Rcpt=a@acme.example,b@acme-two.example
  Expect Identity  status=resolved  tenant=acme  account=-  source=rcpt_domain
  Expect More  flags=multi_account  n_tenants=1
  # Two spellings of one mailbox are one account
  Scan File  ${MESSAGE}  Rcpt=Bob+a@acme.example,bob+b@acme.example
  Expect Identity  status=resolved  tenant=acme  account=bob@acme.example
  Expect More  flags=-

INBOUND - DELIVER-TO
  Scan File  ${MESSAGE}  Rcpt=list@other.example  Deliver-To=Boss@Acme.Example
  Expect Identity  status=resolved  tenant=acme  source=deliver_to  account=ceo@acme.example

INBOUND - DELIVER-TO WITH SEVERAL RECIPIENTS
  [Documentation]  It narrows nothing, unless the connector says that the MTA
  ...  scans once per recipient
  Scan File  ${MESSAGE}  Rcpt=a@other.example,b@nowhere.example  Deliver-To=boss@acme.example
  Expect Identity  status=cross  tenant=-
  Expect Symbol With Exact Options  IDENTITY_CROSS  tenants=1  unowned=1
  Scan File  ${MESSAGE}  Rcpt=a@other.example,b@nowhere.example  Deliver-To=boss@acme.example
  ...  MTA-Tag=delivery
  Expect Identity  status=resolved  tenant=acme  source=deliver_to  account=ceo@acme.example
  ...  connector=delivery

INBOUND - DELIVER-TO FROM A SOURCE THAT IS NOT TRUSTED FOR IT
  Scan File  ${MESSAGE}  Rcpt=user@other.example  Deliver-To=boss@acme.example  MTA-Tag=blind
  Expect Identity  status=resolved  tenant=other  source=rcpt_domain  account=user@other.example
  ...  connector=blind

INBOUND - THE HEADERS OF THE MESSAGE ARE NEVER ASKED ABOUT
  [Documentation]  From, Sender, Reply-To, To and Cc all name mailboxes of a
  ...  tenant, the envelope names nobody
  Scan File  ${HEADERS_MESSAGE}  Rcpt=stranger@nowhere.example  From=sender@nowhere.example
  Expect Identity  status=unresolved  tenant=-  account=-
  Scan File  ${HEADERS_MESSAGE}
  Expect Identity  status=unresolved  tenant=-  account=-
  Scan File  ${HEADERS_MESSAGE}  From=sender@nowhere.example  MTA-Tag=relay
  Expect Identity  status=unresolved  tenant=-  account=-  lane=outbound

OUTBOUND - A LOGIN
  Scan File  ${MESSAGE}  MTA-Tag=msa  User=Bob@Acme.Example  Rcpt=user@other.example
  Expect Identity  status=resolved  tenant=acme  source=auth  account=robert@acme.example
  ...  lane=outbound  connector=msa
  # The recipient of another tenant takes no part and is not asked about
  Expect More  flags=-  rule=outbound  redis=0
  No Policy Symbols
  Scan File  ${MESSAGE}  MTA-Tag=msa  User=SVC
  Expect Identity  status=resolved  tenant=acme  source=auth  account=svc

OUTBOUND - A LOGIN THAT NOBODY HAS
  Scan File  ${MESSAGE}  MTA-Tag=msa  User=new@acme.example  Rcpt=boss@acme.example
  Expect Identity  status=unresolved  tenant=-  account=-  lane=outbound
  # No recipient was asked about, so there is nothing to count
  Symbol Has No Options  IDENTITY_UNRESOLVED
  # An unresolved scan is no error: nothing is deferred
  Expect Action  no action

OUTBOUND - THE DOMAIN OF A LOGIN, WHERE THE CONNECTOR ALLOWS IT
  Scan File  ${MESSAGE}  MTA-Tag=msa-domain  User=New+x@Acme.Example
  Expect Identity  status=resolved  tenant=acme  source=auth_domain  account=new@acme.example
  ...  connector=msa_domain

OUTBOUND - A CERTIFICATE SUBJECT
  Scan File  ${MESSAGE}  MTA-Tag=msa  TLS-Cert-Subject=CN\=relay,O\=Acme
  Expect Identity  status=resolved  tenant=acme  source=cert  account=-  lane=outbound
  # It goes before the login
  Scan File  ${MESSAGE}  MTA-Tag=msa  TLS-Cert-Subject=CN\=relay,O\=Acme  User=eve@other.example
  Expect Identity  status=resolved  tenant=acme  source=cert  account=eve@other.example
  # A subject that nobody has: the login is next
  Scan File  ${MESSAGE}  MTA-Tag=msa  TLS-Cert-Subject=CN\=stranger  User=eve@other.example
  Expect Identity  status=resolved  tenant=other  source=auth

OUTBOUND - THE NETWORK OF THE CLIENT WITH THE DOMAIN OF THE SENDER
  Scan File  ${MESSAGE}  MTA-Tag=msa  IP=192.0.2.55  From=News@Acme.Example  Rcpt=user@other.example
  Expect Identity  status=resolved  tenant=acme  source=ip_sender  account=-  lane=outbound
  # The sender is of a domain of another tenant: neither of them gets the scan
  Scan File  ${MESSAGE}  MTA-Tag=msa  IP=192.0.2.55  From=news@other.example
  Expect Identity  status=unresolved  tenant=-
  # ... and of a domain that nobody owns
  Scan File  ${MESSAGE}  MTA-Tag=msa  IP=192.0.2.55  From=news@nowhere.example
  Expect Identity  status=unresolved  tenant=-
  # A network that nobody has
  Scan File  ${MESSAGE}  MTA-Tag=msa  IP=10.9.8.7  From=news@acme.example
  Expect Identity  status=unresolved  tenant=-

OUTBOUND - THE NULL SENDER
  [Documentation]  Only a network that one tenant has for itself speaks for
  ...  a bounce
  Scan File  ${MESSAGE}  MTA-Tag=msa  IP=192.0.2.55
  Expect Identity  status=unresolved  tenant=-
  Scan File  ${MESSAGE}  MTA-Tag=msa  IP=192.0.2.55  From=<>
  Expect Identity  status=unresolved  tenant=-
  Scan File  ${MESSAGE}  MTA-Tag=msa  IP=198.51.100.7
  Expect Identity  status=resolved  tenant=acme  source=ip_sender
  Scan File  ${MESSAGE}  MTA-Tag=msa  IP=198.51.100.7  From=<>
  Expect Identity  status=resolved  tenant=acme  source=ip_sender

OUTBOUND - AN ADDRESS FROM A SOURCE THAT IS NOT TRUSTED FOR IT
  Scan File  ${MESSAGE}  MTA-Tag=relay  IP=198.51.100.7  From=news@acme.example
  Expect Identity  status=unresolved  tenant=-  connector=relay

OUTBOUND - A SENDER THAT BELONGS TO ANOTHER TENANT
  Scan File  ${MESSAGE}  MTA-Tag=msa  User=bob@acme.example  From=ceo@other.example
  Expect Identity  status=resolved  tenant=acme  source=auth  account=robert@acme.example
  Expect More  flags=sender_mismatch
  Expect Symbol  IDENTITY_SENDER_MISMATCH
  Rspamd Log Should Contain
  ...  identity: the scan is of the tenant acme and the domain of its envelope sender is of the tenant other
  # One of its own domains is no mismatch
  Scan File  ${MESSAGE}  MTA-Tag=msa  User=bob@acme.example  From=bob@acme-two.example
  Expect More  flags=-
  Do Not Expect Symbol  IDENTITY_SENDER_MISMATCH

OUTBOUND - RECIPIENTS NEVER DECIDE
  Scan File  ${MESSAGE}  MTA-Tag=relay  Rcpt=boss@acme.example  Deliver-To=boss@acme.example
  Expect Identity  status=unresolved  tenant=-  account=-  lane=outbound

ASSERTED - A TENANT FROM A TRUSTED SOURCE
  Scan File  ${MESSAGE}  MTA-Tag=api  Identity-Tenant=acme  Rcpt=user@other.example
  Expect Identity  status=resolved  tenant=acme  source=asserted  lane=inbound  connector=api
  ...  account=-
  # The settings of the tenant entry come with it
  Expect More  flags=authoritative  rule=asserted  layers=t:tenant
  No Policy Symbols

ASSERTED - THE ACCOUNT
  Scan File  ${MESSAGE}  MTA-Tag=api  Identity-Tenant=acme  Identity-Account=Some.One+x@GMail.com
  ...  Rcpt=user@other.example
  Expect Identity  status=resolved  tenant=acme  account=someone@gmail.com
  # Without one: the recipient, unless it is somebody else's
  Scan File  ${MESSAGE}  MTA-Tag=api  Identity-Tenant=acme  Rcpt=Joe+x@acme.example
  Expect Identity  status=resolved  tenant=acme  account=joe@acme.example
  Scan File  ${MESSAGE}  MTA-Tag=api  Identity-Tenant=acme  Rcpt=x@nowhere.example
  Expect Identity  status=resolved  tenant=acme  account=x@nowhere.example

ASSERTED - A TENANT THAT THE DIRECTORY DOES NOT KNOW
  Scan File  ${MESSAGE}  MTA-Tag=api  Identity-Tenant=newcomer
  Expect Identity  status=resolved  tenant=newcomer  source=asserted

ASSERTED - A DISABLED TENANT
  Scan File  ${MESSAGE}  MTA-Tag=api  Identity-Tenant=frozen
  Expect Identity  status=resolved  tenant=frozen
  Expect More  flags=authoritative+disabled

ASSERTED - THE TENANT OF A CONNECTOR
  Scan File  ${MESSAGE}  MTA-Tag=acme  User=eve@other.example  Rcpt=user@other.example
  Expect Identity  status=resolved  tenant=acme  source=connector  lane=outbound  connector=acme
  ...  account=-
  Expect More  flags=authoritative
  Scan File  ${MESSAGE}  MTA-Tag=acme  User=bob@acme.example
  Expect Identity  status=resolved  tenant=acme  source=connector  account=robert@acme.example

ASSERTED - A CONNECTOR AND A REQUEST THAT DISAGREE
  Scan File  ${MESSAGE}  MTA-Tag=acme  Identity-Tenant=other
  Expect Identity  status=ambiguous  tenant=-  account=-  connector=acme
  Expect Symbol  IDENTITY_AMBIGUOUS
  Scan File  ${MESSAGE}  MTA-Tag=acme  Identity-Tenant=acme
  Expect Identity  status=resolved  tenant=acme  source=connector

ASSERTED - FROM A SOURCE THAT MAY NOT ASSERT
  Scan File  ${MESSAGE}  Identity-Tenant=acme  Identity-Account=boss@acme.example
  ...  Rcpt=user@other.example
  Expect Identity  status=resolved  tenant=other  source=rcpt_domain  account=user@other.example
  ...  connector=mx

ERROR - INBOUND GOES ON WITH THE BASE POLICY
  [Documentation]  on_error is neutral for inbound scans by default
  Scan File  ${MESSAGE}  Rcpt=user@broken-backend.example
  Expect Identity  status=error  tenant=-  account=-  source=none  lane=inbound  sealed=true
  Expect Symbol With Option  IDENTITY_EARLY  status=error
  Expect Symbol  IDENTITY_ERROR
  Do Not Expect Symbol  IDENTITY_UNRESOLVED
  Expect Action  no action
  Rspamd Log Should Contain  identity: error: the backend `flaky` has failed: the test backend is down
  # A failure is not remembered, and it is no "not found" for anybody else
  Scan File  ${MESSAGE}  Rcpt=user@acme.example
  Expect Identity  status=resolved  tenant=acme

ERROR - ONE BROKEN RECIPIENT IS ENOUGH
  Scan File  ${MESSAGE}  Rcpt=user@acme.example,user@broken-backend.example
  Expect Identity  status=error  tenant=-  account=-

ERROR - OUTBOUND IS DEFERRED
  [Documentation]  on_error is defer for outbound scans by default: the policy
  ...  module sets a soft reject before the other rules run
  Scan File  ${MESSAGE}  MTA-Tag=msa  User=bob@broken-backend.example
  Expect Action  soft reject
  Expect Symbol  IDENTITY_ERROR
  Expect More  status=error  tenant=-
  Should Be Equal  ${SCAN_RESULT}[messages][smtp_message]  Try again later
  # The same login when the backend is well
  Scan File  ${MESSAGE}  MTA-Tag=msa  User=bob@acme.example
  Expect Action  no action
  Expect Identity  status=resolved  tenant=acme

LEARN - REFUSED WITH AN ERROR IDENTITY
  ${result} =  Run Rspamc  -h  ${RSPAMD_LOCAL_ADDR}:${RSPAMD_PORT_CONTROLLER}
  ...  -P  ${ENABLE_PASSWORD}  -d  learner@broken-backend.example  learn_spam  ${SPAM}
  Log  ${result.stdout}
  Log  ${result.stderr}
  Should Not Contain  ${result.stdout}  success = true
  Should Contain  ${result.stdout}${result.stderr}
  ...  the identity of the request could not be resolved, nothing is learned
  Wait Until Keyword Succeeds  30x  1s
  ...  Rspamd Log Should Contain  learn error: the identity of the request could not be resolved
  # Nothing was learned
  Scan File  ${SPAM}  Rcpt=user@acme.example
  Do Not Expect Symbol  BAYES_SPAM

LEARN - A RESOLVED IDENTITY LEARNS
  ${result} =  Run Rspamc  -h  ${RSPAMD_LOCAL_ADDR}:${RSPAMD_PORT_CONTROLLER}
  ...  -P  ${ENABLE_PASSWORD}  -d  learner@acme.example  learn_ham  ${HAM}
  Check Rspamc  ${result}
  Scan File  ${HAM}  Rcpt=user@acme.example
  Expect Symbol  BAYES_HAM

LEARN - AN UNRESOLVED IDENTITY IS NO ERROR
  ${result} =  Run Rspamc  -h  ${RSPAMD_LOCAL_ADDR}:${RSPAMD_PORT_CONTROLLER}
  ...  -P  ${ENABLE_PASSWORD}  -d  learner@nowhere.example  learn_ham
  ...  ${RSPAMD_TESTDIR}/messages/ham.eml
  Should Not Contain  ${result.stdout}${result.stderr}  the identity of the request

LEARN - ALLOWED WITH learn_on_error
  [Documentation]  The same request against the same directory, with
  ...  identity.learn_on_error = true
  [Setup]  Restart Rspamd With  true
  ${result} =  Run Rspamc  -h  ${RSPAMD_LOCAL_ADDR}:${RSPAMD_PORT_CONTROLLER}
  ...  -P  ${ENABLE_PASSWORD}  -d  learner@broken-backend.example  learn_spam  ${SPAM}
  Check Rspamc  ${result}
  Wait Until Keyword Succeeds  30x  1s
  ...  Rspamd Log Should Contain  identity: error: the backend `flaky` has failed
  Scan File  ${SPAM}  Rcpt=user@acme.example
  Expect Symbol  BAYES_SPAM

REDIS IS GONE - THE CACHE ANSWERS FOR ITS TIME TO LIVE AND NO LONGER
  [Documentation]  What a worker has learned is used until it is 30 seconds
  ...  old (10 seconds for a key that is known to be absent), a key that it
  ...  has not is an error at once, and nothing stale is served after that
  # A mailbox entry and its domain: both are found
  Scan File  ${MESSAGE}  Rcpt=boss@acme.example
  Expect Identity  status=resolved  tenant=acme
  # A domain that is found and a mailbox that is known to have no entry
  Scan File  ${MESSAGE}  Rcpt=user@redis.example
  Expect Identity  status=resolved  tenant=redis-tenant
  Terminate Process  ${REDIS_PROCESS}
  Wait For Process  ${REDIS_PROCESS}
  Scan File  ${MESSAGE}  Rcpt=boss@acme.example
  Expect Identity  status=resolved  tenant=acme  account=ceo@acme.example
  Expect More  redis=0
  Scan File  ${MESSAGE}  Rcpt=user@redis.example
  Expect Identity  status=resolved  tenant=redis-tenant
  Expect More  redis=0
  # A key that is not cached: an error, not "nobody"
  Scan File  ${MESSAGE}  Rcpt=fresh@uncached.example
  Expect Identity  status=error  tenant=-  account=-
  Expect Symbol  IDENTITY_ERROR
  Do Not Expect Symbol  IDENTITY_UNRESOLVED
  Expect Action  no action
  Rspamd Log Should Contain  identity: error: the backend `redis` has failed
  # The clock moves at the end of the scan that carries the header.
  # 10 seconds: the mailbox that was absent is asked about again
  Scan File  ${MESSAGE}  Rcpt=user@redis.example  Clock-Advance=10
  Expect Identity  status=resolved  tenant=redis-tenant
  Scan File  ${MESSAGE}  Rcpt=user@redis.example
  Expect Identity  status=error  tenant=-  account=-
  # 29 seconds: what was found is still good
  Scan File  ${MESSAGE}  Rcpt=boss@acme.example  Clock-Advance=19
  Expect Identity  status=resolved  tenant=acme
  Scan File  ${MESSAGE}  Rcpt=boss@acme.example  Clock-Advance=1
  Expect Identity  status=resolved  tenant=acme
  # 30 seconds: it is asked again, and there is nobody to answer
  Scan File  ${MESSAGE}  Rcpt=boss@acme.example
  Expect Identity  status=error  tenant=-  account=-
  # Logins are in the map alone and are not asked from Redis
  Scan File  ${MESSAGE}  MTA-Tag=msa  User=svc
  Expect Identity  status=resolved  tenant=acme  source=auth

A MAP THAT WAS NEVER READ - AN ERROR UNTIL IT IS SERVED
  [Documentation]  The domains and the logins of this directory are maps of
  ...  urls that nobody serves when rspamd starts, and this host has no copy
  ...  of them. A map that was never read tells nothing, which is not "nobody
  ...  owns it": inbound scans go on with the base policy and an error
  ...  identity, outbound ones are deferred. Once the maps are served the
  ...  same scans resolve, and a rspamd that is started again when nobody
  ...  serves them has their copies before its first scan. An url that
  ...  answers with nothing is not read.
  [Setup]  Restart Rspamd With Late Maps
  Late Maps Are An Error
  Rspamd Log Should Contain
  ...  identity: error: the backend `remote` has failed: the map `domains` was never read
  Rspamd Log Should Contain
  ...  identity: error: the backend `remote` has failed: the map `logins` was never read
  # A fetch that has failed is no read either
  Wait Until Keyword Succeeds  30x  1s  Both Late Maps Have Failed
  Late Maps Are An Error
  Run Dummy Http
  Wait Until Keyword Succeeds  30x  1s  Late Maps Resolve
  # What the maps do not have is not found, and that is no error now
  Scan File  ${MESSAGE}  Rcpt=user@nobody.example
  Expect Identity  status=unresolved  tenant=-
  Do Not Expect Symbol  IDENTITY_ERROR
  Scan File  ${MESSAGE}  MTA-Tag=msa  User=dave
  Expect Identity  status=unresolved  tenant=-
  Do Not Expect Symbol  IDENTITY_ERROR
  Expect Action  no action
  # The certificates are an url that answers with nothing. The maps code
  # takes an empty reply for a fetch that has failed, so that map is not
  # read and a certificate subject stays an error: a list with no entries
  # yet has to be served with a comment line in it
  Wait Until Keyword Succeeds  30x  1s  The Empty Map Was Refused
  Scan File  ${MESSAGE}  MTA-Tag=msa  TLS-Cert-Subject=CN\=relay
  Expect Symbol With Option  IDENTITY_EARLY  status=error
  Expect Symbol  IDENTITY_ERROR
  Expect Action  soft reject
  Rspamd Log Should Contain
  ...  identity: error: the backend `remote` has failed: the map `certs` was never read
  # Nobody serves the maps again, and another rspamd starts: it has read
  # the copies of the maps before it takes its first scan
  Dummy Http Teardown
  Rspamd Teardown
  Rspamd Setup
  Late Maps Resolve
  Rspamd Log Should Contain  read cached data for http://${RSPAMD_LOCAL_ADDR}:${RSPAMD_PORT_DUMMY_HTTP}/identity-domains.map
  Rspamd Log Should Contain  read cached data for http://${RSPAMD_LOCAL_ADDR}:${RSPAMD_PORT_DUMMY_HTTP}/identity-logins.map
  [Teardown]  Late Maps Teardown

*** Keywords ***
Identity Resolve Setup
  Run Redis
  Redis SET  rsid:d:redis.example  redis-tenant
  Redis SET  rsid:a:boss@acme.example  {"tenant":"acme","account":"ceo@acme.example","apply":{"subject":"boss"}}
  Redis SET  rsid:a:sales@acme.example  {"account":"bob@acme.example"}
  Redis SET  rsid:a:mole@acme.example  other
  Redis SET  rsid:a:hidden@quiet.example  other
  Redis SET  rsid:c:CN\=relay,O\=Acme  acme
  Redis SET  rsid:t:acme  {"tenant":"acme","apply":{"subject":"tenant"}}
  Redis SET  rsid:t:frozen  {"flags":["disabled"]}
  Rspamd Setup
  Wait Until Keyword Succeeds  30x  0.2s  TCP Connect  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_CONTROLLER}

Restart Rspamd With
  [Documentation]  The same configuration with another identity.learn_on_error
  [Arguments]  ${learn_on_error}
  Rspamd Teardown
  Set Suite Variable  ${RSPAMD_LEARN_ON_ERROR}  ${learn_on_error}
  Rspamd Setup
  Wait Until Keyword Succeeds  30x  0.2s  TCP Connect  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_CONTROLLER}

Restart Rspamd With Late Maps
  [Documentation]  Another rspamd in place of the one of the suite: the maps
  ...  of its directory are urls of the dummy http helper, which does not
  ...  run yet, and their copies are kept in a directory of the case
  Rspamd Teardown
  ${dir} =  Make Temporary Directory
  Set Directory Ownership  ${dir}  ${RSPAMD_USER}  ${RSPAMD_GROUP}
  Set Suite Variable  ${RSPAMD_MAPS_CACHE_DIR}  ${dir}
  Set Suite Variable  ${CONFIG}  ${LATE_MAPS_CONFIG}
  Rspamd Setup

Late Maps Teardown
  Run Keyword And Ignore Error  Dummy Http Teardown
  Cleanup Temporary Directory  ${RSPAMD_MAPS_CACHE_DIR}

Late Maps Are An Error
  Scan File  ${MESSAGE}  Rcpt=user@served.example
  Expect Identity  status=error  tenant=-  account=-  source=none  lane=inbound  sealed=true
  Expect Symbol  IDENTITY_ERROR
  Do Not Expect Symbol  IDENTITY_UNRESOLVED
  Expect Action  no action
  # A deferred scan has no IDENTITY_DUMP: its first symbol tells the same
  Scan File  ${MESSAGE}  MTA-Tag=msa  User=Carol
  Expect Symbol With Option  IDENTITY_EARLY  status=error
  Expect Symbol With Option  IDENTITY_EARLY  lane=outbound
  Expect Symbol With Option  IDENTITY_EARLY  tenant=-
  Expect Symbol  IDENTITY_ERROR
  Do Not Expect Symbol  IDENTITY_UNRESOLVED
  Expect Action  soft reject
  Should Be Equal  ${SCAN_RESULT}[messages][smtp_message]  Try again later

Late Maps Resolve
  Scan File  ${MESSAGE}  Rcpt=User+tag@Served.Example
  Expect Identity  status=resolved  tenant=remote-tenant  source=rcpt_domain
  ...  account=user@served.example  lane=inbound
  No Policy Symbols
  Expect Action  no action
  Scan File  ${MESSAGE}  MTA-Tag=msa  User=Carol
  Expect Identity  status=resolved  tenant=remote-tenant  source=auth  lane=outbound
  No Policy Symbols
  Expect Action  no action

The Empty Map Was Refused
  [Documentation]  The worker that fetches maps has got the reply with no
  ...  body after the helper was started
  ${log} =  Get File  ${RSPAMD_TMPDIR}/rspamd.log  encoding_errors=ignore
  Should Match Regexp  ${log}  cannot read empty map

Both Late Maps Have Failed
  [Documentation]  The worker that fetches maps has tried both urls and has
  ...  got nothing
  ${log} =  Get File  ${RSPAMD_TMPDIR}/rspamd.log  encoding_errors=ignore
  Should Match Regexp  ${log}  identity-domains\\.map[^\\n]* failure \\#\\d+
  Should Match Regexp  ${log}  identity-logins\\.map[^\\n]* failure \\#\\d+

Expect Identity
  [Documentation]  Every `field=value` must be an option of IDENTITY_DUMP
  [Arguments]  @{fields}
  FOR  ${field}  IN  @{fields}
    Expect Symbol With Option  IDENTITY_DUMP  ${field}
  END

Expect More
  [Documentation]  The flags and the counts of the identity, and what the
  ...  directory was asked for the scan: options of IDENTITY_MORE
  [Arguments]  @{fields}
  FOR  ${field}  IN  @{fields}
    Expect Symbol With Option  IDENTITY_MORE  ${field}
  END

Symbol Has No Options
  [Arguments]  ${symbol}
  Expect Symbol  ${symbol}
  Dictionary Should Not Contain Key  ${SCAN_RESULT}[symbols][${symbol}]  options

No Policy Symbols
  Do Not Expect Symbol  IDENTITY_CROSS
  Do Not Expect Symbol  IDENTITY_UNRESOLVED
  Do Not Expect Symbol  IDENTITY_AMBIGUOUS
  Do Not Expect Symbol  IDENTITY_ERROR
  Do Not Expect Symbol  IDENTITY_SENDER_MISMATCH

Rspamd Log Should Contain
  [Arguments]  ${text}
  ${log} =  Get File  ${RSPAMD_TMPDIR}/rspamd.log  encoding_errors=ignore
  Should Contain  ${log}  ${text}  msg=no '${text}' in rspamd.log  values=false
