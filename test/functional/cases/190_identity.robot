*** Settings ***
Documentation   The scan identity with no resolver: the core resolves the
...             implicit identity in the connect stage, on scans and on learn
...             requests, and chooses the connector from the accepted socket in
...             the normal worker, the proxy (HTTP and milter) and the controller
Suite Setup     Identity Setup
Suite Teardown  Rspamd Redis Teardown
Library         Process
Library         ${RSPAMD_TESTDIR}/lib/rspamd.py
Resource        ${RSPAMD_TESTDIR}/lib/rspamd.robot
Variables       ${RSPAMD_TESTDIR}/lib/vars.py

*** Variables ***
${CONFIG}             ${RSPAMD_TESTDIR}/configs/identity.conf
${CONTROLLER_ERRORS}  False
${ENABLE_PASSWORD}    identity-enable
${MESSAGE}            ${RSPAMD_TESTDIR}/messages/spam_message.eml
${MESSAGE_HAM}        ${RSPAMD_TESTDIR}/messages/ham.eml
${READ_PASSWORD}      identity-read
${REDIS_SCOPE}        Suite
${RSPAMD_SCOPE}       Suite
${RSPAMD_URL_TLD}     ${RSPAMD_TESTDIR}/../lua/unit/test_tld.dat

*** Test Cases ***
UNIX SOCKET - IMPLICIT INBOUND IDENTITY
  [Documentation]  A unix socket matches no configured connector and gets the
  ...  implicit one; with no credential the scan is inbound and the account is
  ...  the canonical form of the first envelope recipient
  Scan File Over Unix Socket  ${SCAN_SOCKET}  ${MESSAGE}
  ...  Rcpt=First.Last+tag@GMail.com,second@example.com
  Expect Identity  status=implicit  lane=inbound  source=implicit  tenant=-
  ...  account=firstlast@gmail.com  connector=unix  sealed=true

UNIX SOCKET - NO RECIPIENT, NO ACCOUNT
  Scan File Over Unix Socket  ${SCAN_SOCKET}  ${MESSAGE}
  Expect Identity  status=implicit  lane=inbound  account=-  connector=unix

UNIX SOCKET - DELIVER-TO GOES BEFORE THE RECIPIENT
  Scan File Over Unix Socket  ${SCAN_SOCKET}  ${MESSAGE}
  ...  Rcpt=rcpt@example.com  Deliver-To=Mailbox+folder@Example.COM
  Expect Identity  lane=inbound  account=mailbox@example.com

UNIX SOCKET - AUTH USER MAKES IT OUTBOUND
  [Documentation]  A trusted login is a credential: the lane is outbound and
  ...  the account is the login, never the recipient
  Scan File Over Unix Socket  ${SCAN_SOCKET}  ${MESSAGE}
  ...  Rcpt=stranger@example.net  User=Some.User+imap@Example.COM
  Expect Identity  status=implicit  lane=outbound  tenant=-
  ...  account=some.user@example.com  connector=unix

UNIX SOCKET - A LOGIN THAT IS NOT A MAILBOX
  Scan File Over Unix Socket  ${SCAN_SOCKET}  ${MESSAGE}  User=BobSmith
  Expect Identity  lane=outbound  account=bobsmith

IDENTITY IS SEALED BEFORE THE FIRST SYMBOL
  [Documentation]  A connection filter already sees the final identity
  Scan File Over Unix Socket  ${SCAN_SOCKET}  ${MESSAGE}
  ...  Rcpt=early@example.com  User=early-user@example.com
  Expect Symbol With Option  IDENTITY_EARLY  sealed=true
  Expect Symbol With Option  IDENTITY_EARLY  lane=outbound
  Expect Symbol With Option  IDENTITY_EARLY  account=early-user@example.com
  Expect Symbol With Option  IDENTITY_EARLY  connector=unix

CONNECTOR BY CLIENT ADDRESS
  [Documentation]  A TCP client is matched by the address of its socket
  Scan File  ${MESSAGE}  Rcpt=Rcpt+tag@example.com
  Expect Identity  status=implicit  lane=inbound  account=rcpt@example.com
  ...  connector=mx  sealed=true

CONNECTOR LANE WINS OVER A LOGIN
  [Documentation]  The connector is inbound and is not trusted for `User`
  Scan File  ${MESSAGE}  Rcpt=rcpt@example.com  User=user@example.com
  Expect Identity  lane=inbound  account=rcpt@example.com  connector=mx

TAG CHOOSES AMONG THE CONNECTORS OF THE PEER
  Scan File  ${MESSAGE}  Rcpt=rcpt@example.com  User=User+x@Example.com  MTA-Tag=msa
  Expect Identity  lane=outbound  account=user@example.com  connector=msa

TAG IN THE QUERY STRING CHOOSES TOO
  Scan File With Query  ${MESSAGE}  query=MTA-Tag=msa  User=user@example.com
  Expect Identity  lane=outbound  account=user@example.com  connector=msa

TAG CANNOT LEAD TO A WIDER CONNECTOR
  [Documentation]  `admin` lists the whole loopback network with a tag, but
  ...  the client address has a connector of its own that takes any request
  Scan File  ${MESSAGE}  Rcpt=rcpt@example.com  User=user@example.com  MTA-Tag=admin
  Expect Identity  lane=inbound  account=rcpt@example.com  connector=mx

UNKNOWN TAG CHANGES NOTHING
  Scan File  ${MESSAGE}  Rcpt=rcpt@example.com  MTA-Tag=nosuchtag
  Expect Identity  lane=inbound  connector=mx

IP HEADER IS NOT THE SOCKET PEER
  [Documentation]  `reported` lists an address that only a header can carry
  Scan File  ${MESSAGE}  Rcpt=rcpt@example.com  User=user@example.com  IP=192.0.2.99
  Expect Identity  lane=inbound  tenant=-  connector=mx

LOGIN FROM A SOURCE THAT IS NOT TRUSTED FOR IT
  [Documentation]  `blind` has no lane and no trust: the login is not a
  ...  credential, so the scan stays inbound
  Scan File  ${MESSAGE}  Rcpt=rcpt@example.com  User=user@example.com  MTA-Tag=blind
  Expect Identity  lane=inbound  account=rcpt@example.com  connector=blind

DELIVER-TO FROM A SOURCE THAT IS NOT TRUSTED FOR IT
  Scan File  ${MESSAGE}  Rcpt=rcpt@example.com  Deliver-To=victim@example.org  MTA-Tag=blind
  Expect Identity  account=rcpt@example.com  connector=blind

DELIVER-TO FROM A SOURCE THAT IS TRUSTED FOR IT
  Scan File  ${MESSAGE}  Rcpt=rcpt@example.com  Deliver-To=mailbox@example.org
  Expect Identity  account=mailbox@example.org  connector=mx

PROXY SELF-SCAN - CONNECTOR OF THE PROXY CLIENT
  [Documentation]  The proxy matches its own client and hands the result to the
  ...  task it scans
  Set Test Variable  ${RSPAMD_PORT_NORMAL}  ${RSPAMD_PORT_PROXY}
  Scan File  ${MESSAGE}  Rcpt=rcpt@example.com
  Expect Identity  status=implicit  lane=inbound  account=rcpt@example.com
  ...  connector=mx  sealed=true

PROXY SELF-SCAN - TAG CHOOSES THE CONNECTOR
  Set Test Variable  ${RSPAMD_PORT_NORMAL}  ${RSPAMD_PORT_PROXY}
  Scan File  ${MESSAGE}  Rcpt=rcpt@example.com  User=user@example.com  MTA-Tag=msa
  Expect Identity  lane=outbound  account=user@example.com  connector=msa

PROXY SELF-SCAN - IP HEADER IS NOT THE SOCKET PEER
  Set Test Variable  ${RSPAMD_PORT_NORMAL}  ${RSPAMD_PORT_PROXY}
  Scan File  ${MESSAGE}  Rcpt=rcpt@example.com  IP=192.0.2.99  MTA-Tag=admin
  Expect Identity  lane=inbound  tenant=-  connector=mx

MILTER - CONNECTOR OF THE MTA SOCKET
  [Documentation]  The milter peer is the MTA. The address that it reports for
  ...  its SMTP client is listed by `reported` and must not choose a connector.
  Milter Identity  192.0.2.99  ${EMPTY}
  ...  status\=implicit;lane\=inbound;source\=implicit;tenant\=-;account\=milter.rcpt@example.org;connector\=mx;sealed\=true

MILTER - LOOPBACK SMTP CLIENT
  Milter Identity  127.0.0.1  ${EMPTY}
  ...  status\=implicit;lane\=inbound;source\=implicit;tenant\=-;account\=milter.rcpt@example.org;connector\=mx;sealed\=true

MILTER - MTA SERVICE NAME CHOOSES THE CONNECTOR
  [Documentation]  `{daemon_name}` becomes MTA-Name; with the tag that the
  ...  proxy sets on its milter scans it selects `submission`, which is
  ...  outbound. No login was sent, so there is no account.
  Milter Identity  192.0.2.99  submission.example.com
  ...  status\=implicit;lane\=outbound;source\=implicit;tenant\=-;account\=-;connector\=submission;sealed\=true

MILTER - UNKNOWN SERVICE NAME
  Milter Identity  192.0.2.99  smtp.example.com
  ...  status\=implicit;lane\=inbound;source\=implicit;tenant\=-;account\=milter.rcpt@example.org;connector\=mx;sealed\=true

MILTER - THE REPORTED ADDRESS NEVER GIVES ITS CONNECTOR
  [Documentation]  The control for the milter tests above: the identity that a
  ...  match on the reported address would give is not the one of the scan
  Milter Identity  192.0.2.99  ${EMPTY}
  ...  status\=implicit;lane\=outbound;source\=implicit;tenant\=-;account\=-;connector\=reported;sealed\=true
  ...  rc=1

CONTROLLER SCAN - CONNECTOR OF THE CLIENT
  Scan File Via Controller  ${READ_PASSWORD}  Rcpt=rcpt@example.com
  Expect Identity  status=implicit  lane=inbound  account=rcpt@example.com  connector=mx

CONTROLLER SCAN - READ PASSWORD GIVES NO TRUST
  [Documentation]  `blind` trusts nothing and the read password adds nothing
  Scan File Via Controller  ${READ_PASSWORD}
  ...  Rcpt=rcpt@example.com  User=user@example.com  MTA-Tag=blind
  Expect Identity  lane=inbound  account=rcpt@example.com  connector=blind

CONTROLLER SCAN - ENABLE PASSWORD IS TRUSTED FOR THE USER
  [Documentation]  A request that has passed the enable password may tell who
  ...  the scan is for, whatever its connector says
  Scan File Via Controller  ${ENABLE_PASSWORD}
  ...  Rcpt=rcpt@example.com  User=user@example.com  MTA-Tag=blind
  Expect Identity  lane=outbound  account=user@example.com  connector=blind

CONTROLLER SCAN - ENABLE PASSWORD IS TRUSTED FOR DELIVER-TO
  Scan File Via Controller  ${ENABLE_PASSWORD}
  ...  Rcpt=rcpt@example.com  Deliver-To=mailbox@example.org  MTA-Tag=blind
  Expect Identity  lane=inbound  account=mailbox@example.org  connector=blind

PING RESOLVES NOTHING
  [Documentation]  A skipped task replies at once and resolves no identity, on
  ...  every entry point. The scan after the pings is the only resolution that
  ...  the log gets.
  ${before} =  Count Identity Resolutions
  ${pong} =  Ping Rspamd  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_NORMAL}
  Should Contain  ${pong}  pong
  ${pong} =  Ping Rspamd  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_PROXY}
  Should Contain  ${pong}  pong
  Scan File  ${MESSAGE}  Rcpt=after-ping@example.com
  Expect Identity  account=after-ping@example.com  connector=mx  sealed=true
  Wait Until Keyword Succeeds  30x  1s
  ...  Rspamd Log Should Contain  account=after-ping@example.com, connector=mx
  ${after} =  Count Identity Resolutions
  Should Be Equal As Integers  ${after}  ${before + 1}

LEARN GOES THROUGH THE CONNECT STAGE
  [Documentation]  A learn request resolves its identity in the same first
  ...  stage as a scan, from the same request headers, and completes as before
  ${before} =  Count Identity Resolutions
  ${result} =  Run Rspamc  -h  ${RSPAMD_LOCAL_ADDR}:${RSPAMD_PORT_CONTROLLER}
  ...  -P  ${ENABLE_PASSWORD}  -d  Learner+tag@example.com  learn_spam  ${MESSAGE}
  Check Rspamc  ${result}
  Wait Until Keyword Succeeds  30x  1s
  ...  Rspamd Log Should Contain  lane=inbound, source=implicit, tenant=-, account=learner@example.com, connector=mx
  ${result} =  Run Rspamc  -h  ${RSPAMD_LOCAL_ADDR}:${RSPAMD_PORT_CONTROLLER}
  ...  -P  ${ENABLE_PASSWORD}  learn_ham  ${MESSAGE_HAM}
  Check Rspamc  ${result}
  ${after} =  Count Identity Resolutions
  Should Be Equal As Integers  ${after}  ${before + 2}
  Scan File  ${MESSAGE}
  Expect Symbol  BAYES_SPAM
  Expect Identity  status=implicit  sealed=true

*** Keywords ***
Identity Setup
  Rspamd Redis Setup
  # Rspamd Startup Check only pings a TCP port, so the unix listener of the
  # very same worker needs its own barrier before the first request
  Set Suite Variable  ${SCAN_SOCKET}  ${RSPAMD_TMPDIR}/scan.sock
  Wait Until Keyword Succeeds  30x  0.2s  Unix Socket Connect  ${SCAN_SOCKET}
  Wait Until Keyword Succeeds  30x  0.2s  TCP Connect  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_PROXY}
  Wait Until Keyword Succeeds  30x  0.2s  TCP Connect  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_NORMAL_SLAVE}
  Wait Until Keyword Succeeds  30x  0.2s  TCP Connect  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_CONTROLLER}

Expect Identity
  [Documentation]  Every `field=value` must be an option of IDENTITY_DUMP
  [Arguments]  @{fields}
  FOR  ${field}  IN  @{fields}
    Expect Symbol With Option  IDENTITY_DUMP  ${field}
  END

Scan File Via Controller
  [Arguments]  ${password}  &{headers}
  Set To Dictionary  ${headers}  Password=${password}
  Set Test Variable  ${RSPAMD_PORT_NORMAL}  ${RSPAMD_PORT_CONTROLLER}
  Scan File  ${MESSAGE}  &{headers}

Rspamd Log Should Contain
  [Arguments]  ${text}
  ${log} =  Get File  ${RSPAMD_TMPDIR}/rspamd.log  encoding_errors=ignore
  Should Contain  ${log}  ${text}  msg=no '${text}' in rspamd.log  values=false

Count Identity Resolutions
  [Documentation]  How many identities the workers have sealed so far: each one
  ...  leaves a debug line
  ${log} =  Get File  ${RSPAMD_TMPDIR}/rspamd.log  encoding_errors=ignore
  ${count} =  Get Count  ${log}  identity: status=
  RETURN  ${count}

Milter Identity
  [Documentation]  One milter transaction against the self-scanning milter
  ...  proxy; the scan reports its identity in the X-Identity header
  [Arguments]  ${client_ip}  ${daemon_name}  ${expect}  ${rc}=0
  Skip If  not ${HAVE_MILTERTEST}  msg=miltertest not installed
  ${result} =  Run Process  miltertest
  ...  -Dport\=${RSPAMD_PORT_NORMAL_SLAVE}  -Dhost\=${RSPAMD_LOCAL_ADDR}
  ...  -Dclient_ip\=${client_ip}  -Ddaemon_name\=${daemon_name}  -Dexpect\=${expect}
  ...  -s  ${RSPAMD_TESTDIR}/lua/miltertest/identity.lua
  ...  cwd=${RSPAMD_TESTDIR}/lua/miltertest
  Log  ${result.rc}
  Log  ${result.stdout}
  Log  ${result.stderr}
  Should Be Equal As Integers  ${result.rc}  ${rc}  msg=${result.stdout} ${result.stderr}  values=false
