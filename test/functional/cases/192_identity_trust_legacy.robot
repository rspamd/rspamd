*** Settings ***
Documentation   The trust gate with no connectors configured (legacy mode).
...             User, IP, Deliver-To and everything that chooses settings are
...             honoured from anyone, exactly as before the gate existed. The
...             identity assertions are new and are gated in this mode too:
...             only a unix socket client and a controller request that has
...             passed the enable password may assert.
Suite Setup     Legacy Setup
Suite Teardown  Rspamd Teardown
Library         Collections
Library         ${RSPAMD_TESTDIR}/lib/rspamd.py
Resource        ${RSPAMD_TESTDIR}/lib/rspamd.robot
Variables       ${RSPAMD_TESTDIR}/lib/vars.py

*** Variables ***
${CONFIG}             ${RSPAMD_TESTDIR}/configs/identity_trust_legacy.conf
${CONTROLLER_ERRORS}  False
${ENABLE_PASSWORD}    trust-enable
${MESSAGE}            ${RSPAMD_TESTDIR}/messages/spam_message.eml
${READ_PASSWORD}      trust-read
${RSPAMD_SCOPE}       Suite
${RSPAMD_URL_TLD}     ${RSPAMD_TESTDIR}/../lua/unit/test_tld.dat
${SETTINGS_JSON}      {"actions":{"reject":77}}

*** Test Cases ***
# ---------------------------------------------------------------------------
# What was honoured from anyone before still is
# ---------------------------------------------------------------------------
DIRECT - LEGACY HEADERS ARE HONOURED FROM ANYONE
  Scan Direct  Rcpt=rcpt@example.com  User=Alice@Example.org  IP=192.0.2.77
  ...  Deliver-To=Box+tag@example.org  Settings-ID=client_profile
  Expect Task  user=Alice@Example.org  ip=192.0.2.77  principal=box@example.org
  ...  sid=client_profile
  Expect Headers  User=Alice@Example.org  IP=192.0.2.77  Deliver-To=Box+tag@example.org
  ...  Settings-ID=client_profile  sel:User=Alice@Example.org
  Expect Identity  status=implicit  lane=outbound  account=alice@example.org  connector=-

DIRECT - SETTINGS OBJECT IS HONOURED FROM ANYONE
  Scan Direct  Rcpt=rcpt@example.com  Settings=${SETTINGS_JSON}
  Expect Required Score  77
  Expect Headers  Settings=+

DIRECT - MAXSCORE IS HONOURED FROM ANYONE
  Scan Direct  Rcpt=rcpt@example.com  query=maxscore=42
  Expect Required Score  42

DIRECT - LEGACY QUERY ARGUMENTS ARE HONOURED FROM ANYONE
  Scan Direct  Rcpt=rcpt@example.com
  ...  query=User=alice@example.org&IP=192.0.2.77&Deliver-To=box@example.org&Settings-ID=client_profile
  Expect Task  user=alice@example.org  ip=192.0.2.77  principal=box@example.org  sid=client_profile

DIRECT - LEGACY METADATA IS HONOURED FROM ANYONE
  Scan Direct  metadata={"rcpt": ["rcpt@example.com"], "user": "alice@example.org", "ip": "192.0.2.77", "deliver_to": "box@example.org", "settings_id": "meta_profile", "headers": {"User": "x", "Maxscore": "42"}}
  Expect Task  user=alice@example.org  ip=192.0.2.77  principal=box@example.org  sid=meta_profile
  Expect Meta  user=+  ip=+  deliver_to=+  settings_id=+  headers.User  headers.Maxscore

DIRECT - METADATA SETTINGS ARE HONOURED FROM ANYONE
  Scan Direct  metadata={"rcpt": ["rcpt@example.com"], "settings": ${SETTINGS_JSON}}
  Expect Required Score  77
  Expect Meta  settings=+

DIRECT - SETTINGS-ID HEADER AND ITS MARK ON CHECKV3 AS BEFORE
  Scan Direct  metadata={"rcpt": ["rcpt@example.com"], "settings_id": "meta_profile"}
  ...  Settings-ID=client_profile  Settings-ID-Override=yes  IP=192.0.2.77
  Expect Task  sid=client_profile  ip=192.0.2.77
  Expect Headers  Settings-ID=client_profile  Settings-ID-Override=yes

DIRECT - A CERTIFICATE SUBJECT IS A CREDENTIAL AS A LOGIN IS
  Scan Direct  Rcpt=rcpt@example.com  TLS-Cert-Subject=CN\=client.example.org
  Expect Identity  lane=outbound  account=-
  Expect Headers  TLS-Cert-Subject=CN\=client.example.org

# ---------------------------------------------------------------------------
# The assertions are gated in this mode as well
# ---------------------------------------------------------------------------
DIRECT - ASSERTION HEADERS ARE DROPPED
  Scan Direct  Rcpt=rcpt@example.com  Identity-Tenant=evil
  ...  Identity-Account=victim@example.org  Identity-Lane=outbound  Identity-Custom=x
  Expect No Assertion
  Expect Identity  status=implicit  lane=inbound  account=rcpt@example.com  connector=-

DIRECT - MIXED CASE AND REPEATED ASSERTION HEADERS ARE DROPPED
  @{lines} =  Create List  Identity-Tenant: evil  IDENTITY-TENANT: evil2  identity-lane: outbound
  Scan Direct  Rcpt=rcpt@example.com  repeat=${lines}
  Expect No Assertion
  Expect Identity  status=implicit  lane=inbound

DIRECT - ASSERTION QUERY ARGUMENTS ARE DROPPED
  Scan Direct  Rcpt=rcpt@example.com
  ...  query=Identity-Tenant=evil&identity%2Daccount=victim@example.org&IDENTITY-LANE=outbound
  Expect No Assertion
  Expect Identity  status=implicit  lane=inbound  account=rcpt@example.com

DIRECT - ASSERTION IN THE METADATA IS DROPPED
  Scan Direct  metadata={"rcpt": ["rcpt@example.com"], "identity": {"tenant": "evil", "lane": "outbound"}, "headers": {"Identity-Tenant": "evil", "X-Keep": "kept"}}
  Expect No Assertion
  Expect Meta  identity=-  headers.X-Keep
  Expect No Meta  headers.Identity-Tenant
  Expect Identity  status=implicit  lane=inbound  account=rcpt@example.com

DIRECT - A FORGED HOP HEADER MEANS NOTHING
  [Documentation]  And the rest of the request is honoured as before
  Scan Direct  Rcpt=rcpt@example.com  Identity-Connector=api  Identity-Tenant=evil
  ...  User=alice@example.org  query=Identity-Connector=api
  Expect No Assertion
  Expect Task  user=alice@example.org
  Expect Headers  Identity-Connector=-
  Expect Identity  status=implicit  lane=outbound  connector=-

UNIX - A UNIX SOCKET CLIENT MAY ASSERT
  Scan Unix  Rcpt=rcpt@example.com  Identity-Tenant=acme
  ...  Identity-Account=Bob+x@Example.com  Identity-Lane=outbound
  Expect Identity  status=resolved  source=asserted  tenant=acme
  ...  account=bob@example.com  lane=outbound  connector=unix
  Expect Headers  Identity-Tenant=acme  sel:Identity-Tenant=acme

UNIX - ASSERTION IN QUERY ARGUMENTS AND IN THE METADATA
  Scan Unix  Rcpt=rcpt@example.com  query=Identity-Tenant=acme
  Expect Identity  status=resolved  tenant=acme
  Scan Unix  metadata={"rcpt": ["rcpt@example.com"], "identity": {"tenant": "acme"}}
  Expect Identity  status=resolved  tenant=acme

UNIX - CONFLICTING ASSERTIONS
  Scan Unix  Rcpt=rcpt@example.com  Identity-Tenant=acme  query=Identity-Tenant=umbrella
  Expect Identity  status=ambiguous  tenant=-  account=-

UNIX - HOP HEADER OF A PROXY
  [Documentation]  A unix socket peer may be a proxy. The assertion that it
  ...  passes on as a header is believed, the one in the metadata is the word
  ...  of its client, which is nobody here; the rest is open as for anyone.
  Scan Unix  Identity-Connector=(legacy)  Identity-Tenant=acme
  ...  metadata={"rcpt": ["rcpt@example.com"], "identity": {"tenant": "evil", "lane": "outbound"}, "settings_id": "meta_profile"}
  Expect Identity  status=resolved  source=asserted  tenant=acme  lane=inbound  connector=-
  Expect Task  sid=meta_profile
  Expect Meta  identity=-  settings_id=+
  Expect Headers  Identity-Connector=-  Identity-Tenant=acme

UNIX - HOP HEADER WITH A CONNECTOR THAT IS NOT CONFIGURED HERE
  Scan Unix  Identity-Connector=mx
  ...  metadata={"rcpt": ["rcpt@example.com"], "identity": {"tenant": "evil"}, "user": "alice@example.org"}
  Expect Identity  status=implicit  tenant=-  lane=outbound  connector=-
  Expect Task  user=alice@example.org
  Expect Meta  identity=-  user=+

CONTROLLER - NO PASSWORD, NO SCAN
  [Documentation]  There is no third way in: a request with no password is
  ...  refused before anything of it is looked at
  Scan File Expect Error  ${MESSAGE}  401  port=${RSPAMD_PORT_CONTROLLER}
  ...  Identity-Tenant=evil  User=evil@example.net

CONTROLLER - READ PASSWORD MAY NOT ASSERT
  Scan Controller  ${READ_PASSWORD}  Rcpt=rcpt@example.com  Identity-Tenant=evil
  ...  User=alice@example.org
  Expect No Assertion
  Expect Task  user=alice@example.org
  Expect Identity  status=implicit  lane=outbound

CONTROLLER - ENABLE PASSWORD MAY ASSERT
  Scan Controller  ${ENABLE_PASSWORD}  Rcpt=rcpt@example.com  Identity-Tenant=acme
  ...  Settings-ID=client_profile
  Expect Identity  status=resolved  source=asserted  tenant=acme
  Expect Task  sid=client_profile

# ---------------------------------------------------------------------------
# The proxy
# ---------------------------------------------------------------------------
PROXY - LEGACY HEADERS PASS AS BEFORE, ASSERTIONS DO NOT
  Scan Proxy  fwd  Rcpt=rcpt@example.com  User=alice@example.org  IP=192.0.2.77
  ...  Deliver-To=box@example.org  Settings-ID=client_profile
  ...  Identity-Tenant=evil  Identity-Connector=api
  ...  query=Identity-Lane=inbound&identity%2Dtenant=evil&Maxscore=42
  Expect No Assertion
  Expect Task  user=alice@example.org  ip=192.0.2.77  principal=box@example.org
  ...  sid=client_profile
  Expect Headers  Maxscore=42  Identity-Connector=-
  Expect Identity  status=implicit  lane=outbound  connector=-

PROXY - A REMOTE CLIENT DOES NOT BECOME A UNIX SOCKET ONE
  [Documentation]  The proxy reaches the worker over a unix socket, which may
  ...  assert. The metadata is the word of the proxy's client: the proxy says
  ...  that it has no connector, so its assertion is dropped by the worker,
  ...  and the rest of its metadata is honoured as from anyone.
  Scan Proxy  fwd  metadata={"rcpt": ["rcpt@example.com"], "user": "alice@example.org", "settings_id": "meta_profile", "identity": {"tenant": "evil"}}
  Expect No Assertion
  Expect Task  user=alice@example.org  sid=meta_profile
  Expect Meta  identity=-  user=+  settings_id=+
  Expect Identity  status=implicit  lane=outbound

PROXY - A UNIX SOCKET CLIENT OF THE PROXY MAY ASSERT
  Scan Proxy Unix  fwd  Rcpt=rcpt@example.com  Identity-Tenant=acme
  Expect Identity  status=resolved  source=asserted  tenant=acme

PROXY TCP - LEGACY HEADERS PASS, ASSERTIONS DO NOT
  [Documentation]  Over TCP the worker does not take the proxy for a hop, and
  ...  in this mode it does not write a line about that either
  Scan Proxy  tcp  Rcpt=rcpt@example.com  User=alice@example.org
  ...  Settings-ID=client_profile  Identity-Tenant=evil
  Expect No Assertion
  Expect Task  user=alice@example.org  sid=client_profile
  Scan Proxy Unix  tcp  Rcpt=rcpt@example.com  Identity-Tenant=acme
  Expect No Assertion
  Rspamd Log Should Not Contain  the peer is no connector with the

SELF-SCAN - LEGACY HEADERS ARE HONOURED, ASSERTIONS ARE NOT
  Scan Proxy  self  Rcpt=rcpt@example.com  User=alice@example.org  IP=192.0.2.77
  ...  Settings-ID=client_profile  Identity-Tenant=evil  query=Identity-Lane=inbound
  Expect No Assertion
  Expect Task  user=alice@example.org  ip=192.0.2.77  sid=client_profile
  Expect Identity  status=implicit  lane=outbound  connector=-

SELF-SCAN - ASSERTION IN THE METADATA IS DROPPED
  Scan Proxy  self  metadata={"rcpt": ["rcpt@example.com"], "user": "alice@example.org", "identity": {"tenant": "evil"}}
  Expect No Assertion
  Expect Task  user=alice@example.org
  Expect Meta  identity=-  user=+

SELF-SCAN - A UNIX SOCKET CLIENT MAY ASSERT
  Scan Proxy Unix  self  Rcpt=rcpt@example.com  Identity-Tenant=acme
  Expect Identity  status=resolved  source=asserted  tenant=acme  connector=unix

EXTRA HEADERS - THE OPERATOR'S ASSERTION OVER A UNIX SOCKET
  Scan Proxy  ops  Rcpt=rcpt@example.com  Identity-Tenant=evil  Settings-ID=client_profile
  Expect Identity  status=resolved  source=asserted  tenant=ops-tenant
  Expect Task  sid=ops_profile
  Expect Headers  X-Upstream-Tag=ops

EXTRA HEADERS - THE OPERATOR'S ASSERTION ON SELF-SCAN
  Scan Proxy  selfops  Rcpt=rcpt@example.com  Identity-Tenant=evil
  Expect Identity  status=resolved  source=asserted  tenant=ops-tenant
  Expect Task  sid=ops_profile

EXTRA HEADERS - THE OPERATOR'S ASSERTION OVER TCP NEEDS A CONNECTOR
  [Documentation]  A worker believes an assertion only from a source that is
  ...  trusted for identity, and a TCP peer is one only as a connector. The
  ...  settings id is honoured as before.
  Scan Proxy  opstcp  Rcpt=rcpt@example.com
  Expect No Assertion
  Expect Task  sid=ops_profile
  Expect Headers  X-Upstream-Tag=opstcp

# ---------------------------------------------------------------------------
# The reply
# ---------------------------------------------------------------------------
NO REPLY TELLS THE IDENTITY WITHOUT CONNECTORS
  [Documentation]  The `identity` block of a reply is for a configured
  ...  connector with the `identity` bit. Here is none, so no reply has it:
  ...  not even for the clients that may assert in this mode
  Scan Direct  Rcpt=rcpt@example.com
  Dictionary Should Not Contain Key  ${SCAN_RESULT}  identity
  Scan Unix  Rcpt=rcpt@example.com  Identity-Tenant=acme
  Expect Identity  status=resolved  tenant=acme  connector=unix
  Dictionary Should Not Contain Key  ${SCAN_RESULT}  identity
  Scan Unix  metadata={"rcpt": ["rcpt@example.com"], "identity": {"tenant": "acme"}}
  Expect Identity  status=resolved  tenant=acme
  Dictionary Should Not Contain Key  ${SCAN_RESULT}  identity
  Scan Controller  ${ENABLE_PASSWORD}  Rcpt=rcpt@example.com  Identity-Tenant=acme
  Expect Identity  status=resolved  tenant=acme
  Dictionary Should Not Contain Key  ${SCAN_RESULT}  identity
  Scan Proxy Unix  fwd  Rcpt=rcpt@example.com  Identity-Tenant=acme
  Expect Identity  status=resolved  tenant=acme
  Dictionary Should Not Contain Key  ${SCAN_RESULT}  identity
  Scan Proxy Unix  self  Rcpt=rcpt@example.com  Identity-Tenant=acme
  Expect Identity  status=resolved  tenant=acme
  Dictionary Should Not Contain Key  ${SCAN_RESULT}  identity

DROPPED ASSERTIONS ARE LOGGED
  Rspamd Log Should Contain  (connector none): the source is not trusted for `identity'

*** Keywords ***
Legacy Setup
  Rspamd Setup
  # Rspamd Startup Check only pings the TCP port of the normal worker
  Set Suite Variable  ${SCAN_SOCKET}  ${RSPAMD_TMPDIR}/scan.sock
  Set Suite Variable  ${PROXY_SOCKET}  ${RSPAMD_TMPDIR}/proxy.sock
  FOR  ${sock}  IN  scan.sock  proxy.sock
    Wait Until Keyword Succeeds  30x  0.2s  Unix Socket Connect  ${RSPAMD_TMPDIR}/${sock}
  END
  FOR  ${port}  IN  ${RSPAMD_PORT_PROXY}  ${RSPAMD_PORT_CONTROLLER}
    Wait Until Keyword Succeeds  30x  0.2s  TCP Connect  ${RSPAMD_LOCAL_ADDR}  ${port}
  END

Scan Direct
  [Arguments]  &{args}
  Scan File Via  ${MESSAGE}  port=${RSPAMD_PORT_NORMAL}  &{args}

Scan Unix
  [Arguments]  &{args}
  Scan File Via  ${MESSAGE}  socket_path=${SCAN_SOCKET}  &{args}

Scan Controller
  [Arguments]  ${password}  &{args}
  Scan File Via  ${MESSAGE}  port=${RSPAMD_PORT_CONTROLLER}  Password=${password}  &{args}

Scan Proxy
  [Documentation]  Over TCP, to the upstream that the Host header names
  [Arguments]  ${upstream}  &{args}
  Scan File Via  ${MESSAGE}  port=${RSPAMD_PORT_PROXY}  Host=${upstream}  &{args}

Scan Proxy Unix
  [Documentation]  The same over the unix socket of the proxy
  [Arguments]  ${upstream}  &{args}
  Scan File Via  ${MESSAGE}  socket_path=${PROXY_SOCKET}  Host=${upstream}  &{args}

Expect Identity
  [Arguments]  @{fields}
  FOR  ${field}  IN  @{fields}
    Expect Symbol With Option  IDENTITY_DUMP  ${field}
  END

Expect Task
  [Arguments]  @{fields}
  FOR  ${field}  IN  @{fields}
    Expect Symbol With Option  TRUST_TASK  ${field}
  END

Expect Headers
  [Arguments]  @{fields}
  FOR  ${field}  IN  @{fields}
    Expect Symbol With Option  TRUST_HEADERS  ${field}
  END

Expect Meta
  [Arguments]  @{fields}
  FOR  ${field}  IN  @{fields}
    Expect Symbol With Option  TRUST_META  ${field}
  END

Expect No Meta
  [Arguments]  @{fields}
  FOR  ${field}  IN  @{fields}
    Do Not Expect Symbol With Option  TRUST_META  ${field}
  END

Expect No Assertion
  [Documentation]  No tenant, and no rule can read what was dropped
  Expect Symbol With Option  IDENTITY_DUMP  tenant=-
  Expect Headers  Identity-Tenant=-  Identity-Account=-  Identity-Lane=-
  ...  Identity-Connector=-  Identity-Custom=-  sel:Identity-Tenant=-

Rspamd Log Should Contain
  [Arguments]  ${text}
  ${log} =  Get File  ${RSPAMD_TMPDIR}/rspamd.log  encoding_errors=ignore
  Should Contain  ${log}  ${text}  msg=no '${text}' in rspamd.log  values=false

Rspamd Log Should Not Contain
  [Arguments]  ${text}
  ${log} =  Get File  ${RSPAMD_TMPDIR}/rspamd.log  encoding_errors=ignore
  Should Not Contain  ${log}  ${text}  msg='${text}' is in rspamd.log  values=false
