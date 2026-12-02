*** Settings ***
Documentation   The trust gate with connectors configured. What a client says
...             about who it is and what settings it wants (User, IP,
...             Deliver-To, Settings-ID and its relatives, Identity-*) is
...             honoured only from a source that is trusted for it, and is
...             dropped before the task otherwise. Every entry point is tried
...             with every carrier: the worker directly (TCP and a unix
...             socket), the controller, the proxy forwarding and scanning
...             itself, its mirror, a chain of two proxies and milter sessions;
...             headers, repeated headers, mixed case names, query arguments,
...             the /checkv3 metadata and the proxy's own extra_headers.
Suite Setup     Trust Setup
Suite Teardown  Trust Teardown
Library         Process
Library         ${RSPAMD_TESTDIR}/lib/rspamd.py
Resource        ${RSPAMD_TESTDIR}/lib/rspamd.robot
Variables       ${RSPAMD_TESTDIR}/lib/vars.py

*** Variables ***
${CONFIG}             ${RSPAMD_TESTDIR}/configs/identity_trust.conf
${CONTROLLER_ERRORS}  False
${ENABLE_PASSWORD}    trust-enable
${MESSAGE}            ${RSPAMD_TESTDIR}/messages/spam_message.eml
${READ_PASSWORD}      trust-read
# With no IP of the request the scan takes the address of the first Received
# header of the message, as it always did
${RECEIVED_IP}        2a01:7c8:aab6:26d:5054:ff:fed1:1da2
${RSPAMD_SCOPE}       Suite
${RSPAMD_URL_TLD}     ${RSPAMD_TESTDIR}/../lua/unit/test_tld.dat
# What an attacker would send to become somebody else
${EVIL_JSON}          {"actions":{"reject":77}}
${EVIL_QUERY}         User=evil@example.net&Settings-ID=client_profile&Maxscore=42&Identity-Tenant=evil&Identity-Lane=outbound&Identity-Connector=api&TLS-Cert-Subject=CN%3Devil

*** Test Cases ***
# ---------------------------------------------------------------------------
# Directly to the normal worker over TCP: the connectors of the loopback
# address, none of which is trusted for identity
# ---------------------------------------------------------------------------
DIRECT - HEADERS THAT THE CONNECTOR IS NOT TRUSTED FOR
  [Documentation]  `mx` is trusted for the IP and Deliver-To only
  Scan Direct  Rcpt=rcpt@example.com  User=evil@example.net
  ...  Settings-ID=client_profile  Settings=${EVIL_JSON}  Maxscore=42  Softscore=41
  ...  Settings-ID-Override=yes  TLS-Cert-Subject=CN\=evil
  ...  Identity-Tenant=evil  Identity-Account=victim@example.org  Identity-Lane=outbound
  ...  Identity-Custom=x
  Expect Nothing Of The Attacker
  Expect Identity  status=implicit  lane=inbound  tenant=-  account=rcpt@example.com  connector=mx
  Expect Headers  Softscore=-  Settings-ID-Override=-  Identity-Custom=-

DIRECT - HEADERS THAT THE CONNECTOR IS TRUSTED FOR
  Scan Direct  Rcpt=rcpt@example.com  IP=192.0.2.77  Deliver-To=Box+tag@example.org
  Expect Task  user=-  ip=192.0.2.77  principal=box+tag@example.org  sid=-
  Expect Headers  IP=192.0.2.77  Deliver-To=Box+tag@example.org
  Expect Identity  lane=inbound  account=box@example.org  connector=mx

DIRECT - ANOTHER CONNECTOR, OTHER BITS
  [Documentation]  `msa` believes the login and the IP, not Deliver-To
  Scan Direct  Rcpt=rcpt@example.com  MTA-Tag=msa  User=Alice@Example.org
  ...  IP=192.0.2.77  Deliver-To=victim@example.org  Settings-ID=client_profile
  Expect Task  user=Alice@Example.org  ip=192.0.2.77  principal=rcpt@example.com  sid=-
  Expect Headers  User=Alice@Example.org  Deliver-To=-  Settings-ID=-  sel:User=Alice@Example.org
  Expect Identity  lane=outbound  account=alice@example.org  connector=msa

DIRECT - A CONNECTOR WITH NO TRUST
  Scan Direct  Rcpt=rcpt@example.com  MTA-Tag=blind  User=evil@example.net
  ...  IP=192.0.2.77  Deliver-To=victim@example.org
  Expect Task  user=-  ip=${RECEIVED_IP}  principal=rcpt@example.com  sid=-
  Expect Headers  User=-  IP=-  Deliver-To=-
  Expect Identity  lane=inbound  account=rcpt@example.com  connector=blind

DIRECT - SETTINGS ID FROM A CONNECTOR THAT MAY CHOOSE SETTINGS
  Scan Direct  Rcpt=rcpt@example.com  MTA-Tag=tuner  Settings-ID=client_profile  IP=192.0.2.77
  Expect Task  sid=client_profile  ip=${RECEIVED_IP}
  Expect Headers  Settings-ID=client_profile  IP=-

DIRECT - SETTINGS OBJECT FROM A CONNECTOR THAT MAY CHOOSE SETTINGS
  Scan Direct  Rcpt=rcpt@example.com  MTA-Tag=tuner  Settings=${EVIL_JSON}
  Expect Required Score  77
  Expect Headers  Settings=+

DIRECT - MAXSCORE FROM A CONNECTOR THAT MAY CHOOSE SETTINGS
  Scan Direct  Rcpt=rcpt@example.com  MTA-Tag=tuner  Maxscore=42
  Expect Required Score  42
  Expect Headers  Maxscore=42

DIRECT - MIXED CASE NAMES ARE THE SAME NAMES
  Scan Direct  Rcpt=rcpt@example.com  uSeR=evil@example.net
  ...  settings-id=client_profile  SETTINGS=${EVIL_JSON}  mAXSCORE=42
  ...  IDENTITY-TENANT=evil  identity-lane=outbound  tls-cert-subject=CN\=evil
  Expect Nothing Of The Attacker
  Expect Identity  status=implicit  lane=inbound  tenant=-  connector=mx

DIRECT - MIXED CASE NAMES ARE HONOURED AS WELL
  Scan Direct  Rcpt=rcpt@example.com  mta-tag=msa  uSeR=alice@example.org  ip=192.0.2.77
  Expect Task  user=alice@example.org  ip=192.0.2.77
  Expect Identity  lane=outbound  connector=msa

DIRECT - REPEATED HEADERS ARE ALL DROPPED
  @{lines} =  Create List  User: evil@example.net  USER: evil2@example.net
  ...  Settings-ID: client_profile  Settings-ID: ops_profile
  ...  Identity-Tenant: evil  Identity-Tenant: evil
  Scan Direct  Rcpt=rcpt@example.com  repeat=${lines}
  Expect Nothing Of The Attacker
  Expect Identity  status=implicit  tenant=-  connector=mx

DIRECT - REPEATED HEADERS THAT ARE HONOURED KEEP THE LAST VALUE
  @{lines} =  Create List  User: first@example.org  User: second@example.org
  Scan Direct  Rcpt=rcpt@example.com  MTA-Tag=msa  repeat=${lines}
  Expect Task  user=second@example.org
  Expect Identity  lane=outbound  account=second@example.org  connector=msa

DIRECT - QUERY ARGUMENTS ARE HEADERS
  Scan Direct  Rcpt=rcpt@example.com  query=${EVIL_QUERY}
  Expect Nothing Of The Attacker
  Expect Identity  status=implicit  lane=inbound  tenant=-  connector=mx

DIRECT - ENCODED AND MIXED CASE QUERY ARGUMENTS
  Scan Direct  Rcpt=rcpt@example.com
  ...  query=%55ser=evil@example.net&settings%2Did=client_profile&IDENTITY%2dTENANT=evil&mAxScOrE=42
  Expect Nothing Of The Attacker
  Expect Identity  status=implicit  tenant=-  connector=mx

DIRECT - QUERY ARGUMENTS THAT ARE HONOURED
  Scan Direct  Rcpt=rcpt@example.com  query=MTA-Tag=msa&User=alice@example.org&IP=192.0.2.77
  Expect Task  user=alice@example.org  ip=192.0.2.77
  Expect Identity  lane=outbound  connector=msa

DIRECT - A HEADER AND A QUERY ARGUMENT TOGETHER
  Scan Direct  Rcpt=rcpt@example.com  User=evil@example.net  Identity-Tenant=evil
  ...  query=User=evil2@example.net&Identity-Tenant=evil
  Expect Nothing Of The Attacker
  Expect Identity  status=implicit  tenant=-  connector=mx

DIRECT - METADATA KEYS THAT THE CONNECTOR IS NOT TRUSTED FOR
  [Documentation]  They never reach the task and are not left in the metadata
  ...  for task:get_metadata() either
  Scan Direct  metadata={"rcpt": ["rcpt@example.com"], "user": "evil@example.net", "settings_id": "client_profile", "settings": ${EVIL_JSON}, "identity": {"tenant": "evil", "lane": "outbound"}, "ip": "192.0.2.77", "deliver_to": "box@example.org", "headers": {"User": "evil@example.net", "settings": "x", "Maxscore": "42", "Identity-Tenant": "evil", "Identity-Connector": "api", "X-Keep": "kept"}}
  Expect Task  user=-  ip=192.0.2.77  principal=box@example.org  sid=-
  Expect Required Score  100500
  Expect Meta  user=-  settings_id=-  settings=-  identity=-  ip=+  deliver_to=+  headers.X-Keep
  Expect No Meta  headers.User  headers.settings  headers.Maxscore  headers.Identity-Tenant
  ...  headers.Identity-Connector
  Expect Headers  User=-  Settings=-  Maxscore=-  Identity-Tenant=-  Identity-Connector=-
  Expect Identity  status=implicit  lane=inbound  tenant=-  account=box@example.org  connector=mx

DIRECT - METADATA KEYS THAT THE CONNECTOR IS TRUSTED FOR
  [Documentation]  On /checkv3 the tag of the metadata chooses the connector
  Scan Direct  metadata={"rcpt": ["rcpt@example.com"], "mta": {"tag": "msa"}, "user": "alice@example.org", "ip": "192.0.2.77", "deliver_to": "victim@example.org", "settings_id": "client_profile"}
  Expect Task  user=alice@example.org  ip=192.0.2.77  principal=rcpt@example.com  sid=-
  Expect Meta  user=+  ip=+  deliver_to=-  settings_id=-
  Expect Identity  lane=outbound  account=alice@example.org  connector=msa

DIRECT - METADATA SETTINGS FROM A CONNECTOR THAT MAY CHOOSE SETTINGS
  Scan Direct  metadata={"mta": {"tag": "tuner"}, "settings_id": "meta_profile", "settings": ${EVIL_JSON}, "user": "evil@example.net"}
  Expect Task  sid=meta_profile  user=-
  Expect Required Score  77
  Expect Meta  settings_id=+  settings=+  user=-

DIRECT - HTTP HEADERS OF A CHECKV3 REQUEST ARE GATED TOO
  [Documentation]  /checkv3 applies the Settings-ID and IP headers of a request;
  ...  the mark that lets a header beat the metadata is a way to choose settings
  Scan Direct  metadata={"rcpt": ["rcpt@example.com"], "settings_id": "meta_profile"}
  ...  Settings-ID=client_profile  Settings-ID-Override=yes  User=evil@example.net
  ...  Identity-Tenant=evil  IP=192.0.2.77
  Expect Task  sid=-  user=-  ip=192.0.2.77
  Expect Headers  Settings-ID=-  Settings-ID-Override=-  User=-  Identity-Tenant=-  IP=192.0.2.77
  Expect Identity  status=implicit  tenant=-  connector=mx

DIRECT - HTTP IP HEADER OF A CHECKV3 REQUEST WITH NO TRUST
  Scan Direct  metadata={"mta": {"tag": "blind"}}  IP=192.0.2.77
  Expect Task  ip=${RECEIVED_IP}
  Expect Headers  IP=-
  Expect Identity  connector=blind

DIRECT - HTTP SETTINGS HEADERS OF A CHECKV3 REQUEST THAT MAY CHOOSE SETTINGS
  Scan Direct  metadata={"mta": {"tag": "tuner"}, "settings_id": "meta_profile"}
  ...  Settings-ID=client_profile  Settings-ID-Override=yes
  Expect Task  sid=client_profile
  Expect Headers  Settings-ID=client_profile  Settings-ID-Override=yes

DIRECT - A FORGED HOP HEADER
  [Documentation]  No connector of a TCP client has the identity bit, so the
  ...  header that only a proxy may write means nothing, in any carrier
  Scan Direct  Rcpt=rcpt@example.com  Identity-Connector=api
  ...  User=evil@example.net  Identity-Tenant=evil  Settings-ID=client_profile
  ...  query=Identity-Connector=api
  Expect Nothing Of The Attacker
  Expect Identity  status=implicit  tenant=-  connector=mx

DIRECT - A FORGED HOP HEADER WITH METADATA
  Scan Direct  Identity-Connector=api
  ...  metadata={"rcpt": ["rcpt@example.com"], "user": "evil@example.net", "identity": {"tenant": "evil"}, "headers": {"Identity-Connector": "api"}}
  Expect Task  user=-
  Expect Meta  user=-  identity=-
  Expect Headers  Identity-Connector=-
  Expect Identity  status=implicit  tenant=-  connector=mx

DIRECT - A CONNECTOR THAT IS NEVER REACHED MAKES NO HOP
  [Documentation]  `wide` lists the loopback network and has every bit, but
  ...  `mx` takes every request of the loopback address before it. Neither
  ...  its tag nor its name in a hop header gets a client there.
  Scan Direct  Rcpt=rcpt@example.com  MTA-Tag=wide  Identity-Connector=wide
  ...  User=evil@example.net  Identity-Tenant=evil  Identity-Lane=outbound
  ...  Settings-ID=client_profile  Maxscore=42
  Expect Nothing Of The Attacker
  Expect Identity  status=implicit  lane=inbound  tenant=-  connector=mx
  Scan Direct  Identity-Connector=wide
  ...  metadata={"rcpt": ["rcpt@example.com"], "mta": {"tag": "wide"}, "user": "evil@example.net", "settings_id": "client_profile", "identity": {"tenant": "evil"}}
  Expect Task  user=-  sid=-
  Expect Meta  user=-  settings_id=-  identity=-
  Expect Identity  status=implicit  lane=inbound  tenant=-  connector=mx

DIRECT - A TAG NEVER GIVES A CONNECTOR OF ANOTHER SOCKET
  [Documentation]  `api` lists unix sockets only
  Scan Direct  Rcpt=rcpt@example.com  MTA-Tag=api  Identity-Tenant=evil  User=evil@example.net
  Expect Nothing Of The Attacker
  Expect Identity  status=implicit  tenant=-  connector=mx

# ---------------------------------------------------------------------------
# Directly to the normal worker over its unix socket: the implicit connector
# with every bit, and the only kind of client here that may assert
# ---------------------------------------------------------------------------
UNIX - ASSERTED IDENTITY
  Scan Unix  Rcpt=rcpt@example.com  Identity-Tenant=acme
  ...  Identity-Account=Bob.Smith+tag@Example.com  Identity-Lane=outbound
  ...  User=bob  Settings-ID=client_profile  IP=192.0.2.77  Identity-Custom=x
  Expect Identity  status=resolved  source=asserted  tenant=acme
  ...  account=bob.smith@example.com  lane=outbound  connector=unix  sealed=true
  Expect Task  user=bob  ip=192.0.2.77  sid=client_profile
  Expect Headers  Identity-Tenant=acme  Identity-Lane=outbound  Identity-Custom=x
  ...  sel:Identity-Tenant=acme  Identity-Connector=-

UNIX - ASSERTED TENANT ALONE
  [Documentation]  The account and the lane are what the lane rules give
  Scan Unix  Rcpt=Rcpt+tag@example.com  Identity-Tenant=acme
  Expect Identity  status=resolved  source=asserted  tenant=acme
  ...  account=rcpt@example.com  lane=inbound

UNIX - ASSERTED LANE WINS OVER A LOGIN
  Scan Unix  Rcpt=rcpt@example.com  User=alice@example.org  Identity-Lane=inbound
  Expect Identity  status=implicit  lane=inbound  account=rcpt@example.com

UNIX - ASSERTION IN QUERY ARGUMENTS
  Scan Unix  Rcpt=rcpt@example.com
  ...  query=Identity-Tenant=acme&identity-account=bob@example.com&Identity-Lane=outbound
  Expect Identity  status=resolved  source=asserted  tenant=acme
  ...  account=bob@example.com  lane=outbound

UNIX - ASSERTION IN THE METADATA
  Scan Unix  metadata={"rcpt": ["rcpt@example.com"], "identity": {"tenant": "acme", "account": "Bob+x@Example.com", "lane": "outbound"}}
  Expect Identity  status=resolved  source=asserted  tenant=acme
  ...  account=bob@example.com  lane=outbound  connector=unix
  Expect Meta  identity=+

UNIX - THE SAME VALUE TWICE IS ONE ASSERTION
  @{lines} =  Create List  Identity-Tenant: acme  identity-tenant: acme
  Scan Unix  Rcpt=rcpt@example.com  repeat=${lines}  query=Identity-Tenant=acme
  Expect Identity  status=resolved  tenant=acme

UNIX - TWO TENANTS IN TWO HEADERS
  @{lines} =  Create List  Identity-Tenant: acme  Identity-Tenant: umbrella
  Scan Unix  Rcpt=rcpt@example.com  repeat=${lines}
  Expect Identity  status=ambiguous  source=none  tenant=-  account=-  lane=inbound

UNIX - A HEADER AND A QUERY ARGUMENT DISAGREE
  Scan Unix  Rcpt=rcpt@example.com  Identity-Tenant=acme  query=Identity-Tenant=umbrella
  Expect Identity  status=ambiguous  tenant=-  account=-

UNIX - A HEADER AND THE METADATA DISAGREE
  Scan Unix  Identity-Tenant=acme
  ...  metadata={"rcpt": ["rcpt@example.com"], "identity": {"tenant": "umbrella"}}
  Expect Identity  status=ambiguous  tenant=-  account=-

UNIX - A HEADER AND THE METADATA AGREE
  Scan Unix  Identity-Tenant=acme
  ...  metadata={"rcpt": ["rcpt@example.com"], "identity": {"tenant": "acme"}}
  Expect Identity  status=resolved  tenant=acme

UNIX - THE METADATA KEY TWICE
  Scan Unix  metadata={"identity": {"tenant": "acme"}, "identity": {"tenant": "umbrella"}}
  Expect Identity  status=ambiguous  tenant=-

UNIX - TWO LANES
  Scan Unix  Rcpt=rcpt@example.com  Identity-Lane=inbound  query=Identity-Lane=outbound
  Expect Identity  status=ambiguous  tenant=-

UNIX - A TENANT ID THAT IS NOT VALID
  Scan Unix  Rcpt=rcpt@example.com  Identity-Tenant=Not_A_Tenant!
  Expect Identity  status=ambiguous  tenant=-  account=-

UNIX - METADATA IDENTITY THAT IS NOT AN OBJECT
  Scan Unix  metadata={"rcpt": ["rcpt@example.com"], "identity": "acme"}
  Expect Identity  status=ambiguous  tenant=-

UNIX - A CONNECTOR FOR UNIX SOCKETS WITH NO TRUST
  [Documentation]  A unix socket is not trusted as such: a connector that
  ...  takes the request decides
  Scan Unix  Rcpt=rcpt@example.com  MTA-Tag=jail  User=evil@example.net
  ...  Identity-Tenant=evil  Settings-ID=client_profile  Maxscore=42  Settings=${EVIL_JSON}
  Expect Nothing Of The Attacker
  Expect Identity  status=implicit  lane=inbound  tenant=-  connector=jail

UNIX - A CONNECTOR FOR UNIX SOCKETS WITH THE IDENTITY BIT
  Scan Unix  Rcpt=rcpt@example.com  MTA-Tag=api  Identity-Tenant=acme
  Expect Identity  status=resolved  tenant=acme  connector=api

UNIX - HOP HEADER NAMES THE CONNECTOR OF THE CLIENT
  [Documentation]  The peer is trusted for identity, so it may be a proxy. Its
  ...  headers have passed its gate; the metadata is the word of its client
  ...  and is judged by the connector that the proxy names.
  Scan Unix  Identity-Connector=mx  User=alice@example.org
  ...  metadata={"rcpt": ["rcpt@example.com"], "user": "evil@example.net", "ip": "192.0.2.77", "identity": {"tenant": "evil"}, "settings_id": "client_profile"}
  Expect Identity  status=implicit  lane=inbound  tenant=-  connector=mx
  Expect Task  user=-  ip=192.0.2.77  sid=-
  Expect Meta  user=-  ip=+  identity=-  settings_id=-
  Expect Headers  Identity-Connector=-  User=alice@example.org

UNIX - HOP HEADER WITH AN UNKNOWN NAME FAILS CLOSED
  Scan Unix  Identity-Connector=nosuch
  ...  metadata={"rcpt": ["rcpt@example.com"], "user": "evil@example.net", "ip": "192.0.2.77", "identity": {"tenant": "evil"}}
  Expect Identity  status=implicit  lane=inbound  tenant=-  connector=-
  Expect Task  user=-  ip=${RECEIVED_IP}
  Expect Meta  user=-  ip=-  identity=-

UNIX - HOP HEADER WITH AN UNKNOWN NAME: THE HEADERS FAIL CLOSED TOO
  [Documentation]  The proxy has gated them by a configuration that is not
  ...  the one of this rspamd: nobody knows what its gate lets through
  Scan Unix  Rcpt=rcpt@example.com  Identity-Connector=nosuch
  ...  User=evil@example.net  Identity-Tenant=evil  Identity-Lane=outbound
  ...  Settings-ID=client_profile  Settings=${EVIL_JSON}  Maxscore=42
  ...  TLS-Cert-Subject=CN\=evil  IP=192.0.2.77  Deliver-To=victim@example.org
  ...  query=User=evil2@example.net&Settings-ID=client_profile
  Expect Nothing Of The Attacker
  Expect Task  ip=${RECEIVED_IP}  principal=rcpt@example.com
  Expect Headers  IP=-  Deliver-To=-
  Expect Identity  status=implicit  lane=inbound  tenant=-  account=rcpt@example.com  connector=-

UNIX - HOP HEADER FOR A CLIENT OF NO CONNECTOR
  Scan Unix  Identity-Connector=(none)
  ...  metadata={"rcpt": ["rcpt@example.com"], "user": "evil@example.net", "identity": {"tenant": "evil"}}
  Expect Identity  status=implicit  tenant=-  connector=-
  Expect Task  user=-

UNIX - HOP HEADER OF A PROXY THAT HAS NO CONNECTORS
  [Documentation]  Such a proxy gates the assertions and nothing else, and
  ...  says so. What it leaves open is judged here, where its client has no
  ...  connector: only the assertion that it let through (or added) counts.
  Scan Unix  Rcpt=rcpt@example.com  Identity-Connector=(legacy)
  ...  Identity-Tenant=acme  User=evil@example.net  IP=192.0.2.77
  ...  Settings-ID=client_profile  Deliver-To=victim@example.org
  Expect Identity  status=resolved  source=asserted  tenant=acme
  ...  account=rcpt@example.com  lane=inbound  connector=-
  Expect Task  user=-  ip=${RECEIVED_IP}  principal=rcpt@example.com  sid=-
  Expect Headers  Identity-Tenant=acme  User=-  Settings-ID=-  IP=-  Deliver-To=-

UNIX - A HOP PASSES ON NO MORE THAN IT IS TRUSTED FOR
  [Documentation]  `relay` has the identity bit, so it may be a proxy, and the
  ...  IP bit. The most trusted connector that it can name gives its request
  ...  these two and nothing else: the identity bit is not every bit.
  Scan Unix  Rcpt=rcpt@example.com  MTA-Tag=relay  Identity-Connector=api
  ...  Identity-Tenant=acme  IP=192.0.2.77  User=evil@example.net
  ...  Settings-ID=client_profile  Maxscore=42  Deliver-To=victim@example.org
  ...  query=Settings-ID=client_profile
  Expect Identity  status=resolved  source=asserted  tenant=acme  lane=inbound
  ...  account=rcpt@example.com  connector=api
  Expect Task  user=-  ip=192.0.2.77  principal=rcpt@example.com  sid=-
  Expect Required Score  100500
  Expect Headers  Identity-Tenant=acme  IP=192.0.2.77  User=-  Settings-ID=-
  ...  Maxscore=-  Deliver-To=-
  Wait Until Keyword Succeeds  30x  1s
  ...  Rspamd Log Should Contain  the proxy in front is not trusted for settings

UNIX - A HOP PASSES ON NO MORE THAN IT IS TRUSTED FOR IN THE METADATA
  Scan Unix  Identity-Connector=api
  ...  metadata={"rcpt": ["rcpt@example.com"], "mta": {"tag": "relay"}, "user": "evil@example.net", "ip": "192.0.2.77", "settings_id": "client_profile", "settings": ${EVIL_JSON}, "deliver_to": "victim@example.org", "identity": {"tenant": "acme"}}
  Expect Identity  status=resolved  tenant=acme  connector=api
  Expect Task  user=-  ip=192.0.2.77  principal=rcpt@example.com  sid=-
  Expect Required Score  100500
  Expect Meta  identity=+  ip=+  user=-  settings_id=-  settings=-  deliver_to=-

UNIX - A HOP THAT NAMES NO CONNECTOR VOUCHES FOR ITS OWN BITS ONLY
  Scan Unix  Rcpt=rcpt@example.com  MTA-Tag=relay  Identity-Connector=(none)
  ...  Identity-Tenant=acme  IP=192.0.2.77  User=evil@example.net
  ...  Settings-ID=client_profile
  Expect Identity  status=resolved  tenant=acme  connector=-
  Expect Task  user=-  ip=192.0.2.77  sid=-
  Expect Headers  User=-  Settings-ID=-

UNIX - TWO DIFFERENT HOP HEADERS
  [Documentation]  Nothing of such a request is believed, its headers included
  Scan Unix  Rcpt=rcpt@example.com  Identity-Connector=mx  User=alice@example.org
  ...  Identity-Tenant=acme  IP=192.0.2.77  query=Identity-Connector=api
  Expect Identity  status=implicit  tenant=-  connector=-
  Expect Task  user=-  ip=${RECEIVED_IP}

UNIX - THE TAG OF THE CLIENT CANNOT TURN A HOP INTO A PLAIN SOURCE
  [Documentation]  On a proxied request the tag is the word of the proxy's
  ...  client. `jail` has no identity bit, but the peer is listed by a
  ...  connector that has it, so the hop header still counts.
  Scan Unix  Identity-Connector=msa  MTA-Tag=jail
  ...  metadata={"rcpt": ["rcpt@example.com"], "mta": {"tag": "jail"}, "user": "alice@example.org", "identity": {"tenant": "evil"}}
  Expect Identity  status=implicit  lane=outbound  tenant=-  connector=msa
  Expect Task  user=alice@example.org

# ---------------------------------------------------------------------------
# The controller
# ---------------------------------------------------------------------------
CONTROLLER - NO PASSWORD, NO SCAN
  [Documentation]  There is no third way in: a request with no password is
  ...  refused before anything of it is looked at
  Scan File Expect Error  ${MESSAGE}  401  port=${RSPAMD_PORT_CONTROLLER}
  ...  Identity-Tenant=evil  User=evil@example.net

CONTROLLER - READ PASSWORD GIVES NO TRUST
  Scan Controller  ${READ_PASSWORD}  Rcpt=rcpt@example.com  User=evil@example.net
  ...  Identity-Tenant=evil  Settings-ID=client_profile  query=Identity-Lane=outbound
  Expect Nothing Of The Attacker
  Expect Identity  status=implicit  lane=inbound  tenant=-  connector=mx

CONTROLLER - ENABLE PASSWORD MAY ASSERT
  [Documentation]  And may name the login and Deliver-To; it is not a way to
  ...  choose settings
  Scan Controller  ${ENABLE_PASSWORD}  Rcpt=rcpt@example.com  MTA-Tag=blind
  ...  User=alice@example.org  Identity-Tenant=acme  Settings-ID=client_profile  Maxscore=42
  Expect Identity  status=resolved  source=asserted  tenant=acme
  ...  account=alice@example.org  lane=outbound  connector=blind
  Expect Task  user=alice@example.org  sid=-
  Expect Required Score  100500
  Expect Headers  Identity-Tenant=acme  Settings-ID=-  Maxscore=-

CONTROLLER - ENABLE PASSWORD DOES NOT MAKE A PROXY
  [Documentation]  The password gives three bits to a client. It does not
  ...  make the client a hop, whose headers would all be believed: a hop
  ...  header changes nothing, whatever it names
  FOR  ${name}  IN  (none)  (unix)  api  nosuch
    Scan Controller  ${ENABLE_PASSWORD}  Rcpt=rcpt@example.com  MTA-Tag=blind
    ...  Identity-Connector=${name}  User=alice@example.org  Identity-Tenant=acme
    ...  Settings-ID=client_profile  Settings=${EVIL_JSON}  Maxscore=42  IP=192.0.2.77
    ...  query=Identity-Connector=${name}
    Expect Identity  status=resolved  source=asserted  tenant=acme
    ...  account=alice@example.org  lane=outbound  connector=blind
    Expect Task  user=alice@example.org  ip=${RECEIVED_IP}  sid=-
    Expect Required Score  100500
    Expect Headers  Identity-Tenant=acme  Identity-Connector=-  Settings-ID=-
    ...  Settings=-  Maxscore=-  IP=-
  END

CONTROLLER - ENABLE PASSWORD WITH A HOP HEADER AND METADATA
  Scan Controller  ${ENABLE_PASSWORD}  Identity-Connector=api
  ...  metadata={"rcpt": ["rcpt@example.com"], "user": "alice@example.org", "settings_id": "meta_profile", "ip": "192.0.2.77", "identity": {"tenant": "acme"}}
  Expect Identity  status=resolved  tenant=acme  connector=mx
  Expect Task  user=alice@example.org  sid=-
  Expect Meta  user=+  identity=+  settings_id=-

CONTROLLER - ENABLE PASSWORD WITH CONFLICTING TENANTS
  Scan Controller  ${ENABLE_PASSWORD}  Rcpt=rcpt@example.com
  ...  Identity-Tenant=acme  query=Identity-Tenant=umbrella
  Expect Identity  status=ambiguous  tenant=-

# ---------------------------------------------------------------------------
# Through the proxy to the normal worker, which takes the proxy for a
# trusted hop (they talk over a unix socket)
# ---------------------------------------------------------------------------
PROXY - HEADERS THAT THE CLIENT IS NOT TRUSTED FOR
  Scan Proxy  fwd  Rcpt=rcpt@example.com  User=evil@example.net
  ...  Settings-ID=client_profile  Settings=${EVIL_JSON}  Maxscore=42
  ...  Identity-Tenant=evil  Identity-Lane=outbound  TLS-Cert-Subject=CN\=evil
  ...  IP=192.0.2.77  Deliver-To=box@example.org
  Expect Nothing Of The Attacker
  Expect Task  ip=192.0.2.77  principal=box@example.org
  Expect Identity  status=implicit  lane=inbound  tenant=-  account=box@example.org  connector=mx

PROXY - QUERY ARGUMENTS THAT THE CLIENT IS NOT TRUSTED FOR
  Scan Proxy  fwd  Rcpt=rcpt@example.com  query=${EVIL_QUERY}
  Expect Nothing Of The Attacker
  Expect Identity  status=implicit  lane=inbound  tenant=-  connector=mx

PROXY - ENCODED QUERY ARGUMENTS AND MIXED CASE HEADERS
  Scan Proxy  fwd  Rcpt=rcpt@example.com  uSeR=evil@example.net  IDENTITY-TENANT=evil
  ...  query=%55ser=evil@example.net&settings%2Did=client_profile&IDENTITY%2dTENANT=evil&mAxScOrE=42&identity%2Dconnector=api
  Expect Nothing Of The Attacker
  Expect Identity  status=implicit  tenant=-  connector=mx

PROXY - REPEATED HEADERS
  @{lines} =  Create List  User: evil@example.net  USER: evil2@example.net
  ...  Identity-Tenant: evil  Identity-Tenant: evil  Identity-Connector: api
  ...  Identity-Connector: msa
  Scan Proxy  fwd  Rcpt=rcpt@example.com  repeat=${lines}
  Expect Nothing Of The Attacker
  Expect Identity  status=implicit  tenant=-  connector=mx

PROXY - THE CONNECTOR OF THE CLIENT TRAVELS WITH THE REQUEST
  [Documentation]  The proxy matches its client to `msa` and says so; the
  ...  worker judges the request as one of `msa`
  Scan Proxy  fwd  Rcpt=rcpt@example.com  MTA-Tag=msa  User=alice@example.org
  ...  IP=192.0.2.77  Deliver-To=victim@example.org  Settings-ID=client_profile
  Expect Task  user=alice@example.org  ip=192.0.2.77  principal=rcpt@example.com  sid=-
  Expect Headers  Identity-Connector=-  Deliver-To=-  Settings-ID=-
  Expect Identity  lane=outbound  account=alice@example.org  connector=msa

PROXY - A FORGED HOP HEADER IS REPLACED
  Scan Proxy  fwd  Rcpt=rcpt@example.com  Identity-Connector=api
  ...  query=Identity-Connector=api
  ...  metadata={"rcpt": ["rcpt@example.com"], "user": "evil@example.net", "identity": {"tenant": "evil"}}
  Expect Task  user=-
  Expect Meta  user=-  identity=-
  Expect Identity  status=implicit  tenant=-  connector=mx

PROXY - METADATA IS JUDGED BY THE CONNECTOR THAT THE PROXY NAMES
  [Documentation]  The proxy does not rewrite the body, so the worker gates it
  Scan Proxy  fwd  metadata={"rcpt": ["rcpt@example.com"], "user": "evil@example.net", "settings_id": "client_profile", "settings": ${EVIL_JSON}, "identity": {"tenant": "evil"}, "ip": "192.0.2.77", "headers": {"User": "evil@example.net", "Identity-Tenant": "evil"}}
  Expect Task  user=-  sid=-  ip=192.0.2.77
  Expect Required Score  100500
  Expect Meta  user=-  settings_id=-  settings=-  identity=-  ip=+
  Expect No Meta  headers.User  headers.Identity-Tenant
  Expect Identity  status=implicit  tenant=-  connector=mx

PROXY - METADATA OF A CLIENT THAT IS TRUSTED FOR IT
  [Documentation]  At a proxy the connector is chosen by the HTTP level tag
  Scan Proxy  fwd  MTA-Tag=msa
  ...  metadata={"rcpt": ["rcpt@example.com"], "user": "alice@example.org", "deliver_to": "victim@example.org"}
  Expect Task  user=alice@example.org  principal=rcpt@example.com
  Expect Identity  lane=outbound  connector=msa

PROXY - A TAG IN THE METADATA DOES NOT CHOOSE AT A PROXY
  [Documentation]  The proxy cannot see it, and the worker takes the
  ...  connector that the proxy has named
  Scan Proxy  fwd
  ...  metadata={"rcpt": ["rcpt@example.com"], "mta": {"tag": "msa"}, "user": "evil@example.net"}
  Expect Task  user=-
  Expect Identity  lane=inbound  connector=mx

PROXY - SETTINGS OF A CLIENT THAT MAY CHOOSE THEM
  Scan Proxy  fwd  Rcpt=rcpt@example.com  MTA-Tag=tuner  Settings-ID=client_profile
  Expect Task  sid=client_profile
  Expect Identity  connector=tuner

PROXY - THE MARK OF A SETTINGS-ID IS PASSED ON FOR A TRUSTED CLIENT ONLY
  [Documentation]  A hop that sets no settings id passes on the client's
  ...  Settings-ID-Override mark, as before, if the client may choose settings
  Scan Proxy  fwd  MTA-Tag=tuner  Settings-ID=client_profile  Settings-ID-Override=yes
  ...  metadata={"rcpt": ["rcpt@example.com"], "settings_id": "meta_profile"}
  Expect Task  sid=client_profile
  Scan Proxy  fwd  Settings-ID=client_profile  Settings-ID-Override=yes
  ...  metadata={"rcpt": ["rcpt@example.com"], "settings_id": "meta_profile"}
  Expect Task  sid=-
  Expect Headers  Settings-ID=-  Settings-ID-Override=-

PROXY - A UNIX SOCKET CLIENT MAY ASSERT THROUGH THE PROXY
  Scan Proxy Unix  fwd  Rcpt=rcpt@example.com  Identity-Tenant=acme
  ...  Identity-Account=bob@example.com  User=bob  Settings-ID=client_profile
  Expect Identity  status=resolved  source=asserted  tenant=acme  account=bob@example.com
  ...  lane=outbound  connector=unix
  Expect Task  user=bob  sid=client_profile
  Expect Headers  Identity-Tenant=acme  Identity-Connector=-

PROXY - METADATA OF A UNIX SOCKET CLIENT GOES THROUGH THE PROXY
  [Documentation]  Such a client has every bit at the proxy, and the proxy
  ...  says what it is. The worker judges the metadata, which the proxy cannot
  ...  gate, as it would for a client of its own unix socket.
  Scan Proxy Unix  fwd
  ...  metadata={"rcpt": ["rcpt@example.com"], "identity": {"tenant": "acme", "account": "Bob+x@Example.com"}, "user": "bob", "settings_id": "meta_profile", "ip": "192.0.2.77"}
  Expect Identity  status=resolved  source=asserted  tenant=acme  account=bob@example.com
  ...  lane=outbound  connector=unix
  Expect Task  user=bob  sid=meta_profile  ip=192.0.2.77
  Expect Meta  identity=+  user=+  settings_id=+  ip=+

PROXY - A CONNECTOR WITH THE IDENTITY BIT IS NAMED TO THE WORKER
  [Documentation]  Its client may assert in the metadata as well
  Scan Proxy Unix  fwd  MTA-Tag=api
  ...  metadata={"rcpt": ["rcpt@example.com"], "identity": {"tenant": "acme"}, "user": "bob"}
  Expect Identity  status=resolved  tenant=acme  connector=api
  Expect Task  user=bob

PROXY - CONFLICTING ASSERTIONS THROUGH THE PROXY
  Scan Proxy Unix  fwd  Rcpt=rcpt@example.com  Identity-Tenant=acme
  ...  query=Identity-Tenant=umbrella
  Expect Identity  status=ambiguous  tenant=-

PROXY - A UNIX CONNECTOR WITH NO TRUST AT THE PROXY
  Scan Proxy Unix  fwd  Rcpt=rcpt@example.com  MTA-Tag=jail  User=evil@example.net
  ...  Identity-Tenant=evil  Settings-ID=client_profile  query=Maxscore=42
  Expect Nothing Of The Attacker
  Expect Identity  status=implicit  tenant=-  connector=jail

# ---------------------------------------------------------------------------
# Through the proxy to a worker that does not take it for a hop (TCP)
# ---------------------------------------------------------------------------
PROXY TCP - THE PROXY GATES, THE WORKER IGNORES ITS HOP HEADER
  [Documentation]  The worker judges the request as one of the proxy's
  ...  address, which no connector trusts for identity
  Scan Proxy  tcp  Rcpt=rcpt@example.com  User=evil@example.net
  ...  Identity-Tenant=evil  Settings-ID=client_profile  query=${EVIL_QUERY}
  Expect Nothing Of The Attacker
  Expect Identity  status=implicit  tenant=-  connector=mx
  Wait Until Keyword Succeeds  30x  1s
  ...  Rspamd Log Should Contain  the peer is no connector with the `identity' trust bit

PROXY TCP - AN ASSERTION THAT THE PROXY LETS THROUGH IS DROPPED BY THE WORKER
  Scan Proxy Unix  tcp  Rcpt=rcpt@example.com  Identity-Tenant=acme
  Expect Identity  status=implicit  tenant=-  connector=mx
  Expect Headers  Identity-Tenant=-

# ---------------------------------------------------------------------------
# The proxy scans the request itself
# ---------------------------------------------------------------------------
SELF-SCAN - HEADERS THAT THE CLIENT IS NOT TRUSTED FOR
  Scan Proxy  self  Rcpt=rcpt@example.com  User=evil@example.net
  ...  Settings-ID=client_profile  Settings=${EVIL_JSON}  Maxscore=42
  ...  Identity-Tenant=evil  Identity-Lane=outbound  TLS-Cert-Subject=CN\=evil
  ...  Identity-Connector=api  IP=192.0.2.77
  Expect Nothing Of The Attacker
  Expect Task  ip=192.0.2.77
  Expect Identity  status=implicit  lane=inbound  tenant=-  connector=mx

SELF-SCAN - QUERY ARGUMENTS THAT THE CLIENT IS NOT TRUSTED FOR
  Scan Proxy  self  Rcpt=rcpt@example.com  query=${EVIL_QUERY}
  Expect Nothing Of The Attacker
  Expect Identity  status=implicit  lane=inbound  tenant=-  connector=mx

SELF-SCAN - METADATA THAT THE CLIENT IS NOT TRUSTED FOR
  Scan Proxy  self  Identity-Connector=api
  ...  metadata={"rcpt": ["rcpt@example.com"], "user": "evil@example.net", "settings_id": "client_profile", "identity": {"tenant": "evil"}, "headers": {"Identity-Tenant": "evil"}}
  Expect Task  user=-  sid=-
  Expect Meta  user=-  settings_id=-  identity=-
  Expect Identity  status=implicit  tenant=-  connector=mx

SELF-SCAN - WHAT THE CLIENT IS TRUSTED FOR
  Scan Proxy  self  Rcpt=rcpt@example.com  MTA-Tag=msa  User=alice@example.org
  ...  Deliver-To=victim@example.org  query=IP=192.0.2.77
  Expect Task  user=alice@example.org  ip=192.0.2.77  principal=rcpt@example.com
  Expect Identity  lane=outbound  account=alice@example.org  connector=msa

SELF-SCAN - A UNIX SOCKET CLIENT MAY ASSERT
  Scan Proxy Unix  self  Rcpt=rcpt@example.com  Identity-Tenant=acme  Identity-Lane=outbound
  Expect Identity  status=resolved  source=asserted  tenant=acme  lane=outbound  connector=unix
  Scan Proxy Unix  self
  ...  metadata={"rcpt": ["rcpt@example.com"], "identity": {"tenant": "acme"}}
  Expect Identity  status=resolved  tenant=acme  connector=unix

SELF-SCAN - HOP HEADER OF A PROXY IN FRONT
  [Documentation]  A unix socket client may be a proxy: the request is judged
  ...  as one of the connector that it names
  Scan Proxy Unix  self  Identity-Connector=msa
  ...  metadata={"rcpt": ["rcpt@example.com"], "user": "alice@example.org", "identity": {"tenant": "evil"}}
  Expect Identity  status=implicit  lane=outbound  tenant=-  connector=msa
  Expect Task  user=alice@example.org

# ---------------------------------------------------------------------------
# What the operator of the proxy configures is trusted
# ---------------------------------------------------------------------------
EXTRA HEADERS - FORWARDED
  [Documentation]  The client's own assertion is dropped first, then the
  ...  upstream configuration adds its tenant, lane and settings id
  Scan Proxy  ops  Rcpt=rcpt@example.com  Identity-Tenant=evil  Identity-Lane=inbound
  ...  Settings-ID=client_profile  query=Identity-Tenant=evil&Settings-ID=client_profile
  Expect Identity  status=resolved  source=asserted  tenant=ops-tenant  lane=outbound  connector=mx
  Expect Task  sid=ops_profile
  Expect Headers  X-Upstream-Tag=ops  Identity-Tenant=ops-tenant

EXTRA HEADERS - FORWARDED CHECKV3
  [Documentation]  The metadata of the client stays gated by its connector
  Scan Proxy  ops
  ...  metadata={"rcpt": ["rcpt@example.com"], "settings_id": "meta_profile", "identity": {"tenant": "evil"}}
  Expect Identity  status=resolved  tenant=ops-tenant  lane=outbound  connector=mx
  Expect Task  sid=ops_profile
  Expect Meta  settings_id=-  identity=-

EXTRA HEADERS - SELF-SCAN
  [Documentation]  The same on the self-scan path. A hop header in the
  ...  configuration is not taken: the connector is the one of the socket.
  Scan Proxy  selfops  Rcpt=rcpt@example.com  Identity-Tenant=evil
  ...  Settings-ID=client_profile  query=Identity-Tenant=evil&Settings-ID=client_profile
  Expect Identity  status=resolved  source=asserted  tenant=ops-tenant  lane=outbound  connector=mx
  Expect Task  sid=ops_profile
  Expect Headers  X-Upstream-Tag=selfops  Identity-Tenant=ops-tenant  Identity-Connector=-

EXTRA HEADERS - A TRUSTED CLIENT THAT DISAGREES WITH THE OPERATOR
  [Documentation]  The upstream's header replaces the client's, in a header
  ...  and in the query, so there is nothing to disagree with
  Scan Proxy Unix  ops  Rcpt=rcpt@example.com  Identity-Tenant=acme
  ...  query=Identity-Tenant=acme
  Expect Identity  status=resolved  tenant=ops-tenant

# ---------------------------------------------------------------------------
# A chain of two proxies
# ---------------------------------------------------------------------------
CHAIN - THE FIRST PROXY GATES, THE SECOND PASSES ON
  Scan Proxy  chain  Rcpt=rcpt@example.com  User=evil@example.net
  ...  Identity-Tenant=evil  Settings-ID=client_profile  Identity-Connector=api
  ...  IP=192.0.2.77  query=${EVIL_QUERY}
  Expect Nothing Of The Attacker
  Expect Task  ip=192.0.2.77
  Expect Identity  status=implicit  lane=inbound  tenant=-  connector=mx

CHAIN - THE CONNECTOR OF THE FIRST CLIENT REACHES THE WORKER
  Scan Proxy  chain  Rcpt=rcpt@example.com  MTA-Tag=msa  User=alice@example.org
  Expect Task  user=alice@example.org
  Expect Identity  lane=outbound  account=alice@example.org  connector=msa

CHAIN - METADATA IS STILL THE WORD OF THE FIRST CLIENT
  Scan Proxy  chain
  ...  metadata={"rcpt": ["rcpt@example.com"], "user": "evil@example.net", "identity": {"tenant": "evil"}, "ip": "192.0.2.77"}
  Expect Task  user=-  ip=192.0.2.77
  Expect Meta  user=-  identity=-  ip=+
  Expect Identity  status=implicit  tenant=-  connector=mx

CHAIN - AN ASSERTION OF A TRUSTED CLIENT GOES ALL THE WAY
  Scan Proxy Unix  chain  Rcpt=rcpt@example.com  Identity-Tenant=acme
  Expect Identity  status=resolved  source=asserted  tenant=acme
  Scan Proxy Unix  chain
  ...  metadata={"rcpt": ["rcpt@example.com"], "identity": {"tenant": "acme"}, "user": "bob"}
  Expect Identity  status=resolved  source=asserted  tenant=acme  connector=unix
  Expect Task  user=bob

CHAIN - A PROXY DOES NOT NAME A CONNECTOR BEYOND THE HOP IN FRONT
  [Documentation]  `relay` names `api` to the proxy. The proxy cuts the
  ...  headers to what `relay` is trusted for, but it cannot cut the metadata:
  ...  passing the name on would give it every bit at the worker.
  Scan Proxy Unix  fwd  MTA-Tag=relay  Identity-Connector=api
  ...  Identity-Tenant=acme  User=evil@example.net  Settings-ID=client_profile
  ...  metadata={"rcpt": ["rcpt@example.com"], "user": "evil@example.net", "settings_id": "meta_profile", "identity": {"lane": "outbound"}}
  Expect Identity  status=resolved  tenant=acme  lane=inbound  connector=-
  Expect Task  user=-  sid=-
  Expect Meta  user=-  settings_id=-  identity=-
  Expect Headers  User=-  Settings-ID=-

CHAIN - THE SECOND PROXY DOES NOT TRUST THE FIRST
  [Documentation]  Over TCP the first proxy is one more loopback client of the
  ...  second: what it lets through is gated again
  Scan Proxy Unix  chaintcp  Rcpt=rcpt@example.com  Identity-Tenant=acme
  ...  User=alice@example.org
  Expect Identity  status=implicit  lane=inbound  tenant=-  connector=mx
  Expect Task  user=-
  Expect Headers  Identity-Tenant=-  User=-

# ---------------------------------------------------------------------------
# The mirror gets a gated copy
# ---------------------------------------------------------------------------
MIRROR - THE COPY IS GATED AS THE REQUEST IS
  Scan Proxy  fwd  Rcpt=rcpt@example.com  User=evil@example.net
  ...  Identity-Tenant=evil  Settings-ID=client_profile  query=${EVIL_QUERY}
  Expect Nothing Of The Attacker
  Wait Until Keyword Succeeds  30x  1s  Mirror Scan Is Gated  ${TEST NAME}

# ---------------------------------------------------------------------------
# Milter sessions
# ---------------------------------------------------------------------------
MILTER SELF-SCAN - A LOGIN FROM AN MTA THAT IS NOT TRUSTED FOR IT
  [Documentation]  The MTA is matched to `mx`: its {auth_authen} is no
  ...  credential, the client address that it reports is believed
  Milter Trust  ${RSPAMD_PORT_FUZZY}  192.0.2.99  ${EMPTY}  evil@example.net
  ...  user\=-;ip\=192.0.2.99;principal\=milter.rcpt+tag@example.org;sid\=-
  ...  status\=implicit;lane\=inbound;source\=implicit;tenant\=-;account\=milter.rcpt@example.org;connector\=mx;sealed\=true

MILTER SELF-SCAN - A LOGIN FROM AN MTA THAT IS TRUSTED FOR IT
  Milter Trust  ${RSPAMD_PORT_FUZZY}  192.0.2.99  submission.example.com  alice@example.org
  ...  user\=alice@example.org;ip\=192.0.2.99;principal\=milter.rcpt+tag@example.org;sid\=-
  ...  status\=implicit;lane\=outbound;source\=implicit;tenant\=-;account\=alice@example.org;connector\=submission;sealed\=true

MILTER FORWARDED - A LOGIN FROM AN MTA THAT IS NOT TRUSTED FOR IT
  Milter Trust  ${RSPAMD_PORT_FUZZY_SLAVE}  192.0.2.99  ${EMPTY}  evil@example.net
  ...  user\=-;ip\=192.0.2.99;principal\=milter.rcpt+tag@example.org;sid\=-
  ...  status\=implicit;lane\=inbound;source\=implicit;tenant\=-;account\=milter.rcpt@example.org;connector\=mx;sealed\=true

MILTER FORWARDED - A LOGIN FROM AN MTA THAT IS TRUSTED FOR IT
  Milter Trust  ${RSPAMD_PORT_FUZZY_SLAVE}  192.0.2.99  submission.example.com  alice@example.org
  ...  user\=alice@example.org;ip\=192.0.2.99;principal\=milter.rcpt+tag@example.org;sid\=-
  ...  status\=implicit;lane\=outbound;source\=implicit;tenant\=-;account\=alice@example.org;connector\=submission;sealed\=true

MILTER FORWARDED - AN MTA THAT IS TRUSTED FOR NOTHING
  [Documentation]  Neither its login nor the client address that it reports
  ...  is passed on
  Milter Trust  ${RSPAMD_PORT_CONTROLLER_SLAVE}  192.0.2.99  submission.example.com  evil@example.net
  ...  user\=-;ip\=-;principal\=milter.rcpt+tag@example.org;sid\=-
  ...  status\=implicit;lane\=inbound;source\=implicit;tenant\=-;account\=milter.rcpt@example.org;connector\=blind;sealed\=true

# ---------------------------------------------------------------------------
# The log
# ---------------------------------------------------------------------------
DROPPED INPUTS ARE LOGGED, BUT NOT EACH OF THEM
  [Documentation]  One line in a while per trust bit and process; every drop
  ...  leaves a debug line
  Scan Direct  Rcpt=rcpt@example.com  User=evil@example.net  Identity-Tenant=evil
  ...  Settings-ID=client_profile
  Scan Direct  Rcpt=rcpt@example.com  User=evil@example.net  Identity-Tenant=evil
  ...  Settings-ID=client_profile
  Wait Until Keyword Succeeds  30x  1s
  ...  Rspamd Log Should Contain  (connector mx): the source is not trusted for `user'
  Rspamd Log Should Contain  (connector mx): the source is not trusted for `identity'
  Rspamd Log Should Contain  (connector mx): the source is not trusted for `settings'
  ${log} =  Get File  ${RSPAMD_TMPDIR}/rspamd.log  encoding_errors=ignore
  ${lines} =  Get Count  ${log}  the source is not trusted for `user';
  ${drops} =  Get Count  ${log}  the source is not trusted for user
  Should Be True  ${drops} > 20
  Should Be True  ${lines} < ${drops} / 2

*** Keywords ***
Trust Setup
  Rspamd Setup
  # Rspamd Startup Check only pings the TCP port of the normal worker
  Set Suite Variable  ${SCAN_SOCKET}  ${RSPAMD_TMPDIR}/scan.sock
  Set Suite Variable  ${PROXY_SOCKET}  ${RSPAMD_TMPDIR}/proxy.sock
  @{ports} =  Create List  ${RSPAMD_PORT_PROXY}  ${RSPAMD_PORT_NORMAL_SLAVE}
  ...  ${RSPAMD_PORT_FUZZY}  ${RSPAMD_PORT_FUZZY_SLAVE}  ${RSPAMD_PORT_CONTROLLER_SLAVE}
  ...  ${RSPAMD_PORT_CONTROLLER}
  Set Suite Variable  @{EXTRA_PORTS}  @{ports}
  FOR  ${sock}  IN  scan.sock  proxy.sock  proxy2.sock
    Wait Until Keyword Succeeds  30x  0.2s  Unix Socket Connect  ${RSPAMD_TMPDIR}/${sock}
  END
  FOR  ${port}  IN  @{EXTRA_PORTS}
    Wait Until Keyword Succeeds  30x  0.2s  TCP Connect  ${RSPAMD_LOCAL_ADDR}  ${port}
  END

Trust Teardown
  Rspamd Teardown
  # Ports that Wait For Rspamd Ports Released does not know about, and that
  # the next suite on this pabot worker may bind
  FOR  ${port}  IN  @{EXTRA_PORTS}
    Run Keyword And Warn On Failure  Wait Until Keyword Succeeds  30x  1s
    ...  Port Is Free  ${RSPAMD_LOCAL_ADDR}  ${port}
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
  [Documentation]  Every `field=value` must be an option of IDENTITY_DUMP
  [Arguments]  @{fields}
  FOR  ${field}  IN  @{fields}
    Expect Symbol With Option  IDENTITY_DUMP  ${field}
  END

Expect Task
  [Documentation]  What the task has ended up with: user, ip, principal, sid
  [Arguments]  @{fields}
  FOR  ${field}  IN  @{fields}
    Expect Symbol With Option  TRUST_TASK  ${field}
  END

Expect Headers
  [Documentation]  What task:get_request_header() gives (`Name=-` for nothing)
  ...  and what the request_header selector gives (`sel:Name=`)
  [Arguments]  @{fields}
  FOR  ${field}  IN  @{fields}
    Expect Symbol With Option  TRUST_HEADERS  ${field}
  END

Expect Meta
  [Documentation]  What task:get_metadata() has: `key=+`, `key=-`, `headers.Name`
  [Arguments]  @{fields}
  FOR  ${field}  IN  @{fields}
    Expect Symbol With Option  TRUST_META  ${field}
  END

Expect No Meta
  [Arguments]  @{fields}
  FOR  ${field}  IN  @{fields}
    Do Not Expect Symbol With Option  TRUST_META  ${field}
  END

Expect Nothing Of The Attacker
  [Documentation]  No login, no settings, no assertion; and no rule can read
  ...  what was dropped
  Expect Task  user=-  sid=-
  Expect Required Score  100500
  Expect Headers  User=-  Settings-ID=-  Settings=-  Maxscore=-  TLS-Cert-Subject=-
  ...  Identity-Tenant=-  Identity-Account=-  Identity-Lane=-  Identity-Connector=-
  ...  sel:Identity-Tenant=-  sel:User=-
  Expect Symbol With Option  IDENTITY_DUMP  tenant=-

Rspamd Log Should Contain
  [Arguments]  ${text}
  ${log} =  Get File  ${RSPAMD_TMPDIR}/rspamd.log  encoding_errors=ignore
  Should Contain  ${log}  ${text}  msg=no '${text}' in rspamd.log  values=false

Mirror Scan Is Gated
  [Documentation]  The scan of the mirror copy is the one with the mirror's
  ...  extra header; it must have nothing of the attacker either
  [Arguments]  ${qid}
  ${log} =  Get File  ${RSPAMD_TMPDIR}/rspamd.log  encoding_errors=ignore
  Should Match Regexp  ${log}
  ...  qid: <${qid}>[^\\n]*TRUST_HEADERS\\(0\\.00\\)\\{X-Upstream-Tag=mirror;User=-;Settings-ID=-;Identity-Tenant=-;Identity-Connector=-;Identity-Lane=-;Settings=-;Maxscore=-;[^\\n]*TRUST_TASK\\(0\\.00\\)\\{user=-;ip=[^;]*;principal=rcpt@example.com;sid=-;

Milter Trust
  [Documentation]  One milter transaction; the scan reports what it was
  ...  trusted for in the X-Trust header and its identity in X-Identity
  [Arguments]  ${port}  ${client_ip}  ${daemon_name}  ${auth}  ${trust}  ${identity}
  Skip If  not ${HAVE_MILTERTEST}  msg=miltertest not installed
  ${result} =  Run Process  miltertest
  ...  -Dport\=${port}  -Dhost\=${RSPAMD_LOCAL_ADDR}
  ...  -Dclient_ip\=${client_ip}  -Ddaemon_name\=${daemon_name}  -Dauth\=${auth}
  ...  -Dexpect_trust\=${trust}  -Dexpect_identity\=${identity}
  ...  -s  ${RSPAMD_TESTDIR}/lua/miltertest/identity_trust.lua
  ...  cwd=${RSPAMD_TESTDIR}/lua/miltertest
  Log  ${result.rc}
  Log  ${result.stdout}
  Log  ${result.stderr}
  Should Be Equal As Integers  ${result.rc}  0  msg=${result.stdout} ${result.stderr}  values=false
