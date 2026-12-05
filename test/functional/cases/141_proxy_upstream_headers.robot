*** Settings ***
Documentation   An upstream of the proxy may change the request: `settings_id` and
...             `extra_headers` replace what the client sent. A self-scanning
...             upstream must change it exactly as a forwarding one does, and
...             /checkv3 must honour the Settings-ID and IP headers that the
...             proxy sets, next to its own metadata.
Suite Setup     Upstream Headers Setup
Suite Teardown  Upstream Headers Teardown
Library         ${RSPAMD_TESTDIR}/lib/rspamd.py
Resource        ${RSPAMD_TESTDIR}/lib/rspamd.robot
Variables       ${RSPAMD_TESTDIR}/lib/vars.py

*** Variables ***
${CONFIG}          ${RSPAMD_TESTDIR}/configs/proxy_upstream_headers.conf
${MESSAGE}         ${RSPAMD_TESTDIR}/messages/spam_message.eml
${RSPAMD_SCOPE}    Suite
${RSPAMD_URL_TLD}  ${RSPAMD_TESTDIR}/../lua/unit/test_tld.dat

*** Test Cases ***
DIRECT SCAN HAS NO UPSTREAM HEADERS
  Scan File  ${MESSAGE}  IP=192.0.2.10
  Do Not Expect Symbol  UPSTREAM_TAG
  Expect Symbol With Exact Options  EFFECTIVE_SETTINGS_ID  none

FORWARDED REQUEST GETS THE UPSTREAM HEADERS
  Set Test Variable  ${RSPAMD_PORT_NORMAL}  ${RSPAMD_PORT_PROXY}
  Scan File  ${MESSAGE}  IP=192.0.2.10
  Expect Symbol With Exact Options  UPSTREAM_TAG  forward
  Expect Symbol With Exact Options  EFFECTIVE_SETTINGS_ID  proxy_profile

SELF-SCANNED REQUEST GETS THE UPSTREAM HEADERS
  Set Test Variable  ${RSPAMD_PORT_NORMAL}  ${RSPAMD_PORT_PROXY}
  Scan File  ${MESSAGE}  Host=selfscan  IP=192.0.2.10
  Expect Symbol With Exact Options  UPSTREAM_TAG  selfscan
  Expect Symbol With Exact Options  EFFECTIVE_SETTINGS_ID  proxy_profile

FORWARDED REQUEST CANNOT KEEP ITS OWN VALUES
  Set Test Variable  ${RSPAMD_PORT_NORMAL}  ${RSPAMD_PORT_PROXY}
  Scan File  ${MESSAGE}  IP=192.0.2.10
  ...  X-Upstream-Tag=client  Settings-ID=client_profile
  Expect Symbol With Exact Options  UPSTREAM_TAG  forward
  Expect Symbol With Exact Options  EFFECTIVE_SETTINGS_ID  proxy_profile

SELF-SCANNED REQUEST CANNOT KEEP ITS OWN VALUES
  Set Test Variable  ${RSPAMD_PORT_NORMAL}  ${RSPAMD_PORT_PROXY}
  Scan File  ${MESSAGE}  Host=selfscan  IP=192.0.2.10
  ...  X-Upstream-Tag=client  Settings-ID=client_profile
  Expect Symbol With Exact Options  UPSTREAM_TAG  selfscan
  Expect Symbol With Exact Options  EFFECTIVE_SETTINGS_ID  proxy_profile

FORWARDED REQUEST CANNOT KEEP ITS QUERY VALUES
  [Documentation]  The worker turns query arguments into headers after the
  ...  proxy's ones, and on v2 the last Settings-ID counts
  Set Test Variable  ${RSPAMD_PORT_NORMAL}  ${RSPAMD_PORT_PROXY}
  Scan File With Query  ${MESSAGE}
  ...  query=settings-id=client_profile&X-Upstream-Tag=client  IP=192.0.2.10
  Expect Symbol With Exact Options  UPSTREAM_TAG  forward
  Expect Symbol With Exact Options  EFFECTIVE_SETTINGS_ID  proxy_profile

SELF-SCANNED REQUEST CANNOT KEEP ITS QUERY VALUES
  Set Test Variable  ${RSPAMD_PORT_NORMAL}  ${RSPAMD_PORT_PROXY}
  Scan File With Query  ${MESSAGE}
  ...  query=settings-id=client_profile&X-Upstream-Tag=client
  ...  Host=selfscan  IP=192.0.2.10
  Expect Symbol With Exact Options  UPSTREAM_TAG  selfscan
  Expect Symbol With Exact Options  EFFECTIVE_SETTINGS_ID  proxy_profile

PROXY KEEPS THE OTHER QUERY ARGUMENTS
  [Documentation]  Only the names that the upstream sets leave the query
  Set Test Variable  ${RSPAMD_PORT_NORMAL}  ${RSPAMD_PORT_PROXY}
  Scan File With Query  ${MESSAGE}  query=Settings-ID=client_profile&IP=192.0.2.30
  Expect Symbol With Exact Options  EFFECTIVE_SETTINGS_ID  proxy_profile
  Expect Symbol With Exact Options  EFFECTIVE_FROM_IP  192.0.2.30

PROXY PASSES ON THE QUERY OF AN UPSTREAM THAT SETS NOTHING
  Set Test Variable  ${RSPAMD_PORT_NORMAL}  ${RSPAMD_PORT_PROXY}
  Scan File With Query  ${MESSAGE}  query=Settings-ID=client_profile
  ...  Host=plain  IP=192.0.2.10
  Expect Symbol With Exact Options  EFFECTIVE_SETTINGS_ID  client_profile

CHECKV3 APPLIES THE SETTINGS-ID HEADER
  Scan File V3  ${MESSAGE}  Settings-ID=client_profile
  Expect Symbol With Exact Options  EFFECTIVE_SETTINGS_ID  client_profile

CHECKV3 METADATA SETTINGS ID WINS OVER THE HEADER
  &{meta} =  Create Dictionary  settings_id=meta_profile
  Scan File V3  ${MESSAGE}  metadata=${meta}  Settings-ID=client_profile
  Expect Symbol With Exact Options  EFFECTIVE_SETTINGS_ID  meta_profile

CHECKV3 OVERRIDE HEADER WINS OVER THE METADATA
  &{meta} =  Create Dictionary  settings_id=meta_profile
  Scan File V3  ${MESSAGE}  metadata=${meta}  Settings-ID=client_profile
  ...  Settings-ID-Override=yes
  Expect Symbol With Exact Options  EFFECTIVE_SETTINGS_ID  client_profile

CHECKV3 APPLIES THE IP HEADER
  Scan File V3  ${MESSAGE}  IP=192.0.2.20
  Expect Symbol With Exact Options  EFFECTIVE_FROM_IP  192.0.2.20

CHECKV3 METADATA IP WINS OVER THE HEADER
  &{meta} =  Create Dictionary  ip=198.51.100.20
  Scan File V3  ${MESSAGE}  metadata=${meta}  IP=192.0.2.20
  Expect Symbol With Exact Options  EFFECTIVE_FROM_IP  198.51.100.20

FORWARDED CHECKV3 GETS THE UPSTREAM SETTINGS ID
  [Documentation]  On v2 the proxy replaces the client's Settings-ID; on v3 the
  ...  client's id is in the metadata, which the proxy cannot change
  Set Test Variable  ${RSPAMD_PORT_NORMAL}  ${RSPAMD_PORT_PROXY}
  &{meta} =  Create Dictionary  settings_id=meta_profile  ip=198.51.100.20
  Scan File V3  ${MESSAGE}  metadata=${meta}
  Expect Symbol With Exact Options  UPSTREAM_TAG  forward
  Expect Symbol With Exact Options  EFFECTIVE_SETTINGS_ID  proxy_profile
  Expect Symbol With Exact Options  EFFECTIVE_FROM_IP  198.51.100.20

SELF-SCANNED CHECKV3 GETS THE UPSTREAM SETTINGS ID
  Set Test Variable  ${RSPAMD_PORT_NORMAL}  ${RSPAMD_PORT_PROXY}
  &{meta} =  Create Dictionary  settings_id=meta_profile  ip=198.51.100.20
  Scan File V3  ${MESSAGE}  metadata=${meta}  Host=selfscan
  Expect Symbol With Exact Options  UPSTREAM_TAG  selfscan
  Expect Symbol With Exact Options  EFFECTIVE_SETTINGS_ID  proxy_profile
  Expect Symbol With Exact Options  EFFECTIVE_FROM_IP  198.51.100.20

FORWARDED CHECKV3 WITHOUT AN IP GETS THE PROXY ONE
  [Documentation]  With no IP of the client the proxy sends the address of the
  ...  connection, as for v2
  Set Test Variable  ${RSPAMD_PORT_NORMAL}  ${RSPAMD_PORT_PROXY}
  Scan File V3  ${MESSAGE}
  Expect Symbol With Exact Options  EFFECTIVE_FROM_IP  ${RSPAMD_LOCAL_ADDR}

CLIENT CANNOT UNMARK THE PROXY SETTINGS-ID
  [Documentation]  A Settings-ID that the proxy sets replaces the client's one
  ...  together with any mark that came with it
  Set Test Variable  ${RSPAMD_PORT_NORMAL}  ${RSPAMD_PORT_PROXY}
  &{meta} =  Create Dictionary  settings_id=meta_profile
  Scan File V3  ${MESSAGE}  metadata=${meta}
  ...  Settings-ID=client_profile  Settings-ID-Override=no
  Expect Symbol With Exact Options  EFFECTIVE_SETTINGS_ID  proxy_profile

PROXY PASSES ON THE MARK OF A SETTINGS-ID IT DOES NOT SET
  [Documentation]  The header and the metadata both come from the client,
  ...  which has chosen between them; a proxy that sets no settings id keeps
  ...  that choice
  Set Test Variable  ${RSPAMD_PORT_NORMAL}  ${RSPAMD_PORT_PROXY}
  &{meta} =  Create Dictionary  settings_id=meta_profile
  Scan File V3  ${MESSAGE}  metadata=${meta}  Host=plain
  ...  Settings-ID=client_profile  Settings-ID-Override=yes
  Expect Symbol With Exact Options  EFFECTIVE_SETTINGS_ID  client_profile

CHAINED CHECKV3 KEEPS THE FIRST PROXY SETTINGS ID
  [Documentation]  The second proxy sets no settings id, so the mark of the
  ...  first one reaches the worker and beats the metadata, as on v2
  Set Test Variable  ${RSPAMD_PORT_NORMAL}  ${RSPAMD_PORT_PROXY}
  &{meta} =  Create Dictionary  settings_id=meta_profile
  Scan File V3  ${MESSAGE}  metadata=${meta}  Host=chain
  Expect Symbol With Exact Options  EFFECTIVE_SETTINGS_ID  proxy_profile

CHAINED CHECKV2 KEEPS THE FIRST PROXY SETTINGS ID
  Set Test Variable  ${RSPAMD_PORT_NORMAL}  ${RSPAMD_PORT_PROXY}
  Scan File  ${MESSAGE}  Host=chain  IP=192.0.2.10  Settings-ID=client_profile
  Expect Symbol With Exact Options  EFFECTIVE_SETTINGS_ID  proxy_profile

MIRROR GETS ITS EXTRA HEADERS
  [Documentation]  The second proxy mirrors each request to the normal worker
  ...  with its own X-Upstream-Tag, which only the mirror scan reports
  Set Test Variable  ${RSPAMD_PORT_NORMAL}  ${RSPAMD_PORT_PROXY}
  Scan File  ${MESSAGE}  Host=chain  IP=192.0.2.10
  Do Not Expect Symbol  UPSTREAM_TAG
  Wait Until Keyword Succeeds  30x  1s  Mirror Scan Is Logged  ${TEST NAME}

*** Keywords ***
Mirror Scan Is Logged
  [Arguments]  ${qid}
  ${log} =  Get File  ${RSPAMD_TMPDIR}/rspamd.log  encoding_errors=ignore
  Should Match Regexp  ${log}  qid: <${qid}>.*UPSTREAM_TAG\\(0\\.00\\)\\{mirror;\\}

Upstream Headers Setup
  Rspamd Setup
  # The startup check only waits for the normal worker
  Wait Until Keyword Succeeds  30x  1s
  ...  TCP Connect  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_PROXY}
  Wait Until Keyword Succeeds  30x  1s
  ...  TCP Connect  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_NORMAL_SLAVE}

Upstream Headers Teardown
  Rspamd Teardown
  # The second proxy listens on a port that Wait For Rspamd Ports Released
  # does not know about, and the next suite on this pabot worker rebinds it
  Run Keyword And Warn On Failure  Wait Until Keyword Succeeds  30x  1s
  ...  Port Is Free  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_NORMAL_SLAVE}
