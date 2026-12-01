*** Settings ***
Documentation   An upstream of the proxy may change the request: `settings_id` and
...             `extra_headers` replace what the client sent. A self-scanning
...             upstream must change it exactly as a forwarding one does.
Suite Setup     Upstream Headers Setup
Suite Teardown  Rspamd Teardown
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

*** Keywords ***
Upstream Headers Setup
  Rspamd Setup
  # The startup check only waits for the normal worker
  Wait Until Keyword Succeeds  30x  1s
  ...  TCP Connect  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_PROXY}
