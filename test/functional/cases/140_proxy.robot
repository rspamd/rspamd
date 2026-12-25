*** Settings ***
Suite Setup     Proxy Setup
Suite Teardown  Proxy Teardown
Library         ${RSPAMD_TESTDIR}/lib/rspamd.py
Resource        ${RSPAMD_TESTDIR}/lib/rspamd.robot
Variables       ${RSPAMD_TESTDIR}/lib/vars.py

*** Variables ***
${MESSAGE}            ${RSPAMD_TESTDIR}/messages/spam_message.eml
${RSPAMD_LUA_SCRIPT}  ${RSPAMD_TESTDIR}/lua/simple.lua
${RSPAMD_SCOPE}       Suite
${RSPAMD_URL_TLD}     ${RSPAMD_TESTDIR}/../lua/unit/test_tld.dat

*** Test Cases ***
HTTP PROTOCOL
  Set Test Variable  ${RSPAMD_PORT_NORMAL}  ${RSPAMD_PORT_PROXY}
  Scan File  ${MESSAGE}
  Expect Symbol  SIMPLE_TEST

SPAMC
  ${result} =  Spamc  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_PROXY}  ${MESSAGE}
  Should Contain  ${result}  SPAMD/1.1 0 EX_OK

RSPAMC Legacy Protocol
  ${result} =  Rspamc  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_PROXY}  ${MESSAGE}
  Should Contain  ${result}  RSPAMD/1.3 0 EX_OK

CLIENT SHM HEADERS CANNOT OVERRIDE THE PROXY ONES
  [Documentation]  Shm/Shm-Offset/Shm-Length are reserved for the proxy's own
  ...  shared body on the upstream leg. This proxy does forward through shared
  ...  memory (loopback upstream, privileged inputs enabled), so the client's
  ...  triplet must be dropped and exactly the proxy's own one regenerated. Had
  ...  the client's values survived, the upstream would have read the segment
  ...  named below -- which does not exist -- and the scan would have failed.
  Set Test Variable  ${RSPAMD_PORT_NORMAL}  ${RSPAMD_PORT_PROXY}
  Scan File  ${MESSAGE}  From=shmsmuggle@example.net  Rcpt=shmsmuggle-rcpt@example.net
  ...  Shm=/rspamd-proxy-140-never-opened  Shm-Offset=0  Shm-Length=16
  Expect Symbol  SIMPLE_TEST

CHECKV3 VIA PROXY
  [Documentation]  Send /checkv3 multipart request through proxy, verify result
  Set Test Variable  ${RSPAMD_PORT_NORMAL}  ${RSPAMD_PORT_PROXY}
  Scan File V3  ${MESSAGE}
  Expect Symbol  SIMPLE_TEST

CHECKV3 VIA PROXY WITH COMPRESSION
  [Documentation]  Send /checkv3 via rspamc through proxy with zstd compression
  ${result} =  Run Rspamc  -p  -h  ${RSPAMD_LOCAL_ADDR}:${RSPAMD_PORT_PROXY}  --protocol-v3
  ...  ${MESSAGE}
  Check Rspamc  ${result}  SIMPLE_TEST

PROXY KEEPS THE METHOD OF THE CLIENT
  [Documentation]  The proxy forwards the method it got, so the backend refuses
  ...  PUT and QUERY on a check command, and the client gets its reply
  FOR  ${method}  IN  PUT  QUERY
    @{result} =  HTTP With Headers  ${method}  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_PROXY}  /checkv2  data=test
    Should Be Equal As Integers  ${result}[0]  405
    Should Be Equal  ${result}[2][Allow]  GET, POST
  END

COMPARE SCRIPT GETS THE QUEUE ID
  [Documentation]  Scan File sends the test name as the queue id. The script runs
  ...  when the proxy session ends, after the client has got its reply
  Set Test Variable  ${RSPAMD_PORT_NORMAL}  ${RSPAMD_PORT_PROXY}
  Scan File  ${MESSAGE}
  Wait Until Keyword Succeeds  10x  0.2s
  ...  Log Should Contain  ${PROXY_TMPDIR}  queue_id=<${TEST NAME}>
  ${log} =  Get File  ${PROXY_TMPDIR}/rspamd.log
  Should Match Regexp  ${log}  log_tag=<[0-9a-f]{16}> queue_id=<${TEST NAME}>

CHECKV3 QUEUE ID COMES FROM THE METADATA
  [Documentation]  The Queue-Id header is not a part of the v3 protocol, so the
  ...  proxy uses it neither for the compare script nor for the log tag,
  ...  which the backend gets in the metadata too
  Set Test Variable  ${RSPAMD_PORT_NORMAL}  ${RSPAMD_PORT_PROXY}
  &{metadata} =  Create Dictionary  queue_id=v3meta
  Scan File V3  ${MESSAGE}  Queue-Id=v3head
  Scan File V3  ${MESSAGE}  metadata=${metadata}  Queue-Id=v3head
  Wait Until Keyword Succeeds  10x  0.2s
  ...  Log Should Contain  ${PROXY_TMPDIR}  queue_id=<v3meta>
  Log Should Contain  ${SLAVE_TMPDIR}  (normal) <v3meta>;
  Log Should Not Contain  ${PROXY_TMPDIR}  queue_id=<v3head>
  Log Should Not Contain  ${SLAVE_TMPDIR}  (normal) <v3head>;

LOG TAG OF THE CLIENT IS KEPT
  [Documentation]  The proxy sets its own log tag only if the client has sent
  ...  none, otherwise it uses the one of the client in its own log too.
  ...  Scan File sends the test name as the queue id, a tag made of it would be
  ...  cut to 6 characters
  Set Test Variable  ${RSPAMD_PORT_NORMAL}  ${RSPAMD_PORT_PROXY}
  Scan File  ${MESSAGE}  Log-Tag=v2keep
  Client Log Tag Is Used  v2keep  ${TEST NAME}
  Log Should Not Contain  ${SLAVE_TMPDIR}  (normal) <LOG TA>;
  &{metadata} =  Create Dictionary  queue_id=v3drop  log_tag=v3keep
  Scan File V3  ${MESSAGE}  metadata=${metadata}
  Client Log Tag Is Used  v3keep  v3drop
  Log Should Not Contain  ${SLAVE_TMPDIR}  (normal) <v3drop>;

*** Keywords ***
Client Log Tag Is Used
  [Arguments]  ${tag}  ${queue_id}
  Log Should Contain  ${SLAVE_TMPDIR}  (normal) <${tag}>;
  Log Should Contain  ${PROXY_TMPDIR}  (rspamd_proxy) <${tag}>;
  Wait Until Keyword Succeeds  10x  0.2s
  ...  Log Should Contain  ${PROXY_TMPDIR}  log_tag=<${tag}> queue_id=<${queue_id}>

Log Should Contain
  [Arguments]  ${tmpdir}  ${line}
  ${log} =  Get File  ${tmpdir}/rspamd.log
  Should Contain  ${log}  ${line}

Log Should Not Contain
  [Arguments]  ${tmpdir}  ${line}
  ${log} =  Get File  ${tmpdir}/rspamd.log
  Should Not Contain  ${log}  ${line}

Proxy Setup
  # Run slave & copy variables
  Set Suite Variable  ${CONFIG}  ${RSPAMD_TESTDIR}/configs/lua_test.conf
  Rspamd Setup
  Set Suite Variable  ${SLAVE_PROCESS}  ${RSPAMD_PROCESS}
  Set Suite Variable  ${SLAVE_TMPDIR}  ${RSPAMD_TMPDIR}

  # Run proxy & copy variables
  Set Suite Variable  ${CONFIG}  ${RSPAMD_TESTDIR}/configs/proxy.conf
  Rspamd Setup  check_port=${RSPAMD_PORT_PROXY}
  Set Suite Variable  ${PROXY_PROCESS}  ${RSPAMD_PROCESS}
  Set Suite Variable  ${PROXY_TMPDIR}  ${RSPAMD_TMPDIR}

Proxy Teardown
  # Restore variables & run normal teardown
  Set Suite Variable  ${RSPAMD_PROCESS}  ${PROXY_PROCESS}
  Set Suite Variable  ${RSPAMD_TMPDIR}  ${PROXY_TMPDIR}
  Rspamd Teardown
  # Do it again for slave
  Set Suite Variable  ${RSPAMD_PROCESS}  ${SLAVE_PROCESS}
  Set Suite Variable  ${RSPAMD_TMPDIR}  ${SLAVE_TMPDIR}
  Rspamd Teardown
