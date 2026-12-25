*** Settings ***
Documentation   The replies of the controller to /fuzzyadd, /fuzzydel and
...             /fuzzydelhash when the storages of the rule do not agree
Suite Setup     Learn Replies Setup
Suite Teardown  Learn Replies Teardown
Test Teardown   Controller Should Be The Same Process
Library         Collections
Library         OperatingSystem
Library         Process
Library         ${RSPAMD_TESTDIR}/lib/rspamd.py
Resource        ${RSPAMD_TESTDIR}/lib/rspamd.robot
Variables       ${RSPAMD_TESTDIR}/lib/vars.py

*** Variables ***
${CONFIG}         ${RSPAMD_TESTDIR}/configs/fuzzy-learn-replies.conf
${HASH}           ${{ 'ab' * 64 }}
${MESSAGE}        ${RSPAMD_TESTDIR}/messages/spam_message.eml
${RSPAMD_SCOPE}   Suite
# Behaviour of the stand-ins, see util/dummy_fuzzy.py. The rules of the config
# refer to them by their numbers, starting from 0
@{STORAGES}       silent  silent  0:1  0:1  0:1:0.2  403:0  403:0:0.2
...               503:0:0.2  closed  200:0  -7:0  401:0  lossy  0:0  407:0  429:0

*** Test Cases ***
All Storages Accept
  Learn Should Succeed  TWO_GOOD

Two Silent Storages
  [Documentation]  There is a single reply, and the controller survives it
  FOR  ${i}  IN RANGE  10
    Learn Should Fail  TWO_SILENT  500  2 of 2 fuzzy storages failed: IO timeout with fuzzy storage
  END

Two Silent Storages Of Different Rules
  FOR  ${i}  IN RANGE  5
    Learn Should Fail  TWO_RULES  500  2 of 2 fuzzy storages failed: IO timeout with fuzzy storage
  END

Two Silent Storages On Delete
  Learn Should Fail  TWO_SILENT  500  2 of 2 fuzzy storages failed: IO timeout with fuzzy storage
  ...  path=/fuzzydel

Two Silent Storages On Delete By Hash
  Learn Should Fail  TWO_SILENT  500  2 of 2 fuzzy storages failed: IO timeout with fuzzy storage
  ...  path=/fuzzydelhash

Silent And Good Storages
  Learn Should Fail  SILENT_AND_GOOD  500  1 of 2 fuzzy storages failed: IO timeout with fuzzy storage

Refused First Then Accepted
  Learn Should Fail  REFUSED_THEN_GOOD  403  1 of 2 fuzzy storages failed: process fuzzy error

Accepted First Then Refused
  Learn Should Fail  GOOD_THEN_REFUSED  403  1 of 2 fuzzy storages failed: process fuzzy error

Two Storages Refuse
  [Documentation]  The first error is reported
  Learn Should Fail  TWO_REFUSED  403  2 of 2 fuzzy storages failed: process fuzzy error

Closed Port
  Learn Should Fail  CLOSED  500  read socket error

Closed Port And Good Storage
  Learn Should Fail  CLOSED_AND_GOOD  500  1 of 2 fuzzy storages failed: read socket error

No Connection
  [Documentation]  There can be nothing to wait for when the request is sent
  Learn Should Fail  CANNOT_CONNECT  500  cannot connect to fuzzy storage
  Learn Should Fail  CANNOT_CONNECT_AND_GOOD  500  1 of 2 fuzzy storages failed: cannot connect to fuzzy storage

Error Of Storage Is Not An HTTP Error
  Learn Should Fail  NOT_HTTP_ERROR  500  process fuzzy error
  Learn Should Fail  NEGATIVE_ERROR  500  process fuzzy error

Hash Is Skipped By Storage
  [Documentation]  The storage sends 401 for that, but the client of the
  ...              controller would take it for a wrong password
  Learn Should Fail  SKIPPED  403  fuzzy hash is skipped
  Learn Should Fail  GOOD_AND_SKIPPED  403  1 of 2 fuzzy storages failed: fuzzy hash is skipped

Error Of Storage Is Not About The HTTP Connection
  Learn Should Fail  PROXY_AUTH  403  process fuzzy error
  Learn Should Fail  TOO_MANY_REQUESTS  403  process fuzzy error

Lost Command Is Sent Again When Another Storage Has Replied
  Learn Should Succeed  GOOD_AND_LOSSY

Accepted Update Of Hidden Flag
  [Documentation]  A storage hides a forbidden flag in its reply to an update,
  ...              the update is accepted
  Learn Should Succeed  HIDDEN_FLAG

No Valid Hash To Delete
  Learn Should Fail  TWO_RULES  400  No hash defined  path=/fuzzydelhash  hash=${EMPTY}
  Learn Should Fail  TWO_RULES  404  No content to generate fuzzy for flag 100
  ...  path=/fuzzydelhash  hash=abcd

Request While Another One Is Pending
  ${pending} =  Start Pending Learn
  FOR  ${i}  IN RANGE  3
    Learn Should Succeed  TWO_GOOD
    Learn Should Fail  REFUSED_THEN_GOOD  403  1 of 2 fuzzy storages failed: process fuzzy error
  END
  ${result} =  Wait For Process  ${pending}  timeout=30s  on_timeout=kill
  Should Contain  ${result.stdout}  2 of 2 fuzzy storages failed: IO timeout with fuzzy storage

Client Is Gone Before The Reply
  ${timeouts} =  Count In Log  got IO timeout with server
  ${pending} =  Start Pending Learn
  Terminate Process  ${pending}  kill=True
  Wait Until Keyword Succeeds  10s  0.1s
  ...  Count In Log Should Be  got IO timeout with server  ${timeouts + 2}
  Learn Should Succeed  TWO_GOOD

Learn From Lua
  [Documentation]  The scan waits for all the storages: one accepts, another one
  ...              loses the first command, and the third one is silent
  ${accepted} =  Count In Log  , list: LUA_LEARN:
  Scan File  ${MESSAGE}  Rcpt=spamtrap@example.com
  Expect Symbol  SPAMTRAP
  Count In Log Should Be  , list: LUA_LEARN:  ${accepted + 2}

Storages Without An Address
  [Documentation]  The name of a storage or of a service is not resolved
  Learn Should Fail  NO_ADDRESS  500
  ...  fuzzy storage is not available: too many errors or no address
  FOR  ${rule}  IN  NO_ADDRESS_AND_GOOD  NO_SERVICE_AND_GOOD
    Learn Should Fail  ${rule}  500
    ...  1 of 2 fuzzy storages failed: fuzzy storage is not available: too many errors or no address
  END

Storages That Are Out Of Use
  [Documentation]  A storage with too many errors in 10 seconds is not contacted for
  ...              a while, so it does not get the update, and this is a failure
  [Setup]  Restart With Max Errors  1
  FOR  ${pause}  IN  0s  0s  10s
    Sleep  ${pause}
    FOR  ${rule}  IN  TWO_SILENT  SILENT_AND_GOOD  CANNOT_CONNECT_AND_GOOD
      Learn  ${rule}  /fuzzyadd  ${HASH}
    END
  END
  # The good storage gets all of them, also when the other one is removed from the
  # list while this list is in use
  Count In Log Should Be  (CANNOT_CONNECT_AND_GOOD rule) is used for write  ${3}

  ${contacted} =  Count In Log  (TWO_SILENT rule) is used for write
  Learn Should Fail  TWO_SILENT  500
  ...  2 of 2 fuzzy storages failed: fuzzy storage is not available: too many errors or no address
  Count In Log Should Be  (TWO_SILENT rule) is used for write  ${contacted}
  FOR  ${rule}  IN  SILENT_AND_GOOD  CANNOT_CONNECT_AND_GOOD
    ${contacted} =  Count In Log  (${rule} rule) is used for write
    Learn Should Fail  ${rule}  500
    ...  1 of 2 fuzzy storages failed: fuzzy storage is not available: too many errors or no address
    # The other storage has the hash
    Count In Log Should Be  (${rule} rule) is used for write  ${contacted + 1}
  END
  Learn Should Succeed  TWO_GOOD

*** Keywords ***
Restart With Max Errors
  [Arguments]  ${max_errors}
  Rspamd Teardown
  Set Suite Variable  ${RSPAMD_FUZZY_MAX_ERRORS}  ${max_errors}
  Rspamd Setup
  ${pid} =  Wait Until Keyword Succeeds  15s  0.2s  Get Controller Pid
  Set Suite Variable  ${CONTROLLER_PID}  ${pid}

Learn Replies Setup
  Set Suite Variable  ${RSPAMD_PORT_DUMMY_FUZZY}  ${RSPAMD_PORT_DUMMY_UDP + 10}
  ${pidfile} =  Set Variable  ${RSPAMD_TMP_PREFIX}/dummy_fuzzy-${RSPAMD_PORT_DUMMY_FUZZY}.pid
  ${process} =  Start Dummy Service  dummy_fuzzy.py  ${pidfile}
  ...  ${RSPAMD_TMP_PREFIX}/dummy_fuzzy-${RSPAMD_PORT_DUMMY_FUZZY}.log
  ...  ${RSPAMD_TESTDIR}/util/dummy_fuzzy.py  ${pidfile}  ${RSPAMD_PORT_DUMMY_FUZZY}  @{STORAGES}
  Set Suite Variable  ${DUMMY_FUZZY_PROCESS}  ${process}
  Rspamd Setup
  ${pid} =  Wait Until Keyword Succeeds  15s  0.2s  Get Controller Pid
  Set Suite Variable  ${CONTROLLER_PID}  ${pid}

Learn Replies Teardown
  Rspamd Teardown
  Terminate Process  ${DUMMY_FUZZY_PROCESS}

Get Controller Pid
  # A worker that dies meanwhile never replies, so the timeout is short
  ${result} =  Run Process  ${RSPAMADM}  control  -j  -t  2
  ...  -s  ${RSPAMD_TMPDIR}/rspamd.sock  stat  timeout=10s  on_timeout=kill
  Should Contain  ${result.stdout}  workers  msg=No reply to the control command: ${result.stderr}
  ${pids} =  Evaluate
  ...  [pid for pid, worker in json.loads($result.stdout)['workers'].items() if worker['type'] == 'controller']
  ...  modules=json
  Length Should Be  ${pids}  1  msg=Expected one controller: ${result.stdout}
  RETURN  ${pids}[0]

Controller Should Be The Same Process
  ${expected} =  Set Variable  ${CONTROLLER_PID}
  ${pid} =  Wait Until Keyword Succeeds  15s  0.2s  Get Controller Pid
  # Only the test that has killed the controller must fail
  Set Suite Variable  ${CONTROLLER_PID}  ${pid}
  Should Be Equal  ${pid}  ${expected}  msg=The controller has been restarted

Learn
  [Arguments]  ${symbol}  ${path}  ${hash}
  ${data} =  Get Binary File  ${MESSAGE}
  ${headers} =  Create Dictionary  Symbol=${symbol}
  IF  $path == '/fuzzydelhash' and $hash
    Set To Dictionary  ${headers}  Hash=${hash}
  END
  @{result} =  HTTP  POST  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_CONTROLLER}  ${path}  ${data}  ${headers}
  ${reply} =  Evaluate  json.loads($result[1])  modules=json
  RETURN  ${result}[0]  ${reply}

Learn Should Succeed
  [Arguments]  ${symbol}  ${path}=/fuzzyadd  ${hash}=${HASH}
  ${status}  ${reply} =  Learn  ${symbol}  ${path}  ${hash}
  Should Be Equal As Integers  ${status}  200  msg=${reply}
  Should Be True  $reply['success'] is True and set($reply) == {'success', 'hashes'}
  Should Not Be Empty  ${reply}[hashes]

Learn Should Fail
  [Arguments]  ${symbol}  ${code}  ${error}  ${path}=/fuzzyadd  ${hash}=${HASH}
  ${status}  ${reply} =  Learn  ${symbol}  ${path}  ${hash}
  Should Be Equal As Integers  ${status}  ${code}  msg=${reply}
  ${expected} =  Create Dictionary  error=${error}
  Dictionaries Should Be Equal  ${reply}  ${expected}

Start Pending Learn
  [Documentation]  Starts a client whose request has to wait for two silent
  ...              storages, returns when these are contacted
  ${contacted} =  Count In Log  (TWO_SILENT rule) is used for write
  ${process} =  Start Process  ${RSPAMC}  -t  30  -h  ${RSPAMD_LOCAL_ADDR}:${RSPAMD_PORT_CONTROLLER}
  ...  -S  TWO_SILENT  fuzzy_add  ${MESSAGE}
  ...  env:LD_LIBRARY_PATH=${RSPAMD_TESTDIR}/../../contrib/aho-corasick
  Wait Until Keyword Succeeds  10s  0.05s
  ...  Count In Log Should Be  (TWO_SILENT rule) is used for write  ${contacted + 2}
  RETURN  ${process}

Count In Log
  [Arguments]  ${text}
  ${log} =  Get File  ${RSPAMD_TMPDIR}/rspamd.log  encoding_errors=ignore
  ${count} =  Evaluate  $log.count($text)
  RETURN  ${count}

Count In Log Should Be
  [Arguments]  ${text}  ${expected}
  ${count} =  Count In Log  ${text}
  Should Be Equal As Integers  ${count}  ${expected}
