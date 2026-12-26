*** Settings ***
Documentation    A scan with the read-only password of the controller gives nothing that needs the enable
...              password: no signature, no training, no file of the server. Each refusal is checked
...              together with the same request and the enable password
Suite Setup      Read Only Setup
Suite Teardown   Rspamd Redis Teardown
Library          Process
Library          OperatingSystem
Library          ${RSPAMD_TESTDIR}/lib/rspamd.py
Library          ${RSPAMD_TESTDIR}/util/controller_scan.py
Resource         ${RSPAMD_TESTDIR}/lib/rspamd.robot
Variables        ${RSPAMD_TESTDIR}/lib/vars.py
Test Tags        controller

*** Variables ***
${CONFIG}                     ${RSPAMD_TESTDIR}/configs/controller_read_only.conf
${REDIS_SCOPE}                Suite
${RSPAMD_SCOPE}               Suite
${RSPAMD_URL_TLD}             ${RSPAMD_TESTDIR}/../lua/unit/test_tld.dat
${RSPAMD_READ_ONLY_PASSWORD}  look
${RSPAMD_ENABLE_PASSWORD}     change
@{COMMANDS}                   scan  check  checkv2  checkv3

*** Test Cases ***
Signatures of DKIM and ARC
  ${message} =  Unique Message
  FOR  ${command}  IN  @{COMMANDS}
    FOR  ${place}  IN  header  query
      ${reply} =  Scan  200  ${RSPAMD_READ_ONLY_PASSWORD}  ${message}  ${command}  password_in=${place}
      Should Not Contain  ${reply}  DKIM_SIGNED  ${command}, password in ${place}
      Should Not Contain  ${reply}  dkim-signature  ${command}, password in ${place}  ignore_case=True
      Should Not Contain  ${reply}  ARC_SIGNED  ${command}, password in ${place}
      Should Not Contain  ${reply}  ARC-Seal  ${command}, password in ${place}
      ${reply} =  Scan  200  ${RSPAMD_ENABLE_PASSWORD}  ${message}  ${command}  password_in=${place}
      Should Contain  ${reply}  DKIM_SIGNED  ${command}, password in ${place}
      Should Contain  ${reply}  dkim-signature  ${command}, password in ${place}  ignore_case=True
      Should Contain  ${reply}  ARC_SIGNED  ${command}, password in ${place}
      Should Contain  ${reply}  ARC-Seal  ${command}, password in ${place}
    END
  END

Training of neural networks
  [Template]  ANN-Train Should Need Enable Password
  checkv2  header
  checkv2  query
  scan     header
  check    query
  checkv3  header
  checkv3  query
  checkv3  metadata

Learning by a flag in client settings
  [Template]  Learn Flag Should Need Enable Password
  checkv2  header
  checkv2  query
  scan     header
  check    query
  checkv3  header
  checkv3  query
  checkv3  metadata

Learning by a flag in the settings of checkv3 metadata
  ${settings} =  Evaluate  {'settings': {'flags': ['learn_spam', 'learn_ham']}}
  Learned Should Change By  0  ${RSPAMD_READ_ONLY_PASSWORD}  checkv3  metadata=${settings}
  Learned Should Change By  1  ${RSPAMD_ENABLE_PASSWORD}  checkv3  metadata=${settings}

Other flags in client settings still work
  ${message} =  Unique Message
  Scan  200  ${RSPAMD_READ_ONLY_PASSWORD}  ${message}  Settings={"flags": ["learn_spam", "skip_process"]}
  Log Should Contain  ignore flag learn_spam in client supplied settings
  Log Should Not Contain  ignore flag skip_process

Name of a flag ends at a NUL byte
  Learned Should Change By  0  ${RSPAMD_READ_ONLY_PASSWORD}  checkv2  Settings={"flags": ["learn_spam\\u0000x"]}

Name of a flag that is not for clients ends at a NUL byte
  # With this flag the reply has the message in it
  ${message} =  Unique Message
  ${reply} =  Scan  200  ${RSPAMD_ENABLE_PASSWORD}  ${message}  Flags=body_block
  ...  Settings={"flags": ["message_rewrite\\u0000x"]}
  Should Not Contain  ${reply}  Message-ID:

Learning by an id of configured settings is a decision of the administrator
  Learned Should Change By  1  ${RSPAMD_READ_ONLY_PASSWORD}  checkv2  Settings-Id=learn_by_id
  ${settings} =  Evaluate  {'settings_id': 'learn_by_id'}
  Learned Should Change By  1  ${RSPAMD_READ_ONLY_PASSWORD}  checkv3  metadata=${settings}

Files of the server
  ${message} =  Unique Message
  FOR  ${command}  IN  scan  check  checkv2
    FOR  ${place}  IN  header  query
      FOR  ${name}  IN  File  Path
        ${reply} =  Scan  400  ${RSPAMD_READ_ONLY_PASSWORD}  ${message}  ${command}  password_in=${place}
        ...  ${name}=${SECRET_FILE}
        Should Contain  ${reply}  file and shm message sources are not allowed with the read-only password
        ${reply} =  Scan  200  ${RSPAMD_ENABLE_PASSWORD}  ${message}  ${command}  password_in=${place}
        ...  ${name}=${SECRET_FILE}
        Should Contain  ${reply}  by-reference
      END
    END
  END
  ${reply} =  Scan  400  ${RSPAMD_READ_ONLY_PASSWORD}  ${message}  Shm=/rspamd-never-opened
  Should Contain  ${reply}  file and shm message sources are not allowed with the read-only password

Files of the server in checkv3 metadata
  ${message} =  Unique Message
  ${file} =  Create Dictionary  file=${SECRET_FILE}
  ${reply} =  Scan  400  ${RSPAMD_READ_ONLY_PASSWORD}  ${message}  checkv3  metadata=${file}
  Should Contain  ${reply}  metadata message sources are not allowed with the read-only password
  ${reply} =  Scan  200  ${RSPAMD_ENABLE_PASSWORD}  ${message}  checkv3  metadata=${file}
  Should Contain  ${reply}  by-reference
  ${shm} =  Create Dictionary  shm=/rspamd-never-opened
  ${reply} =  Scan  400  ${RSPAMD_READ_ONLY_PASSWORD}  ${message}  checkv3  metadata=${shm}
  Should Contain  ${reply}  metadata message sources are not allowed with the read-only password

Plugin endpoints
  [Template]  Endpoint Should Reply
  # path                     read-only  enable  enable password in query
  dynconf/dump               401        200     200
  neural/config              401        200     200
  neural/status              401        200     200
  # Not a pure read: GET with a password from a query is refused
  neural/train?rule=SHORT    401        200     405
  dynconf/schema?module=x    404        404     404

*** Keywords ***
Read Only Setup
  Rspamd Redis Setup
  ${path} =  Write Readable File  ${RSPAMD_TMPDIR}/secret.eml
  ...  From: <bob@example.net>\nSubject: secret\n\nSee http://by-reference.example.net/ for details.\n
  Set Suite Variable  ${SECRET_FILE}  ${path}

Scan
  [Arguments]  ${code}  ${password}  ${message}  @{args}  &{named}
  ${got}  ${reply} =  Controller Scan  ${password}  ${message}  @{args}  &{named}
  Should Be Equal As Integers  ${got}  ${code}  ${reply}
  RETURN  ${reply}

Log Should Contain
  [Arguments]  ${text}
  ${log} =  Get File  ${RSPAMD_TMPDIR}/rspamd.log  encoding_errors=ignore
  Should Contain  ${log}  ${text}

Log Should Not Contain
  [Arguments]  ${text}
  ${log} =  Get File  ${RSPAMD_TMPDIR}/rspamd.log  encoding_errors=ignore
  Should Not Contain  ${log}  ${text}

Remove Training Vectors
  [Documentation]  Returns the number of vectors that have been there
  ${script} =  Set Variable  local n = 0 for _, k in ipairs(redis.call('KEYS', 'rn_SHORT_*_set')) do n = n + redis.call('SCARD', k) redis.call('DEL', k) end return n
  ${result} =  Run Process  redis-cli  -h  ${RSPAMD_REDIS_ADDR}  -p  ${RSPAMD_REDIS_PORT}
  ...  EVAL  ${script}  0
  Should Be Equal As Integers  ${result.rc}  0  ${result.stderr}
  RETURN  ${result.stdout}

Vectors Should Be Stored
  ${count} =  Remove Training Vectors
  Should Be True  ${count} > 0

ANN-Train Should Need Enable Password
  [Arguments]  ${command}  ${place}
  ${message} =  Unique Message
  Remove Training Vectors
  ${reply} =  Scan  200  ${RSPAMD_READ_ONLY_PASSWORD}  ${message}  ${command}  args_in=${place}  ANN-Train=spam
  # The header is ignored: this is a scan with all rules
  Should Contain  ${reply}  SIMPLE_TEST
  Sleep  0.3s  A vector is stored after the reply
  ${count} =  Remove Training Vectors
  Should Be Equal As Integers  ${count}  0  read-only: ${command}, ANN-Train in ${place}
  Log Should Contain  ignore ANN-Train: training is not permitted with the read-only password
  ${reply} =  Scan  200  ${RSPAMD_ENABLE_PASSWORD}  ${message}  ${command}  args_in=${place}  ANN-Train=spam
  Should Not Contain  ${reply}  SIMPLE_TEST
  Wait Until Keyword Succeeds  10x  0.2s  Vectors Should Be Stored

Learned Messages
  ${headers} =  Create Dictionary  Password=${RSPAMD_ENABLE_PASSWORD}
  @{result} =  HTTP  GET  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_CONTROLLER}  /stat  headers=${headers}
  Should Be Equal As Integers  ${result}[0]  200
  ${learned} =  Evaluate  json.loads($result[1])['learned']  modules=json
  RETURN  ${learned}

Learned Should Change By
  [Arguments]  ${difference}  ${password}  ${command}  @{args}  &{named}
  ${message} =  Unique Message
  ${before} =  Learned Messages
  Scan  200  ${password}  ${message}  ${command}  @{args}  &{named}
  ${after} =  Learned Messages
  ${changed} =  Evaluate  ${after} - ${before}
  Should Be Equal As Integers  ${changed}  ${difference}  ${command} @{args} &{named}

Learn Flag Should Need Enable Password
  [Arguments]  ${command}  ${place}
  FOR  ${class}  IN  spam  ham
    ${settings} =  Set Variable  {"flags": ["learn_${class}"]}
    Learned Should Change By  0  ${RSPAMD_READ_ONLY_PASSWORD}  ${command}  args_in=${place}  Settings=${settings}
    Learned Should Change By  1  ${RSPAMD_ENABLE_PASSWORD}  ${command}  args_in=${place}  Settings=${settings}
  END

Endpoint Should Reply
  [Arguments]  ${path}  ${read_only}  ${enable}  ${query}
  ${headers} =  Create Dictionary  Password=${RSPAMD_READ_ONLY_PASSWORD}
  @{result} =  HTTP  GET  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_CONTROLLER}  /plugins/${path}
  ...  headers=${headers}
  Should Be Equal As Integers  ${result}[0]  ${read_only}  ${path}, read-only password
  ${headers} =  Create Dictionary  Password=${RSPAMD_ENABLE_PASSWORD}
  @{result} =  HTTP  GET  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_CONTROLLER}  /plugins/${path}
  ...  headers=${headers}
  Should Be Equal As Integers  ${result}[0]  ${enable}  ${path}, enable password
  ${separator} =  Set Variable If  '?' in $path  &  ?
  @{result} =  HTTP  GET  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_CONTROLLER}
  ...  /plugins/${path}${separator}password=${RSPAMD_ENABLE_PASSWORD}
  Should Be Equal As Integers  ${result}[0]  ${query}  ${path}, enable password in the query
