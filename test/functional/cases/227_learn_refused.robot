*** Settings ***
Documentation    A message that cannot be learned is refused with 422, as a reply with 204 has no body and
...              the client would not see the reason. It is not an error of the server
Suite Setup      Rspamd Redis Setup
Suite Teardown   Rspamd Redis Teardown
Library          OperatingSystem
Library          ${RSPAMD_TESTDIR}/lib/rspamd.py
Library          ${RSPAMD_TESTDIR}/util/controller_scan.py
Resource         ${RSPAMD_TESTDIR}/lib/rspamd.robot
Variables        ${RSPAMD_TESTDIR}/lib/vars.py
Test Tags        controller

*** Variables ***
${CONFIG}          ${RSPAMD_TESTDIR}/configs/learn_refused.conf
${REDIS_SCOPE}     Suite
${RSPAMD_SCOPE}    Suite
${RSPAMD_URL_TLD}  ${RSPAMD_TESTDIR}/../lua/unit/test_tld.dat

*** Test Cases ***
Refused messages
  [Template]  Learn Should Be Refused
  # path       class       classifier  words  reason
  learnspam    ${EMPTY}    limits      0      contains less tokens than required for limits classifier
  learnham     ${EMPTY}    limits      0      contains less tokens than required for limits classifier
  learnclass   spam        limits      0      contains less tokens than required for limits classifier
  learnspam    ${EMPTY}    limits      200    contains more tokens than allowed for limits classifier
  learnclass   ham         limits      200    contains more tokens than allowed for limits classifier
  learnspam    ${EMPTY}    condition   200    all learn conditions denied learning spam in condition
  learnclass   ham         condition   200    all learn conditions denied learning ham in condition

Long Message-ID in an error does not make the reply unreadable
  ${message_id} =  Evaluate  'm' * 100000 + '@example.net'
  ${message} =  Unique Message  words=0  message_id=${message_id}
  ${headers} =  Create Dictionary  Classifier=limits
  @{result} =  HTTP Status And Reason  POST  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_CONTROLLER}  /learnspam
  ...  ${message}  ${headers}
  Should Be Equal As Integers  ${result}[0]  422
  Length Should Be  ${result}[1]  1024
  ${error} =  Evaluate  json.loads($result[2])['error']  modules=json
  Should Start With  ${error}  ${result}[1]
  Should Contain  ${error}  ${message_id}> contains less tokens than required for limits classifier
  Create File  ${RSPAMD_TMPDIR}/long_id.eml  ${message}
  ${result} =  Run Rspamc  -h  ${RSPAMD_LOCAL_ADDR}:${RSPAMD_PORT_CONTROLLER}  --classifier  limits
  ...  learn_spam  ${RSPAMD_TMPDIR}/long_id.eml
  Should Contain  ${result.stdout}  contains less tokens than required for limits classifier  values=False

Refused autolearning is not an error
  ${message} =  Unique Message  words=0  subject=autolearn
  @{result} =  HTTP  POST  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_CONTROLLER}  /checkv2  ${message}
  Should Be Equal As Integers  ${result}[0]  200
  ${log} =  Get File  ${RSPAMD_TMPDIR}/rspamd.log  encoding_errors=ignore
  Should Match Regexp  ${log}  skip learning: .* contains less tokens than required for limits classifier
  ...  msg=no line about the skipped learning  values=False
  # The controller shows the errors of all workers there
  @{result} =  HTTP  GET  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_CONTROLLER}  /errors
  Should Be Equal As Integers  ${result}[0]  200
  Should Not Contain  ${result}[1]  learn

*** Keywords ***
Learn Should Be Refused
  [Arguments]  ${path}  ${class}  ${classifier}  ${words}  ${reason}
  ${message} =  Unique Message  words=${words}
  ${headers} =  Create Dictionary  Classifier=${classifier}  Class=${class}
  @{result} =  HTTP Status And Reason  POST  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_CONTROLLER}  /${path}
  ...  ${message}  ${headers}
  Should Be Equal As Integers  ${result}[0]  422
  Should Contain  ${result}[1]  ${reason}
  ${error} =  Evaluate  json.loads($result[2])['error']  modules=json
  Should Contain  ${error}  ${reason}
