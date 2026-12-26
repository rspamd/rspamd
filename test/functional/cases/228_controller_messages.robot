*** Settings ***
Documentation    What the text of a message can do to the controller: to its process, to the JSON of
...              its replies, to the table of errors and to the rows of the history
Suite Setup      Controller Messages Setup
Suite Teardown   Controller Messages Teardown
Library          Collections
Library          OperatingSystem
Library          Process
Library          ${RSPAMD_TESTDIR}/lib/rspamd.py
Library          ${RSPAMD_TESTDIR}/util/controller_scan.py
Resource         ${RSPAMD_TESTDIR}/lib/rspamd.robot
Variables        ${RSPAMD_TESTDIR}/lib/vars.py
Test Tags        controller

*** Variables ***
${CONFIG}          ${RSPAMD_TESTDIR}/configs/controller_messages.conf
${RSPAMD_SCOPE}    Suite
${RSPAMD_URL_TLD}  ${RSPAMD_TESTDIR}/../lua/unit/test_tld.dat
${GTUBE_TEXT}      XJS*C4JDBQADN1.NSBN3*2IDNEN*GTUBE-STANDARD-ANTI-UBE-TEST-EMAIL*C.34X
${BTC_ADDRESS}     1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa

*** Test Cases ***
Text of a GTUBE message can be read
  ${first} =  Unique Message  body=The first text ${BTC_ADDRESS}\r\n${GTUBE_TEXT}
  ${second} =  Unique Message  body=Another text\r\n${GTUBE_TEXT}
  ${headers} =  Create Dictionary  Flag=1  Weight=1
  FOR  ${path}  IN  /fuzzyadd  /fuzzydel
    ${reply} =  Controller Should Accept  ${path}  ${first}  ${headers}
    ${hashes_first} =  Set Variable  ${reply}[hashes]
    ${reply} =  Controller Should Accept  ${path}  ${second}  ${headers}
    Length Should Be  ${hashes_first}  1
    Length Should Be  ${reply}[hashes]  1
    # A common hash of all such messages would match clean messages too
    Should Not Be Equal  ${reply}[hashes]  ${hashes_first}  ${path}
  END
  ${reply} =  Controller Should Accept  /plugins/fuzzy/hashes?flag=1  ${first}
  Lists Should Be Equal  ${reply}[hashes][MESSAGES]  ${hashes_first}
  ${reply} =  Controller Should Accept  /plugins/selectors/check_message?selector=crypto_addresses  ${first}
  Should Be Equal  ${reply}[data]  ${{ [$BTC_ADDRESS] }}

Text of a GTUBE message can be extracted by rspamadm
  ${message} =  Unique Message  body=The first line\r\nthe second line\r\n${GTUBE_TEXT}
  Create File  ${RSPAMD_TMPDIR}/gtube.eml  ${message}
  ${result} =  Run Process  ${RSPAMADM}  mime  extract  -t  -o  oneline  ${RSPAMD_TMPDIR}/gtube.eml
  Should Be Equal As Integers  ${result.rc}  0  ${result.stderr}
  Should Contain  ${result.stdout}  The first line the second line ${GTUBE_TEXT}

GTUBE message is still rejected without any other checks
  Scan File  ${RSPAMD_TESTDIR}/messages/gtube.eml
  Expect Action  reject
  ${symbols} =  Get Dictionary Keys  ${SCAN_RESULT}[symbols]
  Should Be Equal  ${symbols}  ${{ ['GTUBE'] }}
  Scan File  ${RSPAMD_TESTDIR}/messages/ham.eml
  Expect Symbol  SIMPLE_TEST

Strings of a reply are escaped once
  ${sent} =  Evaluate
  ...  {'values': ['a"b', 'c\\\\d', 'e\\\\"f', '\\\\n', 'a\\r\\n\\tb', '</script>', '\\\\u0041', chr(0x442)], 'k"e\\\\y': {'nested "one"': [1, 'x"y']}}
  ${body} =  Evaluate  json.dumps($sent)  modules=json
  ${reply} =  Controller Should Accept  /plugins/echo/data  ${body}
  Should Be Equal  ${reply}  ${sent}
  ${message} =  Unique Message  subject=a"b \\ c\\"d \\n  message_id=x"y@example.net
  ${reply} =  Controller Should Accept  /plugins/selectors/check_message?selector=header(Subject);header(Message-ID)
  ...  ${message}
  Should Be Equal  ${reply}[data]  ${{ ['a"b \\ c\\"d \\n', '<x"y@example.net>'] }}

Broken encoding of a message is not an error of the server
  ${message} =  Unique Message  encoding=uuencode  body=This is not uuencoded
  Scan Message  ${message}
  ${message} =  Unique Message  encoding=quoted-printable  body=The last byte of the message is =
  Scan Message  ${{ $message.rstrip() }}
  ${log} =  Get File  ${RSPAMD_TMPDIR}/rspamd.log  encoding_errors=ignore
  Should Contain  ${log}  invalid uuencoding in encoded part  values=False
  Should Contain  ${log}  invalid quoted-printable encoded part  values=False
  @{result} =  HTTP  GET  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_CONTROLLER}  /errors
  Should Be Equal As Integers  ${result}[0]  200
  Should Not Contain  ${result}[1]  uuencoding
  Should Not Contain  ${result}[1]  quoted-printable

Row of a task without a message has no id of an older message
  FOR  ${i}  IN RANGE  2
    ${message} =  Unique Message  message_id=older-${i}@example.net
    Scan Message  ${message}
  END
  History Should Have Ids  older-0@example.net  older-1@example.net
  Scan Message  ${EMPTY}
  History Should Have Ids  older-1@example.net  ${EMPTY}
  Scan Message  ${EMPTY}
  History Should Have Ids  ${EMPTY}  ${EMPTY}

*** Keywords ***
Controller Messages Setup
  Set Suite Variable  ${RSPAMD_PORT_DUMMY_FUZZY}  ${RSPAMD_PORT_DUMMY_UDP + 10}
  ${pidfile} =  Set Variable  ${RSPAMD_TMP_PREFIX}/dummy_fuzzy-${RSPAMD_PORT_DUMMY_FUZZY}.pid
  ${process} =  Start Dummy Service  dummy_fuzzy.py  ${pidfile}
  ...  ${RSPAMD_TMP_PREFIX}/dummy_fuzzy-${RSPAMD_PORT_DUMMY_FUZZY}.log
  ...  ${RSPAMD_TESTDIR}/util/dummy_fuzzy.py  ${pidfile}  ${RSPAMD_PORT_DUMMY_FUZZY}  0:1
  Set Suite Variable  ${DUMMY_FUZZY_PROCESS}  ${process}
  Rspamd Setup

Controller Messages Teardown
  Rspamd Teardown
  Terminate Process  ${DUMMY_FUZZY_PROCESS}

Controller Should Accept
  [Arguments]  ${path}  ${body}  ${headers}=${{ {} }}
  @{result} =  HTTP  POST  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_CONTROLLER}  ${path}
  ...  ${{ $body.encode() }}  ${headers}
  Should Be Equal As Integers  ${result}[0]  200  ${path}: ${result}[1]
  ${reply} =  Evaluate  json.loads($result[1])  modules=json
  RETURN  ${reply}

Scan Message
  [Arguments]  ${message}
  @{result} =  HTTP  POST  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_NORMAL}  /checkv2  ${{ $message.encode() }}
  Should Be Equal As Integers  ${result}[0]  200  ${result}[1]

History Should Have Ids
  [Arguments]  @{expected}
  @{result} =  HTTP  GET  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_CONTROLLER}  /history
  Should Be Equal As Integers  ${result}[0]  200
  ${ids} =  Evaluate  [row['id'] for row in json.loads($result[1])]  modules=json
  Lists Should Be Equal  ${ids}  ${expected}
