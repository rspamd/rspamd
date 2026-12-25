*** Settings ***
Documentation    A message decides what is in its row of the history: a row has a limited size, and its
...              strings get to the client as they are in the message
Suite Setup      Rspamd Redis Setup
Suite Teardown   Rspamd Redis Teardown
Test Setup       Reset History
Library          Collections
Library          ${RSPAMD_TESTDIR}/lib/rspamd.py
Library          ${RSPAMD_TESTDIR}/util/controller_scan.py
Resource         ${RSPAMD_TESTDIR}/lib/rspamd.robot
Variables        ${RSPAMD_TESTDIR}/lib/vars.py
Test Tags        controller

*** Variables ***
${CONFIG}          ${RSPAMD_TESTDIR}/configs/history_redis.conf
${REDIS_SCOPE}     Suite
${RSPAMD_SCOPE}    Suite
${RSPAMD_URL_TLD}  ${RSPAMD_TESTDIR}/../lua/unit/test_tld.dat

*** Test Cases ***
Strings are not escaped twice
  ${message} =  Unique Message  subject=a"b \\ c\\"d \\n  message_id=x"y@example.net
  ${row} =  Row Of Message  ${message}
  Should Be Equal  ${row}[subject]  a"b \\ c\\"d \\n
  Should Be Equal  ${row}[message-id]  x"y@example.net

Strings up to the limit are not changed
  ${subject} =  Evaluate  's' * 1024
  ${message_id} =  Evaluate  'm' * 1012 + '@example.net'
  ${address} =  Evaluate  'a' * 308 + '@example.net'
  ${message} =  Unique Message  subject=${subject}  message_id=${message_id}  to=<${address}>, <b@example.net>
  ${headers} =  Create Dictionary  From=<${address}>  Rcpt=${address}
  ${row} =  Row Of Message  ${message}  ${headers}
  Should Be Equal  ${row}[subject]  ${subject}
  Should Be Equal  ${row}[message-id]  ${message_id}
  Should Be Equal  ${row}[sender_smtp]  ${address}
  Should Be Equal  ${row}[rcpt_smtp]  ${{ [$address] }}
  Should Be Equal  ${row}[rcpt_mime]  ${{ [$address, 'b@example.net'] }}

Long strings are cut
  ${subject} =  Evaluate  's' * 1025
  ${message_id} =  Evaluate  'm' * 100000 + '@example.net'
  ${address} =  Evaluate  'a' * 309 + '@example.net'
  ${message} =  Unique Message  subject=${subject}  message_id=${message_id}  to=<${address}>
  ${headers} =  Create Dictionary  From=<${address}>  Rcpt=${address}
  ${row} =  Row Of Message  ${message}  ${headers}
  Should Be Equal  ${row}[subject]  ${{ 's' * 1021 + '...' }}
  Should Be Equal  ${row}[message-id]  ${{ 'm' * 1021 + '...' }}
  ${cut} =  Evaluate  $address[:317] + '...'
  Should Be Equal  ${row}[sender_smtp]  ${cut}
  Should Be Equal  ${row}[rcpt_smtp]  ${{ [$cut] }}
  Should Be Equal  ${row}[rcpt_mime]  ${{ [$cut] }}

Characters are not split
  FOR  ${char}  IN  ${{ chr(0x442) }}  ${{ chr(0x20ac) }}  ${{ chr(0x1f600) }}
    FOR  ${shift}  IN RANGE  4
      Reset History
      ${subject} =  Evaluate  'x' * ${shift} + $char * 1000
      ${message} =  Unique Message  subject=${subject}
      ${row} =  Row Of Message  ${message}
      ${length} =  Evaluate  (1021 - ${shift}) // len($char.encode())
      Should Be Equal  ${row}[subject]  ${{ $subject[:$shift + $length] + '...' }}
    END
  END

Lists of recipients are cut
  # 64 bytes with the quotes and a comma, so 512 of them would fit without the mark
  ${to} =  Evaluate  [f'user{i:03}@' + 'd' * 41 + '.example.net' for i in range(1000)]
  ${message} =  Unique Message  to=${{ ', '.join('<' + i + '>' for i in $to) }}
  ${headers} =  Create Dictionary  Rcpt=${{ ', '.join('<' + i + '>' for i in $to) }}
  ${row} =  Row Of Message  ${message}  ${headers}
  FOR  ${name}  IN  rcpt_smtp  rcpt_mime
    ${rcpts} =  Set Variable  ${row}[${name}]
    ${left} =  Evaluate  1000 - (len($rcpts) - 1)
    Should Be Equal  ${rcpts}[-1]  ... (${left} more)
    Should Be Equal  ${{ $rcpts[:-1] }}  ${{ $to[:len($rcpts) - 1] }}
    ${size} =  Evaluate  len(','.join(json.dumps(i) for i in $rcpts))  modules=json
    Should Be True  32768 - 100 < ${size} <= 32768  ${name} has ${size} bytes
  END

Escaped characters count for the limit of a list
  # Each one takes 2 bytes in JSON or 6
  FOR  ${char}  ${step}  IN  \\"  700  \x01  2000
    Reset History
    ${to} =  Evaluate  ['"' + $char * 30 + f'{i:03}"@example.net' for i in range(1000)]
    ${message} =  Unique Message  to=${{ ', '.join('<' + i + '>' for i in $to) }}
    ${row} =  Row Of Message  ${message}
    ${rcpts} =  Set Variable  ${row}[rcpt_mime]
    ${left} =  Evaluate  1000 - (len($rcpts) - 1)
    Should Be Equal  ${rcpts}[-1]  ... (${left} more)
    ${size} =  Evaluate  len(','.join(json.dumps(i) for i in $rcpts))  modules=json
    Should Be True  32768 - ${step} < ${size} <= 32768  ${size} bytes
  END

Hash of a hidden subject is made of the whole subject
  [Setup]  Restart With Hidden Subjects
  ${first} =  Hash Of Subject  ${{ 's' * 2000 + 'a' }}
  ${second} =  Hash Of Subject  ${{ 's' * 2000 + 'b' }}
  Should Match Regexp  ${first}  ^obf:[0-9a-f]{16}$
  Should Not Be Equal  ${first}  ${second}

*** Keywords ***
Reset History
  @{result} =  HTTP  POST  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_CONTROLLER}  /historyreset
  Should Be Equal As Integers  ${result}[0]  200

Restart With Hidden Subjects
  Rspamd Teardown
  Set Suite Variable  ${RSPAMD_SUBJECT_PRIVACY}  true
  Rspamd Setup

Only Row Of History
  @{result} =  HTTP  GET  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_CONTROLLER}  /history
  Should Be Equal As Integers  ${result}[0]  200
  ${rows} =  Evaluate  json.loads($result[1])['rows']  modules=json
  Length Should Be  ${rows}  1
  RETURN  ${rows}[0]

Row Of Message
  [Arguments]  ${message}  ${headers}=${{ {} }}
  @{result} =  HTTP  POST  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_NORMAL}  /checkv2  ${{ $message.encode() }}  ${headers}
  Should Be Equal As Integers  ${result}[0]  200
  # The row is stored after the reply
  ${row} =  Wait Until Keyword Succeeds  10x  0.2s  Only Row Of History
  RETURN  ${row}

Hash Of Subject
  [Arguments]  ${subject}
  Reset History
  ${message} =  Unique Message  subject=${subject}
  ${row} =  Row Of Message  ${message}
  RETURN  ${row}[subject]
