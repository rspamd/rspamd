*** Settings ***
Suite Setup     File Shm Allow Setup
Suite Teardown  File Shm Allow Teardown
Library         ${RSPAMD_TESTDIR}/lib/rspamd.py
Resource        ${RSPAMD_TESTDIR}/lib/rspamd.robot
Variables       ${RSPAMD_TESTDIR}/lib/vars.py

*** Variables ***
${CONFIG}          ${RSPAMD_TESTDIR}/configs/file_shm_allow.conf
${MESSAGE}         ${RSPAMD_TESTDIR}/messages/spam_message.eml
${RSPAMD_SCOPE}    Suite
${RSPAMD_URL_TLD}  ${RSPAMD_TESTDIR}/../lua/unit/test_tld.dat
# Matches options.max_message in configs/file_shm_allow.conf
${MAX_MESSAGE}     ${65536}
${DENIED}          file and shm message sources are not allowed on this connection
${QUERY_DENIED}    file and shm message sources are not allowed as query arguments

*** Test Cases ***
File message source still works over TCP
  [Documentation]  Compatibility: with allow_file_and_shm_inputs = true the
  ...              historical by-reference behaviour is unchanged. The URL
  ...              only exists inside the referenced file.
  Scan File By Reference  ${BENIGN_FILE}
  ...  From=allowfile@example.net  Rcpt=allowfile-rcpt@example.net
  Expect Symbol  SIMPLE_TEST
  Expect URL  file-by-reference.example.net

File message source still works over TCP with an encoded name
  ${encoded} =  Encode Filename  ${BENIGN_FILE}
  Scan File By Reference  ${encoded}
  ...  From=allowenc@example.net  Rcpt=allowenc-rcpt@example.net
  Expect Symbol  SIMPLE_TEST
  Expect URL  file-by-reference.example.net

Path message source still works over TCP
  Scan File  /dev/null  Path=${BENIGN_FILE}
  ...  From=allowpath@example.net  Rcpt=allowpath-rcpt@example.net
  Expect Symbol  SIMPLE_TEST
  Expect URL  file-by-reference.example.net

Shm message source still works over TCP
  ${name}  ${path} =  Create Shm Payload  content=${SHM_MESSAGE}
  TRY
    Scan File  /dev/null  Shm=${name}
    ...  From=allowshm@example.net  Rcpt=allowshm-rcpt@example.net
    Expect Symbol  SIMPLE_TEST
    Expect URL  shm-by-reference.example.net
  FINALLY
    Remove Shm Payload  ${path}
  END

V3 file metadata still works over TCP
  ${meta} =  Create Dictionary  file=${BENIGN_FILE}
  Scan File V3  ${MESSAGE}  metadata=${meta}
  ...  From=allowv3file@example.net  Rcpt=allowv3file-rcpt@example.net
  Expect Symbol  SIMPLE_TEST
  Expect URL  file-by-reference.example.net

File query argument is refused where file inputs are allowed
  [Documentation]  A query string is all that a forged or redirected GET can
  ...              carry, so the privileged message sources are only ever taken
  ...              from real request headers, whatever the option says.
  @{result} =  HTTP Status And Reason  GET  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_NORMAL}
  ...  /checkv2?File=${BENIGN_FILE}
  Should Be Equal As Integers  ${result}[0]  400
  Should Contain  ${result}[1]  ${QUERY_DENIED}
  @{result} =  HTTP Status And Reason  GET  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_NORMAL}
  ...  /checkv2?path=${BENIGN_FILE}
  Should Be Equal As Integers  ${result}[0]  400
  Should Contain  ${result}[1]  ${QUERY_DENIED}
  @{result} =  HTTP Status And Reason  GET  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_NORMAL}
  ...  /checkv2?Shm=/rspamd-never-opened
  Should Be Equal As Integers  ${result}[0]  400
  Should Contain  ${result}[1]  ${QUERY_DENIED}

File query argument is refused by the controller
  @{result} =  HTTP Status And Reason  GET  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_CONTROLLER}
  ...  /checkv2?File=${BENIGN_FILE}
  Should Be Equal As Integers  ${result}[0]  400
  Should Contain  ${result}[1]  ${QUERY_DENIED}

Client settings cannot make the reply echo a referenced file
  [Documentation]  body_block makes the reply carry the message back once it
  ...              has been rewritten. The rewrite flag is rspamd's own to set:
  ...              a client asserting it through its settings would get the
  ...              content of any file it names read back to it.
  ${headers} =  Create Dictionary  File=${BENIGN_FILE}  Flags=body_block
  ...  Settings={"flags":["message_rewrite"]}
  @{result} =  HTTP With Headers  POST  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_NORMAL}
  ...  /checkv2  ${EMPTY}  ${headers}
  Should Be Equal As Integers  ${result}[0]  200
  ${body} =  Evaluate  $result[1].decode('utf-8', 'replace')
  Should Contain  ${body}  file-by-reference.example.net
  Should Not Contain  ${body}  for details
  Dictionary Should Not Contain Key  ${result}[2]  Message-Offset

Controller plugin endpoints take no File header over TCP
  [Documentation]  A plugin handler replies with what it derives from the
  ...              message, the selectors one with whatever a client supplied
  ...              selector extracts, so a referenced file would be read back.
  ${headers} =  Create Dictionary  File=${BENIGN_FILE}
  @{result} =  HTTP Status And Reason  POST  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_CONTROLLER}
  ...  /plugins/selectors/check_message?selector=words('raw')  x  ${headers}
  Should Be Equal As Integers  ${result}[0]  400
  Should Contain  ${result}[1]  ${DENIED}
  # The endpoint itself is there and works on an inline body
  ${data} =  Get Binary File  ${MESSAGE}
  @{result} =  HTTP Status And Reason  POST  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_CONTROLLER}
  ...  /plugins/selectors/check_message?selector=words('raw')  ${data}
  Should Be Equal As Integers  ${result}[0]  200

File larger than max_message is rejected
  [Documentation]  A by-reference file must obey the very same size limit as
  ...              an inline body. The legacy 5xx mapping applies here: this is
  ...              a protocol error, not the new client-error gate.
  ${body} =  Scan File Expect Error  /dev/null  503  File=${OVERSIZED_FILE}
  ...  From=allowbigfile@example.net  Rcpt=allowbigfile-rcpt@example.net
  Should Contain  ${body}  Too large file

Shm payload larger than max_message is rejected
  ${name}  ${path} =  Create Shm Payload  size=${OVERSIZED}
  TRY
    ${body} =  Scan File Expect Error  /dev/null  503  Shm=${name}
    ...  From=allowbigshm@example.net  Rcpt=allowbigshm-rcpt@example.net
    Should Contain  ${body}  too large
  FINALLY
    Remove Shm Payload  ${path}
  END

*** Keywords ***
File Shm Allow Setup
  Rspamd Setup
  ${oversized} =  Evaluate  ${MAX_MESSAGE} + 4096
  Set Suite Variable  ${OVERSIZED}  ${oversized}
  ${path} =  Write Readable File  ${RSPAMD_TMPDIR}/by-reference.eml
  ...  From: <byref@example.net>\nTo: <byref-rcpt@example.net>\nSubject: scanned by reference\n\nSee http://file-by-reference.example.net/ for details.\n
  Set Suite Variable  ${BENIGN_FILE}  ${path}
  ${big} =  Write Filler File  ${RSPAMD_TMPDIR}/oversized.eml  ${oversized}
  Set Suite Variable  ${OVERSIZED_FILE}  ${big}
  Set Suite Variable  ${SHM_MESSAGE}
  ...  From: <shmref@example.net>\nTo: <shmref-rcpt@example.net>\nSubject: scanned from shared memory\n\nSee http://shm-by-reference.example.net/ for details.\n

File Shm Allow Teardown
  Rspamd Teardown
