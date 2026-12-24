*** Settings ***
Suite Setup     Rspamd Setup
Suite Teardown  Rspamd Teardown
Library         ${RSPAMD_TESTDIR}/lib/rspamd.py
Resource        ${RSPAMD_TESTDIR}/lib/rspamd.robot
Variables       ${RSPAMD_TESTDIR}/lib/vars.py

*** Variables ***
${CONFIG}        ${RSPAMD_TESTDIR}/configs/fuzzy-shared-cache.conf
${RSPAMD_SCOPE}  Suite
# Sizes of a command, of its shingles and of the encryption header
${CMD}           76
${SHINGLES}      256
${HEADER}        84

*** Test Cases ***
Rules Do Not Reuse Hashes Of Other Rules For A Short Text
  ${rules} =  Scan And Get Hashes  Some short text
  Should Be Equal  ${rules}[DIRECT][0]  ${rules}[COMMON][0]
  Should Be Equal  ${rules}[NO_SHARE][0]  ${rules}[COMMON][0]
  Should Be Equal  ${rules}[PLAIN][0]  ${rules}[COMMON][0]
  Should Not Be Equal  ${rules}[OTHER_KEY][0]  ${rules}[COMMON][0]
  Should Not Be Equal  ${rules}[NO_SUBJECT][0]  ${rules}[COMMON][0]
  Should Not Be Equal  ${rules}[NO_SUBJECT][0]  ${rules}[OTHER_KEY][0]

Rules Do Not Reuse Hashes Of Other Rules For A Long Text
  ${text} =  Evaluate  ' '.join('word%d' % i for i in range(100))
  ${rules} =  Scan And Get Hashes  ${text}
  Should Be Equal  ${rules}[NO_SUBJECT][0]  ${rules}[COMMON][0]
  Should Be Equal  ${rules}[NO_SHARE][0]  ${rules}[COMMON][0]
  Should Be Equal  ${rules}[PLAIN][0]  ${rules}[COMMON][0]
  Should Not Be Equal  ${rules}[DIRECT][0]  ${rules}[COMMON][0]
  Should Not Be Equal  ${rules}[OTHER_KEY][0]  ${rules}[COMMON][0]

Sender Data Is Sent Only By The Rules That Share It
  ${text} =  Evaluate  ' '.join('word%d' % i for i in range(100))
  ${rules} =  Scan And Get Hashes  ${text}
  Should Be True  ${rules}[DIRECT][1] > ${HEADER} + ${CMD}
  Should Be True  ${rules}[COMMON][1] > ${HEADER} + ${CMD} + ${SHINGLES}
  Should Be True  ${rules}[NO_SHARE][1] == ${HEADER} + ${CMD} + ${SHINGLES}
  Should Be True  ${rules}[PLAIN][1] == ${CMD} + ${SHINGLES}

*** Keywords ***
Scan And Get Hashes
  [Arguments]  ${text}
  ${message} =  Catenate  SEPARATOR=\n
  ...  From: <foo@example.com>
  ...  To: <bar@example.net>
  ...  Subject: hello there
  ...  Content-Type: text/plain
  ...  ${EMPTY}
  ...  ${text}
  ${path} =  Set Variable  ${RSPAMD_TMPDIR}/message.eml
  Create File  ${path}  ${message}
  Scan File  ${path}  IP=8.8.8.8  From=foo@example.com
  Expect Symbol  FUZZY_SHARED_CACHE
  ${options} =  Set Variable  ${SCAN_RESULT}[symbols][FUZZY_SHARED_CACHE][options]
  ${rules} =  Evaluate  {o.split(':')[0]: o.split(':')[1:] for o in $options}
  RETURN  ${rules}
