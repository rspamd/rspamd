*** Settings ***
Documentation   The replies and known_senders modules store and compare
...             mailboxes in their canonical form: a tagged and a plain form
...             of one mailbox meet. The aliases module is as it is shipped
...             here: no address is rewritten.
Suite Setup     Rspamd Redis Setup
Suite Teardown  Rspamd Redis Teardown
Library         Process
Library         ${RSPAMD_TESTDIR}/lib/rspamd.py
Resource        ${RSPAMD_TESTDIR}/lib/rspamd.robot
Variables       ${RSPAMD_TESTDIR}/lib/vars.py

*** Variables ***
${CONFIG}               ${RSPAMD_TESTDIR}/configs/known_senders.conf
${MESSAGES}             ${RSPAMD_TESTDIR}/messages
${REDIS_SCOPE}          Suite
${RSPAMD_ALIASES_MODE}  default
${RSPAMD_SCOPE}         Suite
${SETTINGS_KNOWN}       {symbols_enabled = [KNOWN_SENDER]}
${SETTINGS_INC}         {symbols_enabled = [INC_MAIL_KNOWN_GLOBALLY, INC_MAIL_KNOWN_LOCALLY]}
${SETTINGS_REPLIES}     {symbols_enabled = [REPLIES_CHECK, REPLIES_SET, REPLY]}

*** Test Cases ***
REPLY - TWO TAGGED FORMS OF ONE MAILBOX MEET
  [Documentation]  The message was sent from `OurUser+News@Example.ORG`, the
  ...  reply comes to `ouruser+other@example.org`: neither is the plain form
  Scan File  ${MESSAGES}/canon_sent.eml  IP=8.8.8.8  User=ouruser@example.org
  ...  From=OurUser+News@Example.ORG  Rcpt=partner@partner.example
  ...  Settings=${SETTINGS_REPLIES}
  Do Not Expect Symbol  REPLY
  Scan File  ${MESSAGES}/canon_reply.eml  IP=8.8.8.8
  ...  From=Partner+x@Partner.example  Rcpt=ouruser+other@example.org
  ...  Settings=${SETTINGS_REPLIES}
  Expect Symbol  REPLY
  # Nothing was rewritten to get there
  Do Not Expect Symbol  ALIAS_RESOLVED

REPLY - ANOTHER MAILBOX DOES NOT MEET
  Scan File  ${MESSAGES}/canon_reply.eml  IP=8.8.8.8
  ...  From=Partner+x@Partner.example  Rcpt=ouruser2@example.org
  ...  Settings=${SETTINGS_REPLIES}
  Do Not Expect Symbol  REPLY

REPLY - THE SETS HOLD CANONICAL FORMS
  [Documentation]  The recipients of the reply are stored as members of the
  ...  set of all replies: in the form that is looked up later
  ${score} =  Wait Until Keyword Succeeds  30x  1s  Global Replies Score  ouruser@example.org
  ${tagged} =  Redis Command  ZSCORE  ${GLOBAL_KEY}  ouruser+other@example.org
  Should Be Empty  ${tagged}

KNOWN LOCALLY - THE SENDER AND THE RECIPIENT IN OTHER FORMS
  [Documentation]  `Partner+x@` has replied to `ouruser+other@`; the next
  ...  message is from `partner+y@` to `OurUser+z@`
  Scan File  ${MESSAGES}/canon_next.eml  IP=8.8.8.8
  ...  From=partner+y@partner.example  Rcpt=OurUser+z@Example.org
  ...  Settings=${SETTINGS_INC}
  Expect Symbol  INC_MAIL_KNOWN_LOCALLY

KNOWN LOCALLY - ANOTHER RECIPIENT IS NOT KNOWN
  Scan File  ${MESSAGES}/canon_next.eml  IP=8.8.8.8
  ...  From=partner+y@partner.example  Rcpt=stranger@example.org
  ...  Settings=${SETTINGS_INC}
  Do Not Expect Symbol  INC_MAIL_KNOWN_LOCALLY

KNOWN GLOBALLY - A TAGGED FORM OF A STORED MAILBOX
  Scan File  ${MESSAGES}/canon_from_user.eml  IP=8.8.8.8
  ...  Rcpt=someone@partner.example
  ...  Settings=${SETTINGS_INC}
  Expect Symbol  INC_MAIL_KNOWN_GLOBALLY

KNOWN SENDER - A TAGGED AND A PLAIN FORM ARE ONE SENDER
  Scan File  ${MESSAGES}/canon_known_a.eml  Settings=${SETTINGS_KNOWN}
  Expect Symbol  UNKNOWN_SENDER
  Do Not Expect Symbol  KNOWN_SENDER
  Scan File  ${MESSAGES}/canon_known_b.eml  Settings=${SETTINGS_KNOWN}
  Expect Symbol  KNOWN_SENDER
  Do Not Expect Symbol  UNKNOWN_SENDER
  # The envelope sender in a third form is the same key, not a second one
  Scan File  ${MESSAGES}/canon_known_b.eml  From=KNOWNGUY+c@example.com
  ...  Settings=${SETTINGS_KNOWN}
  Expect Symbol  KNOWN_SENDER
  Do Not Expect Symbol  UNKNOWN_SENDER
  ${key} =  Evaluate  hashlib.md5(b'knownguy@example.com').hexdigest()  modules=hashlib
  ${score} =  Redis Command  ZSCORE  rs_known_senders  ${key}
  Should Not Be Empty  ${score}
  ${members} =  Redis Command  ZCARD  rs_known_senders
  Should Be Equal As Integers  ${members}  1

*** Keywords ***
Redis Command
  [Arguments]  @{args}
  ${result} =  Run Process  redis-cli  -h  ${RSPAMD_REDIS_ADDR}  -p  ${RSPAMD_REDIS_PORT}  @{args}
  Log  ${result.stdout}
  Should Be Equal As Integers  ${result.rc}  0
  RETURN  ${result.stdout}

Global Replies Score
  [Documentation]  The score of a member of the set of all replies; the key
  ...  of the set is found by its prefix
  [Arguments]  ${member}
  ${key} =  Redis Command  --scan  --pattern  rsrk*
  Should Not Be Empty  ${key}
  Set Suite Variable  ${GLOBAL_KEY}  ${key}
  ${score} =  Redis Command  ZSCORE  ${key}  ${member}
  Should Not Be Empty  ${score}
  RETURN  ${score}
