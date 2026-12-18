*** Settings ***
Documentation   The `from` and `to` keys of rate limits are canonical
...             mailboxes: a tag or the letter case does not give a sender or
...             a recipient a bucket of its own.
Suite Setup     Rspamd Redis Setup
Suite Teardown  Rspamd Redis Teardown
Library         ${RSPAMD_TESTDIR}/lib/rspamd.py
Resource        ${RSPAMD_TESTDIR}/lib/rspamd.robot
Variables       ${RSPAMD_TESTDIR}/lib/vars.py

*** Variables ***
${CONFIG}               ${RSPAMD_TESTDIR}/configs/ratelimit_canonical.conf
${MESSAGE}              ${RSPAMD_TESTDIR}/messages/zip.eml
${REDIS_SCOPE}          Suite
${RSPAMD_SCOPE}         Suite
${RSPAMD_URL_TLD}       ${RSPAMD_TESTDIR}/../lua/unit/test_tld.dat
${SETTINGS_RATELIMIT}   {symbols_enabled = [RATELIMIT_CHECK, RATELIMIT_UPDATE]}

*** Test Cases ***
FROM - TAGGED FORMS SHARE ONE BUCKET
  [Documentation]  Three forms of one sender, each to another recipient: the
  ...  bucket of two is full at the third message
  Limited Scan  Sender+one@Example.net  first@rcpt.example
  Expect Action  no action
  Limited Scan  sender+two@example.net  second@rcpt.example
  Expect Action  no action
  Limited Scan  SENDER@example.net  third@rcpt.example
  Expect Action  soft reject

FROM - ANOTHER SENDER HAS ITS OWN BUCKET
  Limited Scan  sender2@example.net  fourth@rcpt.example
  Expect Action  no action

TO - TAGGED FORMS SHARE ONE BUCKET
  [Documentation]  Three senders to three forms of one recipient
  Limited Scan  a@senders.example  Rcpt+one@Example.org
  Expect Action  no action
  Limited Scan  b@senders.example  rcpt+two@example.org
  Expect Action  no action
  Limited Scan  c@senders.example  RCPT@example.org
  Expect Action  soft reject

TO - ANOTHER RECIPIENT HAS ITS OWN BUCKET
  Limited Scan  d@senders.example  rcpt2@example.org
  Expect Action  no action

*** Keywords ***
Limited Scan
  [Arguments]  ${from}  ${rcpt}
  Scan File  ${MESSAGE}
  ...  From=${from}
  ...  IP=1.1.1.1
  ...  Settings=${SETTINGS_RATELIMIT}
  ...  Rcpt=${rcpt}
