*** Settings ***
Suite Setup     Rspamd Redis Setup
Suite Teardown  Rspamd Redis Teardown
Resource        lib.robot

*** Variables ***
${RSPAMD_REDIS_SERVER}    ${RSPAMD_REDIS_ADDR}:${RSPAMD_REDIS_PORT}
${RSPAMD_STATS_PER_USER}  true

*** Test Cases ***
Learn
  Learn Test  test@example.com

Relearn
  Relearn Test  test@example.com

Dump User Statistics
  Learn  other@example.com  spam  ${MESSAGE_SPAM}
  ${all} =  Statistics Dump  dump
  Should Contain  ${all.stdout}  "RStest@example.com":
  Should Contain  ${all.stdout}  "RSother@example.com":
  ${result} =  Statistics Dump  dump  --user  test@example.com
  Should Contain  ${result.stdout}  "BAYES_SPAM_keys": ["RStest@example.com"]
  Should Contain  ${result.stdout}  "RStest@example.com_
  Should Not Contain  ${result.stdout}  RSother@example.com

Tagged And Plain Forms Are One User
  [Documentation]  The principal recipient is canonical for a learn request
  ...  and for a scan: a tag and the letter case make no second user
  Learn  Tagged+Folder@Example.COM  spam  ${MESSAGE_SPAM}
  Learn  tagged@example.com  ham  ${MESSAGE_HAM}
  Scan File  ${MESSAGE_SPAM}  Deliver-To=tagged+other@example.com
  Expect Symbol  BAYES_SPAM
  Scan File  ${MESSAGE_SPAM}  Rcpt=TAGGED@example.com
  Expect Symbol  BAYES_SPAM
  ${all} =  Statistics Dump  dump
  Should Contain  ${all.stdout}  "RStagged@example.com":
  Should Not Contain  ${all.stdout}  RStagged+
  Should Not Contain  ${all.stdout}  RSTagged

A To Header Names The User Of A Learn Request
  [Documentation]  A learn request with no envelope recipient and no
  ...  Deliver-To (the WebUI, `rspamc learn_ham` with no `-r` or `-d`) of a
  ...  message that has no Delivered-To header teaches the key of the first
  ...  recipient of the message headers, not the shared key, and a scan for
  ...  that user reads the same key
  # ham.eml has `To: user@example.com`; its Delivered-To header would go
  # before that, see the next case
  ${message} =  Ham Message With Headers  ham-to.eml  ${EMPTY}  user@example.com
  Learn  ${EMPTY}  ham  ${message}
  ${learns} =  Redis Reply  HGET  RSuser@example.com  learns_ham
  Should Be Equal As Strings  ${learns}  1
  ${users} =  Redis Reply  SMEMBERS  BAYES_HAM_keys
  Should Contain  ${users}  RSuser@example.com
  # The key that no user has got nothing
  ${exists} =  Redis Reply  EXISTS  RS
  Should Be Equal As Strings  ${exists}  0
  Learn  user@example.com  spam  ${MESSAGE_SPAM}
  # The envelope names the user, in a tagged form
  Scan File  ${message}  Rcpt=User+tag@Example.COM
  Expect Symbol  BAYES_HAM
  # A scan with no recipient but that header is for the same user
  Scan File  ${message}
  Expect Symbol  BAYES_HAM
  # The envelope goes first: another user has no statistics
  Scan File  ${message}  Rcpt=nobody@example.com
  Do Not Expect Symbol  BAYES_HAM

A Delivered-To Header Names The Mailbox Of A Learn Request
  [Documentation]  A message that is taken from a mailbox carries the
  ...  Delivered-To of that mailbox, and its To header may name a list. A
  ...  learn request with no Deliver-To teaches the key of the mailbox, not
  ...  of the list, and a scan of such a message reads that key
  ${message} =  Ham Message With Headers  ham-delivered.eml
  ...  MailBox+Folder@Example.NET  list@lists.example.net
  Learn  ${EMPTY}  ham  ${message}
  ${learns} =  Redis Reply  HGET  RSmailbox@example.net  learns_ham
  Should Be Equal As Strings  ${learns}  1
  ${users} =  Redis Reply  SMEMBERS  BAYES_HAM_keys
  Should Contain  ${users}  RSmailbox@example.net
  # Neither the list nor the key that no user has got anything
  ${exists} =  Redis Reply  EXISTS  RSlist@lists.example.net  RS
  Should Be Equal As Strings  ${exists}  0
  Learn  mailbox@example.net  spam  ${MESSAGE_SPAM}
  # The envelope names the mailbox, in a tagged form
  Scan File  ${message}  Rcpt=Mailbox+tag@Example.NET
  Expect Symbol  BAYES_HAM
  # A scan with no recipient goes the way of the learn request
  Scan File  ${message}
  Expect Symbol  BAYES_HAM

A Delivered-To Header Goes Before The Envelope Recipient Of A Scan
  [Documentation]  The Delivered-To header of a message names the user of
  ...  its scan also when the request has an envelope recipient, as it
  ...  always did. Only a Deliver-To of the request goes before the header,
  ...  and a message with no such header is for its envelope recipient
  ${message} =  Ham Message With Headers  ham-delivered-scan.eml
  ...  Scan.Box+Folder@Example.NET  list@lists.example.net
  ${plain} =  Ham Message With Headers  ham-plain-scan.eml  ${EMPTY}  list@lists.example.net
  Learn  scan.box@example.net  ham  ${message}
  Learn  scan.box@example.net  spam  ${MESSAGE_SPAM}
  # What was learned for the mailbox is read by a scan for somebody else
  Scan File  ${message}  Rcpt=nobody@example.com
  Expect Symbol  BAYES_HAM
  Scan File  ${message}  Rcpt=list@lists.example.net
  Expect Symbol  BAYES_HAM
  # The same message with no such header: the envelope recipient it is
  Scan File  ${plain}  Rcpt=nobody@example.com
  Do Not Expect Symbol  BAYES_HAM
  Scan File  ${plain}  Rcpt=Scan.Box+tag@Example.NET
  Expect Symbol  BAYES_HAM
  # A Deliver-To of the request names the user, whatever the header says
  Scan File  ${message}  Deliver-To=nobody@example.com  Rcpt=scan.box@example.net
  Do Not Expect Symbol  BAYES_HAM
  Scan File  ${message}  Deliver-To=nobody@example.com
  Do Not Expect Symbol  BAYES_HAM
  Scan File  ${plain}  Deliver-To=scan.box+x@example.net  Rcpt=nobody@example.com
  Expect Symbol  BAYES_HAM

A Delivered-To Header Goes Before The Envelope Recipient Of A Learn Request
  [Documentation]  `rspamc learn_ham -r somebody` of a message that carries a
  ...  Delivered-To header teaches the key of the mailbox of the header, and
  ...  `-d somebody` (the Deliver-To of the request) teaches the key of
  ...  somebody
  ${message} =  Ham Message With Headers  ham-delivered-learn.eml
  ...  Second.Box+Folder@Example.NET  list@lists.example.net
  ${result} =  Learn For Recipient  Envelope+x@Example.ORG  ham  ${message}
  Check Rspamc  ${result}
  ${learns} =  Redis Reply  HGET  RSsecond.box@example.net  learns_ham
  Should Be Equal As Strings  ${learns}  1
  ${exists} =  Redis Reply  EXISTS  RSenvelope@example.org  RSlist@lists.example.net
  Should Be Equal As Strings  ${exists}  0
  # A message with no such header goes to the envelope recipient
  ${plain} =  Ham Message With Headers  ham-plain-learn.eml  ${EMPTY}  list@lists.example.net
  ${result} =  Learn For Recipient  Envelope+x@Example.ORG  ham  ${plain}
  Check Rspamc  ${result}
  ${learns} =  Redis Reply  HGET  RSenvelope@example.org  learns_ham
  Should Be Equal As Strings  ${learns}  1
  # And the Deliver-To of the request goes before the header
  Learn  Asked+y@Example.ORG  ham  ${message}
  ${learns} =  Redis Reply  HGET  RSasked@example.org  learns_ham
  Should Be Equal As Strings  ${learns}  1
  ${learns} =  Redis Reply  HGET  RSsecond.box@example.net  learns_ham
  Should Be Equal As Strings  ${learns}  1

*** Keywords ***
Ham Message With Headers
  [Documentation]  A copy of the ham message with these Delivered-To and To
  ...  headers; with no Delivered-To the copy has no such header at all
  [Arguments]  ${name}  ${delivered_to}  ${to}
  ${text} =  Get File  ${MESSAGE_HAM}
  IF  "${delivered_to}"
    ${text} =  Replace String Using Regexp  ${text}  (?m)^Delivered-To:.*$
    ...  Delivered-To: ${delivered_to}
  ELSE
    ${text} =  Replace String Using Regexp  ${text}  (?m)^Delivered-To:.*\n  ${EMPTY}
  END
  ${text} =  Replace String Using Regexp  ${text}  (?m)^To:.*$  To: ${to}
  Should Not Contain  ${text}  Delivered-To: cfrg@ietfa.amsl.com
  Create File  ${RSPAMD_TMPDIR}/${name}  ${text}
  RETURN  ${RSPAMD_TMPDIR}/${name}
