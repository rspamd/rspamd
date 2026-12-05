*** Settings ***
Documentation   The configuration of the merged suites with the aliases
...             module as it is shipped (no section of this suite's own, so
...             no address is rewritten), and then with the module switched
...             off. The merged suites themselves ask for the rewrite.
Suite Setup     Rspamd Setup
Suite Teardown  Rspamd Teardown
Library         ${RSPAMD_TESTDIR}/lib/rspamd.py
Resource        ${RSPAMD_TESTDIR}/lib/rspamd.robot
Variables       ${RSPAMD_TESTDIR}/lib/vars.py

*** Variables ***
${CONFIG}                         ${RSPAMD_TESTDIR}/configs/merged.conf
${FWD_CPANEL}                     ${RSPAMD_TESTDIR}/messages/fwd_cpanel.eml
${FWD_GENERIC}                    ${RSPAMD_TESTDIR}/messages/fwd_generic.eml
${FWD_SERVICES}                   ${RSPAMD_TESTDIR}/messages/fwd_services.eml
${GOOGLEMAIL}                     ${RSPAMD_TESTDIR}/messages/aliases_googlemail.eml
${MESSAGE}                        ${RSPAMD_TESTDIR}/messages/spam_message.eml
${PLUS_MESSAGE}                   ${RSPAMD_TESTDIR}/messages/aliases_plus.eml
${RSPAMD_ALIASES_MODE}            default
${RSPAMD_EXTERNAL_RELAY_ENABLED}  false
${RSPAMD_SCOPE}                   Suite

*** Test Cases ***
# The module as it is shipped: ADDR_VIEW shows the addresses as a rule sees
# them when it asks for no flavour

DEFAULT - NOTHING IS REWRITTEN
  [Documentation]  A tagged recipient, a dotted and tagged gmail sender: the
  ...  envelope and the headers are what was received
  Scan File  ${PLUS_MESSAGE}
  ...  From=first.last+promo@gmail.com
  ...  Rcpt=user+tag@example.com
  Expect Symbol With Exact Options  ADDR_VIEW
  ...  smtp_from=first.last+promo@gmail.com
  ...  smtp_rcpt=user+tag@example.com
  ...  mime_from=sender@external.com
  ...  mime_rcpt=user+tag@example.com
  Expect Symbol With Exact Options  TEST_RCPT  user+tag@example.com
  Do Not Expect Symbol  ALIAS_RESOLVED
  # The tags are still told
  Expect Symbol With Exact Options  TAGGED_FROM  promo
  Expect Symbol With Exact Options  TAGGED_RCPT  tag

DEFAULT - THE FROM HEADER IS NOT REWRITTEN
  [Documentation]  The dots of a googlemail local part stay (the rewrite
  ...  drops them, see 360_aliases)
  Scan File  ${GOOGLEMAIL}
  ...  From=sender-gm@external.example
  ...  Rcpt=user@example.com
  Expect Symbol With Exact Options  GET_FROM  First Last,first.last@googlemail.com,first.last,googlemail.com
  Expect Symbol With Option  ADDR_VIEW  mime_from=first.last@googlemail.com
  Do Not Expect Symbol  ALIAS_RESOLVED
  Do Not Expect Symbol  TAGGED_FROM

DEFAULT - SPF AND DMARC OF A TAGGED SENDER
  [Documentation]  The envelope sender that SPF and DMARC are given is the
  ...  one that came
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/fail_none.eml
  ...  IP=8.8.4.4
  ...  From=foo+tag@spf.cacophony.za.org
  ...  Rcpt=spf-user+box@example.com
  Expect Symbol  R_SPF_ALLOW
  Expect Symbol  DMARC_POLICY_ALLOW
  Expect Symbol With Option  ADDR_VIEW  smtp_from=foo+tag@spf.cacophony.za.org
  Expect Symbol With Option  ADDR_VIEW  smtp_rcpt=spf-user+box@example.com
  Nothing Is Rewritten
  Expect Symbol With Exact Options  TAGGED_FROM  tag
  Expect Symbol With Exact Options  TAGGED_RCPT  box

DEFAULT - DKIM AND DMARC WITH A TAGGED RECIPIENT
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/pass_none.eml
  ...  From=foo@cacophony.za.org
  ...  Rcpt=dkim-user+box@example.com
  Expect Symbol  R_DKIM_ALLOW
  Expect Symbol  DMARC_POLICY_ALLOW
  Expect Symbol With Option  ADDR_VIEW  mime_from=foo@cacophony.za.org
  Nothing Is Rewritten

DEFAULT - THE LANE IS INBOUND WITHOUT A CREDENTIAL
  [Documentation]  No list of local domains, no identity section: LOCAL_INBOUND
  ...  and LOCAL_OUTBOUND are the lane of the scan identity
  Scan File  ${MESSAGE}
  ...  From=lane-sender@external.example
  ...  Rcpt=lane-user@example.com
  ...  IP=127.0.0.1
  Expect Symbol  LOCAL_INBOUND
  Do Not Expect Symbol  LOCAL_OUTBOUND

DEFAULT - THE LANE IS OUTBOUND FOR AN AUTHENTICATED SENDER
  Scan File  ${MESSAGE}
  ...  From=lane-user@example.com
  ...  Rcpt=lane-rcpt@external.example
  ...  User=lane-user@example.com
  Expect Symbol  LOCAL_OUTBOUND
  Do Not Expect Symbol  LOCAL_INBOUND

DEFAULT - FORWARDING IS DETECTED
  [Documentation]  The detectors are a module of their own, enabled by default
  Scan File  ${MESSAGE}
  ...  From=someone+caf_=target=example.com@gmail.com
  ...  Rcpt=target@example.com
  Expect Symbol With Exact Options  FWD_GOOGLE  someone@gmail.com

DEFAULT - FORWARDING EXCUSES A FORGED SENDER
  [Documentation]  The composites over the group `forwarding` work: the
  ...  envelope sender is not the one of the From header, but it is an SRS
  ...  address
  Scan File  ${FWD_GENERIC}
  ...  From=SRS0=x1y2=ab=example.com=srsdefault@forwarder.example
  ...  Rcpt=srsdefault@example.com
  Expect Symbol  FWD_SRS
  Expect Symbol  FORGED_SENDER_FORWARDING

# Alias tables with no opt-in: what an installation that has them gets
# after an upgrade

TABLES - NOTHING IS REWRITTEN WITHOUT THE OPT-IN
  [Setup]  Restart Rspamd With Aliases  tables
  # postmaster is a Unix alias, contact@ a virtual one, see 360_aliases
  Scan File  ${MESSAGE}
  ...  From=sender+tag@external.example
  ...  Rcpt=postmaster@example.com
  Expect Symbol With Option  ADDR_VIEW  smtp_rcpt=postmaster@example.com
  Expect Symbol With Option  ADDR_VIEW  smtp_from=sender+tag@external.example
  Nothing Is Rewritten
  Do Not Expect Symbol  ALIAS_RESOLVED
  Expect Symbol With Exact Options  TAGGED_FROM  tag
  Scan File  ${MESSAGE}
  ...  From=sender@external.example
  ...  Rcpt=contact@example.com
  Expect Symbol With Option  ADDR_VIEW  smtp_rcpt=contact@example.com
  Nothing Is Rewritten
  Do Not Expect Symbol  ALIAS_RESOLVED

TABLES - THE OPERATOR IS TOLD
  Rspamd Log Should Contain  alias tables are configured, but addresses are not rewritten

# The opt-in with the virtual aliases in a map

MAP - VIRTUAL ALIASES FROM A MAP
  [Documentation]  contact@ is a virtual alias of support@, which is a Unix
  ...  alias (a file) with two targets: the first one is taken
  [Setup]  Restart Rspamd With Aliases  map
  Wait Until Keyword Succeeds  30x  1s  Virtual Alias Is Resolved

MAP - AN ADDRESS THAT THE MAP DOES NOT HAVE
  Scan File  ${MESSAGE}
  ...  From=sender@external.example
  ...  Rcpt=nobody-here@example.com
  Expect Symbol With Option  ADDR_VIEW  smtp_rcpt=nobody-here@example.com
  Do Not Expect Symbol  ALIAS_RESOLVED

# The module switched off: the detectors do not need it

DISABLED - THE ALIASES MODULE IS OFF
  [Setup]  Restart Rspamd With Aliases  disabled
  Scan File  ${MESSAGE}
  ...  From=sender+tag@external.example
  ...  Rcpt=user+tag@example.com
  Do Not Expect Symbol  TAGGED_RCPT
  Do Not Expect Symbol  TAGGED_FROM
  Do Not Expect Symbol  LOCAL_INBOUND
  Do Not Expect Symbol  ALIAS_RESOLVED

DISABLED - FWD_GOOGLE
  Scan File  ${MESSAGE}
  ...  From=someone+caf_=target=example.com@gmail.com
  ...  Rcpt=target@example.com
  Expect Symbol With Exact Options  FWD_GOOGLE  someone@gmail.com

DISABLED - FWD_YANDEX
  Scan File  ${FWD_SERVICES}
  ...  From=sender@origin.example
  ...  Rcpt=yandex-target@example.com
  ...  Hostname=forward101.mail.yandex.ru
  Expect Symbol  FWD_YANDEX
  Do Not Expect Symbol  FWD_MAILRU
  Do Not Expect Symbol  FWD_SIEVE

DISABLED - FWD_MAILRU
  Scan File  ${FWD_SERVICES}
  ...  From=sender@origin.example
  ...  Rcpt=mailru-target@example.com
  ...  Hostname=fwd17.mail.ru
  Expect Symbol  FWD_MAILRU
  Do Not Expect Symbol  FWD_YANDEX
  Do Not Expect Symbol  FWD_SIEVE

DISABLED - FWD_SRS
  Scan File  ${MESSAGE}
  ...  From=SRS0=x1y2=ab=example.com=srstarget@forwarder.example
  ...  Rcpt=srstarget@example.com
  Expect Symbol  FWD_SRS
  Do Not Expect Symbol  FWD_SIEVE
  Do Not Expect Symbol  FWD_CPANEL

DISABLED - FWD_SRS WITH A HYPHEN
  [Documentation]  The recipient is compared as it is written: a hyphen or
  ...  a percent sign in it is not a part of a Lua pattern
  Scan File  ${MESSAGE}
  ...  From=SRS0=x1y2=ab=my-domain.example=srs-box@forwarder.example
  ...  Rcpt=srs-box@my-domain.example
  Expect Symbol  FWD_SRS
  Scan File  ${MESSAGE}
  ...  From=SRS0=x1y2=ab=my-domain.example=srs-box%@forwarder.example
  ...  Rcpt=srs-box%@my-domain.example
  Expect Symbol  FWD_SRS

DISABLED - FWD_SIEVE
  [Documentation]  An SRS sender that does not name the recipient, and the
  ...  header of a Sieve redirect
  Scan File  ${FWD_SERVICES}
  ...  From=SRS0=x1y2=ab=origin.example=sender@forwarder.example
  ...  Rcpt=sieve-target@example.com
  Expect Symbol  FWD_SIEVE
  Do Not Expect Symbol  FWD_SRS
  Do Not Expect Symbol  FWD_CPANEL

DISABLED - FWD_CPANEL
  Scan File  ${FWD_CPANEL}
  ...  From=SRS0=x1y2=ab=origin.example=sender@forwarder.example
  ...  Rcpt=cpanel-target@example.com
  Expect Symbol  FWD_CPANEL
  Do Not Expect Symbol  FWD_SRS
  Do Not Expect Symbol  FWD_SIEVE

DISABLED - FORWARDED
  [Documentation]  The generic detector: a Received header that was written
  ...  for another recipient than the one of the envelope
  Scan File  ${FWD_GENERIC}
  ...  From=sender@origin.example
  ...  Rcpt=generic-target@example.com
  Expect Symbol With Exact Options  FORWARDED  first-hop@forwarder.example

DISABLED - NOT FORWARDED
  [Documentation]  The same message to the recipient of its Received header
  Scan File  ${FWD_GENERIC}
  ...  From=sender@origin.example
  ...  Rcpt=first-hop@forwarder.example
  Do Not Expect Symbol  FORWARDED
  Do Not Expect Symbol  FWD_SRS
  Do Not Expect Symbol  FWD_GOOGLE

DISABLED - FORWARDING EXCUSES A FORGED SENDER
  Scan File  ${FWD_GENERIC}
  ...  From=SRS0=x1y2=ab=example.com=srsdisabled@forwarder.example
  ...  Rcpt=srsdisabled@example.com
  Expect Symbol  FWD_SRS
  Expect Symbol  FORGED_SENDER_FORWARDING

DISABLED - FORWARDING EXCUSES FORGED RECIPIENTS
  [Documentation]  The recipient of the envelope is not in the To header
  Scan File  ${FWD_GENERIC}
  ...  From=sender@origin.example
  ...  Rcpt=forged-rcpt-target@example.com
  Expect Symbol  FORWARDED
  Expect Symbol  FORGED_RECIPIENTS_FORWARDING

*** Keywords ***
Nothing Is Rewritten
  [Documentation]  ADDR_VIEW has a `rewritten=<kind>` option for every kind
  ...  of address whose default view is not what was received
  Expect Symbol  ADDR_VIEW
  FOR  ${kind}  IN  smtp_from  smtp_rcpt  mime_from  mime_rcpt
    Do Not Expect Symbol With Option  ADDR_VIEW  rewritten=${kind}
  END

Virtual Alias Is Resolved
  Scan File  ${MESSAGE}
  ...  From=sender@external.example
  ...  Rcpt=contact@example.com
  Expect Symbol  ALIAS_RESOLVED
  Expect Symbol With Option  ADDR_VIEW  smtp_rcpt=user1@example.com
  Expect Symbol With Option  ADDR_VIEW  rewritten=smtp_rcpt

Rspamd Log Should Contain
  [Arguments]  ${text}
  ${log} =  Get File  ${RSPAMD_TMPDIR}/rspamd.log  encoding_errors=ignore
  Should Contain  ${log}  ${text}  msg=no '${text}' in rspamd.log  values=false

Restart Rspamd With Aliases
  [Documentation]  The same configuration with the aliases module in another
  ...  mode: `default` (as shipped), `tables`, `map`, `disabled` (see
  ...  merged-local.conf), or anything else for the rewrite that the merged
  ...  suites ask for
  [Arguments]  ${mode}
  Rspamd Teardown
  Set Suite Variable  ${RSPAMD_ALIASES_MODE}  ${mode}
  Rspamd Setup
