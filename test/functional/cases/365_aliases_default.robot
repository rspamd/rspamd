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
${MESSAGE}                        ${RSPAMD_TESTDIR}/messages/spam_message.eml
${RSPAMD_ALIASES_MODE}            default
${RSPAMD_EXTERNAL_RELAY_ENABLED}  false
${RSPAMD_SCOPE}                   Suite

*** Test Cases ***
# The module as it is shipped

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
Restart Rspamd With Aliases
  [Documentation]  The same configuration with the aliases module in another
  ...  mode: `default` (as shipped), `disabled`, or anything else for the
  ...  rewrite that the merged suites ask for
  [Arguments]  ${mode}
  Rspamd Teardown
  Set Suite Variable  ${RSPAMD_ALIASES_MODE}  ${mode}
  Rspamd Setup
