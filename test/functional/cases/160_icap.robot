*** Settings ***
Documentation   The icap scanner sends extra headers to an F-Secure server:
...             X-Rcpt-To with the recipient and X-Mail-From with the sender.
...             The dummy server echoes both in its X-Virus-ID reply.
Suite Setup     Rspamd Setup
Suite Teardown  Rspamd Teardown
Library         Process
Library         ${RSPAMD_TESTDIR}/lib/rspamd.py
Resource        ${RSPAMD_TESTDIR}/lib/rspamd.robot
Variables       ${RSPAMD_TESTDIR}/lib/vars.py

*** Variables ***
${CONFIG}          ${RSPAMD_TESTDIR}/configs/icap.conf
${MESSAGE}         ${RSPAMD_TESTDIR}/messages/spam_message.eml
${RSPAMD_SCOPE}    Suite
${RSPAMD_URL_TLD}  ${RSPAMD_TESTDIR}/../lua/unit/test_tld.dat

*** Test Cases ***
F-SECURE GETS THE SENDER AND THE RECIPIENT
  ${process} =  Run Dummy Icap
  Scan File  ${MESSAGE}  IP=192.0.2.30
  ...  From=icap-sender@example.net  Rcpt=icap-rcpt@example.org
  Expect Symbol With Exact Options  ICAP_VIRUS
  ...  mail-from=icap-sender@example.net  rcpt-to=icap-rcpt@example.org
  [Teardown]  Terminate Process  ${process}

F-SECURE GETS NO SENDER FOR A NULL SENDER
  ${process} =  Run Dummy Icap
  Scan File  ${MESSAGE}  IP=192.0.2.31
  ...  From=<>  Rcpt=icap-bounce@example.org
  Expect Symbol With Exact Options  ICAP_VIRUS
  ...  mail-from=none  rcpt-to=icap-bounce@example.org
  [Teardown]  Terminate Process  ${process}

F-SECURE GETS THE RECIPIENT AS AN ADDRESS
  [Documentation]  X-Rcpt-To is the recipient as it came, in lowercase: the tag and
  ...  the dots of a gmail mailbox stay. The canonical form that statistics are
  ...  keyed by (firstlast@gmail.com) is no address to tell a server
  ${process} =  Run Dummy Icap
  Scan File  ${MESSAGE}  IP=192.0.2.32
  ...  From=icap-sender@example.net  Rcpt=First.Last+Tag@gmail.com
  Expect Symbol With Exact Options  ICAP_VIRUS
  ...  mail-from=icap-sender@example.net  rcpt-to=first.last+tag@gmail.com
  [Teardown]  Terminate Process  ${process}

F-SECURE GETS THE DELIVER-TO BEFORE THE ENVELOPE
  ${process} =  Run Dummy Icap
  Scan File  ${MESSAGE}  IP=192.0.2.33
  ...  From=icap-sender@example.net  Rcpt=icap-list@example.org
  ...  Deliver-To=Icap.Box+folder@example.org
  Expect Symbol With Exact Options  ICAP_VIRUS
  ...  mail-from=icap-sender@example.net  rcpt-to=icap.box+folder@example.org
  [Teardown]  Terminate Process  ${process}

F-SECURE GETS A DELIVERED-TO HEADER BEFORE THE ENVELOPE
  [Documentation]  For X-Rcpt-To the first Delivered-To header of the message goes
  ...  before the envelope recipient, as it always did (ham.eml has
  ...  `Delivered-To: cfrg@ietfa.amsl.com`). The principal recipient of a
  ...  scan has the same order; here the recipient is an address, not a key
  ${process} =  Run Dummy Icap
  Scan File  ${RSPAMD_TESTDIR}/messages/ham.eml  IP=192.0.2.34
  ...  From=icap-sender@example.net  Rcpt=icap-env@example.org
  Expect Symbol With Exact Options  ICAP_VIRUS
  ...  mail-from=icap-sender@example.net  rcpt-to=cfrg@ietfa.amsl.com
  [Teardown]  Terminate Process  ${process}

F-SECURE GETS THE DELIVER-TO BEFORE A DELIVERED-TO HEADER
  ${process} =  Run Dummy Icap
  Scan File  ${RSPAMD_TESTDIR}/messages/ham.eml  IP=192.0.2.35
  ...  From=icap-sender@example.net  Rcpt=icap-env@example.org
  ...  Deliver-To=Icap.Asked+folder@example.org
  Expect Symbol With Exact Options  ICAP_VIRUS
  ...  mail-from=icap-sender@example.net  rcpt-to=icap.asked+folder@example.org
  [Teardown]  Terminate Process  ${process}

*** Keywords ***
Run Dummy Icap
  ${pid} =  Set Variable  ${RSPAMD_TMP_PREFIX}/dummy_icap-${RSPAMD_PORT_ICAP}.pid
  ${log} =  Set Variable  ${RSPAMD_TMP_PREFIX}/dummy_icap-${RSPAMD_PORT_ICAP}.log
  ${process} =  Start Dummy Service  dummy_icap.py  ${pid}  ${log}
  ...  ${RSPAMD_TESTDIR}/util/dummy_icap.py  ${RSPAMD_PORT_ICAP}  ${pid}
  RETURN  ${process}
