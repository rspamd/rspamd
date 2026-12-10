*** Settings ***
Suite Setup     Rspamd Setup
Suite Teardown  Rspamd Teardown
Library         ${RSPAMD_TESTDIR}/lib/rspamd.py
Resource        ${RSPAMD_TESTDIR}/lib/rspamd.robot
Variables       ${RSPAMD_TESTDIR}/lib/vars.py

*** Variables ***
${CONFIG}          ${RSPAMD_TESTDIR}/configs/rbl_parts.conf
${MESSAGE}         ${RSPAMD_TESTDIR}/messages/rbl_parts.eml
${RSPAMD_SCOPE}    Suite
${RSPAMD_URL_TLD}  ${RSPAMD_TESTDIR}/../lua/unit/test_tld.dat
# RBL_CALLBACK_WHITE has `enabled = false` in the configuration
${RSPAMD_RBL_PARTS_WHITELIST}  disabled

*** Keywords ***
# HELO and the URL of the message are listed by RP_WHITE and by RP_BLACK, one
# is an envelope check and the other a message check
Whitelist Should Not Apply
  Expect Symbol With Exact Options  RP_WHITE_HIT  shared-parts.com:helo  shared-parts.com:url
  Expect Symbol With Exact Options  RP_BLACK  shared-parts.com:helo  shared-parts.com:url

*** Test Cases ***
# RBL_CALLBACK_WHITE is the switch of the whitelisting for the envelope checks
# of a rule as well: switched off in the configuration, it leaves no whitelist
# for either part of a rule
WHITELIST IS SWITCHED OFF WITH CALLBACK WHITE
  Scan File  ${MESSAGE}  IP=1.2.3.4  Helo=shared-parts.com
  Whitelist Should Not Apply

# Settings do not enable what the configuration has switched off
SETTINGS DO NOT SWITCH THE WHITELIST ON
  Scan File  ${MESSAGE}  IP=1.2.3.4  Helo=shared-parts.com
  ...  Settings={symbols_enabled = [RP_WHITE, RP_BLACK, RBL_CALLBACK_WHITE, RBL_PARTS_DNS]}
  Whitelist Should Not Apply
  Expect Symbol With Exact Options  RBL_PARTS_DNS  2
