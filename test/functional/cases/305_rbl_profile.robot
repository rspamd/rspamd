*** Settings ***
Test Teardown   Rspamd Teardown
Library         ${RSPAMD_TESTDIR}/lib/rspamd.py
Resource        ${RSPAMD_TESTDIR}/lib/rspamd.robot
Variables       ${RSPAMD_TESTDIR}/lib/vars.py

*** Variables ***
${CONFIG}          ${RSPAMD_TESTDIR}/configs/rbl_profile.conf
${MESSAGE}         ${RSPAMD_TESTDIR}/messages/rbl_parts.eml
${RSPAMD_SCOPE}    Test
${RSPAMD_URL_TLD}  ${RSPAMD_TESTDIR}/../lua/unit/test_tld.dat
# What the script selects for the profile: the group or symbols
${RSPAMD_RBL_PROFILE}  group

*** Keywords ***
Profile Setup
  [Arguments]  ${selection}
  Set Test Variable  ${RSPAMD_RBL_PROFILE}  ${selection}
  Rspamd Setup

# HELO and the URL of the message are listed by every rule that checks them
Scan With All Rules
  [Arguments]  &{request}
  Scan File  ${MESSAGE}  IP=1.2.3.4  Helo=prof-helo.com
  ...  Settings={symbols_enabled = [RPROF_SPLIT, RPROF_CODES, RPROF_CODES_HIT, RPROF_HELO_RPROF_PREFIXED, RPROF_URL_RPROF_PREFIXED, RPROF_OTHER, RBL_PROFILE]}
  ...  &{request}
  Expect Symbol With Exact Options  RPROF_SPLIT  prof-helo.com:helo  shared-parts.com:url
  Expect Symbol With Exact Options  RPROF_CODES_HIT  prof-helo.com:helo
  Expect Symbol With Exact Options  RPROF_HELO_RPROF_PREFIXED  prof-helo.com:helo
  Expect Symbol With Exact Options  RPROF_URL_RPROF_PREFIXED  shared-parts.com:url
  Expect Symbol With Exact Options  RPROF_OTHER  shared-parts.com:url

*** Test Cases ***
# The work of a rule is done by its envelope and message callbacks, which are
# no members of the group. The profile of the group has one entry per rule,
# under the name of the rule as before the split, with the time of those
# callbacks: an entry that has waited for DNS is asynchronous
GROUP PROFILE HAS THE DNS WORK OF EVERY RULE
  [Setup]  Profile Setup  group
  Scan With All Rules
  Expect Symbol With Exact Options  RBL_PROFILE
  ...  RPROF_CODES=async  RPROF_OTHER=async  RPROF_PREFIXED_CHECK=async  RPROF_SPLIT=async

# A rule is selected by its symbol, by a result symbol or by a prefix symbol;
# a rule that is not selected is not timed
SYMBOL PROFILE HAS THE DNS WORK OF THE RULE
  [Setup]  Profile Setup  symbols
  Scan With All Rules
  Expect Symbol With Exact Options  RBL_PROFILE
  ...  RPROF_CODES=async  RPROF_PREFIXED_CHECK=async  RPROF_SPLIT=async

# The profile of a reply times every callback; a rule is one entry there as
# well, and its callbacks are not listed
REPLY PROFILE NAMES THE RULE
  [Setup]  Profile Setup  symbols
  Scan With All Rules  Flags=profile
  ${profile} =  Set Variable  ${SCAN_RESULT}[profile]
  FOR  ${rule}  IN  RPROF_SPLIT  RPROF_CODES  RPROF_PREFIXED_CHECK  RPROF_OTHER
    Dictionary Should Contain Key  ${profile}  ${rule}
    Dictionary Should Not Contain Key  ${profile}  ${rule}_ENVELOPE
    Dictionary Should Not Contain Key  ${profile}  ${rule}_MESSAGE
  END
