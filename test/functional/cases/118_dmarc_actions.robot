*** Settings ***
Suite Setup     Rspamd Setup
Suite Teardown  Rspamd Teardown
Library         ${RSPAMD_TESTDIR}/lib/rspamd.py
Resource        ${RSPAMD_TESTDIR}/lib/rspamd.robot
Variables       ${RSPAMD_TESTDIR}/lib/vars.py

*** Variables ***
${CONFIG}          ${RSPAMD_TESTDIR}/configs/dmarc_actions.conf
${RSPAMD_SCOPE}    Suite
${RSPAMD_URL_TLD}  ${RSPAMD_TESTDIR}/../lua/unit/test_tld.dat
${SYMBOLS}         symbols_enabled = [DMARC_CHECK, DKIM_CHECK, SPF_CHECK]

*** Test Cases ***
Reject action
  Check DMARC Action  reject.cacophony.za.org  DMARC_POLICY_REJECT  reject

Softfail action with p=none
  Check DMARC Action  cacophony.za.org  DMARC_POLICY_SOFTFAIL  add header

Dnsfail action with a temporary SPF error
  Check DMARC Action  reject.cacophony.za.org  DMARC_DNSFAIL  soft reject
  ...  envfrom=foo@spftemp.cacophony.za.org

Dnsfail action with a temporary DMARC lookup error
  Check DMARC Action  dnssec-failed.org  DMARC_DNSFAIL  soft reject

NA action without a DMARC record
  Check DMARC Action  example.com  DMARC_NA  rewrite subject

NA action with an unrelated TXT record
  Check DMARC Action  rspamd.tk  DMARC_NA  rewrite subject

Badpolicy action with an invalid tag
  Check DMARC Action  badpolicy.org  DMARC_BAD_POLICY  reject

Badpolicy action with two records
  Check DMARC Action  twopolicies.org  DMARC_BAD_POLICY  reject

No action is not forced over the score
  Check DMARC Action  quarantine.cacophony.za.org  DMARC_POLICY_QUARANTINE  no action
  Check DMARC Action  quarantine.cacophony.za.org  DMARC_POLICY_QUARANTINE  reject
  ...  settings={${SYMBOLS}, scores {DMARC_POLICY_QUARANTINE = 200000}}

*** Keywords ***
Check DMARC Action
  [Arguments]  ${domain}  ${symbol}  ${action}  ${envfrom}=foo@example.net  ${settings}={${SYMBOLS}}
  ${file} =  Set Variable  ${RSPAMD_TMPDIR}/dmarc-action.eml
  Create File  ${file}  From: Rspamd <foo@${domain}>\r\n\r\nhello\r\n
  Scan File  ${file}  IP=1.2.3.4  From=${envfrom}  Settings=${settings}
  Expect Symbol  ${symbol}
  Expect Action  ${action}
