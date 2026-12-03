*** Settings ***
Library         ${RSPAMD_TESTDIR}/lib/rspamd.py
Resource        ${RSPAMD_TESTDIR}/lib/rspamd.robot
Variables       ${RSPAMD_TESTDIR}/lib/vars.py
Library         Process
Library         DateTime
Library         String

*** Variables ***
${DMARC_SETTINGS}    {symbols_enabled = [DMARC_CHECK, DKIM_CHECK, SPF_CHECK]}

*** Test Cases ***
DMARC NONE PASS DKIM
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/pass_none.eml
  ...  Settings=${DMARC_SETTINGS}
  Expect Symbol  DMARC_POLICY_ALLOW

DMARC NONE PASS DKIM WITH OBSOLETE FROM
  ${message} =  Get File  ${RSPAMD_TESTDIR}/messages/dmarc/pass_none.eml
  ${message} =  Replace String  ${message}  \nFrom:  \nFrom${SPACE}\t:
  Should Contain  ${message}  \nFrom${SPACE}\t:
  ${file} =  Set Variable  ${RSPAMD_TMPDIR}/signed-obsolete-from.eml
  Create File  ${file}  ${message}
  Scan File  ${file}
  ...  Settings=${DMARC_SETTINGS}
  Expect Symbol  R_DKIM_ALLOW
  Expect Symbol  DMARC_POLICY_ALLOW
  Do Not Expect Symbol  DMARC_NA
  Remove File  ${file}

DMARC NONE PASS SPF
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/fail_none.eml
  ...  IP=8.8.4.4  From=foo@spf.cacophony.za.org
  ...  Settings=${DMARC_SETTINGS}
  Expect Symbol  DMARC_POLICY_ALLOW

DMARC NONE FAIL
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/fail_none.eml
  ...  Settings=${DMARC_SETTINGS}
  Expect Symbol  DMARC_POLICY_SOFTFAIL

DMARC REJECT FAIL
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/fail_reject.eml
  ...  Settings=${DMARC_SETTINGS}
  ...  IP=1.2.3.4
  ...  From=foo@example.net
  Expect Symbol  DMARC_POLICY_REJECT

DMARC REJECT WITH MALFORMED ALIGNED ENVELOPE DOMAIN
  [Documentation]  The envelope sender is a subdomain of the spoofed From
  ...  domain that no DNS request can be made for. SPF can not be checked for
  ...  it, which must not count as a temporary error of an aligned identifier:
  ...  that would let a sender switch the reject policy off
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/fail_reject.eml
  ...  Settings=${DMARC_SETTINGS}
  ...  IP=1.2.3.4
  ...  From=foo@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.reject.cacophony.za.org
  Expect Symbol  DMARC_POLICY_REJECT
  Do Not Expect Symbol  DMARC_DNSFAIL

DMARC REJECT WITH MALFORMED ALIGNED HELO
  [Documentation]  The same with HELO, which SPF uses when MAIL FROM is empty
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/fail_reject.eml
  ...  Settings=${DMARC_SETTINGS}
  ...  IP=1.2.3.4
  ...  Helo=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.reject.cacophony.za.org
  Expect Symbol  DMARC_POLICY_REJECT
  Do Not Expect Symbol  DMARC_DNSFAIL

DMARC REJECT WITH SPACE BEFORE FROM COLON
  Check DMARC With Obsolete From  ${SPACE}

DMARC REJECT WITH TAB BEFORE FROM COLON
  Check DMARC With Obsolete From  \t

DMARC REJECT WITH MIXED WHITESPACE BEFORE FROM COLON
  Check DMARC With Obsolete From  ${SPACE}\t${SPACE}

DMARC QUARANTINE FAIL
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/fail_quarantine.eml
  ...  Settings=${DMARC_SETTINGS}
  ...  IP=1.2.3.4
  ...  From=foo@example.net
  Expect Symbol  DMARC_POLICY_QUARANTINE

DMARC SP NONE FAIL
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/subdomain_fail_none.eml
  ...  Settings=${DMARC_SETTINGS}
  Expect Symbol  DMARC_POLICY_SOFTFAIL

DMARC SP REJECT FAIL
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/subdomain_fail_reject.eml
  ...  Settings=${DMARC_SETTINGS}
  Expect Symbol  DMARC_POLICY_REJECT

DMARC SP QUARANTINE FAIL
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/subdomain_fail_quarantine.eml
  ...  Settings=${DMARC_SETTINGS}
  Expect Symbol  DMARC_POLICY_QUARANTINE

DMARC SUBDOMAIN FAIL DKIM STRICT ALIGNMENT
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/onsubdomain_fail_alignment.eml
  ...  Settings=${DMARC_SETTINGS}
  Expect Symbol  DMARC_POLICY_REJECT

DMARC SUBDOMAIN PASS DKIM RELAXED ALIGNMENT
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/onsubdomain_pass_relaxed.eml
  ...  Settings=${DMARC_SETTINGS}
  Expect Symbol  DMARC_POLICY_ALLOW

DMARC EAI PASS SPF A-LABEL ENVELOPE
  [Documentation]  The From domain is a U-label and MAIL FROM has the A-label
  ...  form of the same domain: they are one domain for the alignment
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/eai_spf.eml
  ...  IP=8.8.4.4  From=arnt@spf.xn--gr-zia.org
  ...  Settings=${DMARC_SETTINGS}
  Expect Symbol  DMARC_POLICY_ALLOW

DMARC EAI PASS SPF U-LABEL ENVELOPE
  [Documentation]  An SMTPUTF8 envelope has the U-label too; the HTTP client
  ...  sends header values as Latin-1, hence the UTF-8 octets written out
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/eai_spf.eml
  ...  IP=8.8.4.4  From=arnt@spf.gr\xc3\xa5.org
  ...  Settings=${DMARC_SETTINGS}
  Expect Symbol  DMARC_POLICY_ALLOW

DMARC EAI FAIL SPF NOT ALIGNED
  [Documentation]  SPF passes for another domain, which authorises nothing
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/eai_spf.eml
  ...  IP=8.8.4.4  From=foo@spf.cacophony.za.org
  ...  Settings=${DMARC_SETTINGS}
  Expect Symbol  DMARC_POLICY_REJECT

DMARC SUBDOMAIN PASS SPF STRICT ALIGNMENT
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/onsubdomain_fail_alignment.eml
  ...  IP=37.48.67.26  From=foo@yo.mom.za.org
  ...  Settings=${DMARC_SETTINGS}
  Expect Symbol  DMARC_POLICY_ALLOW

DMARC SUBDOMAIN FAIL SPF STRICT ALIGNMENT
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/onsubdomain_fail_alignment.eml
  ...  IP=37.48.67.26  From=foo@mom.za.org
  ...  Settings=${DMARC_SETTINGS}
  Expect Symbol  DMARC_POLICY_REJECT

DMARC SUBDOMAIN PASS SPF RELAXED ALIGNMENT
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/onsubdomain_fail.eml
  ...  IP=37.48.67.26  From=foo@mom.za.org
  ...  Settings=${DMARC_SETTINGS}
  Expect Symbol  DMARC_POLICY_ALLOW

DMARC DNSFAIL
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/dmarc_tmpfail.eml
  ...  IP=37.48.67.26  From=foo@mom.za.org
  ...  Settings=${DMARC_SETTINGS}
  Expect Symbol  DMARC_DNSFAIL

DMARC NA NXDOMAIN
  Scan File  ${RSPAMD_TESTDIR}/messages/utf.eml
  ...  IP=37.48.67.26  From=foo@mom.za.org
  ...  Settings=${DMARC_SETTINGS}
  Expect Symbol  DMARC_NA

DMARC PCT ZERO REJECT
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/pct_none.eml
  ...  IP=37.48.67.26  From=foo@mom.za.org
  ...  Settings=${DMARC_SETTINGS}
  Expect Symbol  DMARC_POLICY_QUARANTINE

DMARC PCT ZERO SP QUARANTINE
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/pct_none1.eml
  ...  IP=37.48.67.26  From=foo@mom.za.org
  ...  Settings=${DMARC_SETTINGS}
  Expect Symbol  DMARC_POLICY_SOFTFAIL

DMARC EVALUATES WIRE FROM AFTER REWRITE
  [Documentation]  DMARC must align and look up the policy for the From domain
  ...  as it was seen in the message, even if another module rewrote the MIME
  ...  From via task:set_from (issue 6137)
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/pass_none.eml
  ...  Rewrite-Mime-From=yes
  ...  Settings={symbols_enabled = [REWRITE_MIME_FROM, DMARC_CHECK, DKIM_CHECK, SPF_CHECK]}
  Expect Symbol With Option  DMARC_POLICY_ALLOW  cacophony.za.org
  Do Not Expect Symbol  DMARC_NA

# DMARC Reporting Tests
# These tests verify that DMARC report data is saved to Redis when reporting is enabled.
# The domain reject.cacophony.za.org has rua=mailto:dmarc-reports@rspamd.com configured.

DMARC REPORT REJECT FAIL SAVES TO REDIS
  [Documentation]  Test that DMARC report data is saved to Redis when DMARC fails with p=reject
  ...  and rua is configured. This tests the dmarc_report function in the DMARC plugin.
  ${report_key} =  Get DMARC Report Key  reject.cacophony.za.org  mailto:dmarc-reports@rspamd.com
  ${exists} =  Redis Key Exists  ${report_key}
  Should Be Equal As Integers  ${exists}  1
  ...  msg=DMARC report key should exist in Redis after DMARC policy failure with reporting enabled
  Log  Report key exists: ${report_key}

DMARC REPORT CONTAINS VALID DATA
  [Documentation]  Verify the DMARC report entry contains expected fields in the correct format
  ${report_key} =  Get DMARC Report Key  reject.cacophony.za.org  mailto:dmarc-reports@rspamd.com
  ${entries} =  Redis Get Sorted Set Members  ${report_key}
  Log  Report entries: ${entries}
  # Report entry format: IP,spf_ok,dkim_ok,disposition,sampled_out,header_from,dkim_pass,dkim_fail,dkim_temperror,dkim_permerror,spf_domain,spf_result
  Should Contain  ${entries}  reject.cacophony.za.org
  ...  msg=Report should contain the domain that failed DMARC
  Should Contain  ${entries}  fail
  ...  msg=Report should indicate SPF/DKIM failure

DMARC REPORT INDEX UPDATED
  [Documentation]  Verify the DMARC report index was updated when report is saved
  ${idx_key} =  Get DMARC Index Key
  ${members} =  Redis Get Set Members  ${idx_key}
  Log  Index members: ${members}
  Should Contain  ${members}  dmarc_rpt
  ...  msg=DMARC index should contain reference to report key

DMARC REPORT KEYS EXPIRE AS CONFIGURED
  [Documentation]  The collected report data expires after reporting.keys_expire,
  ...  which merged-local.conf sets to 1h, rather than a fixed 2 days
  ${idx_key} =  Get DMARC Index Key
  ${idx_ttl} =  Redis Command  TTL  ${idx_key}
  Should Be True  0 < ${idx_ttl} <= 3600
  ...  msg=Index key TTL ${idx_ttl} should follow keys_expire
  ${report_key} =  Get DMARC Report Key  reject.cacophony.za.org  mailto:dmarc-reports@rspamd.com
  ${report_ttl} =  Redis Command  TTL  ${report_key}
  Should Be True  0 < ${report_ttl} <= 3600
  ...  msg=Report key TTL ${report_ttl} should follow keys_expire

DMARC REPORT SKIPS A DATE CLAIMED BY ANOTHER RUN
  [Documentation]  When another run has claimed a date, rspamadm dmarc_report
  ...  must leave its _processing key alone and skip the date
  ${idx_key} =  Set Variable  dmarc_idx;20000101
  Redis Command  SADD  ${idx_key}  dmarc_rpt;example.net;mailto:dmarc@example.net;20000101
  Redis Command  SADD  ${idx_key}_processing  claimed-by-other-run
  ${result} =  Run DMARC Report  20000101
  Should Be Equal As Integers  ${result.rc}  0
  Should Contain  ${result.stdout}${result.stderr}  Skip reports for 20000101: cannot claim them
  ${exists} =  Redis Key Exists  ${idx_key}
  Should Be Equal As Integers  ${exists}  1
  ...  msg=The unclaimed index key should be left in place
  ${members} =  Redis Get Set Members  ${idx_key}_processing
  Should Be Equal  ${members}  claimed-by-other-run
  ...  msg=The other run's key must not be overwritten
  [Teardown]  Redis Command  DEL  ${idx_key}  ${idx_key}_processing

DMARC REPORT NO RUA DOMAIN SKIPS REDIS
  [Documentation]  Test that DMARC report is not saved for domains without rua configured
  ...  Using fail_quarantine.eml which uses quarantine.cacophony.za.org (no rua)
  ${report_key} =  Get DMARC Report Key  quarantine.cacophony.za.org  mailto:noruA@example.com
  ${exists} =  Redis Key Exists  ${report_key}
  Should Be Equal As Integers  ${exists}  0
  ...  msg=DMARC report key should NOT exist for domain without rua

DMARC REPORT IS NOT KEPT FOR AN EXCLUDED RECIPIENT
  [Documentation]  reporting.exclude_recipients lists addresses, so it is asked with the
  ...  recipient as an address: lowercased, the tag kept. The principal recipient of the
  ...  scan is a canonical key with no tag and would not be found there
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/fail_reject.eml
  ...  Settings=${DMARC_SETTINGS}
  ...  IP=1.2.3.4
  ...  From=foo@example.net
  ...  Deliver-To=Dmarc-NoReport+Tag@example.net
  Expect Symbol  DMARC_POLICY_REJECT
  Wait Until Keyword Succeeds  30x  1s  Rspamd Log Should Contain
  ...  DMARC reporting suppressed: recipient dmarc-noreport+tag@example.net

*** Keywords ***
Rspamd Log Should Contain
  [Arguments]  ${text}
  ${log} =  Get File  ${RSPAMD_TMPDIR}/rspamd.log  encoding_errors=ignore
  Should Contain  ${log}  ${text}  msg=no '${text}' in rspamd.log  values=false

Check DMARC With Obsolete From
  [Arguments]  ${whitespace}
  ${file} =  Set Variable  ${RSPAMD_TMPDIR}/obsolete-from.eml
  Create File  ${file}  From${whitespace}: Rspamd <foo@reject.cacophony.za.org>\r\n\r\nhello\r\n
  Scan File  ${file}
  ...  Settings=${DMARC_SETTINGS}
  ...  IP=1.2.3.4
  ...  From=foo@example.net
  Expect Symbol  DMARC_POLICY_REJECT
  Do Not Expect Symbol  DMARC_NA
  Remove File  ${file}

Get DMARC Report Key
  [Documentation]  Generate the DMARC report key for today
  [Arguments]  ${domain}  ${rua}
  ${today} =  Get Current Date  result_format=%Y%m%d
  ${report_key} =  Set Variable  dmarc_rpt;${domain};${rua};${today}
  RETURN    ${report_key}

Get DMARC Index Key
  [Documentation]  Generate the DMARC index key for today
  ${today} =  Get Current Date  result_format=%Y%m%d
  ${idx_key} =  Set Variable  dmarc_idx;${today}
  RETURN    ${idx_key}

Redis Key Exists
  [Documentation]  Check if a Redis key exists
  [Arguments]  ${key}
  ${result} =  Run Process  redis-cli  -h  ${RSPAMD_REDIS_ADDR}  -p  ${RSPAMD_REDIS_PORT}
  ...  EXISTS  ${key}
  Should Be Equal As Integers  ${result.rc}  0
  RETURN    ${result.stdout}

Redis Get Set Members
  [Documentation]  Get all members of a Redis set
  [Arguments]  ${key}
  ${result} =  Run Process  redis-cli  -h  ${RSPAMD_REDIS_ADDR}  -p  ${RSPAMD_REDIS_PORT}
  ...  SMEMBERS  ${key}
  Should Be Equal As Integers  ${result.rc}  0
  RETURN    ${result.stdout}

Redis Command
  [Documentation]  Run a Redis command and return its output
  [Arguments]  @{args}
  ${result} =  Run Process  redis-cli  -h  ${RSPAMD_REDIS_ADDR}  -p  ${RSPAMD_REDIS_PORT}
  ...  @{args}
  Should Be Equal As Integers  ${result.rc}  0
  RETURN    ${result.stdout}

Run DMARC Report
  [Documentation]  Run rspamadm dmarc_report against the merged config
  [Arguments]  @{args}
  ${result} =  Run Process  ${RSPAMADM}
  ...  --var\=TMPDIR\=${RSPAMD_TMPDIR}
  ...  --var\=DBDIR\=${RSPAMD_TMPDIR}
  ...  --var\=LOCAL_CONFDIR\=/non-existent
  ...  --var\=CONFDIR\=${RSPAMD_TESTDIR}/../../conf/
  ...  dmarc_report  -c  ${RSPAMD_TESTDIR}/configs/merged.conf  @{args}
  ...  env:RSPAMD_LOCAL_CONFDIR=/non-existent
  ...  env:RSPAMD_TMPDIR=${RSPAMD_TMPDIR}
  ...  env:RSPAMD_CONFDIR=${RSPAMD_TESTDIR}/../../conf/
  Log  ${result.stdout}
  Log  ${result.stderr}
  RETURN    ${result}

Redis Get Sorted Set Members
  [Documentation]  Get all members of a Redis sorted set
  [Arguments]  ${key}
  ${result} =  Run Process  redis-cli  -h  ${RSPAMD_REDIS_ADDR}  -p  ${RSPAMD_REDIS_PORT}
  ...  ZRANGE  ${key}  0  -1
  Should Be Equal As Integers  ${result.rc}  0
  RETURN    ${result.stdout}
