*** Settings ***
Suite Setup     Parts Setup
Suite Teardown  Rspamd Teardown
Library         ${RSPAMD_TESTDIR}/lib/rspamd.py
Resource        ${RSPAMD_TESTDIR}/lib/rspamd.robot
Variables       ${RSPAMD_TESTDIR}/lib/vars.py

*** Variables ***
${CONFIG}          ${RSPAMD_TESTDIR}/configs/rbl_parts.conf
${MESSAGE}         ${RSPAMD_TESTDIR}/messages/rbl_parts.eml
${RSPAMD_SCOPE}    Suite
${RSPAMD_URL_TLD}  ${RSPAMD_TESTDIR}/../lua/unit/test_tld.dat

*** Keywords ***
Scan With Rules
  [Arguments]  ${helo}  @{rules}
  ${enabled} =  Catenate  SEPARATOR=,  @{rules}  RBL_PARTS_DNS
  Scan File  ${MESSAGE}  IP=1.2.3.4  Helo=${helo}
  ...  Settings={symbols_enabled = [${enabled}]}

# The dependency of the message part of a rule on its envelope part, as the
# symbols cache has it
Message Part Should Start After Envelope Part
  [Arguments]  ${rule}  ${start}
  ${part} =  Evaluate
  ...  [s for b in $EXEC_PLAN['exec_plan'] for s in b['symbols'] if s['symbol'] == '${rule}_MESSAGE']
  Length Should Be  ${part}  1
  List Should Contain Value  ${part}[0][dependencies]  ${rule}_ENVELOPE
  ${started} =  Evaluate  '${rule}_ENVELOPE' in $part[0].get('start_dependencies', [])
  Should Be Equal  ${started}  ${start}

Parts Setup
  Rspamd Setup
  ${result} =  Run Process  ${RSPAMADM}
  ...  --var\=TMPDIR\=${RSPAMD_TMPDIR}
  ...  --var\=DBDIR\=${RSPAMD_TMPDIR}
  ...  --var\=LOCAL_CONFDIR\=/non-existent
  ...  --var\=CONFDIR\=${RSPAMD_TESTDIR}/../../conf/
  ...  configdump  -c  ${CONFIG}  -e  -j
  ...  env:RSPAMD_LOCAL_CONFDIR=/non-existent
  ...  env:RSPAMD_TMPDIR=${RSPAMD_TMPDIR}
  ...  env:RSPAMD_CONFDIR=${RSPAMD_TESTDIR}/../../conf/
  ...  stdout=${RSPAMD_TMPDIR}/exec-plan.json  stderr=DEVNULL
  Should Be Equal As Integers  ${result.rc}  0
  ${out} =  Get File  ${RSPAMD_TMPDIR}/exec-plan.json  encoding_errors=ignore
  # The dump follows what the configuration has logged
  ${plan} =  Evaluate  json.loads($out[$out.index(chr(10) + '{' + chr(10)):])
  Set Suite Variable  ${EXEC_PLAN}  ${plan}

*** Test Cases ***
# The envelope part of a rule is called (or replayed) before the message part:
# a start dependency where the two may run together, an ordinary one where the
# message part needs what the envelope part ends with
PARTS ARE ORDERED BY THE SYMBOLS CACHE
  Message Part Should Start After Envelope Part  RP_CONCURRENT  ${True}
  Message Part Should Start After Envelope Part  RP_SHARED  ${True}
  Message Part Should Start After Envelope Part  RP_WHITE  ${True}
  Message Part Should Start After Envelope Part  RP_BUDGET  ${False}
  Message Part Should Start After Envelope Part  RP_RESOLVE  ${False}

# A rule with envelope and message checks is two callbacks. The message one
# starts when the envelope one has sent its queries, not when they are answered:
# the selector, a message check, runs before the HELO answer has been scored
MESSAGE PART DOES NOT WAIT FOR ENVELOPE ANSWERS
  Scan With Rules  helo-parts.com  RP_CONCURRENT
  Expect Symbol With Exact Options  RP_CONCURRENT  helo-parts.com:helo  before-answers:selector
  Expect Symbol With Exact Options  RBL_PARTS_DNS  2

# With a DNS budget the message part takes what the envelope part has left
BUDGETED MESSAGE PART WAITS FOR ENVELOPE ANSWERS
  Scan With Rules  helo-parts.com  RP_BUDGET
  Expect Symbol With Exact Options  RP_BUDGET  helo-parts.com:helo  after-answers:selector
  Do Not Expect Symbol  RP_BUDGET_LIMIT

# With resolve_ip the queries of the envelope part are known only after its
# lookups: the message part must find them asked, so it waits as well
RESOLVE IP MESSAGE PART WAITS FOR ENVELOPE ANSWERS
  Scan With Rules  helo-parts.com  RP_RESOLVE
  Expect Symbol With Exact Options  RP_RESOLVE  192.0.2.8:helo-parts.com:helo
  ...  192.0.2.7:after-answers:selector

# Both parts want the same name while neither has an answer: one query, one
# insertion of the symbol with the options of both parts. The other insertion
# and the other query are those of the selector
PARTS IN FLIGHT SHARE A QUERY AND SCORE IT ONCE
  Scan With Rules  shared-parts.com  RP_SHARED
  Expect Symbol With Score And Exact Options  RP_SHARED  2.0  shared-parts.com:helo
  ...  shared-parts.com:url  before-answers:selector
  Expect Symbol With Exact Options  RBL_PARTS_DNS  2

# The message part of a whitelist joins the query of its envelope part. Its
# option must be in place before the message parts of the other rules start,
# as the option of the envelope part is for their envelope parts
SHARED WHITELIST QUERY WHITELISTS BOTH PARTS
  Scan With Rules  shared-parts.com  RP_WHITE  RP_BLACK  RBL_ENVELOPE_WHITE  RBL_CALLBACK_WHITE
  Expect Symbol With Exact Options  RP_WHITE_HIT  shared-parts.com:helo  shared-parts.com:url
  Do Not Expect Symbol  RP_BLACK
  Expect Symbol With Exact Options  RBL_PARTS_DNS  1

# The parts of a rule and the envelope whitelist callback are internal: they
# are not symbols of the metric, so they are not listed with a score to edit
PARTS ARE NOT METRIC SYMBOLS
  Scan File  ${MESSAGE}  IP=1.2.3.4  Helo=helo-parts.com
  ...  Settings={symbols_enabled = [RBL_PARTS_METRIC]}
  Expect Symbol With Exact Options  RBL_PARTS_METRIC  none

# Group settings reach the parts through the symbol of their rule, the parts
# themselves are in no group
GROUP SETTINGS APPLY TO THE PARTS
  Scan File  ${MESSAGE}  IP=1.2.3.4  Helo=helo-parts.com
  ...  Settings={groups_enabled = [rbl]}
  Expect Symbol With Exact Options  RP_CONCURRENT  helo-parts.com:helo  before-answers:selector
  Scan File  ${MESSAGE}  IP=1.2.3.4  Helo=helo-parts.com
  ...  Settings={symbols_enabled = [RP_CONCURRENT, RBL_PARTS_DNS], groups_disabled = [rbl]}
  Do Not Expect Symbol  RP_CONCURRENT
  Expect Symbol With Exact Options  RBL_PARTS_DNS  0
