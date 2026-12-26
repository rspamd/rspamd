*** Settings ***
Library         Process
Library         OperatingSystem
Library         ${RSPAMD_TESTDIR}/lib/rspamd.py
Variables       ${RSPAMD_TESTDIR}/lib/vars.py
Suite Setup     Controller Origins Setup
Test Template   Verify Controller Origins
Test Timeout    1 minute
Test Tags       controller

*** Test Cases ***
Browser At Trusted Address                        trusted-browser
Hint Tells What To Add                            hint-is-a-fix
Browser Behind Unix Socket                        unix-socket
Access With No Password Configured                no-password
Changes Need POST                                 post-only
Password In URL From Other Sites                  query-password
Read-only Scan                                    read-only-scan
Encrypted Requests Are Not From Browsers          encrypted
Sites That Can Read Replies                       cors
Sites That Can Use The Controller                 listed-sites
Attributes Of Plugin Paths                        plugin-attributes
Policy Of The Web Interface                       page-policy

*** Keywords ***
Controller Origins Setup
  Set Suite Variable  ${ORIGINS_RESULTS}  ${OUTPUTDIR}/controller-origins
  Create Directory  ${ORIGINS_RESULTS}

Verify Controller Origins
  [Arguments]  ${case}
  ${python} =  Evaluate  sys.executable  modules=sys
  ${result} =  Run Process  ${python}  ${RSPAMD_TESTDIR}/util/controller_origins.py
  ...  --rspamd  ${RSPAMD}  --rspamc  ${RSPAMC}  --source  ${TOPDIR}
  ...  --case  ${case}  --output-dir  ${ORIGINS_RESULTS}
  ...  timeout=55s  on_timeout=kill
  Log  ${result.stdout}
  Should Be Equal As Integers  ${result.rc}  0  ${result.stdout}\n${result.stderr}
