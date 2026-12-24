*** Settings ***
Library         Process
Library         OperatingSystem
Library         ${RSPAMD_TESTDIR}/lib/rspamd.py
Variables       ${RSPAMD_TESTDIR}/lib/vars.py
Suite Setup     Controller Access Setup
Test Template   Verify Controller Access
Test Timeout    1 minute
Test Tags       controller

*** Test Cases ***
Proxied Requests From Trusted Addresses           forwarded
Requests Without Password Are Not Failures        throttle-without-password
Read-only Password Does Not Reset Throttling      throttle-read-only
Message Sources In Query Arguments                message-sources
Error Body Is Valid JSON                          error-body
Error Code Is Always An HTTP One                  error-code
Long Error In Encrypted Reply                     error-encrypted
Rspamc Reply To Refused Learning                  rspamc-refused-learn
Rspamc Changes Data With POST                     rspamc-methods
Security Headers                                  headers
Credentials In Map URL                            maps

*** Keywords ***
Controller Access Setup
  Set Suite Variable  ${ACCESS_RESULTS}  ${OUTPUTDIR}/controller-access
  Create Directory  ${ACCESS_RESULTS}

Verify Controller Access
  [Arguments]  ${case}
  ${python} =  Evaluate  sys.executable  modules=sys
  ${result} =  Run Process  ${python}  ${RSPAMD_TESTDIR}/util/controller_access.py
  ...  --rspamd  ${RSPAMD}  --rspamc  ${RSPAMC}  --source  ${TOPDIR}
  ...  --case  ${case}  --output-dir  ${ACCESS_RESULTS}
  ...  timeout=55s  on_timeout=kill
  Log  ${result.stdout}
  Should Be Equal As Integers  ${result.rc}  0  ${result.stdout}\n${result.stderr}
