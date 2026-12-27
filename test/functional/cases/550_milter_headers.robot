*** Settings ***
Suite Setup     Rspamd Setup
Suite Teardown  Rspamd Teardown
Library         ${RSPAMD_TESTDIR}/lib/rspamd.py
Resource        ${RSPAMD_TESTDIR}/lib/rspamd.robot
Variables       ${RSPAMD_TESTDIR}/lib/vars.py

*** Variables ***
${CONFIG}                ${RSPAMD_TESTDIR}/configs/milter_headers.conf
${MESSAGE}               ${RSPAMD_TESTDIR}/messages/zip.eml
${RSPAMD_SCOPE}          Suite
${RSPAMD_URL_TLD}        ${RSPAMD_TESTDIR}/../lua/unit/test_tld.dat
${SETTINGS_NOSYMBOLS}    {symbols_enabled = []}
${SETTINGS_TEST}         {SIMPLE_TEST = 2.0, symbols_enabled = [SIMPLE_TEST]}

*** Test Cases ***
CHECK HEADERS WITH TEST SYMBOL
  Scan File  ${MESSAGE}  Settings=${SETTINGS_TEST}
  # Check X-Virus header
  Expect Removed Header  X-Virus
  Expect Added Header  X-Virus  Fires always
  # Check My-Spamd-Bar header
  Expect Added Header  My-Spamd-Bar  ++
  Do Not Expect Removed Header  My-Spamd-Bar
  # Check X-Spam-Level header
  Expect Added Header  X-Spam-Level  **
  Expect Removed Header  X-Spam-Level

CHECK HEADERS WITHOUT TEST SYMBOL
  Scan File  ${MESSAGE}  Settings=${SETTINGS_NOSYMBOLS}
  # Check X-Virus header
  Expect Removed Header  X-Virus
  Do Not Expect Added Header  X-Virus
  # Check My-Spamd-Bar header
  Expect Added Header  My-Spamd-Bar  /
  Do Not Expect Removed Header  My-Spamd-Bar
  # A header that is not added must still be removed, or a forged one survives
  Do Not Expect Added Header  X-Spam-Level
  Expect Removed Header  X-Spam-Level
  Do Not Expect Added Header  X-OS-Fingerprint
  Expect Removed Header  X-OS-Fingerprint
  # Check remove-headers routine
  Expect Removed Header  X-Test-Remove

CHECK HEADERS FROM LOCAL IP
  # Only the routines listed in local_headers run for local connections
  Scan File  ${MESSAGE}  IP=127.0.0.1  Settings=${SETTINGS_TEST}
  Expect Added Header  My-Spamd-Bar  ++
  Do Not Expect Added Header  X-Virus
  Do Not Expect Added Header  X-Spam-Level

CHECK HEADERS WITH OVERRIDE SETTINGS
  # id_milter_headers_override setting enables only authentication-results and x-spam-level routines
  Scan File  ${MESSAGE}  Settings-Id=id_milter_headers_override
  # Test the milter_headers override behavior
  # Check that Authentication-Results and X-Spam-Level headers are present (exact values are not important)
  Expect Header Is Present  Authentication-Results
  Expect Header Is Present  X-Spam-Level
  # Verify other headers are not added since only authentication-results and x-spam-level routines run
  Do Not Expect Added Header  X-Virus
  Do Not Expect Added Header  My-Spamd-Bar

ESCAPE SYMBOL OPTIONS IN X-SPAMD-RESULT
  Scan File  ${RSPAMD_TESTDIR}/messages/svg_symbol_option.eml
  ...  Settings={symbols_enabled = [SVG_CONTENT]}
  Expect Symbol With Exact Options  SVG_CONTENT  a](0.00)[]; BAYES_HAM(-9.00)[b,%5D.svg  logo.svg
  Do Not Expect Symbol  BAYES_HAM
  Expect Header Is Present  X-Spamd-Result
  ${header} =  Set Variable  ${SCAN_RESULT}[milter][add_headers][X-Spamd-Result][value]
  ${header} =  Evaluate  ' '.join($header.split())
  Should Contain  ${header}  SVG_CONTENT(2.00)[a%5D(0.00)%5B%5D%3B BAYES_HAM(-9.00)%5Bb%2C%255D.svg,logo.svg]
  Should Not Contain  ${header}  ; BAYES_HAM(-9.00)[

PRESERVE PERCENTAGES IN X-SPAMD-RESULT
  Scan File  ${MESSAGE}  Settings={symbols_enabled = [HEADER_OPTIONS_TEST]}
  Expect Symbol With Exact Options  HEADER_OPTIONS_TEST  95.33%  literal%2C  first,second
  ${header} =  Set Variable  ${SCAN_RESULT}[milter][add_headers][X-Spamd-Result][value]
  ${header} =  Evaluate  ' '.join($header.split())
  Should Contain  ${header}  HEADER_OPTIONS_TEST(0.00)[95.33%,literal%2C,first%2Csecond]

KEEP ASN FIELDS AS SEPARATE OPTIONS
  Scan File  ${MESSAGE}  IP=8.8.8.8  Settings={symbols_enabled = [ASN_CHECK]}
  Expect Symbol With Exact Options  ASN  asn:15169  ipnet:8.8.8.0/24  country:US
  ${header} =  Set Variable  ${SCAN_RESULT}[milter][add_headers][X-Spamd-Result][value]
  ${header} =  Evaluate  ' '.join($header.split())
  Should Contain  ${header}  ASN(0.00)[asn:15169,ipnet:8.8.8.0/24,country:US]

CHECK REPEATED HEADERS FROM CONFIG
  # A rule sets a reply with them twice, after another reply
  Scan File  ${MESSAGE}  Settings={symbols_enabled = [MILTER_REPEATED_HEADERS]}
  Expect Symbol  MILTER_REPEATED_HEADERS
  ${headers} =  Set Variable  ${SCAN_RESULT}[milter][add_headers]
  ${repeated} =  Create List  one  two  one  two
  ${single} =  Create List  zero  three  three
  Should Be Equal  ${headers}[X-Repeated]  ${repeated}
  Should Be Equal  ${headers}[X-Single]  ${single}
  ${objects} =  Evaluate  [hdr['value'] for hdr in $headers['X-Object']]
  Should Be Equal  ${objects}  ${repeated}
