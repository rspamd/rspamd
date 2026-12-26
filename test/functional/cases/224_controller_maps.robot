*** Settings ***
Documentation    The controller endpoints /plugins/maps/* and /plugins/selectors/check_message: names of maps,
...              credentials in map URLs, limits of a query, types of pool variables
Suite Setup      Rspamd Setup
Suite Teardown   Rspamd Teardown
Library          Process
Library          OperatingSystem
Library          ${RSPAMD_TESTDIR}/lib/rspamd.py
Resource         ${RSPAMD_TESTDIR}/lib/rspamd.robot
Variables        ${RSPAMD_TESTDIR}/lib/vars.py
Test Tags        controller

*** Variables ***
${CONFIG}           ${RSPAMD_TESTDIR}/configs/controller_maps.conf
${MESSAGE}          ${RSPAMD_TESTDIR}/messages/html_template_1.eml
${RSPAMD_SCOPE}     Suite
${RSPAMD_URL_TLD}   ${RSPAMD_TESTDIR}/../lua/unit/test_tld.dat
${FILE_MAP}         domains.list
${SHARED_MAP}       http://***@127.0.0.1:1/shared.map
${SHARED_MAP_RAW}   http://map-user:map-secret-a@127.0.0.1:1/shared.map

*** Test Cases ***
List shows both maps without credentials
  ${reply} =  Controller Reply  200  GET  /plugins/maps/list
  ${shared} =  Evaluate  [x for x in $reply['maps'] if x.endswith('/shared.map')]
  ${expected} =  Create List  ${SHARED_MAP}  ${SHARED_MAP}
  Should Be Equal  ${shared}  ${expected}
  Should Be Equal  ${reply}[aliases][shared.map]  ${SHARED_MAP}

Dump of the static configuration has no credentials
  ${reply} =  Controller Reply  200  GET  /plugins/dynconf/dump?module=multimap
  Should Be Equal  ${reply}[data][modules][multimap][static][TEST_MAP_CREDENTIALS_A][map]  ${SHARED_MAP}
  Should Be Equal  ${reply}[data][modules][multimap][effective][TEST_MAP_CREDENTIALS_B][map]  ${SHARED_MAP}

Query of all maps
  ${reply} =  Controller Reply  200  GET  /plugins/maps/query?value=example.com
  Should Be Equal  ${reply}[success]  ${TRUE}
  ${reply} =  Controller Reply  200  GET  /plugins/maps/query?value=no.such.value&report_misses=1
  Results Should Be For Map  ${reply}  ${SHARED_MAP}  2

Map is found by its url, by the url without credentials and by its alias
  [Template]  Map Should Be Found
  ${SHARED_MAP_RAW}  1
  ${SHARED_MAP}      2
  shared.map         1

Unknown map
  [Documentation]  query_specific used to go on after this error and replied with 200
  ${reply} =  Controller Reply  404  GET  /plugins/maps/query_specific?value=x&maps=no_such_map
  Should Be Equal  ${reply}[error]  no such map: no_such_map
  ${reply} =  Controller Reply  404  GET  /plugins/maps/query_specific?value=x&maps=${FILE_MAP},no_such_map
  Should Be Equal  ${reply}[error]  no such map: no_such_map
  ${reply} =  Controller Reply  400  POST  /plugins/maps/query_json  {"maps": ["no_such_map"], "values": ["x"]}
  Should Be Equal  ${reply}[error]  no such map: no_such_map

Error of a wrong query names the field
  ${reply} =  Controller Reply  400  POST  /plugins/maps/query_json  {"value": ["x"]}
  Should Contain  ${reply}[error]  values
  ${reply} =  Controller Reply  400  POST  /plugins/maps/query_json  {"values": ["x", 5]}
  Should Contain  ${reply}[error]  values

Number of results is limited
  ${reply} =  Query Values  200  no.such.value  100000  "report_misses": true, "maps": ["${FILE_MAP}"]
  Length Should Be  ${reply}[results]  100000
  ${reply} =  Query Values  413  no.such.value  100001  "report_misses": true, "maps": ["${FILE_MAP}"]
  Should Contain  ${reply}[error]  more than 100000 results
  ${reply} =  Query Values  413  example.com  100001  "maps": ["${FILE_MAP}"]
  Should Contain  ${reply}[error]  more than 100000 results
  # Misses that are not asked for take no memory
  ${reply} =  Query Values  200  no.such.value  100001  "maps": ["${FILE_MAP}"]
  Should Be Empty  ${reply}[results]
  # Several values for each map, as the length of a URL is limited
  ${values} =  Evaluate  ','.join('x' * 30000)
  FOR  ${command}  IN  query  query_specific
    ${reply} =  Controller Reply  413  GET  /plugins/maps/${command}?report_misses=1&values=${values}
    Should Contain  ${reply}[error]  more than 100000 results
  END

Pool variable of a wrong type
  [Documentation]  These types used to follow a pointer that is not there
  FOR  ${type}  IN  fstrings  gstring  bucket  double,fstrings
    ${reply} =  Check Pool Variable  500  ${type}
    Should Be Equal  ${reply}[error]  invalid selector
  END
  ${reply} =  Check Pool Variable  200  double
  ${weight} =  Convert To Number  ${reply}[data][0]
  Should Be True  0 < ${weight} <= 1

*** Keywords ***
Controller Reply
  [Documentation]  Sends a request, checks the code and that there are no credentials in the reply
  [Arguments]  ${code}  ${method}  ${path}  ${body}=${NONE}
  @{result} =  HTTP  ${method}  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_CONTROLLER}  ${path}  ${body}
  ${head} =  Evaluate  $result[1][:500]
  Should Be Equal As Integers  ${result}[0]  ${code}  ${head}
  Should Not Contain  ${result}[1]  map-secret
  Should Not Contain  ${result}[1]  map-user
  ${reply} =  Evaluate  json.loads($result[1])  modules=json
  RETURN  ${reply}

Results Should Be For Map
  [Arguments]  ${reply}  ${uri}  ${count}
  ${found} =  Evaluate  [x for x in $reply['results'] if x['map'] == $uri and x['alias'] == 'shared.map']
  Length Should Be  ${found}  ${count}

Map Should Be Found
  [Arguments]  ${name}  ${count}
  ${quoted} =  Evaluate  urllib.parse.quote($name, safe='')  modules=urllib.parse
  ${reply} =  Controller Reply  200  GET
  ...  /plugins/maps/query_specific?value=no.such.value&report_misses=1&maps=${quoted}
  Length Should Be  ${reply}[results]  ${count}
  Results Should Be For Map  ${reply}  ${SHARED_MAP}  ${count}
  ${reply} =  Controller Reply  200  POST  /plugins/maps/query_json
  ...  {"maps": ["${name}"], "values": ["no.such.value"], "report_misses": true}
  Length Should Be  ${reply}[results]  ${count}
  Results Should Be For Map  ${reply}  ${SHARED_MAP}  ${count}

Query Values
  [Arguments]  ${code}  ${value}  ${count}  ${options}
  ${values} =  Evaluate  json.dumps([$value] * int($count))  modules=json
  ${reply} =  Controller Reply  ${code}  POST  /plugins/maps/query_json  {${options}, "values": ${values}}
  RETURN  ${reply}

Check Pool Variable
  [Arguments]  ${code}  ${type}
  ${message} =  Get Binary File  ${MESSAGE}
  ${reply} =  Controller Reply  ${code}  POST
  ...  /plugins/selectors/check_message?selector=pool_var('html_cta_weight','${type}')  ${message}
  RETURN  ${reply}
