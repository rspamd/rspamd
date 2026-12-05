*** Settings ***
Documentation   The identity directory: a map backend, a Redis backend and the
...             cache in front of them, asked in the connect stage by a small
...             resolver of the suite (lua/identity_directory.lua). The cache
...             lives by a clock that only the `Clock-Advance` header moves,
...             so nothing here waits for a time to live to pass.
Suite Setup     Identity Directory Setup
Suite Teardown  Identity Directory Teardown
Library         Process
Library         ${RSPAMD_TESTDIR}/lib/rspamd.py
Resource        ${RSPAMD_TESTDIR}/lib/rspamd.robot
Variables       ${RSPAMD_TESTDIR}/lib/vars.py

*** Variables ***
${CONFIG}                     ${RSPAMD_TESTDIR}/configs/identity_directory.conf
${DOMAINS_MAP}                ${RSPAMD_TESTDIR}/configs/maps/identity_directory_domains.map
${MESSAGE}                    ${RSPAMD_TESTDIR}/messages/spam_message.eml
${REDIS_SCOPE}                Suite
${RSPAMD_MAP_WATCH_INTERVAL}  0.5s
${RSPAMD_SCOPE}               Suite
${RSPAMD_URL_TLD}             ${RSPAMD_TESTDIR}/../lua/unit/test_tld.dat

*** Test Cases ***
MAP BACKEND - HIT
  Scan File  ${MESSAGE}  Rcpt=user@map.example
  Expect Identity  status=resolved  tenant=map-tenant  source=rcpt_domain  sealed=true
  Expect Directory  error=false

MAP BACKEND - A KEY IN ANY CASE
  Scan File  ${MESSAGE}  Rcpt=User@MAP.Example
  Expect Identity  status=resolved  tenant=map-tenant

REDIS BACKEND - HIT IN THE CONNECT STAGE
  [Documentation]  The lookup is asynchronous and the connect stage waits for
  ...  it: the first symbol of the scan sees the sealed identity
  Scan File  ${MESSAGE}  Rcpt=user@redis.example
  Expect Identity  status=resolved  tenant=redis-tenant  source=rcpt_domain  sealed=true
  Expect Symbol With Option  IDENTITY_EARLY  tenant=redis-tenant
  Expect Symbol With Option  IDENTITY_EARLY  sealed=true
  Expect Directory  redis=1  error=false

REDIS BACKEND - THE NEXT SCAN IS SERVED BY THE CACHE
  Scan File  ${MESSAGE}  Rcpt=user@redis.example  Dir-Mode=domain
  Expect Identity  status=resolved  tenant=redis-tenant
  Expect Directory  requests=0  redis=0  hits=1

REDIS BACKEND - AN ADDRESS BY ITS CANONICAL FORM
  Scan File  ${MESSAGE}  Rcpt=Boss+tag@Redis.Example
  Expect Identity  status=resolved  tenant=redis-tenant  account=boss@redis.example
  ...  source=rcpt_addr
  Rspamd Log Should Contain  TEST_DIRECTORY found: a:boss@redis.example

REDIS BACKEND - AN OBJECT WITH A FLAG
  Scan File  ${MESSAGE}  Rcpt=user@deep.sub.redis-wide.example
  Expect Identity  status=resolved  tenant=wide-tenant
  Rspamd Log Should Contain  TEST_DIRECTORY found: d:redis-wide.example

MISS - ALL KEYS IN ONE REQUEST PER BACKEND
  Scan File  ${MESSAGE}  Rcpt=First.Last+tag@sub.nobody.example
  Expect Identity  status=unresolved  tenant=-  account=-
  # The map and Redis, once each: two address keys, the domain and its parent
  Expect Directory  requests=2  redis=1  error=false
  Rspamd Log Should Contain
  ...  TEST_DIRECTORY keys: a:first.last+tag@sub.nobody.example a:first.last@sub.nobody.example d:sub.nobody.example d:nobody.example

NEGATIVE CACHING - A DOMAIN THAT IS NOT THERE
  Scan File  ${MESSAGE}  Rcpt=user@absent.example  Dir-Mode=domain
  Expect Identity  status=unresolved
  Expect Directory  redis=1
  # It appears in Redis, and nobody tells the cache
  Redis SET  rsid:d:absent.example  late-tenant
  Scan File  ${MESSAGE}  Rcpt=user@absent.example  Dir-Mode=domain
  Expect Identity  status=unresolved
  Expect Directory  requests=0  negative_hits=1
  # 9 seconds later it is still remembered as absent, 10 seconds later it is not
  Scan File  ${MESSAGE}  Rcpt=user@absent.example  Dir-Mode=domain  Clock-Advance=9
  Expect Identity  status=unresolved
  Expect Directory  requests=0
  Scan File  ${MESSAGE}  Rcpt=user@absent.example  Dir-Mode=domain  Clock-Advance=1
  Expect Identity  status=resolved  tenant=late-tenant
  Expect Directory  redis=1

NEGATIVE CACHING - A MAILBOX UNDER A DOMAIN WITH NO OWNER IS NOT REMEMBERED
  Scan File  ${MESSAGE}  Rcpt=random1@free.example
  Expect Identity  status=unresolved
  Expect Directory  redis=1
  # The domain is remembered as absent, the mailbox is asked again
  Scan File  ${MESSAGE}  Rcpt=random1@free.example
  Expect Identity  status=unresolved
  Expect Directory  redis=1  negative_hits=1

NEGATIVE CACHING - A MAILBOX UNDER AN OWNED DOMAIN IS REMEMBERED
  Scan File  ${MESSAGE}  Rcpt=nobody@redis.example
  Expect Identity  status=resolved  tenant=redis-tenant  source=rcpt_domain
  Scan File  ${MESSAGE}  Rcpt=nobody@redis.example
  Expect Identity  status=resolved  tenant=redis-tenant  source=rcpt_domain
  Expect Directory  requests=0  negative_hits=1

POSITIVE CACHING - 30 SECONDS
  Scan File  ${MESSAGE}  Rcpt=user@ttl.example  Dir-Mode=domain
  Expect Identity  status=resolved  tenant=ttl-tenant
  Redis SET  rsid:d:ttl.example  moved-tenant
  Scan File  ${MESSAGE}  Rcpt=user@ttl.example  Dir-Mode=domain  Clock-Advance=29
  Expect Identity  status=resolved  tenant=ttl-tenant
  Expect Directory  requests=0  hits=1
  Scan File  ${MESSAGE}  Rcpt=user@ttl.example  Dir-Mode=domain  Clock-Advance=1
  Expect Identity  status=resolved  tenant=moved-tenant
  Expect Directory  redis=1

REVISION - A CHANGED REV KEY EMPTIES THE CACHE
  Scan File  ${MESSAGE}  Rcpt=user@rev.example  Dir-Mode=domain
  Expect Identity  status=resolved  tenant=rev-tenant
  # The directory changes and says so
  Redis SET  rsid:d:rev.example  rev-tenant-2
  Redis SET  rsid:rev  2
  # A cached entry is used until some scan has a reason to ask Redis
  Scan File  ${MESSAGE}  Rcpt=user@rev.example  Dir-Mode=domain
  Expect Identity  status=resolved  tenant=rev-tenant
  Expect Directory  requests=0  flushes=0
  Scan File  ${MESSAGE}  Rcpt=user@rev-trigger.example  Dir-Mode=domain
  Expect Identity  status=unresolved
  # The triggering lookup discards the old generation and reads again.
  Expect Directory  redis=2  flushes=1
  Scan File  ${MESSAGE}  Rcpt=user@rev.example  Dir-Mode=domain
  Expect Identity  status=resolved  tenant=rev-tenant-2
  Expect Directory  redis=1  flushes=0
  Rspamd Log Should Contain  the revision of the backend `redis` has changed

IDN DOMAIN - U-LABELS AND A-LABELS ARE ONE KEY
  [Documentation]  The recipient comes in UTF-8; the directory has the A-label
  Scan File  ${MESSAGE}  Rcpt=user@b\xc3\xbccher.example
  Rspamd Log Should Contain  TEST_DIRECTORY keys: a:user@xn--bcher-kva.example d:xn--bcher-kva.example
  Expect Identity  status=resolved  tenant=idn-tenant
  Scan File  ${MESSAGE}  Rcpt=user@XN--Bcher-KVA.example  Dir-Mode=domain
  Expect Identity  status=resolved  tenant=idn-tenant
  Expect Directory  requests=0  hits=1

EQUIVALENT DOMAIN - THE DOMAIN ITSELF FIRST, THEN THE OPERATOR'S FOLD
  Scan File  ${MESSAGE}  Rcpt=user@alias.example  Dir-Mode=domain
  Rspamd Log Should Contain  TEST_DIRECTORY keys: d:alias.example d:canonical.example
  Expect Identity  status=resolved  tenant=fold-tenant
  Rspamd Log Should Contain  TEST_DIRECTORY found: d:canonical.example
  # An entry of the domain itself wins
  Scan File  ${MESSAGE}  Rcpt=user@own.alias-two.example  Dir-Mode=domain
  Expect Identity  status=unresolved

TWO BACKENDS - THE SAME ANSWER
  Scan File  ${MESSAGE}  Rcpt=user@same.example  Dir-Mode=domain
  Expect Identity  status=resolved  tenant=map-tenant

TWO BACKENDS - DIFFERENT ANSWERS ARE NO ANSWER
  Scan File  ${MESSAGE}  Rcpt=user@conflict.example  Dir-Mode=domain
  Expect Identity  status=ambiguous  tenant=-  account=-
  Rspamd Log Should Contain
  ...  the value of `d:conflict.example` cannot be used (the backends `local` and `redis` disagree)

BAD VALUE - THE KEY IS AMBIGUOUS
  Scan File  ${MESSAGE}  Rcpt=user@bad.example  Dir-Mode=domain  Clock-Advance=60
  Expect Identity  status=ambiguous  tenant=-
  Rspamd Log Should Contain  the value of `d:bad.example` cannot be used (bad tenant id)
  Scan File  ${MESSAGE}  Rcpt=user@profile.example  Dir-Mode=domain  Clock-Advance=60
  Expect Identity  status=ambiguous  tenant=-
  Rspamd Log Should Contain
  ...  the value of `d:profile.example` cannot be used (names a settings id (profile))

TENANT KEYS - LINES OF THE CONFIGURATION AND REDIS
  Scan File  ${MESSAGE}  Dir-Mode=tenant  Dir-Tenant=map-tenant
  Expect Identity  status=resolved  tenant=map-tenant
  Scan File  ${MESSAGE}  Dir-Mode=tenant  Dir-Tenant=redis-tenant
  Expect Identity  status=resolved  tenant=redis-tenant
  Scan File  ${MESSAGE}  Dir-Mode=tenant  Dir-Tenant=no-such-tenant
  Expect Identity  status=unresolved

LOGIN - A MAP THAT IS COMPARED EXACTLY
  Scan File  ${MESSAGE}  MTA-Tag=msa  User=Bob@Example.com  Dir-Mode=login
  Expect Identity  status=resolved  tenant=login-tenant  account=bob@example.com  lane=outbound
  # The map backend alone has logins: nothing is asked from Redis
  Expect Directory  requests=1  redis=0
  Scan File  ${MESSAGE}  MTA-Tag=msa  User=nobody@example.com  Dir-Mode=login
  Expect Identity  status=unresolved

NETWORK - THE RADIX IS IN MEMORY
  Scan File  ${MESSAGE}  IP=192.0.2.1  Dir-Mode=ip
  Expect Identity  status=resolved  tenant=net-tenant  source=ip_sender
  Expect Directory  requests=0
  # The most specific network
  Scan File  ${MESSAGE}  IP=192.0.2.200  Dir-Mode=ip
  Expect Identity  status=resolved  tenant=narrow-tenant
  Scan File  ${MESSAGE}  IP=203.0.113.1  Dir-Mode=ip
  Expect Identity  status=unresolved
  Scan File  ${MESSAGE}  IP=198.51.100.7  Dir-Mode=ip
  Expect Identity  status=ambiguous

MAP BACKEND - A RELOADED MAP IS SEEN AT ONCE
  [Documentation]  The clock of the cache stands still, so only the reload
  ...  itself can make the new line visible
  Scan File  ${MESSAGE}  Rcpt=user@reloaded.example  Dir-Mode=domain
  Expect Identity  status=unresolved
  ${map} =  Get File  ${DOMAINS_MAP}
  Create File  ${RSPAMD_DIRECTORY_MAP}.new  ${map}reloaded.example reload-tenant\n
  Move File  ${RSPAMD_DIRECTORY_MAP}.new  ${RSPAMD_DIRECTORY_MAP}
  Wait Until Keyword Succeeds  30x  1s  Domain Resolves To  reloaded.example  reload-tenant
  # What was there before the reload still is
  Scan File  ${MESSAGE}  Rcpt=user@map.example  Dir-Mode=domain
  Expect Identity  status=resolved  tenant=map-tenant

DEAD REDIS - AN ERROR, NOT A MISS
  [Documentation]  Certificate subjects live in a Redis that is not there: the
  ...  lookup fails at once and the scan goes on with an error identity
  Wait Until Keyword Succeeds  3x  1s  Dead Backend Scan Is Quick
  Rspamd Log Should Contain  TEST_DIRECTORY error: the backend `dead` has failed:
  # The other backends are as they were
  Scan File  ${MESSAGE}  Rcpt=user@map.example
  Expect Identity  status=resolved  tenant=map-tenant

SLOW REDIS - AN ERROR WITHIN THE TIMEOUT OF THE IDENTITY
  [Documentation]  Redis does not answer for 4 seconds. The directory gives up
  ...  on its own before identity.timeout (200 ms) and says that it has
  ...  failed, which is neither "not found" nor a cache entry: once Redis
  ...  answers again the same key is found.
  Wait Until Keyword Succeeds  3x  1s  Paused Redis Scan Is Quick
  Rspamd Log Should Contain  TEST_DIRECTORY error: the backend `redis` has failed: timeout
  Redis Command  CLIENT  UNPAUSE
  Wait Until Keyword Succeeds  30x  1s  Domain Resolves To  slow.example  slow-tenant

CONFIGURATION - A DIRECTORY NEEDS CONNECTORS
  ${result} =  Directory Config Test  ${EMPTY}
  ...  backends = [ { type = "map"; domains = ["example.com acme"]; } ];
  Should Not Be Equal As Integers  ${result.rc}  0
  Should Contain  ${result.stdout}${result.stderr}  a directory is configured but no connector is

CONFIGURATION - A GOOD DIRECTORY IS ACCEPTED
  ${result} =  Directory Config Test  mx { clients = ["192.0.2.1"]; }
  ...  backends = [ { type = "map"; domains = ["example.com acme"]; } ]; cache_size = 1000; cache_ttl = 1min;
  Should Be Equal As Integers  ${result.rc}  0  msg=${result.stdout}${result.stderr}  values=false
  Should Contain  ${result.stdout}  syntax OK

CONFIGURATION - BAD DIRECTORIES ARE REFUSED
  [Template]  Directory Is Refused
  # The shape, checked when the section is read
  backends = [ { domains = ["example.com acme"]; } ];
  ...  backend #1 has no `type'
  backends = [ { type = "map"; domains = ["example.com acme"]; } ]; ttl = 30;
  ...  `directory': unknown option `ttl'
  cache_size = 100;
  ...  `directory' has no backend
  # What a backend takes, checked when the plugins are loaded
  backends = [ { type = "nosuch"; } ];
  ...  backend `nosuch`: unknown type `nosuch`
  backends = [ { type = "map"; domain = "/nonexistent"; } ];
  ...  backend `map`: unknown option `domain`
  backends = [ { type = "redis"; servers = "127.0.0.1"; timeout = 5s; } ];
  ...  backend `redis`: `timeout` (5) is above identity.timeout (0.2)

*** Keywords ***
Identity Directory Setup
  Run Redis
  ${RSPAMD_DIRECTORY_MAP} =  Make Temporary File
  Set Suite Variable  ${RSPAMD_DIRECTORY_MAP}
  Copy File  ${DOMAINS_MAP}  ${RSPAMD_DIRECTORY_MAP}
  Redis SET  rsid:rev  1
  Redis SET  rsid:d:redis.example  redis-tenant
  Redis SET  rsid:a:boss@redis.example  {"tenant":"redis-tenant","account":"boss@redis.example"}
  Redis SET  rsid:d:redis-wide.example  {"tenant":"wide-tenant","flags":["subdomains"]}
  Redis SET  rsid:d:ttl.example  ttl-tenant
  Redis SET  rsid:d:rev.example  rev-tenant
  Redis SET  rsid:d:xn--bcher-kva.example  idn-tenant
  Redis SET  rsid:d:canonical.example  fold-tenant
  Redis SET  rsid:d:same.example  map-tenant
  Redis SET  rsid:d:conflict.example  other-tenant
  Redis SET  rsid:d:bad.example  Not A Tenant
  Redis SET  rsid:d:profile.example  {"tenant":"redis-tenant","profile":"outbound"}
  Redis SET  rsid:d:slow.example  slow-tenant
  Redis SET  rsid:t:redis-tenant  redis-tenant
  Rspamd Setup

Identity Directory Teardown
  Run Keyword And Ignore Error  Redis Command  CLIENT  UNPAUSE
  Remove File  ${RSPAMD_DIRECTORY_MAP}
  Rspamd Redis Teardown

Expect Identity
  [Documentation]  Every `field=value` must be an option of IDENTITY_DUMP
  [Arguments]  @{fields}
  FOR  ${field}  IN  @{fields}
    Expect Symbol With Option  IDENTITY_DUMP  ${field}
  END

Expect Directory
  [Documentation]  What the directory has done for the last scan: requests to
  ...  all backends and to Redis, answers of the cache, flushes of the cache
  [Arguments]  @{fields}
  FOR  ${field}  IN  @{fields}
    Expect Symbol With Option  DIRECTORY_STATS  ${field}
  END

Domain Resolves To
  [Arguments]  ${domain}  ${tenant}
  Scan File  ${MESSAGE}  Rcpt=user@${domain}  Dir-Mode=domain
  Expect Identity  status=resolved  tenant=${tenant}

Redis Command
  [Arguments]  @{args}
  ${result} =  Run Process  redis-cli  -h  ${RSPAMD_REDIS_ADDR}  -p  ${RSPAMD_REDIS_PORT}  @{args}
  Log  ${result.stdout}
  Log  ${result.stderr}
  Should Be Equal As Integers  ${result.rc}  0

Dead Backend Scan Is Quick
  ${started} =  Evaluate  time.monotonic()  modules=time
  Scan File  ${MESSAGE}  Dir-Mode=cert  Dir-Cert=CN\=Relay 1,O\=Example Corp
  ${elapsed} =  Evaluate  time.monotonic() - ${started}  modules=time
  Expect Identity  status=error  tenant=-  account=-  sealed=true
  Expect Symbol With Option  IDENTITY_EARLY  status=error
  Expect Directory  error=true
  Should Be True  ${elapsed} < 5  msg=the scan took ${elapsed} seconds

Paused Redis Scan Is Quick
  [Documentation]  The pause is longer than the bound that is checked, and it
  ...  is over before the next attempt, if there is one
  Redis Command  CLIENT  UNPAUSE
  Redis Command  CLIENT  PAUSE  4000  ALL
  ${started} =  Evaluate  time.monotonic()  modules=time
  Scan File  ${MESSAGE}  Rcpt=user@slow.example  Dir-Mode=domain
  ${elapsed} =  Evaluate  time.monotonic() - ${started}  modules=time
  Expect Identity  status=error  tenant=-  account=-  sealed=true
  Expect Symbol With Option  IDENTITY_EARLY  status=error
  Expect Directory  redis=1  error=true
  Should Be True  ${elapsed} < 3  msg=the scan took ${elapsed} seconds

Rspamd Log Should Contain
  [Arguments]  ${text}
  ${log} =  Get File  ${RSPAMD_TMPDIR}/rspamd.log  encoding_errors=ignore
  Should Contain  ${log}  ${text}  msg=no '${text}' in rspamd.log  values=false

Directory Config Test
  [Documentation]  `rspamadm configtest` of a configuration with these
  ...  connectors and this content of `identity.directory`
  [Arguments]  ${connectors}  ${directory}
  ${conf} =  Catenate  SEPARATOR=\n
  ...  options { pidfile = "${RSPAMD_TMPDIR}/configtest.pid"; }
  ...  identity {
  ...    timeout = 200ms;
  ...    connectors { ${connectors} }
  ...    directory { ${directory} }
  ...  }
  Create File  ${RSPAMD_TMPDIR}/directory.conf  ${conf}
  ${result} =  Run Process  ${RSPAMADM}  configtest  -c  ${RSPAMD_TMPDIR}/directory.conf
  Log  ${result.stdout}
  Log  ${result.stderr}
  RETURN  ${result}

Directory Is Refused
  [Arguments]  ${directory}  ${why}
  ${result} =  Directory Config Test  mx { clients = ["192.0.2.1"]; }  ${directory}
  Should Not Be Equal As Integers  ${result.rc}  0  msg=accepted: ${directory}  values=false
  Should Contain  ${result.stdout}${result.stderr}  ${why}
  Should Contain  ${result.stdout}${result.stderr}  syntax BAD
