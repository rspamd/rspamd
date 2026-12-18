*** Settings ***
Documentation   The tools that tell who a scan would be for and that fill
...             the identity directory: the `/identity/resolve` command of
...             the controller (only the connect stage runs: no symbol, no
...             learning, no statistics, no history row), `rspamadm identity
...             resolve` (the same question, answered from the configuration
...             alone) and `rspamadm identity import` (alias tables of an MTA
...             as directory entries, into Redis and into a map file).
Suite Setup     Identity Tools Setup
Suite Teardown  Rspamd Redis Teardown
Library         Collections
Library         OperatingSystem
Library         Process
Library         String
Library         ${RSPAMD_TESTDIR}/lib/rspamd.py
Resource        ${RSPAMD_TESTDIR}/lib/rspamd.robot
Variables       ${RSPAMD_TESTDIR}/lib/vars.py

*** Variables ***
${CONFIG}                  ${RSPAMD_TESTDIR}/configs/identity_tools.conf
${MAP_CONFIG}              ${RSPAMD_TESTDIR}/configs/identity_tools_map.conf
${HTTP_CONFIG}             ${RSPAMD_TESTDIR}/configs/identity_tools_http.conf
${PLUGIN_CONFIG}           ${RSPAMD_TESTDIR}/configs/identity_tools_plugin.conf
${CONTROLLER_ERRORS}       False
${ENABLE_PASSWORD}         identity-enable
${READ_PASSWORD}           identity-read
${MESSAGE}                 ${RSPAMD_TESTDIR}/messages/spam_message.eml
${SPAM}                    ${RSPAMD_TESTDIR}/messages/spam.eml
${REDIS_SCOPE}             Suite
${RSPAMD_SCOPE}            Suite
${RSPAMD_URL_TLD}          ${RSPAMD_TESTDIR}/../lua/unit/test_tld.dat
${PROBE_LINE}              tools_probe: a symbol runs
${VIRTUAL}                 SEPARATOR=\n
...    # A virtual alias map of Postfix
...    imported.example${SPACE*4}anything
...    sales@acme.example${SPACE*3}bob@acme.example
...    team@acme.example${SPACE*4}alice@acme.example, bob@acme.example
...    @acme.example${SPACE*8}catchall@acme.example
...    info@imported.example${SPACE*2}Helen+tag@imported.example
...    chain@imported.example${SPACE}info@imported.example
...    ${EMPTY}
${ALIASES}                 SEPARATOR=\n
...    # An aliases file
...    postmaster: root
...    root:${SPACE*5}admin@acme.example
...    staff:${SPACE*4}alice, bob
...    pipe:${SPACE*5}"|/bin/true"
...    ${EMPTY}

*** Test Cases ***
RESOLVE - A PRIVILEGED COMMAND
  @{result} =  HTTP  GET  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_CONTROLLER}  /identity/resolve?rcpt=x@acme.example
  Should Be Equal As Integers  ${result}[0]  401
  &{headers} =  Create Dictionary  Password=${READ_PASSWORD}
  @{result} =  HTTP  GET  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_CONTROLLER}  /identity/resolve?rcpt=x@acme.example
  ...  headers=${headers}
  Should Be Equal As Integers  ${result}[0]  401
  Resolve  query=rcpt=x@acme.example

RESOLVE - INBOUND THROUGH A CONNECTOR
  Resolve  query=connector=mx&rcpt=Any.One%2Btag@Acme.Example&from=someone@elsewhere.example
  Identity Is  status=resolved  tenant=acme  account=any.one@acme.example  lane=inbound
  ...  source=rcpt_domain  connector=mx
  Should Be Equal  ${RESOLVED}[principal_recipient]  any.one@acme.example
  Should Be True  ${RESOLVED}[directory]
  Evidence Is  rule=inbound  key=d:acme.example
  # Every key that was asked about, found or not
  Key Was Looked Up  d:acme.example  ${TRUE}
  Key Was Looked Up  a:any.one+tag@acme.example  ${FALSE}
  Key Was Looked Up  a:any.one@acme.example  ${FALSE}
  Should Be Equal  ${RESOLVED}[inputs][rcpts][0]  Any.One+tag@Acme.Example
  Should Be Equal  ${RESOLVED}[inputs][from]  someone@elsewhere.example

RESOLVE - THE SAME AS HEADERS
  Resolve  query=${EMPTY}  Connector=mx  Rcpt=Any.One+tag@Acme.Example
  Identity Is  status=resolved  tenant=acme  account=any.one@acme.example  connector=mx

RESOLVE - A MAILBOX ENTRY AND THE LAYERS OF SUCH A SCAN
  Resolve  query=connector=mx&rcpt=Boss%2Bx@acme.example
  Identity Is  status=resolved  tenant=acme  account=ceo@acme.example
  Key Was Looked Up  a:boss@acme.example  ${TRUE}
  ${layer} =  Set Variable  ${RESOLVED}[evidence][layers][0]
  Should Be Equal  ${layer}[name]  identity:a:boss@acme.example
  Should Be Equal  ${layer}[level]  per_user
  Should Be Equal As Integers  ${layer}[rank]  20
  # That an entry has settings is told, the settings are not
  Should Not Contain  ${RESOLVED_TEXT}  tools-boss-settings

RESOLVE - OUTBOUND BY A LOGIN
  Resolve  query=connector=msa&user=Bob@Acme.Example&from=bob@acme.example&rcpt=x@elsewhere.example
  Identity Is  status=resolved  tenant=acme  lane=outbound  source=auth
  ...  account=bob@acme.example  connector=msa
  Evidence Is  rule=outbound  key=u:bob@acme.example
  Should Be Equal  ${RESOLVED}[inputs][user]  Bob@Acme.Example
  # The principal recipient is the recipient, whatever the lane is
  Should Be Equal  ${RESOLVED}[principal_recipient]  x@elsewhere.example

RESOLVE - OUTBOUND BY THE NETWORK AND THE SENDER
  Resolve  query=connector=msa&ip=192.0.2.44&from=carol@acme.example
  Identity Is  status=resolved  tenant=acme  lane=outbound  source=ip_sender
  Should Be Equal  ${RESOLVED}[evidence][network][tenant]  acme
  Should Be Equal  ${RESOLVED}[inputs][ip]  192.0.2.44

RESOLVE - CROSS TENANT RECIPIENTS
  Resolve  query=connector=mx  Rcpt=a@acme.example, b@other.example, c@nowhere.example
  Identity Is  status=cross  lane=inbound  n_tenants=2  n_unowned=1
  Identity Has No  tenant  account
  ${tenants} =  Evaluate  sorted($RESOLVED['evidence']['tenants'])
  Should Be Equal As Strings  ${tenants}  ['acme', 'other']

RESOLVE - NOBODY OWNS THE RECIPIENT
  Resolve  query=connector=mx&rcpt=x@nowhere.example
  Identity Is  status=unresolved
  Identity Has No  tenant
  Should Contain  ${RESOLVED}[evidence][why]  no recipient has an owner

RESOLVE - WHAT A CONNECTOR MAY NOT TELL IS NOT TAKEN
  [Documentation]  The caller has the enable password; the answer is what
  ...  the connector that it names would get
  # `mx` is not trusted for a login: the scan stays inbound
  Resolve  query=connector=mx&user=bob@acme.example&rcpt=x@other.example
  Identity Is  lane=inbound  tenant=other
  Dictionary Should Not Contain Key  ${RESOLVED}[inputs]  user
  Should Not Be True  ${RESOLVED}[trust][user]
  Should Be True  ${RESOLVED}[trust][deliver_to]
  # ... and `msa` is not trusted for Deliver-To
  Resolve  query=connector=msa&user=bob@acme.example  Deliver-To=x@other.example
  Dictionary Should Not Contain Key  ${RESOLVED}[inputs]  deliver_to
  # No connector asserts but `api`
  Resolve  query=connector=mx&rcpt=x@other.example  Identity-Tenant=acme
  Identity Is  tenant=other  source=rcpt_domain
  Dictionary Should Not Contain Key  ${RESOLVED}[inputs]  asserted
  Resolve  query=connector=api&rcpt=x@other.example  Identity-Tenant=acme  Identity-Lane=outbound
  Identity Is  tenant=acme  source=asserted  lane=outbound  connector=api
  Should Be Equal  ${RESOLVED}[inputs][asserted][tenant]  acme
  Should Be True  ${RESOLVED}[trust][identity]

RESOLVE - WITHOUT A CONNECTOR THE ANSWER IS OF A STRANGER
  [Documentation]  Neither the address of the caller (it has the connector
  ...  `mx` here) nor its password is in the answer
  Resolve  query=rcpt=x@acme.example&user=bob@acme.example  Identity-Tenant=other  Deliver-To=y@other.example
  ...  IP=192.0.2.44
  Identity Is  status=resolved  tenant=acme  lane=inbound  account=x@acme.example
  Identity Has No  connector
  FOR  ${bit}  IN  identity  user  ip  deliver_to  settings
    Should Not Be True  ${RESOLVED}[trust][${bit}]
  END
  FOR  ${input}  IN  user  deliver_to  ip  asserted
    Dictionary Should Not Contain Key  ${RESOLVED}[inputs]  ${input}
  END

RESOLVE - ERRORS
  # A connector that is not configured
  &{headers} =  Create Dictionary  Password=${ENABLE_PASSWORD}
  @{result} =  HTTP  GET  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_CONTROLLER}
  ...  /identity/resolve?connector=nobody&rcpt=x@acme.example  headers=${headers}
  Should Be Equal As Integers  ${result}[0]  404
  Should Contain  ${result}[1].decode()  no connector is named
  # Resolve accepts scan arguments in the query, with the same source restrictions.
  @{result} =  HTTP  GET  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_CONTROLLER}
  ...  /identity/resolve?connector=mx&rcpt=x@acme.example&File=unused  headers=${headers}
  Should Be Equal As Integers  ${result}[0]  400
  Should Contain  ${result}[1].decode()  file and shm message sources are not allowed as query arguments
  # A directory that fails: an error identity, and why
  Resolve  query=connector=msa&user=bob@acme.example  TLS-Cert-Subject=CN=bob
  Identity Is  status=error  lane=outbound  source=none
  Identity Has No  tenant  account
  Should Contain  ${RESOLVED}[evidence][error]  the backend `dead` has failed
  # An assertion that cannot be used
  Resolve  query=connector=api&rcpt=x@acme.example  Identity-Tenant=Not A Tenant
  Identity Is  status=ambiguous
  Identity Has No  tenant

RESOLVE - NOTHING RUNS AND NOTHING IS WRITTEN
  [Documentation]  A real scan and a real learn leave their traces, so the
  ...  counters are known to move; then a series of resolve requests, one of
  ...  them with a message in its body, moves none of them
  Scan File  ${MESSAGE}  Rcpt=x@acme.example
  Expect Symbol  TOOLS_PROBE
  Learn  spam  ${SPAM}  Deliver-To=x@acme.example
  ${before} =  Traces
  Should Be True  ${before}[scanned] >= 1
  Should Be True  ${before}[learned] >= 1
  Should Be True  ${before}[probe] >= 1
  Should Be True  ${before}[history] >= 1
  Resolve  query=connector=mx&rcpt=x@acme.example
  Resolve  query=connector=msa&user=bob@acme.example&rcpt=y@other.example
  Resolve  query=connector=api&rcpt=x@other.example  Identity-Tenant=acme
  Resolve  query=connector=msa&user=bob@acme.example  TLS-Cert-Subject=CN=bob
  # A body is not read: nothing is scanned and nothing is learned from it
  ${body} =  Get Binary File  ${SPAM}
  &{headers} =  Create Dictionary  Password=${ENABLE_PASSWORD}  Deliver-To=x@acme.example
  @{result} =  HTTP  POST  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_CONTROLLER}
  ...  /identity/resolve?connector=mx&rcpt=x@acme.example  data=${body}  headers=${headers}
  Should Be Equal As Integers  ${result}[0]  200
  ${res} =  Check JSON  ${result}[1]
  Should Be Equal  ${res}[identity][tenant]  acme
  ${after} =  Traces
  Dictionaries Should Be Equal  ${before}  ${after}
  # The workers are still there
  Scan File  ${MESSAGE}  Rcpt=x@acme.example
  Expect Symbol With Option  IDENTITY_DUMP  tenant=acme

RSPAMADM RESOLVE - THE SAME ANSWER FROM THE CONFIGURATION ALONE
  ${result} =  Identity Tool  ${CONFIG}  resolve  --connector  mx  --rcpt  Boss+x@acme.example  --json
  Should Be Equal As Integers  ${result.rc}  0
  ${res} =  Evaluate  json.loads($result.stdout)
  Should Be Equal  ${res}[identity][status]  resolved
  Should Be Equal  ${res}[identity][tenant]  acme
  Should Be Equal  ${res}[identity][account]  ceo@acme.example
  Should Be Equal  ${res}[identity][connector]  mx
  Should Be Equal  ${res}[evidence][rule]  inbound
  Should Be Equal  ${res}[evidence][layers][0][name]  identity:a:boss@acme.example
  # And for a human
  ${result} =  Identity Tool  ${CONFIG}  resolve  -C  msa  -u  Bob@Acme.Example  -f  bob@acme.example
  Should Be Equal As Integers  ${result.rc}  0
  Should Match Regexp  ${result.stdout}  (?m)^status:\\s+resolved$
  Should Match Regexp  ${result.stdout}  (?m)^tenant:\\s+acme$
  Should Match Regexp  ${result.stdout}  (?m)^lane:\\s+outbound$
  Should Match Regexp  ${result.stdout}  (?m)^decided by:\\s+u:bob@acme.example$
  Should Match Regexp  ${result.stdout}  (?m)^trusted for:\\s+user,ip$

RSPAMADM RESOLVE - THE TRUST GATE IS THE ONE OF THE SCANS
  ${result} =  Identity Tool  ${CONFIG}  resolve  -r  x@acme.example  -u  bob@acme.example
  ...  --tenant  other  --json
  Should Be Equal As Integers  ${result.rc}  0
  ${res} =  Evaluate  json.loads($result.stdout)
  Should Be Equal  ${res}[identity][tenant]  acme
  Should Be Equal  ${res}[identity][lane]  inbound
  Dictionary Should Not Contain Key  ${res}[identity]  connector
  Dictionary Should Not Contain Key  ${res}[inputs]  user
  Dictionary Should Not Contain Key  ${res}[inputs]  asserted
  ${result} =  Identity Tool  ${CONFIG}  resolve  -C  api  -r  x@acme.example  --tenant  other  --json
  ${res} =  Evaluate  json.loads($result.stdout)
  Should Be Equal  ${res}[identity][tenant]  other
  Should Be Equal  ${res}[identity][source]  asserted
  ${result} =  Identity Tool  ${CONFIG}  resolve  -C  nobody  -r  x@acme.example
  Should Be Equal As Integers  ${result.rc}  1
  Should Contain  ${result.stderr}  no connector is named

RSPAMADM RESOLVE - A DIRECTORY IN REDIS AND ONE THAT FAILS
  ${result} =  Identity Tool  ${CONFIG}  resolve  -C  mx  -r  Who+x@redis.example  --json
  Should Be Equal As Integers  ${result.rc}  0
  ${res} =  Evaluate  json.loads($result.stdout)
  Should Be Equal  ${res}[identity][status]  resolved
  Should Be Equal  ${res}[identity][tenant]  redis-tenant
  Should Be Equal  ${res}[identity][account]  who@redis.example
  ${result} =  Identity Tool  ${CONFIG}  resolve  -C  msa  -u  bob@acme.example  --cert-subject  CN\=bob  --json
  Should Be Equal As Integers  ${result.rc}  0
  ${res} =  Evaluate  json.loads($result.stdout)
  Should Be Equal  ${res}[identity][status]  error
  Should Contain  ${res}[evidence][error]  the backend `dead` has failed

IMPORT - A VIRTUAL ALIAS MAP, DRY RUN
  Create File  ${RSPAMD_TMPDIR}/virtual  ${VIRTUAL}
  ${result} =  Identity Tool  ${CONFIG}  import  --redis  -D  imported.example  -T  imported
  ...  ${RSPAMD_TMPDIR}/virtual
  Should Be Equal As Integers  ${result.rc}  0
  Should Contain  ${result.stdout}  SET rsid:a:sales@acme.example {"account":"bob@acme.example"}
  Should Contain  ${result.stdout}  SET rsid:a:info@imported.example {"account":"helen@imported.example"}
  # An alias of an alias has the account at the end of the chain
  Should Contain  ${result.stdout}  SET rsid:a:chain@imported.example {"account":"helen@imported.example"}
  Should Contain  ${result.stdout}  SET rsid:d:imported.example imported
  Should Contain  ${result.stdout}  INCR rsid:rev
  Should Not Contain  ${result.stdout}  team@acme.example
  Should Not Contain  ${result.stdout}  catchall
  Should Contain  ${result.stderr}  mode=dry-run
  Should Contain  ${result.stderr}  lines=6 aliases=4 entries=4 written=0
  Should Contain  ${result.stderr}  left out: lists=1 catch-alls=1
  Should Contain  ${result.stderr}  warning: line 4: the alias team@acme.example is left out
  Should Contain  ${result.stderr}  warning: line 5: the catch-all @acme.example is left out
  # Nothing was written
  ${n} =  Redis Reply  EXISTS  rsid:a:sales@acme.example  rsid:d:imported.example  rsid:rev
  Should Be Equal As Integers  ${n}  0

IMPORT - INTO REDIS, AND THE SCANS THAT FOLLOW
  # Before: the alias is a mailbox of its own, the domain is nobody's
  Scan File  ${MESSAGE}  Rcpt=sales+q4@acme.example
  Expect Symbol With Option  IDENTITY_DUMP  account=sales@acme.example
  ${result} =  Identity Tool  ${CONFIG}  import  --redis  --write  --quiet  -D  imported.example
  ...  -T  imported  ${RSPAMD_TMPDIR}/virtual
  Should Be Equal As Integers  ${result.rc}  0
  Should Contain  ${result.stderr}  mode=write
  Should Contain  ${result.stderr}  entries=4 written=4 kept=0
  Should Not Contain  ${result.stderr}  warning:
  ${value} =  Redis Reply  GET  rsid:a:sales@acme.example
  Should Be Equal  ${value}  {"account":"bob@acme.example"}
  ${rev} =  Redis Reply  GET  rsid:rev
  Should Be Equal As Integers  ${rev}  1
  # A scan that has to ask Redis sees that the revision has moved, and the
  # worker forgets what it knew: a domain that nobody owned has an owner
  Scan File  ${MESSAGE}  Rcpt=Chain@Imported.Example
  Expect Symbol With Option  IDENTITY_DUMP  status=resolved
  Expect Symbol With Option  IDENTITY_DUMP  tenant=imported
  Expect Symbol With Option  IDENTITY_DUMP  account=helen@imported.example
  # ... and the mailbox that was its own account is an alias now
  Scan File  ${MESSAGE}  Rcpt=sales+q4@acme.example
  Expect Symbol With Option  IDENTITY_DUMP  status=resolved
  Expect Symbol With Option  IDENTITY_DUMP  tenant=acme
  Expect Symbol With Option  IDENTITY_DUMP  account=bob@acme.example
  # The controller and the tool tell the same
  Resolve  query=connector=mx&rcpt=sales@acme.example
  Identity Is  tenant=acme  account=bob@acme.example
  Key Was Looked Up  a:sales@acme.example  ${TRUE}
  ${result} =  Identity Tool  ${CONFIG}  resolve  -C  mx  -r  info@imported.example  --json
  ${res} =  Evaluate  json.loads($result.stdout)
  Should Be Equal  ${res}[identity][tenant]  imported
  Should Be Equal  ${res}[identity][account]  helen@imported.example

IMPORT - WHAT IS THERE IS KEPT WITHOUT --FORCE
  Redis SET  rsid:a:sales@acme.example  {"account":"alice@acme.example"}
  ${result} =  Identity Tool  ${CONFIG}  import  --redis  --write  --quiet  -D  imported.example
  ...  -T  imported  ${RSPAMD_TMPDIR}/virtual
  Should Be Equal As Integers  ${result.rc}  0
  Should Contain  ${result.stderr}  written=0 kept=4
  ${value} =  Redis Reply  GET  rsid:a:sales@acme.example
  Should Be Equal  ${value}  {"account":"alice@acme.example"}
  ${rev} =  Redis Reply  GET  rsid:rev
  Should Be Equal As Integers  ${rev}  1
  ${result} =  Identity Tool  ${CONFIG}  import  --redis  --write  --force  --quiet
  ...  -D  imported.example  -T  imported  ${RSPAMD_TMPDIR}/virtual
  Should Contain  ${result.stderr}  written=4 kept=0
  ${value} =  Redis Reply  GET  rsid:a:sales@acme.example
  Should Be Equal  ${value}  {"account":"bob@acme.example"}
  ${rev} =  Redis Reply  GET  rsid:rev
  Should Be Equal As Integers  ${rev}  2

IMPORT - AN ALIASES FILE NEEDS A DOMAIN
  Create File  ${RSPAMD_TMPDIR}/aliases  ${ALIASES}
  ${result} =  Identity Tool  ${CONFIG}  import  --type  aliases  ${RSPAMD_TMPDIR}/aliases
  Should Be Equal As Integers  ${result.rc}  1
  Should Contain  ${result.stderr}  have no domain

IMPORT - AN ALIASES FILE INTO A MAP, DRY RUN AND FOR REAL
  ${addresses} =  Set Variable  ${RSPAMD_TMPDIR}/imported_addresses.map
  ${domains} =  Set Variable  ${RSPAMD_TMPDIR}/imported_domains.map
  @{common} =  Create List  import  --type  aliases  -D  mapped.example  -T  mapped
  ...  --map  ${addresses}  --domains-map  ${domains}
  ${result} =  Identity Tool  ${CONFIG}  @{common}  ${RSPAMD_TMPDIR}/aliases
  Should Be Equal As Integers  ${result.rc}  0
  Should Contain  ${result.stdout}  postmaster@mapped.example {"account":"admin@acme.example"}
  Should Contain  ${result.stdout}  root@mapped.example {"account":"admin@acme.example"}
  Should Contain  ${result.stdout}  mapped.example mapped
  Should Not Contain  ${result.stdout}  staff
  Should Not Contain  ${result.stdout}  pipe
  Should Contain  ${result.stderr}  mode=dry-run
  Should Contain  ${result.stderr}  aliases=4 entries=3 written=0
  Should Contain  ${result.stderr}  left out: lists=1 catch-alls=0 not-mailboxes=1
  File Should Not Exist  ${addresses}
  File Should Not Exist  ${domains}
  # For real
  ${result} =  Identity Tool  ${CONFIG}  @{common}  --write  ${RSPAMD_TMPDIR}/aliases
  Should Be Equal As Integers  ${result.rc}  0
  Should Contain  ${result.stderr}  mode=write
  Should Contain  ${result.stderr}  entries=3 written=3
  ${text} =  Get File  ${addresses}
  Should Contain  ${text}  postmaster@mapped.example {"account":"admin@acme.example"}
  Should Contain  ${text}  root@mapped.example {"account":"admin@acme.example"}
  ${text} =  Get File  ${domains}
  Should Contain  ${text}  mapped.example mapped
  # A file that is there is not replaced by chance
  ${result} =  Identity Tool  ${CONFIG}  @{common}  --write  ${RSPAMD_TMPDIR}/aliases
  Should Be Equal As Integers  ${result.rc}  1
  Should Contain  ${result.stderr}  exists: --force replaces it
  ${result} =  Identity Tool  ${CONFIG}  @{common}  --write  --force  ${RSPAMD_TMPDIR}/aliases
  Should Be Equal As Integers  ${result.rc}  0

IMPORT - A DIRECTORY OF THE WRITTEN MAPS RESOLVES
  [Documentation]  The maps are the directory of another configuration
  ${result} =  Identity Tool  ${MAP_CONFIG}  resolve  -C  mx  -r  Postmaster+x@Mapped.Example  --json
  Should Be Equal As Integers  ${result.rc}  0
  ${res} =  Evaluate  json.loads($result.stdout)
  Should Be Equal  ${res}[identity][status]  resolved
  Should Be Equal  ${res}[identity][tenant]  mapped
  Should Be Equal  ${res}[identity][account]  admin@acme.example
  Should Be Equal  ${res}[evidence][key]  d:mapped.example

RSPAMADM RESOLVE - A MAP THAT WAS NEVER READ IS NOT AN EMPTY ONE
  [Documentation]  The domains of this directory are a map of an url, and
  ...  this host has no cached copy of it. A server reads the map when it
  ...  runs; the tool cannot, and must not tell "nobody owns the recipient"
  ...  from a map that it has never seen
  ${result} =  Identity Tool  ${HTTP_CONFIG}  resolve  -C  mx  -r  x@acme.example  --json
  Should Be Equal As Integers  ${result.rc}  0
  ${res} =  Evaluate  json.loads($result.stdout)
  Should Be Equal  ${res}[identity][status]  error
  Dictionary Should Not Contain Key  ${res}[identity]  tenant
  Should Contain  ${res}[evidence][error]  the map `domains` was never read
  # A question that the lines of the configuration answer is answered
  ${result} =  Identity Tool  ${HTTP_CONFIG}  resolve  -C  msa  -u  bob@acme.example  --json
  Should Be Equal As Integers  ${result.rc}  0
  ${res} =  Evaluate  json.loads($result.stdout)
  Should Be Equal  ${res}[identity][status]  resolved
  Should Be Equal  ${res}[identity][tenant]  acme

IMPORT - A MAP NEEDS NO DIRECTORY THAT THE TOOL CAN BUILD
  [Documentation]  The directory of this configuration has a backend of a
  ...  plugin, which no tool knows. A dry run and a map file are made of the
  ...  alias table alone; only --redis writes where the directory reads
  ${addresses} =  Set Variable  ${RSPAMD_TMPDIR}/plugin_addresses.map
  @{common} =  Create List  import  --type  aliases  -D  mapped.example
  ${result} =  Identity Tool  ${PLUGIN_CONFIG}  @{common}  ${RSPAMD_TMPDIR}/aliases
  Should Be Equal As Integers  ${result.rc}  0
  Should Contain  ${result.stdout}  root@mapped.example {"account":"admin@acme.example"}
  Should Contain  ${result.stderr}  mode=dry-run
  ${result} =  Identity Tool  ${PLUGIN_CONFIG}  @{common}  --map  ${addresses}  --write
  ...  ${RSPAMD_TMPDIR}/aliases
  Should Be Equal As Integers  ${result.rc}  0
  Should Contain  ${result.stderr}  mode=write
  ${text} =  Get File  ${addresses}
  Should Contain  ${text}  root@mapped.example {"account":"admin@acme.example"}
  ${result} =  Identity Tool  ${PLUGIN_CONFIG}  @{common}  --redis  ${RSPAMD_TMPDIR}/aliases
  Should Be Equal As Integers  ${result.rc}  1
  Should Contain  ${result.stderr}  cannot set the identity directory up
  ${result} =  Identity Tool  ${PLUGIN_CONFIG}  resolve  -C  mx  -r  x@acme.example
  Should Be Equal As Integers  ${result.rc}  1
  Should Contain  ${result.stderr}  cannot set the identity directory up

IMPORT - A FILE ABOVE THE LIMIT IS NOT READ
  ${result} =  Identity Tool  ${CONFIG}  import  --max-size  16  ${RSPAMD_TMPDIR}/virtual
  Should Be Equal As Integers  ${result.rc}  1
  Should Contain  ${result.stderr}  above the limit of 16

IMPORT - A LIMIT THAT NO INTEGER HOLDS
  # Lua 5.3 and later have no integer for it: the limit is a very large one
  ${result} =  Identity Tool  ${CONFIG}  import  --max-size  1e19  -D  imported.example
  ...  ${RSPAMD_TMPDIR}/virtual
  Should Be Equal As Integers  ${result.rc}  0
  Should Contain  ${result.stdout}  sales@acme.example {"account":"bob@acme.example"}
  Should Not Contain  ${result.stderr}  integer
  ${result} =  Identity Tool  ${CONFIG}  import  --max-size  16.5  ${RSPAMD_TMPDIR}/virtual
  Should Be Equal As Integers  ${result.rc}  1
  Should Contain  ${result.stderr}  above the limit of 16
  ${result} =  Identity Tool  ${CONFIG}  import  --max-size\=-1  ${RSPAMD_TMPDIR}/virtual
  Should Be Equal As Integers  ${result.rc}  1
  Should Contain  ${result.stderr}  the size limit must be a number of bytes, got -1

IMPORT - A DIRECTORY IS NO EMPTY TABLE
  ${result} =  Identity Tool  ${CONFIG}  import  ${RSPAMD_TMPDIR}
  Should Be Equal As Integers  ${result.rc}  1
  Should Match Regexp  ${result.stderr}  cannot read|above the limit of

*** Keywords ***
Identity Tools Setup
  Run Redis
  Redis SET  rsid:d:redis.example  redis-tenant
  Rspamd Setup
  Wait Until Keyword Succeeds  30x  0.2s  TCP Connect  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_CONTROLLER}

Resolve
  [Documentation]  One `/identity/resolve` request with the enable password;
  ...  the answer is ${RESOLVED}, its text ${RESOLVED_TEXT}
  [Arguments]  ${query}  &{headers}
  Set To Dictionary  ${headers}  Password=${ENABLE_PASSWORD}
  @{result} =  HTTP  GET  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_CONTROLLER}
  ...  /identity/resolve?${query}  headers=${headers}
  Should Be Equal As Integers  ${result}[0]  200  msg=${result}[1]
  ${res} =  Check JSON  ${result}[1]
  Log  ${res}
  Set Test Variable  ${RESOLVED}  ${res}
  ${text} =  Evaluate  $result[1].decode('utf-8')
  Set Test Variable  ${RESOLVED_TEXT}  ${text}

Identity Is
  [Arguments]  &{fields}
  FOR  ${field}  ${value}  IN  &{fields}
    Dictionary Should Contain Key  ${RESOLVED}[identity]  ${field}
    Should Be Equal As Strings  ${RESOLVED}[identity][${field}]  ${value}
  END

Identity Has No
  [Arguments]  @{fields}
  FOR  ${field}  IN  @{fields}
    Dictionary Should Not Contain Key  ${RESOLVED}[identity]  ${field}
  END

Evidence Is
  [Arguments]  &{fields}
  FOR  ${field}  ${value}  IN  &{fields}
    Should Be Equal As Strings  ${RESOLVED}[evidence][${field}]  ${value}
  END

Key Was Looked Up
  [Arguments]  ${key}  ${found}
  ${hits} =  Evaluate  [k for k in $RESOLVED['evidence']['keys'] if k['key'] == $key]
  Length Should Be  ${hits}  1  msg=${key} is not among the keys that were looked up
  Should Be Equal  ${hits}[0][found]  ${found}

Learn
  [Arguments]  ${class}  ${file}  &{headers}
  ${body} =  Get Binary File  ${file}
  Set To Dictionary  ${headers}  Password=${ENABLE_PASSWORD}
  @{result} =  HTTP  POST  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_CONTROLLER}  /learn${class}
  ...  data=${body}  headers=${headers}
  Should Be Equal As Integers  ${result}[0]  200  msg=${result}[1]

Traces
  [Documentation]  Everything that a scan or a learn request leaves behind
  &{headers} =  Create Dictionary  Password=${ENABLE_PASSWORD}
  @{result} =  HTTP  GET  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_CONTROLLER}  /stat  headers=${headers}
  Should Be Equal As Integers  ${result}[0]  200
  ${stat} =  Check JSON  ${result}[1]
  @{result} =  HTTP  GET  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_CONTROLLER}  /history  headers=${headers}
  Should Be Equal As Integers  ${result}[0]  200
  ${history} =  Check JSON  ${result}[1]
  ${rows} =  Evaluate  len($history['rows'] if isinstance($history, dict) else $history)
  ${log} =  Get File  ${RSPAMD_TMPDIR}/rspamd.log  encoding_errors=ignore
  ${probe} =  Get Count  ${log}  ${PROBE_LINE}
  ${bayes} =  Redis Reply  EVAL
  ...  local n = 0 for _, k in ipairs(redis.call('KEYS', '*')) do if not k:find('^rsid:') then n = n + 1 end end return n
  ...  0
  &{traces} =  Create Dictionary  scanned=${stat}[scanned]  learned=${stat}[learned]
  ...  history=${rows}  probe=${probe}  redis_keys=${bayes}
  RETURN  ${traces}

Redis Reply
  [Documentation]  One Redis command, its reply as redis-cli prints it
  [Arguments]  @{command}
  ${result} =  Run Process  redis-cli  -h  ${RSPAMD_REDIS_ADDR}  -p  ${RSPAMD_REDIS_PORT}
  ...  @{command}
  Should Be Equal As Integers  ${result.rc}  0  msg=${result.stderr}
  RETURN  ${result.stdout}

Identity Tool
  [Documentation]  `rspamadm identity` with a configuration of the suite
  [Arguments]  ${config}  @{args}
  ${result} =  Run Process  ${RSPAMADM}
  ...  --var\=TMPDIR\=${RSPAMD_TMPDIR}  --var\=DBDIR\=${RSPAMD_TMPDIR}
  ...  --var\=LOCAL_CONFDIR\=/non-existent
  ...  --var\=CONFDIR\=${RSPAMD_TESTDIR}/../../conf/
  ...  identity  -c  ${config}  @{args}
  ...  env:RSPAMD_LOCAL_CONFDIR=/non-existent
  ...  env:RSPAMD_TMPDIR=${RSPAMD_TMPDIR}
  ...  env:RSPAMD_CONFDIR=${RSPAMD_TESTDIR}/../../conf/
  Log  ${result.stdout}
  Log  ${result.stderr}
  RETURN  ${result}
