*** Settings ***
Documentation   Who a scan was for, as it is told outside of the scan: the
...             `identity` block of the reply (only for a client whose
...             connector has the `identity` trust bit, also behind the
...             proxy), and the tenant, account and lane fields of the
...             exporters: metadata_exporter, history_redis and the
...             `identity` preset of the clickhouse plugin (against the stub
...             of the ClickHouse HTTP interface).
Suite Setup     Identity Exports Setup
Suite Teardown  Identity Exports Teardown
Library         Collections
Library         Process
Library         ${RSPAMD_TESTDIR}/lib/rspamd.py
Library         ${RSPAMD_TESTDIR}/cases/210_clickhouse/ch_stub_log.py
Resource        ${RSPAMD_TESTDIR}/lib/rspamd.robot
Variables       ${RSPAMD_TESTDIR}/lib/vars.py

*** Variables ***
${CONFIG}              ${RSPAMD_TESTDIR}/configs/identity_exports.conf
${MESSAGE}             ${RSPAMD_TESTDIR}/messages/spam_message.eml
${REDIS_SCOPE}         Suite
${RSPAMD_SCOPE}        Suite
${RSPAMD_URL_TLD}      ${RSPAMD_TESTDIR}/../lua/unit/test_tld.dat

*** Test Cases ***
REPLY - A CONNECTOR WITH THE BIT IS TOLD
  Scan File Via  ${MESSAGE}  socket_path=${SCAN_SOCK}  MTA-Tag=api  Rcpt=Any.One+tag@Example.Org
  Expect Symbol With Option  IDENTITY_DUMP  connector=api
  Reply Identity Is  lane=inbound  status=implicit  source=implicit  account=any.one@example.org
  Dictionary Should Not Contain Key  ${SCAN_RESULT}[identity]  tenant
  # Nothing else: the connector and the flags are not a part of the block
  ${n} =  Get Length  ${SCAN_RESULT}[identity]
  Should Be Equal As Integers  ${n}  4

REPLY - WHAT WAS ASSERTED IS TOLD BACK AS IT WAS TAKEN
  Scan File Via  ${MESSAGE}  socket_path=${SCAN_SOCK}  MTA-Tag=api  Rcpt=x@example.org
  ...  Identity-Tenant=acme  Identity-Account=Bob+x@Example.Org  Identity-Lane=outbound
  Reply Identity Is  tenant=acme  account=bob@example.org  lane=outbound
  ...  status=resolved  source=asserted

REPLY - AN ASSERTION THAT CANNOT BE USED
  Scan File Via  ${MESSAGE}  socket_path=${SCAN_SOCK}  MTA-Tag=api  Rcpt=x@example.org
  ...  Identity-Tenant=Not A Tenant
  Reply Identity Is  status=ambiguous  source=none  lane=inbound
  Dictionary Should Not Contain Key  ${SCAN_RESULT}[identity]  tenant
  Dictionary Should Not Contain Key  ${SCAN_RESULT}[identity]  account

REPLY - A CONNECTOR WITHOUT THE BIT IS NOT TOLD
  Scan File  ${MESSAGE}  Rcpt=x@example.org
  Expect Symbol With Option  IDENTITY_DUMP  connector=mx
  No Reply Identity
  Scan File  ${MESSAGE}  MTA-Tag=msa  User=bob@example.org  Rcpt=x@example.org
  Expect Symbol With Option  IDENTITY_DUMP  connector=msa
  Expect Symbol With Option  IDENTITY_DUMP  account=bob@example.org
  No Reply Identity
  Scan File Via  ${MESSAGE}  socket_path=${SCAN_SOCK}  MTA-Tag=quiet  Rcpt=x@example.org
  Expect Symbol With Option  IDENTITY_DUMP  connector=quiet
  No Reply Identity

REPLY - THE IMPLICIT CONNECTOR OF A UNIX SOCKET IS NOT TOLD
  [Documentation]  Such a client may assert, as before; a reply changes only
  ...  for a connector that the operator has given the bit to
  Scan File Via  ${MESSAGE}  socket_path=${SCAN_SOCK}  Rcpt=x@example.org  Identity-Tenant=acme
  Expect Symbol With Option  IDENTITY_DUMP  connector=unix
  Expect Symbol With Option  IDENTITY_DUMP  tenant=acme
  No Reply Identity

REPLY - NOTHING IN A REQUEST BUYS THE BLOCK
  [Documentation]  The connector comes from the socket: a tag chooses only
  ...  among the connectors of the peer, what is asserted is dropped, and a
  ...  hop header of a client that is no hop means nothing
  Scan File  ${MESSAGE}  Rcpt=x@example.org  MTA-Tag=api  Identity-Tenant=acme
  ...  Identity-Connector=api  Identity-Lane=outbound
  Expect Symbol With Option  IDENTITY_DUMP  connector=mx
  Expect Symbol With Option  IDENTITY_DUMP  tenant=-
  Expect Symbol With Option  IDENTITY_DUMP  lane=inbound
  No Reply Identity
  Scan File Via  ${MESSAGE}  port=${RSPAMD_PORT_NORMAL}  Rcpt=x@example.org
  ...  query=Identity-Connector=api&Identity-Tenant=acme&MTA-Tag=api
  Expect Symbol With Option  IDENTITY_DUMP  connector=mx
  No Reply Identity

REPLY - THE V3 RESULT HAS THE BLOCK FOR THE SAME CLIENTS
  ${mta} =  Create Dictionary  tag=api
  ${meta} =  Create Dictionary  rcpt=v3.user+tag@example.org  mta=${mta}
  Scan File Via  ${MESSAGE}  socket_path=${SCAN_SOCK}  metadata=${meta}
  Expect Symbol With Option  IDENTITY_DUMP  connector=api
  Reply Identity Is  lane=inbound  status=implicit  account=v3.user@example.org
  # The metadata of such a client asserts, and the block tells what was taken
  ${identity} =  Create Dictionary  tenant=acme  lane=outbound
  ${meta} =  Create Dictionary  rcpt=v3.user@example.org  mta=${mta}  identity=${identity}
  Scan File Via  ${MESSAGE}  socket_path=${SCAN_SOCK}  metadata=${meta}
  Reply Identity Is  tenant=acme  lane=outbound  status=resolved  source=asserted
  # The same metadata over TCP: no such connector there, nothing is taken
  Scan File Via  ${MESSAGE}  port=${RSPAMD_PORT_NORMAL}  metadata=${meta}
  Expect Symbol With Option  IDENTITY_DUMP  connector=mx
  Expect Symbol With Option  IDENTITY_DUMP  tenant=-
  No Reply Identity

PROXY - THE CONNECTOR OF THE CLIENT DECIDES, NOT THE ONE OF THE PROXY
  [Documentation]  The proxy passes the reply of the worker on as it is. The
  ...  worker judges the request by the connector that the proxy has matched
  ...  for its client and named in the hop header, so the block is made only
  ...  for a client that may have it
  Scan File Via  ${MESSAGE}  socket_path=${PROXY_SOCK}  MTA-Tag=api  Rcpt=P.One+t@example.org
  Expect Symbol With Option  IDENTITY_DUMP  connector=api
  Reply Identity Is  lane=inbound  status=implicit  account=p.one@example.org
  Scan File Via  ${MESSAGE}  port=${RSPAMD_PORT_PROXY}  Rcpt=p.two@example.org
  Expect Symbol With Option  IDENTITY_DUMP  connector=mx
  No Reply Identity
  Scan File Via  ${MESSAGE}  port=${RSPAMD_PORT_PROXY}  MTA-Tag=msa  User=bob@example.org
  Expect Symbol With Option  IDENTITY_DUMP  connector=msa
  No Reply Identity
  Scan File Via  ${MESSAGE}  socket_path=${PROXY_SOCK}  MTA-Tag=quiet  Rcpt=p.two@example.org
  Expect Symbol With Option  IDENTITY_DUMP  connector=quiet
  No Reply Identity

PROXY - A CLIENT CANNOT NAME ITS OWN CONNECTOR
  [Documentation]  The worker behind the proxy would take the tag `api` from
  ...  its unix socket; what counts is what the proxy has matched
  Scan File Via  ${MESSAGE}  port=${RSPAMD_PORT_PROXY}  Rcpt=p.three@example.org
  ...  MTA-Tag=api  Identity-Connector=api  Identity-Tenant=acme
  Expect Symbol With Option  IDENTITY_DUMP  connector=mx
  Expect Symbol With Option  IDENTITY_DUMP  tenant=-
  No Reply Identity
  Scan File Via  ${MESSAGE}  port=${RSPAMD_PORT_PROXY}  Rcpt=p.three@example.org
  ...  query=Identity-Connector=api&MTA-Tag=api
  Expect Symbol With Option  IDENTITY_DUMP  connector=mx
  No Reply Identity

PROXY - A WORKER THAT DOES NOT KNOW THE PROXY TELLS NOBODY
  [Documentation]  Over TCP the proxy is one more loopback client of the
  ...  worker: its hop header means nothing there, and the client that the
  ...  proxy would name is not told either
  Scan File Via  ${MESSAGE}  socket_path=${PROXY_SOCK}  Host=tcp  MTA-Tag=api  Rcpt=p.four@example.org
  Expect Symbol With Option  IDENTITY_DUMP  connector=mx
  No Reply Identity
  Scan File Via  ${MESSAGE}  port=${RSPAMD_PORT_PROXY}  Host=tcp  Rcpt=p.four@example.org
  No Reply Identity

PROXY - A SCAN OF ITS OWN
  Scan File Via  ${MESSAGE}  socket_path=${PROXY_SOCK}  Host=self  MTA-Tag=api  Rcpt=p.five@example.org
  ...  Identity-Tenant=acme
  Reply Identity Is  tenant=acme  status=resolved  source=asserted  account=p.five@example.org
  Scan File Via  ${MESSAGE}  port=${RSPAMD_PORT_PROXY}  Host=self  MTA-Tag=api  Rcpt=p.five@example.org
  ...  Identity-Tenant=acme
  Expect Symbol With Option  IDENTITY_DUMP  connector=mx
  Expect Symbol With Option  IDENTITY_DUMP  tenant=-
  No Reply Identity

PROXY - THE V3 REPLY
  ${meta} =  Create Dictionary  rcpt=p.six@example.org
  Scan File Via  ${MESSAGE}  socket_path=${PROXY_SOCK}  metadata=${meta}  MTA-Tag=api
  Expect Symbol With Option  IDENTITY_DUMP  connector=api
  Reply Identity Is  lane=inbound  status=implicit  account=p.six@example.org
  Scan File Via  ${MESSAGE}  port=${RSPAMD_PORT_PROXY}  metadata=${meta}  MTA-Tag=api
  Expect Symbol With Option  IDENTITY_DUMP  connector=mx
  No Reply Identity

METADATA EXPORTER - A SCAN WITH A TENANT
  Scan File Via  ${MESSAGE}  socket_path=${SCAN_SOCK}  MTA-Tag=api  Rcpt=x@example.org
  ...  Identity-Tenant=acme  Identity-Account=Carol+x@Example.Org  Identity-Lane=outbound
  ${json} =  Wait Until Keyword Succeeds  30x  0.3s  Redis List Find JSON
  ...  ${RSPAMD_REDIS_ADDR}  ${RSPAMD_REDIS_PORT}  identity:json  qid  ${TEST_NAME}
  Should Be Equal  ${json}[tenant]  acme
  Should Be Equal  ${json}[account]  carol@example.org
  Should Be Equal  ${json}[lane]  outbound
  # What was there before is there as it was
  Should Be Equal  ${json}[user]  unknown
  Should Be Equal  ${json}[rcpt][0]  x@example.org
  Dictionary Should Contain Key  ${json}  symbols
  ${msgpack} =  Wait Until Keyword Succeeds  30x  0.3s  Redis Stream Find Msgpack
  ...  ${RSPAMD_REDIS_ADDR}  ${RSPAMD_REDIS_PORT}  identity:structured  qid  ${TEST_NAME}
  Should Be Equal  ${msgpack}[tenant]  acme
  Should Be Equal  ${msgpack}[account]  carol@example.org
  Should Be Equal  ${msgpack}[lane]  outbound
  Dictionary Should Contain Key  ${msgpack}  uuid

METADATA EXPORTER - A SCAN WITH NO TENANT
  [Documentation]  A field that has no value is left out, not filled
  Scan File  ${MESSAGE}  Rcpt=Dave+x@Example.Org
  ${json} =  Wait Until Keyword Succeeds  30x  0.3s  Redis List Find JSON
  ...  ${RSPAMD_REDIS_ADDR}  ${RSPAMD_REDIS_PORT}  identity:json  qid  ${TEST_NAME}
  Dictionary Should Not Contain Key  ${json}  tenant
  Should Be Equal  ${json}[account]  dave@example.org
  Should Be Equal  ${json}[lane]  inbound
  ${msgpack} =  Wait Until Keyword Succeeds  30x  0.3s  Redis Stream Find Msgpack
  ...  ${RSPAMD_REDIS_ADDR}  ${RSPAMD_REDIS_PORT}  identity:structured  qid  ${TEST_NAME}
  Dictionary Should Not Contain Key  ${msgpack}  tenant
  Should Be Equal  ${msgpack}[account]  dave@example.org
  # No login and no recipient: no account either
  Scan File Via  ${MESSAGE}  port=${RSPAMD_PORT_NORMAL}  MTA-Tag=msa  Queue-Id=nobody
  ${json} =  Wait Until Keyword Succeeds  30x  0.3s  Redis List Find JSON
  ...  ${RSPAMD_REDIS_ADDR}  ${RSPAMD_REDIS_PORT}  identity:json  qid  nobody
  Dictionary Should Not Contain Key  ${json}  tenant
  Dictionary Should Not Contain Key  ${json}  account
  Should Be Equal  ${json}[lane]  outbound

HISTORY - ROWS HAVE THE FIELDS AND ARE STILL READ
  Scan File Via  ${MESSAGE}  socket_path=${SCAN_SOCK}  MTA-Tag=api  Rcpt=history.one@example.org
  ...  Identity-Tenant=acme  Identity-Account=erin@example.org
  Scan File  ${MESSAGE}  Rcpt=History.Two+x@example.org
  ${one} =  Wait Until Keyword Succeeds  30x  0.3s  History Row Of  history.one@example.org
  Should Be Equal  ${one}[tenant]  acme
  Should Be Equal  ${one}[account]  erin@example.org
  Should Be Equal  ${one}[lane]  inbound
  ${two} =  Wait Until Keyword Succeeds  30x  0.3s  History Row Of  History.Two+x@example.org
  Dictionary Should Not Contain Key  ${two}  tenant
  Should Be Equal  ${two}[account]  history.two@example.org
  Should Be Equal  ${two}[lane]  inbound
  # What the WebUI builds its table of is all there, as before
  FOR  ${field}  IN  symbols  sender_smtp  sender_mime  rcpt_smtp  rcpt_mime  user  action
  ...  unix_time  subject  size  ip  score  required_score  time_real  message-id
    Dictionary Should Contain Key  ${two}  ${field}
  END
  Should Be Equal  ${two}[user]  unknown
  # The reply of the scan is not what is stored: no block in a row
  Dictionary Should Not Contain Key  ${one}  identity

CLICKHOUSE - THE IDENTITY PRESET
  Scan File Via  ${MESSAGE}  socket_path=${SCAN_SOCK}  MTA-Tag=api  Rcpt=ch.one@example.org
  ...  Identity-Tenant=acme  Identity-Account=Frank+x@Example.Org  Identity-Lane=outbound
  Scan File  ${MESSAGE}  Rcpt=CH.Two+x@example.org
  # Neither a login nor a recipient: nobody to name
  Scan File  ${MESSAGE}  MTA-Tag=msa  Helo=nobody.example
  Wait Until Keyword Succeeds  30x  0.5s  Clickhouse Has Row  Account  frank@example.org
  Wait Until Keyword Succeeds  30x  0.5s  Clickhouse Has Row  Account  ch.two@example.org
  ${row} =  Clickhouse Has Row  Account  frank@example.org
  Should Be Equal  ${row}[Tenant]  acme
  Should Be Equal  ${row}[Lane]  outbound
  # Unset values are empty strings, never a placeholder
  ${row} =  Clickhouse Has Row  Account  ch.two@example.org
  Should Be Equal  ${row}[Tenant]  ${EMPTY}
  Should Be Equal  ${row}[Lane]  inbound
  ${rows} =  Stub Main Rows  ${STUB_OUT}
  FOR  ${row}  IN  @{rows}
    Should Not Be Equal  ${row}[Tenant]  undef
    Should Not Be Equal  ${row}[Tenant]  default
    Should Not Be Equal  ${row}[Account]  undef
    Should Not Be Equal  ${row}[Account]  unknown
    Should Match Regexp  ${row}[Lane]  ^(inbound|outbound|unknown)$
  END
  ${row} =  Wait Until Keyword Succeeds  30x  0.5s  Clickhouse Has Row  Helo  nobody.example
  Should Be Equal  ${row}[Tenant]  ${EMPTY}
  Should Be Equal  ${row}[Account]  ${EMPTY}
  Should Be Equal  ${row}[Lane]  outbound

CLICKHOUSE - THE COLUMNS COME AS EXTRA COLUMNS, THE SCHEMA STAYS
  ${statements} =  Stub Statements  ${STUB_OUT}
  ${all} =  Catenate  SEPARATOR=\n  @{statements}
  Should Contain  ${all}  ALTER TABLE rspamd ADD COLUMN IF NOT EXISTS `Tenant` LowCardinality(String) AFTER `MIMERcpt`
  Should Contain  ${all}  ALTER TABLE rspamd ADD COLUMN IF NOT EXISTS `Account` String AFTER `Tenant`
  Should Contain  ${all}  ALTER TABLE rspamd ADD COLUMN IF NOT EXISTS `Lane` LowCardinality(String) AFTER `Account`
  # No migration: the version of the schema is what it was
  Should Not Contain  ${all}  INSERT INTO rspamd_version
  FOR  ${sql}  IN  @{statements}
    IF  'CREATE TABLE' in $sql
      Should Not Contain  ${sql}  Tenant
      Should Not Contain  ${sql}  Lane
    END
  END
  Rspamd Log Should Contain  clickhouse: preset identity injected extra_columns: Tenant, Account, Lane

*** Keywords ***
Identity Exports Setup
  Run Redis
  ${out} =  Set Variable  ${RSPAMD_TMP_PREFIX}/dummy_clickhouse-${RSPAMD_PORT_DUMMY_HTTP}.jsonl
  ${pid} =  Set Variable  ${RSPAMD_TMP_PREFIX}/dummy_clickhouse-${RSPAMD_PORT_DUMMY_HTTP}.pid
  ${log} =  Set Variable  ${RSPAMD_TMP_PREFIX}/dummy_clickhouse-${RSPAMD_PORT_DUMMY_HTTP}.log
  ${proc} =  Start Dummy Service  dummy_clickhouse.py  ${pid}  ${log}
  ...  python3  ${RSPAMD_TESTDIR}/util/dummy_clickhouse.py  -pf  ${pid}
  ...  -p  ${RSPAMD_PORT_DUMMY_HTTP}  -v  13  -o  ${out}
  Wait Until Dummy Listening  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_DUMMY_HTTP}
  Set Suite Variable  ${DUMMY_CH_PROC}  ${proc}
  Set Suite Variable  ${STUB_OUT}  ${out}
  Rspamd Setup
  Set Suite Variable  ${SCAN_SOCK}  ${RSPAMD_TMPDIR}/scan.sock
  Set Suite Variable  ${PROXY_SOCK}  ${RSPAMD_TMPDIR}/proxy.sock
  Wait Until Keyword Succeeds  30x  0.2s  TCP Connect  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_PROXY}
  Wait Until Keyword Succeeds  30x  0.2s  TCP Connect  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_CONTROLLER}

Identity Exports Teardown
  Rspamd Redis Teardown
  Terminate Process  ${DUMMY_CH_PROC}
  Wait For Process  ${DUMMY_CH_PROC}

Reply Identity Is
  [Documentation]  The reply has the block, and every `field=value` is in it
  [Arguments]  &{fields}
  Dictionary Should Contain Key  ${SCAN_RESULT}  identity  msg=the reply has no identity block
  FOR  ${field}  ${value}  IN  &{fields}
    Dictionary Should Contain Key  ${SCAN_RESULT}[identity]  ${field}
    Should Be Equal As Strings  ${SCAN_RESULT}[identity][${field}]  ${value}
  END

No Reply Identity
  Dictionary Should Not Contain Key  ${SCAN_RESULT}  identity  msg=the reply has an identity block

History Row Of
  [Documentation]  The row of the history whose first envelope recipient is
  ...  `rcpt`, as the controller gives it to the WebUI
  [Arguments]  ${rcpt}
  @{result} =  HTTP  GET  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_CONTROLLER}  /history
  Should Be Equal As Integers  ${result}[0]  200
  ${history} =  Check JSON  ${result}[1]
  Should Be Equal As Integers  ${history}[version]  2
  FOR  ${row}  IN  @{history}[rows]
    ${n} =  Get Length  ${row}[rcpt_smtp]
    IF  ${n} > 0 and $row['rcpt_smtp'][0] == $rcpt
      RETURN  ${row}
    END
  END
  Fail  no history row for ${rcpt}

Clickhouse Has Row
  [Documentation]  A row that the stub has got with every `column value` pair
  [Arguments]  @{pairs}
  ${rows} =  Stub Main Rows  ${STUB_OUT}
  FOR  ${row}  IN  @{rows}
    ${ok} =  Set Variable  ${TRUE}
    FOR  ${column}  ${value}  IN  @{pairs}
      IF  $row[$column] != $value
        ${ok} =  Set Variable  ${FALSE}
      END
    END
    IF  ${ok}
      RETURN  ${row}
    END
  END
  Fail  no row with @{pairs} was inserted

Rspamd Log Should Contain
  [Arguments]  ${text}
  ${log} =  Get File  ${RSPAMD_TMPDIR}/rspamd.log  encoding_errors=ignore
  Should Contain  ${log}  ${text}  msg=no '${text}' in rspamd.log  values=false
