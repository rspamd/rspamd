*** Settings ***
Library         ${RSPAMD_TESTDIR}/lib/rspamd.py
Resource        ${RSPAMD_TESTDIR}/lib/rspamd.robot
Variables       ${RSPAMD_TESTDIR}/lib/vars.py

*** Variables ***
${GTUBE}               ${RSPAMD_TESTDIR}/messages/gtube.eml
${MESSAGE}             ${RSPAMD_TESTDIR}/messages/spam_message.eml
${ALT_RELATED}         ${RSPAMD_TESTDIR}/messages/alternative-related.eml
${MIXED_RELATED_HTML}  ${RSPAMD_TESTDIR}/messages/mixed-related-html-only.eml
${SETTINGS_NOSYMBOLS}  {symbols_enabled = []}
${CANON_DIR}           ${RSPAMD_TESTDIR}/messages/canonical
${DMARC_SETTINGS}      {symbols_enabled = [DMARC_CHECK, DKIM_CHECK, SPF_CHECK]}

*** Test Cases ***
GTUBE via checkv3
  [Documentation]  Basic /checkv3 scan, expect GTUBE symbol
  Scan File V3  ${GTUBE}  Settings=${SETTINGS_NOSYMBOLS}
  Expect Symbol  GTUBE

checkv3 with metadata from and rcpt
  [Documentation]  Set from and rcpt in metadata JSON, verify they are applied
  &{meta} =  Create Dictionary  from=sender@example.com  rcpt=rcpt@example.com
  Scan File V3  ${GTUBE}  metadata=${meta}  Settings=${SETTINGS_NOSYMBOLS}
  Expect Symbol  GTUBE

checkv3 with settings_id
  [Documentation]  Pass settings_id in metadata, verify settings are applied
  &{meta} =  Create Dictionary  settings_id=id_test
  Scan File V3  ${GTUBE}  metadata=${meta}
  Expect Symbol  GTUBE

checkv3 inline metadata.settings injects symbol
  [Documentation]  Inline metadata.settings must run apply_settings_side_effects
  ...              so settings.symbols actually fires (issue #5999).
  ...              GTUBE is a hard bypass and skips SETTINGS_CHECK, so use a
  ...              normal message that goes through the full prefilter chain.
  ${settings_obj} =  Evaluate  {"symbols": ["INLINE_V3_TEST"]}
  &{meta} =  Create Dictionary  settings=${settings_obj}
  Scan File V3  ${MESSAGE}  metadata=${meta}
  Expect Symbol  INLINE_V3_TEST

checkv3 missing metadata part
  [Documentation]  Send only message part without metadata, expect HTTP 500 (400 error mapped to 5xx)
  ${status} =  Scan File V3 Single Part  message  test message body
  Should Be Equal As Integers  ${status}  500

checkv3 missing message part
  [Documentation]  Send only metadata part without message, expect HTTP 500 (400 error mapped to 5xx)
  ${status} =  Scan File V3 Single Part  metadata  {}  application/json
  Should Be Equal As Integers  ${status}  500

checkv3 multipart/alternative MIME message
  [Documentation]  Message with own MIME boundaries (multipart/alternative) must parse correctly
  Scan File V3  ${ALT_RELATED}
  ...  Settings={symbols_enabled = [R_PARTS_DIFFER]}
  Expect Symbol  R_PARTS_DIFFER

checkv3 multipart/mixed MIME message
  [Documentation]  Message with multipart/mixed MIME structure and attachments
  Scan File V3  ${MIXED_RELATED_HTML}
  ...  Settings={symbols_enabled = [MIME_HTML_ONLY]}
  Expect Symbol  MIME_HTML_ONLY

checkv3 malformed boundary
  [Documentation]  Send body with wrong boundary, expect HTTP 500 (400 error mapped to 5xx)
  Scan File V3 Expect Error  ${GTUBE}  500
  ...  content_type_override=multipart/form-data; boundary=wrong-boundary-does-not-match

checkv3 via rspamc with zstd compression
  [Documentation]  Scan via rspamc --protocol-v3 (zstd compression enabled by default)
  ${result} =  Run Rspamc  -p  -h  ${RSPAMD_LOCAL_ADDR}:${RSPAMD_PORT_NORMAL}  --protocol-v3
  ...  --settings=${SETTINGS_NOSYMBOLS}  ${GTUBE}
  Check Rspamc  ${result}  GTUBE (

checkv3 via rspamc encrypted
  [Documentation]  Scan via rspamc --protocol-v3 with httpcrypt encryption
  ${result} =  Run Rspamc  -p  -h  ${RSPAMD_LOCAL_ADDR}:${RSPAMD_PORT_NORMAL}  --protocol-v3
  ...  --key  ${RSPAMD_KEY_PUB1}  --settings=${SETTINGS_NOSYMBOLS}  ${GTUBE}
  Check Rspamc  ${result}  GTUBE (

checkv3 via rspamc with msgpack metadata
  [Documentation]  Scan via rspamc --protocol-v3 --msgpack (msgpack metadata and response)
  ${result} =  Run Rspamc  -p  -h  ${RSPAMD_LOCAL_ADDR}:${RSPAMD_PORT_NORMAL}  --protocol-v3
  ...  --msgpack  --settings=${SETTINGS_NOSYMBOLS}  ${GTUBE}
  Check Rspamc  ${result}  GTUBE (

checkv3 via rspamc encrypted with msgpack
  [Documentation]  Scan via rspamc --protocol-v3 --msgpack --key (encrypted + msgpack)
  ${result} =  Run Rspamc  -p  -h  ${RSPAMD_LOCAL_ADDR}:${RSPAMD_PORT_NORMAL}  --protocol-v3
  ...  --msgpack  --key  ${RSPAMD_KEY_PUB1}  --settings=${SETTINGS_NOSYMBOLS}  ${GTUBE}
  Check Rspamc  ${result}  GTUBE (

checkv3 custom metadata header via get_request_header
  [Documentation]  Custom field in the metadata "headers" sub-object is retrievable via task:get_request_header
  &{V3_HDRS} =  Create Dictionary  X-V3-Custom=hello-from-meta
  &{V3_META} =  Create Dictionary  headers=${V3_HDRS}
  Scan File V3  ${MESSAGE}  metadata=${V3_META}
  Expect Symbol With Option  TEST_V3_META_HEADER  hello-from-meta

checkv3 metadata fields via get_metadata and get_metadata_field
  [Documentation]  Arbitrary top-level metadata fields are readable via task:get_metadata()/get_metadata_field()
  &{V3_META} =  Create Dictionary  custom_field=meta-value-42
  Scan File V3  ${MESSAGE}  metadata=${V3_META}
  Expect Symbol With Option  TEST_V3_META_FIELD  meta-value-42
  Expect Symbol With Option  TEST_V3_META_FIELD_LOOKUP  meta-value-42

checkv3 via rspamc with metadata-header
  [Documentation]  rspamc --metadata-header injects a metadata header retrievable via task:get_request_header
  ${result} =  Run Rspamc  -p  -h  ${RSPAMD_LOCAL_ADDR}:${RSPAMD_PORT_NORMAL}  --protocol-v3
  ...  --metadata-header=X-V3-Custom=from-rspamc  ${MESSAGE}
  Check Rspamc  ${result}  TEST_V3_META_HEADER (

checkv3 canonical replaces parts, subject and text
  [Documentation]  Parts, text and Subject come from the canonical part,
  ...              headers stay those of the message
  &{meta} =  Create Dictionary  test_canonical=1
  Scan File V3  ${CANON_DIR}/content.eml  metadata=${meta}
  ...  canonical=${CANON_DIR}/content_canonical.eml
  ...  Settings={symbols_enabled = [TEST_V3_CANONICAL]}
  Expect Symbol With Exact Options  TEST_V3_CANONICAL
  ...  subject=Facture impayée  header_subject=hello  raw_only=yes
  ...  file=invoice.exe  text=This text is only in the canonical message  charset=UTF-8

checkv3 without canonical
  [Documentation]  The same message without the canonical part is read as before
  &{meta} =  Create Dictionary  test_canonical=1
  Scan File V3  ${CANON_DIR}/content.eml  metadata=${meta}
  ...  Settings={symbols_enabled = [TEST_V3_CANONICAL]}
  Expect Symbol With Exact Options  TEST_V3_CANONICAL
  ...  subject=hello  header_subject=hello  raw_only=yes  text=hello  charset=UTF-8

checkv3 canonical text with no charset in the message
  [Documentation]  8bit text without a charset is read as the client decoded
  ...              it, not with a charset guessed from its content
  &{meta} =  Create Dictionary  test_canonical=1
  Scan File V3  ${CANON_DIR}/charset_undeclared.eml  metadata=${meta}
  ...  canonical=${CANON_DIR}/charset_undeclared_canonical.eml
  ...  Settings={symbols_enabled = [TEST_V3_CANONICAL]}
  Expect Symbol With Option  TEST_V3_CANONICAL
  ...  text=Facture impayée, réglez avant vendredi
  Expect Symbol With Option  TEST_V3_CANONICAL  charset=UTF-8

checkv3 GTUBE only in canonical
  Scan File V3  ${CANON_DIR}/content.eml  canonical=${GTUBE}
  ...  Settings=${SETTINGS_NOSYMBOLS}
  Expect Symbol  GTUBE

checkv3 GTUBE only in message
  Scan File V3  ${GTUBE}  canonical=${CANON_DIR}/content_canonical.eml
  ...  Settings=${SETTINGS_NOSYMBOLS}
  Do Not Expect Symbol  GTUBE

checkv3 canonical keeps DKIM of the message
  [Documentation]  DKIM is verified on the message as received, the canonical
  ...              part has another body and other headers
  Scan File V3  ${RSPAMD_TESTDIR}/messages/dmarc/pass_none.eml
  ...  canonical=${CANON_DIR}/dmarc_pass_none.eml
  ...  Settings=${DMARC_SETTINGS}
  Expect Symbol  R_DKIM_ALLOW
  Expect Symbol  DMARC_POLICY_ALLOW

checkv3 two From headers without canonical
  &{meta} =  Create Dictionary  ip=1.2.3.4  from=foo@example.net
  Scan File V3  ${CANON_DIR}/two_from.eml  metadata=${meta}
  ...  Settings=${DMARC_SETTINGS}
  Expect Symbol  DMARC_NA
  Do Not Expect Symbol  DMARC_POLICY_REJECT

checkv3 two From headers with canonical
  [Documentation]  DMARC checks the From the client shows
  &{meta} =  Create Dictionary  ip=1.2.3.4  from=foo@example.net
  Scan File V3  ${CANON_DIR}/two_from.eml  metadata=${meta}
  ...  canonical=${CANON_DIR}/two_from_canonical.eml
  ...  Settings=${DMARC_SETTINGS}
  Expect Symbol  DMARC_POLICY_REJECT
  Do Not Expect Symbol  DMARC_NA

checkv3 two From headers with canonical keep the header anomaly
  [Documentation]  From addresses come from the canonical part, the headers
  ...              counted are those of the message
  Scan File V3  ${CANON_DIR}/two_from.eml
  ...  canonical=${CANON_DIR}/two_from_canonical.eml
  ...  Settings={symbols_enabled = [MULTIPLE_FROM, MULTIPLE_UNIQUE_HEADERS]}
  Expect Symbol  MULTIPLE_UNIQUE_HEADERS
  Do Not Expect Symbol  MULTIPLE_FROM

checkv3 canonical does not set message flags
  [Documentation]  Flags such as broken headers describe the message as received
  ${canon} =  Set Variable  ${RSPAMD_TMPDIR}/canonical-broken-headers.eml
  Create File  ${canon}  Subject : hello\nContent-Type: text/plain\n\nhello\n
  Scan File V3  ${CANON_DIR}/content.eml  canonical=${canon}
  ...  Settings={symbols_enabled = [BROKEN_HEADERS]}
  Do Not Expect Symbol  BROKEN_HEADERS
  Scan File V3  ${canon}  Settings={symbols_enabled = [BROKEN_HEADERS]}
  Expect Symbol  BROKEN_HEADERS
  Remove File  ${canon}

checkv3 canonical is dropped by set_message
  [Documentation]  Once the content is replaced, the canonical part no longer
  ...              describes it
  &{meta} =  Create Dictionary  test_canonical_set_message=1
  Scan File V3  ${CANON_DIR}/content.eml  metadata=${meta}
  ...  canonical=${CANON_DIR}/content_canonical.eml
  ...  Settings={symbols_enabled = [TEST_V3_CANONICAL_SET_MESSAGE]}
  Expect Symbol With Exact Options  TEST_V3_CANONICAL_SET_MESSAGE  subject=hello

checkv3 canonical over the parts limit is not used
  [Documentation]  A canonical part that cannot be parsed whole is not used,
  ...              the message is scanned as received
  ${parts} =  Evaluate  '--b\\n\\nx\\n' * 10001
  ${canon} =  Set Variable  ${RSPAMD_TMPDIR}/canonical-parts-limit.eml
  Create File  ${canon}  Subject: canonical\nContent-Type: multipart/mixed; boundary=b\n\n${parts}--b--\n
  &{meta} =  Create Dictionary  test_canonical=1
  Scan File V3  ${CANON_DIR}/content.eml  metadata=${meta}  canonical=${canon}
  ...  Settings={symbols_enabled = [TEST_V3_CANONICAL]}
  Expect Symbol With Exact Options  TEST_V3_CANONICAL
  ...  subject=hello  header_subject=hello  raw_only=yes  text=hello  charset=UTF-8
  Remove File  ${canon}

checkv3 empty canonical part
  Scan File V3 Expect Error  ${GTUBE}  500  canonical=${EMPTY}

checkv3 unknown part with canonical
  Scan File V3 Expect Error  ${GTUBE}  500  canonical=${GTUBE}  extra_part=other

checkv3 unknown third part
  Scan File V3 Expect Error  ${GTUBE}  500  extra_part=canonica

checkv3 content negotiation on normal worker
  [Documentation]  Accept / Accept-Encoding content negotiation for /checkv3
  ...              against the normal scan worker.
  Run V3 Negotiation Checks  ${RSPAMD_PORT_NORMAL}

checkv3 content negotiation on controller
  [Documentation]  Same negotiation contract must hold on the controller endpoint.
  Run V3 Negotiation Checks  ${RSPAMD_PORT_CONTROLLER}

*** Keywords ***
Run V3 Negotiation Checks
  [Arguments]  ${port}
  # 1. No Accept -> multipart/form-data default, Vary advertised, result usable
  &{r} =  Scan File V3 Negotiated  ${GTUBE}  port=${port}  Settings=${SETTINGS_NOSYMBOLS}
  Should Be Equal As Integers  ${r}[status]  200
  Should Start With  ${r}[content_type]  multipart/form-data
  Should Contain  ${r}[vary]  Accept
  Should Contain  ${r}[vary]  Accept-Encoding
  Expect Symbol  GTUBE

  # 2. Accept: application/json -> single JSON body, no multipart parts
  &{r} =  Scan File V3 Negotiated  ${GTUBE}  accept=application/json  port=${port}
  ...  Settings=${SETTINGS_NOSYMBOLS}
  Should Be Equal As Integers  ${r}[status]  200
  Should Start With  ${r}[content_type]  application/json
  Should Be Equal  ${r}[parser]  json
  Should Be Empty  ${r}[parts]
  Expect Symbol  GTUBE

  # 3. Accept: application/msgpack -> single msgpack body
  &{r} =  Scan File V3 Negotiated  ${GTUBE}  accept=application/msgpack  port=${port}
  ...  Settings=${SETTINGS_NOSYMBOLS}
  Should Be Equal As Integers  ${r}[status]  200
  Should Start With  ${r}[content_type]  application/msgpack
  Should Be Equal  ${r}[parser]  msgpack
  Expect Symbol  GTUBE

  # 4. Accept: message/rfc822 -> multipart/mixed, parseable as MIME
  &{r} =  Scan File V3 Negotiated  ${GTUBE}  accept=message/rfc822  port=${port}
  ...  Settings=${SETTINGS_NOSYMBOLS}
  Should Be Equal As Integers  ${r}[status]  200
  Should Start With  ${r}[content_type]  multipart/mixed
  Should Be Equal  ${r}[parser]  mime
  Should Start With  ${r}[result_ctype]  application/json
  Expect Symbol  GTUBE

  # 5. Accept: multipart/form-data -> parseable by an HTTP multipart parser
  &{r} =  Scan File V3 Negotiated  ${GTUBE}  accept=multipart/form-data  port=${port}
  ...  Settings=${SETTINGS_NOSYMBOLS}
  Should Be Equal As Integers  ${r}[status]  200
  Should Start With  ${r}[content_type]  multipart/form-data
  Should Be Equal  ${r}[parser]  form-data
  Expect Symbol  GTUBE

  # 6. msgpack metadata, no Accept -> multipart default, result part mirrors input (msgpack)
  &{meta6} =  Create Dictionary  from=sender@example.com
  &{r} =  Scan File V3 Negotiated  ${GTUBE}  metadata=${meta6}  metadata_format=msgpack
  ...  port=${port}  Settings=${SETTINGS_NOSYMBOLS}
  Should Be Equal As Integers  ${r}[status]  200
  Should Start With  ${r}[content_type]  multipart/form-data
  Should Start With  ${r}[result_ctype]  application/msgpack
  Expect Symbol  GTUBE

  # 7. Accept names only unsupported types -> 406 Not Acceptable
  &{r} =  Scan File V3 Negotiated  ${GTUBE}  accept=application/xml  port=${port}
  ...  Settings=${SETTINGS_NOSYMBOLS}
  Should Be Equal As Integers  ${r}[status]  406

  # 8. Accept-Encoding: zstd -> parts carry Content-Encoding: zstd
  &{r} =  Scan File V3 Negotiated  ${GTUBE}  accept=multipart/form-data
  ...  accept_encoding=zstd  port=${port}  Settings=${SETTINGS_NOSYMBOLS}
  Should Be Equal As Integers  ${r}[status]  200
  Should Contain  ${r}[part_encodings]  zstd

  # 8b. No Accept-Encoding -> identity (uncompressed)
  &{r} =  Scan File V3 Negotiated  ${GTUBE}  accept=multipart/form-data  port=${port}
  ...  Settings=${SETTINGS_NOSYMBOLS}
  Should Be Equal As Integers  ${r}[status]  200
  Should Be Empty  ${r}[part_encodings]
