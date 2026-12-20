*** Settings ***
Library         ${RSPAMD_TESTDIR}/lib/rspamd.py
Resource        ${RSPAMD_TESTDIR}/lib/rspamd.robot
Variables       ${RSPAMD_TESTDIR}/lib/vars.py

*** Test Cases ***

# Basic alias resolution tests

UNIX ALIAS - SIMPLE RESOLUTION
  [Documentation]  Test simple Unix alias resolution (postmaster -> root)
  Scan File  ${RSPAMD_TESTDIR}/messages/aliases_simple.eml
  ...  From=sender@external.com
  ...  Rcpt=postmaster@example.com
  Expect Symbol  ALIAS_RESOLVED
  Expect Symbol  LOCAL_INBOUND

PLUS ADDRESSING - BASIC
  [Documentation]  Test basic plus addressing (user+tag@domain)
  Scan File  ${RSPAMD_TESTDIR}/messages/aliases_plus.eml
  ...  From=sender@external.com
  ...  Rcpt=user+tag@example.com
  Expect Symbol  TAGGED_RCPT
  Expect Symbol  LOCAL_INBOUND

ADDRESS VIEW - THE REWRITE IS SEEN BY EVERY RULE
  [Documentation]  What the opt-in does: a rule that asks for no flavour
  ...  gets the rewritten addresses (365_aliases_default has the same scan
  ...  with nothing rewritten)
  Scan File  ${RSPAMD_TESTDIR}/messages/aliases_plus.eml
  ...  From=first.last+promo@gmail.com
  ...  Rcpt=view-user+tag@example.com
  Expect Symbol With Exact Options  ADDR_VIEW
  ...  smtp_from=firstlast@gmail.com
  ...  smtp_rcpt=view-user@example.com
  ...  mime_from=sender@external.com
  ...  mime_rcpt=user@example.com
  ...  rewritten=smtp_from
  ...  rewritten=smtp_rcpt
  ...  rewritten=mime_rcpt
  Expect Symbol With Exact Options  TAGGED_FROM  promo
  Expect Symbol With Exact Options  TAGGED_RCPT  tag

# Lane tests: LOCAL_INBOUND and LOCAL_OUTBOUND tell the lane of the scan
# identity. A credential decides, addresses and the client address do not;
# there is no INTERNAL_MAIL any more

LANE - LOCAL ADDRESSES FROM LOOPBACK ARE INBOUND
  [Documentation]  A local sender and a local recipient from the loopback
  ...  address, with no credential: this was INTERNAL_MAIL when the domains
  ...  of the addresses decided. Anybody can write a local sender.
  Scan File  ${RSPAMD_TESTDIR}/messages/aliases_internal.eml
  ...  From=user1@example.com
  ...  Rcpt=user2@example.com
  ...  IP=127.0.0.1
  Expect Symbol  LOCAL_INBOUND
  Do Not Expect Symbol  LOCAL_OUTBOUND
  Do Not Expect Symbol  INTERNAL_MAIL

LANE - AUTHENTICATED MAIL IS OUTBOUND
  [Documentation]  Test the outbound lane (an authenticated sender)
  Scan File  ${RSPAMD_TESTDIR}/messages/aliases_outbound.eml
  ...  From=user@example.com
  ...  Rcpt=external@foreign.com
  ...  IP=127.0.0.1
  ...  User=user@example.com
  Expect Symbol  LOCAL_OUTBOUND
  Do Not Expect Symbol  LOCAL_INBOUND
  Do Not Expect Symbol  INTERNAL_MAIL

LANE - A LOCAL SENDER FROM LOOPBACK IS NOT OUTBOUND
  [Documentation]  The same message with no credential: neither the domain
  ...  of the sender nor a local client address makes a scan outbound
  Scan File  ${RSPAMD_TESTDIR}/messages/aliases_outbound.eml
  ...  From=user-noauth@example.com
  ...  Rcpt=external@foreign.com
  ...  IP=127.0.0.1
  Expect Symbol  LOCAL_INBOUND
  Do Not Expect Symbol  LOCAL_OUTBOUND

LANE - INBOUND MAIL
  [Documentation]  Test the inbound lane (external -> local)
  Scan File  ${RSPAMD_TESTDIR}/messages/aliases_inbound.eml
  ...  From=external@foreign.com
  ...  Rcpt=support@example.com
  Expect Symbol  LOCAL_INBOUND
  Expect Symbol  ALIAS_RESOLVED
  Do Not Expect Symbol  LOCAL_OUTBOUND
  Do Not Expect Symbol  INTERNAL_MAIL

# Gmail-specific tests

GMAIL DOTS REMOVAL
  [Documentation]  Test Gmail dots removal (first.last@gmail.com -> firstlast@gmail.com)
  Scan File  ${RSPAMD_TESTDIR}/messages/spam_message.eml
  ...  From=first.last@gmail.com
  ...  Rcpt=user@example.com
  Expect Symbol  ALIAS_RESOLVED
  # Note: TAGGED_FROM is only for plus-addressing, not for dots removal

GMAIL PLUS ADDRESSING
  [Documentation]  Test Gmail plus addressing (user+tag@gmail.com -> user@gmail.com)
  Scan File  ${RSPAMD_TESTDIR}/messages/spam_message.eml
  ...  From=external@test.com
  ...  Rcpt=user+newsletters@gmail.com
  Expect Symbol  TAGGED_RCPT
  Expect Symbol  ALIAS_RESOLVED

GMAIL DOTS AND PLUS
  [Documentation]  Test Gmail dots + plus addressing combined
  Scan File  ${RSPAMD_TESTDIR}/messages/spam_message.eml
  ...  From=first.last+tag@gmail.com
  ...  Rcpt=user@example.com
  Expect Symbol  TAGGED_FROM
  Expect Symbol  ALIAS_RESOLVED

# Virtual aliases tests

VIRTUAL ALIAS - SIMPLE
  [Documentation]  Test virtual alias resolution (contact@example.com -> support@example.com)
  Scan File  ${RSPAMD_TESTDIR}/messages/spam_message.eml
  ...  From=sender@external.com
  ...  Rcpt=contact@example.com
  Expect Symbol  ALIAS_RESOLVED
  Expect Symbol  LOCAL_INBOUND

# Chained aliases tests

CHAINED ALIAS RESOLUTION
  [Documentation]  Test chained alias resolution (sales -> team-sales -> sales-inbox@example.com)
  Scan File  ${RSPAMD_TESTDIR}/messages/spam_message.eml
  ...  From=customer@external.com
  ...  Rcpt=sales@example.com
  Expect Symbol  ALIAS_RESOLVED
  Expect Symbol  LOCAL_INBOUND

# Rspamd inline aliases tests

RSPAMD INLINE ALIAS
  [Documentation]  Test rspamd inline alias from config (rspamd-alias@example.com)
  Scan File  ${RSPAMD_TESTDIR}/messages/spam_message.eml
  ...  From=sender@external.com
  ...  Rcpt=rspamd-alias@example.com
  Expect Symbol  ALIAS_RESOLVED
  Expect Symbol  LOCAL_INBOUND

# The lane does not look at the domains: `local_domains` is gone

LANE - AUTHENTICATED MAIL TO A LOCAL RECIPIENT IS OUTBOUND
  [Documentation]  This was INTERNAL_MAIL: the sender has logged in, so the
  ...  scan is of the outbound lane whoever the recipient is
  Scan File  ${RSPAMD_TESTDIR}/messages/spam_message.eml
  ...  From=user@example.com
  ...  Rcpt=other@example.com
  ...  IP=127.0.0.1
  ...  User=user@example.com
  Expect Symbol  LOCAL_OUTBOUND
  Do Not Expect Symbol  LOCAL_INBOUND
  Do Not Expect Symbol  INTERNAL_MAIL

LANE - NO DOMAIN IS LOCAL
  [Documentation]  This was INTERNAL_MAIL too (both domains were listed in
  ...  `local_domains`); with no credential it is inbound
  Scan File  ${RSPAMD_TESTDIR}/messages/spam_message.eml
  ...  From=user@mail.example.com
  ...  Rcpt=other@example.com
  ...  IP=127.0.0.1
  Expect Symbol  LOCAL_INBOUND
  Do Not Expect Symbol  INTERNAL_MAIL

LANE - EXTERNAL SENDER
  [Documentation]  An external sender to a local recipient is inbound
  Scan File  ${RSPAMD_TESTDIR}/messages/spam_message.eml
  ...  From=user@foreign.com
  ...  Rcpt=other@example.com
  Expect Symbol  LOCAL_INBOUND
  Do Not Expect Symbol  INTERNAL_MAIL

LANE - NEITHER ADDRESS IS OURS
  [Documentation]  Mail between two domains that were not in `local_domains`
  ...  had no direction symbol at all; every scan has a lane
  Scan File  ${RSPAMD_TESTDIR}/messages/spam_message.eml
  ...  From=user@foreign.com
  ...  Rcpt=other@elsewhere.example
  Expect Symbol  LOCAL_INBOUND
  Do Not Expect Symbol  LOCAL_OUTBOUND

REMOVED OPTIONS ARE TOLD ABOUT
  [Documentation]  The configuration of this suite still sets options of
  ...  the address based classification, as a configuration of an older
  ...  version does: each one is named in the log and is ignored
  Rspamd Log Should Contain  option `local_domains` of the aliases module is ignored
  Rspamd Log Should Contain  option `expand_multiple` of the aliases module is ignored

# Combined tests

PLUS ADDRESSING WITH ALIAS
  [Documentation]  Test plus addressing combined with alias resolution
  Scan File  ${RSPAMD_TESTDIR}/messages/spam_message.eml
  ...  From=sender@external.com
  ...  Rcpt=support+urgent@example.com
  Expect Symbol  TAGGED_RCPT
  Expect Symbol  ALIAS_RESOLVED

FROM AND RCPT TAGGED
  [Documentation]  Test when both from and recipient have plus tags
  Scan File  ${RSPAMD_TESTDIR}/messages/spam_message.eml
  ...  From=sender+tag@external.com
  ...  Rcpt=user+tag@example.com
  Expect Symbol  TAGGED_FROM
  Expect Symbol  TAGGED_RCPT

# From identity protection tests (issue 6137)

GOOGLEMAIL FROM - DOMAIN PRESERVED
  [Documentation]  Gmail user-part rules apply to googlemail.com, but the
  ...  domain must not be rewritten to gmail.com: the two are DNS-distinct
  ...  and publish different SPF/DMARC records.
  ...  Note: each test needs a unique envelope From/Rcpt pair, otherwise the
  ...  greylist module soft-rejects the repeated pair and skips the filters
  Scan File  ${RSPAMD_TESTDIR}/messages/aliases_googlemail.eml
  ...  From=sender-gm@external.com
  ...  Rcpt=user@example.com
  Expect Symbol  ALIAS_RESOLVED
  Expect Symbol With Exact Options  GET_FROM  First Last,firstlast@googlemail.com,firstlast,googlemail.com

FROM CROSS-DOMAIN ALIAS - NOT APPLIED
  [Documentation]  Alias resolution that would change the From domain must be
  ...  discarded: the From domain is an authentication identifier
  Scan File  ${RSPAMD_TESTDIR}/messages/aliases_from_virtual.eml
  ...  From=sender-vx@external.com
  ...  Rcpt=user@example.com
  Do Not Expect Symbol  ALIAS_RESOLVED
  Expect Symbol With Exact Options  GET_FROM  Virtual Sender,virtual@example.com,virtual,example.com

FROM SAME-DOMAIN ALIAS - APPLIED
  [Documentation]  Same-domain alias resolution of the From local part is
  ...  still allowed
  Scan File  ${RSPAMD_TESTDIR}/messages/aliases_from_unix.eml
  ...  From=sender-ux@external.com
  ...  Rcpt=user@example.com
  Expect Symbol  ALIAS_RESOLVED
  Expect Symbol With Exact Options  GET_FROM  Abuse Desk,admin@example.com,admin,example.com

RCPT CROSS-DOMAIN ALIAS - NOT FORGED
  [Documentation]  A recipient rewritten to another domain (allowed for
  ...  recipients) must not make the matching wire To header look forged:
  ...  forged_recipients compares the addresses as transmitted
  Scan File  ${RSPAMD_TESTDIR}/messages/aliases_rcpt_virtual.eml
  ...  From=sender@external.com
  ...  Rcpt=virtual@example.com
  Expect Symbol  ALIAS_RESOLVED
  Do Not Expect Symbol  FORGED_RECIPIENTS
  Do Not Expect Symbol  FORGED_SENDER

# Forwarding detection is a module of its own: with the rewrite on it still
# looks at the addresses as they were received

FORWARDING - GOOGLE WITH THE REWRITE ON
  [Documentation]  The tag of the envelope sender is what tells a Google
  ...  forward; the rewrite strips it from the sender that other rules see
  Scan File  ${RSPAMD_TESTDIR}/messages/spam_message.eml
  ...  From=someone+caf_=fwd-target+box=example.com@gmail.com
  ...  Rcpt=fwd-target+box@example.com
  Expect Symbol With Exact Options  FWD_GOOGLE  someone@gmail.com
  Expect Symbol  ALIAS_RESOLVED
  Expect Symbol With Exact Options  TAGGED_RCPT  box

FORWARDING - SRS WITH AN ALIASED RECIPIENT
  [Documentation]  The SRS sender names the recipient as it was received,
  ...  not what the alias table makes of it (postmaster -> root)
  Scan File  ${RSPAMD_TESTDIR}/messages/spam_message.eml
  ...  From=SRS0=x1y2=ab=example.com=postmaster@forwarder.example
  ...  Rcpt=postmaster@example.com
  Expect Symbol  FWD_SRS
  Expect Symbol  ALIAS_RESOLVED

*** Keywords ***
Rspamd Log Should Contain
  [Arguments]  ${text}
  ${log} =  Get File  ${RSPAMD_TMPDIR}/rspamd.log  encoding_errors=ignore
  Should Contain  ${log}  ${text}  msg=no '${text}' in rspamd.log  values=false
