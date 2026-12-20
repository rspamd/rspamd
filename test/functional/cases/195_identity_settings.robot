*** Settings ***
Documentation   The settings of a scan and its identity, end to end: rules
...             that look at the tenant, the lane, the account and the
...             status; address rules that compare what was received and
...             its canonical form, with no rewrite of addresses; the
...             settings that directory entries carry, as layers by rank;
...             templated Redis layers; static settings ids of lanes and
...             connectors. `SETTINGS_DUMP` shows the custom keys of the
...             settings a scan ends with and its layers, lowest first.
Suite Setup     Identity Settings Setup
Suite Teardown  Rspamd Redis Teardown
Library         Process
Library         ${RSPAMD_TESTDIR}/lib/rspamd.py
Resource        ${RSPAMD_TESTDIR}/lib/rspamd.robot
Variables       ${RSPAMD_TESTDIR}/lib/vars.py

*** Variables ***
${CONFIG}                  ${RSPAMD_TESTDIR}/configs/identity_settings.conf
${CONTROLLER_ERRORS}       False
${MESSAGE}                 ${RSPAMD_TESTDIR}/messages/spam_message.eml
${PLUS_MESSAGE}            ${RSPAMD_TESTDIR}/messages/aliases_plus.eml
${REDIS_SCOPE}             Suite
${RSPAMD_ALIASES_REWRITE}  false
${RSPAMD_SCOPE}            Suite
${RSPAMD_URL_TLD}          ${RSPAMD_TESTDIR}/../lua/unit/test_tld.dat
# Layers as SETTINGS_DUMP names them
${L_LANE}                  0.0:redis:rs:set:l:\${lane}
${L_TENANT}                3.0:redis:rs:set:t:\${tenant}:\${lane}
${L_ACCOUNT}               3.20:redis:rs:set:a:\${account}
${L_SENDER}                3.5:redis:rs:set:s:\${from_domain}

*** Test Cases ***
STARTUP - WHAT THE CONFIGURATION SAYS
  Rspamd Log Should Contain  settings_redis: 4 templated layers
  # A settings id that nobody has registered is told about once, at start
  Rspamd Log Should Contain  identity: connector `typo': the profile `no_such_profile' is not a registered settings id
  # Conditions that can never hold drop their rules
  Rspamd Log Should Contain  settings bad_tenant: bad `tenant` condition: `Not A Tenant` cannot be a tenant
  Rspamd Log Should Contain  settings bad_lane: bad `lane` condition: `sideways` is not a lane
  Rspamd Log Should Contain  settings bad_status: bad `identity_status` condition: `crossed` is not a status
  Rspamd Log Should Contain  settings bad_rcpt_match: bad `rcpt_match`: `any` or `all` is expected, got `most`

DIRECTORY LAYERS - A DOMAIN AT RANK 10 AND A MAILBOX AT RANK 20
  [Documentation]  The layers are collected in another order than they are
  ...  merged in: the entries of the directory in the connect stage, the
  ...  layer of the tenant from Redis after them. The rank decides.
  Scan File  ${MESSAGE}  Rcpt=boss@acme.example
  Expect Symbol With Option  IDENTITY_DUMP  status=resolved
  Expect Symbol With Option  IDENTITY_DUMP  tenant=acme
  Expect Symbol With Option  IDENTITY_DUMP  account=boss@acme.example
  Expect Dump  order=${L_LANE} > 2.0:account_mailbox > 2.0:tenant_acme > 2.0:tenant_expression > 2.0:tenant_inverse > ${L_TENANT} > 3.10:identity:d:acme.example > 3.20:identity:a:boss@acme.example > ${L_ACCOUNT}
  # Every layer is there
  Expect Dump  l_domain=acme.example  l_account=boss  r_tenant=acme-inbound  r_account=boss  r_lane=inbound
  # The mailbox over the domain over the tenant
  Expect Dump  who=account  mid=domain
  Rspamd Log Should Contain  collected settings layer identity:d:acme.example (level=per_user, rank=10)
  Rspamd Log Should Contain  collected settings layer identity:a:boss@acme.example (level=per_user, rank=20)

DIRECTORY LAYERS - A DOMAIN ALONE
  Scan File  ${MESSAGE}  Rcpt=clerk@acme.example
  Expect Dump  who=domain  l_domain=acme.example  r_tenant=acme-inbound
  Do Not Expect Dump  l_account=boss  r_account=boss  l_tenant=login  l_tenant=entry

DIRECTORY LAYERS - A LOGIN IS THE LAYER OF ITS TENANT, RANK 0
  Scan File  ${MESSAGE}  MTA-Tag=msa  User=boss@acme.example  From=boss@acme.example
  ...  Rcpt=someone@elsewhere.example
  Expect Symbol With Option  IDENTITY_DUMP  status=resolved
  Expect Symbol With Option  IDENTITY_DUMP  source=auth
  Expect Symbol With Option  IDENTITY_DUMP  lane=outbound
  Expect Dump  order=${L_LANE} > 1.0:outbound_profile > 2.0:account_mailbox > 2.0:lane_outbound > 2.0:tenant_acme > 2.0:tenant_inverse > 3.0:identity:u:boss@acme.example > ${L_TENANT} > ${L_ACCOUNT}
  Expect Dump  l_tenant=login  r_tenant=acme-outbound  r_account=boss
  # Equal ranks: the one that was collected later
  Expect Dump  who=redis-tenant

DIRECTORY LAYERS - THE ENTRY OF AN ASSERTED TENANT, RANK 0
  Scan File  ${MESSAGE}  MTA-Tag=api  Identity-Tenant=acme  Identity-Lane=inbound
  ...  Rcpt=someone@elsewhere.example
  Expect Symbol With Option  IDENTITY_DUMP  status=resolved
  Expect Symbol With Option  IDENTITY_DUMP  source=asserted
  Expect Dump  l_tenant=entry
  Expect Dump  order=${L_LANE} > 2.0:tenant_acme > 2.0:tenant_expression > 2.0:tenant_inverse > 3.0:identity:t:acme > ${L_TENANT}

DIRECTORY LAYERS - AN ASSERTED ACCOUNT GETS NO LAYER OF ANOTHER MAILBOX
  [Documentation]  A trusted source tells who the scan is for. The entry of
  ...  the mailbox of the recipient has decided the tenant, and its
  ...  settings are still the settings of that mailbox only.
  Scan File  ${MESSAGE}  MTA-Tag=api  Identity-Account=shared@acme.example  Rcpt=boss@acme.example
  Expect Symbol With Option  IDENTITY_DUMP  status=resolved
  Expect Symbol With Option  IDENTITY_DUMP  tenant=acme
  Expect Symbol With Option  IDENTITY_DUMP  account=shared@acme.example
  # The domain and the tenant are the same ones
  Expect Dump  who=domain  l_domain=acme.example  r_tenant=acme-inbound
  Expect Dump  order=${L_LANE} > 2.0:tenant_acme > 2.0:tenant_expression > 2.0:tenant_inverse > ${L_TENANT} > 3.10:identity:d:acme.example
  # Neither the entry of boss nor the templated key of boss
  Do Not Expect Dump  l_account=boss  r_account=boss  who=account  m_account=boss

DIRECTORY LAYERS - TWO TENANTS, NO LAYER OF EITHER
  [Documentation]  A scan across tenants gets what is for everybody and
  ...  nothing that is somebody's: no entry of the directory, no templated
  ...  key of a tenant or of an account
  Scan File  ${MESSAGE}  Rcpt=boss@acme.example,user@other.example
  Expect Symbol With Option  IDENTITY_DUMP  status=cross
  Expect Symbol With Option  IDENTITY_DUMP  tenant=-
  Expect Symbol  IDENTITY_CROSS
  Expect Dump  order=${L_LANE} > 2.0:status_not_one
  Expect Dump  r_lane=inbound  m_status=not-one
  Do Not Expect Dump  l_domain=acme.example  l_domain=other.example  l_account=boss
  ...  r_tenant=acme-inbound  r_account=boss  who=domain  who=account
  No Planted Key Is Applied

DIRECTORY LAYERS - NOBODY'S SCAN GETS NONE
  Scan File  ${MESSAGE}  Rcpt=someone@nowhere.example
  Expect Symbol With Option  IDENTITY_DUMP  status=unresolved
  Expect Dump  order=${L_LANE} > 2.0:status_not_one
  No Planted Key Is Applied

CONSISTENCY - AN ENTRY WITH THE SETTINGS OF ANOTHER TENANT
  Scan File  ${MESSAGE}  Rcpt=user@foreign.example
  Expect Symbol With Option  IDENTITY_DUMP  tenant=acme
  Do Not Expect Dump  l_foreign=yes  who=foreign  tenant=other
  Rspamd Log Should Contain  settings layer identity:d:foreign.example is dropped: it is of the tenant `other` and the scan is of the tenant `acme`
  # The settings that name the tenant of the scan are taken
  Scan File  ${MESSAGE}  Rcpt=user@owned.example
  Expect Dump  l_domain=owned.example  tenant=acme

CONSISTENCY - A TEMPLATED KEY WITH THE SETTINGS OF ANOTHER TENANT
  Scan File  ${MESSAGE}  Rcpt=mallory@acme.example
  Expect Symbol With Option  IDENTITY_DUMP  account=mallory@acme.example
  Do Not Expect Dump  r_foreign=yes  tenant=other
  # The other layers of the scan are not touched by that
  Expect Dump  r_tenant=acme-inbound  l_domain=acme.example
  Rspamd Log Should Contain  settings layer redis:rs:set:a:\${account} is dropped: it is of the tenant `other` and the scan is of the tenant `acme`
  # The same settings inside the old `default` wrapper, which is taken off
  # when a layer is collected
  Scan File  ${MESSAGE}  Rcpt=wrapped@acme.example
  Expect Symbol With Option  IDENTITY_DUMP  account=wrapped@acme.example
  Do Not Expect Dump  r_foreign=wrapped  tenant=other
  Expect Dump  r_tenant=acme-inbound  l_domain=acme.example
  # A layer of a tenant for a scan that has none
  Scan File  ${MESSAGE}  MTA-Tag=msa  User=stranger@nowhere.example  Rcpt=someone@elsewhere.example
  Expect Symbol With Option  IDENTITY_DUMP  tenant=-
  Do Not Expect Dump  r_lane=outbound-acme  tenant=acme
  Rspamd Log Should Contain  settings layer redis:rs:set:l:\${lane} is dropped: it is of the tenant `acme` and the scan is of no tenant
  # And for a scan of that tenant
  Scan File  ${MESSAGE}  MTA-Tag=msa  User=clerk@acme.example  Rcpt=someone@elsewhere.example
  Expect Dump  r_lane=outbound-acme  tenant=acme

TEMPLATED LAYERS - A KEY WITH AN UNSET VARIABLE IS NEVER ASKED FOR
  [Documentation]  The keys that a careless expansion would make exist in
  ...  Redis: an empty place and the name of the variable where the tenant
  ...  and the account should be. No scan gets them.
  Scan File  ${MESSAGE}  Rcpt=someone@nowhere.example
  Expect Symbol With Option  IDENTITY_DUMP  tenant=-
  Expect Symbol With Option  IDENTITY_DUMP  account=-
  # One request was made, with the key that has all its variables
  Expect Dump  r_lane=inbound
  No Planted Key Is Applied
  Rspamd Log Should Contain  skip settings layer redis:rs:set:t:\${tenant}:\${lane}: no value for tenant
  Rspamd Log Should Contain  skip settings layer redis:rs:set:a:\${account}: no value for account
  # A tenant and no account: two recipients of one domain
  Scan File  ${MESSAGE}  Rcpt=clerk@acme.example,other.clerk@acme.example
  Expect Symbol With Option  IDENTITY_DUMP  tenant=acme
  Expect Symbol With Option  IDENTITY_DUMP  account=-
  Expect Dump  r_tenant=acme-inbound
  Expect Dump  order=${L_LANE} > 2.0:tenant_acme > 2.0:tenant_expression > 2.0:tenant_inverse > ${L_TENANT} > 3.10:identity:d:acme.example
  No Planted Key Is Applied

TEMPLATED LAYERS - A VARIABLE THAT IS EMPTY IS UNSET AS WELL
  [Documentation]  The null sender has a domain that is an empty string.
  ...  `rs:set:s:` exists in Redis and is never asked for.
  Scan File  ${MESSAGE}  From=<>  Rcpt=clerk@acme.example
  Expect Dump  r_tenant=acme-inbound
  Do Not Expect Dump  planted=empty-sender  r_sender=from.example
  # A sender that has a domain
  Scan File  ${MESSAGE}  From=Sender+bounce@from.example  Rcpt=clerk@acme.example
  Expect Dump  r_sender=from.example  r_tenant=acme-inbound
  Expect Dump  order=${L_LANE} > 2.0:from_mailbox > 2.0:tenant_acme > 2.0:tenant_expression > 2.0:tenant_inverse > ${L_TENANT} > ${L_SENDER} > 3.10:identity:d:acme.example
  No Planted Key Is Applied

TEMPLATED LAYERS - EVERY KEY THAT IS FOUND IS A LAYER
  Scan File  ${MESSAGE}  Rcpt=boss@acme.example
  Expect Dump  r_lane=inbound  r_tenant=acme-inbound  r_account=boss
  Rspamd Log Should Contain  apply settings layer redis:rs:set:a:\${account} from redis (level per_user, rank 20)

TEMPLATED LAYERS - A LUA HANDLER NEXT TO THEM TAKES THE FIRST KEY IT FINDS
  Scan File  ${MESSAGE}  Rcpt=boss@acme.example  Legacy-Key=legacy
  # legacy:1 does not exist, legacy:2 is taken, legacy:3 is not looked at
  Expect Dump  h=second
  Do Not Expect Dump  h2=third  h=third
  Expect Dump  r_tenant=acme-inbound  r_account=boss  l_account=boss

TEMPLATED LAYERS - A BAD OPTION IS A CONFIGURATION ERROR
  [Template]  Layers Are Refused
  layers = [ { level = "per_user"; key = "rs:set:\${tenent}"; } ];
  ...  layer 1: the key `rs:set:\${tenent}` has variables that do not exist: tenent
  layers = [ { key = "rs:a"; }, { level = "user"; key = "rs:set:\${account}"; } ];
  ...  layer 2: `user` is not a level
  layers = [ { rank = 1.5; key = "rs:set:\${account}"; } ];
  ...  layer 1: `rank` must be an integer
  layers = [ { level = "per_user"; rank = 0; } ];
  ...  layer 1: `key` is required
  layers = [ { key = "rs:set:\${account}"; settings_id = "some"; } ];
  ...  layer 1: unknown option `settings_id`

TEMPLATED LAYERS - NO REDIS SERVER TO ASK IS A CONFIGURATION ERROR
  ${result} =  Layers Config Test  layers = [ { rank = 0; key = "rs:set:t:\${tenant}"; } ];
  ...  servers=${EMPTY}
  Should Contain  ${result.stdout}${result.stderr}  settings_redis: `layers` are set and no Redis server is
  Should Contain  ${result.stdout}${result.stderr}  syntax BAD

TEMPLATED LAYERS - A GOOD OPTION IS ACCEPTED
  ${result} =  Layers Config Test
  ...  layers = [ { level = "per_user"; rank = 0; key = "rs:set:t:\${tenant}:\${lane}"; }, { level = "per_user"; rank = 20; key = "rs:set:a:\${account}"; } ];
  Should Be Equal As Integers  ${result.rc}  0  msg=${result.stdout}${result.stderr}  values=false
  Should Contain  ${result.stdout}  syntax OK

MATCHERS - TENANT
  Scan File  ${MESSAGE}  Rcpt=clerk@acme.example
  Expect Dump  m_tenant=acme  m_not_other=yes  m_expression=yes
  Do Not Expect Dump  m_tenant_re=other  m_status=not-one
  Scan File  ${MESSAGE}  Rcpt=user@other.example
  Expect Dump  m_tenant_re=other
  Do Not Expect Dump  m_tenant=acme  m_not_other=yes  m_expression=yes  m_tenant_map=plain
  # A named map of tenants, as `rcpt = "map:name"`
  Scan File  ${MESSAGE}  Rcpt=x@plain.example
  Expect Symbol With Option  IDENTITY_DUMP  tenant=plain
  Expect Dump  m_tenant_map=plain

MATCHERS - A RULE ABOUT TENANTS IS NOT FOR A SCAN WITH NO TENANT
  [Documentation]  Neither `inverse` nor a negation in an expression makes
  ...  such a rule match a scan that has no tenant at all
  Scan File  ${MESSAGE}  Rcpt=someone@nowhere.example
  Expect Symbol With Option  IDENTITY_DUMP  tenant=-
  Do Not Expect Dump  m_tenant=acme  m_tenant_re=other  m_not_other=yes  m_expression=yes
  Scan File  ${MESSAGE}  Rcpt=boss@acme.example,user@other.example
  Do Not Expect Dump  m_tenant=acme  m_tenant_re=other  m_not_other=yes  m_expression=yes

MATCHERS - LANE, ACCOUNT, STATUS
  Scan File  ${MESSAGE}  MTA-Tag=msa  User=clerk@acme.example  Rcpt=someone@elsewhere.example
  Expect Dump  m_lane=outbound
  Scan File  ${MESSAGE}  Rcpt=clerk@acme.example
  Do Not Expect Dump  m_lane=outbound  m_account=boss  m_account=acme-two
  # The account is the canonical form of the recipient
  Scan File  ${MESSAGE}  Rcpt=Any.One+tag@Acme-Two.Example
  Expect Symbol With Option  IDENTITY_DUMP  account=any.one@acme-two.example
  Expect Dump  m_account=acme-two
  Scan File  ${MESSAGE}  Rcpt=Boss+tag@acme.example
  Expect Dump  m_account=boss
  Scan File  ${MESSAGE}  Rcpt=someone@nowhere.example
  Expect Dump  m_status=not-one
  Do Not Expect Dump  m_account=boss  m_account=acme-two

MATCHERS - AN ADDRESS AND ITS CANONICAL FORM, NOTHING IS REWRITTEN
  [Documentation]  Issue 5768: the rule of `user@plain.example` is the rule
  ...  of `user+folder@plain.example`. The aliases module does not rewrite
  ...  addresses here.
  Scan File  ${MESSAGE}  Rcpt=user+folder@plain.example
  Expect Dump  m_rcpt=user  rcpt=user+folder@plain.example
  Scan File  ${MESSAGE}  Rcpt=User+Folder@Plain.Example
  Expect Dump  m_rcpt=user
  Scan File  ${MESSAGE}  Rcpt=user@plain.example
  Expect Dump  m_rcpt=user
  # A domain that the operator calls the same
  Scan File  ${MESSAGE}  Rcpt=user+x@alias.example
  Expect Dump  m_rcpt=user
  Scan File  ${MESSAGE}  Rcpt=user2+folder@plain.example
  Do Not Expect Dump  m_rcpt=user
  # The address as it came is still compared: a rule can see the tag
  Scan File  ${MESSAGE}  Rcpt=user+secret@plain.example
  Expect Dump  m_rcpt=user  m_rcpt_wire=secret
  # An alias is not its target: nothing has told the rule so
  Scan File  ${MESSAGE}  Rcpt=office@plain.example
  Do Not Expect Dump  m_rcpt=user
  Expect Dump  rcpt=office@plain.example

MATCHERS - THE SENDER AND THE ADDRESSES OF THE HEADERS
  Scan File  ${MESSAGE}  From=Sender+bounce@from.example  Rcpt=x@plain.example
  Expect Dump  m_from=sender
  Scan File  ${MESSAGE}  From=other@from.example  Rcpt=x@plain.example
  Do Not Expect Dump  m_from=sender
  # To: user+tag@example.com, From: sender@external.com
  Scan File  ${PLUS_MESSAGE}  Rcpt=x@plain.example
  Expect Dump  m_rcpt_mime=user  m_from_mime=external
  Scan File  ${MESSAGE}  Rcpt=x@plain.example
  Do Not Expect Dump  m_rcpt_mime=user  m_from_mime=external

MATCHERS - RCPT_MATCH ALL
  Scan File  ${MESSAGE}  Rcpt=a@all.example,b+tag@all.example
  Expect Dump  m_rcpt_all=yes
  # Each recipient by any value of the rule, in any of its forms
  Scan File  ${MESSAGE}  Rcpt=a@all.example,VIP+x@plain.example
  Expect Dump  m_rcpt_all=yes
  Scan File  ${MESSAGE}  Rcpt=a@all.example,b@plain.example
  Do Not Expect Dump  m_rcpt_all=yes
  Scan File  ${MESSAGE}  Rcpt=b@plain.example,a@all.example
  Do Not Expect Dump  m_rcpt_all=yes
  # The default is one recipient: the rule of user@plain.example
  Scan File  ${MESSAGE}  Rcpt=a@all.example,user+f@plain.example
  Expect Dump  m_rcpt=user

LANE PROFILE - THE SETTINGS ID OF THE OUTBOUND LANE
  Scan File  ${MESSAGE}  MTA-Tag=msa  User=clerk@acme.example  Rcpt=someone@elsewhere.example
  Expect Symbol With Option  IDENTITY_DUMP  lane=outbound
  # Its `apply` is a layer of the profile level, under everything else
  Expect Dump  profile=outbound  order=${L_LANE} > 1.0:outbound_profile > 2.0:lane_outbound > 2.0:tenant_acme > 2.0:tenant_inverse > ${L_TENANT}
  # It gates the symbols as a Settings-ID of the request does
  Expect Symbol  PROFILE_SYM
  Do Not Expect Symbol  GATED_SYM
  # An inbound scan has no profile
  Scan File  ${MESSAGE}  Rcpt=clerk@acme.example
  Do Not Expect Dump  profile=outbound
  Expect Symbol  PROFILE_SYM
  Expect Symbol  GATED_SYM

LANE PROFILE - THE COLLECTORS OF SETTINGS ARE NOT GATED BY IT
  [Documentation]  The settings id of the lane lists one symbol. The layers
  ...  of the directory, the templated Redis layers, the Lua handler and
  ...  the symbols of the identity are there all the same.
  Scan File  ${MESSAGE}  MTA-Tag=msa  User=boss@acme.example  Rcpt=someone@elsewhere.example
  ...  Legacy-Key=legacy
  Expect Dump  profile=outbound  l_tenant=login  r_tenant=acme-outbound  r_account=boss  h=second
  Do Not Expect Symbol  GATED_SYM
  # A login that nobody owns: the policy symbol of the identity is told
  Scan File  ${MESSAGE}  MTA-Tag=msa  User=stranger@nowhere.example  Rcpt=someone@elsewhere.example
  Expect Symbol With Option  IDENTITY_DUMP  status=unresolved
  Expect Symbol  IDENTITY_UNRESOLVED
  Expect Dump  profile=outbound  order=1.0:outbound_profile > 2.0:lane_outbound > 2.0:status_not_one
  Do Not Expect Symbol  GATED_SYM

LANE PROFILE - THE RULES OF EVERY PRIORITY ARE MERGED OVER IT
  [Documentation]  The settings id of a lane is the lowest layer of every
  ...  scan of that lane. It is the configuration that has chosen it, not
  ...  the request, so the rules of the low priority are looked at as for
  ...  any other scan.
  Scan File  ${MESSAGE}  MTA-Tag=msa  User=clerk@acme.example  Rcpt=someone@elsewhere.example
  Expect Dump  profile=outbound  m_lane=outbound  m_tenant=acme  m_not_other=yes
  Expect Dump  order=${L_LANE} > 1.0:outbound_profile > 2.0:lane_outbound > 2.0:tenant_acme > 2.0:tenant_inverse > ${L_TENANT}
  # The list of symbols of the profile holds under the rules
  Expect Symbol  PROFILE_SYM
  Do Not Expect Symbol  GATED_SYM

LANE PROFILE - A SETTINGS-ID FROM A TRUSTED SOURCE COMES FIRST
  Scan File  ${MESSAGE}  MTA-Tag=msa-settings  User=clerk@acme.example  Settings-Id=requested
  ...  Rcpt=someone@elsewhere.example
  Expect Symbol With Option  IDENTITY_DUMP  connector=msa_settings
  Expect Dump  profile=requested
  Expect Symbol  GATED_SYM
  # What a request has chosen hides the rules of the low priority, as ever
  Do Not Expect Dump  m_lane=outbound  m_tenant=acme
  # And so does the very settings id of the lane when the request asks for it
  Scan File  ${MESSAGE}  MTA-Tag=msa-settings  User=clerk@acme.example  Settings-Id=outbound_profile
  ...  Rcpt=someone@elsewhere.example
  Expect Dump  profile=outbound
  Do Not Expect Dump  m_lane=outbound  m_tenant=acme
  # The same connector with no Settings-ID: the lane
  Scan File  ${MESSAGE}  MTA-Tag=msa-settings  User=clerk@acme.example  Rcpt=someone@elsewhere.example
  Expect Dump  profile=outbound
  Do Not Expect Symbol  GATED_SYM

LANE PROFILE - SETTINGS OF A REQUEST ARE MERGED OVER IT
  [Documentation]  A `Settings` header from a source that is trusted for
  ...  it. The settings id of the lane gates the symbols of the scan, so
  ...  its `apply` is there as well, under what the request has sent.
  Scan File  ${MESSAGE}  MTA-Tag=msa-settings  User=clerk@acme.example
  ...  Settings={"s_header":"yes","who":"header"}  Rcpt=someone@elsewhere.example
  Expect Symbol With Option  IDENTITY_DUMP  connector=msa_settings
  Expect Dump  profile=outbound  s_header=yes  who=header  id=outbound_profile
  Expect Dump  order=${L_LANE} > 1.0:outbound_profile > ${L_TENANT} > 4.0:HTTP query
  Do Not Expect Symbol  GATED_SYM
  # Settings of a request hide the rules of the low priority, as ever
  Do Not Expect Dump  m_lane=outbound  m_tenant=acme
  Rspamd Log Should Contain  apply settings id outbound_profile
  # From a source that is not trusted for it the header is not there at all
  Scan File  ${MESSAGE}  MTA-Tag=msa  User=clerk@acme.example
  ...  Settings={"s_header":"yes","who":"header"}  Rcpt=someone@elsewhere.example
  Expect Dump  profile=outbound  m_lane=outbound
  Do Not Expect Dump  s_header=yes  who=header

LANE PROFILE - A SETTINGS-ID FROM ANYBODY ELSE CHANGES NOTHING
  Scan File  ${MESSAGE}  MTA-Tag=msa  User=clerk@acme.example  Settings-Id=requested
  ...  Rcpt=someone@elsewhere.example
  Expect Symbol With Option  IDENTITY_DUMP  connector=msa
  Expect Dump  profile=outbound
  Do Not Expect Symbol  GATED_SYM

LANE PROFILE - THE SETTINGS ID OF A CONNECTOR
  Scan File  ${MESSAGE}  MTA-Tag=partner  User=clerk@acme.example  Rcpt=someone@elsewhere.example
  Expect Symbol With Option  IDENTITY_DUMP  connector=partner
  Expect Dump  profile=partner  order=${L_LANE} > 1.0:partner_profile > 2.0:lane_outbound > 2.0:tenant_acme > 2.0:tenant_inverse > ${L_TENANT}
  Expect Symbol  GATED_SYM
  # A name that is no settings id: the lane is what is left
  Scan File  ${MESSAGE}  MTA-Tag=typo  Rcpt=someone@elsewhere.example
  Expect Symbol With Option  IDENTITY_DUMP  connector=typo
  Expect Dump  profile=outbound

LANE PROFILE - A TENANT AND AN ACCOUNT CHOOSE NO SETTINGS ID
  [Documentation]  An inbound scan of a tenant whose entries carry settings:
  ...  the settings id of the scan is the one of a rule that has matched,
  ...  never something of the directory
  Scan File  ${MESSAGE}  Rcpt=boss@acme.example
  Do Not Expect Dump  profile=outbound  profile=partner  profile=requested
  Expect Symbol  GATED_SYM

NO REWRITE - AN ALIAS IS A DIRECTORY ENTRY
  [Documentation]  What conf/identity.conf says about aliases: the entry of
  ...  an address names the account of the mailbox behind it. The scan is one
  ...  of that account, with its templated layer, and the rules still see the
  ...  recipient that was received.
  Scan File  ${MESSAGE}  Rcpt=sales+q4@acme.example
  Expect Symbol With Option  IDENTITY_DUMP  status=resolved
  Expect Symbol With Option  IDENTITY_DUMP  tenant=acme
  Expect Symbol With Option  IDENTITY_DUMP  account=boss@acme.example
  Expect Dump  r_account=boss  rcpt=sales+q4@acme.example
  Do Not Expect Symbol  ALIAS_RESOLVED
  Expect Symbol With Exact Options  TAGGED_RCPT  q4

NO REWRITE - THE TAGS OF THE ADDRESSES ARE TOLD
  [Documentation]  TAGGED_FROM and TAGGED_RCPT are what the canonical form
  ...  of a mailbox leaves out, of the envelope and of the headers: they do
  ...  not need the rewrite
  Scan File  ${PLUS_MESSAGE}  From=sender+promo@from.example  Rcpt=user+folder@plain.example
  Expect Symbol With Exact Options  TAGGED_FROM  promo
  Expect Symbol With Exact Options  TAGGED_RCPT  folder  tag
  Do Not Expect Symbol  ALIAS_RESOLVED

REWRITE ON - THE RULES STILL SEE WHAT WAS RECEIVED
  [Documentation]  The same configuration with the rewrite of the aliases
  ...  module on (what installations have today). A rule matches the address
  ...  as it came and its canonical form; what the rewrite has put in its
  ...  place is not looked at.
  [Setup]  Restart Rspamd With Rewrite  true
  Scan File  ${MESSAGE}  Rcpt=user+folder@plain.example
  # Rewritten, and the rule of the canonical form matches as before
  Expect Dump  rcpt=user@plain.example  m_rcpt=user
  # New: a rule can see the tag that the rewrite has taken away
  Scan File  ${MESSAGE}  Rcpt=user+secret@plain.example
  Expect Dump  rcpt=user@plain.example  m_rcpt=user  m_rcpt_wire=secret
  # Changed: the target of an alias is not what its rule sees any more
  Scan File  ${MESSAGE}  Rcpt=office@plain.example
  Expect Dump  rcpt=user@plain.example
  Do Not Expect Dump  m_rcpt=user
  # The account of the scan is not the rewritten address either
  Expect Symbol With Option  IDENTITY_DUMP  account=office@plain.example

*** Keywords ***
Identity Settings Setup
  Run Redis
  # The directory
  Redis SET  rsid:a:boss@acme.example  {"tenant":"acme","apply":{"who":"account","l_account":"boss"}}
  Redis SET  rsid:t:acme  {"tenant":"acme","apply":{"who":"tenant","l_tenant":"entry"}}
  # An alias: the entry of its address names the account behind it
  Redis SET  rsid:a:sales@acme.example  {"tenant":"acme","account":"boss@acme.example"}
  # Templated layers
  Redis SET  rs:set:l:inbound  {"r_lane":"inbound"}
  Redis SET  rs:set:l:outbound  {"tenant":"acme","r_lane":"outbound-acme"}
  Redis SET  rs:set:t:acme:inbound  {"tenant":"acme","who":"redis-tenant","mid":"redis-tenant","r_tenant":"acme-inbound"}
  Redis SET  rs:set:t:acme:outbound  {"who":"redis-tenant","r_tenant":"acme-outbound"}
  Redis SET  rs:set:a:boss@acme.example  {"r_account":"boss"}
  Redis SET  rs:set:a:mallory@acme.example  {"tenant":"other","r_foreign":"yes"}
  Redis SET  rs:set:a:wrapped@acme.example  {"default":{"tenant":"other","r_foreign":"wrapped"}}
  Redis SET  rs:set:s:from.example  {"r_sender":"from.example"}
  # What an expansion with no care for unset variables would ask for
  Redis SET  rs:set:t::inbound  {"planted":"empty-tenant"}
  Redis SET  rs:set:t:tenant:inbound  {"planted":"word-tenant"}
  Redis SET  rs:set:t::outbound  {"planted":"empty-tenant"}
  Redis SET  rs:set:t:tenant:outbound  {"planted":"word-tenant"}
  Redis SET  rs:set:a:  {"planted":"empty-account"}
  Redis SET  rs:set:a:account  {"planted":"word-account"}
  Redis SET  rs:set:s:  {"planted":"empty-sender"}
  Redis SET  rs:set:s:from_domain  {"planted":"word-sender"}
  # The keys of the Lua handler: the first one is missing
  Redis SET  legacy:2  {"h":"second"}
  Redis SET  legacy:3  {"h":"third","h2":"third"}
  Rspamd Setup
  Wait Until Keyword Succeeds  30x  0.2s  TCP Connect  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_CONTROLLER}

Restart Rspamd With Rewrite
  [Documentation]  The same configuration with the aliases module rewriting
  ...  addresses or not
  [Arguments]  ${rewrite}
  Rspamd Teardown
  Set Suite Variable  ${RSPAMD_ALIASES_REWRITE}  ${rewrite}
  Rspamd Setup
  Wait Until Keyword Succeeds  30x  0.2s  TCP Connect  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_CONTROLLER}

Expect Dump
  [Documentation]  Every `key=value` must be an option of SETTINGS_DUMP
  [Arguments]  @{fields}
  FOR  ${field}  IN  @{fields}
    Expect Symbol With Option  SETTINGS_DUMP  ${field}
  END

Do Not Expect Dump
  [Arguments]  @{fields}
  Expect Symbol  SETTINGS_DUMP
  FOR  ${field}  IN  @{fields}
    Do Not Expect Symbol With Option  SETTINGS_DUMP  ${field}
  END

No Planted Key Is Applied
  Do Not Expect Dump  planted=empty-tenant  planted=word-tenant  planted=empty-account
  ...  planted=word-account  planted=empty-sender  planted=word-sender

Rspamd Log Should Contain
  [Arguments]  ${text}
  ${log} =  Get File  ${RSPAMD_TMPDIR}/rspamd.log  encoding_errors=ignore
  Should Contain  ${log}  ${text}  msg=no '${text}' in rspamd.log  values=false

Layers Config Test
  [Documentation]  `rspamadm configtest` of a configuration with the settings
  ...  module of the tree and this content of `settings_redis`
  [Arguments]  ${content}  ${servers}=servers = "${RSPAMD_REDIS_ADDR}:${RSPAMD_REDIS_PORT}";
  ${conf} =  Catenate  SEPARATOR=\n
  ...  options { pidfile = "${RSPAMD_TMPDIR}/configtest.pid"; }
  ...  settings_redis {
  ...    ${servers}
  ...    ${content}
  ...  }
  ...  settings { some { rcpt = "user@example.com"; apply { subject = "some"; } } }
  ...  modules { path = "${RSPAMD_TESTDIR}/../../src/plugins/lua/settings.lua" }
  Create File  ${RSPAMD_TMPDIR}/layers.conf  ${conf}
  ${result} =  Run Process  ${RSPAMADM}  configtest  -c  ${RSPAMD_TMPDIR}/layers.conf
  Log  ${result.stdout}
  Log  ${result.stderr}
  RETURN  ${result}

Layers Are Refused
  [Arguments]  ${content}  ${why}
  ${result} =  Layers Config Test  ${content}
  Should Not Be Equal As Integers  ${result.rc}  0  msg=accepted: ${content}  values=false
  Should Contain  ${result.stdout}${result.stderr}  ${why}
  Should Contain  ${result.stdout}${result.stderr}  syntax BAD
