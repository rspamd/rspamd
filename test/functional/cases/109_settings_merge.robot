*** Settings ***
Suite Setup     Rspamd Redis Setup
Suite Teardown  Rspamd Redis Teardown
Library         ${RSPAMD_TESTDIR}/lib/rspamd.py
Resource        ${RSPAMD_TESTDIR}/lib/rspamd.robot
Variables       ${RSPAMD_TESTDIR}/lib/vars.py

*** Variables ***
${CONFIG}               ${RSPAMD_TESTDIR}/configs/settings_merge.conf
${MESSAGE}              ${RSPAMD_TESTDIR}/messages/spam_message.eml
${RSPAMD_LUA_SCRIPT}    ${RSPAMD_TESTDIR}/lua/settings_merge.lua
${REDIS_SCOPE}          Suite
${RSPAMD_SCOPE}         Suite
${RSPAMD_URL_TLD}       ${RSPAMD_TESTDIR}/../lua/unit/test_tld.dat
# Layers for the Merge-Layers request header (see lua/settings_merge.lua)
${L_TENANT}             {"level":"per_user","rank":0,"name":"tenant","apply":{"shared":"tenant","mode":"tenant","actions":{"reject":10}}}
${L_ACCOUNT}            {"level":"per_user","rank":20,"name":"account","apply":{"shared":"account","actions":{"reject":20}}}
${L_ENABLE_LOW}         {"level":"per_user","rank":0,"name":"enable_low","apply":{"symbols_enabled":["MERGE_TEST_BASIC","MERGE_GROUP_SYM"]}}
${L_ENABLE_HIGH}        {"level":"per_user","rank":10,"name":"enable_high","apply":{"symbols_enabled":["MERGE_TEST_BASIC","MERGE_GROUP_SYM"]}}
${L_DISABLE_LOW}        {"level":"per_user","rank":0,"name":"disable_low","apply":{"symbols_disabled":["MERGE_TEST_BASIC"]}}
${L_DISABLE_HIGH}       {"level":"per_user","rank":10,"name":"disable_high","apply":{"symbols_disabled":["MERGE_TEST_BASIC"]}}
${L_ID_LOW}             {"level":"per_user","rank":0,"name":"id_low","settings_id":"merge_group_ctl","apply":{"mode":"low"}}
${L_ID_HIGH}            {"level":"per_user","rank":10,"name":"id_high","settings_id":"merge_profile","apply":{"mode":"high"}}
${L_ID_RULE}            {"level":"rule","rank":100,"name":"id_rule","settings_id":"merge_group_ctl","apply":{"mode":"rule"}}
${L_ID_USER}            {"level":"per_user","rank":-5,"name":"id_user","settings_id":"merge_profile","apply":{"mode":"user"}}
${L_ONLY}               {"level":"per_user","name":"only","apply":{"mode":"only","actions":{"reject":123}}}

*** Test Cases ***
# Basic: no settings, all symbols fire
NO SETTINGS - ALL SYMBOLS
  Scan File  ${MESSAGE}
  Expect Symbol  MERGE_TEST_BASIC
  Expect Symbol  MERGE_HARD_DEP
  Expect Symbol  MERGE_WEAK_DEP
  Expect Symbol  MERGE_GROUP_SYM
  Expect Symbol  MERGE_GROUP_SYM2
  Expect Symbol  MERGE_PRE

# Settings-ID enables only specific symbols via precomputed bitsets
SETTINGS ID - ENABLE SUBSET
  Scan File  ${MESSAGE}  Settings-Id=merge_profile
  Expect Symbol  MERGE_TEST_BASIC
  Expect Symbol  MERGE_HARD_DEP
  Expect Symbol  MERGE_WEAK_DEP
  Do Not Expect Symbol  MERGE_GROUP_SYM
  Do Not Expect Symbol  MERGE_GROUP_SYM2

# Coexistence: Settings-ID controls symbol set, inline Settings overrides actions
COEXISTENCE - SETTINGS ID AND INLINE ACTIONS
  Scan File  ${MESSAGE}  Settings-Id=merge_profile  Settings={actions {reject = 999.0}}
  Expect Symbol  MERGE_TEST_BASIC
  Expect Symbol  MERGE_HARD_DEP
  Do Not Expect Symbol  MERGE_GROUP_SYM
  Expect Required Score  999

# Coexistence: Settings-ID controls symbols, inline Settings overrides scores
COEXISTENCE - SETTINGS ID AND INLINE SCORES
  Scan File  ${MESSAGE}  Settings-Id=merge_profile  Settings={MERGE_TEST_BASIC = 7.77}
  Expect Symbol With Score  MERGE_TEST_BASIC  7.77

# Inline Settings with symbols_enabled
INLINE SETTINGS - SYMBOLS ENABLED
  Scan File  ${MESSAGE}  Settings={symbols_enabled = ["MERGE_TEST_BASIC", "MERGE_GROUP_SYM"]}
  Expect Symbol  MERGE_TEST_BASIC
  Expect Symbol  MERGE_GROUP_SYM
  Do Not Expect Symbol  MERGE_WEAK_DEP
  Do Not Expect Symbol  MERGE_HARD_DEP
  Do Not Expect Symbol  MERGE_GROUP_SYM2

# Weak dependency: disable MERGE_TEST_BASIC, weak dependent MERGE_WEAK_DEP still runs
WEAK DEP - DISABLE DEP SYMBOL
  Scan File  ${MESSAGE}  Settings={symbols_disabled = ["MERGE_TEST_BASIC"]}
  Do Not Expect Symbol  MERGE_TEST_BASIC
  Expect Symbol  MERGE_WEAK_DEP

# Hard dependency: disable MERGE_TEST_BASIC, hard dependent MERGE_HARD_DEP cascade-disabled
HARD DEP - CASCADE DISABLE
  Scan File  ${MESSAGE}  Settings={symbols_disabled = ["MERGE_TEST_BASIC"]}
  Do Not Expect Symbol  MERGE_TEST_BASIC
  Do Not Expect Symbol  MERGE_HARD_DEP

# Prefilter deps: SETTINGS_APPLY depends on SETTINGS_CHECK, both run correctly
PREFILTER DEPS WORK
  Scan File  ${MESSAGE}  Settings={symbols_enabled = ["MERGE_PRE"]}
  Expect Symbol  MERGE_PRE
  Do Not Expect Symbol  MERGE_TEST_BASIC

# Settings-ID with inline settings providing group disable override
COEXISTENCE - GROUP SYMBOLS WITH INLINE
  Scan File  ${MESSAGE}  Settings-Id=merge_group_ctl  Settings={actions {reject = 500.0}}
  Expect Symbol  MERGE_GROUP_SYM
  Expect Symbol  MERGE_GROUP_SYM2
  Expect Required Score  500

# Two layers: static rule (RULE) + redis handler (PER_USER). Custom apply keys
# are an extension point read back through task:get_settings(), so the merge
# must not drop them.
MULTI LAYER - CUSTOM KEYS SURVIVE MERGE
  Redis SET  merge_user_settings  {"mode":"outbound","shared":"from_redis"}
  Scan File  ${MESSAGE}  IP=8.8.8.8
  Expect Symbol With Option  MERGE_CUSTOM_KEYS  tenant=acme
  Expect Symbol With Option  MERGE_CUSTOM_KEYS  mode=outbound

# Same key in both layers: the higher layer (PER_USER) wins
MULTI LAYER - HIGHER LAYER WINS ON CONFLICT
  Redis SET  merge_user_settings  {"mode":"outbound","shared":"from_redis"}
  Scan File  ${MESSAGE}  IP=8.8.8.8
  Expect Symbol With Option  MERGE_CUSTOM_KEYS  shared=from_redis
  Do Not Expect Symbol With Option  MERGE_CUSTOM_KEYS  shared=from_rule

# `actions { greylist = null }` disables the action after a merge, exactly as
# it does on the single-layer path
MULTI LAYER - NULL ACTION STILL DISABLES GREYLIST
  Redis SET  merge_user_settings  {"mode":"outbound","shared":"from_redis"}
  Scan File  ${MESSAGE}  IP=8.8.8.8
  Expect Action  no action

# A numeric threshold in the higher layer re-enables an action disabled below
MULTI LAYER - HIGHER THRESHOLD REENABLES GREYLIST
  Redis SET  merge_user_settings  {"actions":{"greylist":2.0}}
  Scan File  ${MESSAGE}  IP=8.8.8.8
  Expect Action  greylist

# Single-layer baseline for the same disable
SINGLE LAYER - NULL ACTION DISABLES GREYLIST
  Scan File  ${MESSAGE}  IP=8.8.8.9
  Expect Symbol With Option  MERGE_CUSTOM_KEYS  tenant=solo
  Expect Action  no action

# Without any settings the greylist threshold is in force
NO SETTINGS - GREYLIST ACTION FIRES
  Scan File  ${MESSAGE}
  Expect Action  greylist

# A brand new custom action declared in one layer must be created after the
# merge, exactly as it is on the single-layer path
MULTI LAYER - CUSTOM ACTION IS CREATED
  Redis SET  merge_user_settings  {"mode":"outbound","shared":"from_redis"}
  Scan File  ${MESSAGE}  IP=8.8.8.10
  Expect Symbol With Option  MERGE_CUSTOM_KEYS  tenant=custom
  Expect Action  my_custom_action

# Without other layers the task keeps the Settings-ID it was sent
SETTINGS ID - KEPT ON A SINGLE LAYER
  Scan File  ${MESSAGE}  Settings-Id=merge_profile
  Expect Symbol With Option  MERGE_EFFECTIVE_ID  merge_profile

# After a merge the settings id comes from the highest level layer that has
# one, even when that layer was collected before the Settings-ID layer
MULTI LAYER - SETTINGS ID FROM THE HIGHEST LEVEL
  Scan File  ${MESSAGE}  Settings-Id=merge_profile  Merge-Extra-Layer=3:merge_group_ctl
  Expect Symbol With Option  MERGE_EFFECTIVE_ID  merge_group_ctl
  Do Not Expect Symbol With Option  MERGE_EFFECTIVE_ID  merge_profile

# A lower level layer collected first does not take the id (the Settings-ID
# layer is a PROFILE one, level 1)
MULTI LAYER - SETTINGS ID NOT FROM A LOWER LEVEL
  Scan File  ${MESSAGE}  Settings-Id=merge_profile  Merge-Extra-Layer=0:merge_group_ctl
  Expect Symbol With Option  MERGE_EFFECTIVE_ID  merge_profile
  Do Not Expect Symbol With Option  MERGE_EFFECTIVE_ID  merge_group_ctl

# On the same level the layer collected last takes the id
MULTI LAYER - SETTINGS ID FROM THE LAST OF A LEVEL
  Scan File  ${MESSAGE}  Settings-Id=merge_profile  Merge-Extra-Layer=1:merge_group_ctl
  Expect Symbol With Option  MERGE_EFFECTIVE_ID  merge_profile
  Do Not Expect Symbol With Option  MERGE_EFFECTIVE_ID  merge_group_ctl

# A Settings-ID that lists its symbols must not silently skip the per-user
# Redis settings: their layer is merged on top of the Settings-ID one
SETTINGS ID - REDIS SETTINGS STILL APPLY
  Redis SET  merge_user_settings  {"mode":"outbound","shared":"from_redis"}
  Scan File  ${MESSAGE}  Settings-Id=merge_profile  IP=8.8.8.8
  Expect Symbol With Option  MERGE_CUSTOM_KEYS  mode=outbound
  Expect Symbol With Option  MERGE_CUSTOM_KEYS  shared=from_redis
  Expect Symbol With Option  MERGE_EFFECTIVE_ID  merge_profile
  Expect Symbol  MERGE_TEST_BASIC
  Do Not Expect Symbol  MERGE_GROUP_SYM

# From here on: the layers are only collected, and SETTINGS_APPLY merges and
# applies them once, a single layer included

# A layer that another plugin collects and never applies itself is applied
ONE LAYER - COLLECTED BY ANOTHER PLUGIN IS APPLIED
  Scan File  ${MESSAGE}  Merge-Layers=[${L_ONLY}]
  Expect Symbol With Option  MERGE_CUSTOM_KEYS  mode=only
  Expect Required Score  123

# The settings id of a single layer becomes the settings id of the task
ONE LAYER - SETTINGS ID OF THE LAYER IS SET
  Scan File  ${MESSAGE}  Merge-Extra-Layer=3:merge_group_ctl
  Expect Symbol With Option  MERGE_CUSTOM_KEYS  mode=extra
  Expect Symbol With Exact Options  MERGE_EFFECTIVE_ID  merge_group_ctl
  Expect Symbol  MERGE_GROUP_SYM
  Do Not Expect Symbol  MERGE_HARD_DEP

# The symbols and the headers that a layer asks for are added once
ONE LAYER - SIDE EFFECTS HAPPEN ONCE
  Scan File  ${MESSAGE}  IP=8.8.8.11
  Expect Symbol With Option  MERGE_CUSTOM_KEYS  tenant=inject_one
  Expect Symbol With Score  MERGE_INJECTED  5
  Expect Added Header  X-Merge-Injected  yes  1

# With two layers they are not added for the layer and again for the merge
MULTI LAYER - SIDE EFFECTS HAPPEN ONCE
  Redis SET  merge_user_settings  {"mode":"outbound","shared":"from_redis"}
  Scan File  ${MESSAGE}  IP=8.8.8.12
  Expect Symbol With Option  MERGE_CUSTOM_KEYS  tenant=inject_two
  Expect Symbol With Option  MERGE_CUSTOM_KEYS  mode=outbound
  Expect Symbol With Score  MERGE_INJECTED  5
  Expect Added Header  X-Merge-Injected  yes  1

# `remove_headers` is an object of header names and positions: this is what
# the milter reads and what the reply has
ONE LAYER - HEADERS ARE REMOVED
  Scan File  ${MESSAGE}  IP=8.8.8.18
  Expect Removed Header  X-Merge-Rule  0
  Expect Removed Header  X-Merge-Both  1

# A merge keeps that form: the names of both layers are there, and so are the
# positions that the layers give for one name
MULTI LAYER - HEADERS ARE REMOVED
  Redis SET  merge_user_settings  {"mode":"outbound","remove_headers":{"X-Merge-User":2,"X-Merge-Both":[1,3]}}
  Scan File  ${MESSAGE}  IP=8.8.8.19
  Expect Symbol With Option  MERGE_CUSTOM_KEYS  mode=outbound
  Expect Removed Header  X-Merge-Rule  0
  Expect Removed Header  X-Merge-User  2
  Should Be Equal  ${SCAN_RESULT}[milter][remove_headers][X-Merge-Both]  ${{[1, 3]}}

# Only one of the layers removes headers
MULTI LAYER - HEADERS OF ONE LAYER ARE REMOVED
  Redis SET  merge_user_settings  {"mode":"outbound","shared":"from_redis"}
  Scan File  ${MESSAGE}  IP=8.8.8.19
  Expect Symbol With Option  MERGE_CUSTOM_KEYS  mode=outbound
  Expect Removed Header  X-Merge-Rule  0
  Expect Removed Header  X-Merge-Both  1

# The symbols to insert can be a list of names: each one gets the score 1
ONE LAYER - LISTED SYMBOLS ARE INSERTED
  Scan File  ${MESSAGE}  IP=8.8.8.20
  Expect Symbol With Score  MERGE_LISTED  1
  Expect Symbol With Score  MERGE_LISTED2  1

# A merge does not lose the list when another layer has no symbols
MULTI LAYER - LISTED SYMBOLS ARE INSERTED
  Redis SET  merge_user_settings  {"mode":"outbound","shared":"from_redis"}
  Scan File  ${MESSAGE}  IP=8.8.8.21
  Expect Symbol With Option  MERGE_CUSTOM_KEYS  mode=outbound
  Expect Symbol With Score  MERGE_LISTED  1
  Expect Symbol With Score  MERGE_LISTED2  1

# Nor when the other layer gives its symbols as an object: the higher layer
# wins for a symbol that both of them name
MULTI LAYER - LISTED SYMBOLS MEET AN OBJECT
  Redis SET  merge_user_settings  {"mode":"outbound","symbols":{"MERGE_LISTED2":2.5,"MERGE_INJECTED":3.5}}
  Scan File  ${MESSAGE}  IP=8.8.8.21
  Expect Symbol With Option  MERGE_CUSTOM_KEYS  mode=outbound
  Expect Symbol With Score  MERGE_LISTED  1
  Expect Symbol With Score  MERGE_LISTED2  2.5
  Expect Symbol With Score  MERGE_INJECTED  3.5

# Plugins read their own part of the settings from the `settings` task cache
# key. After a merge it holds the merged settings, not the layer that happened
# to be collected last
MULTI LAYER - SETTINGS CACHE KEY HOLDS THE MERGED SETTINGS
  Redis SET  merge_user_settings  {"mode":"outbound","shared":"from_redis"}
  Scan File  ${MESSAGE}  IP=8.8.8.8
  Expect Symbol With Exact Options  MERGE_CACHED_KEYS
  ...  tenant=acme  mode=outbound  shared=from_redis

ONE LAYER - SETTINGS CACHE KEY HOLDS THE LAYER
  Scan File  ${MESSAGE}  IP=8.8.8.9
  Expect Symbol With Exact Options  MERGE_CACHED_KEYS  tenant=solo

# Rank orders the layers of a level: the higher rank overrides a field
# whatever the order of collection is
RANK - HIGHER RANK OVERRIDES WHEN COLLECTED LAST
  Scan File  ${MESSAGE}  Merge-Layers=[${L_TENANT},${L_ACCOUNT}]
  Expect Symbol With Option  MERGE_CUSTOM_KEYS  shared=account
  Expect Symbol With Option  MERGE_CUSTOM_KEYS  mode=tenant
  Expect Required Score  20

RANK - HIGHER RANK OVERRIDES WHEN COLLECTED FIRST
  Scan File  ${MESSAGE}  Merge-Layers=[${L_ACCOUNT},${L_TENANT}]
  Expect Symbol With Option  MERGE_CUSTOM_KEYS  shared=account
  Expect Symbol With Option  MERGE_CUSTOM_KEYS  mode=tenant
  Expect Required Score  20

# A level still outranks any rank: the static rule is RULE, the layer with
# the high rank is below PER_USER
RANK - A LEVEL OUTRANKS ANY RANK
  Redis SET  merge_user_settings  {"mode":"outbound","shared":"from_redis"}
  Scan File  ${MESSAGE}  IP=8.8.8.8
  ...  Merge-Layers=[{"level":"rule","rank":1000,"name":"ranked","apply":{"shared":"ranked","mode":"ranked"}}]
  Expect Symbol With Option  MERGE_CUSTOM_KEYS  shared=from_redis
  Expect Symbol With Option  MERGE_CUSTOM_KEYS  mode=outbound
  Expect Symbol With Option  MERGE_CUSTOM_KEYS  tenant=acme

# An enable of a higher rank beats a disable of a lower one
RANK - ENABLE OF A HIGHER RANK WINS
  Scan File  ${MESSAGE}  Merge-Layers=[${L_ENABLE_HIGH},${L_DISABLE_LOW}]
  Expect Symbol  MERGE_TEST_BASIC
  Expect Symbol  MERGE_GROUP_SYM
  Do Not Expect Symbol  MERGE_GROUP_SYM2
  Scan File  ${MESSAGE}  Merge-Layers=[${L_DISABLE_LOW},${L_ENABLE_HIGH}]
  Expect Symbol  MERGE_TEST_BASIC
  Expect Symbol  MERGE_GROUP_SYM
  Do Not Expect Symbol  MERGE_GROUP_SYM2

# A disable of a higher rank beats an enable of a lower one
RANK - DISABLE OF A HIGHER RANK WINS
  Scan File  ${MESSAGE}  Merge-Layers=[${L_ENABLE_LOW},${L_DISABLE_HIGH}]
  Do Not Expect Symbol  MERGE_TEST_BASIC
  Expect Symbol  MERGE_GROUP_SYM
  Scan File  ${MESSAGE}  Merge-Layers=[${L_DISABLE_HIGH},${L_ENABLE_LOW}]
  Do Not Expect Symbol  MERGE_TEST_BASIC
  Expect Symbol  MERGE_GROUP_SYM

# Inside one rank the disable wins, as it does inside one level
RANK - DISABLE WINS INSIDE A RANK
  Scan File  ${MESSAGE}  Merge-Layers=[${L_DISABLE_LOW},${L_ENABLE_LOW}]
  Do Not Expect Symbol  MERGE_TEST_BASIC
  Expect Symbol  MERGE_GROUP_SYM
  Scan File  ${MESSAGE}  Merge-Layers=[${L_ENABLE_LOW},${L_DISABLE_LOW}]
  Do Not Expect Symbol  MERGE_TEST_BASIC
  Expect Symbol  MERGE_GROUP_SYM

# The settings id is the one of the highest (level, rank) layer that has one
SETTINGS ID - FROM THE HIGHEST RANK OF A LEVEL
  Scan File  ${MESSAGE}  Merge-Layers=[${L_ID_HIGH},${L_ID_LOW}]
  Expect Symbol With Exact Options  MERGE_EFFECTIVE_ID  merge_profile
  Scan File  ${MESSAGE}  Merge-Layers=[${L_ID_LOW},${L_ID_HIGH}]
  Expect Symbol With Exact Options  MERGE_EFFECTIVE_ID  merge_profile

SETTINGS ID - A LEVEL OUTRANKS ANY RANK
  Scan File  ${MESSAGE}  Merge-Layers=[${L_ID_USER},${L_ID_RULE}]
  Expect Symbol With Exact Options  MERGE_EFFECTIVE_ID  merge_profile
  Scan File  ${MESSAGE}  Merge-Layers=[${L_ID_RULE},${L_ID_USER}]
  Expect Symbol With Exact Options  MERGE_EFFECTIVE_ID  merge_profile

# The probes only record that they have been executed
NO SETTINGS - PROBES ARE EXECUTED
  Scan File  ${MESSAGE}
  Expect Symbol With Exact Options  MERGE_PROBES
  ...  pre=run  same=run  dep=run  filter=run  var=unset

# What a collected layer disables is not executed, although nothing is applied
# before SETTINGS_APPLY any more: neither a later prefilter, nor a prefilter of
# the priority of the settings symbols, nor a filter
ONE LAYER - DISABLED SYMBOLS ARE NOT EXECUTED
  Scan File  ${MESSAGE}  IP=8.8.8.13
  Expect Symbol With Exact Options  MERGE_PROBES
  ...  pre=off  same=off  dep=off  filter=off  var=unset

# The same while SETTINGS_APPLY waits for the redis layer. MERGE_PROBE_SAME is
# left out: a prefilter of the settings priority that does not depend on
# SETTINGS_APPLY is not ordered against it
MULTI LAYER - DISABLED SYMBOLS ARE NOT EXECUTED
  Redis SET  merge_user_settings  {"mode":"outbound","shared":"from_redis"}
  Scan File  ${MESSAGE}  IP=8.8.8.14
  Expect Symbol With Option  MERGE_CUSTOM_KEYS  mode=outbound
  Expect Symbol With Option  MERGE_PROBES  pre=off
  Expect Symbol With Option  MERGE_PROBES  dep=off
  Expect Symbol With Option  MERGE_PROBES  filter=off

# Settings variables are set by the single applier, and a reserved one is
# refused with one warning, not with one per application
MULTI LAYER - RESERVED VARIABLE IS REFUSED ONCE
  Redis SET  merge_user_settings  {"mode":"outbound","shared":"from_redis"}
  Scan File  ${MESSAGE}  IP=8.8.8.15
  Expect Symbol With Option  MERGE_CUSTOM_KEYS  mode=outbound
  Expect Symbol With Option  MERGE_PROBES  var=from_rule
  ${log} =  Get File  ${RSPAMD_TMPDIR}/rspamd.log  encoding_errors=ignore
  ${count} =  Get Count  ${log}  refuse to set reserved variable identity_merge_once
  Should Be Equal As Integers  ${count}  1

# REDIS_SETTINGS does not run on a passthrough result: what SETTINGS_CHECK has
# collected is still applied
PASSTHROUGH - COLLECTED SETTINGS ARE STILL APPLIED
  Scan File  ${MESSAGE}  IP=8.8.8.16  Merge-Passthrough=yes
  Expect Required Score  77

# A collector that is disabled does not take SETTINGS_APPLY with it: the
# layers of the other collectors are still applied
COLLECTOR DISABLED - REDIS SETTINGS
  Redis SET  merge_user_settings  {"mode":"outbound","shared":"from_redis"}
  # The redis layer is there for this scan unless its collector is disabled
  Scan File  ${MESSAGE}  IP=8.8.8.16
  Expect Required Score  77
  Expect Symbol With Option  MERGE_CUSTOM_KEYS  mode=outbound
  Scan File  ${MESSAGE}  IP=8.8.8.16  Merge-Disable=REDIS_SETTINGSmerge_user
  Expect Required Score  77
  Do Not Expect Symbol With Option  MERGE_CUSTOM_KEYS  mode=outbound

COLLECTOR DISABLED - SETTINGS CHECK
  Redis SET  merge_user_settings  {"mode":"outbound","shared":"from_redis"}
  Scan File  ${MESSAGE}  IP=8.8.8.8  Merge-Disable=SETTINGS_CHECK
  Expect Symbol With Option  MERGE_CUSTOM_KEYS  mode=outbound
  Do Not Expect Symbol With Option  MERGE_CUSTOM_KEYS  tenant=acme

# The `settings_layers` task cache key is how a plugin had to collect a layer
# before lua_settings.collect_layer: it is still honoured, here together with
# the Settings-ID layer
LEGACY KEY - A LAYER IN THE TASK CACHE IS STILL MERGED
  Scan File  ${MESSAGE}  Settings-Id=merge_profile  Merge-Legacy-Layer=3:merge_group_ctl
  Expect Symbol With Exact Options  MERGE_EFFECTIVE_ID  merge_group_ctl
  Expect Symbol With Option  MERGE_CUSTOM_KEYS  mode=extra

# A layer of the same level as the Settings-ID one keeps its place in the
# order of collection: it was collected first, so the Settings-ID wins
LEGACY KEY - COLLECTION ORDER IS KEPT
  Scan File  ${MESSAGE}  Settings-Id=merge_profile  Merge-Legacy-Layer=1:merge_group_ctl
  Expect Symbol With Exact Options  MERGE_EFFECTIVE_ID  merge_profile

# It is applied when it is the only layer, which it never was
LEGACY KEY - A SINGLE LAYER IS APPLIED
  Scan File  ${MESSAGE}  Merge-Legacy-Layer=3:merge_group_ctl
  Expect Symbol With Exact Options  MERGE_EFFECTIVE_ID  merge_group_ctl
  Expect Symbol With Option  MERGE_CUSTOM_KEYS  mode=extra

# The worker says once that the key is deprecated, not once per task
LEGACY KEY - DEPRECATION IS LOGGED ONCE
  Scan File  ${MESSAGE}  Merge-Legacy-Layer=3:merge_group_ctl
  Scan File  ${MESSAGE}  Merge-Legacy-Layer=3:merge_profile
  Expect Symbol With Exact Options  MERGE_EFFECTIVE_ID  merge_profile
  ${log} =  Get File  ${RSPAMD_TMPDIR}/rspamd.log  encoding_errors=ignore
  ${count} =  Get Count  ${log}  a plugin collects settings layers in the 'settings_layers' task cache key
  Should Be Equal As Integers  ${count}  1

# The apply of a Settings-ID profile is a layer below the rules: a rule that
# matches is merged over it and does not make it vanish
SETTINGS ID - APPLY IS MERGED UNDER A MATCHING RULE
  Scan File  ${MESSAGE}  Settings-Id=merge_profile_keys  IP=8.8.8.17
  Expect Symbol With Option  MERGE_CUSTOM_KEYS  mode=high_rule
  Expect Symbol With Option  MERGE_CUSTOM_KEYS  shared=from_rule
  Expect Symbol With Option  MERGE_CUSTOM_KEYS  tenant=profile
  Do Not Expect Symbol With Option  MERGE_CUSTOM_KEYS  shared=from_profile
  Expect Required Score  321
  Expect Symbol With Exact Options  MERGE_EFFECTIVE_ID  high_rule

# Without a matching rule the profile is the only layer
SETTINGS ID - APPLY ALONE
  Scan File  ${MESSAGE}  Settings-Id=merge_profile_keys
  Expect Symbol With Option  MERGE_CUSTOM_KEYS  tenant=profile
  Expect Symbol With Option  MERGE_CUSTOM_KEYS  shared=from_profile
  Expect Required Score  321
  Expect Symbol With Exact Options  MERGE_EFFECTIVE_ID  merge_profile_keys

# A whitelisting Settings-ID has no apply: alone it stops the scan
SETTINGS ID - WHITELIST ALONE
  Scan File  ${MESSAGE}  Settings-Id=merge_whitelist
  Do Not Expect Symbol  MERGE_TEST_BASIC
  Do Not Expect Symbol  MERGE_CUSTOM_KEYS

# It gives way to a matching rule of a higher priority, as it always has: the
# message is scanned with the settings of the rule
SETTINGS ID - WHITELIST GIVES WAY TO A MATCHING RULE
  Scan File  ${MESSAGE}  Settings-Id=merge_whitelist  IP=8.8.8.17
  Expect Symbol  MERGE_TEST_BASIC
  Expect Symbol With Option  MERGE_CUSTOM_KEYS  mode=high_rule
  Expect Symbol With Exact Options  MERGE_EFFECTIVE_ID  high_rule

# A rule of the default priority is not checked next to it, so it stands
SETTINGS ID - WHITELIST STANDS NEXT TO A LOW PRIORITY RULE
  Scan File  ${MESSAGE}  Settings-Id=merge_whitelist  IP=8.8.8.9
  Do Not Expect Symbol  MERGE_TEST_BASIC
  Do Not Expect Symbol  MERGE_CUSTOM_KEYS

# What is checked next to a Settings-ID has not changed: the rules of the
# default priority are not, the redis settings are
SETTINGS ID - LOW PRIORITY RULE IS STILL NOT CHECKED
  Redis SET  merge_user_settings  {"mode":"outbound","shared":"from_redis"}
  Scan File  ${MESSAGE}  Settings-Id=merge_profile_keys  IP=8.8.8.8
  Expect Symbol With Option  MERGE_CUSTOM_KEYS  tenant=profile
  Do Not Expect Symbol With Option  MERGE_CUSTOM_KEYS  tenant=acme
  Expect Symbol With Option  MERGE_CUSTOM_KEYS  shared=from_redis
  Expect Required Score  321

# A layer collected in a connection filter, before the message is parsed, is
# still there for SETTINGS_APPLY, unlike what the filter left in the task cache
CONNECTION FILTER - A LAYER SURVIVES THE MESSAGE PARSING
  Scan File  ${MESSAGE}  Merge-Conn-Layer=early
  Expect Symbol With Option  MERGE_CUSTOM_KEYS  mode=early
  Expect Symbol With Option  MERGE_CUSTOM_KEYS  shared=from_connfilter
  Expect Symbol With Option  MERGE_PROBES  conn_cache=lost

# It is the lowest layer: a rule and the redis settings are merged over it
CONNECTION FILTER - THE LAYER IS MERGED WITH THE LATER ONES
  Redis SET  merge_user_settings  {"shared":"from_redis"}
  Scan File  ${MESSAGE}  Merge-Conn-Layer=early  IP=8.8.8.8
  Expect Symbol With Option  MERGE_CUSTOM_KEYS  mode=early
  Expect Symbol With Option  MERGE_CUSTOM_KEYS  tenant=acme
  Expect Symbol With Option  MERGE_CUSTOM_KEYS  shared=from_redis
