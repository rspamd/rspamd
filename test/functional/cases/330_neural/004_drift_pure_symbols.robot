*** Settings ***
Suite Setup      Rspamd Redis Setup
Suite Teardown   Rspamd Redis Teardown
Library         Process
Library         Collections
Library         ${RSPAMD_TESTDIR}/lib/rspamd.py
Resource        ${RSPAMD_TESTDIR}/lib/rspamd.robot
Variables       ${RSPAMD_TESTDIR}/lib/vars.py

*** Variables ***
${CONFIG}          ${RSPAMD_TESTDIR}/configs/neural_drift_pure.conf
${MESSAGE}         ${RSPAMD_TESTDIR}/messages/spam_message.eml
${REDIS_SCOPE}     Suite
${RSPAMD_SCOPE}    Suite
${RSPAMD_URL_TLD}  ${RSPAMD_TESTDIR}/../lua/unit/test_tld.dat

*** Test Cases ***
Train pure-symbols ANN
  # Mirrors 001_autotrain's pure-symbols training: 10 spam + 10 ham scans
  # each producing a distinct vector (one extra SPAM_SYMBOL${INDEX} per
  # scan) so the ANN sees enough variance to converge.
  Sleep  2s  Wait for redis and initial check_anns
  FOR    ${INDEX}    IN RANGE    4    14
    Scan File  ${MESSAGE}  Settings={symbols_enabled = ["SPAM_SYMBOL1", "SPAM_SYMBOL2", "SPAM_SYMBOL3", "SPAM_SYMBOL${INDEX}"]}
    Expect Symbol  SPAM_SYMBOL${INDEX}
    Scan File  ${MESSAGE}  Settings={symbols_enabled = ["HAM_SYMBOL1", "HAM_SYMBOL2", "HAM_SYMBOL3", "HAM_SYMBOL${INDEX}"]}
    Expect Symbol  HAM_SYMBOL${INDEX}
  END

Inference fires before drift
  Sleep  5s  Wait for training to complete and ANN to be reloaded
  Scan File  ${MESSAGE}  Settings={symbols_enabled = ["SPAM_SYMBOL1","SPAM_SYMBOL2","SPAM_SYMBOL3","SPAM_SYMBOL8"];groups_enabled=["neural"];symbols_disabled = ["NEURAL_LEARN"]}
  Expect Symbol  NEURAL_SPAM_SHORT
  Scan File  ${MESSAGE}  Settings={symbols_enabled = ["HAM_SYMBOL1","HAM_SYMBOL2","HAM_SYMBOL3","HAM_SYMBOL8"];groups_enabled=["neural"];symbols_disabled = ["NEURAL_LEARN"]}
  Expect Symbol  NEURAL_HAM_SHORT

40 percent drift keeps the prior profile compatible
  # FORCE_DRIFT_NEURAL_40 swaps ~20% of set.symbols for fresh ones, making
  # the symmetric difference against the trained profile ~40% of
  # |set.symbols|. is_profile_compatible's new 50% cap accepts it
  # (pre-fix: 30% cap would have rejected and inference would go dark).
  Scan File  ${MESSAGE}  Settings={symbols_enabled = ["FORCE_DRIFT_NEURAL_40"];symbols_disabled = ["NEURAL_LEARN","NEURAL_CHECK"]}
  Expect Symbol  FORCE_DRIFT_NEURAL_40
  Sleep  3s  Wait for check_anns periodic to reload after drift
  Scan File  ${MESSAGE}  Settings={symbols_enabled = ["SPAM_SYMBOL1","SPAM_SYMBOL2","SPAM_SYMBOL3","SPAM_SYMBOL8"];groups_enabled=["neural"];symbols_disabled = ["NEURAL_LEARN"]}
  Expect Symbol  NEURAL_SPAM_SHORT
  Scan File  ${MESSAGE}  Settings={symbols_enabled = ["HAM_SYMBOL1","HAM_SYMBOL2","HAM_SYMBOL3","HAM_SYMBOL8"];groups_enabled=["neural"];symbols_disabled = ["NEURAL_LEARN"]}
  Expect Symbol  NEURAL_HAM_SHORT

Training after 40 percent drift targets a fresh exact-match profile
  # Vectors are built from the drifted symbol list, so they must go to a new
  # profile for the drifted digest, not into the prior profile's sets (which
  # maybe_train_existing_ann, exact match only, would never train).
  ${before} =  Get Profile Members
  ${old_digests} =  Evaluate  {p['digest'] for p in $before}
  ${old_total} =  Count Spam Vectors  ${before}
  Scan File  ${MESSAGE}  Settings={symbols_enabled = ["SPAM_SYMBOL1","SPAM_SYMBOL2","SPAM_SYMBOL3","SPAM_SYMBOL9"]}
  Expect Symbol  SPAM_SYMBOL9
  Sleep  1s  Wait for the training vector to be stored
  ${fresh} =  Create List
  ${after} =  Get Profile Members
  FOR  ${p}  IN  @{after}
    IF  $p['digest'] not in $old_digests
      Append To List  ${fresh}  ${p}
    END
  END
  ${fresh_total} =  Count Spam Vectors  ${fresh}
  Should Be True  ${fresh_total} >= 1  msg=training vector not stored in a fresh profile
  # The prior sets may shrink (the controller consumes them), never grow
  ${new_old_total} =  Count Spam Vectors  ${before}
  Should Be True  ${new_old_total} <= ${old_total}  msg=training vector stored in a drifted profile
  # Inference keeps using the prior profile until the fresh one is trained
  Sleep  3s  Let check_anns see the fresh profile
  Scan File  ${MESSAGE}  Settings={symbols_enabled = ["SPAM_SYMBOL1","SPAM_SYMBOL2","SPAM_SYMBOL3","SPAM_SYMBOL8"];groups_enabled=["neural"];symbols_disabled = ["NEURAL_LEARN"]}
  Expect Symbol  NEURAL_SPAM_SHORT

60 percent drift rejects the prior profile
  # FORCE_DRIFT_NEURAL_60 swaps ~30% of set.symbols for fresh ones,
  # taking symmetric difference to ~60% of |set.symbols|. Above the 50%
  # cap: is_profile_compatible rejects, set.ann stays unset, no NEURAL_*
  # symbols fire until a fresh ANN trains under the new digest.
  Scan File  ${MESSAGE}  Settings={symbols_enabled = ["FORCE_DRIFT_NEURAL_60"];symbols_disabled = ["NEURAL_LEARN","NEURAL_CHECK"]}
  Expect Symbol  FORCE_DRIFT_NEURAL_60
  Sleep  3s  Wait for check_anns periodic to reload after drift
  Scan File  ${MESSAGE}  Settings={symbols_enabled = ["SPAM_SYMBOL1","SPAM_SYMBOL2","SPAM_SYMBOL3","SPAM_SYMBOL8"];groups_enabled=["neural"];symbols_disabled = ["NEURAL_LEARN"]}
  Do Not Expect Symbol  NEURAL_SPAM_SHORT
  Scan File  ${MESSAGE}  Settings={symbols_enabled = ["HAM_SYMBOL1","HAM_SYMBOL2","HAM_SYMBOL3","HAM_SYMBOL8"];groups_enabled=["neural"];symbols_disabled = ["NEURAL_LEARN"]}
  Do Not Expect Symbol  NEURAL_HAM_SHORT

*** Keywords ***
Get Profile Members
  # The profile zset is the only key with the rn3_ prefix
  ${res} =  Run Process  redis-cli  -h  ${RSPAMD_REDIS_ADDR}  -p  ${RSPAMD_REDIS_PORT}
  ...  --raw  EVAL  return redis.call('ZRANGE', redis.call('KEYS', 'rn3_*')[1], 0, -1)  0
  ${members} =  Evaluate  [json.loads(l) for l in $res.stdout.splitlines() if l.strip()]  json
  [Return]  ${members}

Count Spam Vectors
  [Arguments]  ${profiles}
  ${total} =  Set Variable  ${0}
  FOR  ${p}  IN  @{profiles}
    ${res} =  Run Process  redis-cli  -h  ${RSPAMD_REDIS_ADDR}  -p  ${RSPAMD_REDIS_PORT}
    ...  SCARD  ${p}[redis_key]_spam_set
    ${total} =  Evaluate  $total + int($res.stdout)
  END
  [Return]  ${total}
