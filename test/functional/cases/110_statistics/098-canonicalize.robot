*** Settings ***
Documentation   `rspamadm statistics_dump canonicalize`: per-user statistics
...             that were learned for a tagged form of a user move to the
...             canonical user. The data of the old form is made here: what
...             the server has learned is renamed in Redis, and a few users
...             are planted next to it.
Suite Setup     Rspamd Redis Setup
Suite Teardown  Rspamd Redis Teardown
Resource        lib.robot

*** Variables ***
${OLD}                    RStest+old@example.com
${NEW}                    RStest@example.com
${RSPAMD_REDIS_SERVER}    ${RSPAMD_REDIS_ADDR}:${RSPAMD_REDIS_PORT}
${RSPAMD_STATS_PER_USER}  true
# Moves the statistics of a user to another name, as an older version has
# stored them: the tokens, the learn counts and the lists of the statfiles
${AGE_SCRIPT}             SEPARATOR=\n
...    local old, new = ARGV[1], ARGV[2]
...    local moved = 0
...    for _, k in ipairs(redis.call('KEYS', old .. '_*')) do
...      redis.call('RENAME', k, new .. string.sub(k, #old + 1))
...      moved = moved + 1
...    end
...    redis.call('RENAME', old, new)
...    for _, s in ipairs({'BAYES_SPAM_keys', 'BAYES_HAM_keys'}) do
...      if redis.call('SREM', s, old) == 1 then redis.call('SADD', s, new) end
...    end
...    return moved
# All the keys with their type and content, as one sorted text
${SNAPSHOT_SCRIPT}        SEPARATOR=\n
...    local out = {}
...    local keys = redis.call('KEYS', 'RS*')
...    for _, k in ipairs(redis.call('KEYS', 'BAYES_*')) do keys[#keys + 1] = k end
...    table.sort(keys)
...    for _, k in ipairs(keys) do
...      local t = redis.call('TYPE', k).ok
...      local v
...      if t == 'hash' then
...        v = redis.call('HGETALL', k)
...        local pairs_ = {}
...        for i = 1, #v, 2 do pairs_[#pairs_ + 1] = v[i] .. '=' .. v[i + 1] end
...        table.sort(pairs_)
...        v = pairs_
...      elseif t == 'set' then
...        v = redis.call('SMEMBERS', k)
...        table.sort(v)
...      elseif t == 'zset' then
...        v = redis.call('ZRANGE', k, 0, -1, 'WITHSCORES')
...      else
...        v = { tostring(redis.call('GET', k)) }
...      end
...      out[#out + 1] = k .. ' ' .. t .. ' ' .. table.concat(v, ',')
...    end
...    return table.concat(out, ';')

*** Test Cases ***
STATISTICS OF AN OLD FORM ARE NOT SEEN
  [Documentation]  What was learned for `test+old@` before the principal
  ...  recipient became canonical is under a key that no scan asks for
  Learn  test@example.com  spam  ${MESSAGE_SPAM}
  Learn  test@example.com  ham  ${MESSAGE_HAM}
  Scan File  ${MESSAGE_SPAM}  Deliver-To=test@example.com
  Expect Symbol  BAYES_SPAM
  ${moved} =  Redis Reply  EVAL  ${AGE_SCRIPT}  0  ${NEW}  ${OLD}
  Should Be True  ${moved} > 10
  Plant Users
  Scan File  ${MESSAGE_SPAM}  Deliver-To=test+old@example.com
  Do Not Expect Symbol  BAYES_SPAM
  Scan File  ${MESSAGE_SPAM}  Deliver-To=test@example.com
  Do Not Expect Symbol  BAYES_SPAM

A DRY RUN CHANGES NOTHING
  ${before} =  Redis Snapshot
  ${result} =  Statistics Dump  canonicalize  --lua-users
  Should Contain  ${result.stdout}  mode=dry-run complete=yes
  Should Contain  ${result.stdout}  BAYES_SPAM: ${OLD} -> ${NEW}
  Should Contain  ${result.stdout}  BAYES_HAM: ${OLD} -> ${NEW}
  # Two old users have one canonical form. The one that Redis lists second
  # is a merge, and Redis lists the members of a set in no order of ours
  Should Contain  ${result.stdout}  BAYES_SPAM: RSTest+two@Example.com -> ${NEW}
  Should Contain X Times  ${result.stdout}  -> ${NEW} (merge)  1
  Should Contain  ${result.stdout}  BAYES_SPAM: RSdots.user@gmail.com -> RSdotsuser@gmail.com
  Should Not Contain  ${result.stdout}  RSother@example.com
  Should Contain  ${result.stdout}  BAYES_SPAM: users seen=4, to move=3, merged into a user that exists=1
  Should Contain  ${result.stdout}  BAYES_HAM: users seen=1, to move=1, merged into a user that exists=0
  ${after} =  Redis Snapshot
  Should Be Equal  ${before}  ${after}

A CLASSIFIER WITH A LUA FUNCTION NEEDS A WORD
  [Documentation]  Its keys are what the function returns: the tool does not
  ...  guess that they are recipients
  ${result} =  Run Process  ${RSPAMADM}
  ...  --var\=TMPDIR\=${RSPAMD_TMPDIR}  --var\=DBDIR\=${RSPAMD_TMPDIR}
  ...  --var\=LOCAL_CONFDIR\=/non-existent
  ...  --var\=CONFDIR\=${RSPAMD_TESTDIR}/../../conf/
  ...  statistics_dump  -c  ${CONFIG}  canonicalize  --write
  ...  env:RSPAMD_LOCAL_CONFDIR=/non-existent
  ...  env:RSPAMD_TMPDIR=${RSPAMD_TMPDIR}
  ...  env:RSPAMD_CONFDIR=${RSPAMD_TESTDIR}/../../conf/
  Should Be Equal As Integers  ${result.rc}  1
  Should Contain  ${result.stderr}${result.stdout}  takes its user from a Lua function
  ${there} =  Redis Reply  EXISTS  ${OLD}
  Should Be Equal As Strings  ${there}  1

A BATCH LIMIT STOPS THE RUN EARLY
  [Documentation]  Tokens go first, in steps of the batch size; the users
  ...  move only when every token has moved
  ${result} =  Statistics Dump  canonicalize  --lua-users  --write  --quiet
  ...  --batch-size  5  --max-batches  2
  Should Contain  ${result.stdout}  mode=write complete=no scan_steps=2
  Should Contain  ${result.stdout}  stopped after 2 SCAN steps
  ${there} =  Redis Reply  EXISTS  ${OLD}
  Should Be Equal As Strings  ${there}  1
  Statistics Keys Should Be  BAYES_HAM  ${OLD}

A WRITE RUN MOVES AND MERGES
  ${result} =  Statistics Dump  canonicalize  --lua-users  --write
  Should Contain  ${result.stdout}  mode=write complete=yes
  Should Contain  ${result.stdout}  BAYES_SPAM: RSTest+two@Example.com -> ${NEW}
  Should Contain  ${result.stdout}  BAYES_SPAM: users seen=4, moved=3, merged into a user that exists=1
  Statistics Keys Should Be  BAYES_SPAM  ${NEW}  RSother@example.com  RSdotsuser@gmail.com
  Statistics Keys Should Be  BAYES_HAM  ${NEW}
  # The learn counts of the two old users are added up: 1 + 2
  ${learns} =  Redis Reply  HGET  ${NEW}  learns_spam
  Should Be Equal As Strings  ${learns}  3
  ${learns} =  Redis Reply  HGET  ${NEW}  learns_ham
  Should Be Equal As Strings  ${learns}  1
  # And so are the counters of a token that both had: 5 + 2 and 0 + 4
  ${counter} =  Redis Reply  HGET  ${NEW}_1  S
  Should Be Equal As Strings  ${counter}  7
  ${counter} =  Redis Reply  HGET  ${NEW}_1  H
  Should Be Equal As Strings  ${counter}  4
  ${text} =  Redis Reply  HGET  ${NEW}_1  tokens
  Should Be Equal As Strings  ${text}  planted:token
  # A user that was canonical already is as it was
  ${counter} =  Redis Reply  HGETALL  RSother@example.com_1
  Should Be Equal As Strings  ${counter}  S\n1
  ${learns} =  Redis Reply  HGET  RSdotsuser@gmail.com  learns_spam
  Should Be Equal As Strings  ${learns}  1
  ${stored} =  Redis Reply  ZSCORE  RSdotsuser@gmail.com_z  RSdotsuser@gmail.com_2
  Should Be Equal As Strings  ${stored}  3
  # Nothing of the old forms is left
  FOR  ${pattern}  IN  RStest+old*  RSTest+two*  RSdots.user*
    ${left} =  Redis Reply  --scan  --pattern  ${pattern}
    Should Be Empty  ${left}
  END
  # A key that only looks like a token of a user that nobody lists is not touched
  ${foreign} =  Redis Reply  HGET  RSghost+x@example.com_1  S
  Should Be Equal As Strings  ${foreign}  9

THE MOVED STATISTICS ARE USED
  Scan File  ${MESSAGE_SPAM}  Deliver-To=test@example.com
  Expect Symbol  BAYES_SPAM
  Scan File  ${MESSAGE_SPAM}  Rcpt=Test+any@Example.com
  Expect Symbol  BAYES_SPAM
  Scan File  ${MESSAGE_HAM}  Deliver-To=test@example.com
  Expect Symbol  BAYES_HAM

A SECOND RUN FINDS NOTHING TO DO
  ${before} =  Redis Snapshot
  ${result} =  Statistics Dump  canonicalize  --lua-users  --write
  Should Contain  ${result.stdout}  mode=write complete=yes
  Should Contain  ${result.stdout}  token keys moved: 0
  Should Contain  ${result.stdout}  BAYES_SPAM: users seen=3, moved=0, merged into a user that exists=0
  Should Contain  ${result.stdout}  BAYES_HAM: users seen=1, moved=0, merged into a user that exists=0
  Should Not Contain  ${result.stdout}  ->
  ${after} =  Redis Snapshot
  Should Be Equal  ${before}  ${after}

BOUNDED WRITE RUNS RESUME THROUGH THE TOKEN AND USER SCANS
  ${before} =  Redis Snapshot
  Redis Reply  EVAL  ${AGE_SCRIPT}  0  ${NEW}  ${OLD}
  ${args} =  Create List
  FOR  ${i}  IN RANGE  200
    ${result} =  Statistics Dump  canonicalize  --lua-users  --write
    ...  --batch-size  256  --max-batches  1  @{args}
    IF  'complete=yes' in $result.stdout  BREAK
    ${token} =  Fetch From Right  ${result.stdout}  --resume${SPACE}
    ${token} =  Strip String  ${token}
    Should Match Regexp  ${token}  ^[0-9a-f]+:[0-9]+:[0-9]+$
    ${args} =  Create List  --resume  ${token}
  END
  Should Contain  ${result.stdout}  complete=yes
  Should Be True  ${i} >= 2
  ${after} =  Redis Snapshot
  Should Be Equal  ${before}  ${after}

*** Keywords ***
Plant Users
  [Documentation]  A second old form of the same user with a token that the
  ...  first one has as well, a user that is canonical already, a user whose
  ...  dots mean nothing (with stored tokens), and a key that looks like a
  ...  token of a user that no statfile lists
  Redis Reply  HSET  ${OLD}_1  S  5
  Redis Reply  HSET  RSTest+two@Example.com  version  2  learns_spam  2
  Redis Reply  HSET  RSTest+two@Example.com_1  S  2  H  4  tokens  planted:token
  Redis Reply  SADD  BAYES_SPAM_keys  RSTest+two@Example.com
  Redis Reply  HSET  RSother@example.com  version  2  learns_spam  1
  Redis Reply  HSET  RSother@example.com_1  S  1
  Redis Reply  SADD  BAYES_SPAM_keys  RSother@example.com
  Redis Reply  HSET  RSdots.user@gmail.com  version  2  learns_spam  1
  Redis Reply  HSET  RSdots.user@gmail.com_2  S  1
  Redis Reply  ZADD  RSdots.user@gmail.com_z  3  RSdots.user@gmail.com_2
  Redis Reply  SADD  BAYES_SPAM_keys  RSdots.user@gmail.com
  Redis Reply  HSET  RSghost+x@example.com_1  S  9

Redis Snapshot
  [Documentation]  Every key of the statistics with its content, sorted
  ${snapshot} =  Redis Reply  EVAL  ${SNAPSHOT_SCRIPT}  0
  RETURN  ${snapshot}
