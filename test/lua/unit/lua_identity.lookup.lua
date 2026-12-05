-- The identity directory: lookups through the cache and the backends. The
-- backends here are tables of the test and the clock is a number.

context("Identity directory lookups", function()
  local lua_identity = require "lua_identity"
  local rspamd_task = require "rspamd_task"

  local msg = 'From: <sender@example.com>\r\nSubject: test\r\n\r\nTest.\r\n'
  local res, task = rspamd_task.load_from_string(msg, rspamd_config)
  assert(res, "failed to load message")

  local now = 1000.0
  local function clock()
    return now
  end

  -- A backend that answers from a table, at once or when the test says so
  local function fake_backend(data, opts)
    opts = opts or {}
    local b = {
      data = data,
      calls = {},
      waiting = {},
      sync = not opts.async,
      kinds = opts.kinds,
      rev = opts.rev,
    }

    b.lookup = function(_, klist, cb)
      local asked = {}
      for i, k in ipairs(klist) do
        asked[i] = k
      end
      table.sort(asked)
      b.calls[#b.calls + 1] = table.concat(asked, ' ')

      local function answer()
        if b.fail then
          cb(b.fail)
          return
        end
        local found = {}
        for _, k in ipairs(klist) do
          found[k] = b.data[k]
        end
        cb(nil, found, b.rev)
      end

      if opts.async then
        b.waiting[#b.waiting + 1] = answer
      else
        answer()
      end
    end

    -- Lets the oldest request that waits go on
    b.release = function()
      local answer = table.remove(b.waiting, 1)
      assert(answer, 'no request is waiting')
      answer()
    end

    return b
  end

  local function setup(backends, directory)
    directory = directory or {}
    directory.backends = {}
    for i, b in ipairs(backends) do
      local name = 'fake' .. i
      assert(lua_identity.register_backend(name, b))
      directory.backends[i] = { type = name }
    end
    now = 1000.0
    local ok, err = lua_identity.setup(rspamd_config, directory, { clock = clock, timeout = 0.2 })
    assert(ok, err)
  end

  -- One lookup whose answer is expected at once
  local function lookup(klist, opts)
    local got_err, got, calls = nil, nil, 0
    lua_identity.lookup(task, klist, function(err, entries)
      calls = calls + 1
      got_err, got = err, entries
    end, opts)
    assert(calls == 1, 'the callback must have been called once, not ' .. calls)
    return got, got_err
  end

  test("No directory: a lookup is an error, not an empty answer", function()
    lua_identity.reset()
    assert_false(lua_identity.is_configured())
    local got, err = lookup({ 'd:example.com' })
    assert_nil(got)
    assert_equal('no directory is configured', err)
    assert_nil(lua_identity.stats())
  end)

  test("Found and absent keys, all misses in one request", function()
    local b = fake_backend({
      ['d:example.com'] = 'acme',
      ['a:boss@example.com'] = '{"tenant":"acme","account":"boss@example.com","flags":["disabled"]}',
    })
    setup({ b })
    assert_true(lua_identity.is_configured())

    local got, err = lookup({ 'a:boss@example.com', 'a:nobody@example.com', 'd:example.com',
                              'd:example.com', 'd:other.example' })
    assert_nil(err)
    assert_equal('acme', got['d:example.com'].tenant)
    assert_equal('boss@example.com', got['a:boss@example.com'].account)
    assert_true(got['a:boss@example.com'].flags.disabled)
    assert_nil(got['a:nobody@example.com'])
    assert_nil(got['d:other.example'])
    -- One request, every key once
    assert_rspamd_table_eq({
      expect = { 'a:boss@example.com a:nobody@example.com d:example.com d:other.example' },
      actual = b.calls
    })
  end)

  test("The cache answers until the entry is 30 seconds old", function()
    local b = fake_backend({ ['d:example.com'] = 'acme' })
    setup({ b })

    assert_equal('acme', lookup({ 'd:example.com' })['d:example.com'].tenant)
    b.data['d:example.com'] = 'other'
    now = now + 29.9
    assert_equal('acme', lookup({ 'd:example.com' })['d:example.com'].tenant)
    assert_equal(1, #b.calls)
    now = now + 0.1
    assert_equal('other', lookup({ 'd:example.com' })['d:example.com'].tenant)
    assert_equal(2, #b.calls)

    local stats = lua_identity.stats()
    assert_equal(3, stats.lookups)
    assert_equal(2, stats.requests)
    assert_equal(1, stats.hits)
    assert_equal(2, stats.misses)
    assert_equal(2, stats.backends.fake1.requests)
  end)

  test("An absent key is remembered for 10 seconds", function()
    local b = fake_backend({})
    setup({ b })

    assert_nil(lookup({ 'd:late.example' })['d:late.example'])
    b.data['d:late.example'] = 'acme'
    now = now + 9.9
    assert_nil(lookup({ 'd:late.example' })['d:late.example'])
    assert_equal(1, #b.calls)
    assert_equal(1, lua_identity.stats().negative_hits)
    now = now + 0.1
    assert_equal('acme', lookup({ 'd:late.example' })['d:late.example'].tenant)
    assert_equal(2, #b.calls)
  end)

  test("The times to live and the size are options", function()
    local b = fake_backend({ ['d:example.com'] = 'acme' })
    setup({ b }, { cache_ttl = 5, negative_ttl = 0, cache_size = 100 })

    lookup({ 'd:example.com', 'd:nobody.example' })
    now = now + 4
    lookup({ 'd:example.com' })
    assert_equal(1, #b.calls)
    -- Absent keys are not remembered at all
    lookup({ 'd:nobody.example' })
    assert_equal(2, #b.calls)
    now = now + 1
    lookup({ 'd:example.com' })
    assert_equal(3, #b.calls)
  end)

  test("An absent mailbox is remembered only under a domain that has an owner", function()
    local b = fake_backend({
      ['d:owned.example'] = 'acme',
      ['d:wide.example'] = '{"tenant":"acme","flags":["subdomains"]}',
      ['d:narrow.example'] = 'acme',
    })
    setup({ b })

    -- Nobody owns the domain: asked again every time
    lookup({ 'a:x@free.example', 'd:free.example' })
    lookup({ 'a:x@free.example', 'd:free.example' })
    assert_rspamd_table_eq({
      expect = { 'a:x@free.example d:free.example', 'a:x@free.example' },
      actual = b.calls
    })

    -- The owner is found by the same lookup
    b.calls = {}
    lookup({ 'a:x@owned.example', 'd:owned.example' })
    lookup({ 'a:x@owned.example', 'd:owned.example' })
    assert_equal(1, #b.calls)

    -- The owner is in the cache already
    b.calls = {}
    lookup({ 'a:y@owned.example' })
    lookup({ 'a:y@owned.example' })
    assert_equal(1, #b.calls)

    -- The owner of the domain is not known to the directory code: not kept
    b.calls = {}
    lookup({ 'a:z@narrow.example' })
    lookup({ 'a:z@narrow.example' })
    assert_equal(2, #b.calls)

    -- A parent domain owns its subdomains only with the flag
    b.calls = {}
    lookup({ 'a:x@sub.wide.example', 'd:sub.wide.example', 'd:wide.example' })
    lookup({ 'a:x@sub.wide.example' })
    assert_equal(1, #b.calls)
    b.calls = {}
    lookup({ 'a:x@sub.owned.example', 'd:sub.owned.example', 'd:owned.example' })
    lookup({ 'a:x@sub.owned.example' })
    assert_equal(2, #b.calls)
  end)

  test("A bad value makes its key ambiguous, and that is logged sparingly", function()
    local b = fake_backend({
      ['d:bad1.example'] = 'Not A Tenant',
      ['d:bad2.example'] = '{"tenant":"acme","profile":"outbound"}',
      ['d:bad3.example'] = '{"tenant":"acme"',
      ['d:bad4.example'] = 'default',
      ['d:good.example'] = 'acme',
    })
    setup({ b })

    local got, err = lookup({ 'd:bad1.example', 'd:bad2.example', 'd:bad3.example', 'd:good.example' })
    assert_nil(err)
    for _, key in ipairs({ 'd:bad1.example', 'd:bad2.example', 'd:bad3.example' }) do
      local e = got[key]
      assert_true(e.flags.ambiguous, key .. ' is not ambiguous')
      assert_nil(e.tenant)
      assert_nil(e.account)
      assert_nil(e.apply)
      assert_equal('string', type(e.invalid))
    end
    assert_equal('names a settings id (profile)', got['d:bad2.example'].invalid)
    assert_equal('acme', got['d:good.example'].tenant)
    assert_nil(got['d:good.example'].flags.ambiguous)

    -- Three bad values, one line
    local stats = lua_identity.stats()
    assert_equal(3, stats.invalid)
    assert_equal(1, stats.invalid_logged)

    -- The ambiguous entry is cached as any other
    lookup({ 'd:bad1.example' })
    assert_equal(1, #b.calls)

    -- Another bad value soon after: no line; later: a line again
    now = now + 5
    assert_true(lookup({ 'd:bad4.example' })['d:bad4.example'].flags.ambiguous)
    assert_equal(1, lua_identity.stats().invalid_logged)
    now = now + 30
    assert_true(lookup({ 'd:bad1.example' })['d:bad1.example'].flags.ambiguous)
    assert_equal(2, lua_identity.stats().invalid_logged)
    assert_equal(5, lua_identity.stats().invalid)
  end)

  test("Two backends: both are asked, in the order of the list", function()
    local order = {}
    local b1 = fake_backend({ ['d:one.example'] = 'acme' })
    local b2 = fake_backend({ ['d:two.example'] = 'other' })
    local l1, l2 = b1.lookup, b2.lookup
    b1.lookup = function(...)
      order[#order + 1] = 'first'
      return l1(...)
    end
    b2.lookup = function(...)
      order[#order + 1] = 'second'
      return l2(...)
    end
    setup({ b1, b2 })

    local got = lookup({ 'd:one.example', 'd:two.example', 'd:none.example' })
    -- A key that one backend has is found, whichever it is
    assert_equal('acme', got['d:one.example'].tenant)
    assert_equal('other', got['d:two.example'].tenant)
    assert_nil(got['d:none.example'])
    assert_rspamd_table_eq({ expect = { 'first', 'second' }, actual = order })
    assert_equal('d:none.example d:one.example d:two.example', b1.calls[1])
    assert_equal('d:none.example d:one.example d:two.example', b2.calls[1])
  end)

  test("Two backends that agree give the entry, two that differ give none", function()
    local b1 = fake_backend({
      ['d:same.example'] = 'acme',
      ['d:differ.example'] = 'acme',
      ['d:flags.example'] = '{"tenant":"acme","flags":["subdomains"]}',
      ['d:apply.example'] = '{"tenant":"acme","apply":{"actions":{"reject":10}}}',
      ['d:broken.example'] = 'acme',
    })
    local b2 = fake_backend({
      ['d:same.example'] = '{"tenant":"acme"}',
      ['d:differ.example'] = 'other',
      ['d:flags.example'] = 'acme',
      ['d:apply.example'] = '{"tenant":"acme","apply":{"actions":{"reject":20}}}',
      ['d:broken.example'] = '???',
    })
    setup({ b1, b2 })

    local got = lookup({ 'd:same.example', 'd:differ.example', 'd:flags.example', 'd:apply.example',
                         'd:broken.example' })
    assert_equal('acme', got['d:same.example'].tenant)
    assert_nil(got['d:same.example'].flags.ambiguous)

    for _, key in ipairs({ 'd:differ.example', 'd:flags.example', 'd:apply.example', 'd:broken.example' }) do
      local e = got[key]
      assert_true(e.flags.ambiguous, key .. ' is not ambiguous')
      assert_nil(e.tenant, key .. ' has a tenant')
      assert_nil(e.apply)
      assert_equal('the backends `fake1` and `fake2` disagree', e.invalid)
    end
  end)

  test("A backend that fails fails the lookup, and nothing of it is cached", function()
    local b1 = fake_backend({ ['d:example.com'] = 'acme' })
    local b2 = fake_backend({})
    setup({ b1, b2 })

    b2.fail = 'connection refused'
    local got, err = lookup({ 'd:example.com', 'd:nobody.example' })
    assert_nil(got)
    assert_equal('the backend `fake2` has failed: connection refused', err)
    assert_equal(1, lua_identity.stats().errors)
    assert_equal(1, lua_identity.stats().backends.fake2.errors)
    assert_equal(0, lua_identity.stats().cached)

    -- Not even what the other backend has found: it may be half of the truth
    got, err = lookup({ 'd:example.com' })
    assert_nil(got)
    assert_equal('string', type(err))
    assert_equal(2, #b1.calls)

    b2.fail = nil
    got, err = lookup({ 'd:example.com', 'd:nobody.example' })
    assert_nil(err)
    assert_equal('acme', got['d:example.com'].tenant)
    assert_nil(got['d:nobody.example'])
  end)

  test("A backend that raises a Lua error or answers nonsense fails the lookup", function()
    local b = fake_backend({})
    setup({ b })

    b.lookup = function()
      error('backend bug')
    end
    -- setup has taken the function already: configure again
    setup({ b })
    local got, err = lookup({ 'd:example.com' })
    assert_nil(got)
    assert_match('the backend `fake1` has failed: .*backend bug', err)

    b.lookup = function(_, _, cb)
      cb(nil, 'not a table')
    end
    setup({ b })
    got, err = lookup({ 'd:example.com' })
    assert_nil(got)
    assert_equal('the backend `fake1` has given no table', err)
  end)

  test("A backend that answers later: the lookup waits for all of them", function()
    local b1 = fake_backend({ ['d:example.com'] = 'acme' })
    local b2 = fake_backend({ ['a:user@example.com'] = '{"tenant":"acme","account":"user@example.com"}' },
        { async = true })
    setup({ b1, b2 })

    local calls, got_err, got = 0, nil, nil
    lua_identity.lookup(task, { 'd:example.com', 'a:user@example.com' }, function(err, entries)
      calls = calls + 1
      got_err, got = err, entries
    end)
    assert_equal(0, calls)
    b2.release()
    assert_equal(1, calls)
    assert_nil(got_err)
    assert_equal('acme', got['d:example.com'].tenant)
    assert_equal('user@example.com', got['a:user@example.com'].account)
  end)

  test("A backend that answers twice is heard once", function()
    local second
    local b = {
      lookup = function(_, _, cb)
        cb(nil, { ['d:example.com'] = 'acme' })
        second = cb
      end
    }
    setup({ b })

    local calls = 0
    lua_identity.lookup(task, { 'd:example.com' }, function()
      calls = calls + 1
    end)
    second('late error')
    second(nil, { ['d:example.com'] = 'other' })
    assert_equal(1, calls)
    assert_equal('acme', lookup({ 'd:example.com' })['d:example.com'].tenant)
  end)

  test("A task that cannot wait gets what can be told at once, or an error", function()
    local b1 = fake_backend({ ['d:example.com'] = 'acme' }, { kinds = { 'd' } })
    local b2 = fake_backend({ ['a:user@example.com'] = 'acme' }, { async = true, kinds = { 'a' } })
    setup({ b1, b2 })

    -- Only the backend that never waits is needed
    local got, err = lookup({ 'd:example.com' }, { sync = true })
    assert_nil(err)
    assert_equal('acme', got['d:example.com'].tenant)

    -- The other one is needed and is not asked
    got, err = lookup({ 'd:example.com', 'a:user@example.com' }, { sync = true })
    assert_nil(got)
    assert_equal('the backend `fake2` cannot answer at once', err)
    assert_equal(0, #b2.calls)

    -- Once the key is cached, it is known at once
    lua_identity.lookup(task, { 'a:user@example.com' }, function() end)
    b2.release()
    got, err = lookup({ 'd:example.com', 'a:user@example.com' }, { sync = true })
    assert_nil(err)
    assert_equal('acme', got['a:user@example.com'].tenant)
  end)

  test("known() tells what needs no waiting and lists the rest", function()
    local b1 = fake_backend({ ['d:example.com'] = '{"tenant":"acme","flags":["no_addrs"]}' },
        { kinds = { 'd' } })
    local b2 = fake_backend({ ['a:user@other.example'] = 'acme' }, { async = true, kinds = { 'a' } })
    setup({ b1, b2 })

    local entries, unknown = lua_identity.known(task,
        { 'd:example.com', 'd:other.example', 'a:user@example.com', 'a:user@other.example' })
    assert_true(entries['d:example.com'].flags.no_addrs)
    assert_nil(entries['d:other.example'])
    assert_rspamd_table_eq({ expect = { 'a:user@example.com', 'a:user@other.example' }, actual = unknown })
    assert_equal(0, #b2.calls)

    -- A cached key is known
    lua_identity.lookup(task, { 'a:user@other.example' }, function() end)
    b2.release()
    entries, unknown = lua_identity.known(task, { 'a:user@other.example', 'a:new@other.example' })
    assert_equal('acme', entries['a:user@other.example'].tenant)
    assert_rspamd_table_eq({ expect = { 'a:new@other.example' }, actual = unknown })
  end)

  test("A backend is asked only for the kinds of keys it has", function()
    local b1 = fake_backend({ ['d:example.com'] = 'acme' }, { kinds = { 'd', 't' } })
    local b2 = fake_backend({ ['u:bob'] = 'acme' }, { kinds = { 'u' } })
    setup({ b1, b2 })

    local got = lookup({ 'd:example.com', 'u:bob', 't:acme', 'c:CN=nobody' })
    assert_equal('acme', got['d:example.com'].tenant)
    assert_equal('acme', got['u:bob'].tenant)
    assert_nil(got['c:CN=nobody'])
    assert_rspamd_table_eq({ expect = { 'd:example.com t:acme' }, actual = b1.calls })
    assert_rspamd_table_eq({ expect = { 'u:bob' }, actual = b2.calls })

    -- A kind that nobody has costs nothing
    lookup({ 'c:CN=nobody' })
    assert_equal(1, #b1.calls)
    assert_equal(1, #b2.calls)
  end)

  test("The `kinds` option of a configured backend narrows it", function()
    local b = fake_backend({ ['d:example.com'] = 'acme', ['u:bob'] = 'acme' })
    assert(lua_identity.register_backend('narrowed', b))
    assert(lua_identity.setup(rspamd_config, {
      backends = { { type = 'narrowed', kinds = { 'domain' } } }
    }, { clock = clock }))

    local got = lookup({ 'd:example.com', 'u:bob' })
    assert_equal('acme', got['d:example.com'].tenant)
    assert_nil(got['u:bob'])
    assert_rspamd_table_eq({ expect = { 'd:example.com' }, actual = b.calls })
  end)

  test("Another revision of a backend empties the cache", function()
    local b = fake_backend({ ['d:example.com'] = 'acme', ['d:other.example'] = 'acme' }, { rev = '1' })
    setup({ b })

    lookup({ 'd:example.com' })
    lookup({ 'd:other.example' })
    assert_equal(0, lua_identity.stats().flushes)
    assert_equal(2, lua_identity.stats().cached)

    -- The directory has changed; the cache does not know until it asks
    b.data['d:example.com'] = 'moved'
    b.rev = '2'
    assert_equal('acme', lookup({ 'd:example.com' })['d:example.com'].tenant)

    -- Any miss brings the revision
    local mixed = lookup({ 'd:example.com', 'd:third.example' })
    assert_equal('moved', mixed['d:example.com'].tenant)
    assert_equal(1, lua_identity.stats().flushes)
    assert_equal('moved', lookup({ 'd:example.com' })['d:example.com'].tenant)

    -- The same revision again: nothing is dropped
    lookup({ 'd:fourth.example' })
    assert_equal(1, lua_identity.stats().flushes)
  end)

  test("An in-flight lookup is repeated after a flush", function()
    local slow = fake_backend({ ['d:example.com'] = 'old' }, { async = true, rev = '1' })
    setup({ slow })

    -- Makes the revision known
    lua_identity.lookup(task, { 'd:warmup.example' }, function() end)
    slow.release()

    local first
    lua_identity.lookup(task, { 'd:example.com' }, function(_, entries)
      first = entries
    end)
    -- The cache is emptied while the request is on its way
    lua_identity.flush('test')
    slow.release()
    assert_nil(first)
    slow.data['d:example.com'] = 'new'
    slow.release()
    assert_equal('new', first['d:example.com'].tenant)
    assert_equal(1, lua_identity.stats().cached)
  end)

  test("Keys are checked before anything is asked", function()
    local b = fake_backend({})
    setup({ b })

    for _, bad in ipairs({ 'example.com', 'x:example.com', 'd:', 'd:a\nb' }) do
      local got, err = lookup({ 'd:example.com', bad })
      assert_nil(got)
      assert_match('^bad key', err)
    end
    local got, err = lookup('d:example.com')
    assert_nil(got)
    assert_equal('keys must be a list', err)
    assert_equal(0, #b.calls)

    -- No keys, no work
    got, err = lookup({})
    assert_nil(err)
    assert_rspamd_table_eq({ expect = {}, actual = got })
  end)

  test("Networks are asked from memory", function()
    local nets = {
      ['192.0.2.1'] = 'acme',
      ['192.0.2.2'] = '{"tenant":"acme","flags":["exclusive"]}',
      ['192.0.2.3'] = 'Bad Value',
    }
    local b1 = {
      lookup_ip = function(_, ip)
        return nets[ip:to_string()]
      end
    }
    local other = { ['192.0.2.1'] = 'acme', ['192.0.2.2'] = 'acme' }
    local b2 = {
      lookup_ip = function(_, ip)
        return other[ip:to_string()]
      end
    }
    setup({ b1 })

    assert_equal('acme', lua_identity.lookup_ip(task, '192.0.2.1').tenant)
    assert_true(lua_identity.lookup_ip(task, '192.0.2.2').flags.exclusive)
    assert_true(lua_identity.lookup_ip(task, '192.0.2.3').flags.ambiguous)
    assert_nil(lua_identity.lookup_ip(task, '192.0.2.3').tenant)
    assert_nil(lua_identity.lookup_ip(task, '192.0.2.4'))
    assert_nil(lua_identity.lookup_ip(task, 'not an address'))
    assert_nil(lua_identity.lookup_ip(task, nil))
    local rspamd_ip = require "rspamd_ip"
    assert_equal('acme', lua_identity.lookup_ip(task, rspamd_ip.from_string('192.0.2.1')).tenant)
    -- Nothing of this is a request or a cache entry
    assert_equal(0, lua_identity.stats().requests)
    assert_equal(0, lua_identity.stats().cached)

    -- Two radixes must agree as well
    setup({ b1, b2 })
    assert_equal('acme', lua_identity.lookup_ip(task, '192.0.2.1').tenant)
    local e = lua_identity.lookup_ip(task, '192.0.2.2')
    assert_true(e.flags.ambiguous)
    assert_nil(e.flags.exclusive)
    assert_equal('the backends `fake1` and `fake2` disagree', e.invalid)

    -- A broken backend is an error, not "no such network"
    b2.lookup_ip = function()
      error('radix bug')
    end
    setup({ b1, b2 })
    local entry, err = lua_identity.lookup_ip(task, '192.0.2.1')
    assert_nil(entry)
    assert_match('the backend `fake2` has failed', err)
  end)

  test("The directory options are checked", function()
    local b = fake_backend({})
    assert(lua_identity.register_backend('checked', b))
    assert(lua_identity.register_backend('refusing', {
      configure = function(opts)
        return nil, 'option `x` is ' .. tostring(opts.x)
      end
    }))

    local cases = {
      { 'not an object', '`directory` must be an object' },
      { {}, 'no backend is defined: `backends` must be a list of objects' },
      { { backends = {} }, 'no backend is defined: `backends` must be a list of objects' },
      { { backends = 'map' }, 'no backend is defined: `backends` must be a list of objects' },
      { { backends = { 'map' } }, 'backend #1 must be an object' },
      { { backends = { { name = 'x' } } }, 'backend #1 has no `type`' },
      { { backends = { { type = 'nosuch' } } }, '^backend `nosuch`: unknown type `nosuch`' },
      { { backends = { { type = 'checked' }, { type = 'checked' } } },
        'two backends are named `checked`: give them different `name`s' },
      { { backends = { { type = 'checked', name = '' } } }, 'backend #1: `name` must be a string' },
      { { backends = { { type = 'checked', kinds = { 'x' } } } }, 'backend `checked`: unknown kind `x`' },
      { { backends = { { type = 'refusing', x = 1 } } }, 'backend `refusing`: option `x` is 1' },
      { { backends = { { type = 'checked' } }, cache_size = 0 },
        '`cache_size` must be a whole number from 1 to 16777216' },
      { { backends = { { type = 'checked' } }, cache_size = 1.5 },
        '`cache_size` must be a whole number from 1 to 16777216' },
      { { backends = { { type = 'checked' } }, cache_ttl = -1 }, '`cache_ttl` must be a number from 0 to 86400' },
      { { backends = { { type = 'checked' } }, negative_ttl = 'long' },
        '`negative_ttl` must be a number from 0 to 86400' },
      { { backends = { { type = 'checked' } }, prefix = 1 }, '`prefix` must be a string' },
      { { backends = { { type = 'checked' } }, cache = {} }, 'unknown option `cache`' },
    }

    setup({ b })
    for _, case in ipairs(cases) do
      local ok, err = lua_identity.setup(rspamd_config, case[1], { clock = clock })
      assert_false(ok)
      if case[2]:sub(1, 1) == '^' then
        assert_match(case[2], err)
      else
        assert_equal(case[2], err)
      end
      -- A configuration that is refused replaces nothing
      assert_true(lua_identity.is_configured())
      assert_not_nil(lua_identity.stats().backends.fake1)
    end

    -- One backend may be written without a list, and two of a type need names
    assert(lua_identity.setup(rspamd_config, { backends = { type = 'checked' } }, { clock = clock }))
    assert(lua_identity.setup(rspamd_config, {
      backends = { { type = 'checked' }, { type = 'checked', name = 'second' } }
    }, { clock = clock }))
    assert_not_nil(lua_identity.stats().backends.second)
  end)

  test("A backend is registered under a sane name", function()
    local def = { lookup = function() end }
    assert_true(lua_identity.register_backend('my_backend2', def))
    for _, bad in ipairs({ '', 'My', '2nd', 'a-b', 'a b' }) do
      local ok, err = lua_identity.register_backend(bad, def)
      assert_nil(ok)
      assert_equal('bad backend name', err)
    end
    local ok, err = lua_identity.register_backend('redis', def)
    assert_nil(ok)
    assert_equal('the backend `redis` is built in', err)
    assert_nil(lua_identity.register_backend('map', def))
    assert_nil(lua_identity.register_backend('empty', {}))
    assert_nil(lua_identity.register_backend('notable', 'x'))
    assert_nil(lua_identity.register_backend(nil, def))
  end)

  test("Cleanup", function()
    lua_identity.reset()
    task:destroy()
    assert_false(lua_identity.is_configured())
  end)
end)
