-- The built-in backends of the identity directory, as far as they go
-- without a server: the lines of a map that are written in the
-- configuration, and the Redis backend against a stand-in for lua_redis

context("Identity directory backends", function()
  local lua_identity = require "lua_identity"
  local lua_redis = require "lua_redis"
  local backend_map = require "lua_identity.backend_map"
  local rspamd_task = require "rspamd_task"

  local msg = 'From: <sender@example.com>\r\nSubject: test\r\n\r\nTest.\r\n'
  local res, task = rspamd_task.load_from_string(msg, rspamd_config)
  assert(res, "failed to load message")

  local now = 1000.0
  local function clock()
    return now
  end

  local function lookup(klist, opts)
    local got_err, got, calls = nil, nil, 0
    lua_identity.lookup(task, klist, function(err, entries)
      calls = calls + 1
      got_err, got = err, entries
    end, opts)
    assert(calls == 1, 'the callback must have been called once, not ' .. calls)
    return got, got_err
  end

  test("Map lines: key, value, quotes and comments", function()
    local data = backend_map.parse_lines(table.concat({
      '# a comment',
      '',
      '   ',
      'example.com acme',
      '  spaced.example \t  other  ',
      'Case.Example acme',
      'object.example {"tenant":"acme","flags":["subdomains"]}',
      'novalue.example',
      'commented.example acme # the rest is a comment',
      'hash.example#no value either',
      '"CN=Relay 1,O=Example Corp" acme',
      '"quote \\" inside" other',
      '"unfinished acme',
      '"" empty-key',
      'dup.example first',
      'dup.example second',
    }, '\r\n'))

    assert_equal('acme', data['example.com'])
    assert_equal('other', data['spaced.example'])
    assert_equal('acme', data['Case.Example'])
    assert_nil(data['case.example'])
    assert_equal('{"tenant":"acme","flags":["subdomains"]}', data['object.example'])
    assert_equal('', data['novalue.example'])
    assert_equal('acme', data['commented.example'])
    assert_equal('', data['hash.example'])
    assert_equal('acme', data['CN=Relay 1,O=Example Corp'])
    -- A backslash guards and stays, as in every map
    assert_equal('other', data['quote \\" inside'])
    assert_nil(data['unfinished'])
    assert_nil(data['"unfinished'])
    assert_nil(data[''])
    assert_equal('second', data['dup.example'])
  end)

  test("A map backend of lines in the configuration", function()
    assert(lua_identity.setup(rspamd_config, {
      backends = { {
        type = 'map',
        domains = {
          'example.com acme',
          'Wide.Example {"tenant":"acme","flags":["subdomains"]}',
          'novalue.example',
        },
        addresses = { 'boss@example.com {"tenant":"acme","account":"boss@example.com"}' },
        logins = { 'Bob acme', 'bob other', '"Bob Smith" third' },
        certs = { '"CN=Relay 1,O=Example Corp" acme' },
        tenants = { 'acme {"apply":{"actions":{"reject":20}}}' },
      } }
    }, { clock = clock }))

    local got, err = lookup({
      'd:example.com', 'd:wide.example', 'd:novalue.example', 'd:nobody.example',
      'a:boss@example.com', 'a:nobody@example.com',
      'u:Bob', 'u:bob', 'u:BOB', 'u:Bob Smith',
      'c:CN=Relay 1,O=Example Corp', 'c:cn=relay 1,o=example corp',
      't:acme', 't:other',
    })
    assert_nil(err)
    assert_equal('acme', got['d:example.com'].tenant)
    -- Domains are found whatever case the map has them in
    assert_true(got['d:wide.example'].flags.subdomains)
    -- A key with no value is a broken record, not a free name
    assert_true(got['d:novalue.example'].flags.ambiguous)
    assert_nil(got['d:nobody.example'])
    assert_equal('boss@example.com', got['a:boss@example.com'].account)
    assert_nil(got['a:nobody@example.com'])
    -- Logins and certificate subjects are compared byte by byte
    assert_equal('acme', got['u:Bob'].tenant)
    assert_equal('other', got['u:bob'].tenant)
    assert_nil(got['u:BOB'])
    assert_equal('third', got['u:Bob Smith'].tenant)
    assert_equal('acme', got['c:CN=Relay 1,O=Example Corp'].tenant)
    assert_nil(got['c:cn=relay 1,o=example corp'])
    assert_equal('acme', got['t:acme'].tenant)
    assert_equal(20, got['t:acme'].apply.actions.reject)
    assert_nil(got['t:other'])
  end)

  test("A map backend answers at once and has the kinds of its maps only", function()
    local asked
    assert(lua_identity.register_backend('recorder', {
      lookup = function(_, klist, cb)
        asked = table.concat(klist, ' ')
        cb(nil, {})
      end
    }))
    assert(lua_identity.setup(rspamd_config, {
      backends = {
        { type = 'map', domains = { 'example.com acme' } },
        { type = 'recorder', kinds = { 'address', 'login' } },
      }
    }, { clock = clock }))

    -- A task that cannot wait is served
    local got, err = lookup({ 'd:example.com' }, { sync = true })
    assert_nil(err)
    assert_equal('acme', got['d:example.com'].tenant)

    lookup({ 'd:other.example', 'a:user@other.example', 'u:bob', 'c:CN=x' })
    assert_equal('a:user@other.example u:bob', asked)
  end)

  test("A map that was never read: no keys for a server, an error for a tool", function()
    -- Nobody serves this url, nothing has cached it and nobody reads maps
    -- here: the map of the domains stays as it was made
    local opts = {
      domains = 'http://127.0.0.1:1/identity_unit_domains.map',
      logins = { 'bob acme' },
    }

    local function ask(instance, klist)
      local calls, got_err, got = 0, nil, nil

      instance.lookup(task, klist, function(err, found)
        calls = calls + 1
        got_err, got = err, found
      end)
      assert(calls == 1, 'the callback must have been called once, not ' .. calls)

      return got, got_err
    end

    local flushes = 0
    local ctx = {
      name = 'unread',
      flush = function()
        flushes = flushes + 1
      end,
    }
    local server = assert(backend_map.configure(opts, ctx))
    local got, err = ask(server, { 'd:example.com', 'u:bob' })

    assert_nil(err)
    assert_nil(got['d:example.com'])
    assert_equal('acme', got['u:bob'])

    ctx.tool = true

    local tool = assert(backend_map.configure(opts, ctx))

    got, err = ask(tool, { 'd:example.com', 'u:bob' })
    assert_nil(got)
    assert_match('the map `domains` was never read', err)
    -- The lines of the configuration are there at once, for a tool as well
    got, err = ask(tool, { 'u:bob' })
    assert_nil(err)
    assert_equal('acme', got['u:bob'])
    assert_equal(0, flushes)
  end)

  test("The options of a map backend are checked", function()
    local cases = {
      { { type = 'map' }, '^backend `map`: no map is defined' },
      { { type = 'map', domain = '/nonexistent' }, 'backend `map`: unknown option `domain`' },
      { { type = 'map', domains = 42 }, 'backend `map`: `domains` must be a map: a path, an url or a list' },
      { { type = 'map', networks = true }, 'backend `map`: `networks` must be a map: a path, an url or a list' },
      { { type = 'map', domains = { 'example.com acme' }, kinds = { 'a' } },
        'backend `map`: it has no keys of the kind `a`' },
    }
    for _, case in ipairs(cases) do
      local ok, err = lua_identity.setup(rspamd_config, { backends = { case[1] } }, { clock = clock })
      assert_false(ok)
      if case[2]:sub(1, 1) == '^' then
        assert_match(case[2], err)
      else
        assert_equal(case[2], err)
      end
    end
  end)

  -- Runs `body` with lua_redis.redis_make_request replaced by `request`
  local function with_redis(request, body)
    local saved = lua_redis.redis_make_request
    lua_redis.redis_make_request = request
    local ok, err = pcall(body)
    lua_redis.redis_make_request = saved
    if not ok then
      error(err, 0)
    end
  end

  local function setup_redis(backend, directory, timeout)
    backend.type = 'redis'
    backend.servers = backend.servers or '127.0.0.1:6379'
    directory = directory or {}
    directory.backends = { backend }
    now = 1000.0
    return lua_identity.setup(rspamd_config, directory, { clock = clock, timeout = timeout or 0.2 })
  end

  test("Redis: one MGET of the revision and every missing key", function()
    local requests = {}
    local store = {
      ['rsid:rev'] = '7',
      ['rsid:d:example.com'] = 'acme',
      ['rsid:a:boss@example.com'] = '{"tenant":"acme","account":"boss@example.com"}',
    }

    with_redis(function(req_task, params, key, is_write, cb, cmd, args, extra)
      requests[#requests + 1] = {
        task = req_task, params = params, key = key, is_write = is_write, cmd = cmd,
        args = table.concat(args, ' '), timeout = extra and extra.timeout,
      }
      local reply = {}
      for i, k in ipairs(args) do
        reply[i] = store[k] or require("rspamd_redis").null
      end
      cb(nil, reply)
      return true
    end, function()
      assert(setup_redis({}))

      local got, err = lookup({ 'd:example.com', 'a:boss@example.com', 'a:nobody@example.com' })
      assert_nil(err)
      assert_equal('acme', got['d:example.com'].tenant)
      assert_equal('boss@example.com', got['a:boss@example.com'].account)
      assert_nil(got['a:nobody@example.com'])

      assert_equal(1, #requests)
      local req = requests[1]
      assert_equal(task, req.task)
      assert_equal('MGET', req.cmd)
      assert_false(req.is_write)
      assert_nil(req.key)
      assert_equal('rsid:rev rsid:d:example.com rsid:a:boss@example.com rsid:a:nobody@example.com',
          req.args)

      -- Everything is cached: no request
      lookup({ 'd:example.com', 'a:boss@example.com', 'a:nobody@example.com' })
      assert_equal(1, #requests)

      -- A changed revision is seen by the next miss and empties the cache
      store['rsid:rev'] = '8'
      store['rsid:d:example.com'] = 'moved'
      assert_equal('acme', lookup({ 'd:example.com' })['d:example.com'].tenant)
      lookup({ 'd:third.example' })
      assert_equal(1, lua_identity.stats().flushes)
      assert_equal('moved', lookup({ 'd:example.com' })['d:example.com'].tenant)

      -- A revision key that goes away is a change as well
      store['rsid:rev'] = nil
      lookup({ 'd:fourth.example' })
      assert_equal(2, lua_identity.stats().flushes)
    end)
  end)

  test("Redis: the prefix is an option of the directory or of the backend", function()
    local seen
    local function request(_, _, _, _, cb, _, args)
      seen = table.concat(args, ' ')
      local reply = {}
      for i = 1, #args do
        reply[i] = require("rspamd_redis").null
      end
      cb(nil, reply)
      return true
    end

    with_redis(request, function()
      assert(setup_redis({}, { prefix = 'dir:' }))
      lookup({ 'd:example.com' })
      assert_equal('dir:rev dir:d:example.com', seen)

      assert(setup_redis({ prefix = 'own/' }, { prefix = 'dir:' }))
      lookup({ 'd:example.com' })
      assert_equal('own/rev own/d:example.com', seen)

      assert(setup_redis({ prefix = '' }))
      lookup({ 'd:example.com' })
      assert_equal('rev d:example.com', seen)
    end)
  end)

  test("Redis: an error, a refused request and a wrong reply are errors, not misses", function()
    local mode

    with_redis(function(_, _, _, _, cb, _, args)
      if mode == 'error' then
        cb('timeout while connecting the server')
        return true
      elseif mode == 'refused' then
        return false
      elseif mode == 'short' then
        cb(nil, { 'rev' })
        return true
      elseif mode == 'scalar' then
        cb(nil, 'OK')
        return true
      end
      local reply = {}
      for i = 1, #args do
        reply[i] = require("rspamd_redis").null
      end
      cb(nil, reply)
      return true
    end, function()
      assert(setup_redis({}))

      local expect = {
        error = 'the backend `redis` has failed: timeout while connecting the server',
        refused = 'the backend `redis` has failed: cannot make a request',
        short = 'the backend `redis` has failed: unexpected reply to MGET',
        scalar = 'the backend `redis` has failed: unexpected reply to MGET',
      }
      for _, m in ipairs({ 'error', 'refused', 'short', 'scalar' }) do
        mode = m
        local got, err = lookup({ 'd:example.com' })
        assert_nil(got)
        assert_equal(expect[m], err)
      end

      -- Nothing was remembered of the failures
      assert_equal(0, lua_identity.stats().cached)
      mode = 'ok'
      local got, err = lookup({ 'd:example.com' })
      assert_nil(err)
      assert_nil(got['d:example.com'])
    end)
  end)

  test("Redis: a value that is no string makes its key ambiguous", function()
    with_redis(function(_, _, _, _, cb)
      cb(nil, { '1', 42, '' })
      return true
    end, function()
      assert(setup_redis({}))
      local got = lookup({ 'd:number.example', 'd:empty.example' })
      assert_true(got['d:number.example'].flags.ambiguous)
      assert_true(got['d:empty.example'].flags.ambiguous)
    end)
  end)

  test("Redis: the timeout of a request is bounded by identity.timeout", function()
    local timeout

    with_redis(function(_, _, _, _, cb, _, args, extra)
      timeout = extra.timeout
      local reply = {}
      for i = 1, #args do
        reply[i] = require("rspamd_redis").null
      end
      cb(nil, reply)
      return true
    end, function()
      -- The default of Redis (1 s) would outlive the identity: a part of
      -- identity.timeout is used
      assert(setup_redis({}, nil, 0.2))
      lookup({ 'd:example.com' })
      assert_true(timeout > 0.15 and timeout < 0.2, 'timeout is ' .. tostring(timeout))

      -- An explicit one is taken
      assert(setup_redis({ timeout = 0.05 }, nil, 0.2))
      lookup({ 'd:example.com' })
      assert_equal(0.05, timeout)
      assert(setup_redis({ timeout = 0.2 }, nil, 0.2))
      lookup({ 'd:example.com' })
      assert_equal(0.2, timeout)

      -- One above identity.timeout is a configuration error
      local ok, err = setup_redis({ timeout = 0.5 }, nil, 0.2)
      assert_false(ok)
      assert_match('^backend `redis`: `timeout` %(0.5%) is above identity.timeout %(0.2%)', err)
      ok, err = setup_redis({ timeout = 0 }, nil, 0.2)
      assert_false(ok)
      assert_equal('backend `redis`: `timeout` must be a positive time', err)
    end)
  end)

  test("Redis: a directory key is never a key template", function()
    local seen_params, seen_args

    with_redis(function(_, params, _, _, cb, _, args)
      seen_params = params
      seen_args = table.concat(args, ' ')
      local reply = {}
      for i = 1, #args do
        reply[i] = require("rspamd_redis").null
      end
      cb(nil, reply)
      return true
    end, function()
      assert(setup_redis({ expand_keys = true }))
      lookup({ 'a:$tenant@example.com', 'u:${account}' })
      assert_false(seen_params.expand_keys)
      assert_not_nil(seen_params.read_servers)
      assert_equal('rsid:rev rsid:a:$tenant@example.com rsid:u:${account}', seen_args)
    end)
  end)

  test("Redis: it cannot serve a task that cannot wait", function()
    with_redis(function()
      error('must not be called')
    end, function()
      assert(setup_redis({}))
      local got, err = lookup({ 'd:example.com' }, { sync = true })
      assert_nil(got)
      assert_equal('the backend `redis` cannot answer at once', err)
    end)
  end)

  test("Cleanup", function()
    lua_identity.reset()
    task:destroy()
    assert_false(lua_identity.is_configured())
  end)
end)
