-- The built-in backends of the identity directory, as far as they go
-- without a server: the lines of a map that are written in the
-- configuration, and the Redis backend against a stand-in for lua_redis

context("Identity directory backends", function()
  local lua_identity = require "lua_identity"
  local lua_redis = require "lua_redis"
  local backend_map = require "lua_identity.backend_map"
  local rspamd_task = require "rspamd_task"
  local rspamd_ip = require "rspamd_ip"
  local rspamd_util = require "rspamd_util"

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

  -- Asks a backend as the directory does
  local function ask(instance, klist)
    local calls, got_err, got = 0, nil, nil

    instance.lookup(task, klist, function(err, found)
      calls = calls + 1
      got_err, got = err, found
    end)
    assert(calls == 1, 'the callback must have been called once, not ' .. calls)

    return got, got_err
  end

  local function new_ctx(name)
    return {
      name = name or 'unit',
      flush = function()
      end,
    }
  end

  -- Reads what a server reads before its workers start: files and lists
  local function read_maps()
    rspamd_config:init_subsystem('maps')
  end

  -- Runs `body(dir, write, spoil)` with a directory of its own: `write(name,
  -- text)` makes a file there, `spoil(name)` puts something that is there
  -- and cannot be read in place of a file
  local function with_scratch(files, body)
    local dir = os.tmpname()
    os.remove(dir)
    assert(rspamd_util.mkdir(dir))

    local made, spoilt = {}, {}

    local function write(name, text)
      local f = assert(io.open(dir .. '/' .. name, 'wb'))
      f:write(text)
      f:close()
      made[name] = true
    end

    local function spoil(name)
      os.remove(dir .. '/' .. name)
      made[name] = nil
      -- Reading a directory fails; a file in it gives it a size everywhere
      assert(rspamd_util.mkdir(dir .. '/' .. name))
      write(name .. '/file', 'x')
      made[name .. '/file'] = nil
      spoilt[name] = true
    end

    for name, text in pairs(files) do
      write(name, text)
    end

    local ok, err = pcall(body, dir, write, spoil)

    for name in pairs(spoilt) do
      os.remove(dir .. '/' .. name .. '/file')
      os.remove(dir .. '/' .. name)
    end
    for name in pairs(made) do
      os.remove(dir .. '/' .. name)
    end
    os.remove(dir)

    if not ok then
      error(err, 0)
    end
  end

  test("Maps of files: nothing before they are read, their keys after", function()
    with_scratch({
      ['domains.map'] = 'example.com acme\n',
      ['logins.map'] = 'Bob acme\nbob other\n',
      ['networks.map'] = '192.0.2.0/24 acme\n',
    }, function(dir)
      local instance = assert(backend_map.configure({
        domains = dir .. '/domains.map',
        logins = dir .. '/logins.map',
        networks = dir .. '/networks.map',
      }, new_ctx()))

      -- Nobody has read the maps of this configuration yet
      local got, err = ask(instance, { 'd:example.com' })
      assert_nil(got)
      assert_match('the map `domains` was never read', err)
      got, err = ask(instance, { 'u:Bob' })
      assert_nil(got)
      assert_match('the map `logins` was never read', err)

      read_maps()

      got, err = ask(instance, { 'd:example.com', 'd:nobody.example', 'u:Bob', 'u:bob', 'u:BOB' })
      assert_nil(err)
      assert_equal('acme', got['d:example.com'])
      -- A key that a map which was read does not have is not found, no more
      assert_nil(got['d:nobody.example'])
      assert_equal('acme', got['u:Bob'])
      assert_equal('other', got['u:bob'])
      assert_nil(got['u:BOB'])
      assert_equal('acme', instance.lookup_ip(task, rspamd_ip.from_string('192.0.2.7')))
      assert_nil(instance.lookup_ip(task, rspamd_ip.from_string('198.51.100.7')))
    end)
  end)

  test("A map that was never read is an error for the keys of its kind", function()
    with_scratch({}, function(dir, write)
      -- Files that do not exist, and an url that nobody serves and that
      -- nothing has cached
      local instance = assert(backend_map.configure({
        domains = dir .. '/domains.map',
        addresses = 'http://127.0.0.1:1/identity_unit_addresses.map',
        certs = dir .. '/certs.map',
        networks = dir .. '/networks.map',
        logins = { 'bob acme' },
      }, new_ctx()))

      read_maps()

      local cases = {
        { 'd:example.com', 'domains' },
        { 'a:user@example.com', 'addresses' },
        { 'c:CN=relay', 'certs' },
      }

      for _, case in ipairs(cases) do
        local got, err = ask(instance, { case[1] })
        assert_nil(got, case[1])
        assert_match('the map `' .. case[2] .. '` was never read', err)
      end

      -- One such key fails the answer as a whole
      local got, err = ask(instance, { 'u:bob', 'd:example.com' })
      assert_nil(got)
      assert_match('the map `domains` was never read', err)
      -- The lines of the configuration are always read
      got, err = ask(instance, { 'u:bob', 'u:nobody' })
      assert_nil(err)
      assert_equal('acme', got['u:bob'])
      assert_nil(got['u:nobody'])

      local ok, why = pcall(instance.lookup_ip, task, rspamd_ip.from_string('192.0.2.7'))
      assert_false(ok)
      assert_match('the map `networks` was never read', why)

      -- The files appear and are read: the same questions are answered
      write('domains.map', 'example.com acme\n')
      write('certs.map', '"CN=relay" acme\n')
      write('networks.map', '192.0.2.0/24 acme\n')
      read_maps()

      got, err = ask(instance, { 'd:example.com', 'c:CN=relay', 'c:CN=other' })
      assert_nil(err)
      assert_equal('acme', got['d:example.com'])
      assert_equal('acme', got['c:CN=relay'])
      assert_nil(got['c:CN=other'])
      assert_equal('acme', instance.lookup_ip(task, rspamd_ip.from_string('192.0.2.7')))
      -- And the url is as silent as it was
      got, err = ask(instance, { 'd:example.com', 'a:user@example.com' })
      assert_nil(got)
      assert_match('the map `addresses` was never read', err)
    end)
  end)

  test("A map that was read and has no keys is an empty map", function()
    with_scratch({
      ['domains.map'] = '',
      ['logins.map'] = '',
      ['tenants.map'] = '# nobody yet\n',
      ['networks.map'] = '',
    }, function(dir)
      local instance = assert(backend_map.configure({
        domains = dir .. '/domains.map',
        logins = dir .. '/logins.map',
        tenants = dir .. '/tenants.map',
        networks = dir .. '/networks.map',
      }, new_ctx()))

      read_maps()

      local got, err = ask(instance, { 'd:example.com', 'u:bob', 't:acme' })
      assert_nil(err)
      assert_nil(next(got))
      assert_nil(instance.lookup_ip(task, rspamd_ip.from_string('192.0.2.7')))
    end)
  end)

  test("A map that was read keeps what it has when it cannot be read again", function()
    with_scratch({
      ['domains.map'] = 'kept.example acme\n',
      ['logins.map'] = 'Bob acme\n',
      ['networks.map'] = '192.0.2.0/24 acme\n',
    }, function(dir, _, spoil)
      local instance = assert(backend_map.configure({
        domains = dir .. '/domains.map',
        logins = dir .. '/logins.map',
        networks = dir .. '/networks.map',
      }, new_ctx()))

      local function check()
        local got, err = ask(instance, { 'd:kept.example', 'd:nobody.example', 'u:Bob' })
        assert_nil(err)
        assert_equal('acme', got['d:kept.example'])
        assert_nil(got['d:nobody.example'])
        assert_equal('acme', got['u:Bob'])
        assert_equal('acme', instance.lookup_ip(task, rspamd_ip.from_string('192.0.2.7')))
      end

      read_maps()
      check()

      spoil('domains.map')
      spoil('logins.map')
      spoil('networks.map')
      read_maps()
      check()
    end)
  end)

  test("A map that is emptied has no keys any more", function()
    with_scratch({
      ['domains.map'] = 'gone.example acme\n',
      ['logins.map'] = 'Bob acme\n',
      ['certs.map'] = '"CN=relay" acme\n',
      ['networks.map'] = '192.0.2.0/24 acme\n',
    }, function(dir, write)
      local flushed = 0
      local ctx = new_ctx()
      ctx.flush = function()
        flushed = flushed + 1
      end

      local instance = assert(backend_map.configure({
        domains = dir .. '/domains.map',
        logins = dir .. '/logins.map',
        certs = dir .. '/certs.map',
        networks = dir .. '/networks.map',
      }, ctx))

      read_maps()

      local got, err = ask(instance, { 'd:gone.example', 'u:Bob', 'c:CN=relay' })
      assert_nil(err)
      assert_equal('acme', got['d:gone.example'])
      assert_equal('acme', got['u:Bob'])
      assert_equal('acme', got['c:CN=relay'])
      assert_equal('acme', instance.lookup_ip(task, rspamd_ip.from_string('192.0.2.7')))

      -- Every entry is removed: a login that is revoked must not go on
      -- resolving, and that is no error, the maps were read
      write('domains.map', '')
      write('logins.map', '')
      write('certs.map', '')
      write('networks.map', '')
      flushed = 0
      read_maps()

      got, err = ask(instance, { 'd:gone.example', 'u:Bob', 'c:CN=relay' })
      assert_nil(err)
      assert_nil(next(got))
      assert_nil(instance.lookup_ip(task, rspamd_ip.from_string('192.0.2.7')))
      -- And the directory was told to forget what it has cached of them
      assert_true(flushed >= 4, 'flushed ' .. flushed .. ' times')

      -- They get entries again
      write('logins.map', 'Bob other\n')
      read_maps()
      got, err = ask(instance, { 'u:Bob', 'c:CN=relay' })
      assert_nil(err)
      assert_equal('other', got['u:Bob'])
      assert_nil(got['c:CN=relay'])
    end)
  end)

  test("A list of sources with flags is not lines of the configuration", function()
    with_scratch({
      ['spare_domains.map'] = 'spare.example acme\n',
      ['spare_logins.map'] = 'Bob acme\n',
      ['signed.map'] = 'signed.example acme\n',
    }, function(dir)
      -- A key that is well formed and signs nothing here
      local key = '7con3hnbzg8kowc16n84atmbxhb5e3b75f47o3bn1bfoezs3sfpy'
      local instance = assert(backend_map.configure({
        domains = {
          'fallback+file://' .. dir .. '/spare_domains.map',
          'http://127.0.0.1:1/identity_unit_flagged_domains.map',
        },
        logins = {
          'fallback+file://' .. dir .. '/spare_logins.map',
          'http://127.0.0.1:1/identity_unit_flagged_logins.map',
        },
        -- A signed file with no signature next to it cannot be read
        addresses = { 'sign+key=' .. key .. '+file://' .. dir .. '/signed.map' },
        tenants = { 'sign+key=' .. string.rep('0a', 32) .. ':' .. dir .. '/signed.map' },
      }, new_ctx()))

      local got, err = ask(instance, { 'd:spare.example' })
      assert_nil(got)
      assert_match('the map `domains` was never read', err)

      read_maps()

      -- The spare files were read, the urls have never answered
      got, err = ask(instance, { 'd:spare.example', 'd:nobody.example', 'u:Bob', 'u:bob' })
      assert_nil(err)
      assert_equal('acme', got['d:spare.example'])
      assert_nil(got['d:nobody.example'])
      assert_equal('acme', got['u:Bob'])
      assert_nil(got['u:bob'])

      -- Not found is not what a source that was not read tells
      for _, case in ipairs({ { 'a:user@signed.example', 'addresses' }, { 't:acme', 'tenants' } }) do
        got, err = ask(instance, { case[1] })
        assert_nil(got, case[1])
        assert_match('the map `' .. case[2] .. '` was never read', err)
      end
    end)
  end)

  test("The directory: an unread map fails the lookup and nothing is kept of it", function()
    with_scratch({}, function(dir, write)
      assert(lua_identity.setup(rspamd_config, {
        backends = { {
          type = 'map',
          name = 'files',
          domains = dir .. '/late_domains.map',
          networks = dir .. '/late_networks.map',
          logins = { 'bob acme' },
        } }
      }, { clock = clock }))
      read_maps()

      local got, err = lookup({ 'd:example.com', 'u:bob' })
      assert_nil(got)
      assert_match('the backend `files` has failed: the map `domains` was never read', err)
      -- Not even what the lines of the configuration have told for it
      assert_equal(0, lua_identity.stats().cached)

      -- What can be told at once: nothing, an unread map may have any key
      local entries, unknown = lua_identity.known(task, { 'd:example.com', 'u:bob' })
      assert_nil(next(entries))
      assert_rspamd_table_eq({ expect = { 'd:example.com', 'u:bob' }, actual = unknown })

      -- A question that needs no map which is unread is answered
      got, err = lookup({ 'u:bob' })
      assert_nil(err)
      assert_equal('acme', got['u:bob'].tenant)

      -- The networks are asked with no key, and tell the same
      local entry, ip_err = lua_identity.lookup_ip(task, '192.0.2.7')
      assert_nil(entry)
      assert_match('the backend `files` has failed: the map `networks` was never read', ip_err)

      -- So a scan whose client has an address gets no identity but an error
      local answer
      lua_identity.resolve(task, { lane = 'outbound', login = 'bob', ip = rspamd_ip.from_string('192.0.2.7') },
          function(result)
            answer = result
            return true
          end)
      assert_equal('error', answer.status)
      assert_nil(answer.tenant)

      write('late_domains.map', 'example.com acme\n')
      write('late_networks.map', '192.0.2.0/24 net-tenant\n')
      read_maps()

      got, err = lookup({ 'd:example.com', 'd:nobody.example', 'u:bob' })
      assert_nil(err)
      assert_equal('acme', got['d:example.com'].tenant)
      assert_nil(got['d:nobody.example'])
      entry, ip_err = lua_identity.lookup_ip(task, '192.0.2.7')
      assert_nil(ip_err)
      assert_equal('net-tenant', entry.tenant)

      answer = nil
      lua_identity.resolve(task, { lane = 'outbound', login = 'bob', ip = rspamd_ip.from_string('192.0.2.7') },
          function(result)
            answer = result
            return true
          end)
      assert_equal('resolved', answer.status)
      assert_equal('acme', answer.tenant)
    end)
  end)

  test("The options of a map backend are checked", function()
    local cases = {
      { { type = 'map' }, '^backend `map`: no map is defined' },
      { { type = 'map', domain = '/nonexistent' }, 'backend `map`: unknown option `domain`' },
      { { type = 'map', domains = 42 }, 'backend `map`: `domains` must be a map: a path, an url or a list' },
      { { type = 'map', networks = true }, 'backend `map`: `networks` must be a map: a path, an url or a list' },
      -- Asked for every key by another code than that of maps: never read, never there
      { { type = 'map', domains = { external = true, backend = 'http://127.0.0.1:1/x', method = 'query' } },
        'backend `map`: `domains` cannot be an external map' },
      { { type = 'map', networks = { external = true, cdb = '/nonexistent.cdb' } },
        'backend `map`: `networks` cannot be an external map' },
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
      -- Whole seconds read the same whatever the Lua: floats here, as the
      -- times of the configuration are
      ok, err = setup_redis({ timeout = 2.0 }, nil, 1.0)
      assert_false(ok)
      assert_match('^backend `redis`: `timeout` %(2%) is above identity.timeout %(1%):', err)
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
