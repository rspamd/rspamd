-- lua_identity.resolve: the facts of a task, one lookup in the directory and
-- the answer for the core. The backends are tables of the test.

context("Identity resolver over the directory", function()
  local lua_identity = require "lua_identity"
  local rspamd_task = require "rspamd_task"
  local rspamd_ip = require "rspamd_ip"

  -- The headers name mailboxes of a tenant; no test below may find it there
  local msg = table.concat({
    'From: Boss <boss@acme.example>',
    'To: Boss <boss@acme.example>',
    'Cc: other@acme.example',
    'Reply-To: boss@acme.example',
    'Subject: test',
    'Content-Type: text/plain',
    '',
    'Test.',
    '',
  }, '\r\n')

  local function addr(str)
    local user, domain = str:match('^(.*)@([^@]*)$')

    return { user = user, domain = domain, addr = str }
  end

  local function new_task(rcpts, from)
    local res, task = rspamd_task.load_from_string(msg, rspamd_config)
    assert(res, "failed to load message")
    task:process_message()

    if rcpts then
      local list = {}
      for i, r in ipairs(rcpts) do
        list[i] = addr(r)
      end
      task:set_recipients('smtp', list)
    end

    if from then
      task:set_from('smtp', addr(from))
    end

    return task
  end

  local function fake_backend(data, opts)
    opts = opts or {}
    local b = {
      data = data,
      calls = {},
      waiting = {},
      sync = not opts.async,
      networks = opts.networks,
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

    if opts.networks then
      b.lookup_ip = function(_, ip)
        return b.networks[ip:to_string()]
      end
    end

    return b
  end

  local n_backends = 0

  -- Every argument is a backend, or a backend and the kinds it serves
  local function setup(...)
    local list = {}

    for i, b in ipairs({ ... }) do
      n_backends = n_backends + 1
      local name = 'resolve' .. n_backends
      assert(lua_identity.register_backend(name, b.backend or b))
      list[i] = { type = name, kinds = b.kinds }
    end

    local ok, err = lua_identity.setup(rspamd_config, { backends = list },
        { clock = function() return 1000.0 end, timeout = 0.2 })
    assert(ok, err)
  end

  local function context_of(spec)
    local ctx = { lane = 'inbound', max_rcpts = 64, verify_tenant = false, sync = false, timeout = 0.2 }

    for k, v in pairs(spec or {}) do
      ctx[k] = v
    end

    return ctx
  end

  -- One call of the resolver: the answers that `done` got and whether the
  -- first of them came before the resolver returned
  local function resolve(task, ctx, accept)
    local got = { answers = {} }
    local returned = lua_identity.resolve(task, context_of(ctx), function(result)
      got.answers[#got.answers + 1] = result
      if accept == false then
        return false, 'the identity is sealed already'
      end
      return true
    end)

    got.returned = returned
    got.at_once = #got.answers == 1
    got.result = got.answers[1]

    return got
  end

  local data = {
    ['d:acme.example'] = 'acme',
    ['d:other.example'] = 'other',
    ['d:quiet.example'] = '{"tenant":"acme","flags":["no_addrs"]}',
    ['d:wide.example'] = '{"tenant":"wide","flags":["subdomains"]}',
    ['a:boss@acme.example'] = '{"tenant":"acme","account":"ceo@acme.example","apply":{"subject":"x"}}',
    ['u:bob@acme.example'] = 'acme',
  }

  test("Inbound: one request for all the keys, the answer through done", function()
    local b = fake_backend(data)
    setup(b)

    local task = new_task({ 'Boss+tag@Acme.Example', 'user@sub.wide.example' }, 'x@unknown.example')
    local got = resolve(task)

    assert_nil(got.returned)
    assert_true(got.at_once)
    assert_equal(1, #got.answers)
    assert_equal('cross', got.result.status)
    assert_equal(2, got.result.n_tenants)
    assert_nil(got.result.tenant)
    -- Mailboxes, domains and the parent of the subdomain, in one request
    assert_rspamd_table_eq({
      expect = { 'a:boss+tag@acme.example a:boss@acme.example a:user@sub.wide.example ' ..
          'd:acme.example d:sub.wide.example d:wide.example' },
      actual = b.calls,
    })
    task:destroy()
  end)

  test("Addresses of the message headers are never asked about", function()
    local b = fake_backend(data)
    setup(b)

    -- From, To, Cc and Reply-To are of a tenant, the envelope is not
    local task = new_task({ 'stranger@unknown.example' }, 'sender@nowhere.example')
    local got = resolve(task)

    assert_equal('unresolved', got.result.status)
    assert_nil(got.result.tenant)
    assert_nil(got.result.account)
    assert_rspamd_table_eq({
      expect = { 'a:stranger@unknown.example d:unknown.example' },
      actual = b.calls,
    })

    -- Outbound with no credential: nothing to ask at all, and nobody
    got = resolve(task, { lane = 'outbound' })
    assert_equal('unresolved', got.result.status)
    assert_equal('d:nowhere.example', b.calls[2])
    task:destroy()

    -- No envelope at all: the recipients of the headers do not stand in
    task = new_task()
    got = resolve(task)
    assert_equal('unresolved', got.result.status)
    assert_equal(2, #b.calls)
    task:destroy()
  end)

  test("A rewritten recipient: the address that was received counts", function()
    local b = fake_backend(data)
    setup(b)

    local task = new_task({ 'boss@acme.example' })
    -- What an alias rewrite does: the new address, the old one kept
    assert_true(task:set_recipients('smtp', { addr('target@other.example') }, 'alias'))
    local got = resolve(task)

    assert_equal('resolved', got.result.status)
    assert_equal('acme', got.result.tenant)
    assert_equal('ceo@acme.example', got.result.account)
    assert_equal('rcpt_addr', got.result.source)
    task:destroy()
  end)

  test("Outbound: the login, and the sender of another tenant", function()
    local b = fake_backend(data)
    setup(b)

    local task = new_task({ 'boss@acme.example' }, 'news@other.example')
    local got = resolve(task, { lane = 'outbound', login = 'Bob@Acme.Example',
                                connector = { name = 'msa', auth_canon = 'lower' } })

    assert_equal('resolved', got.result.status)
    assert_equal('acme', got.result.tenant)
    assert_equal('auth', got.result.source)
    assert_equal('bob@acme.example', got.result.account)
    assert_rspamd_table_eq({ expect = { 'sender_mismatch' }, actual = got.result.flags })
    -- The recipient is not among the keys
    assert_rspamd_table_eq({ expect = { 'd:other.example u:bob@acme.example' }, actual = b.calls })
    task:destroy()
  end)

  test("Outbound: the network of the client, from memory", function()
    local b = fake_backend(data, { networks = { ['192.0.2.1'] = 'acme', ['192.0.2.2'] = 'other' } })
    setup(b)

    local task = new_task({ 'x@unknown.example' }, 'news@acme.example')
    local got = resolve(task, { lane = 'outbound', ip = rspamd_ip.from_string('192.0.2.1') })

    assert_equal('resolved', got.result.status)
    assert_equal('acme', got.result.tenant)
    assert_equal('ip_sender', got.result.source)

    -- The network of another tenant with the same sender
    got = resolve(task, { lane = 'outbound', ip = rspamd_ip.from_string('192.0.2.2') })
    assert_equal('unresolved', got.result.status)

    -- An address that the core has not passed is not looked for in the task
    task:set_from_ip('192.0.2.1')
    got = resolve(task, { lane = 'outbound' })
    assert_equal('unresolved', got.result.status)
    task:destroy()
  end)

  test("The null sender of a task", function()
    local b = fake_backend(data, { networks = { ['192.0.2.1'] = '{"tenant":"acme","flags":["exclusive"]}',
                                                ['192.0.2.2'] = 'acme' } })
    setup(b)

    local task = new_task({ 'x@unknown.example' })
    local got = resolve(task, { lane = 'outbound', ip = rspamd_ip.from_string('192.0.2.1') })
    assert_equal('resolved', got.result.status)
    assert_equal('ip_sender', got.result.source)

    got = resolve(task, { lane = 'outbound', ip = rspamd_ip.from_string('192.0.2.2') })
    assert_equal('unresolved', got.result.status)
    task:destroy()
  end)

  test("The networks are asked only for a scan that can use them", function()
    local b = fake_backend(data, { networks = { ['192.0.2.1'] = 'acme' } })
    local asked = 0
    local memory = b.lookup_ip

    -- Networks that cannot tell anything, as a map that was never read
    b.lookup_ip = function(...)
      asked = asked + 1

      if b.ip_fail then
        error(b.ip_fail, 0)
      end

      return memory(...)
    end
    setup(b)
    b.ip_fail = 'the map `networks` was never read'

    local ip = rspamd_ip.from_string('192.0.2.1')

    -- Inbound: the recipients decide, the client has no say
    local task = new_task({ 'boss@acme.example' }, 'news@acme.example')
    local got = resolve(task, { lane = 'inbound', ip = ip })
    assert_equal('resolved', got.result.status)
    assert_equal('acme', got.result.tenant)
    assert_equal(0, asked)

    -- A lane that is not known resolves nothing, and asks nothing
    got = resolve(task, { lane = 'unknown', ip = ip })
    assert_equal('unresolved', got.result.status)
    assert_equal(0, asked)

    -- An asserted tenant, of the request or of the connector
    got = resolve(task, { lane = 'outbound', ip = ip, asserted = { tenant = 'acme' } })
    assert_equal('resolved', got.result.status)
    assert_equal('asserted', got.result.source)
    got = resolve(task, { lane = 'outbound', ip = ip, connector = { name = 'static', tenant = 'acme' } })
    assert_equal('resolved', got.result.status)
    assert_equal('connector', got.result.source)
    assert_equal(0, asked)

    -- Outbound with nothing asserted: the rules come to the network, so
    -- networks that cannot answer are a failure of the directory
    got = resolve(task, { lane = 'outbound', ip = ip })
    assert_equal(1, asked)
    assert_equal('error', got.result.status)
    assert_equal('outbound', got.result.lane)
    assert_nil(got.result.tenant)

    b.ip_fail = nil
    got = resolve(task, { lane = 'outbound', ip = ip })
    assert_equal(2, asked)
    assert_equal('resolved', got.result.status)
    assert_equal('ip_sender', got.result.source)
    task:destroy()
  end)

  test("A backend that fails: the status is error, not unresolved", function()
    local b = fake_backend(data)
    setup(b)
    b.fail = 'connection refused'

    local task = new_task({ 'boss@acme.example' })
    local got = resolve(task)

    assert_equal(1, #got.answers)
    assert_equal('error', got.result.status)
    assert_equal('inbound', got.result.lane)
    assert_nil(got.result.tenant)
    assert_nil(got.result.account)

    -- Nothing of the failure is remembered
    b.fail = nil
    got = resolve(task)
    assert_equal('resolved', got.result.status)
    assert_equal('acme', got.result.tenant)
    task:destroy()
  end)

  test("A backend that has to be waited for", function()
    local b = fake_backend(data, { async = true })
    setup(b)

    local task = new_task({ 'boss@acme.example' })
    local got = resolve(task)

    -- Nothing is answered until the backend is
    assert_nil(got.returned)
    assert_equal(0, #got.answers)
    assert_equal(1, #b.waiting)
    table.remove(b.waiting, 1)()
    assert_equal(1, #got.answers)
    assert_equal('resolved', got.answers[1].status)
    assert_equal('acme', got.answers[1].tenant)

    -- A task that cannot wait gets an error at once
    local other = new_task({ 'user@other.example' })
    got = resolve(other, { sync = true })
    assert_true(got.at_once)
    assert_equal('error', got.result.status)
    assert_equal(0, #b.waiting)

    -- What the cache has is told to it all the same
    got = resolve(task, { sync = true })
    assert_true(got.at_once)
    assert_equal('resolved', got.result.status)
    task:destroy()
    other:destroy()
  end)

  test("no_addrs that is known saves the mailbox keys", function()
    -- Domains in memory, mailboxes behind a backend that has to be waited for
    local domains = fake_backend(data)
    local mailboxes = fake_backend({ ['a:one@quiet.example'] = 'other' }, { async = true })
    setup({ backend = domains, kinds = { 'domain' } }, { backend = mailboxes, kinds = { 'address' } })

    local task = new_task({ 'one@quiet.example', 'two@quiet.example' })
    local got = resolve(task)

    -- Nobody was waited for, and what the mailbox backend has changes nothing
    assert_true(got.at_once)
    assert_equal('resolved', got.result.status)
    assert_equal('acme', got.result.tenant)
    assert_equal('rcpt_domain', got.result.source)
    assert_equal(0, #mailboxes.calls)
    assert_rspamd_table_eq({ expect = { 'd:quiet.example' }, actual = domains.calls })
    task:destroy()

    -- Under a domain without the flag the mailboxes are asked about
    task = new_task({ 'boss@acme.example' })
    got = resolve(task)
    assert_equal(0, #got.answers)
    assert_rspamd_table_eq({ expect = { 'a:boss@acme.example' }, actual = mailboxes.calls })
    table.remove(mailboxes.waiting, 1)()
    assert_equal('resolved', got.answers[1].status)
    task:destroy()

    -- One backend for everything that has to be waited for: the first scan
    -- asks about all, the next one knows the flag from the cache
    local all = fake_backend(data, { async = true })
    setup(all)
    task = new_task({ 'one@quiet.example' })
    got = resolve(task)
    assert_rspamd_table_eq({ expect = { 'a:one@quiet.example d:quiet.example' }, actual = all.calls })
    table.remove(all.waiting, 1)()
    assert_equal('resolved', got.answers[1].status)
    task:destroy()

    task = new_task({ 'three@quiet.example', 'four@quiet.example' })
    got = resolve(task)
    assert_true(got.at_once)
    assert_equal('resolved', got.result.status)
    assert_equal('acme', got.result.tenant)
    assert_equal(1, #all.calls)
    task:destroy()
  end)

  test("A revision change replans mailboxes omitted by cached no_addrs", function()
    local all = fake_backend({
      ['d:quiet.example'] = data['d:quiet.example'],
      ['d:acme.example'] = 'acme',
    }, { async = true })
    all.rev = '1'
    setup(all)
    local task = new_task({ 'one@quiet.example' })
    local got = resolve(task)
    table.remove(all.waiting, 1)()
    assert_equal('acme', got.answers[1].tenant)
    task:destroy()

    all.rev = '2'
    all.data['d:quiet.example'] = 'acme'
    all.data['a:two@quiet.example'] = 'other'
    task = new_task({ 'two@quiet.example', 'one@acme.example' })
    got = resolve(task)
    table.remove(all.waiting, 1)()
    assert_equal(0, #got.answers)
    assert_match('a:two@quiet%.example', all.calls[#all.calls])
    table.remove(all.waiting, 1)()
    assert_equal(1, #got.answers)
    assert_equal('ambiguous', got.answers[1].status)
    task:destroy()
  end)

  test("Hooks get what was decided, after the core has taken it", function()
    local b = fake_backend(data)
    setup(b)

    local seen = {}
    lua_identity.add_hook(function(task, result, evidence)
      seen[#seen + 1] = { task = task, result = result, evidence = evidence }
    end)
    -- A hook that fails harms nobody
    lua_identity.add_hook(function()
      error('a broken hook')
    end)

    local task = new_task({ 'boss@acme.example' })
    local got = resolve(task)

    assert_equal('resolved', got.result.status)
    assert_equal(1, #seen)
    assert_equal(got.result, seen[1].result)
    assert_equal('inbound', seen[1].evidence.rule)
    assert_equal('a:boss@acme.example', seen[1].evidence.key)
    -- The settings of the entry, for the settings code to collect
    assert_equal(1, #seen[1].evidence.layers)
    assert_equal('a', seen[1].evidence.layers[1].kind)
    assert_equal('x', seen[1].evidence.layers[1].apply.subject)

    -- An answer that the core refuses (the timeout was first) reaches nobody
    got = resolve(task, nil, false)
    assert_equal(1, #got.answers)
    assert_equal(1, #seen)

    -- An error is told as well
    b.fail = 'down'
    local other = new_task({ 'user@other.example' })
    got = resolve(other)
    assert_equal('error', got.result.status)
    assert_equal(2, #seen)
    assert_equal('error', seen[2].result.status)
    assert_equal('string', type(seen[2].evidence.error))
    task:destroy()
    other:destroy()
  end)

  test("No directory: the implicit identity, at once", function()
    lua_identity.reset()

    local task = new_task({ 'First.Last+tag@GMail.com', 'second@acme.example' })
    local got = resolve(task)

    assert_true(got.at_once)
    assert_equal('implicit', got.result.status)
    assert_equal('implicit', got.result.source)
    assert_equal('firstlast@gmail.com', got.result.account)
    assert_nil(got.result.tenant)

    got = resolve(task, { lane = 'outbound', login = 'Bob+x@Example.com' })
    assert_equal('implicit', got.result.status)
    assert_equal('bob@example.com', got.result.account)

    got = resolve(task, { asserted = { tenant = 'acme', account = 'told' } })
    assert_equal('resolved', got.result.status)
    assert_equal('acme', got.result.tenant)
    assert_equal('asserted', got.result.source)
    assert_equal('told', got.result.account)
    task:destroy()
  end)
end)
