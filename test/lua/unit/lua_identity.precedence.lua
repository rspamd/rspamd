-- The precedence rules of the scan identity (lua_identity.decide): every
-- case is a table of facts and the identity that must come of them, with one
-- directory for all of them.

context("Identity precedence rules", function()
  local lua_identity = require "lua_identity"
  local values = require "lua_identity.values"
  local keys = require "lua_identity.keys"

  -- The operator's own fold, in place of the `identity` section
  local canon = { equivalent_domains = { ['alias.example'] = 'acme.example' } }

  local raw_directory = {
    -- Domains
    ['d:acme.example'] = 'acme',
    ['d:acme-two.example'] = 'acme',
    ['d:other.example'] = 'other',
    ['d:wide.example'] = { tenant = 'wide', flags = { 'subdomains' } },
    ['d:narrow.example'] = 'narrow',
    ['d:quiet.example'] = { tenant = 'acme', flags = { 'no_addrs' } },
    ['d:closed.example'] = { tenant = 'acme', flags = { 'disabled' } },
    ['d:contested.example'] = { tenant = 'acme', flags = { 'ambiguous' } },
    ['d:broken.example'] = 'Not A Tenant',
    ['d:catchall.example'] = { tenant = 'acme', account = 'postmaster@catchall.example' },
    -- A subdomain that says something and names nobody
    ['d:silent.wide.example'] = { flags = { 'no_addrs' } },
    -- Mailboxes
    ['a:boss@acme.example'] = { tenant = 'acme', account = 'ceo@acme.example' },
    ['a:boss+private@acme.example'] = { tenant = 'acme', account = 'private@acme.example' },
    ['a:sales@acme.example'] = { account = 'bob@acme.example' },
    ['a:mole@acme.example'] = 'other',
    ['a:someone@gmail.com'] = 'acme',
    ['a:left@acme.example'] = { tenant = 'acme', flags = { 'disabled' } },
    ['a:twice@acme.example'] = { tenant = 'acme', flags = { 'ambiguous' } },
    ['a:hidden@quiet.example'] = 'other',
    ['a:deep@silent.wide.example'] = 'other',
    -- Credentials
    ['u:bob@acme.example'] = { tenant = 'acme', account = 'robert@acme.example' },
    ['u:svc'] = 'acme',
    ['u:Exact'] = 'acme',
    ['u:eve@other.example'] = 'other',
    ['u:gone@acme.example'] = { tenant = 'acme', flags = { 'disabled' } },
    ['u:odd@acme.example'] = { tenant = 'acme', flags = { 'ambiguous' } },
    ['u:nick@acme.example'] = { account = 'nicholas@acme.example' },
    ['c:CN=relay,O=Acme'] = 'acme',
    ['c:CN=named,O=Acme'] = { tenant = 'acme', account = 'relay@acme.example' },
    ['c:CN=relay,O=Other'] = 'other',
    -- Tenants
    ['t:acme'] = 'acme',
    ['t:frozen'] = { flags = { 'disabled' } },
    ['t:murky'] = { flags = { 'ambiguous' } },
  }

  local directory = {}

  for key, raw in pairs(raw_directory) do
    local kind, value = keys.split(key)
    local entry, why = values.parse(kind, value, raw)
    directory[key] = entry or values.invalid(why)
  end

  local function network(raw)
    return assert(values.parse('ip', '192.0.2.1', raw))
  end

  local all_trust = { identity = true, user = true, ip = true, deliver_to = true }

  local function facts_of(spec)
    local facts = { directory = true, trust = all_trust, max_rcpts = 64, canon = canon, lane = 'inbound' }

    for k, v in pairs(spec) do
      facts[k] = v
    end

    return facts
  end

  local function flags_of(result)
    local list = {}

    for _, name in ipairs(result.flags or {}) do
      list[#list + 1] = name
    end

    table.sort(list)

    return table.concat(list, ',')
  end

  local function summary(result)
    return string.format('status=%s tenant=%s account=%s source=%s flags=%s tenants=%s unowned=%s',
        result.status, result.tenant or '-', result.account or '-', result.source,
        flags_of(result), result.n_tenants or 0, result.n_unowned or 0)
  end

  local function expectation(e)
    return string.format('status=%s tenant=%s account=%s source=%s flags=%s tenants=%s unowned=%s',
        e.status, e.tenant or '-', e.account or '-', e.source or 'none',
        e.flags or '', e.n_tenants or 0, e.n_unowned or 0)
  end

  -- The assertions of the framework exist inside the tests only
  local function same(expected, actual, name)
    if expected ~= actual then
      error(string.format('%s:\n  expected: %s\n  actual:   %s', name, tostring(expected),
          tostring(actual)), 2)
    end
  end

  -- The rules see the whole directory here. What they are given in a scan
  -- is only what `plan` has asked for: the answer must be the same.
  local function check(name, spec, expect)
    local facts = facts_of(spec)
    local result, evidence = lua_identity.decide(facts, directory)

    same(expectation(expect), summary(result), name)
    same(facts.lane, result.lane, name .. ': the lane is not touched')
    same('table', type(evidence.layers), name)

    local case = lua_identity.prepare(facts)
    local asked = {}

    for _, key in ipairs(lua_identity.plan(case)) do
      asked[key] = directory[key]
    end

    same(summary(result), summary((lua_identity.decide(case, asked))),
        name .. ': with the planned keys only')

    return result, evidence
  end

  local function run(cases)
    for _, c in ipairs(cases) do
      check(c[1], c[2], c[3])
    end

    return #cases
  end

  test("Asserted: a tenant of a trusted source or of the connector", function()
    assert_equal(7, run({
      { 'a trusted assertion; the recipients of another tenant take no part',
        { asserted = { tenant = 'acme' }, rcpts = { 'user@other.example', 'x@narrow.example' } },
        { status = 'resolved', tenant = 'acme', source = 'asserted', flags = 'authoritative' } },
      { 'a tenant that the directory does not know is fine without verify_tenant',
        { asserted = { tenant = 'newcomer' }, rcpts = { 'user@unknown.example' } },
        { status = 'resolved', tenant = 'newcomer', source = 'asserted', flags = 'authoritative',
          account = 'user@unknown.example' } },
      { 'the tenant of the connector',
        { connector = { name = 'acme', tenant = 'acme' }, lane = 'outbound' },
        { status = 'resolved', tenant = 'acme', source = 'connector', flags = 'authoritative' } },
      { 'the connector and the assertion agree',
        { connector = { tenant = 'acme' }, asserted = { tenant = 'acme' } },
        { status = 'resolved', tenant = 'acme', source = 'connector', flags = 'authoritative' } },
      { 'the connector and the assertion disagree',
        { connector = { tenant = 'acme' }, asserted = { tenant = 'other' } },
        { status = 'ambiguous' } },
      { 'an assertion of a source that may not assert is not there',
        { asserted = { tenant = 'acme', account = 'x@acme.example' }, rcpts = { 'user@other.example' },
          trust = { user = true, ip = true, deliver_to = true } },
        { status = 'resolved', tenant = 'other', source = 'rcpt_domain', account = 'user@other.example',
          n_tenants = 1 } },
      { 'a tenant id that is none',
        { asserted = { tenant = 'Not A Tenant' } },
        { status = 'ambiguous' } },
    }))
  end)

  test("Asserted: verify_tenant and the flags of the tenant entry", function()
    assert_equal(5, run({
      { 'verify_tenant: the tenant is in the directory',
        { asserted = { tenant = 'acme' }, verify_tenant = true },
        { status = 'resolved', tenant = 'acme', source = 'asserted', flags = 'authoritative' } },
      { 'verify_tenant: the tenant is not in the directory',
        { asserted = { tenant = 'newcomer' }, verify_tenant = true },
        { status = 'ambiguous' } },
      { 'verify_tenant holds for the tenant of a connector too',
        { connector = { tenant = 'newcomer' }, verify_tenant = true },
        { status = 'ambiguous' } },
      { 'a disabled tenant',
        { asserted = { tenant = 'frozen' } },
        { status = 'resolved', tenant = 'frozen', source = 'asserted', flags = 'authoritative,disabled' } },
      { 'an ambiguous tenant entry',
        { asserted = { tenant = 'murky' } },
        { status = 'ambiguous' } },
    }))
  end)

  test("Asserted: the account", function()
    assert_equal(14, run({
      { 'the asserted account, whatever the recipients are',
        { asserted = { tenant = 'acme', account = 'api-user' }, rcpts = { 'a@other.example', 'b@other.example' } },
        { status = 'resolved', tenant = 'acme', source = 'asserted', flags = 'authoritative',
          account = 'api-user' } },
      { 'inbound: the recipient in its canonical form',
        { asserted = { tenant = 'acme' }, rcpts = { 'Some.One+tag@Acme.Example' } },
        { status = 'resolved', tenant = 'acme', source = 'asserted', flags = 'authoritative',
          account = 'some.one@acme.example' } },
      { 'inbound: the account of the mailbox entry',
        { asserted = { tenant = 'acme' }, rcpts = { 'boss@acme.example' } },
        { status = 'resolved', tenant = 'acme', source = 'asserted', flags = 'authoritative',
          account = 'ceo@acme.example' } },
      { 'inbound: a recipient of another tenant gives no account',
        { asserted = { tenant = 'acme' }, rcpts = { 'user@other.example' } },
        { status = 'resolved', tenant = 'acme', source = 'asserted', flags = 'authoritative' } },
      { 'inbound: a mailbox that the directory gives to another tenant gives no account',
        { asserted = { tenant = 'other' }, rcpts = { 'boss@acme.example' } },
        { status = 'resolved', tenant = 'other', source = 'asserted', flags = 'authoritative' } },
      { 'inbound: a contested recipient gives no account',
        { asserted = { tenant = 'acme' }, rcpts = { 'user@contested.example' } },
        { status = 'resolved', tenant = 'acme', source = 'asserted', flags = 'authoritative' } },
      { 'inbound: two accounts',
        { asserted = { tenant = 'acme' }, rcpts = { 'a@acme.example', 'b@acme.example' } },
        { status = 'resolved', tenant = 'acme', source = 'asserted', flags = 'authoritative,multi_account' } },
      { 'inbound: Deliver-To goes first for one recipient',
        { asserted = { tenant = 'acme' }, rcpts = { 'list@acme.example' }, deliver_to = 'Member@acme.example' },
        { status = 'resolved', tenant = 'acme', source = 'asserted', flags = 'authoritative',
          account = 'member@acme.example' } },
      { 'outbound: the canonical login',
        { asserted = { tenant = 'acme' }, lane = 'outbound', login = 'Joe+imap@Acme.Example',
          rcpts = { 'user@other.example' } },
        { status = 'resolved', tenant = 'acme', source = 'asserted', flags = 'authoritative',
          account = 'joe@acme.example' } },
      { 'outbound: the account of the login entry',
        { asserted = { tenant = 'acme' }, lane = 'outbound', login = 'bob@acme.example' },
        { status = 'resolved', tenant = 'acme', source = 'asserted', flags = 'authoritative',
          account = 'robert@acme.example' } },
      { 'outbound: a login that belongs to another tenant gives no account',
        { asserted = { tenant = 'acme' }, lane = 'outbound', login = 'eve@other.example' },
        { status = 'resolved', tenant = 'acme', source = 'asserted', flags = 'authoritative' } },
      { 'outbound: a login in a domain of another tenant gives no account',
        { asserted = { tenant = 'acme' }, lane = 'outbound', login = 'new@other.example' },
        { status = 'resolved', tenant = 'acme', source = 'asserted', flags = 'authoritative' } },
      { 'outbound: a login that is no mailbox',
        { asserted = { tenant = 'acme' }, lane = 'outbound', login = 'Robot-7' },
        { status = 'resolved', tenant = 'acme', source = 'asserted', flags = 'authoritative',
          account = 'robot-7' } },
      { 'outbound: a sender of a domain of another tenant is told',
        { asserted = { tenant = 'acme' }, lane = 'outbound', sender = 'news@other.example' },
        { status = 'resolved', tenant = 'acme', source = 'asserted', flags = 'authoritative,sender_mismatch' } },
    }))
  end)

  test("Outbound 1: the certificate", function()
    assert_equal(5, run({
      { 'a certificate subject',
        { lane = 'outbound', cert_subject = 'CN=relay,O=Acme' },
        { status = 'resolved', tenant = 'acme', source = 'cert' } },
      { 'it goes before the login',
        { lane = 'outbound', cert_subject = 'CN=relay,O=Other', login = 'bob@acme.example' },
        { status = 'resolved', tenant = 'other', source = 'cert', account = 'bob@acme.example' } },
      { 'the account of its entry',
        { lane = 'outbound', cert_subject = 'CN=named,O=Acme', login = 'joe@acme.example' },
        { status = 'resolved', tenant = 'acme', source = 'cert', account = 'relay@acme.example' } },
      { 'the subject is compared as it is',
        { lane = 'outbound', cert_subject = 'cn=relay,o=acme' },
        { status = 'unresolved' } },
      { 'a subject that nobody has: the login is next',
        { lane = 'outbound', cert_subject = 'CN=stranger', login = 'svc' },
        { status = 'resolved', tenant = 'acme', source = 'auth', account = 'svc' } },
    }))
  end)

  test("Outbound 2: the login", function()
    assert_equal(7, run({
      { 'a login with an entry; the recipients of another tenant take no part',
        { lane = 'outbound', login = 'Bob@Acme.Example', rcpts = { 'user@other.example' } },
        { status = 'resolved', tenant = 'acme', source = 'auth', account = 'robert@acme.example' } },
      { 'a login that is no mailbox',
        { lane = 'outbound', login = 'SVC' },
        { status = 'resolved', tenant = 'acme', source = 'auth', account = 'svc' } },
      { 'auth_canon = exact: the login as it is',
        { lane = 'outbound', login = 'Exact', connector = { auth_canon = 'exact' } },
        { status = 'resolved', tenant = 'acme', source = 'auth', account = 'Exact' } },
      { 'auth_canon = exact: another case is another login',
        { lane = 'outbound', login = 'SVC', connector = { auth_canon = 'exact' } },
        { status = 'unresolved' } },
      { 'a disabled login',
        { lane = 'outbound', login = 'gone@acme.example' },
        { status = 'resolved', tenant = 'acme', source = 'auth', account = 'gone@acme.example',
          flags = 'disabled' } },
      { 'an ambiguous login',
        { lane = 'outbound', login = 'odd@acme.example' },
        { status = 'ambiguous' } },
      { 'a login of a source that is not trusted for it is not there',
        { lane = 'outbound', login = 'bob@acme.example', trust = { ip = true } },
        { status = 'unresolved' } },
    }))
  end)

  test("Outbound 3: the domain of the login, only with auth_domain", function()
    assert_equal(7, run({
      { 'without auth_domain the domain says nothing',
        { lane = 'outbound', login = 'new@acme.example' },
        { status = 'unresolved' } },
      { 'with auth_domain',
        { lane = 'outbound', login = 'New+x@Acme.Example', connector = { auth_domain = true } },
        { status = 'resolved', tenant = 'acme', source = 'auth_domain', account = 'new@acme.example' } },
      { 'the login entry goes first',
        { lane = 'outbound', login = 'eve@other.example', connector = { auth_domain = true } },
        { status = 'resolved', tenant = 'other', source = 'auth', account = 'eve@other.example' } },
      { 'an entry with no tenant gives the account, the domain gives the tenant',
        { lane = 'outbound', login = 'nick@acme.example', connector = { auth_domain = true } },
        { status = 'resolved', tenant = 'acme', source = 'auth_domain', account = 'nicholas@acme.example' } },
      { 'the equivalent domain and a parent with subdomains',
        { lane = 'outbound', login = 'joe@mail.wide.example', connector = { auth_domain = true } },
        { status = 'resolved', tenant = 'wide', source = 'auth_domain', account = 'joe@mail.wide.example' } },
      { 'a login that is no mailbox has no domain',
        { lane = 'outbound', login = 'nobody', connector = { auth_domain = true } },
        { status = 'unresolved' } },
      { 'a contested domain',
        { lane = 'outbound', login = 'joe@contested.example', connector = { auth_domain = true } },
        { status = 'ambiguous' } },
    }))
  end)

  test("Outbound 4: the network of the client with the domain of the sender", function()
    local acme_net = network('acme')
    local exclusive = network({ tenant = 'acme', flags = { 'exclusive' } })

    assert_equal(12, run({
      { 'the network and the domain of the sender have one owner',
        { lane = 'outbound', ip = acme_net, sender = 'News@Acme.Example' },
        { status = 'resolved', tenant = 'acme', source = 'ip_sender' } },
      { 'a sender of a domain of another tenant: nobody',
        { lane = 'outbound', ip = acme_net, sender = 'news@other.example' },
        { status = 'unresolved' } },
      { 'a sender of a domain that nobody owns: nobody',
        { lane = 'outbound', ip = acme_net, sender = 'news@unknown.example' },
        { status = 'unresolved' } },
      { 'the network alone is not enough, whoever the recipients are',
        { lane = 'outbound', ip = acme_net, sender = 'x@unknown.example', rcpts = { 'user@acme.example' } },
        { status = 'unresolved' } },
      { 'the null sender from a shared network: nobody',
        { lane = 'outbound', ip = acme_net },
        { status = 'unresolved' } },
      { 'the null sender, written as an empty address',
        { lane = 'outbound', ip = acme_net, sender = { user = '', domain = '', addr = '' } },
        { status = 'unresolved' } },
      { 'the null sender from an exclusive network',
        { lane = 'outbound', ip = exclusive },
        { status = 'resolved', tenant = 'acme', source = 'ip_sender' } },
      { 'exclusive does not excuse a sender of another tenant',
        { lane = 'outbound', ip = exclusive, sender = 'news@other.example' },
        { status = 'unresolved' } },
      { 'an address that the source may not tell is not there',
        { lane = 'outbound', ip = acme_net, sender = 'news@acme.example', trust = { user = true } },
        { status = 'unresolved' } },
      { 'a contested network',
        { lane = 'outbound', ip = network({ tenant = 'acme', flags = { 'ambiguous' } }),
          sender = 'news@acme.example' },
        { status = 'ambiguous' } },
      { 'a login goes before the network',
        { lane = 'outbound', ip = network('other'), sender = 'news@other.example', login = 'svc' },
        { status = 'resolved', tenant = 'acme', source = 'auth', account = 'svc',
          flags = 'sender_mismatch' } },
      { 'a login with no entry: the network decides and the login is the account',
        { lane = 'outbound', ip = acme_net, sender = 'news@acme.example', login = 'new@acme.example' },
        { status = 'resolved', tenant = 'acme', source = 'ip_sender', account = 'new@acme.example' } },
    }))
  end)

  test("Outbound 4: who can use the network of the client", function()
    local precedence = require "lua_identity.precedence"
    local trusted = { ip = true, identity = true }
    local cases = {
      { true, { lane = 'outbound', directory = true, trust = trusted } },
      { true, { lane = 'outbound', directory = true, trust = trusted, connector = { name = 'msa' } } },
      -- An assertion from a source that is not trusted for it is no claim
      { true, { lane = 'outbound', directory = true, trust = { ip = true }, asserted = { tenant = 'acme' } } },
      { false, { lane = 'inbound', directory = true, trust = trusted } },
      { false, { lane = 'unknown', directory = true, trust = trusted } },
      { false, { directory = true, trust = trusted } },
      { false, { lane = 'outbound', trust = trusted } },
      { false, { lane = 'outbound', directory = true } },
      { false, { lane = 'outbound', directory = true, trust = { identity = true } } },
      { false, { lane = 'outbound', directory = true, trust = trusted, asserted = { tenant = 'acme' } } },
      { false, { lane = 'outbound', directory = true, trust = trusted,
                 connector = { name = 'static', tenant = 'acme' } } },
      -- An account alone asserts no tenant
      { true, { lane = 'outbound', directory = true, trust = trusted,
                asserted = { account = 'bob@acme.example' } } },
    }

    for i, case in ipairs(cases) do
      assert_equal(case[1], precedence.uses_network(case[2]), 'case ' .. i)
    end
  end)

  test("Outbound 5: nobody, and the sender that belongs to somebody else", function()
    assert_equal(6, run({
      { 'no credential at all; recipients and their owners are not looked at',
        { lane = 'outbound', rcpts = { 'boss@acme.example' }, deliver_to = 'boss@acme.example',
          sender = 'boss@acme.example' },
        { status = 'unresolved' } },
      { 'SENDER_MISMATCH: the domain of the sender has another owner',
        { lane = 'outbound', login = 'bob@acme.example', sender = 'ceo@other.example' },
        { status = 'resolved', tenant = 'acme', source = 'auth', account = 'robert@acme.example',
          flags = 'sender_mismatch' } },
      { 'a sender of the same tenant, in another of its domains',
        { lane = 'outbound', login = 'bob@acme.example', sender = 'bob@acme-two.example' },
        { status = 'resolved', tenant = 'acme', source = 'auth', account = 'robert@acme.example' } },
      { 'a sender of a domain that nobody owns',
        { lane = 'outbound', login = 'bob@acme.example', sender = 'bob@gmail.com' },
        { status = 'resolved', tenant = 'acme', source = 'auth', account = 'robert@acme.example' } },
      { 'the null sender',
        { lane = 'outbound', login = 'bob@acme.example', sender = '' },
        { status = 'resolved', tenant = 'acme', source = 'auth', account = 'robert@acme.example' } },
      { 'a sender in a subdomain of another tenant',
        { lane = 'outbound', cert_subject = 'CN=relay,O=Acme', sender = 'x@deep.wide.example' },
        { status = 'resolved', tenant = 'acme', source = 'cert', flags = 'sender_mismatch' } },
    }))
  end)

  test("Inbound 1: Deliver-To", function()
    assert_equal(7, run({
      { 'the only candidate when there is one recipient',
        { rcpts = { 'list@other.example' }, deliver_to = 'Boss@Acme.Example' },
        { status = 'resolved', tenant = 'acme', source = 'deliver_to', account = 'ceo@acme.example',
          n_tenants = 1 } },
      { 'and when there is none',
        { deliver_to = 'user@other.example' },
        { status = 'resolved', tenant = 'other', source = 'deliver_to', account = 'user@other.example',
          n_tenants = 1 } },
      { 'with several recipients it says nothing',
        { rcpts = { 'a@other.example', 'b@acme.example' }, deliver_to = 'boss@acme.example' },
        { status = 'cross', n_tenants = 2 } },
      { 'unless the connector has per_recipient',
        { rcpts = { 'a@other.example', 'b@acme.example' }, deliver_to = 'boss@acme.example',
          connector = { per_recipient = true } },
        { status = 'resolved', tenant = 'acme', source = 'deliver_to', account = 'ceo@acme.example',
          n_tenants = 1 } },
      { 'one recipient written twice is one recipient',
        { rcpts = { 'a@other.example', 'A@Other.Example' }, deliver_to = 'boss@acme.example' },
        { status = 'resolved', tenant = 'acme', source = 'deliver_to', account = 'ceo@acme.example',
          n_tenants = 1 } },
      { 'from a source that is not trusted for it, it is not there',
        { rcpts = { 'user@other.example' }, deliver_to = 'boss@acme.example',
          trust = { identity = true, user = true, ip = true } },
        { status = 'resolved', tenant = 'other', source = 'rcpt_domain', account = 'user@other.example',
          n_tenants = 1 } },
      { 'a Deliver-To with no owner',
        { rcpts = { 'user@acme.example' }, deliver_to = 'x@unknown.example' },
        { status = 'unresolved', n_unowned = 1 } },
    }))
  end)

  test("Inbound 2: the most specific entry of a recipient", function()
    assert_equal(14, run({
      { 'the address as it came',
        { rcpts = { 'Boss+Private@Acme.Example' } },
        { status = 'resolved', tenant = 'acme', source = 'rcpt_addr', account = 'private@acme.example',
          n_tenants = 1 } },
      { 'its canonical form',
        { rcpts = { 'boss+other@acme.example' } },
        { status = 'resolved', tenant = 'acme', source = 'rcpt_addr', account = 'ceo@acme.example',
          n_tenants = 1 } },
      { 'the domain as it came',
        { rcpts = { 'Any.One+tag@ACME.example' } },
        { status = 'resolved', tenant = 'acme', source = 'rcpt_domain', account = 'any.one@acme.example',
          n_tenants = 1 } },
      { 'the equivalent domain of the operator',
        { rcpts = { 'any@alias.example' } },
        { status = 'resolved', tenant = 'acme', source = 'rcpt_domain', account = 'any@acme.example',
          n_tenants = 1 } },
      { 'a mailbox entry through the equivalent domain',
        { rcpts = { 'boss@alias.example' } },
        { status = 'resolved', tenant = 'acme', source = 'rcpt_addr', account = 'ceo@acme.example',
          n_tenants = 1 } },
      { 'a parent domain with subdomains',
        { rcpts = { 'user@a.b.wide.example' } },
        { status = 'resolved', tenant = 'wide', source = 'rcpt_domain', account = 'user@a.b.wide.example',
          n_tenants = 1 } },
      { 'a parent domain without the flag covers nothing',
        { rcpts = { 'user@sub.narrow.example' } },
        { status = 'unresolved', n_unowned = 1 } },
      { 'a mailbox entry under a domain that nobody owns, by the rules of that domain',
        { rcpts = { 'Some.One+x@GMail.com' } },
        { status = 'resolved', tenant = 'acme', source = 'rcpt_addr', account = 'someone@gmail.com',
          n_tenants = 1 } },
      { 'its neighbour has no owner',
        { rcpts = { 'some.two@gmail.com' } },
        { status = 'unresolved', n_unowned = 1 } },
      { 'an entry with no tenant gives the account, the domain gives the tenant',
        { rcpts = { 'sales@acme.example' } },
        { status = 'resolved', tenant = 'acme', source = 'rcpt_domain', account = 'bob@acme.example',
          n_tenants = 1 } },
      { 'the account of a domain entry',
        { rcpts = { 'whoever@catchall.example' } },
        { status = 'resolved', tenant = 'acme', source = 'rcpt_domain',
          account = 'postmaster@catchall.example', n_tenants = 1 } },
      { 'no_addrs: mailbox entries under the domain are not looked at',
        { rcpts = { 'hidden@quiet.example' } },
        { status = 'resolved', tenant = 'acme', source = 'rcpt_domain', account = 'hidden@quiet.example',
          n_tenants = 1 } },
      { 'no_addrs of an entry with no tenant, the tenant of its parent',
        { rcpts = { 'deep@silent.wide.example' } },
        { status = 'resolved', tenant = 'wide', source = 'rcpt_domain',
          account = 'deep@silent.wide.example', n_tenants = 1 } },
      { 'a recipient that is no mailbox has no owner',
        { rcpts = { 'postmaster' } },
        { status = 'unresolved', n_unowned = 1 } },
    }))
  end)

  test("Inbound 3: a mailbox against the owner of its domain", function()
    assert_equal(6, run({
      { 'a mailbox entry that names another tenant than its domain',
        { rcpts = { 'mole@acme.example' } },
        { status = 'ambiguous', n_tenants = 0 } },
      { 'next to a good recipient it still makes the scan ambiguous',
        { rcpts = { 'boss@acme.example', 'mole@acme.example' } },
        { status = 'ambiguous', n_tenants = 1 } },
      { 'an ambiguous mailbox entry',
        { rcpts = { 'twice@acme.example' } },
        { status = 'ambiguous' } },
      { 'an ambiguous domain entry',
        { rcpts = { 'user@contested.example' } },
        { status = 'ambiguous' } },
      { 'a value that cannot be read is no free name',
        { rcpts = { 'user@broken.example' } },
        { status = 'ambiguous' } },
      { 'and covers its subdomains as well: it may have said so',
        { rcpts = { 'user@sub.broken.example' } },
        { status = 'ambiguous' } },
    }))
  end)

  test("Inbound 4: all the recipients together", function()
    assert_equal(9, run({
      { 'one tenant, two of its domains',
        { rcpts = { 'a@acme.example', 'b@acme-two.example' } },
        { status = 'resolved', tenant = 'acme', source = 'rcpt_domain', flags = 'multi_account',
          n_tenants = 1 } },
      { 'nobody',
        { rcpts = { 'a@unknown.example', 'b@nowhere.example' } },
        { status = 'unresolved', n_unowned = 2 } },
      { 'no recipient at all',
        {},
        { status = 'unresolved' } },
      { 'a recipient in two tenants: cross, and no tenant is the first',
        { rcpts = { 'a@acme.example', 'b@other.example' } },
        { status = 'cross', n_tenants = 2 } },
      { 'the other way round',
        { rcpts = { 'b@other.example', 'a@acme.example' } },
        { status = 'cross', n_tenants = 2 } },
      { 'an owned recipient next to one that nobody owns',
        { rcpts = { 'a@acme.example', 'x@unknown.example' } },
        { status = 'cross', n_tenants = 1, n_unowned = 1 } },
      { 'three tenants and two strangers',
        { rcpts = { 'a@acme.example', 'b@other.example', 'c@x.wide.example', 'd@unknown.example',
                    'e@nowhere.example', 'f@acme-two.example' } },
        { status = 'cross', n_tenants = 3, n_unowned = 2 } },
      { 'a disabled entry is told and decides all the same',
        { rcpts = { 'user@closed.example' } },
        { status = 'resolved', tenant = 'acme', source = 'rcpt_domain', account = 'user@closed.example',
          flags = 'disabled', n_tenants = 1 } },
      { 'a disabled mailbox',
        { rcpts = { 'left@acme.example' } },
        { status = 'resolved', tenant = 'acme', source = 'rcpt_addr', account = 'left@acme.example',
          flags = 'disabled', n_tenants = 1 } },
    }))
  end)

  test("Inbound 5: the account", function()
    assert_equal(6, run({
      { 'two spellings of one mailbox are one account',
        { rcpts = { 'Bob+a@acme.example', 'bob+b@acme.example' } },
        { status = 'resolved', tenant = 'acme', source = 'rcpt_domain', account = 'bob@acme.example',
          n_tenants = 1 } },
      { 'an alias and its target are one account',
        { rcpts = { 'sales@acme.example', 'bob@acme.example' } },
        { status = 'resolved', tenant = 'acme', source = 'rcpt_domain', account = 'bob@acme.example',
          n_tenants = 1 } },
      { 'two accounts',
        { rcpts = { 'boss@acme.example', 'bob@acme.example' } },
        { status = 'resolved', tenant = 'acme', source = 'rcpt_domain', flags = 'multi_account',
          n_tenants = 1 } },
      { 'a cross scan has neither a tenant nor an account',
        { rcpts = { 'bob@acme.example', 'bob@other.example' } },
        { status = 'cross', n_tenants = 2 } },
      { 'an asserted account goes with the tenant of the recipients',
        { rcpts = { 'boss@acme.example', 'bob@acme.example' }, asserted = { account = 'shared@acme.example' } },
        { status = 'resolved', tenant = 'acme', source = 'rcpt_domain', account = 'shared@acme.example',
          n_tenants = 1 } },
      { 'and not with a scan that nobody owns',
        { rcpts = { 'x@unknown.example' }, asserted = { account = 'shared@acme.example' } },
        { status = 'unresolved', n_unowned = 1 } },
    }))
  end)

  test("Inbound 6: above max_rcpts only domains are looked at", function()
    assert_equal(5, run({
      { 'at the limit mailboxes still count',
        { rcpts = { 'boss@acme.example', 'boss+x@acme.example' }, max_rcpts = 2 },
        { status = 'resolved', tenant = 'acme', source = 'rcpt_addr', account = 'ceo@acme.example',
          n_tenants = 1 } },
      { 'above it there is no account and no mailbox entry',
        { rcpts = { 'boss@acme.example', 'boss+x@acme.example', 'boss+y@acme.example' }, max_rcpts = 2 },
        { status = 'resolved', tenant = 'acme', source = 'rcpt_domain', flags = 'multi_account',
          n_tenants = 1 } },
      { 'a mailbox entry that would have made the scan ambiguous is not seen',
        { rcpts = { 'mole@acme.example', 'a@acme.example', 'b@acme.example' }, max_rcpts = 2 },
        { status = 'resolved', tenant = 'acme', source = 'rcpt_domain', flags = 'multi_account',
          n_tenants = 1 } },
      { 'domains of two tenants',
        { rcpts = { 'a@acme.example', 'b@acme.example', 'c@other.example' }, max_rcpts = 2 },
        { status = 'cross', n_tenants = 2 } },
      { 'more distinct domains than the limit: the rest have no owner',
        { rcpts = { 'a@acme.example', 'b@acme-two.example', 'c@acme.example', 'd@other.example' },
          max_rcpts = 2 },
        { status = 'cross', n_tenants = 1, n_unowned = 1 } },
    }))
  end)

  test("No directory: the implicit identity", function()
    assert_equal(11, run({
      { 'inbound: the first recipient in its canonical form',
        { directory = false, rcpts = { 'First.Last+tag@GMail.com', 'second@acme.example' } },
        { status = 'implicit', source = 'implicit', account = 'firstlast@gmail.com' } },
      { 'inbound: Deliver-To goes first, however many recipients there are',
        { directory = false, rcpts = { 'a@acme.example', 'b@acme.example' }, deliver_to = 'Box+f@Example.COM' },
        { status = 'implicit', source = 'implicit', account = 'box@example.com' } },
      { 'inbound: a mailbox with no domain is its local part',
        { directory = false, deliver_to = 'PostMaster+x' },
        { status = 'implicit', source = 'implicit', account = 'postmaster' } },
      { 'inbound: nothing to tell',
        { directory = false },
        { status = 'implicit', source = 'implicit' } },
      { 'outbound: the login, never the recipient',
        { directory = false, lane = 'outbound', login = 'Bob.Smith+imap@Example.COM',
          rcpts = { 'stranger@example.net' } },
        { status = 'implicit', source = 'implicit', account = 'bob.smith@example.com' } },
      { 'outbound: a login that is no mailbox',
        { directory = false, lane = 'outbound', login = 'Bob+Smith' },
        { status = 'implicit', source = 'implicit', account = 'bob+smith' } },
      { 'outbound: no login, no account',
        { directory = false, lane = 'outbound', rcpts = { 'rcpt@example.com' } },
        { status = 'implicit', source = 'implicit' } },
      { 'an asserted account',
        { directory = false, rcpts = { 'rcpt@example.com' }, asserted = { account = 'told' } },
        { status = 'implicit', source = 'implicit', account = 'told' } },
      { 'an asserted tenant needs no directory',
        { directory = false, rcpts = { 'Rcpt+x@example.com' }, asserted = { tenant = 'acme' } },
        { status = 'resolved', tenant = 'acme', source = 'asserted', account = 'rcpt@example.com',
          flags = 'authoritative' } },
      { 'neither does the tenant of a connector',
        { directory = false, lane = 'outbound', login = 'bob', connector = { tenant = 'acme' } },
        { status = 'resolved', tenant = 'acme', source = 'connector', account = 'bob',
          flags = 'authoritative' } },
      { 'the equivalent domains of the operator are a part of the account',
        { directory = false, rcpts = { 'user@alias.example' } },
        { status = 'implicit', source = 'implicit', account = 'user@acme.example' } },
    }))
  end)

  test("A lane that is not known resolves nothing", function()
    assert_equal(2, run({
      { 'with a directory',
        { lane = 'unknown', rcpts = { 'boss@acme.example' }, login = 'bob@acme.example' },
        { status = 'unresolved' } },
      { 'without one',
        { lane = 'unknown', directory = false, rcpts = { 'boss@acme.example' } },
        { status = 'implicit', source = 'implicit' } },
    }))
  end)

  test("Only the facts are looked at", function()
    -- Addresses of the message headers are no facts: whatever a caller puts
    -- next to the facts changes nothing
    local base = facts_of({ rcpts = { 'x@unknown.example' }, sender = 'y@unknown.example' })
    local with_headers = facts_of({
      rcpts = { 'x@unknown.example' },
      sender = 'y@unknown.example',
      from_mime = { 'boss@acme.example' },
      rcpts_mime = { 'boss@acme.example' },
      from = 'boss@acme.example',
      to = 'boss@acme.example',
    })

    assert_equal(summary((lua_identity.decide(base, directory))),
        summary((lua_identity.decide(with_headers, directory))))
    assert_equal('unresolved', (lua_identity.decide(with_headers, directory)).status)

    with_headers.lane = 'outbound'
    assert_equal('unresolved', (lua_identity.decide(with_headers, directory)).status)
  end)

  test("The evidence: what has decided and the settings that came with it", function()
    local apply_domain = { actions = { reject = 20 } }
    local apply_user = { symbols_disabled = { 'A' } }
    local apply_tenant = { subject = 'x' }
    local entries = {
      ['d:acme.example'] = { tenant = 'acme', flags = {}, apply = apply_domain },
      ['d:acme-two.example'] = { tenant = 'acme', flags = {} },
      ['a:bob@acme.example'] = { account = 'bob@acme.example', flags = {}, apply = apply_user },
      ['t:acme'] = { tenant = 'acme', flags = {}, apply = apply_tenant },
      ['u:svc'] = { tenant = 'acme', flags = {}, apply = apply_tenant },
      ['d:other.example'] = { tenant = 'other', flags = {} },
    }

    local function layers_of(evidence)
      local list = {}

      for _, layer in ipairs(evidence.layers) do
        list[#list + 1] = layer.kind .. '=' .. layer.key
      end

      return table.concat(list, ' ')
    end

    local result, evidence = lua_identity.decide(facts_of({ rcpts = { 'Bob+x@acme.example' } }), entries)
    assert_equal('resolved', result.status)
    assert_equal('inbound', evidence.rule)
    assert_equal('d:acme.example', evidence.key)
    assert_equal('d=d:acme.example a=a:bob@acme.example', layers_of(evidence))
    -- The very tables of the entries: they are shared and never changed
    assert_equal(apply_domain, evidence.layers[1].apply)
    assert_equal(apply_user, evidence.layers[2].apply)
    assert_equal('acme', evidence.layers[1].tenant)

    -- Two domains of one tenant: neither of them speaks for the scan
    result, evidence = lua_identity.decide(
        facts_of({ rcpts = { 'bob@acme.example', 'bob@acme-two.example' } }), entries)
    assert_equal('resolved', result.status)
    assert_equal('', layers_of(evidence))

    -- Nothing comes with a scan that has no owner
    result, evidence = lua_identity.decide(
        facts_of({ rcpts = { 'bob@acme.example', 'x@other.example' } }), entries)
    assert_equal('cross', result.status)
    assert_equal('', layers_of(evidence))
    assert_rspamd_table_eq({ expect = { 'acme', 'other' }, actual = evidence.tenants })

    result, evidence = lua_identity.decide(facts_of({ asserted = { tenant = 'acme' } }), entries)
    assert_equal('asserted', evidence.rule)
    assert_equal('t=t:acme', layers_of(evidence))

    -- An asserted account in place of the one of the recipient: the settings
    -- of the mailbox of the recipient are not the settings of that account
    result, evidence = lua_identity.decide(
        facts_of({ rcpts = { 'bob@acme.example' }, asserted = { account = 'shared@acme.example' } }),
        entries)
    assert_equal('resolved', result.status)
    assert_equal('acme', result.tenant)
    assert_equal('shared@acme.example', result.account)
    assert_equal('d=d:acme.example', layers_of(evidence))

    -- The same account as the rules have found: nothing is replaced
    result, evidence = lua_identity.decide(
        facts_of({ rcpts = { 'Bob+x@acme.example' }, asserted = { account = 'bob@acme.example' } }),
        entries)
    assert_equal('bob@acme.example', result.account)
    assert_equal('d=d:acme.example a=a:bob@acme.example', layers_of(evidence))

    -- Two recipients have no mailbox of their own to begin with
    result, evidence = lua_identity.decide(
        facts_of({ rcpts = { 'bob@acme.example', 'ann@acme.example' },
                   asserted = { account = 'shared@acme.example' } }), entries)
    assert_equal('shared@acme.example', result.account)
    assert_equal('', flags_of(result))
    assert_equal('d=d:acme.example', layers_of(evidence))

    result, evidence = lua_identity.decide(facts_of({ lane = 'outbound', login = 'svc' }), entries)
    assert_equal('outbound', evidence.rule)
    assert_equal('u:svc', evidence.key)
    assert_equal('u=u:svc', layers_of(evidence))

    result, evidence = lua_identity.decide(facts_of({ lane = 'outbound', login = 'nobody' }), entries)
    assert_equal('unresolved', result.status)
    assert_equal('string', type(evidence.why))
  end)

  test("The plan: every key at once, and no mailbox keys where there are none", function()
    local function planned(spec, known, unknown)
      local list = lua_identity.plan(lua_identity.prepare(facts_of(spec)), known, unknown)

      return table.concat(list, ' ')
    end

    -- Both forms of the mailbox, both forms of the domain, the parents
    assert_equal('d:sub.alias.example d:alias.example a:first.last+tag@sub.alias.example ' ..
        'a:first.last@sub.alias.example',
        planned({ rcpts = { 'First.Last+tag@Sub.Alias.Example' } }))
    assert_equal('d:alias.example d:acme.example a:x@alias.example a:x@acme.example',
        planned({ rcpts = { 'x@alias.example' } }))
    -- No directory, no keys
    assert_equal('', planned({ directory = false, rcpts = { 'x@acme.example' } }))
    -- Outbound: the credentials and the domain of the sender, no recipient
    assert_equal('c:CN=x u:joe@acme.example d:other.example',
        planned({ lane = 'outbound', cert_subject = 'CN=x', login = 'Joe@acme.example',
                  sender = 'a@other.example', rcpts = { 'b@narrow.example' } }))
    assert_equal('u:joe@acme.example d:acme.example',
        planned({ lane = 'outbound', login = 'Joe@acme.example', connector = { auth_domain = true } }))
    -- Asserted: the tenant, and what the account is derived from
    assert_equal('t:acme d:acme.example a:x@acme.example',
        planned({ asserted = { tenant = 'acme' }, rcpts = { 'x@acme.example' } }))
    assert_equal('t:acme',
        planned({ asserted = { tenant = 'acme', account = 'told' }, rcpts = { 'x@acme.example' } }))
    -- Above the limit: domains only
    assert_equal('d:acme.example d:other.example',
        planned({ rcpts = { 'a@acme.example', 'b@acme.example', 'c@other.example' }, max_rcpts = 2 }))

    -- no_addrs that is known beforehand saves the mailbox keys
    local known = { ['d:quiet.example'] = directory['d:quiet.example'] }
    assert_equal('d:quiet.example', planned({ rcpts = { 'x@quiet.example' } }, known, {}))
    -- Not when something about the domain is still to be asked
    assert_equal('d:quiet.example a:x@quiet.example',
        planned({ rcpts = { 'x@quiet.example' } }, {}, { 'd:quiet.example' }))
    assert_equal('d:sub.quiet.example d:quiet.example a:x@sub.quiet.example',
        planned({ rcpts = { 'x@sub.quiet.example' } }, known, { 'd:sub.quiet.example' }))
    -- And not under a domain without the flag
    assert_equal('d:acme.example a:x@acme.example',
        planned({ rcpts = { 'x@acme.example' } }, { ['d:acme.example'] = directory['d:acme.example'] }, {}))
  end)
end)
