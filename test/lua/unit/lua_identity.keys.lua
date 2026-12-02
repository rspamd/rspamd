-- Keys of the identity directory: how a domain, a mailbox, a login, a
-- certificate subject and a tenant id become what a backend is asked for

context("Identity directory keys", function()
  local keys = require "lua_identity.keys"
  local rspamd_resolver = require "rspamd_resolver"
  local rspamd_util = require "rspamd_util"

  -- What a task gives the key functions: the IDN converter of its resolver
  local resolver = rspamd_resolver.init(rspamd_util.create_event_base(), rspamd_config)
  local task = {
    get_resolver = function()
      return resolver
    end
  }

  -- The operator's own fold; nothing else may fold a domain
  local canon = {
    equivalent_domains = {
      ['alias.example'] = 'canonical.example',
      ['xn--bcher-kva.example'] = 'books.example',
    }
  }

  test("A domain is lowercased", function()
    local k, wire = keys.domain('Example.COM', task)
    assert_rspamd_table_eq({ expect = { 'd:example.com' }, actual = k })
    assert_equal('example.com', wire)
  end)

  test("A domain gives its own key first, then the operator's equivalent", function()
    local k = keys.domain('Alias.Example', task, canon)
    assert_rspamd_table_eq({ expect = { 'd:alias.example', 'd:canonical.example' }, actual = k })
    -- The target of a fold has nothing to fold to
    k = keys.domain('canonical.example', task, canon)
    assert_rspamd_table_eq({ expect = { 'd:canonical.example' }, actual = k })
  end)

  test("Nothing is folded without the operator's word", function()
    -- The fold of the public list that other plugins use is not known here
    local k = keys.domain('googlemail.com', task)
    assert_rspamd_table_eq({ expect = { 'd:googlemail.com' }, actual = k })
  end)

  test("U-labels become A-labels", function()
    local k, wire = keys.domain('B\195\188cher.Example', task)
    assert_rspamd_table_eq({ expect = { 'd:xn--bcher-kva.example' }, actual = k })
    assert_equal('xn--bcher-kva.example', wire)
    -- Both spellings of one domain are one key
    k = keys.domain('XN--Bcher-KVA.example', task)
    assert_rspamd_table_eq({ expect = { 'd:xn--bcher-kva.example' }, actual = k })
  end)

  test("A fold is looked up by the A-label form", function()
    local k = keys.domain('b\195\188cher.example', task, canon)
    assert_rspamd_table_eq({ expect = { 'd:xn--bcher-kva.example', 'd:books.example' }, actual = k })
  end)

  test("What can be no domain gives no key", function()
    for _, bad in ipairs({ '', 'exa mple.com', 'example.com\r\n', 'a\0b.com', 'bad\255.example',
                           string.rep('a', 600), string.rep('abcdefgh.', 30) .. 'example' }) do
      local k, why = keys.domain(bad, task)
      assert_nil(k, 'a key for ' .. string.format('%q', bad))
      assert_equal('string', type(why))
    end
    assert_nil(keys.domain(nil, task))
    assert_nil(keys.domain(42, task))
  end)

  test("A domain with U-labels needs a converter", function()
    local k, why = keys.domain('b\195\188cher.example', { get_resolver = function() return nil end })
    assert_nil(k)
    assert_equal('no IDN converter', why)
  end)

  test("Parent domains: the nearest first, no top level domain", function()
    assert_rspamd_table_eq({
      expect = { 'd:b.example.com', 'd:example.com' },
      actual = keys.parent_domains('a.b.example.com')
    })
    assert_rspamd_table_eq({ expect = {}, actual = keys.parent_domains('example.com') })
    assert_rspamd_table_eq({ expect = {}, actual = keys.parent_domains('localhost') })
    assert_rspamd_table_eq({ expect = {}, actual = keys.parent_domains('example.com.') })
  end)

  test("Parent domains of a deep name: the eight shortest", function()
    local parents = keys.parent_domains('l1.l2.l3.l4.l5.l6.l7.l8.l9.l10.example.com')
    assert_equal(8, #parents)
    assert_equal('d:l4.l5.l6.l7.l8.l9.l10.example.com', parents[1])
    assert_equal('d:example.com', parents[8])
  end)

  test("A mailbox gives the lowercased address, then its canonical form", function()
    local k, domain = keys.address('User.Name+Tag@Example.COM', task)
    assert_rspamd_table_eq({
      expect = { 'a:user.name+tag@example.com', 'a:user.name@example.com' },
      actual = k
    })
    assert_equal('example.com', domain)
  end)

  test("A mailbox that is canonical already gives one key", function()
    local k = keys.address('user@example.com', task)
    assert_rspamd_table_eq({ expect = { 'a:user@example.com' }, actual = k })
  end)

  test("Service rules and the operator's fold are in the canonical key only", function()
    local k, domain = keys.address('First.Last+x@Alias.Example', task, canon)
    assert_rspamd_table_eq({
      expect = { 'a:first.last+x@alias.example', 'a:first.last@canonical.example' },
      actual = k
    })
    -- The domain of the address as it came
    assert_equal('alias.example', domain)

    k = keys.address('First.Last@GMail.com', task)
    assert_rspamd_table_eq({
      expect = { 'a:first.last@gmail.com', 'a:firstlast@gmail.com' },
      actual = k
    })
  end)

  test("A mailbox as a task gives it", function()
    local k = keys.address({ user = 'Rcpt+tag', domain = 'B\195\188cher.example', addr = 'ignored' }, task)
    assert_rspamd_table_eq({
      expect = { 'a:rcpt+tag@xn--bcher-kva.example', 'a:rcpt@xn--bcher-kva.example' },
      actual = k
    })
  end)

  test("A string is cut at its last @", function()
    local k = keys.address('odd@local@example.com', task)
    assert_equal('a:odd@local@example.com', k[1])
  end)

  test("Only ASCII letters of a local part are lowercased", function()
    -- U+00C4 stays as it is: it may be a part of anything
    local k = keys.address('J\195\132GER@example.com', task)
    assert_equal('a:j\195\132ger@example.com', k[1])
  end)

  test("What can be no mailbox gives no key", function()
    for _, bad in ipairs({ '', 'nodomain', '@example.com', 'user@', 'user@exa mple.com',
                           'us\ner@example.com', string.rep('u', 600) .. '@example.com' }) do
      local k, why = keys.address(bad, task)
      assert_nil(k, 'a key for ' .. string.format('%q', bad))
      assert_equal('string', type(why))
    end
    assert_nil(keys.address({ user = 'user' }, task))
    assert_nil(keys.address({ domain = 'example.com' }, task))
    assert_nil(keys.address(42, task))
  end)

  test("The domain of an address key", function()
    assert_equal('example.com', keys.address_domain('a:user@example.com'))
    assert_equal('example.com', keys.address_domain('a:odd@local@example.com'))
    assert_nil(keys.address_domain('d:example.com'))
    assert_nil(keys.address_domain('a:nodomain'))
  end)

  test("A login follows auth_canon of its connector", function()
    assert_equal('u:bob@example.com', keys.login('Bob@Example.COM'))
    assert_equal('u:bob@example.com', keys.login('Bob@Example.COM', 'lower'))
    assert_equal('u:Bob@Example.COM', keys.login('Bob@Example.COM', 'exact'))
    assert_nil(keys.login('bob', 'upper'))
    assert_nil(keys.login(''))
    assert_nil(keys.login('bo\0b'))
    assert_nil(keys.login(nil))
  end)

  test("A certificate subject is taken as it is", function()
    assert_equal('c:CN=Relay 1,O=Example Corp', keys.cert('CN=Relay 1,O=Example Corp'))
    assert_nil(keys.cert(''))
    assert_nil(keys.cert('CN=a\nb'))
  end)

  test("A tenant id is checked", function()
    assert_equal('t:acme', keys.tenant('acme'))
    assert_equal('t:0-a_b', keys.tenant('0-a_b'))
    assert_equal('t:' .. string.rep('a', 64), keys.tenant(string.rep('a', 64)))
    for _, bad in ipairs({ '', 'Acme', '-acme', '_acme', 'ac me', 'acme.org', 'default',
                           string.rep('a', 65), 'acm\195\169' }) do
      local k, why = keys.tenant(bad)
      assert_nil(k, 'a key for the tenant ' .. bad)
      assert_equal('string', type(why))
    end
    assert_nil(keys.tenant(nil))
    assert_nil(keys.tenant(7))
  end)

  test("A key is split into its kind and its value", function()
    local kind, value = keys.split('d:example.com')
    assert_equal('d', kind)
    assert_equal('example.com', value)
    kind, value = keys.split('c:CN=a:b')
    assert_equal('c', kind)
    assert_equal('CN=a:b', value)
    for _, bad in ipairs({ '', 'd', 'd:', 'x:example.com', 'ip:192.0.2.1', 'example.com',
                           'd:exa\nmple.com', 'd:' .. string.rep('a', 600) }) do
      assert_nil(keys.split(bad), 'a kind for ' .. string.format('%q', bad))
    end
    assert_nil(keys.split(nil))
  end)
end)
