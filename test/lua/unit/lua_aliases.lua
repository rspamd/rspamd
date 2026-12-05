context("Lua aliases - apply_service_rules", function()
  local lua_aliases = require 'lua_aliases'

  local function mk_addr(user, domain)
    return {
      user = user,
      domain = domain,
      addr = string.format('%s@%s', user, domain),
    }
  end

  test('gmail: dots are removed from user part', function()
    local nu, tags, nd = lua_aliases.apply_service_rules(mk_addr('first.last', 'gmail.com'))
    assert_equal(nu, 'firstlast')
    assert_nil(nd)
    assert_rspamd_table_eq({ actual = tags, expect = {} })
  end)

  -- str_split of '+tag1+tag2' on '+' yields a leading empty element;
  -- consumers filter empty tags out
  test('gmail: plus tags are stripped', function()
    local nu, tags, nd = lua_aliases.apply_service_rules(mk_addr('user+tag1+tag2', 'gmail.com'))
    assert_equal(nu, 'user')
    assert_nil(nd)
    assert_rspamd_table_eq({ actual = tags, expect = { '', 'tag1', 'tag2' } })
  end)

  test('gmail: plain address is not modified', function()
    local nu, tags, nd = lua_aliases.apply_service_rules(mk_addr('user', 'gmail.com'))
    assert_nil(nu)
    assert_nil(tags)
    assert_nil(nd)
  end)

  test('googlemail: user part canonicalized, domain preserved', function()
    local nu, tags, nd = lua_aliases.apply_service_rules(mk_addr('first.last+tag', 'googlemail.com'))
    assert_equal(nu, 'firstlast')
    assert_nil(nd)
    assert_rspamd_table_eq({ actual = tags, expect = { '', 'tag' } })
  end)

  test('googlemail: plain address is not modified', function()
    local nu, tags, nd = lua_aliases.apply_service_rules(mk_addr('mailer-daemon', 'googlemail.com'))
    assert_nil(nu)
    assert_nil(tags)
    assert_nil(nd)
  end)

  test('generic domain: plus tags are stripped', function()
    local nu, tags, nd = lua_aliases.apply_service_rules(mk_addr('user+tag', 'example.com'))
    assert_equal(nu, 'user')
    assert_nil(nd)
    assert_rspamd_table_eq({ actual = tags, expect = { '', 'tag' } })
  end)

  test('generic domain: dots are kept', function()
    local nu = lua_aliases.apply_service_rules(mk_addr('first.last', 'example.com'))
    assert_nil(nu)
  end)
end)

context("Lua aliases - mailbox_identity", function()
  local lua_aliases = require 'lua_aliases'

  local function mk_addr(user, domain)
    return {
      user = user,
      domain = domain,
      addr = string.format('%s@%s', user, domain),
    }
  end

  test('canonical_domain folds the builtin google class', function()
    assert_equal(lua_aliases.canonical_domain('googlemail.com'), 'gmail.com')
    assert_equal(lua_aliases.canonical_domain('GoogleMail.COM'), 'gmail.com')
    assert_equal(lua_aliases.canonical_domain('gmail.com'), 'gmail.com')
    assert_equal(lua_aliases.canonical_domain('example.com'), 'example.com')
    assert_equal(lua_aliases.canonical_domain(''), '')
    assert_nil(lua_aliases.canonical_domain(nil))
  end)

  test('google: one identity for both domains and dotted/tagged forms', function()
    local ref = lua_aliases.mailbox_identity(mk_addr('johndoe', 'gmail.com'))
    assert_equal(ref, 'johndoe@gmail.com')
    assert_equal(lua_aliases.mailbox_identity(mk_addr('johndoe', 'googlemail.com')), ref)
    assert_equal(lua_aliases.mailbox_identity(mk_addr('j.o.h.n.doe', 'googlemail.com')), ref)
    assert_equal(lua_aliases.mailbox_identity(mk_addr('John.Doe+news', 'GMAIL.com')), ref)
    assert_not_equal(lua_aliases.mailbox_identity(mk_addr('janedoe', 'googlemail.com')), ref)
  end)

  test('returns the canonical domain as the second value', function()
    local id, dom = lua_aliases.mailbox_identity(mk_addr('user', 'googlemail.com'))
    assert_equal(id, 'user@gmail.com')
    assert_equal(dom, 'gmail.com')
  end)

  test('generic domain: plus tag and case folded, dots kept', function()
    local ref = lua_aliases.mailbox_identity(mk_addr('first.last', 'example.com'))
    assert_equal(ref, 'first.last@example.com')
    assert_equal(lua_aliases.mailbox_identity(mk_addr('First.Last+tag', 'Example.COM')), ref)
    assert_not_equal(lua_aliases.mailbox_identity(mk_addr('firstlast', 'example.com')), ref)
  end)

  test('accepts a bare address string', function()
    assert_equal(lua_aliases.mailbox_identity('J.Doe+x@googlemail.com'), 'jdoe@gmail.com')
    assert_equal(lua_aliases.mailbox_identity('nodomain'), 'nodomain@')
  end)

  test('no user part yields nil', function()
    assert_nil(lua_aliases.mailbox_identity(mk_addr('', 'example.com')))
    assert_nil(lua_aliases.mailbox_identity(nil))
    assert_nil(lua_aliases.mailbox_identity(''))
  end)

  test('inline equivalent domains extend the builtin classes', function()
    assert_true(lua_aliases.init_equivalent_domains(nil, { ['Alias.Test'] = 'Primary.test' }))
    assert_equal(lua_aliases.canonical_domain('alias.test'), 'primary.test')
    assert_equal(lua_aliases.mailbox_identity(mk_addr('user+tag', 'alias.test')), 'user@primary.test')
    assert_equal(lua_aliases.canonical_domain('googlemail.com'), 'gmail.com')
    assert_false(lua_aliases.init_equivalent_domains(nil, nil))
  end)

  test('external map definitions are rejected', function()
    -- External maps are queried per key and cannot serve the synchronous
    -- canonical_domain lookups, so both flavours must be refused upfront
    assert_false(lua_aliases.init_equivalent_domains(nil,
        { external = true, cdb = '/nonexistent.cdb' }))
    assert_false(lua_aliases.init_equivalent_domains(nil,
        { external = true, backend = 'http://127.0.0.1:1/backend' }))
  end)
end)

context("Lua aliases - mailbox_tags", function()
  local lua_aliases = require 'lua_aliases'

  local function mk_addr(user, domain)
    return {
      user = user,
      domain = domain,
      addr = string.format('%s@%s', user, domain),
    }
  end

  test('plus tags of an address table, as they were written', function()
    assert_rspamd_table_eq({
      actual = lua_aliases.mailbox_tags(mk_addr('User+News+Shop', 'Example.COM')),
      expect = { 'News', 'Shop' },
    })
  end)

  test('an address string', function()
    assert_rspamd_table_eq({
      actual = lua_aliases.mailbox_tags('first.last+tag@gmail.com'),
      expect = { 'tag' },
    })
  end)

  test('empty pieces are no tags', function()
    assert_rspamd_table_eq({
      actual = lua_aliases.mailbox_tags(mk_addr('user++tag+', 'example.com')),
      expect = { 'tag' },
    })
    assert_nil(lua_aliases.mailbox_tags(mk_addr('user+', 'example.com')))
    assert_nil(lua_aliases.mailbox_tags(mk_addr('user++', 'example.com')))
  end)

  test('no tag: nil', function()
    assert_nil(lua_aliases.mailbox_tags(mk_addr('user', 'example.com')))
    -- Dots of a gmail local part are not tags
    assert_nil(lua_aliases.mailbox_tags(mk_addr('first.last', 'gmail.com')))
    -- A delimiter in the first position starts no tag
    assert_nil(lua_aliases.mailbox_tags(mk_addr('+tag', 'example.com')))
    assert_nil(lua_aliases.mailbox_tags(mk_addr('', 'example.com')))
    assert_nil(lua_aliases.mailbox_tags(nil))
    assert_nil(lua_aliases.mailbox_tags(''))
  end)

  test('the delimiters are those of the options', function()
    local opts = { tag_delimiters = '+-' }
    assert_rspamd_table_eq({
      actual = lua_aliases.mailbox_tags(mk_addr('user-list+tag', 'example.com'), opts),
      expect = { 'list', 'tag' },
    })
    assert_nil(lua_aliases.mailbox_tags(mk_addr('user-list', 'example.com')))
    assert_nil(lua_aliases.mailbox_tags(mk_addr('user+tag', 'example.com'),
        { tag_delimiters = '' }))
  end)

  test('the options of the identity section', function()
    -- No identity section in the configuration of the unit tests: the defaults
    assert_rspamd_table_eq({
      actual = lua_aliases.mailbox_tags(mk_addr('user+tag', 'example.com'), rspamd_config),
      expect = { 'tag' },
    })
    assert_nil(lua_aliases.mailbox_tags(mk_addr('user-list', 'example.com'), rspamd_config))
  end)
end)

context("Lua aliases - alias tables of the opt-in rewrite", function()
  local lua_aliases = require 'lua_aliases'

  local tmpfiles = {}

  local function write_tmp(content)
    local path = os.tmpname()
    local f = assert(io.open(path, 'w'))
    f:write(content)
    f:close()
    tmpfiles[#tmpfiles + 1] = path
    return path
  end

  local function cleanup()
    for _, path in ipairs(tmpfiles) do
      os.remove(path)
    end
    tmpfiles = {}
    lua_aliases.reset()
  end

  local unix_aliases = table.concat({
    '# Unix aliases',
    '',
    'postmaster: root',
    'Abuse:   Admin@Example.COM  ',
    'support: user1@example.com, user2@example.com',
    'sales: team-sales',
    'team-sales: sales-inbox@example.com',
    'all-staff: user1@example.com, \\',
    '           user2@example.com, \\',
    '           user3@example.com',
    'pipe: |/usr/bin/procmail, /var/mail/archive, :include:/etc/list, keeper',
    'special-only: |/usr/bin/true',
    'a-loop: b-loop',
    'b-loop: a-loop',
    -- An alias that is named as a method of a table would be
    'get: getter@example.com',
    'not an alias line',
    '',
  }, '\n')

  local virtual_aliases = table.concat({
    '# Postfix virtual',
    'Contact@Example.com Support@Example.com',
    '   info@test.example.com    info@example.com   ',
    'two@example.com first@example.com, second@example.com',
    '@catchall.example.com catchall-box@example.com',
    'lonely@example.com',
    '',
  }, '\n')

  test('parse_unix_aliases: targets, continuation lines, special targets', function()
    local parsed = lua_aliases.parse_unix_aliases(write_tmp(unix_aliases))

    assert_rspamd_table_eq({ actual = parsed.postmaster, expect = { 'root' } })
    -- The alias and its targets are lowercased
    assert_rspamd_table_eq({ actual = parsed.abuse, expect = { 'admin@example.com' } })
    assert_rspamd_table_eq({
      actual = parsed.support,
      expect = { 'user1@example.com', 'user2@example.com' },
    })
    assert_rspamd_table_eq({
      actual = parsed['all-staff'],
      expect = { 'user1@example.com', 'user2@example.com', 'user3@example.com' },
    })
    -- Programs, files and includes are no addresses
    assert_rspamd_table_eq({ actual = parsed.pipe, expect = { 'keeper' } })
    assert_nil(parsed['special-only'])
    assert_nil(parsed['not an alias line'])
    assert_nil(parsed['#'])
    cleanup()
  end)

  test('parse_unix_aliases: a missing file', function()
    assert_nil(lua_aliases.parse_unix_aliases('/nonexistent/aliases'))
  end)

  test('parse_virtual_aliases: pairs only, no catch-all', function()
    local parsed = lua_aliases.parse_virtual_aliases(write_tmp(virtual_aliases))

    assert_rspamd_table_eq({
      actual = parsed,
      expect = {
        ['contact@example.com'] = 'support@example.com',
        ['info@test.example.com'] = 'info@example.com',
        -- Only the first word after the address is the target, as before
        ['two@example.com'] = 'first@example.com,',
      },
    })
    -- An alias is looked up by the whole address: a catch-all line of the
    -- file would never be found, so it is not kept
    assert_nil(parsed['@catchall.example.com'])
    assert_nil(lua_aliases.parse_virtual_aliases('/nonexistent/virtual'))
    cleanup()
  end)

  test('resolve_address: unix, virtual and inline tables', function()
    assert_true(lua_aliases.init(rspamd_config, {
      system_aliases = write_tmp(unix_aliases),
      virtual_aliases = { type = 'file', path = write_tmp(virtual_aliases) },
      rspamd_aliases = {
        ['inline@example.com'] = 'real@example.com',
        ['multi@example.com'] = { 'target1@example.com', 'target2@example.com' },
      },
    }))

    -- A target with no domain gets the domain of the address
    assert_equal(lua_aliases.resolve_address('postmaster@example.com'), 'root@example.com')
    assert_equal(lua_aliases.resolve_address('postmaster@other.example'), 'root@other.example')
    -- A chain of Unix aliases
    assert_equal(lua_aliases.resolve_address('sales@example.com'), 'sales-inbox@example.com')
    -- A virtual alias, then a Unix one (support: user1, user2): the first target
    assert_equal(lua_aliases.resolve_address('Contact@Example.COM'), 'user1@example.com')
    assert_equal(lua_aliases.resolve_address('inline@example.com'), 'real@example.com')
    assert_equal(lua_aliases.resolve_address('multi@example.com'), 'target1@example.com')
    -- An address table
    assert_equal(lua_aliases.resolve_address({ addr = 'Abuse@example.com' }), 'admin@example.com')
    -- No alias: the address as it was written
    assert_equal(lua_aliases.resolve_address('Nobody@Example.COM'), 'Nobody@Example.COM')
    -- A catch-all line of the virtual file rewrites nothing
    assert_equal(lua_aliases.resolve_address('anyone@catchall.example.com'),
        'anyone@catchall.example.com')
    cleanup()
  end)

  test('resolve_address: an alias named as a table method', function()
    assert_true(lua_aliases.init(rspamd_config, {
      system_aliases = write_tmp(unix_aliases),
    }))

    assert_equal(lua_aliases.resolve_address('get@example.com'), 'getter@example.com')
    assert_equal(lua_aliases.resolve_address('type@example.com'), 'type@example.com')
    assert_equal(lua_aliases.resolve_address('load@example.com'), 'load@example.com')
    cleanup()
  end)

  test('resolve_address: loops and the depth limit end', function()
    assert_true(lua_aliases.init(rspamd_config, {
      system_aliases = write_tmp(unix_aliases),
    }))

    local looped = lua_aliases.resolve_address('a-loop@example.com')
    assert_true(looped == 'a-loop@example.com' or looped == 'b-loop@example.com',
        'a loop resolves to one of its members: ' .. tostring(looped))
    -- sales -> team-sales -> sales-inbox@ needs two steps
    assert_equal(lua_aliases.resolve_address('sales@example.com', { max_depth = 1 }),
        'team-sales@example.com')
    cleanup()
  end)

  test('resolve_address_recursive: every target and the chain', function()
    assert_true(lua_aliases.init(rspamd_config, {
      system_aliases = write_tmp(unix_aliases),
    }))

    local canonical, chain, meta = lua_aliases.resolve_address_recursive(
        'support@example.com', { expand_multiple = true, track_chain = true })
    assert_rspamd_table_eq({
      actual = canonical,
      expect = { 'user1@example.com', 'user2@example.com' },
    })
    assert_rspamd_table_eq({
      actual = chain,
      expect = { 'support@example.com', 'user1@example.com', 'user2@example.com' },
    })
    assert_true(meta.expanded)
    assert_equal(meta.rules_applied.unix, 1)
    cleanup()
  end)

  test('init: the second call changes nothing until reset', function()
    assert_true(lua_aliases.init(rspamd_config, {
      rspamd_aliases = { ['one@example.com'] = 'first@example.com' },
    }))
    assert_true(lua_aliases.init(rspamd_config, {
      rspamd_aliases = { ['one@example.com'] = 'second@example.com' },
    }))
    assert_equal(lua_aliases.resolve_address('one@example.com'), 'first@example.com')

    lua_aliases.reset()
    assert_equal(lua_aliases.resolve_address('one@example.com'), 'one@example.com')
    cleanup()
  end)

  test('init: backends that cannot hold a table load nothing', function()
    local unix_path = write_tmp(unix_aliases)
    local virtual_path = write_tmp(virtual_aliases)

    for _, source in ipairs({
      { type = 'cdb', path = '/nonexistent/aliases.cdb' },
      { type = 'redis' },
      { type = 'map', url = 'file://' .. unix_path },
      { type = 'file' },
      { type = 'no-such-backend', path = unix_path },
      42,
    }) do
      -- Not an error of the module: the table is told about and left empty
      assert_true(lua_aliases.init(rspamd_config, { system_aliases = source }))
      assert_equal(lua_aliases.resolve_address('postmaster@example.com'),
          'postmaster@example.com')
      lua_aliases.reset()
    end

    for _, source in ipairs({
      { type = 'cdb', path = '/nonexistent/virtual.cdb' },
      { type = 'redis' },
      { type = 'map' },
    }) do
      assert_true(lua_aliases.init(rspamd_config, { virtual_aliases = source }))
      assert_equal(lua_aliases.resolve_address('contact@example.com'),
          'contact@example.com')
      lua_aliases.reset()
    end

    -- The same files are tables when they are given as files
    assert_true(lua_aliases.init(rspamd_config, {
      system_aliases = { type = 'file', path = unix_path },
      virtual_aliases = virtual_path,
    }))
    assert_equal(lua_aliases.resolve_address('postmaster@example.com'), 'root@example.com')
    assert_equal(lua_aliases.resolve_address('info@test.example.com'), 'info@example.com')
    cleanup()
  end)

  test('what the address classification needed is gone', function()
    for _, name in ipairs({ 'classify_message', 'is_local_domain', 'is_local_address',
                            'parse_local_domains', 'get_state' }) do
      assert_nil(lua_aliases[name], name)
    end
  end)
end)
