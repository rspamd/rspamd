context("rspamd_util.mailbox_identity", function()
  local rspamd_util = require "rspamd_util"
  local rspamd_text = require "rspamd_text"

  local mailbox_identity = rspamd_util.mailbox_identity

  test('canonical form of an address string', function()
    assert_equal(mailbox_identity('user@example.com'), 'user@example.com')
    assert_equal(mailbox_identity('User@Example.COM'), 'user@example.com')
    assert_equal(mailbox_identity('user+tag@example.com'), 'user@example.com')
    assert_equal(mailbox_identity('First.Last+tag@example.com'), 'first.last@example.com')
    assert_equal(mailbox_identity('First.Last+tag@GMail.com'), 'firstlast@gmail.com')
    assert_equal(mailbox_identity('f.i.r.s.t@googlemail.com'), 'first@googlemail.com')
  end)

  test('all return values', function()
    local id, tags, user, domain, changed = mailbox_identity('First.Last+News+x@GMail.com')
    assert_equal(id, 'firstlast@gmail.com')
    assert_rspamd_table_eq({ actual = tags, expect = { 'News', 'x' } })
    assert_equal(user, 'firstlast')
    assert_equal(domain, 'gmail.com')
    assert_true(changed)

    id, tags, user, domain, changed = mailbox_identity('user@example.com')
    assert_equal(id, 'user@example.com')
    assert_nil(tags)
    assert_equal(user, 'user')
    assert_equal(domain, 'example.com')
    assert_false(changed)

    -- Case alone is a change too
    id, tags, user, domain, changed = mailbox_identity('user@Example.com')
    assert_equal(id, 'user@example.com')
    assert_nil(tags)
    assert_true(changed)
  end)

  test('tags are reported as written, empty pieces included', function()
    local function tags_of(addr, opts)
      return (select(2, mailbox_identity(addr, opts)))
    end

    assert_nil(tags_of('user@example.com'))
    assert_rspamd_table_eq({ actual = tags_of('user+tag@example.com'), expect = { 'tag' } })
    assert_rspamd_table_eq({ actual = tags_of('user+@example.com'), expect = { '' } })
    assert_rspamd_table_eq({ actual = tags_of('user+a++b@example.com'), expect = { 'a', '', 'b' } })
    assert_rspamd_table_eq({ actual = tags_of('u.ser+T.ag@gmail.com'), expect = { 'T.ag' } })
    assert_rspamd_table_eq({ actual = tags_of('a-b+c@example.com', { tag_delimiters = '+-' }),
                             expect = { 'b', 'c' } })
  end)

  test('address tables', function()
    local id, tags, user, domain = mailbox_identity({ user = 'First.Last+x', domain = 'GMAIL.com' })
    assert_equal(id, 'firstlast@gmail.com')
    assert_rspamd_table_eq({ actual = tags, expect = { 'x' } })
    assert_equal(user, 'firstlast')
    assert_equal(domain, 'gmail.com')

    -- The parts are taken as they are: an @ in the user part is not a separator
    assert_equal(mailbox_identity({ user = 'a@b', domain = 'example.com' }), 'a@b@example.com')
    assert_equal(mailbox_identity({ user = 'user' }), 'user@')
    assert_equal(mailbox_identity({ user = 'user', domain = '' }), 'user@')
    -- The input is not modified
    local addr = { user = 'User+x', domain = 'Example.com', addr = 'User+x@Example.com' }
    mailbox_identity(addr)
    assert_rspamd_table_eq({
      actual = addr,
      expect = { user = 'User+x', domain = 'Example.com', addr = 'User+x@Example.com' }
    })
  end)

  test('rspamd_text input', function()
    local id, tags = mailbox_identity(rspamd_text.fromstring('User+x@Example.com'))
    assert_equal(id, 'user@example.com')
    assert_rspamd_table_eq({ actual = tags, expect = { 'x' } })
  end)

  test('no local part: nil', function()
    assert_nil(mailbox_identity('@example.com'))
    assert_nil(mailbox_identity(''))
    assert_nil(mailbox_identity({ user = '', domain = 'example.com' }))
    assert_nil(mailbox_identity({ domain = 'example.com' }))
    assert_nil(mailbox_identity({ user = 42, domain = 'example.com' }))
    assert_nil(mailbox_identity(nil))
    assert_nil(mailbox_identity(42))
    assert_nil(mailbox_identity(true))
    assert_equal(select('#', mailbox_identity('@example.com')), 1)
  end)

  test('a local part is never emptied', function()
    assert_equal(mailbox_identity('+tag@example.com'), '+tag@example.com')
    assert_nil((select(2, mailbox_identity('+a+b@example.com'))))
    assert_equal(mailbox_identity('...@gmail.com'), '...@gmail.com')
    assert_equal(mailbox_identity('.+tag@gmail.com'), '+tag@gmail.com')
  end)

  test('no domain', function()
    local id, tags, user, domain = mailbox_identity('Login+x')
    assert_equal(id, 'login@')
    assert_rspamd_table_eq({ actual = tags, expect = { 'x' } })
    assert_equal(user, 'login')
    assert_equal(domain, '')
    assert_equal(mailbox_identity('user@'), 'user@')
    assert_equal(mailbox_identity('first.last'), 'first.last@')
  end)

  test('the last @ separates the domain; quotes are plain characters', function()
    assert_equal(mailbox_identity('a@b@Example.com'), 'a@b@example.com')
    assert_equal(mailbox_identity('"a@b"@example.com'), '"a@b"@example.com')
    assert_equal(mailbox_identity('"John Doe"@example.com'), '"john doe"@example.com')
    assert_equal(mailbox_identity('"a+b"@example.com'), '"a@example.com')
    assert_not_equal(mailbox_identity('"user"@example.com'), mailbox_identity('user@example.com'))
  end)

  test('non-ASCII: only ASCII letters are lowercased, nothing is converted', function()
    -- U-umlaut n i-diaeresis, then ASCII
    assert_equal(mailbox_identity('\195\156n\195\175Code@Example.com'),
        '\195\156n\195\175code@example.com')
    assert_not_equal(mailbox_identity('\195\156@example.com'), mailbox_identity('\195\188@example.com'))
    -- Cyrillic local part with a tag
    assert_equal(mailbox_identity('\208\191\208\190+tag@example.com'), '\208\191\208\190@example.com')
    -- Invalid UTF-8 and a zero byte are copied
    assert_equal(mailbox_identity('a\255\254B@example.com'), 'a\255\254b@example.com')
    assert_equal(mailbox_identity('A\0B@example.com'), 'a\0b@example.com')
    -- IDN: an A-label is lowercased, a U-label is a different key
    assert_equal(mailbox_identity('user@XN--Bcher-KVA.example'), 'user@xn--bcher-kva.example')
    assert_equal(mailbox_identity('user@B\195\188cher.Example'), 'user@b\195\188cher.example')
  end)

  test('option tag_delimiters', function()
    assert_equal(mailbox_identity('user-tag@example.com', { tag_delimiters = '+-' }), 'user@example.com')
    assert_equal(mailbox_identity('user+tag@example.com', { tag_delimiters = '-' }), 'user+tag@example.com')
    assert_equal(mailbox_identity('user+tag@example.com', { tag_delimiters = '' }), 'user+tag@example.com')
    assert_equal(mailbox_identity('u.ser+tag@gmail.com', { tag_delimiters = '' }), 'user+tag@gmail.com')
  end)

  test('option dotless_domains', function()
    local opts = { dotless_domains = { 'Example.COM', 'dotless.test' } }
    assert_equal(mailbox_identity('a.b@example.com', opts), 'ab@example.com')
    assert_equal(mailbox_identity('a.b@DOTLESS.test', opts), 'ab@dotless.test')
    -- The list replaces the default one
    assert_equal(mailbox_identity('a.b@gmail.com', opts), 'a.b@gmail.com')
    assert_equal(mailbox_identity('a.b+c@gmail.com', { dotless_domains = {} }), 'a.b@gmail.com')
  end)

  test('option equivalent_domains: nothing is folded unless asked', function()
    local id, _, _, domain = mailbox_identity('user@googlemail.com')
    assert_equal(id, 'user@googlemail.com')
    assert_equal(domain, 'googlemail.com')
  end)

  test('option equivalent_domains as a table', function()
    local opts = { equivalent_domains = {
      ['googlemail.com'] = 'gmail.com',
      ['alias.test'] = 'Primary.Test',
      ['moved.test'] = 'gmail.com',
      ['short.test'] = 'a-much-longer-canonical-domain.example.test',
      ['number.test'] = 42,
    } }
    local id, _, _, domain = mailbox_identity('User+x@GoogleMail.com', opts)
    assert_equal(id, 'user@gmail.com')
    assert_equal(domain, 'gmail.com')
    -- The value is lowercased
    assert_equal(mailbox_identity('user@Alias.Test', opts), 'user@primary.test')
    -- Dots are judged by the folded domain
    assert_equal(mailbox_identity('a.b@moved.test', opts), 'ab@gmail.com')
    assert_equal(mailbox_identity('user@short.test', opts),
        'user@a-much-longer-canonical-domain.example.test')
    -- One step only, and only strings count
    assert_equal(mailbox_identity('user@gmail.com', opts), 'user@gmail.com')
    assert_equal(mailbox_identity('user@number.test', opts), 'user@number.test')
    assert_equal(mailbox_identity('user@other.test', opts), 'user@other.test')
  end)

  test('option equivalent_domains as a function', function()
    local seen = {}
    local opts = { equivalent_domains = function(d)
      seen[#seen + 1] = d
      if d == 'googlemail.com' then
        return 'GMail.com'
      end
      return nil
    end }

    assert_equal(mailbox_identity('A.b@GoogleMail.COM', opts), 'ab@gmail.com')
    assert_equal(mailbox_identity('user@Example.com', opts), 'user@example.com')
    -- Not called without a domain
    assert_equal(mailbox_identity('user', opts), 'user@')
    -- Called once per address with the lowercased domain
    assert_rspamd_table_eq({ actual = seen, expect = { 'googlemail.com', 'example.com' } })
  end)

  test('an error in the equivalent_domains function is raised', function()
    local opts = { equivalent_domains = function()
      error('fold failed on purpose')
    end }
    local ok, err = pcall(mailbox_identity, 'user@example.com', opts)
    assert_false(ok)
    assert_match('fold failed on purpose', tostring(err))

    ok, err = pcall(rspamd_util.mailbox_canonical_domain, 'example.com', opts)
    assert_false(ok)
    assert_match('fold failed on purpose', tostring(err))

    -- The state is sane afterwards
    assert_equal(mailbox_identity('User@example.com'), 'user@example.com')
  end)

  test('option lowercase = false keeps the case', function()
    local opts = { lowercase = false, equivalent_domains = { ['googlemail.com'] = 'gmail.com' } }
    local id, tags, user, domain, changed = mailbox_identity('First.Last+Tag@GMail.com', opts)
    assert_equal(id, 'FirstLast@GMail.com')
    assert_rspamd_table_eq({ actual = tags, expect = { 'Tag' } })
    assert_equal(user, 'FirstLast')
    assert_equal(domain, 'GMail.com')
    assert_true(changed)

    id, tags, user, domain, changed = mailbox_identity('User@Example.COM', opts)
    assert_equal(id, 'User@Example.COM')
    assert_false(changed)

    -- A folded domain is the lowercased equivalent
    assert_equal(mailbox_identity('User@GoogleMail.COM', opts), 'User@gmail.com')
  end)

  test('invalid options are refused', function()
    assert_false(pcall(mailbox_identity, 'user@example.com', 'opts'))
    assert_false(pcall(mailbox_identity, 'user@example.com', { tag_delimiters = 1 }))
    assert_false(pcall(mailbox_identity, 'user@example.com', { tag_delimiters = {} }))
    assert_false(pcall(mailbox_identity, 'user@example.com', { dotless_domains = 'gmail.com' }))
    assert_false(pcall(mailbox_identity, 'user@example.com', { equivalent_domains = 'gmail.com' }))
    assert_false(pcall(mailbox_identity, 'user@example.com', { lowercase = 'no' }))
    -- Unknown keys are not an error
    assert_equal(mailbox_identity('user@example.com', { unknown = true }), 'user@example.com')
  end)

  test('rspamd_config in place of the options: those of the identity section', function()
    -- The configuration of the unit tests has no identity section: these
    -- are the defaults, and the result is the form an account has
    local id, tags, user, domain, changed = mailbox_identity('First.Last+news@GMail.com', rspamd_config)
    assert_equal(id, 'firstlast@gmail.com')
    assert_rspamd_table_eq({ expect = { 'news' }, actual = tags })
    assert_equal(user, 'firstlast')
    assert_equal(domain, 'gmail.com')
    assert_true(changed)

    assert_equal(mailbox_identity({ user = 'User+tag', domain = 'Example.COM' }, rspamd_config),
        'user@example.com')
    -- No remote or built-in fold comes with it
    assert_equal(mailbox_identity('user@googlemail.com', rspamd_config), 'user@googlemail.com')
    assert_nil(mailbox_identity('@example.com', rspamd_config))

    local d, folded = rspamd_util.mailbox_canonical_domain('GoogleMail.COM', rspamd_config)
    assert_equal(d, 'googlemail.com')
    assert_false(folded)

    -- Any other userdata is not a set of options
    assert_false(pcall(mailbox_identity, 'user@example.com',
        require('rspamd_text').fromstring('opts')))
  end)

  test('addresses longer than the stack buffer', function()
    local long_user = string.rep('Ab.', 300)
    local opts = { equivalent_domains = {
      ['short.test'] = string.rep('long-label.', 80) .. 'example.test',
    } }

    local id, tags = mailbox_identity(long_user .. 'x+tag@Example.com')
    assert_equal(id, string.rep('ab.', 300) .. 'x@example.com')
    assert_rspamd_table_eq({ actual = tags, expect = { 'tag' } })

    assert_equal(mailbox_identity(long_user .. 'x@gmail.com'), string.rep('ab', 300) .. 'x@gmail.com')

    -- The fold makes a short address long, and a long one longer
    assert_equal(mailbox_identity('user@short.test', opts),
        'user@' .. string.rep('long-label.', 80) .. 'example.test')
    assert_equal(mailbox_identity(long_user .. 'x@short.test', opts),
        string.rep('ab.', 300) .. 'x@' .. string.rep('long-label.', 80) .. 'example.test')
  end)

  test('mailbox_canonical_domain', function()
    local canonical_domain = rspamd_util.mailbox_canonical_domain
    local opts = { equivalent_domains = {
      ['googlemail.com'] = 'GMail.com',
      ['short.test'] = string.rep('long-label.', 80) .. 'example.test',
    } }

    local d, folded = canonical_domain('Example.COM')
    assert_equal(d, 'example.com')
    assert_false(folded)

    -- No fold unless asked
    assert_equal(canonical_domain('googlemail.com'), 'googlemail.com')

    d, folded = canonical_domain('GoogleMail.COM', opts)
    assert_equal(d, 'gmail.com')
    assert_true(folded)

    assert_equal(canonical_domain('short.test', opts), string.rep('long-label.', 80) .. 'example.test')
    assert_equal(canonical_domain(string.rep('Long-Label.', 80) .. 'Example.test', opts),
        string.rep('long-label.', 80) .. 'example.test')
    assert_equal(canonical_domain('Example.COM', { lowercase = false }), 'Example.COM')
    assert_equal(canonical_domain('GoogleMail.COM',
        { lowercase = false, equivalent_domains = opts.equivalent_domains }), 'gmail.com')
    assert_equal(canonical_domain(''), '')
    assert_nil(canonical_domain(nil))
    assert_nil(canonical_domain(42))
    assert_false(pcall(canonical_domain, 'example.com', 'opts'))
  end)
end)
