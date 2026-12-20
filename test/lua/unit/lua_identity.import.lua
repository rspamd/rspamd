-- Alias tables of an MTA as entries of the identity directory: the parsers
-- behind `rspamadm identity import`

context("Identity directory import", function()
  local import = require "lua_identity.import"
  local values = require "lua_identity.values"

  -- `key=account` (or `key=>tenant`) of every entry, in the order of the report
  local function flat(report)
    local out = {}
    for _, e in ipairs(report.entries) do
      if e.value.account then
        out[#out + 1] = e.key .. '=' .. e.value.account
      else
        out[#out + 1] = e.key .. '=>' .. e.value.tenant
      end
    end
    return table.concat(out, ' ')
  end

  local function has_warning(report, what)
    for _, w in ipairs(report.warnings) do
      if w:find(what, 1, true) then
        return true
      end
    end
    return false
  end

  context("logical lines", function()
    test("Comments, empty lines and continuations", function()
      local lines = import.logical_lines(table.concat({
        '# a comment',
        '',
        'first one',
        '   two',
        '\t# a comment inside',
        '',
        '\tthree  ',
        'second\r',
        '   ',
        '  orphan before anything? no: it goes on with `second`',
      }, '\n'))
      assert_equal(2, #lines)
      assert_equal('first one two three', lines[1].text)
      assert_equal(3, lines[1].lineno)
      assert_equal('second orphan before anything? no: it goes on with `second`', lines[2].text)
      assert_equal(8, lines[2].lineno)
    end)

    test("A continuation with nothing before it is dropped", function()
      local lines = import.logical_lines('  lost\nkept x\n')
      assert_equal(1, #lines)
      assert_equal('kept x', lines[1].text)
      assert_equal(2, lines[1].lineno)
    end)

    test("Nothing at all", function()
      assert_equal(0, #import.logical_lines(''))
      assert_equal(0, #import.logical_lines('\n\n# only\n'))
    end)
  end)

  context("Postfix virtual", function()
    test("One alias, one mailbox", function()
      local r = import.parse_virtual('Sales@Example.COM  Bob@Example.com\n')
      assert_equal('a:sales@example.com=bob@example.com', flat(r))
      assert_equal(1, r.stats.lines)
      assert_equal(1, r.stats.aliases)
      assert_equal(1, r.stats.entries)
      assert_equal(0, r.stats.warnings)
    end)

    test("Entries are sorted by key", function()
      local r = import.parse_virtual('z@example.com a@example.com\nb@example.com a@example.com\n')
      assert_equal('a:b@example.com=a@example.com a:z@example.com=a@example.com', flat(r))
    end)

    test("Several targets are left out and counted", function()
      local r = import.parse_virtual(table.concat({
        'list@example.com  a@example.com, b@example.com',
        'blanks@example.com  a@example.com b@example.com',
        'folded@example.com  a@example.com,',
        '    b@example.com',
        'one@example.com   a@example.com',
      }, '\n'))
      assert_equal('a:one@example.com=a@example.com', flat(r))
      assert_equal(3, r.stats.multi)
      assert_equal(3, r.stats.warnings)
      assert_true(has_warning(r, 'line 1: the alias list@example.com is left out'))
      assert_true(has_warning(r, 'line 3: the alias folded@example.com'))
    end)

    test("A catch-all is left out and counted", function()
      local r = import.parse_virtual('@example.com  box@example.com\nx@example.com y@example.com\n')
      assert_equal('a:x@example.com=y@example.com', flat(r))
      assert_equal(1, r.stats.catchall)
      assert_true(has_warning(r, 'the catch-all @example.com is left out'))
    end)

    test("Aliases of aliases are followed", function()
      local r = import.parse_virtual(table.concat({
        'a@example.com  b@example.com',
        'b@example.com  c@example.com',
        'c@example.com  real@example.org',
      }, '\n'))
      assert_equal('a:a@example.com=real@example.org a:b@example.com=real@example.org ' ..
          'a:c@example.com=real@example.org', flat(r))
    end)

    test("An alias that ends in a list is a list", function()
      local r = import.parse_virtual(table.concat({
        'a@example.com  b@example.com',
        'b@example.com  x@example.com, y@example.com',
      }, '\n'))
      assert_equal('', flat(r))
      assert_equal(2, r.stats.multi)
    end)

    test("Loops end", function()
      local r = import.parse_virtual(table.concat({
        'a@example.com  b@example.com',
        'b@example.com  a@example.com',
        'ok@example.com  real@example.com',
      }, '\n'))
      assert_equal('a:ok@example.com=real@example.com', flat(r))
      assert_equal(2, r.stats.loops)
    end)

    test("A chain that is too long is given up", function()
      local lines = {}
      for i = 1, import.max_depth + 2 do
        lines[i] = string.format('a%d@example.com a%d@example.com', i, i + 1)
      end
      local r = import.parse_virtual(table.concat(lines, '\n'))
      -- The first two are further from the end than the limit
      assert_equal(2, r.stats.loops)
      assert_equal(import.max_depth, r.stats.entries)
    end)

    test("An alias of itself says nothing", function()
      local r = import.parse_virtual('user@example.com user@example.com\nUp@example.com up@EXAMPLE.com\n')
      assert_equal('', flat(r))
      assert_equal(2, r.stats.self)
      assert_equal(0, r.stats.warnings)
    end)

    test("The first definition of an alias is kept", function()
      local r = import.parse_virtual('a@example.com one@example.com\nA@Example.com two@example.com\n')
      assert_equal('a:a@example.com=one@example.com', flat(r))
      assert_equal(1, r.stats.duplicates)
      assert_true(has_warning(r, 'line 2: the alias a@example.com is defined again'))
    end)

    test("Names with no domain need a domain", function()
      local text = 'info  bob@example.com\nteam@example.com  alice\n'
      local r = import.parse_virtual(text)
      assert_equal('', flat(r))
      assert_equal(2, r.stats.unqualified)

      r = import.parse_virtual(text, { domain = 'Example.NET' })
      assert_equal('a:info@example.net=bob@example.com a:team@example.com=alice@example.net', flat(r))
      assert_equal(0, r.stats.unqualified)
    end)

    test("The line of a virtual alias domain", function()
      local text = 'example.com  anything\ninfo@example.com bob@example.org\n'
      local r = import.parse_virtual(text, { domain = 'example.com' })
      assert_equal('a:info@example.com=bob@example.org', flat(r))
      assert_equal(1, r.stats.domain_lines)
      assert_equal(0, r.stats.warnings)
      -- Every domain that is named, not only the first
      r = import.parse_virtual('Second.Example x\n', { domain = 'example.com', domains = { 'second.example' } })
      assert_equal(1, r.stats.domain_lines)
      assert_equal(0, r.stats.aliases)
    end)

    test("A tenant makes entries of the named domains", function()
      local r = import.parse_virtual('info@example.com bob@example.com\n',
          { domains = { 'Example.com', 'example.org', 'example.com' }, tenant = 'acme' })
      assert_equal('a:info@example.com=bob@example.com d:example.com=>acme d:example.org=>acme', flat(r))
      assert_equal(3, r.stats.entries)
    end)

    test("Bad options", function()
      local r, why = import.parse_virtual('', { tenant = 'acme' })
      assert_nil(r)
      assert_equal('a tenant needs the domains that are its own', why)
      r, why = import.parse_virtual('', { tenant = 'Not An Id', domain = 'example.com' })
      assert_nil(r)
      assert_match('bad tenant id', why)
      r, why = import.parse_virtual('', { domain = 'no domain!' })
      assert_nil(r)
      assert_match('is no domain name', why)
    end)

    test("Targets that are no mailboxes", function()
      local r = import.parse_virtual(table.concat({
        'cmd@example.com  |/usr/bin/procmail',
        'file@example.com /var/mail/archive',
        'bad@example.com  user@exa$mple.com',
        'ok@example.com   real@example.com',
      }, '\n'))
      assert_equal('a:ok@example.com=real@example.com', flat(r))
      assert_equal(3, r.stats.not_mailbox)
    end)

    test("Lines that are not aliases", function()
      local r = import.parse_virtual('lonely@example.com\n@ x@example.com\nq@bad_domain! x@example.com\n')
      assert_equal('', flat(r))
      -- No target; a pattern that is no address
      assert_equal(2, r.stats.bad)
      assert_equal(1, r.stats.catchall)
    end)

    test("What an entry cannot hold is left out", function()
      local r = import.parse_virtual('a#b@example.com real@example.com\nok@example.com "we ird"@example.com\n')
      assert_equal('a:ok@example.com=we ird@example.com', flat(r))
      assert_equal(1, r.stats.bad)
    end)

    test("The canonical form of the account", function()
      local r = import.parse_virtual('info@example.com Bob+tag@Example.com\nbob+x@example.com bob@example.com\n', {
        canonical = function(addr)
          return (addr:gsub('%+[^@]*', ''))
        end,
      })
      -- The tag of the target is gone; the tagged alias is its own account
      assert_equal('a:info@example.com=bob@example.com', flat(r))
      assert_equal(1, r.stats.self)
    end)

    test("Warnings are counted beyond the ones that are kept", function()
      local lines = {}
      for i = 1, import.max_warnings + 10 do
        lines[i] = string.format('@d%d.example box@example.com', i)
      end
      local r = import.parse_virtual(table.concat(lines, '\n'))
      assert_equal(import.max_warnings, #r.warnings)
      assert_equal(import.max_warnings + 10, r.stats.warnings)
      assert_equal(import.max_warnings + 10, r.stats.catchall)
    end)
  end)

  context("aliases file", function()
    test("A domain is required", function()
      local r, why = import.parse_aliases('postmaster: root\n')
      assert_nil(r)
      assert_match('have no domain', why)
    end)

    test("Names and targets live in the given domain", function()
      local r = import.parse_aliases(table.concat({
        '# See aliases(5)',
        'Postmaster: root',
        'root:   admin@example.org',
        'abuse:\tbob',
      }, '\n'), { domain = 'example.com' })
      assert_equal('a:abuse@example.com=bob@example.com a:postmaster@example.com=admin@example.org ' ..
          'a:root@example.com=admin@example.org', flat(r))
      assert_equal(3, r.stats.entries)
      assert_equal(0, r.stats.warnings)
    end)

    test("Lists, commands, files and includes are left out", function()
      local r = import.parse_aliases(table.concat({
        'staff: alice, bob',
        'folded: alice,',
        '   bob',
        'pipe: "|/usr/bin/vacation alice"',
        'rawpipe: |/usr/bin/true',
        'archive: /var/mail/archive',
        'big: :include:/etc/mail/big.list',
        'viaList: staff',
        'fine: alice',
      }, '\n'), { domain = 'example.com' })
      assert_equal('a:fine@example.com=alice@example.com', flat(r))
      assert_equal(3, r.stats.multi)
      assert_equal(4, r.stats.not_mailbox)
      assert_true(has_warning(r, 'its target is no mailbox (command)'))
      assert_true(has_warning(r, 'its target is no mailbox (include)'))
      assert_true(has_warning(r, 'its target is no mailbox (file)'))
    end)

    test("Quoted names and lines that are no aliases", function()
      local r = import.parse_aliases(table.concat({
        '"odd name": alice',
        'no colon here',
        ': nobody',
        'empty:',
        'full@example.org: alice',
      }, '\n'), { domain = 'example.com' })
      assert_equal('a:odd name@example.com=alice@example.com', flat(r))
      assert_equal(4, r.stats.bad)
    end)

    test("An alias named as a table method", function()
      local r = import.parse_aliases('get: alice\ntargets: get\n', { domain = 'example.com' })
      assert_equal('a:get@example.com=alice@example.com a:targets@example.com=alice@example.com', flat(r))
    end)

    test("A name that is its own target is the mailbox", function()
      local r = import.parse_aliases('root: root\nadmin: root\n', { domain = 'example.com' })
      assert_equal('a:admin@example.com=root@example.com', flat(r))
      assert_equal(1, r.stats.self)
    end)

    test("A tenant for the domain", function()
      local r = import.parse_aliases('postmaster: root\n', { domain = 'example.com', tenant = 'acme' })
      assert_equal('a:postmaster@example.com=root@example.com d:example.com=>acme', flat(r))
    end)
  end)

  context("output", function()
    local report = import.parse_virtual('info@example.com bob@example.com\n"two words"@example.com bob@example.com\n',
        { domains = { 'example.com' }, tenant = 'acme' })

    test("Lines of the maps of the directory", function()
      assert_rspamd_table_eq({
        expect = {
          'info@example.com {"account":"bob@example.com"}',
          '"two words@example.com" {"account":"bob@example.com"}',
        },
        actual = import.map_lines(report.entries, 'a'),
      })
      assert_rspamd_table_eq({
        expect = { 'example.com acme' },
        actual = import.map_lines(report.entries, 'd'),
      })
    end)

    test("Keys and values of Redis", function()
      assert_rspamd_table_eq({
        expect = {
          { 'rsid:a:info@example.com', '{"account":"bob@example.com"}' },
          { 'rsid:a:two words@example.com', '{"account":"bob@example.com"}' },
          { 'rsid:d:example.com', 'acme' },
        },
        actual = import.redis_pairs(report.entries, 'rsid:'),
      })
    end)

    test("The directory reads what is written", function()
      for _, pair in ipairs(import.redis_pairs(report.entries, '')) do
        local kind, key = pair[1]:sub(1, 1), pair[1]:sub(3)
        local entry, why = values.parse(kind, key, pair[2])
        assert_not_nil(entry, why)
        if kind == 'a' then
          assert_equal('bob@example.com', entry.account)
          assert_nil(entry.tenant)
        else
          assert_equal('acme', entry.tenant)
        end
      end
    end)
  end)

  context("read_file", function()
    local path = os.tmpname()

    test("A file under the limit", function()
      local f = assert(io.open(path, 'w'))
      f:write('a: b\n')
      f:close()
      assert_equal('a: b\n', import.read_file(path))
      assert_equal('a: b\n', import.read_file(path, 5))
    end)

    test("A file above the limit is not read", function()
      local text, why = import.read_file(path, 4)
      assert_nil(text)
      assert_match('above the limit of 4', why)
    end)

    test("A limit with a fraction is a limit in whole bytes", function()
      -- What `--max-size 5.5` gives: an error of `read` and of `%d` under
      -- Lua 5.3+ unless the fraction is dropped first
      assert_equal('a: b\n', import.read_file(path, 5.5))
      assert_equal('a: b\n', import.read_file(path, 5.0))

      local text, why = import.read_file(path, 4.75)
      assert_nil(text)
      assert_match('has 5 bytes, which is above the limit of 4$', why)
    end)

    test("A limit that no integer holds is a very large limit", function()
      -- What `--max-size 1e19` gives. Lua 5.3+ has no integer for these, and
      -- its `read` and `%d` take nothing else
      for _, limit in ipairs({ 1e19, 2 ^ 63, 2 ^ 53, 2 ^ 53 + 2, math.huge, '1e19' }) do
        assert_equal('a: b\n', import.read_file(path, limit))
      end
    end)

    test("A limit that is no size is refused", function()
      for _, limit in ipairs({ -1, -0.5, 0 / 0, -math.huge, 'many', {} }) do
        local text, why = import.read_file(path, limit)
        assert_nil(text)
        assert_match('^the size limit must be a number of bytes, got ', why)
      end
    end)

    test("A limit of zero bytes", function()
      local text, why = import.read_file(path, 0)
      assert_nil(text)
      assert_match('has 5 bytes, which is above the limit of 0$', why)
    end)

    test("A file of many pieces", function()
      -- More than one `read`, the last one is short
      local line = string.rep('x', 62) .. '\n'
      local content = string.rep(line, 3000) .. 'end'
      local big = os.tmpname()
      local f = assert(io.open(big, 'w'))
      f:write(content)
      f:close()

      assert_equal(189003, #content)
      assert_true(import.read_file(big) == content)
      assert_true(import.read_file(big, #content) == content)
      -- A limit as large as this one costs no memory of its own
      assert_true(import.read_file(big, 2 ^ 50) == content)

      local text, why = import.read_file(big, #content - 1)
      assert_nil(text)
      assert_match('has 189003 bytes, which is above the limit of 189002$', why)

      -- The end of a piece is the end of the file
      f = assert(io.open(big, 'w'))
      f:write(string.rep('y', 2 * 64 * 1024))
      f:close()
      assert_equal(131072, #import.read_file(big))
      assert_equal(131072, #import.read_file(big, 131072))

      text, why = import.read_file(big, 131071)
      assert_nil(text)
      assert_match('has 131072 bytes, which is above the limit of 131071$', why)

      f = assert(io.open(big, 'w'))
      f:close()
      assert_equal('', import.read_file(big))
      assert_equal('', import.read_file(big, 0))

      os.remove(big)
    end)

    test("A file that is larger than it says", function()
      -- A device tells no size and never ends: the limit ends it
      local dev = io.open('/dev/zero', 'rb')

      if dev then
        dev:close()

        local text, why = import.read_file('/dev/zero', 100000)
        assert_nil(text)
        assert_match('/dev/zero is above the limit of 100000 bytes$', why)

        text, why = import.read_file('/dev/zero', 0)
        assert_nil(text)
        assert_match('/dev/zero is above the limit of 0 bytes$', why)
      end
    end)

    test("A file that cannot be read is no empty table", function()
      -- A directory opens for reading and fails at the first `read`, unless
      -- it has told a size of its own that is above every limit
      local dir = io.open('/', 'rb')

      if dir then
        dir:close()

        local text, why = import.read_file('/')
        assert_nil(text)
        assert_true(why:find('^cannot read /: ') ~= nil or why:find('above the limit of') ~= nil)
      end
    end)

    test("A file that is not there", function()
      os.remove(path)
      local text, why = import.read_file(path)
      assert_nil(text)
      assert_match('cannot open', why)
    end)
  end)
end)
