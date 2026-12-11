-- MIME address list parser tests (rspamd_email_address_from_mime via util.parse_mail_address)

context("MIME address list parser", function()
  local util = require "rspamd_util"
  local fun = require "fun"

  -- Each case: {input, {expected entries}}; every expected entry is a subset
  -- match over addr/user/domain/name/valid
  local cases = {
    -- Single addresses
    { 'a@example.com',
      { { addr = 'a@example.com', user = 'a', domain = 'example.com', valid = true } } },
    { '<a@example.com>',
      { { addr = 'a@example.com', valid = true } } },
    { 'A Name <a@example.com>',
      { { addr = 'a@example.com', name = 'A Name', valid = true } } },
    { '"Quoted Name" <a@example.com>',
      { { addr = 'a@example.com', name = 'Quoted Name', valid = true } } },
    { '"René"@dømi.fo, <"René"@dømi.fo>',
      { { user = 'René', domain = 'dømi.fo', valid = true },
        { user = 'René', domain = 'dømi.fo', valid = true } } },
    { '"quoted;semi"@example.com',
      { { user = 'quoted;semi', domain = 'example.com', valid = true } } },
    { '"a\\"b"@example.com, "Quoted Name" <other@example.org>',
      { { user = 'a"b', domain = 'example.com', valid = true },
        { addr = 'other@example.org', name = 'Quoted Name', valid = true } } },
    { [["a\\b"@example.com]], { { user = [[a\b]], valid = true } } },
    { 'a@example.com (ignored comment)',
      { { addr = 'a@example.com', valid = true } } },
    { 'Тест <a@example.com>',
      { { addr = 'a@example.com', name = 'Тест', valid = true } } },

    -- Comments: can be nested (RFC 5322 3.2.2) and must never change which
    -- mailbox is extracted; a quote inside a comment is plain comment text
    { '(a) "<x@evil.example>" <alice@example.com>',
      { { addr = 'alice@example.com', name = '<x@evil.example>', valid = true } } },
    { '((a) ) "<x@evil.example>" <alice@example.com>',
      { { addr = 'alice@example.com', name = '<x@evil.example>', valid = true } } },
    { '((a)) "<x@evil.example>" <alice@example.com>',
      { { addr = 'alice@example.com', name = '<x@evil.example>', valid = true } } },
    { '((a)) <alice@example.com>',
      { { addr = 'alice@example.com', valid = true } } },
    { '(a(b(c))d) <alice@example.com>',
      { { addr = 'alice@example.com', valid = true } } },
    { '(a)(b) <alice@example.com>',
      { { addr = 'alice@example.com', valid = true } } },
    { '(a)"Name" <alice@example.com>',
      { { addr = 'alice@example.com', name = 'Name', valid = true } } },
    { '(a "<x@evil.example>") <alice@example.com>',
      { { addr = 'alice@example.com', valid = true } } },
    { '(a \\) "<x@evil.example>") <alice@example.com>',
      { { addr = 'alice@example.com', valid = true } } },
    { 'alice@example.com ((nested) comment)',
      { { addr = 'alice@example.com', valid = true } } },
    { '"Paren ((a)) Name" <alice@example.com>',
      { { addr = 'alice@example.com', name = 'Paren ((a)) Name', valid = true } } },
    { 'Smile :) <alice@example.com>',
      { { addr = 'alice@example.com', name = 'Smile :)', valid = true } } },
    { 'alice(c)@(c)example.com',
      { { addr = 'alice@example.com', valid = true } } },

    -- A quoted local part can hold `>' and a whole fake address: the domain
    -- is the one after the quoted string
    { '<"a>b"@example.com>',
      { { user = 'a>b', domain = 'example.com', valid = true } } },
    { '<"<x@evil.example>"@example.com>',
      { { user = '<x@evil.example>', domain = 'example.com', valid = true } } },
    { 'Name <"<x@evil.example>" @ example.com>',
      { { user = '<x@evil.example>', domain = 'example.com', name = 'Name', valid = true } } },
    { '"<x@evil.example>" <"a\\">b"@example.com>',
      { { user = 'a">b', domain = 'example.com', name = '<x@evil.example>', valid = true } } },
    -- An unclosed quote in an angle address is not a quoted local part
    { '<"a\\"b>c"@example.com>',
      { { addr = 'a"b>c@example.com', user = 'a"b>c', domain = 'example.com', valid = true } } },
    -- An unclosed quote with escaped quotes after it: the address still ends at `>'
    { '<"a\\"@example.com>, b@example.org',
      { { domain = 'example.com', valid = false },
        { addr = 'b@example.org', valid = true } } },
    { '<"a\\"\\"\\"@example.com>, <"c>d"@example.org>',
      { { domain = 'example.com', valid = false },
        { user = 'c>d', domain = 'example.org', valid = true } } },
    { '<"x@a.example>, <alice@example.com>',
      { { domain = 'a.example' },
        { addr = 'alice@example.com', valid = true } } },

    -- CFWS around `@' (RFC 5322 3.4.1)
    -- `raw' is the address as it is written, `addr' is the normalised one
    { 'alice @ example.com',
      { { addr = 'alice@example.com', raw = 'alice @ example.com', user = 'alice',
          domain = 'example.com', valid = true } } },
    { '<alice@ example.com>',
      { { addr = 'alice@example.com', raw = '<alice@ example.com>', domain = 'example.com',
          valid = true } } },
    { '<alice@example.com>',
      { { addr = 'alice@example.com', raw = '<alice@example.com>', valid = true } } },
    { 'Name <alice (c) @ (c) example.com>',
      { { addr = 'alice@example.com', name = 'Name', valid = true } } },
    -- ... and after a bare quoted local part
    { '"alice" @example.com',
      { { addr = 'alice@example.com', user = 'alice', domain = 'example.com',
          raw = '"alice" @example.com', valid = true } } },
    { '"alice" @ example.com',
      { { addr = 'alice@example.com', user = 'alice', domain = 'example.com', valid = true } } },
    { '"alice"\t@example.com',
      { { addr = 'alice@example.com', user = 'alice', domain = 'example.com', valid = true } } },
    { '"alice" (c) @ (c) example.com (c)',
      { { addr = 'alice@example.com', user = 'alice', domain = 'example.com', valid = true } } },
    { '"al\\"ice" @example.com',
      { { user = 'al"ice', domain = 'example.com', valid = true } } },
    { '"a, b" @example.com , "Quoted Name" <other@example.org>; "c" @example.net',
      { { user = 'a, b', domain = 'example.com', valid = true },
        { addr = 'other@example.org', name = 'Quoted Name', valid = true },
        { addr = 'c@example.net', user = 'c', valid = true } } },
    -- A quoted display name stays one when a mailbox follows `@'
    { '"Name" @john <j@example.com>',
      { { addr = 'j@example.com', name = 'Name @john', valid = true } } },
    { '"Name" @ john <j@example.com>',
      { { addr = 'j@example.com', valid = true } } },
    { 'John @john <j@example.com>',
      { { addr = 'j@example.com', name = 'John @john', valid = true } } },

    -- Comma-separated lists
    { 'a@example.com,b@example.org',
      { { addr = 'a@example.com', valid = true },
        { addr = 'b@example.org', valid = true } } },
    { 'a@example.com, b@example.org',
      { { addr = 'a@example.com', valid = true },
        { addr = 'b@example.org', valid = true } } },
    { 'A <a@x.com>, B <b@y.com>',
      { { addr = 'a@x.com', name = 'A', valid = true },
        { addr = 'b@y.com', name = 'B', valid = true } } },
    { 'a@x.com,,b@y.com',
      { { addr = 'a@x.com', valid = true },
        { addr = 'b@y.com', valid = true } } },
    { 'a@x.com,',
      { { addr = 'a@x.com', valid = true } } },

    -- Semicolon-separated lists: not an RFC 5322 list separator, but a
    -- pervasive real-world (Outlook-style) convention treated like a comma
    { 'user1@example.com;user2@example.com',
      { { addr = 'user1@example.com', user = 'user1', valid = true },
        { addr = 'user2@example.com', user = 'user2', valid = true } } },
    { 'user1@example.com; user2@example.com',
      { { addr = 'user1@example.com', valid = true },
        { addr = 'user2@example.com', valid = true } } },
    { 'A <a@x.com>; B <b@y.com>',
      { { addr = 'a@x.com', name = 'A', valid = true },
        { addr = 'b@y.com', name = 'B', valid = true } } },
    { 'a@x.com, b@y.com; c@z.com',
      { { addr = 'a@x.com', valid = true },
        { addr = 'b@y.com', valid = true },
        { addr = 'c@z.com', valid = true } } },
    { 'a@x.com;',
      { { addr = 'a@x.com', valid = true } } },

    -- Separators in display names: quoted ones are preserved, unquoted ones
    -- drop the leading part of the phrase (same for ',' and ';')
    { '"Semi; Name" <a@x.com>',
      { { addr = 'a@x.com', name = 'Semi; Name', valid = true } } },
    { 'Semi; Name <a@x.com>',
      { { addr = 'a@x.com', name = 'Name', valid = true } } },
    { 'Comma, Name <a@x.com>',
      { { addr = 'a@x.com', name = 'Name', valid = true } } },

    -- Group constructs: members are extracted, the group display name is
    -- currently glued to the first member (heuristic parse), the trailing
    -- ';' terminates the last member cleanly
    { 'mygroup: a@x.com, b@y.com;',
      { { domain = 'x.com' },
        { addr = 'b@y.com', user = 'b', domain = 'y.com', valid = true } } },

    -- No addresses at all: a single fake entry holding the text as the name
    { 'Undisclosed recipients',
      { { addr = '', name = 'Undisclosed recipients' } } },

    -- Empty group: no members, no entries (same as `undisclosed-recipients:,')
    { 'undisclosed-recipients:;', {} },
  }

  -- The lookahead for a quoted local part looks at every byte once: with a
  -- scan from each escaped quote this input takes many seconds
  test("Parse MIME addr list: escaped quotes in an unclosed local part are read once", function()
    local started = os.clock()
    local res = util.parse_mail_address('<"' .. string.rep('\\"', 200000) .. '@example.com>')
    assert_true(os.clock() - started < 2, 'parsing takes too long')
    assert_not_nil(res)
    assert_equal(1, #res)
    assert_equal('example.com', res[1].domain)
  end)

  fun.each(function(case)
    test("Parse MIME addr list: " .. case[1], function()
      local res = util.parse_mail_address(case[1])
      local nexpected = #case[2]

      if nexpected == 0 then
        assert_true(res == nil or #res == 0,
            string.format('expected no addresses, got %s', res and #res or 0))
        return
      end

      assert_not_nil(res, 'should parse ' .. case[1])
      assert_equal(#res, nexpected,
          string.format('expected %s addresses, got %s', nexpected, #res))

      for i, expected in ipairs(case[2]) do
        local got = res[i]
        for k, ex in pairs(expected) do
          if k == 'valid' then
            assert_equal(got.flags.valid or false, ex,
                string.format('[%d] validity mismatch for %s', i, case[1]))
          else
            assert_equal(got[k], ex,
                string.format('[%d] field %s mismatch for %s', i, k, case[1]))
          end
        end
      end
    end)
  end, cases)
end)
