-- Differential test of the mailbox canonicaliser wrappers:
-- lua_aliases.mailbox_identity, lua_aliases.canonical_domain,
-- lua_aliases.apply_service_rules and lua_util.remove_email_aliases are
-- wrappers over the canonicaliser in the core now. The Lua code that they
-- replace is kept below as the reference and both are run over a fixed list
-- of addresses. Every result that differs must be listed in `expected_diffs`
-- with the reason, and every listed difference must show up.

context("Mailbox canonicaliser - differential against the Lua reference", function()
  local lua_util = require "lua_util"
  local lua_aliases = require "lua_aliases"
  local unpack_fn = table.unpack or unpack -- luacheck: ignore 143

  -- Equivalent domains for this test. They are registered in lua_aliases
  -- (the state is global there, so the pair of the lua_aliases unit test is
  -- repeated to make the result independent of the order of the files) and
  -- mirrored in the reference below
  local test_equivalent_domains = {
    ['alias.test'] = 'primary.test',
    ['moved.test'] = 'gmail.com',
    ['short.test'] = 'a-much-longer-canonical-domain.example.test',
  }
  assert(lua_aliases.init_equivalent_domains(nil, test_equivalent_domains))

  --[[ Reference: the functions as they were in lualib/lua_aliases.lua and
  lualib/lua_util.lua before the canonicaliser moved to the core ]]--

  local ref = {}

  function ref.apply_service_rules(email_addr)
    local function check_gmail_user(addr)
      -- Remove all points
      local no_dots_user = string.gsub(addr.user, '%.', '')
      local cap, pluses = string.match(no_dots_user, '^([^%+][^%+]*)(%+.*)$')
      if cap then
        return cap, lua_util.str_split(pluses, '+'), nil
      elseif no_dots_user ~= addr.user then
        return no_dots_user, {}, nil
      end

      return nil
    end

    local function check_address(addr)
      if addr.user then
        local cap, pluses = string.match(addr.user, '^([^%+][^%+]*)(%+.*)$')
        if cap then
          return cap, lua_util.str_split(pluses, '+'), nil
        end
      end

      return nil
    end

    local function check_gmail(addr)
      local nu, tags, nd = check_gmail_user(addr)
      if nu then
        return nu, tags, nd
      end
      return nil
    end

    local specific_domains = {
      ['gmail.com'] = check_gmail,
      ['googlemail.com'] = check_gmail,
    }

    if email_addr then
      if email_addr.domain and specific_domains[email_addr.domain] then
        local nu, tags, nd = specific_domains[email_addr.domain](email_addr)
        if nu or nd then
          return nu, tags, nd
        end
      else
        local nu, tags, nd = check_address(email_addr)
        if nu or nd then
          return nu, tags, nd
        end
      end

      return nil
    end
  end

  local builtin_equivalent_domains = {
    ['googlemail.com'] = 'gmail.com',
  }
  -- No maps are registered in the unit tests
  local equivalent_domains_maps = {}
  local equivalent_domains_inline = test_equivalent_domains

  function ref.canonical_domain(domain)
    if not domain or domain == '' then
      return domain
    end

    local d = domain:lower()

    for _, map in ipairs(equivalent_domains_maps) do
      local canonical = map:get_key(d)
      if type(canonical) == 'string' and canonical ~= '' then
        return canonical:lower()
      end
    end

    return equivalent_domains_inline[d] or builtin_equivalent_domains[d] or d
  end

  function ref.mailbox_identity(addr)
    local user, domain

    if type(addr) == 'string' then
      user, domain = addr:match('^(.*)@([^@]*)$')
      if not user then
        user, domain = addr, ''
      end
    elseif type(addr) == 'table' then
      user, domain = addr.user, addr.domain
    end

    if not user or user == '' then
      return nil
    end

    user = user:lower()
    domain = ref.canonical_domain(domain or '')

    local nu = ref.apply_service_rules({ user = user, domain = domain })
    if nu and nu ~= '' then
      user = nu
    end

    return user .. '@' .. domain, domain
  end

  function ref.remove_email_aliases(email_addr)
    local rspamd_str_split = lua_util.str_split

    local function check_gmail_user(addr)
      -- Remove all points
      local no_dots_user = string.gsub(addr.user, '%.', '')
      local cap, pluses = string.match(no_dots_user, '^([^%+][^%+]*)(%+.*)$')
      if cap then
        return cap, rspamd_str_split(pluses, '+'), nil
      elseif no_dots_user ~= addr.user then
        return no_dots_user, {}, nil
      end

      return nil
    end

    local function check_address(addr)
      if addr.user then
        local cap, pluses = string.match(addr.user, '^([^%+][^%+]*)(%+.*)$')
        if cap then
          return cap, rspamd_str_split(pluses, '+'), nil
        end
      end

      return nil
    end

    local function set_addr(addr, new_user, new_domain)
      if new_user then
        addr.user = new_user
      end
      if new_domain then
        addr.domain = new_domain
      end

      if addr.domain then
        addr.addr = string.format('%s@%s', addr.user, addr.domain)
      else
        addr.addr = string.format('%s@', addr.user)
      end

      if addr.name and #addr.name > 0 then
        addr.raw = string.format('"%s" <%s>', addr.name, addr.addr)
      else
        addr.raw = string.format('<%s>', addr.addr)
      end
    end

    local function check_gmail(addr)
      local nu, tags, nd = check_gmail_user(addr)

      if nu then
        return nu, tags, nd
      end

      return nil
    end

    local function check_googlemail(addr)
      local nd = 'gmail.com'
      local nu, tags = check_gmail_user(addr)

      if nu then
        return nu, tags, nd
      end

      return nil, nil, nd
    end

    local specific_domains = {
      ['gmail.com'] = check_gmail,
      ['googlemail.com'] = check_googlemail,
    }

    if email_addr then
      if email_addr.domain and specific_domains[email_addr.domain] then
        local nu, tags, nd = specific_domains[email_addr.domain](email_addr)
        if nu or nd then
          set_addr(email_addr, nu, nd)

          return nu, tags
        end
      else
        local nu, tags, nd = check_address(email_addr)
        if nu or nd then
          set_addr(email_addr, nu, nd)

          return nu, tags
        end
      end

      return nil
    end
  end

  --[[ The fixed inputs: { user part, domain[, display name] } ]]--

  local long_user = string.rep('Long.User', 70) -- 630 bytes: beyond the stack buffer of the binding

  local cases = {
    -- Plain and case
    { 'user', 'example.com' },
    { 'User', 'Example.COM' },
    { 'postmaster', 'localhost' },
    { 'user', 'example.com', 'John Doe' },
    -- Plus tags
    { 'user+tag', 'example.com' },
    { 'user+tag1+tag2', 'example.com' },
    { 'User+Tag', 'Example.com', 'Tagged User' },
    { 'user+', 'example.com' },
    { 'user++tag', 'example.com' },
    { 'user+a+', 'example.com' },
    { 'user+t.a.g', 'example.com' },
    { 'user-tag', 'example.com' },
    { 'user=tag', 'example.com' },
    -- A delimiter in the first position
    { '+tag', 'example.com' },
    { '+', 'example.com' },
    { '+a+b', 'example.com' },
    -- Dots outside of the dotless domains
    { 'first.last', 'example.com' },
    { 'first.last+tag', 'example.com' },
    { '.user', 'example.com' },
    { '.+tag', 'example.com' },
    { '...', 'example.com' },
    { 'first.last', 'mail.gmail.com' },
    { 'first.last', 'gmail.com.' },
    -- gmail.com
    { 'user', 'gmail.com' },
    { 'first.last', 'gmail.com' },
    { 'First.Last', 'gmail.com', 'First Last' },
    { 'f.i.r.s.t', 'gmail.com' },
    { 'user.', 'gmail.com' },
    { 'user+tag', 'gmail.com' },
    { 'user+', 'gmail.com' },
    { 'first.last+tag', 'gmail.com' },
    { 'First.Last+Tag1+Tag2', 'gmail.com' },
    { 'first.last+t.a.g', 'gmail.com' },
    { 'first.last+tag.one+tag.two', 'gmail.com' },
    { 'a.+.b', 'gmail.com' },
    { 'a+.', 'gmail.com' },
    { '...', 'gmail.com' },
    { '.', 'gmail.com' },
    { '+', 'gmail.com' },
    { '.+', 'gmail.com' },
    { '+.', 'gmail.com' },
    { '.+tag', 'gmail.com' },
    { '+.tag', 'gmail.com' },
    -- googlemail.com
    { 'user', 'googlemail.com' },
    { 'user', 'googlemail.com', 'Named User' },
    { 'first.last', 'googlemail.com' },
    { 'first.last+tag', 'googlemail.com' },
    { 'u.s.e.r+t+a+g', 'googlemail.com' },
    { 'mailer-daemon', 'googlemail.com' },
    { '...', 'googlemail.com' },
    -- The same domains in another case
    { 'user', 'GMail.com' },
    { 'first.last', 'GMail.com' },
    { 'first.last+tag', 'GMAIL.COM' },
    { 'USER+TAG', 'GMAIL.COM' },
    { 'user', 'GoogleMail.com' },
    { 'first.last', 'GoogleMail.COM' },
    -- Equivalent domains of the caller
    { 'user', 'alias.test' },
    { 'User+tag', 'Alias.Test' },
    { 'first.last', 'moved.test' },
    { 'user', 'short.test' },
    { 'user', 'primary.test' },
    -- No domain, empty parts
    { 'user', nil },
    { 'user+tag', nil },
    { 'first.last', nil },
    { 'user', '' },
    { '', 'example.com' },
    { '', 'gmail.com' },
    { '', 'googlemail.com' },
    { '', '' },
    { nil, 'example.com' },
    { nil, 'gmail.com' },
    -- Quoted local parts and stray characters
    { '"John Doe"', 'example.com' },
    { '"a+b"', 'example.com' },
    { '"a.b"', 'gmail.com' },
    { '"a@b"', 'example.com' },
    { 'a@b', 'example.com' },
    { 'user name', 'example.com' },
    { 'a\\+b', 'example.com' },
    -- Non-ASCII local parts
    { '\195\156n\195\175Code', 'example.com' },                       -- Latin with diacritics
    { '\208\159\208\190\209\135\209\130\208\176+\209\130\208\181\208\179', 'example.com' }, -- Cyrillic with a tag
    { '\208\191\208\190.\209\135\209\130\208\176', 'gmail.com' },     -- Cyrillic with a dot
    { 'a\255\254B', 'example.com' },                                  -- not UTF-8
    { 'A\0B+c', 'example.com' },                                      -- zero byte
    -- IDN domains
    { 'user', 'XN--Bcher-KVA.example' },
    { 'user', 'B\195\188cher.Example' },
    { 'user+tag', '\208\191\209\128\208\184\208\188\208\181\209\128.\209\128\209\132' },
    -- Longer than the stack buffer of the binding
    { long_user, 'example.com' },
    { long_user .. '+tag', 'gmail.com' },
    { long_user, 'short.test' },
  }

  -- Strings that are not `user@domain` built from the parts above
  local string_cases = {
    'nodomain',
    'user@',
    '@example.com',
    '@',
    '',
    'a@b@c.example',
    'user@@example.com',
    'J.Doe+x@googlemail.com',
    ' user@example.com ',
    '<user@example.com>',
    'user@example.com@',
  }

  -- Things that are not addresses at all
  local odd_inputs = { 42, true, {}, { 'user@example.com' } }

  local function quote(v)
    if type(v) == 'string' then
      return string.format('%q', v)
    elseif type(v) == 'table' then
      local parts = {}
      for i, e in ipairs(v) do
        parts[i] = quote(e)
      end
      return '{' .. table.concat(parts, ',') .. '}'
    end

    return tostring(v)
  end

  -- A fixed number of values as one comparable string
  local function ser(n, ...)
    local out = {}
    for i = 1, n do
      out[i] = quote((select(i, ...)))
    end
    return table.concat(out, ' ')
  end

  local function call(n, f, ...)
    local res = { pcall(f, ...) }
    if not res[1] then
      return 'error'
    end
    return ser(n, unpack_fn(res, 2, n + 1))
  end

  local function mk_addr(case)
    local user, domain, name = case[1], case[2], case[3]
    local addr = string.format('%s@%s', user or '', domain or '')
    return {
      user = user,
      domain = domain,
      name = name,
      addr = addr,
      raw = name and string.format('"%s" <%s>', name, addr) or string.format('<%s>', addr),
    }
  end

  local function label(case)
    return string.format('%s@%s', quote(case[1]), quote(case[2]))
  end

  -- remove_email_aliases changes its argument: the result is the return
  -- values and the address afterwards
  local function run_remove(f, case)
    local addr = mk_addr(case)
    local res = call(2, f, addr)
    return res .. ' -> ' .. ser(4, addr.user, addr.domain, addr.addr, addr.raw)
  end

  --[[
  Every result that differs, as `function label` -> { reference, wrapper, reason }.

  Reasons:
  - CASE: domains are compared without case now, on purpose. The old code
    looked gmail.com and googlemail.com up as they were written, so a domain
    in another case missed the dot rule and the googlemail rewrite.
    mailbox_identity lowercased the domain first and is not affected.
  - TAGDOTS: tags are reported as written. The old code dropped the dots of a
    dotless domain from the whole user part before it cut the tag, so the dots
    of a tag were lost too.
  - EMPTY: a local part is never emptied. For a user part of dots only in a
    dotless domain the old code returned an empty new user, and its callers
    (aliases, rbl) wrote `@gmail.com` back as the address.
  - NOUSER: an address table without a user part in a dotless domain raised a
    Lua error (string.gsub on nil); it is left alone now.
  ]]--
  local expected_diffs = {
    -- apply_service_rules: new user, tags, new domain
    ['apply_service_rules "first.last"@"GMail.com"'] = {
      [[nil nil nil]], [["firstlast" {} nil]], 'CASE' },
    ['apply_service_rules "first.last+tag"@"GMAIL.COM"'] = {
      [["first.last" {"","tag"} nil]], [["firstlast" {"","tag"} nil]], 'CASE' },
    ['apply_service_rules "first.last"@"GoogleMail.COM"'] = {
      [[nil nil nil]], [["firstlast" {} nil]], 'CASE' },
    ['apply_service_rules "first.last+t.a.g"@"gmail.com"'] = {
      [["firstlast" {"","tag"} nil]], [["firstlast" {"","t.a.g"} nil]], 'TAGDOTS' },
    ['apply_service_rules "first.last+tag.one+tag.two"@"gmail.com"'] = {
      [["firstlast" {"","tagone","tagtwo"} nil]], [["firstlast" {"","tag.one","tag.two"} nil]], 'TAGDOTS' },
    ['apply_service_rules "a.+.b"@"gmail.com"'] = {
      [["a" {"","b"} nil]], [["a" {"",".b"} nil]], 'TAGDOTS' },
    ['apply_service_rules "a+."@"gmail.com"'] = {
      [["a" {"",""} nil]], [["a" {"","."} nil]], 'TAGDOTS' },
    ['apply_service_rules "..."@"gmail.com"'] = {
      [["" {} nil]], [[nil nil nil]], 'EMPTY' },
    ['apply_service_rules "."@"gmail.com"'] = {
      [["" {} nil]], [[nil nil nil]], 'EMPTY' },
    ['apply_service_rules "..."@"googlemail.com"'] = {
      [["" {} nil]], [[nil nil nil]], 'EMPTY' },
    ['apply_service_rules nil@"gmail.com"'] = {
      [[error]], [[nil nil nil]], 'NOUSER' },

    -- remove_email_aliases: new user, tags -> user, domain, addr, raw of the address
    ['remove_email_aliases "first.last"@"GMail.com"'] = {
      [[nil nil -> "first.last" "GMail.com" "first.last@GMail.com" "<first.last@GMail.com>"]],
      [["firstlast" {} -> "firstlast" "GMail.com" "firstlast@GMail.com" "<firstlast@GMail.com>"]],
      'CASE' },
    ['remove_email_aliases "first.last+tag"@"GMAIL.COM"'] = {
      [["first.last" {"","tag"} -> "first.last" "GMAIL.COM" "first.last@GMAIL.COM" "<first.last@GMAIL.COM>"]],
      [["firstlast" {"","tag"} -> "firstlast" "GMAIL.COM" "firstlast@GMAIL.COM" "<firstlast@GMAIL.COM>"]],
      'CASE' },
    ['remove_email_aliases "user"@"GoogleMail.com"'] = {
      [[nil nil -> "user" "GoogleMail.com" "user@GoogleMail.com" "<user@GoogleMail.com>"]],
      [[nil nil -> "user" "gmail.com" "user@gmail.com" "<user@gmail.com>"]],
      'CASE' },
    ['remove_email_aliases "first.last"@"GoogleMail.COM"'] = {
      [[nil nil -> "first.last" "GoogleMail.COM" "first.last@GoogleMail.COM" "<first.last@GoogleMail.COM>"]],
      [["firstlast" {} -> "firstlast" "gmail.com" "firstlast@gmail.com" "<firstlast@gmail.com>"]],
      'CASE' },
    ['remove_email_aliases "first.last+t.a.g"@"gmail.com"'] = {
      [["firstlast" {"","tag"} -> "firstlast" "gmail.com" "firstlast@gmail.com" "<firstlast@gmail.com>"]],
      [["firstlast" {"","t.a.g"} -> "firstlast" "gmail.com" "firstlast@gmail.com" "<firstlast@gmail.com>"]],
      'TAGDOTS' },
    ['remove_email_aliases "first.last+tag.one+tag.two"@"gmail.com"'] = {
      [["firstlast" {"","tagone","tagtwo"} -> "firstlast" "gmail.com" "firstlast@gmail.com" "<firstlast@gmail.com>"]],
      [["firstlast" {"","tag.one","tag.two"} -> "firstlast" "gmail.com" "firstlast@gmail.com" "<firstlast@gmail.com>"]],
      'TAGDOTS' },
    ['remove_email_aliases "a.+.b"@"gmail.com"'] = {
      [["a" {"","b"} -> "a" "gmail.com" "a@gmail.com" "<a@gmail.com>"]],
      [["a" {"",".b"} -> "a" "gmail.com" "a@gmail.com" "<a@gmail.com>"]],
      'TAGDOTS' },
    ['remove_email_aliases "a+."@"gmail.com"'] = {
      [["a" {"",""} -> "a" "gmail.com" "a@gmail.com" "<a@gmail.com>"]],
      [["a" {"","."} -> "a" "gmail.com" "a@gmail.com" "<a@gmail.com>"]],
      'TAGDOTS' },
    ['remove_email_aliases "..."@"gmail.com"'] = {
      [["" {} -> "" "gmail.com" "@gmail.com" "<@gmail.com>"]],
      [[nil nil -> "..." "gmail.com" "...@gmail.com" "<...@gmail.com>"]],
      'EMPTY' },
    ['remove_email_aliases "."@"gmail.com"'] = {
      [["" {} -> "" "gmail.com" "@gmail.com" "<@gmail.com>"]],
      [[nil nil -> "." "gmail.com" ".@gmail.com" "<.@gmail.com>"]],
      'EMPTY' },
    -- The domain is still replaced, as for any googlemail.com address
    ['remove_email_aliases "..."@"googlemail.com"'] = {
      [["" {} -> "" "gmail.com" "@gmail.com" "<@gmail.com>"]],
      [[nil nil -> "..." "gmail.com" "...@gmail.com" "<...@gmail.com>"]],
      'EMPTY' },
    ['remove_email_aliases nil@"gmail.com"'] = {
      [[error -> nil "gmail.com" "@gmail.com" "<@gmail.com>"]],
      [[nil nil -> nil "gmail.com" "@gmail.com" "<@gmail.com>"]],
      'NOUSER' },
  }

  local seen_diffs = {}

  -- Compares and checks the difference, if any, against the list
  local function check(fname, lbl, old, new, problems)
    local key = fname .. ' ' .. lbl
    local expected = expected_diffs[key]

    if old == new then
      if expected then
        problems[#problems + 1] = string.format('%s: listed as different, but both give %s', key, old)
      end
      return
    end

    seen_diffs[key] = true

    if not expected then
      problems[#problems + 1] = string.format('%s: reference %s, wrapper %s', key, old, new)
    elseif expected[1] ~= old or expected[2] ~= new then
      problems[#problems + 1] = string.format('%s: reference %s (listed %s), wrapper %s (listed %s)',
          key, old, expected[1], new, expected[2])
    end
  end

  test('the input list is large enough', function()
    assert_true(#cases + #string_cases >= 60)
  end)

  test('mailbox_identity: address tables', function()
    local problems = {}
    for _, case in ipairs(cases) do
      check('mailbox_identity{}', label(case),
          call(2, ref.mailbox_identity, mk_addr(case)),
          call(2, lua_aliases.mailbox_identity, mk_addr(case)), problems)
    end
    assert_equal(#problems, 0, table.concat(problems, '\n'))
  end)

  test('mailbox_identity: strings', function()
    local problems = {}
    for _, case in ipairs(cases) do
      -- Without a domain there is no @ either
      local str = case[2] and string.format('%s@%s', case[1] or '', case[2]) or case[1]
      if str then
        check('mailbox_identity', quote(str),
            call(2, ref.mailbox_identity, str),
            call(2, lua_aliases.mailbox_identity, str), problems)
      end
    end
    for _, str in ipairs(string_cases) do
      check('mailbox_identity', quote(str),
          call(2, ref.mailbox_identity, str),
          call(2, lua_aliases.mailbox_identity, str), problems)
    end
    assert_equal(#problems, 0, table.concat(problems, '\n'))
  end)

  test('mailbox_identity: not an address', function()
    local problems = {}
    check('mailbox_identity', 'nil', call(2, ref.mailbox_identity, nil),
        call(2, lua_aliases.mailbox_identity, nil), problems)
    for _, input in ipairs(odd_inputs) do
      check('mailbox_identity', quote(input),
          call(2, ref.mailbox_identity, input),
          call(2, lua_aliases.mailbox_identity, input), problems)
    end
    assert_equal(#problems, 0, table.concat(problems, '\n'))
  end)

  test('canonical_domain', function()
    local problems = {}
    for _, case in ipairs(cases) do
      check('canonical_domain', quote(case[2]),
          call(1, ref.canonical_domain, case[2]),
          call(1, lua_aliases.canonical_domain, case[2]), problems)
    end
    assert_equal(#problems, 0, table.concat(problems, '\n'))
  end)

  test('apply_service_rules', function()
    local problems = {}
    for _, case in ipairs(cases) do
      check('apply_service_rules', label(case),
          call(3, ref.apply_service_rules, mk_addr(case)),
          call(3, lua_aliases.apply_service_rules, mk_addr(case)), problems)
    end
    check('apply_service_rules', 'nil', call(3, ref.apply_service_rules, nil),
        call(3, lua_aliases.apply_service_rules, nil), problems)
    assert_equal(#problems, 0, table.concat(problems, '\n'))
  end)

  test('apply_service_rules leaves its argument alone', function()
    for _, case in ipairs(cases) do
      local addr = mk_addr(case)
      pcall(lua_aliases.apply_service_rules, addr)
      assert_rspamd_table_eq({ actual = addr, expect = mk_addr(case) })
    end
  end)

  test('remove_email_aliases', function()
    local problems = {}
    for _, case in ipairs(cases) do
      check('remove_email_aliases', label(case),
          run_remove(ref.remove_email_aliases, case),
          run_remove(lua_util.remove_email_aliases, case), problems)
    end
    check('remove_email_aliases', 'nil', call(2, ref.remove_email_aliases, nil),
        call(2, lua_util.remove_email_aliases, nil), problems)
    assert_equal(#problems, 0, table.concat(problems, '\n'))
  end)

  -- Must be the last one: the tests above record what they have seen
  test('every listed difference shows up', function()
    local reasons = { CASE = true, TAGDOTS = true, EMPTY = true, NOUSER = true }
    local missing = {}
    for key, diff in pairs(expected_diffs) do
      if not seen_diffs[key] then
        missing[#missing + 1] = key
      elseif not reasons[diff[3]] then
        missing[#missing + 1] = key .. ': no reason given'
      end
    end
    table.sort(missing)
    assert_equal(#missing, 0, table.concat(missing, '\n'))
  end)
end)
