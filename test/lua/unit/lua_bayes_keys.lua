-- lua_bayes_keys: the keys of per-user statistics, built and read back

context("lua_bayes_keys", function()
  local keys = require "lua_bayes_keys"

  test("expand: the codes of the backend", function()
    local cases = {
      { '%s%l%r', { r = 'user@example.com' }, 'RSuser@example.com' },
      { '%s%l%r', { r = 'user@example.com', l = 'lbl' }, 'RSlbluser@example.com' },
      { '%s%l', {}, 'RS' },
      { 'bayes:%r:%l', { r = 'u@e.com', l = 'x' }, 'bayes:u@e.com:x' },
      { '%s%t:%a', { t = 'acme', a = 'bob@acme.example' }, 'RSacme:bob@acme.example' },
      { '%u|%r', { u = 'login', r = 'rcpt' }, 'login|rcpt' },
      -- A percent sign, an unknown code, a modifier and a dangling percent
      { '100%%%r', { r = 'u' }, '100%u' },
      { '%x%r', { r = 'u' }, 'xu' },
      { '%rd%sd!', { r = 'u' }, 'uRS!' },
      { '%r%', { r = 'u' }, 'u' },
    }

    for _, c in ipairs(cases) do
      assert_equal(c[3], keys.expand(c[1], c[2]), c[1])
    end
  end)

  test("user_matcher: the user is read back from a key", function()
    local cases = {
      { '%s%l%r', nil, 'RSuser+tag@example.com', 'user+tag@example.com', 'RS' },
      { '%s%l%r', 'L.1', 'RSL.1user@example.com', 'user@example.com', 'RSL.1' },
      { 'bayes(%r)', nil, 'bayes(a-b@example.com)', 'a-b@example.com', 'bayes(' },
      { '%r', nil, 'user@example.com', 'user@example.com', '' },
      { '%s_%rd_x', nil, 'RS_user@example.com_x', 'user@example.com', 'RS_' },
    }

    for _, c in ipairs(cases) do
      local matcher, head = keys.user_matcher(c[1], c[2])
      assert_not_nil(matcher, c[1])
      assert_equal(c[4], c[3]:match(matcher), c[1])
      assert_equal(c[5], head, c[1])
      -- And the way back
      assert_equal(c[3], keys.expand(c[1], { r = c[4], l = c[2] }), c[1])
    end
  end)

  test("user_matcher: a key of another shape does not match", function()
    local matcher = keys.user_matcher('%s%l%r', 'x.y')
    assert_nil(('RSxzyuser@example.com'):match(matcher))
    matcher = keys.user_matcher('%s%l%r')
    assert_nil(('RS'):match(matcher))
    assert_nil(('other'):match(matcher))
  end)

  test("user_matcher: patterns that cannot be read back", function()
    local cases = {
      { '%s%l', 'no %%r' },
      { '%s%r%r', 'more than one %%r' },
      { '%s%u%r', '%%u is a part of the key' },
      { '%s%t:%r', '%%t is a part of the key' },
      { '%s%a%r', '%%a is a part of the key' },
    }

    for _, c in ipairs(cases) do
      local matcher, err = keys.user_matcher(c[1])
      assert_nil(matcher, c[1])
      assert_not_nil(err:find(c[2]), c[1] .. ': ' .. err)
    end
  end)

  test("canonical_user: what the principal recipient is", function()
    local cases = {
      { 'user@example.com', 'user@example.com' },
      { 'user+tag@example.com', 'user@example.com' },
      { 'User+Tag@Example.COM', 'user@example.com' },
      { 'first.last+x@gmail.com', 'firstlast@gmail.com' },
      { 'first.last@example.com', 'first.last@example.com' },
      -- A name with no domain
      { 'postmaster+x', 'postmaster' },
      { 'PostMaster', 'postmaster' },
    }

    for _, c in ipairs(cases) do
      assert_equal(c[2], keys.canonical_user(c[1]), c[1])
    end
  end)

  test("canonical_user: explicit options", function()
    assert_equal('user@example.com', keys.canonical_user('user-tag@example.com',
        { tag_delimiters = '-' }))
    assert_equal('user-tag@example.com', keys.canonical_user('user-tag@example.com'))
  end)

  test("canonical_user: users that are left alone", function()
    assert_nil(keys.canonical_user(''))
    assert_nil(keys.canonical_user(nil))
    assert_nil(keys.canonical_user('@example.com'))
    assert_nil(keys.canonical_user('user\1name@example.com'))
    assert_nil(keys.canonical_user(string.rep('a', 600) .. '@example.com'))
  end)

  test("split_token_key", function()
    local user_key, id = keys.split_token_key('RSuser@example.com_12345')
    assert_equal('RSuser@example.com', user_key)
    assert_equal('12345', id)
    -- The last number is the token
    user_key, id = keys.split_token_key('RSa_1@example.com_7')
    assert_equal('RSa_1@example.com', user_key)
    assert_equal('7', id)
    assert_nil(keys.split_token_key('RSuser@example.com'))
    assert_nil(keys.split_token_key('RSuser@example.com_z'))
    assert_nil(keys.split_token_key('_1'))
  end)

  test("common_head", function()
    assert_equal('RS', keys.common_head({ 'RS', 'RS' }))
    assert_equal('RS', keys.common_head({ 'RSspam', 'RSham' }))
    assert_equal('RSa', keys.common_head({ 'RSab', 'RSa', 'RSac' }))
    assert_equal('', keys.common_head({ 'a', 'b' }))
    assert_equal('', keys.common_head({}))
    assert_equal('x', keys.common_head({ 'x' }))
  end)
end)
