-- lua_util.mailbox_key: the form that plugins store and compare mailboxes in

context("lua_util.mailbox_key", function()
  local lua_util = require "lua_util"

  local cases = {
    { 'user@example.com', 'user@example.com' },
    { 'User+tag@Example.COM', 'user@example.com' },
    { 'user+a+b@example.com', 'user@example.com' },
    { 'First.Last+x@GMail.com', 'firstlast@gmail.com' },
    -- Dots mean something everywhere else
    { 'first.last@example.com', 'first.last@example.com' },
    -- No fold between domains unless the configuration has one
    { 'user@googlemail.com', 'user@googlemail.com' },
    -- A mailbox with no domain is its local part
    { 'PostMaster+x', 'postmaster' },
    -- No canonical form: lowercased as it is
    { '@Example.com', '@example.com' },
    { '', '' },
  }

  for _, c in ipairs(cases) do
    test("string " .. (c[1] == '' and '(empty)' or c[1]), function()
      assert_equal(c[2], lua_util.mailbox_key(c[1]))
    end)
  end

  test("an address table of a task", function()
    assert_equal('user@example.com', lua_util.mailbox_key({
      user = 'User+tag', domain = 'Example.com', addr = 'User+tag@Example.com',
    }))
    -- The parts count, not the string: a quoted local part is unquoted there
    assert_equal('a b@example.com', lua_util.mailbox_key({
      user = 'a b', domain = 'example.com', addr = '"a b"@example.com',
    }))
  end)

  test("an address with no user part", function()
    assert_equal('@example.com', lua_util.mailbox_key({
      user = '', domain = 'Example.com', addr = '@Example.com',
    }))
    assert_nil(lua_util.mailbox_key({ user = '', domain = 'example.com' }))
  end)

  test("nothing gives nothing", function()
    assert_nil(lua_util.mailbox_key(nil))
  end)

  test("one key for every form of a mailbox", function()
    local forms = {
      'someone@example.org', 'Someone@Example.ORG', 'someone+a@example.org',
      'SOMEONE+b+c@example.org',
    }
    for _, f in ipairs(forms) do
      assert_equal('someone@example.org', lua_util.mailbox_key(f))
    end
  end)
end)
