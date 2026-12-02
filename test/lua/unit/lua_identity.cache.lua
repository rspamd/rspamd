-- The cache of the identity directory. Time is a number that the test moves.

context("Identity directory cache", function()
  local cache_lib = require "lua_identity.cache"

  test("Found entries live for ttl, absent keys for negative_ttl", function()
    local c = cache_lib.new({ size = 64, ttl = 30, negative_ttl = 10 })
    local entry = { tenant = 'acme', flags = {} }

    c:set('d:example.com', entry, 1000)
    c:set_negative('d:nobody.example', 1000)

    assert_equal(entry, c:get('d:example.com', 1000))
    assert_equal(false, c:get('d:nobody.example', 1000))
    assert_nil(c:get('d:never.example', 1000))

    assert_equal(false, c:get('d:nobody.example', 1009.9))
    assert_nil(c:get('d:nobody.example', 1010))
    assert_equal(entry, c:get('d:example.com', 1029.9))
    assert_nil(c:get('d:example.com', 1030))
  end)

  test("An answer is counted, a peek is not", function()
    local c = cache_lib.new({ size = 64, ttl = 30, negative_ttl = 10 })

    c:set('d:example.com', { flags = {} }, 0)
    c:set_negative('d:nobody.example', 0)
    c:get('d:example.com', 1)
    c:get('d:example.com', 1)
    c:get('d:nobody.example', 1)
    c:get('d:never.example', 1)
    c:get('d:example.com', 1, true)
    c:get('d:never.example', 1, true)

    assert_equal(2, c.hits)
    assert_equal(1, c.negative_hits)
    assert_equal(1, c.misses)
  end)

  test("A found entry replaces an absent mark and the other way round", function()
    local c = cache_lib.new({ size = 64, ttl = 30, negative_ttl = 10 })
    local entry = { tenant = 'acme', flags = {} }

    c:set_negative('d:example.com', 0)
    c:set('d:example.com', entry, 5)
    -- The time of the entry, not of the mark
    assert_equal(entry, c:get('d:example.com', 20))
    c:set_negative('d:example.com', 20)
    assert_equal(false, c:get('d:example.com', 29))
    assert_nil(c:get('d:example.com', 30))
  end)

  test("A zero ttl keeps nothing of that class", function()
    local c = cache_lib.new({ size = 64, ttl = 0, negative_ttl = 0 })

    c:set('d:example.com', { flags = {} }, 0)
    c:set_negative('d:nobody.example', 0)
    assert_nil(c:get('d:example.com', 0))
    assert_nil(c:get('d:nobody.example', 0))
    assert_equal(0, c:size())

    c = cache_lib.new({ size = 64, ttl = 30, negative_ttl = 0 })
    c:set('d:example.com', { flags = {} }, 0)
    -- Not found any more, and that is not to be remembered
    c:set_negative('d:example.com', 1)
    assert_nil(c:get('d:example.com', 1))
  end)

  test("A flush forgets everything", function()
    local c = cache_lib.new({ size = 64, ttl = 30, negative_ttl = 10 })

    c:set('d:example.com', { flags = {} }, 0)
    c:set_negative('d:nobody.example', 0)
    assert_equal(2, c:flush())
    assert_equal(1, c.flushes)
    assert_equal(0, c:size())
    assert_nil(c:get('d:example.com', 0))
    assert_nil(c:get('d:nobody.example', 0))
  end)

  test("The cache is bounded", function()
    local c = cache_lib.new({ size = 64, ttl = 30, negative_ttl = 10 })

    for i = 1, 300 do
      c:set('d:' .. i .. '.example', { flags = {} }, 0)
      assert_true(c:size() <= 64)
    end
  end)
end)
