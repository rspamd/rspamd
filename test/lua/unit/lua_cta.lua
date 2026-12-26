-- Affiliation of links with the domain of From, lualib/lua_cta.lua

context('Lua CTA', function()
  local lua_cta = require 'lua_cta'

  local function make_task(...)
    local addrs, cache = {}, {}
    for i, domain in ipairs({ ... }) do
      addrs[i] = { user = 'user', domain = domain, addr = 'user@' .. domain }
    end
    local task = { reads = 0 }
    task.cache_get = function(_, key) return cache[key] end
    task.cache_set = function(_, key, value) cache[key] = value end
    task.get_from = function(self)
      self.reads = self.reads + 1
      return addrs[1] and addrs or nil
    end
    return task
  end

  local function check(task, ...)
    local candidates = {}
    for i, host in ipairs({ ... }) do
      candidates[i] = { host = host, etld1 = host, order = i, part_order = i, weight = 0, display_mismatch = false }
    end
    return lua_cta.process_html_links(task, {}, { candidates = candidates })
  end

  test('links of the domain of From', function()
    local res = check(make_task('shop.example', 'other.example'), 'shop.example')
    assert_equal(1, res.affiliated_ratio)
    assert_true(res.cta_affiliated)
  end)

  test('links of another domain', function()
    local res = check(make_task('shop.test', 'bank.invalid'), 'bank.invalid')
    assert_equal(0, res.affiliated_ratio)
    assert_false(res.cta_affiliated)
  end)

  test('some links of the domain of From', function()
    local res = check(make_task('shop.test'), 'bank.invalid', 'shop.test')
    assert_equal(0.5, res.affiliated_ratio)
    assert_false(res.cta_affiliated)
  end)

  test('no From', function()
    local res = check(make_task(), 'shop.example')
    assert_equal(0, res.affiliated_ratio)
    assert_false(res.cta_affiliated)
  end)

  test('no links', function()
    local res = check(make_task('shop.example'))
    assert_equal(0, res.affiliated_ratio)
    assert_nil(res.cta_affiliated)
  end)

  test('the longest domain is used, a longer one is not', function()
    local labels = string.rep('a', 63) .. '.' .. string.rep('b', 63) .. '.' .. string.rep('c', 63) .. '.'
    local longest = labels .. string.rep('d', 63)
    assert_equal(255, #longest)
    assert_true(check(make_task(longest), longest).cta_affiliated)
    assert_false(check(make_task(longest .. 'd'), longest .. 'd').cta_affiliated)
  end)

  test('From is read once for all parts of a message', function()
    local task = make_task('shop.example')
    for _ = 1, 10 do
      assert_true(check(task, 'shop.example').cta_affiliated)
      assert_nil(check(task).cta_affiliated)
    end
    assert_equal(1, task.reads)
  end)

  test('no From is remembered as well', function()
    local task = make_task()
    for _ = 1, 10 do check(task, 'shop.example') end
    assert_equal(1, task.reads)
  end)
end)
