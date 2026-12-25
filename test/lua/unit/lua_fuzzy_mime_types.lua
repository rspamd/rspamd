-- Which attachments lua_fuzzy lets a rule check

context('Lua fuzzy: attachments', function()
  local lua_fuzzy = require 'lua_fuzzy'
  local lua_util = require 'lua_util'

  -- Part with number `id`, type `ct` and the size of 2000 bytes
  local function attachment(id, ct, detected, length)
    local function no() return false end
    local function split(s)
      if not s then return nil end
      local elts = lua_util.str_split(s, '/')
      return elts[1], elts[2]
    end
    return {
      get_id = function() return id end,
      get_type = function() return split(ct) end,
      get_detected_type = function() return split(detected) end,
      get_length = function() return length or 2000 end,
      is_text = no,
      is_image = no,
      is_archive = no,
      is_specific = no,
      is_attachment = function() return true end,
    }
  end

  -- Task with these options of MIME_TRACE (nil is for no symbol)
  local function make_task(options)
    local cache = {}
    local task = { reads = 0, options = options }
    task.cache_get = function(_, key) return cache[key] end
    task.cache_set = function(_, key, value) cache[key] = value end
    task.get_symbol = function(self, name)
      assert(name == 'MIME_TRACE')
      self.reads = self.reads + 1
      return self.options and { { options = self.options } } or nil
    end
    return task
  end

  local function check(task, part, mime_types)
    local id = lua_fuzzy.process_rule({ mime_types = mime_types, min_bytes = 1000 })
    return (lua_fuzzy.check_mime_part(task, part, id))
  end

  test('a rule for all types', function()
    local task = make_task({ '1:~' })
    assert_true(check(task, attachment(1, 'image/x-other'), { '*' }))
    assert_false(check(task, attachment(1, 'image/x-other', nil, 999), { '*' }))
  end)

  test('a rule for some types', function()
    local task = make_task({ '1:~', '2:~', '3:+' })
    assert_true(check(task, attachment(1, 'application/pdf'), { 'application/*' }))
    assert_false(check(task, attachment(2, 'audio/wav'), { 'application/*' }))
    assert_true(check(task, attachment(3, 'audio/wav', 'application/zip'), { 'application/*' }))
  end)

  test('a rule for some types checks the parts that are marked as bad', function()
    local task = make_task({ '0:+', '1:~', '2:-', '2:~', '3:+', '3:-', '4:~', '12:-', '...' })
    assert_false(check(task, attachment(1, 'audio/wav'), { 'application/*' }))
    assert_true(check(task, attachment(2, 'audio/wav'), { 'application/*' }))
    assert_true(check(task, attachment(3, 'audio/wav'), { 'application/*' }))
    assert_false(check(task, attachment(4, 'audio/wav'), { 'application/*' }))
    assert_true(check(task, attachment(12, 'audio/wav'), { 'application/*' }))
    -- The size is checked for these parts as for any other
    assert_false(check(task, attachment(2, 'audio/wav', nil, 999), { 'application/*' }))
  end)

  test('no MIME_TRACE', function()
    local task = make_task(nil)
    assert_true(check(task, attachment(1, 'application/pdf'), { 'application/*' }))
    assert_false(check(task, attachment(2, 'audio/wav'), { 'application/*' }))
  end)

  test('MIME_TRACE is read once for a task', function()
    local options = {}
    for i = 1, 100 do options[i] = i .. ':~' end
    local task = make_task(options)
    for i = 1, 100 do
      assert_true(check(task, attachment(i, 'application/pdf'), { 'application/*' }))
      assert_false(check(task, attachment(i, 'audio/wav'), { 'application/*' }))
    end
    assert_equal(1, task.reads)
  end)
end)
