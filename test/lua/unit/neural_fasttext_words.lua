-- Order of the words that the fasttext_embed provider of the neural plugin takes

context('Neural fasttext_embed: words', function()
  local lua_util = require 'lua_util'
  local compat_env = require 'compat_env'
  local rspamd_task = require 'rspamd_task'

  -- Returns the words in the order in which the model is asked for them, and
  -- how many words table.insert has moved to make this order
  local function collect(subject, body, config)
    local provider
    local asked, seen = {}, {}
    local moved = 0
    local model = {
      is_loaded = function() return true end,
      get_dimension = function() return 1 end,
      get_word_frequency = function() return 0 end,
      get_word_vector = function(_, word)
        if not seen[word] then
          seen[word] = true
          asked[#asked + 1] = word
        end
        return { 1.0 }
      end,
    }
    local mocks = {
      ['plugins/neural'] = { register_provider = function(_, p) provider = p end },
      rspamd_fasttext = { load_map = function() return model end },
    }
    local env = setmetatable({
      require = function(name) return mocks[name] or require(name) end,
      table = setmetatable({
        insert = function(t, pos, value)
          if value == nil then
            t[#t + 1] = pos
          else
            moved = moved + #t + 1 - pos
            table.insert(t, pos, value)
          end
        end,
      }, { __index = table }),
    }, { __index = _G })
    local file = lua_util.join_path(rspamd_paths.LUALIBDIR, 'plugins/neural/providers/fasttext_embed.lua')
    assert(compat_env.loadfile(file, 't', env))()

    local ok, task = rspamd_task.load_from_string(table.concat({
      'From: <user@example.com>',
      'Subject: ' .. subject,
      'Content-Type: text/plain',
      '',
      body,
      '',
    }, '\r\n'), rspamd_config)
    assert(ok, 'cannot load the message')
    task:process_message()
    local features
    provider.collect_async(task, {
      config = lua_util.override_defaults({ model = 'model', output_mode = 'sequence', max_words = 100 }, config or {}),
    }, function(vec) features = vec end)
    task:destroy()
    return table.concat(asked, ' '), moved, features
  end

  test('the subject is before the body, its last word is the first', function()
    assert_equal('now pills cheap hello dear friend', (collect('Cheap PILLS now', 'hello dear friend')))
  end)

  test('subject of one word', function()
    assert_equal('hello dear friend', (collect('Hello', 'dear friend')))
  end)

  test('subject without a body', function()
    assert_equal('now pills cheap', (collect('cheap pills now', '')))
  end)

  test('body without a subject', function()
    assert_equal('hello dear friend', (collect('', 'hello dear friend')))
  end)

  test('the subject is not used', function()
    assert_equal('hello dear friend', (collect('cheap pills now', 'hello dear friend', { include_subject = false })))
  end)

  test('only the first words are used', function()
    assert_equal('now pills cheap hello', (collect('cheap pills now', 'hello dear friend', { max_words = 4 })))
  end)

  test('words are not moved for each word of the subject', function()
    local words = {}
    for i = 1, 1000 do words[i] = 'w' .. i end
    local asked, moved, features = collect(table.concat(words, ' '), 'hello', { max_words = 3 })
    assert_equal('w1000 w999 w998', asked)
    assert_equal(3, #features)
    assert_true(moved <= 1000, 'moved words: ' .. moved)
  end)
end)
