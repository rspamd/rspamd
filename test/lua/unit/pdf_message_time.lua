-- The files of a message have a limit of time together

context("PDF files of a message", function()
  local rspamd_text = require "rspamd_text"
  local pdf = require "lua_content/pdf"

  -- No test depends on how fast the machine is: the time limit is far away, and the
  -- tests that need it have a clock of their own
  local saved_process_timeout = pdf.config.pdf_process_timeout

  before(function()
    pdf.config.pdf_process_timeout = 100
  end)

  after(function()
    pdf.config.pdf_process_timeout = saved_process_timeout
  end)

  -- A file with the objects given, which have the numbers from 1 on; `extra` has more of
  -- them by their numbers
  local function build(objs, extra)
    local out = { '%PDF-1.5\n' }

    for i, o in ipairs(objs) do
      out[#out + 1] = string.format('%d 0 obj\n%s\nendobj\n', i, o)
    end

    for i, o in pairs(extra or {}) do
      out[#out + 1] = string.format('%d 0 obj\n%s\nendobj\n', i, o)
    end

    out[#out + 1] = 'trailer\n<< /Root 1 0 R >>\n%%EOF\n'

    return rspamd_text.fromstring(table.concat(out))
  end

  local function stream(data)
    return string.format('<< /Length %d >>\nstream\n%s\nendstream', #data, data)
  end

  local function text_of(res)
    local out = {}

    for _, t in ipairs(res.text_pages or {}) do
      out[#out + 1] = tostring(t)
    end

    return table.concat(out, '\f')
  end

  -- A file with a page for each of the contents given; more objects, from number
  -- 100 on, are given by their numbers
  local function pages_file(contents, extra)
    local objs = {
      '<< /Type /Catalog /Pages 2 0 R >>', '',
      '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>',
    }
    local kids = {}

    for i, content in ipairs(contents) do
      kids[i] = string.format('%d 0 R', #objs + 1)
      objs[#objs + 1] = string.format('<< /Type /Page /Parent 2 0 R /Contents %d 0 R >>', #objs + 2)
      objs[#objs + 1] = stream(content)
    end

    objs[2] = string.format('<< /Type /Pages /Kids [%s] /Count %d /Resources << /Font << /F1 3 0 R >> >> >>',
        table.concat(kids, ' '), #kids)

    return build(objs, extra)
  end

  -- Gives what `f` returns when each look at the clock takes some of the time
  local function with_clock(step, f)
    local rspamd_util = require "rspamd_util"
    local get_ticks = rspamd_util.get_ticks
    local now = 0

    rspamd_util.get_ticks = function()
      now = now + step

      return now
    end

    local ok, res = pcall(f)
    rspamd_util.get_ticks = get_ticks

    if not ok then
      error(res)
    end

    return res, now
  end

  -- Gives what `f` returns when the option `name` of the module has another value
  local function with_option(name, value, f)
    local saved = pdf.config[name]
    pdf.config[name] = value
    local ok, res = pcall(f)
    pdf.config[name] = saved

    if not ok then
      error(res)
    end

    return res
  end

  -- A message with a part for each of the files. A file is its data, or a table
  -- with `data` and what the methods of the part give. Gives the outputs by the
  -- numbers of the parts, what the task has received, and how many times each part
  -- was read
  local function process_message(files)
    local pool = require("rspamd_mempool").create()
    local parts, cache = {}, {}
    local received, nread = {}, {}

    for i, file in ipairs(files) do
      if type(file) ~= 'table' then
        file = { data = file }
      end

      parts[i] = {
        get_id = function() return i end,
        get_content = function()
          nread[i] = (nread[i] or 0) + 1

          return file.data
        end,
        get_length = function() return #file.data end,
        get_type = function() return file.type or 'application', file.subtype or 'pdf' end,
        get_detected_ext = function() return file.ext end,
        get_filename = function() return file.name end,
        is_text = function() return file.type == 'text' end,
        is_archive = function() return file.archive or false end,
        skip = file.skip,
      }
    end

    local task = {
      cache_get = function(_, key) return cache[key] end,
      cache_set = function(_, key, value) cache[key] = value end,
      get_parts = function() return parts end,
      get_mempool = function() return pool end,
      inject_part = function(_, kind, pages_text, part)
        local text = {}

        for _, t in ipairs(pages_text) do
          text[#text + 1] = tostring(t)
        end

        received[#received + 1] = string.format('%s of %s: %s', kind, part.get_id(), table.concat(text, '|'))
      end,
      inject_url = function(_, url, part)
        received[#received + 1] = string.format('url of %s: %s', part.get_id(), tostring(url))
      end,
    }
    local outputs = {}

    for i, part in ipairs(parts) do
      if not part.skip then
        outputs[i] = pdf.process(files[i].data or files[i], part, task)
      end
    end

    pool:destroy()

    return outputs, received, nread
  end

  -- A page that takes about `n` looks at the clock, and has a text at its end
  local function long_page(n, text)
    return string.rep('q Q ', 2048 * n) .. 'BT /F1 12 Tf (' .. text .. ') Tj ET'
  end

  local timeout = 100 -- For each test

  test("The results of the files are for their parts in the order of the parts", function()
    local files, expected = {}, {}

    -- Sizes in no order
    for i, size in ipairs({ 30, 1, 20, 2, 2, 50, 10 }) do
      files[i] = pages_file({ string.rep('q Q ', size * 100) .. 'BT /F1 12 Tf (the text of file ' .. i .. ') Tj ET' },
          { [100] = '<</Type /Annot /A <</S /URI /URI (http://example.com/' .. i .. ')>>>>' })
      expected[#expected + 1] = string.format('text of %d: the text of file %d\n', i, i)
      expected[#expected + 1] = string.format('url of %d: http://example.com/%d', i, i)
    end

    local outputs, received = process_message(files)
    assert_equal(table.concat(expected, '\n'), table.concat(received, '\n'))

    for i = 1, #files do
      assert_equal('the text of file ' .. i .. '\n', text_of(outputs[i]))
      assert_nil(outputs[i].timeout_processing)
    end
  end)

  test("Each file has a share of the time", function()
    local heavy = pages_file({ long_page(200, 'a long page') })
    local small = pages_file({ 'BT /F1 12 Tf (a small file) Tj ET' })

    for _, place in ipairs({ 1, 3, 5 }) do
      local files = { heavy, heavy, heavy, heavy }
      table.insert(files, place, small)

      local outputs, spent = with_clock(timeout / 100, function()
        return (process_message(files))
      end)

      for i = 1, #files do
        if i == place then
          assert_equal('a small file\n', text_of(outputs[i]))
          assert_nil(outputs[i].timeout_processing)
        else
          assert_not_nil(outputs[i].timeout_processing)
        end

        assert_nil(outputs[i].flags.no_objects)
      end

      -- Without a limit for the message it is over four times the one for a file
      assert_true(spent < timeout * 3)
    end
  end)

  test("Two files have all of their time", function()
    local file = pages_file({ long_page(60, 'a long page') })
    local outputs = with_clock(timeout / 100, function()
      return (process_message({ file, file }))
    end)
    assert_equal('a long page\n', text_of(outputs[1]))
    assert_equal('a long page\n', text_of(outputs[2]))
  end)

  test("Time that small files do not use is for a large one", function()
    local small = pages_file({ 'BT /F1 12 Tf (a small file) Tj ET' })
    local large = pages_file({ long_page(100, 'a large file') })

    for _, place in ipairs({ 1, 50, 101 }) do
      local files = {}

      for i = 1, 100 do
        files[i] = small
      end

      table.insert(files, place, large)

      -- An equal share is 2 % of the time for one file
      local outputs = with_clock(timeout / 2000, function()
        return (process_message(files))
      end)
      assert_equal('a large file\n', text_of(outputs[place]))
      assert_equal('a small file\n', text_of(outputs[place == 1 and 2 or 1]))
    end
  end)

  test("Time that large files do not use is for a small one", function()
    local small = pages_file({ long_page(150, 'a small file') })
    local large = pages_file({ 'BT /F1 12 Tf (a large file) Tj ET %' .. string.rep(' ', #small) })
    assert_true(#small < #large)

    for _, place in ipairs({ 1, 20, 41 }) do
      local files = {}

      for i = 1, 40 do
        files[i] = large
      end

      table.insert(files, place, small)

      -- An equal share is a third of what the small file needs
      local outputs = with_clock(timeout / 1000, function()
        return (process_message(files))
      end)
      assert_equal('a small file\n', text_of(outputs[place]))

      for i = 1, #files do
        assert_nil(outputs[i].timeout_processing)
      end
    end
  end)

  test("Files that wait for each other are read to their end", function()
    local files, expected = {}, {}

    -- Files that are short by their size are the first ones, and the ones with many
    -- pages need more than an equal part of the time
    for i = 1, 8 do
      local text = 'the text of file ' .. i
      local contents = {}

      if i % 2 == 0 then
        for n = 1, i * 5 do
          contents[n] = 'BT /F1 12 Tf (page ' .. n .. ' has ' .. text .. ') Tj ET'
        end
      else
        contents = { long_page(i + 1, text), long_page(1, text) }
      end

      files[i] = pages_file(contents)

      expected[i] = text_of(pdf.process(files[i], nil, {}))
      assert_not_nil(expected[i]:find(text, 1, true))
    end

    -- Checks the texts with a limit for the message. Gives the time that the files took
    -- and how many times one of them was started or went on
    local function check(limit)
      local resume, nturns, spent = coroutine.resume, 0, nil

      coroutine.resume = function(...)
        nturns = nturns + 1

        return resume(...)
      end

      local ok, outputs = pcall(with_option, 'pdf_message_timeout', limit, function()
        local res
        res, spent = with_clock(timeout / 1000, function()
          return (process_message(files))
        end)

        return res
      end)
      coroutine.resume = resume
      assert_true(ok, outputs)

      for i = 1, #files do
        assert_equal(expected[i], text_of(outputs[i]))
        assert_nil(outputs[i].timeout_processing)
      end

      return spent, nturns
    end

    local needed, nturns = check(timeout * 100)
    assert_equal(#files, nturns)
    -- Now the time is just enough for all of them
    nturns = select(2, check(needed * 1.05))
    assert_true(nturns > #files)
  end)

  test("The time for a message is an option", function()
    local file = pages_file({ long_page(60, 'a long page') })

    for value, expected in pairs({ [timeout] = 0, [timeout * 2] = 0, [timeout * 4] = 4 }) do
      local outputs = with_option('pdf_message_timeout', value, function()
        return (with_clock(timeout / 100, function()
          return (process_message({ file, file, file, file }))
        end))
      end)
      local found = 0

      for i = 1, 4 do
        if text_of(outputs[i]) == 'a long page\n' then
          found = found + 1
        end
      end

      assert_equal(expected, found)
    end
  end)

  test("A file without any time is not a file without objects", function()
    local outputs = with_option('pdf_message_timeout', 0, function()
      return (process_message({ pages_file({ 'BT /F1 12 Tf (a small file) Tj ET' }) }))
    end)
    assert_not_nil(outputs[1].timeout_processing)
    assert_nil(outputs[1].flags.no_objects)

    -- As the one that has none
    outputs = process_message({ '%PDF-1.5\nnothing\n%%EOF\n' })
    assert_nil(outputs[1].timeout_processing)
    assert_true(outputs[1].flags.no_objects)
  end)

  test("Parts of other types are not read here", function()
    local file = pages_file({ long_page(60, 'a long page') })
    -- A file is known by its content as well
    local by_content = { data = file, type = 'application', subtype = 'octet-stream', ext = 'pdf' }
    local others = {
      { data = 'text', type = 'text', subtype = 'plain' },
      { data = 'data', type = 'application', subtype = 'zip', archive = true },
      { data = '', type = 'application', subtype = 'pdf' },
      -- There are other modules for the content of these
      { data = 'data', type = 'application', subtype = 'pdf', ext = 'svg' },
      { data = 'data', type = 'application', subtype = 'pdf', ext = 'docx' },
      { data = 'data', type = 'text', subtype = 'calendar' },
    }
    local parts = { file, by_content }

    for i, part in ipairs(others) do
      part.skip = true
      parts[i + 2] = part
    end

    local nread
    local outputs = with_clock(timeout / 100, function()
      local res, _, n = process_message(parts)
      nread = n

      return res
    end)
    assert_equal('a long page\n', text_of(outputs[1]))
    assert_equal('a long page\n', text_of(outputs[2]))
    assert_equal(1, nread[1])
    assert_equal(1, nread[2])

    for i = 1, #others do
      assert_nil(nread[i + 2])
    end
  end)

  test("A part that is not known as a file of this type is parsed", function()
    local file = pages_file({ 'BT /F1 12 Tf (a small file) Tj ET' })
    local outputs = process_message({
      file,
      { data = file, type = 'text', subtype = 'plain' },
      { data = 'something else' },
      file,
    })
    assert_equal('a small file\n', text_of(outputs[1]))
    assert_equal('a small file\n', text_of(outputs[2]))
    assert_true(outputs[3].flags.no_objects)
    assert_equal('a small file\n', text_of(outputs[4]))
  end)

  test("The files of a real message", function()
    local rspamd_task = require "rspamd_task"
    local rspamd_util = require "rspamd_util"
    local lines = {
      'From: <sender@example.com>', 'To: <rcpt@example.com>', 'Subject: files',
      'Message-Id: <files@example.com>', 'MIME-Version: 1.0',
      'Content-Type: multipart/mixed; boundary="b"', '',
    }

    for i, size in ipairs({ 3000, 1, 20, 1000 }) do
      local file = pages_file({ string.rep('q Q ', size) .. 'BT /F1 12 Tf (the text of file ' .. i .. ') Tj ET' },
          { [100] = '<</Type /Annot /A <</S /URI /URI (http://example.com/' .. i .. ')>>>>' })

      for _, line in ipairs({
        '--b', 'Content-Type: ' .. (i == 2 and 'application/octet-stream' or 'application/pdf'),
        'Content-Disposition: attachment; filename="' .. i .. '.pdf"', 'Content-Transfer-Encoding: base64', '',
        tostring(rspamd_util.encode_base64(file, 76)),
      }) do
        lines[#lines + 1] = line
      end
    end

    lines[#lines + 1] = '--b--\r\n'

    local ok, task = rspamd_task.load_from_string(table.concat(lines, '\r\n'), rspamd_config)
    assert_true(ok)
    task:process_message()

    local files = 0

    for _, part in ipairs(task:get_parts()) do
      local res = part:get_specific()

      if type(res) == 'table' and res.tag == 'pdf' then
        files = files + 1
        assert_equal('the text of file ' .. files .. '\n', text_of(res))
        assert_nil(res.timeout_processing)
        assert_equal('http://example.com/' .. files, tostring(part:get_urls()[1]))
      end
    end

    task:destroy()
    assert_equal(4, files)
  end)

  test("The files have an equal part of the text if there is much of it", function()
    local line = 'some words of a text'
    local content = "BT /F1 12 Tf " .. string.rep('(' .. line .. ") ' ", 1000) .. ' ET'
    local size = (#line + 1) * 1000 + 1
    local files = {}

    for i = 1, 20 do
      files[i] = pages_file({ content, 'BT /F1 12 Tf (page two) Tj ET' })
    end

    -- All of the text
    local outputs = process_message(files)

    for i = 1, #files do
      assert_equal(size + 10, #text_of(outputs[i]))
      assert_nil(outputs[i].flags.text_truncated)
    end

    -- There is a place for the text of five files, and then for a part of the others
    outputs = with_option('max_message_text_size', size * 5, function()
      return (process_message(files))
    end)
    local total, whole = 0, 0

    for i = 1, #files do
      local len = #text_of(outputs[i])
      total = total + len

      if outputs[i].flags.text_truncated then
        assert_true(len >= size / 4 - 1)
      else
        whole = whole + 1
        assert_equal(size + 10, len)
      end
    end

    assert_true(whole >= 4)
    assert_true(total <= size * 10)
  end)

  test("Files that keep much in the memory do not wait", function()
    -- To read such a stream takes more than a part of the time, so all the files wait
    local spaces = string.rep(' ', 2000000)
    local small = pages_file({ long_page(2, 'a small file') .. spaces })
    local objs = {}

    for i = 1, 60 do
      objs[100 + i] = '[' .. string.rep('[]', 10000) .. ']'
    end

    local large = pages_file({ long_page(2, 'a large file') .. spaces }, objs)
    local files = { large, large, small, large, large }

    local function process(memory)
      return with_option('max_message_memory', memory, function()
        return (with_option('pdf_message_timeout', 1, function()
          return (with_clock(0.002, function()
            return (process_message(files))
          end))
        end))
      end)
    end

    -- There is time for all of them
    local outputs = process(1024 * 1024 * 1024)

    for i = 1, #files do
      assert_equal(i == 3 and 'a small file\n' or 'a large file\n', text_of(outputs[i]))
      assert_not_nil(outputs[i].objects)
    end

    -- But not a place
    outputs = process(8 * 1024 * 1024)
    assert_equal('a small file\n', text_of(outputs[3]))
    local ended = 0

    for i = 1, #files do
      if outputs[i].timeout_processing then
        ended = ended + 1
        assert_nil(outputs[i].objects)
      end
    end

    assert_true(ended > 0)
  end)

  -- Parses `n` files, each with a cmap that needs up to `cmap_time` seconds by its size
  -- and takes a half of that, and nothing else takes time. Gives the texts of the files,
  -- or `-` if the time was over, and the number of cmaps that were parsed
  local function process_cmaps(n, cmap_time, message_time)
    local pdf_text = require "rspamd_pdf_text"
    local rspamd_util = require "rspamd_util"
    local parse_cmap, get_ticks = pdf_text.cmap, rspamd_util.get_ticks
    local ncmaps, now = 0, 0
    local program = '/CIDInit /ProcSet findresource begin\nbegincmap\n' ..
        '1 begincodespacerange <00> <ff> endcodespacerange\n' ..
        '1 beginbfchar <41> <0042> endbfchar\nendcmap\n' .. string.rep(' ', cmap_time * 5000000)
    local files = {}

    for i = 1, n do
      files[i] = build({
        '<< /Type /Catalog /Pages 2 0 R >>',
        '<< /Type /Pages /Kids [4 0 R] /Count 1 /Resources << /Font << /F1 3 0 R >> >> >>',
        '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /ToUnicode 6 0 R >>',
        '<< /Type /Page /Parent 2 0 R /Contents 5 0 R >>',
        stream('BT /F1 12 Tf (A) Tj ET'),
        stream(program),
      })
    end

    pdf_text.cmap = function(...)
      ncmaps = ncmaps + 1
      now = now + cmap_time / 2

      return parse_cmap(...)
    end
    rspamd_util.get_ticks = function()
      return now
    end

    local ok, outputs = pcall(with_option, 'pdf_message_timeout', message_time, function()
      return (process_message(files))
    end)
    pdf_text.cmap, rspamd_util.get_ticks = parse_cmap, get_ticks

    if not ok then
      error(outputs)
    end

    local texts = {}

    for i = 1, n do
      texts[i] = outputs[i].timeout_processing and '-' or text_of(outputs[i]):gsub('\n', '')
    end

    table.sort(texts)

    return table.concat(texts), ncmaps
  end

  test("A file waits before a long step", function()
    -- The limit is enough for all of them, or after the first one the time is over
    local texts, ncmaps = process_cmaps(3, 0.2, 1)
    assert_equal('BBB', texts)
    assert_equal(3, ncmaps)
    texts, ncmaps = process_cmaps(3, 0.2, 0.01)
    assert_equal('--B', texts)
    assert_equal(1, ncmaps)
  end)

  test("Files that wait for a long step have their part as well", function()
    -- They wait before they had anything of it, and there is time for seven of them
    local texts, ncmaps = process_cmaps(10, 0.2, 0.7)
    assert_equal(10, ncmaps)
    assert_true(select(2, texts:gsub('B', '')) >= 7)
    -- That is not without a limit
    texts, ncmaps = process_cmaps(20, 0.2, 0.7)
    assert_true(ncmaps > 7)
    assert_true(ncmaps < 13)
    assert_true(select(2, texts:gsub('B', '')) >= 7)
  end)
end)
