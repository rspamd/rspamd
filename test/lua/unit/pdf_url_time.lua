-- The search for URLs has a limit of time, and its own part of it

context("PDF time of the search for URLs", function()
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

  -- A file with the objects given, which have the numbers from 1 on
  local function build(objs)
    local out = { '%PDF-1.5\n' }

    for i, o in ipairs(objs) do
      out[#out + 1] = string.format('%d 0 obj\n%s\nendobj\n', i, o)
    end

    out[#out + 1] = 'trailer\n<< /Root 1 0 R >>\n%%EOF\n'

    return rspamd_text.fromstring(table.concat(out))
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

  -- A task that collects URLs
  local function url_task()
    local pool = require("rspamd_mempool").create()
    local urls = {}

    return {
      get_mempool = function()
        return pool
      end,
      inject_url = function(_, url)
        urls[#urls + 1] = tostring(url)
      end,
    }, urls, pool
  end

  test("URLs are found in what is parsed when the time has ended", function()
    local task, urls, pool = url_task()
    local objs = {
      '<</Type /Catalog /Pages 2 0 R>>',
      '<</Type /Pages /Kids [] /Count 0>>',
    }

    for i = 1, 1000 do
      objs[#objs + 1] = '<</Type /Annot /A <</S /URI /URI (http://example.com/' .. i .. ')>>>>'
    end

    -- The time ends when some of the objects are parsed
    local res = with_clock(pdf.config.pdf_process_timeout / 9, function()
      return pdf.process(build(objs), nil, task)
    end)
    pool:destroy()
    assert_not_nil(res.timeout_processing)
    assert_true(#urls > 0)
    assert_true(#urls < 1000)
    assert_equal('http://example.com/1', urls[1])
  end)

  test("The search for URLs looks at the clock", function()
    local rspamd_url = require "rspamd_url"
    local rspamd_util = require "rspamd_util"
    local task, urls, pool = url_task()
    local objs = {
      '<</Type /Catalog /Pages 2 0 R>>',
      '<</Type /Pages /Kids [] /Count 0>>',
    }

    for i = 1, 5000 do
      objs[#objs + 1] = '<</Type /Annot /A <</S /URI /URI (http://example.com/' .. i .. ')>>>>'
    end

    local get_ticks, create = rspamd_util.get_ticks, rspamd_url.create
    local late = 0
    -- Each URL takes some of the time
    rspamd_url.create = function(...)
      late = late + pdf.config.pdf_process_timeout / 500

      return create(...)
    end
    rspamd_util.get_ticks = function()
      return get_ticks() + late
    end

    local ok, res = pcall(pdf.process, build(objs), nil, task)
    rspamd_util.get_ticks, rspamd_url.create = get_ticks, create
    pool:destroy()
    assert_true(ok)
    assert_not_nil(res.timeout_processing)
    assert_true(#urls > 100)
    assert_true(#urls < 1000)
  end)

  test("An URL is found after many values that are not URLs", function()
    local task, urls, pool = url_task()
    local objs = {
      '<</Type /Catalog /Pages 2 0 R>>',
      '<</Type /Pages /Kids [] /Count 0>>',
    }

    for i = 1, 3 do
      objs[i + 2] = '[' .. string.rep('[]', 100000) .. ']'
    end

    objs[6] = '<</Type /Annot /A <</S /URI /URI (http://example.com/)>>>>'

    for i = 7, 100 do
      objs[i] = '<<>>'
    end

    -- The time ends right after that
    local res = with_clock(pdf.config.pdf_process_timeout / 7, function()
      return pdf.process(build(objs), nil, task)
    end)
    pool:destroy()
    assert_not_nil(res.timeout_processing)
    assert_equal('http://example.com/', urls[1])
  end)

  test("Long strings are read after the usual URLs", function()
    local rspamd_url = require "rspamd_url"
    local rspamd_util = require "rspamd_util"
    local task, urls, pool = url_task()
    local objs = {
      '<</Type /Catalog /Pages 2 0 R>>',
      '<</Type /Pages /Kids [] /Count 0>>',
    }

    for i = 1, 50 do
      objs[#objs + 1] = '<</URI (http://example.com/' .. string.rep('a', 20000) .. i .. ')>>'
    end

    objs[#objs + 1] = '<</URI (http://example.com/)>>'

    local get_ticks, create = rspamd_util.get_ticks, rspamd_url.create
    local late = 0
    -- The time for an URL is by its length
    rspamd_url.create = function(pool_, str, ...)
      late = late + #str * pdf.config.pdf_process_timeout / 200000

      return create(pool_, str, ...)
    end
    rspamd_util.get_ticks = function()
      return get_ticks() + late
    end

    local ok, res = pcall(pdf.process, build(objs), nil, task)
    rspamd_util.get_ticks, rspamd_url.create = get_ticks, create
    pool:destroy()
    assert_true(ok)
    assert_not_nil(res.timeout_processing)
    assert_equal('http://example.com/', urls[1])
    assert_true(#urls > 1)
    assert_true(#urls < 51)
  end)

  test("URLs are found in the first element of an object, at any depth", function()
    local task, urls, pool = url_task()
    pdf.process(build({
      '<</Type /Catalog /Pages 2 0 R>>',
      '<</Type /Pages /Kids [] /Count 0>>',
      '[ 1 [ 2 << /A [ << /URI (http://example.com/3) >> ] >> ] ]',
      '<< /URI (http://example.com/4) /B << /URI (http://example.com/5) >> >> << /URI (http://example.com/6) >>',
      '<< /URI /Name /URI (http://example.com/7) >>',
    }), nil, task)
    pool:destroy()
    table.sort(urls)
    assert_equal('http://example.com/3 http://example.com/4 http://example.com/5 http://example.com/7',
        table.concat(urls, ' '))
  end)
end)
