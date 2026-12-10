-- SPDX-License-Identifier: Apache-2.0
context('ChatGPT plan spam classification', function()
  local plan = require 'llm_chatgpt_plan'
  local ucl = require 'ucl'

  test('loads token snapshots for worker startup and checks expiration in memory', function()
    local path = os.tmpname()
    local function write_token(token, expires_at)
      local file = assert(io.open(path, 'w'))
      file:write(ucl.to_format({ access_token = token, expires_at = expires_at }, 'json-compact', true))
      file:close()
    end

    write_token('fixture-original', 100)
    local original = plan.load_token(path)
    write_token('fixture-rotated', 200)
    local rotated = plan.load_token(path)
    os.remove(path)

    assert_equal(plan.active_token(original, 94), 'fixture-original')
    assert(plan.active_token(original, 95) == nil)
    assert_equal(plan.active_token(rotated, 95), 'fixture-rotated')
    assert(plan.load_token(path) == nil)
  end)

  local function event(value)
    return 'data: ' .. ucl.to_format(value, 'json-compact', true) .. '\n\n'
  end

  local function completed(text, part_type)
    return event {
      type = 'response.completed',
      response = { status = 'completed', output = {
        { type = 'reasoning' },
        { type = 'message', role = 'assistant', status = 'completed', content = {
          { type = part_type or 'output_text', text = text },
        } },
      } },
    }
  end

  test('accepts completed-only JSON probability and CRLF frames', function()
    local delta = event { type = 'response.output_text.delta', delta = 'untrusted' }
    local success = delta .. completed('{"probability":0.99}') .. 'data: [DONE]\n\n'
    assert_equal(plan.parse_response((success:gsub('\n', '\r\n'))), 0.99)
    assert_equal(plan.parse_response(completed('{"probability":0}'), {}), 0)
    assert_equal(plan.parse_response(success, { ['content-type'] = 'text/event-stream; charset=utf-8' }), 0.99)
    assert(plan.parse_response(success, { ['Content-Type'] = 'application/json' }) == nil)
    assert_equal(plan.parse_response(completed('{"probability":1}')), 1)
    assert(plan.parse_response(delta) == nil)
    assert(plan.parse_response(success .. 'data: ') == nil)
    assert(plan.parse_response(success .. event { type = 'error' }) == nil)
    assert(plan.parse_response(event { type = 'response.incomplete' } .. success) == nil)
    assert(plan.parse_response(completed('{"probability":0.99,"reason":"secret"}')) == nil)
    assert(plan.parse_response(completed('{"probability":1.01}')) == nil)
    assert(plan.parse_response(completed('{"probability":0.99}', 'refusal')) == nil)
  end)

  test('only sends bounded mail fields and supported Responses options', function()
    local content = {
      subject = 'Test https://example.invalid/redacted',
      from = 'From: Synthetic <sender@example.invalid>',
      url_domains = 'Url domains: example.invalid',
      text = ('abc\194\160'):rep(270) .. 'https://example.invalid/secret',
    }
    local body = assert(plan.request_body('fixture-model', content, nil, 10))
    local parser = ucl.untrusted_parser()
    assert(parser:parse_string(body))
    local value = parser:get_object()
    assert_equal(value.model, 'fixture-model')
    assert_equal(value.stream, true)
    assert_equal(value.store, false)
    assert_equal(#value.input, 4)
    assert_equal(value.input[3].content, content.url_domains)
    local _, words = value.input[4].content:gsub('%S+', '')
    assert_equal(words, 256)
    assert(not body:find('/redacted', 1, true))
    assert(not body:find('/secret', 1, true))
    assert(value.tools == nil and value.messages == nil and value.max_output_tokens == nil)
    content.url_domains = 'Url domains: example.invalid/full/path'
    assert(plan.request_body('fixture-model', content, nil, 10) == nil)
    content.url_domains = 'Url domains: a.org, b.org, c.org, d.org, e.org, f.org'
    assert(plan.request_body('fixture-model', content, nil, 10) == nil)
  end)

  test('skips outgoing, mixed recipients, definite scores, and attachments', function()
    local recipients = { { addr = 'test@example.invalid' } }
    local result = { score = 0 }
    local authenticated, attached = false, false
    local part = {
      get_type = function() return 'text', 'plain' end,
      is_attachment = function() return attached end,
      get_filename = function() return nil end,
    }
    local ip = {
      is_valid = function() return true end,
      is_local = function() return false end,
    }
    local task = {
      get_user = function() return authenticated and 'fixture' or nil end,
      get_from_ip = function() return ip end,
      get_recipients = function() return recipients end,
      get_metric_result = function() return result end,
      get_parts = function() return { part } end,
    }
    local allowed = { ['test@example.invalid'] = true }
    assert_equal(plan.eligible(task, allowed), true)
    attached = true
    assert_equal(plan.eligible(task, allowed), false)
    attached = false
    authenticated = true
    assert_equal(plan.eligible(task, allowed), false)
    authenticated = false
    result.score = 6
    assert_equal(plan.eligible(task, allowed), false)
    result.score = 0
    recipients[2] = { addr = 'outside@example.invalid' }
    assert_equal(plan.eligible(task, allowed), false)
  end)
end)
