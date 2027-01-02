--[[
Limits of the HTML and CSS parsers must not hide the text or the rules that
are within them.
]]

context("HTML and CSS limits", function()
  local rspamd_task = require "rspamd_task"

  -- Visible text of an HTML part
  local function visible(html)
    local msg = "From: a@example.com\r\nSubject: t\r\nMIME-Version: 1.0\r\n" ..
        "Content-Type: text/html; charset=utf-8\r\n" ..
        "Content-Transfer-Encoding: 8bit\r\n\r\n" .. html .. "\r\n"
    local res, task = rspamd_task.load_from_string(msg, rspamd_config)
    assert(res, "failed to load message")
    task:process_message()
    local text = tostring(task:get_text_parts()[1]:get_content())
    task:destroy()

    return text
  end

  test("text after many NUL bytes is still read", function()
    -- Each NUL becomes a three byte replacement character
    for _, n in ipairs({ 10, 1000, 100000 }) do
      local text = visible("<html><body><p>" .. string.rep("\0", n) ..
          "</p><p>TAILTEXT</p></body></html>")
      assert_not_nil(text:find("TAILTEXT", 1, true), "text is lost after " .. n .. " NUL bytes")
    end
  end)

  test("a token given back to the tokeniser is counted once", function()
    -- 100000 empty declarations are within the limit of 131072 tokens
    local text = visible("<html><head><style>.q{" .. string.rep(";", 100000) ..
        "} .h{display:none}</style></head><body><div class=\"h\">HIDDEN</div>" ..
        "<p>shown</p></body></html>")
    assert_nil(text:find("HIDDEN", 1, true), "the rule after the declarations is lost")
    assert_not_nil(text:find("shown", 1, true))
  end)

  test("a sheet over the tokens limit keeps the rules read before it", function()
    local text = visible("<html><head><style>.h{display:none} .q{" .. string.rep(";", 200000) ..
        "} .late{display:none}</style></head><body><div class=\"h\">HIDDEN</div>" ..
        "<p>shown</p></body></html>")
    assert_nil(text:find("HIDDEN", 1, true), "the rule before the limit is lost")
    assert_not_nil(text:find("shown", 1, true))
  end)

  test("long labels of very many elements are still read", function()
    -- Weights of the links of an HTML part by their text
    local function weights(html)
      local msg = "From: a@example.com\r\nSubject: t\r\nMIME-Version: 1.0\r\n" ..
          "Content-Type: text/html; charset=utf-8\r\n\r\n" .. html .. "\r\n"
      local res, task = rspamd_task.load_from_string(msg, rspamd_config)
      assert(res, "failed to load message")
      task:process_message()
      local found = {}
      for _, u in ipairs(task:get_text_parts()[1]:get_cta_urls({ original = true, with_weights = true })) do
        found[u.url:get_text()] = u.weight
      end
      task:destroy()

      return found
    end

    -- The weight of a button after `n` others with the same text. Only a few
    -- links of a part are listed, and a link of the scheme of the others is not
    local function last_weight(n)
      local buttons = {}
      for i = 1, n do
        buttons[i] = '<button formaction="ftp://example.com/' .. i .. '">'
      end

      return weights(table.concat(buttons) .. '<button formaction="http://example.com/">Buy it now ' ..
          string.rep("text ", 1000))["http://example.com/"]
    end

    -- These texts are over 4 megabytes together
    local few, many = last_weight(20), last_weight(1000)
    assert_not_nil(few)
    assert_not_nil(many)
    assert_true(math.abs(many - few) < 0.01, string.format("%s is not %s", many, few))
  end)
end)
