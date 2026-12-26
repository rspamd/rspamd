--[[
Links to the domain of the sender are counted in the features of an HTML part.
]]

context("HTML links to the domain of the sender", function()
  local rspamd_task = require "rspamd_task"
  local rspamd_util = require "rspamd_util"
  local test_helper = require "rspamd_test_helper"

  local cfg = rspamd_util.config_from_ucl(test_helper.default_config(),
      "INIT_URL,INIT_LIBS,INIT_SYMCACHE,INIT_VALIDATE,INIT_PRELOAD_MAPS")

  local function same_domain_links(from_domain)
    local msg = "From: a@" .. from_domain .. "\r\nSubject: t\r\nMIME-Version: 1.0\r\n" ..
        "Content-Type: text/html\r\n\r\n" ..
        '<a href="http://www.example.com/">1</a><a href="http://example.com/">2</a>' ..
        '<a href="http://example.net/">3</a>\r\n'
    local res, task = rspamd_task.load_from_string(msg, cfg)
    assert(res, "failed to load message")
    task:process_message()
    local features = task:get_text_parts()[1]:get_html():get_features()
    task:destroy()

    return features.links.same_etld1_links
  end

  test("the registered domain is compared", function()
    assert_equal(2, same_domain_links("example.com"))
    assert_equal(2, same_domain_links("mail.example.com"))
    assert_equal(1, same_domain_links("example.net"))
    assert_equal(0, same_domain_links("example.org"))
  end)

  test("the end of a long domain is enough", function()
    assert_equal(2, same_domain_links(string.rep("a", 2000) .. ".example.com"))
    assert_equal(2, same_domain_links(string.rep("a.", 1000) .. "example.com"))
    -- The registered domain itself is longer than any host
    assert_equal(0, same_domain_links(string.rep("a", 2000) .. "example.com"))
    assert_equal(0, same_domain_links(string.rep("a", 2000) .. ".com"))
  end)
end)
