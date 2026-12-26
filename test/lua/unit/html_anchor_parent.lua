--[[
html_tag:has_anchor_parent() tells the same as a walk over the parents of a tag.
]]

context("HTML tags inside of a link", function()
  local rspamd_task = require "rspamd_task"

  -- Calls func with all the tags of an HTML text
  local function with_tags(html, func)
    local msg = "Subject: t\r\nMIME-Version: 1.0\r\nContent-Type: text/html\r\n\r\n" .. html .. "\r\n"
    local res, task = rspamd_task.load_from_string(msg, rspamd_config)
    assert(res, "failed to load message")
    task:process_message()

    local tags = {}
    task:get_text_parts()[1]:get_html():foreach_tag("any", function(tag)
      tags[#tags + 1] = tag
      return false
    end)
    local ret = func(tags)
    task:destroy()

    return ret
  end

  local function walk(tag)
    local parent = tag:get_parent()
    while parent do
      if parent:get_type() == "a" then
        return true
      end
      parent = parent:get_parent()
    end

    return false
  end

  -- The types of the tags that are inside of a link
  local function inside(html)
    return with_tags(html, function(tags)
      local ret = {}
      for _, tag in ipairs(tags) do
        if tag:has_anchor_parent() then
          ret[#ret + 1] = tag:get_type()
        end
      end
      table.sort(ret)

      return table.concat(ret, " ")
    end)
  end

  test("tags inside and outside of a link", function()
    assert_equal("b i img", inside("<div><a href=x><b><i><img></i></b></a><p><img></p></div>"))
    assert_equal("", inside("<a href=x></a><img><div><img></div>"))
    assert_equal("img", inside("<table><tr><td><a href=x><img></a></td><td><img></td></tr></table>"))
    assert_equal("div img", inside("<img><a href=x><div><img>"))
  end)

  test("the same as a walk over the parents, in any order of the tags", function()
    local texts = {
      "<a><b><a><i><img></b></a><p><img></i></p><img>",
      "<div><a><div></a><img></div><img></div><img>",
      "<table><a><tr><td><img></a></td><img></tr></table><a><img></table><img>",
      "<a><table><tr><td></a><img><td><img></table><img>",
      "<svg><a><image/></a></svg><img><a><svg><g/></svg><img>",
      "<a><p>1<p>2<img><ul><li><a>3<li>4<img></ul></a><img>",
      "</a><img><a/><img><br></a></br><img>",
      "<a>" .. string.rep("<div><img>", 1000),
      string.rep("<div><img>", 1000) .. "<a>" .. string.rep("<b><img></b>", 10),
    }

    for _, html in ipairs(texts) do
      for step = -1, 1, 2 do
        local wrong = with_tags(html, function(tags)
          local ret = 0
          for i = step > 0 and 1 or #tags, step > 0 and #tags or 1, step do
            if tags[i]:has_anchor_parent() ~= walk(tags[i]) then
              ret = ret + 1
            end
          end

          return ret
        end)
        assert_equal(0, wrong, html:sub(1, 80))
      end
    end
  end)
end)
