--[[
Images that HTML shows by a cid: address are found by the Content-Id of their
parts, and the HTML image takes the size of the part.
]]

context("Images linked by Content-Id", function()
  local rspamd_task = require "rspamd_task"
  local rspamd_util = require "rspamd_util"

  -- A GIF image; only its header with the size is read
  local function gif(width, height)
    local function le16(n)
      return string.char(n % 256, math.floor(n / 256))
    end

    return tostring(rspamd_util.encode_base64("GIF89a" .. le16(width) .. le16(height) ..
        "\128\0\0\0\0\0\255\255\255,\0\0\0\0\1\0\1\0\0\2\2L\1\0;"))
  end

  -- ids[i] is the Content-Id of an image of the size i x (i + 1000)
  local function message(ids, html)
    local res = {
      "From: sender@example.com",
      "To: rcpt@example.com",
      "Subject: images",
      "MIME-Version: 1.0",
      "Content-Type: multipart/related; boundary=\"b\"",
      "",
      "--b",
      "Content-Type: text/html",
      "",
      html,
    }
    for i, id in ipairs(ids) do
      res[#res + 1] = "--b"
      res[#res + 1] = "Content-Type: image/gif"
      res[#res + 1] = "Content-Id: " .. id
      res[#res + 1] = "Content-Transfer-Encoding: base64"
      res[#res + 1] = ""
      res[#res + 1] = gif(i, i + 1000)
    end
    res[#res + 1] = "--b--"
    res[#res + 1] = ""

    return table.concat(res, "\r\n")
  end

  -- Returns the sizes of all HTML images as `src=WxH`
  local function image_sizes(msg)
    local res, task = rspamd_task.load_from_string(msg, rspamd_config)
    assert(res, "failed to load message")
    task:process_message()

    local sizes = {}
    for _, tp in ipairs(task:get_text_parts() or {}) do
      if tp:is_html() then
        for _, img in ipairs(tp:get_html():get_images() or {}) do
          sizes[#sizes + 1] = string.format("%s=%dx%d", img.src, img.width, img.height)
        end
      end
    end
    task:destroy()

    return sizes
  end

  test("each image is linked by its own Content-Id", function()
    -- Names of the same length, made of two pairs of letters in all orders
    local ids, html, expected = {}, {}, {}
    for i = 0, 63 do
      local id, n = "id-", i
      for _ = 1, 6 do
        id = id .. (n % 2 == 0 and "Ez" or "FY")
        n = math.floor(n / 2)
      end
      ids[#ids + 1] = "<" .. id .. ">"
      html[#html + 1] = "<img src=\"cid:" .. id .. "\">"
      expected[#expected + 1] = string.format("%s=%dx%d", id, i + 1, i + 1001)
    end

    assert_equal(table.concat(expected, " "),
        table.concat(image_sizes(message(ids, table.concat(html, "\r\n"))), " "))
  end)

  test("forms of Content-Id", function()
    local ids = { "<first@example.com>", "second@example.com", "<Case@example.com>", "<twice>", "<twice>" }
    local html = [[<img src="cid:first@example.com"><img src="cid:second@example.com">
<img src="cid:case@example.com" width="7" height="8"><img src="cid:twice"><img src="cid:none" width="5" height="6">]]

    assert_equal("first@example.com=1x1001 second@example.com=2x1002 case@example.com=7x8 twice=5x1005 none=5x6",
        table.concat(image_sizes(message(ids, html)), " "))
  end)
end)
