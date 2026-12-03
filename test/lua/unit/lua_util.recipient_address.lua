-- The recipient of a scan as an address (lua_util.get_recipient_address)
-- next to the principal recipient, which is a canonical key: who tells the
-- recipient to another system, or looks it up in data written with
-- addresses, must not be given the key.

context("Recipient address of a scan", function()
  local rspamd_task = require "rspamd_task"
  local lua_util = require "lua_util"

  local function new_task(headers)
    local task = rspamd_task.create(rspamd_config)

    if headers and not task:load_request_headers(headers) then
      error('cannot load the request headers')
    end

    return task
  end

  test("No recipient at all", function()
    local task = new_task()

    assert_nil(task:get_deliver_to())
    assert_nil(lua_util.get_recipient_address(task))
    task:destroy()
  end)

  test("The envelope recipient keeps its tag and its dots", function()
    local task = new_task({
      Rcpt = { 'First.Last+Tag@Gmail.com', 'second@example.com' },
    })

    assert_nil(task:get_deliver_to())
    assert_equal('first.last+tag@gmail.com', lua_util.get_recipient_address(task))
    -- The key that statistics and limits are kept by is another thing
    assert_equal('firstlast@gmail.com', task:get_principal_recipient())
    task:destroy()
  end)

  test("Deliver-To goes before the envelope", function()
    local task = new_task({
      Rcpt = 'list@example.com',
      ['Deliver-To'] = '<Box+Folder@Example.com>',
    })

    -- As the client has sent it, without the brackets
    assert_equal('Box+Folder@Example.com', task:get_deliver_to())
    assert_equal('box+folder@example.com', lua_util.get_recipient_address(task))
    assert_equal('box@example.com', task:get_principal_recipient())
    task:destroy()
  end)

  test("The To header when the envelope has no recipient", function()
    local msg = table.concat({
      'From: <sender@example.net>',
      'To: Somebody <Hdr.Rcpt+x@Example.org>',
      'Subject: test',
      '',
      'hello',
      '',
    }, '\r\n')
    local res, task = rspamd_task.load_from_string(msg, rspamd_config)

    assert_true(res)
    task:process_message()
    assert_equal('hdr.rcpt+x@example.org', lua_util.get_recipient_address(task))
    -- The principal recipient is never made of a header
    assert_nil(task:get_principal_recipient())
    task:destroy()
  end)
end)
