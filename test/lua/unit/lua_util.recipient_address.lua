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
    -- Nothing to read before the message is parsed, and that is not kept
    assert_nil(lua_util.get_recipient_address(task))
    assert_nil(task:get_principal_recipient())
    task:process_message()
    assert_equal('hdr.rcpt+x@example.org', lua_util.get_recipient_address(task))
    -- The last resort of the principal recipient as well, as a key
    assert_equal('hdr.rcpt@example.org', task:get_principal_recipient())
    -- The identity is not made of a header
    assert_nil(task:get_account())
    task:destroy()
  end)

  test("The envelope goes before the To header", function()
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
    task:set_recipients('smtp', { { user = 'Env.Rcpt+y', domain = 'Example.com' } })
    task:process_message()
    assert_equal('env.rcpt+y@example.com', lua_util.get_recipient_address(task))
    assert_equal('env.rcpt@example.com', task:get_principal_recipient())
    task:destroy()
  end)

  -- What a message that was delivered once and is scanned again carries
  local delivered = table.concat({
    'Delivered-To: Box+Folder@Delivered.Example',
    'From: <sender@example.net>',
    'To: Somebody <Hdr.Rcpt+x@Example.org>',
    'Subject: test',
    '',
    'hello',
    '',
  }, '\r\n')

  test("A Delivered-To header goes before the envelope recipient", function()
    local res, task = rspamd_task.load_from_string(delivered, rspamd_config)

    assert_true(res)
    task:set_recipients('smtp', { { user = 'Env.Rcpt+y', domain = 'Example.com' } })
    -- As in a scan: the identity is resolved before the message is parsed.
    -- Nobody knows the header then, so the request answers, and that
    -- answer is not kept
    assert_equal('env.rcpt@example.com', task:get_principal_recipient())
    assert_equal('env.rcpt@example.com', task:get_principal_recipient())
    assert_nil(task:get_deliver_to())
    task:process_message()
    -- The request had no Deliver-To, and a header of the message is none
    assert_nil(task:get_deliver_to())
    assert_equal('Box+Folder@Delivered.Example', task:get_header('Delivered-To'))
    -- The header goes before the envelope, as it always did: for the
    -- address and for the key, which is the same mailbox in another form
    assert_equal('box+folder@delivered.example', lua_util.get_recipient_address(task))
    assert_equal('box@delivered.example', task:get_principal_recipient())
    -- The identity is not made of a header: the account is of the request
    assert_equal('env.rcpt@example.com', task:get_account())
    task:destroy()
  end)

  test("A Delivered-To header in a task that is parsed before anybody asks", function()
    local res, task = rspamd_task.load_from_string(delivered, rspamd_config)

    assert_true(res)
    task:set_recipients('smtp', { { user = 'Env.Rcpt+y', domain = 'Example.com' } })
    -- Not the order of a scan: the message first, the identity after it
    task:process_message()
    assert_nil(task:get_deliver_to())
    -- The same answers as in the order of a scan
    assert_equal('env.rcpt@example.com', task:get_account())
    assert_equal('box@delivered.example', task:get_principal_recipient())
    assert_equal('env.rcpt@example.com', task:get_account())
    assert_equal('box+folder@delivered.example', lua_util.get_recipient_address(task))
    task:destroy()
  end)

  test("A Delivered-To header and no recipient in the request", function()
    local res, task = rspamd_task.load_from_string(delivered, rspamd_config)

    assert_true(res)
    assert_nil(task:get_principal_recipient())
    task:process_message()
    assert_nil(task:get_deliver_to())
    assert_equal('box+folder@delivered.example', lua_util.get_recipient_address(task))
    -- The principal recipient as well: this header, then To
    assert_equal('box@delivered.example', task:get_principal_recipient())
    -- The identity is made of no header
    assert_nil(task:get_account())
    task:destroy()
  end)

  test("A Delivered-To header with no value is no address", function()
    local msg = table.concat({
      'Delivered-To:',
      'Delivered-To:  Second+Folder@Delivered.Example ',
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
    assert_equal('second+folder@delivered.example', lua_util.get_recipient_address(task))
    assert_equal('second@delivered.example', task:get_principal_recipient())
    task:destroy()

    res, task = rspamd_task.load_from_string(msg:gsub('Delivered%-To:  Second[^\r]*\r\n', ''),
        rspamd_config)
    assert_true(res)
    task:set_recipients('smtp', { { user = 'Env.Rcpt+y', domain = 'Example.com' } })
    task:process_message()
    assert_equal('env.rcpt+y@example.com', lua_util.get_recipient_address(task))
    assert_equal('env.rcpt@example.com', task:get_principal_recipient())
    task:destroy()
  end)

  test("A Delivered-To header with a long run of spaces is trimmed in one pass", function()
    -- The author of a message chooses the header: trimming it must not take
    -- the square of what is inside
    local run = string.rep(' ', 100000)
    local msg = table.concat({
      'Delivered-To: \t Box' .. run .. 'Folder@Delivered.Example \t ',
      'From: <sender@example.net>',
      'To: Somebody <Hdr.Rcpt+x@Example.org>',
      'Subject: test',
      '',
      'hello',
      '',
    }, '\r\n')
    local res, task = rspamd_task.load_from_string(msg, rspamd_config)

    assert_true(res)
    task:set_recipients('smtp', { { user = 'Env.Rcpt+y', domain = 'Example.com' } })
    task:process_message()

    local start = os.clock()
    local addr = lua_util.get_recipient_address(task)
    local spent = os.clock() - start

    -- The spaces around are gone, what is inside stays as it came
    assert_equal('box' .. run .. 'folder@delivered.example', addr)
    assert_true(spent < 2, 'took ' .. spent)
    task:destroy()
  end)

  test("The Deliver-To of the request goes before a Delivered-To header", function()
    local res, task = rspamd_task.load_from_string(delivered, rspamd_config)

    assert_true(res)
    assert_true(task:load_request_headers({ ['Deliver-To'] = '<Asked+z@Request.Example>' }))
    task:process_message()
    assert_equal('Asked+z@Request.Example', task:get_deliver_to())
    assert_equal('asked+z@request.example', lua_util.get_recipient_address(task))
    assert_equal('asked@request.example', task:get_principal_recipient())
    task:destroy()
  end)

  test("A rewrite of the headers does not move the principal recipient", function()
    local msg = table.concat({
      'From: <sender@example.net>',
      'To: <Hdr.Rcpt+x@Example.org>',
      'Subject: test',
      '',
      'hello',
      '',
    }, '\r\n')
    local res, task = rspamd_task.load_from_string(msg, rspamd_config)

    assert_true(res)
    task:process_message()
    -- What an alias rewrite does, before anybody has asked
    task:set_recipients('mime', { { user = 'target', domain = 'example.net' } }, 'alias')
    assert_equal('hdr.rcpt@example.org', task:get_principal_recipient())
    -- And one that keeps nothing of what was received, after the answer
    task:set_recipients('mime', { { user = 'other', domain = 'example.net' } }, 'rewrite')
    assert_equal('hdr.rcpt@example.org', task:get_principal_recipient())
    -- The address is what the task shows now
    assert_equal('other@example.net', lua_util.get_recipient_address(task))
    task:destroy()
  end)
end)
