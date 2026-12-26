-- Signing by OpenDKIM style tables, lualib/lua_dkim_tools.lua

context('DKIM signing tables', function()
  local rspamd_task = require 'rspamd_task'
  local lua_dkim_tools = require 'lua_dkim_tools'

  -- Domain, selector and key for a message from user@domain
  local function sign(domain, key_entry)
    local ok, task = rspamd_task.load_from_string(table.concat({
      'From: <user@' .. domain .. '>',
      'To: <user@example.org>',
      'Subject: test',
      '',
      'text',
      '',
    }, '\r\n'), rspamd_config)
    assert(ok, 'cannot load the message')
    task:set_from_ip('127.0.0.1')
    task:set_from('smtp', { addr = 'user@' .. domain, user = 'user', domain = domain })
    task:process_message()
    local res, props = lua_dkim_tools.prepare_dkim_signing('dkim_signing', task, {
      signing_table = { get_key = function() return '%' end },
      key_table = { get_key = function(_, key) return key == domain and key_entry or nil end },
      selector = 'main',
      sign_local = true,
      allow_envfrom_empty = true,
      allow_hdrfrom_multiple = true,
    })
    task:destroy()
    if not res then return nil end
    return string.format('%s %s %s', props[1].domain, props[1].selector, props[1].key or props[1].rawkey)
  end

  local cases = {
    { 'example.com', '%:sel:/etc/dkim/%.key', 'example.com sel /etc/dkim/example.com.key' },
    { 'example.com', '%:/etc/dkim/%.key', 'example.com main /etc/dkim/example.com.key' },
    { 'example.com', 'example.net:sel:/etc/dkim/%/%.key', 'example.net sel /etc/dkim/example.com/example.com.key' },
    { 'example.com', '%:sel:abcdef', 'example.com sel abcdef' },
    { 'my-shop.example.com', '%:sel:/etc/dkim/%.key', 'my-shop.example.com sel /etc/dkim/my-shop.example.com.key' },
    { 'ex%mple.com', '%:sel:/etc/dkim/%.key', 'ex%mple.com sel /etc/dkim/ex%mple.com.key' },
    { 'ex%1mple.com', '%:/etc/dkim/%.key', 'ex%1mple.com main /etc/dkim/ex%1mple.com.key' },
    { 'big%.example.com', '%:sel:abcdef', 'big%.example.com sel abcdef' },
    { 'ex%%mple.com', '%:/etc/dkim/%.key', 'ex%%mple.com main /etc/dkim/ex%%mple.com.key' },
  }

  for _, case in ipairs(cases) do
    test(case[1] .. ' with ' .. case[2], function()
      assert_equal(case[3], sign(case[1], case[2]))
    end)
  end
end)
