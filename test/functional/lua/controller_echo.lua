-- Sends the JSON of a request back, as the controller plugins send their replies
local ucl = require "ucl"

rspamd_plugins.echo = {
  webui = {
    data = {
      enable = false,
      need_task = true,
      handler = function(task, conn)
        local parser = ucl.parser()
        local ok, err = parser:parse_text(task:get_rawbody())
        if ok then
          conn:send_ucl(parser:get_object())
        else
          conn:send_error(400, err)
        end
      end,
    },
  },
}
