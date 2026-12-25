-- Symbols exercising the /checkv3 custom-metadata feature.
--
-- Option A: a custom field carried in the metadata "headers" sub-object is
--           exposed as a task request header (task:get_request_header).
-- Option B: arbitrary metadata fields are readable via task:get_metadata()
--           and task:get_metadata_field(key).
--
-- All callbacks are no-ops unless their specific field is present, so the
-- symbols stay inert for every other suite sharing the merged config.

rspamd_config:register_symbol({
  name = 'TEST_V3_META_HEADER',
  score = 1.0,
  callback = function(task)
    local h = task:get_request_header('X-V3-Custom')
    if not h then return end
    return true, tostring(h)
  end
})

rspamd_config:register_symbol({
  name = 'TEST_V3_META_FIELD',
  score = 1.0,
  callback = function(task)
    local meta = task:get_metadata()
    if not meta or not meta.custom_field then return end
    return true, tostring(meta.custom_field)
  end
})

-- What rules see of a message scanned with a "canonical" part
rspamd_config:register_symbol({
  name = 'TEST_V3_CANONICAL',
  score = 1.0,
  callback = function(task)
    if not task:get_metadata_field('test_canonical') then return end
    local opts = {
      'subject=' .. (task:get_subject() or 'none'),
      'header_subject=' .. (task:get_header('Subject') or 'none'),
      'raw_only=' .. (task:get_header('X-Raw-Only') or 'none'),
    }
    for _, p in ipairs(task:get_parts()) do
      local fname = p:get_filename()
      if fname then
        table.insert(opts, 'file=' .. fname)
      end
    end
    for _, tp in ipairs(task:get_text_parts()) do
      table.insert(opts, 'text=' .. tostring(tp:get_content()):gsub('%s+$', ''))
      table.insert(opts, 'charset=' .. (tp:get_charset() or 'none'))
    end
    return true, 1.0, opts
  end
})

-- Subject once the message is replaced by its own content
rspamd_config:register_symbol({
  name = 'TEST_V3_CANONICAL_SET_MESSAGE',
  score = 1.0,
  callback = function(task)
    if not task:get_metadata_field('test_canonical_set_message') then return end
    task:set_message(task:get_content())
    return true, 1.0, 'subject=' .. (task:get_subject() or 'none')
  end
})

rspamd_config:register_symbol({
  name = 'TEST_V3_META_FIELD_LOOKUP',
  score = 1.0,
  callback = function(task)
    local v = task:get_metadata_field('custom_field')
    if not v then return end
    return true, tostring(v)
  end
})
