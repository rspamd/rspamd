--[[
Copyright (c) 2026, Vsevolod Stakhov <vsevolod@rspamd.com>

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
]] --

--[[[
-- @module lua_identity.backend_map
-- The `map` backend of the identity directory: ordinary rspamd maps (files,
-- http(s) urls, or lines given in the configuration), one per kind of key:
--
-- | option | kind | map |
-- |---|---|---|
-- | `domains` | `d` | key-value |
-- | `addresses` | `a` | key-value |
-- | `tenants` | `t` | key-value |
-- | `logins` | `u` | key-value, keys compared byte by byte |
-- | `certs` | `c` | key-value, keys compared byte by byte |
-- | `networks` | ip | radix: addresses and networks |
--
-- A line is `key value`: the key without its kind, the value as
-- `lua_identity.values` describes it (a tenant id or a JSON object on the
-- same line). A key that has spaces is written in double quotes. `#` starts
-- a comment anywhere, so a value cannot have it.
--
-- The backend answers at once and never waits for anything. Maps are
-- reloaded as all maps are, and a reload makes the directory forget what it
-- has cached.
--
-- A map that was never read tells nothing, and that is not the same as a
-- map with no keys: a key of its kind (an address, for `networks`) is an
-- error of the backend, in a server and in a tool alike, so the lookup
-- fails as a whole and nothing of it is cached. The error names the map.
-- The directory asks for the keys that the rules of a scan can look at and
-- no others, so an unread `logins`, `certs` or `networks` map fails outbound
-- scans and leaves inbound ones alone.
--
-- Maps are read as all maps of rspamd are. Files, and urls that this host
-- has a cached copy of, are read when the configuration is loaded, before
-- any worker can scan. An url with no cached copy is read when it is first
-- fetched, a moment after the start if it answers, and is tried again as
-- any map is if it does not. A file that does not exist, or that cannot be
-- read (a signed one whose signature is wrong), is not read until it is
-- there. Lines of the configuration are always read. A map that was read
-- once keeps what it has when an update of it fails, and a map that was
-- read and has no keys is an empty map: neither is an error.
--
-- An url that answers with an empty body is the exception, as for every
-- map of rspamd: the maps code takes such a reply for a fetch that has
-- failed, so that a server which answers with nothing cannot wipe a map.
-- Such a map is not read, and one that was read keeps its entries. A list
-- that is served by an url and has no entries (not yet, or no more) must
-- have a comment line in it. An empty file is read as an empty map.
--
-- Keys of `domains`, `addresses` and `tenants` are found whatever their case
-- is, as in every key-value map; the directory asks in lowercase anyway.
-- Logins and certificate subjects may differ by case alone, so these two
-- maps are read by this module and compared exactly.
--]]

local lua_maps = require "lua_maps"
local keys = require "lua_identity.keys"

local exports = {}

exports.sync = true

local keyed = {
  domains = 'd',
  addresses = 'a',
  tenants = 't',
}

local exact = {
  logins = 'u',
  certs = 'c',
}

local known_options = {
  type = true,
  name = true,
  networks = true,
}

for name in pairs(keyed) do
  known_options[name] = true
end
for name in pairs(exact) do
  known_options[name] = true
end

--[[[
-- @function lua_identity.backend_map.parse_lines(text)
-- Reads `key value` lines the way key-value maps are read, but keeps the
-- keys as they are written
-- @param {string} text
-- @return {table} key -> value (an empty string for a key that has none)
--]]
local function parse_lines(text)
  local data = {}

  for line in text:gmatch('[^\r\n]+') do
    local pos = line:find('[^ \t]')
    local key, rest

    if not pos or line:byte(pos) == 0x23 then
      -- Empty or a comment
      key = nil
    elseif line:byte(pos) == 0x22 then
      -- Quoted: a backslash guards the character after it and stays
      local i = pos + 1

      while i <= #line do
        local b = line:byte(i)

        if b == 0x5c then
          i = i + 1
        elseif b == 0x22 then
          key = line:sub(pos + 1, i - 1)
          rest = line:sub(i + 1)
          break
        end

        i = i + 1
      end
    else
      local stop = line:find('[ \t#]', pos)

      if stop then
        key = line:sub(pos, stop - 1)
        rest = line:sub(stop)
      else
        key = line:sub(pos)
        rest = ''
      end
    end

    if key and #key > 0 then
      local comment = rest:find('#', 1, true)

      if comment then
        rest = rest:sub(1, comment - 1)
      end

      data[key] = rest:match('^[ \t]*(.-)[ \t]*$')
    end
  end

  return data
end

exports.parse_lines = parse_lines

local function is_inline(src)
  if type(src) ~= 'table' or type(src[1]) ~= 'string' then
    return false
  end

  -- A list of sources is a list of paths and urls, whatever flags the first
  -- of them has before its scheme (`sign+`, `fallback+`, `key=...+`): the
  -- same rule as lua_maps has, or a list would be sources here and lines
  -- there
  local first = lua_maps.strip_source_flags(src[1])

  return not (first:find('^/') or first:find('^https?://') or first:find('^file://'))
end

-- Lines of the configuration itself: read here, so that they are there at
-- once. `fold` makes the keys lowercase, which is how a key-value map finds
-- them.
local function inline_map(src, fold)
  local data = parse_lines(table.concat(src, '\n'))

  if fold then
    local folded = {}
    for key, value in pairs(data) do
      folded[keys.ascii_lower(key)] = value
    end
    data = folded
  end

  return {
    get_key = function(_, key)
      return data[key]
    end
  }
end

-- A key-value map whose keys are compared byte by byte
local function exact_map(src, description, on_load)
  local holder = { data = {} }

  holder.get_key = function(_, key)
    return holder.data[key]
  end

  -- The callback below is not called for a map that has nothing in it from
  -- the start, so the map itself is asked whether it was read. For a map
  -- that had entries and has none any more it is called, with nothing.
  holder.is_loaded = function()
    return holder.map:is_loaded()
  end

  local map = rspamd_config:add_map({
    type = 'callback',
    url = src,
    description = description,
    callback = function(text)
      holder.data = parse_lines(tostring(text))
      on_load()
    end,
  })

  if not map then
    return nil
  end

  holder.map = map

  return holder
end

exports.configure = function(opts, ctx)
  for option in pairs(opts) do
    if not known_options[option] then
      return nil, string.format('unknown option `%s`', tostring(option))
    end
  end

  local maps = {}
  local kinds = {}
  local nmaps = 0
  -- kind -> the map has been read: that never changes back, so the map is
  -- asked until it says so and not after that
  local loaded = {}
  -- kind -> the option of its map, for a message
  local option_of = {}

  local function loader()
    ctx.flush('a map is loaded')
  end

  -- @return an error text for a kind whose map can tell nothing yet
  local function unread(kind, map)
    if loaded[kind] then
      return nil
    elseif map:is_loaded() then
      loaded[kind] = true

      return nil
    end

    return string.format('the map `%s` was never read: its file does not exist or cannot ' ..
        'be read, or its url has not answered and this host has no cached copy of it',
        option_of[kind])
  end

  local function check_source(option)
    local src = opts[option]

    if type(src) ~= 'string' and type(src) ~= 'table' then
      return nil, string.format('`%s` must be a map: a path, an url or a list', option)
    elseif type(src) == 'table' and src.external then
      -- Such a source is asked for every key, with a task to wait in: it is
      -- never read as maps are, so nothing can be told about it at once
      return nil, string.format('`%s` cannot be an external map', option)
    end

    return src
  end

  for option, kind in pairs(keyed) do
    if opts[option] ~= nil then
      local src, why = check_source(option)

      if not src then
        return nil, why
      end

      local map

      if is_inline(src) then
        map = inline_map(src, true)
        loaded[kind] = true
      else
        map = lua_maps.map_add_from_ucl(src, 'hash',
            string.format('Identity directory %s (%s)', option, ctx.name))

        if not map then
          return nil, string.format('cannot add the map `%s`', option)
        end

        map:on_load(loader)
      end

      maps[kind] = map
      kinds[kind] = true
      option_of[kind] = option
      nmaps = nmaps + 1
    end
  end

  for option, kind in pairs(exact) do
    if opts[option] ~= nil then
      local src, why = check_source(option)

      if not src then
        return nil, why
      end

      local map

      if is_inline(src) then
        map = inline_map(src, false)
        loaded[kind] = true
      else
        map = exact_map(src, string.format('Identity directory %s (%s)', option, ctx.name),
            loader)

        if not map then
          return nil, string.format('cannot add the map `%s`', option)
        end
      end

      maps[kind] = map
      kinds[kind] = true
      option_of[kind] = option
      nmaps = nmaps + 1
    end
  end

  local networks

  if opts.networks ~= nil then
    local src, why = check_source('networks')

    if not src then
      return nil, why
    end

    networks = lua_maps.map_add_from_ucl(src, 'radix',
        string.format('Identity directory networks (%s)', ctx.name))

    if not networks then
      return nil, 'cannot add the map `networks`'
    end

    -- Networks that are written in the configuration are there at once
    loaded.ip = is_inline(src)
    option_of.ip = 'networks'

    -- Nothing of a radix is cached, but an entry that has matched a network
    -- may have decided what is
    networks:on_load(loader)

    nmaps = nmaps + 1
  end

  if nmaps == 0 then
    return nil, 'no map is defined: set `domains`, `addresses`, `logins`, `certs`, ' ..
        '`tenants` or `networks`'
  end

  local instance = {
    sync = true,
    kinds = kinds,
  }

  instance.lookup = function(_, klist, cb)
    local found = {}

    for _, key in ipairs(klist) do
      local kind = key:sub(1, 1)
      local map = maps[kind]

      if map then
        local why = unread(kind, map)

        if why then
          cb(why)

          return
        end

        local value = map:get_key(key:sub(3))

        -- A map says `false` for a key that it does not have
        if value ~= nil and value ~= false then
          found[key] = value
        end
      end
    end

    cb(nil, found)
  end

  if networks then
    instance.lookup_ip = function(_, ip)
      local why = unread('ip', networks)

      if why then
        -- The directory takes an error of this function as a failure
        error(why, 0)
      end

      local value = networks:get_key(ip)

      if value == nil or value == false then
        return nil
      end

      return value
    end
  end

  return instance
end

return exports
