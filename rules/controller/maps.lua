--[[
Copyright (c) 2022, Vsevolod Stakhov <vsevolod@rspamd.com>

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
]]--

-- Controller maps plugin
-- The raw url of a map can have a password in it: it is the key here, clients get `uri`
local maps_cache -- url -> { map, uri, alias }
local maps_aliases -- alias -> url
local maps_redacted -- uri -> list of urls: two maps can differ in their credentials only
local lua_util = require "lua_util"
local T = require "lua_shape.core"
local ucl = require "ucl"

-- Each result repeats the uri of its map, so a small request could take gigabytes
local MAX_RESULTS = 100000

local function maybe_fill_maps_cache()
  if not maps_cache then
    maps_cache = {}
    maps_aliases = {}
    maps_redacted = {}
    local maps = rspamd_config:get_maps()
    for _, m in ipairs(maps) do
      -- We get the first url here and that's it
      local url = m:get_uri()
      if url ~= 'static' then
        if not maps_cache[url] then
          local uri = lua_util.redact_url_userinfo(url)
          -- There is no alias if the url ends with a slash
          local alias = uri:match('/([^/]+)$')
          maps_cache[url] = { map = m, uri = uri, alias = alias }
          if alias and not maps_aliases[alias] then
            maps_aliases[alias] = url
          end
          maps_redacted[uri] = maps_redacted[uri] or {}
          table.insert(maps_redacted[uri], url)
        else
          -- Do not override, as we don't care about duplicate maps that come from different
          -- sources.
          -- In theory, that should be cached but there are some exceptions even so far...
          url = math.random() -- to shut luacheck about empty branch with a comment
        end
      end
    end
  end
end

-- Adds the maps with this name (raw url, alias or the uri that we return) to `selected`
local function select_maps(name, selected)
  local urls = maps_redacted[name]
  if maps_cache[name] then
    urls = { name }
  elseif maps_aliases[name] then
    urls = { maps_aliases[name] }
  end

  for _, url in ipairs(urls or {}) do
    selected[url] = maps_cache[url]
  end

  return urls ~= nil
end

local function check_specific_map(input, elt, results, report_misses)
  local value = elt.map:get_key(input)

  if value then
    local result = {
      map = elt.uri,
      alias = elt.alias,
      value = value,
      key = input,
      hit = true,
    }
    table.insert(results, result)
  elseif report_misses then
    local result = {
      map = elt.uri,
      alias = elt.alias,
      key = input,
      hit = false,
    }
    table.insert(results, result)
  end
end

local function query_maps(conn, keys_to_check, maps_to_check, report_misses)
  local results = {}
  -- With `report_misses` the number of results is known in advance
  local too_many = report_misses and #keys_to_check * lua_util.nkeys(maps_to_check) > MAX_RESULTS

  if not too_many then
    for _, key in ipairs(keys_to_check) do
      for _, elt in pairs(maps_to_check) do
        check_specific_map(key, elt, results, report_misses)
      end
      if #results > MAX_RESULTS then
        too_many = true
        break
      end
    end
  end

  if too_many then
    conn:send_error(413, string.format('more than %d results, query fewer values or maps', MAX_RESULTS))
    return
  end

  conn:send_ucl {
    success = (#results > 0),
    results = results
  }
end

local function handle_query_map(_, conn, req_params)
  maybe_fill_maps_cache()
  local keys_to_check = {}

  if req_params.value and req_params.value ~= '' then
    keys_to_check[1] = req_params.value
  elseif req_params.values then
    keys_to_check = lua_util.str_split(req_params.values, ',')
  end

  query_maps(conn, keys_to_check, maps_cache, req_params.report_misses)
end

local function handle_query_specific_map(_, conn, req_params)
  maybe_fill_maps_cache()
  -- Fill keys to check
  local keys_to_check = {}
  if req_params.value and req_params.value ~= '' then
    keys_to_check[1] = req_params.value
  elseif req_params.values then
    keys_to_check = lua_util.str_split(req_params.values, ',')
  end
  local maps_to_check = maps_cache
  -- Fill maps to check
  if req_params.maps then
    local map_names = lua_util.str_split(req_params.maps, ',')
    maps_to_check = {}
    for _, mn in ipairs(map_names) do
      if not select_maps(mn, maps_to_check) then
        conn:send_error(404, 'no such map: ' .. mn)
        return
      end
    end
  end

  query_maps(conn, keys_to_check, maps_to_check, req_params.report_misses)
end

local function handle_list_maps(_, conn, _)
  maybe_fill_maps_cache()
  local maps = {}
  for _, elt in pairs(maps_cache) do
    table.insert(maps, elt.uri)
  end
  local aliases = {}
  for alias, url in pairs(maps_aliases) do
    aliases[alias] = maps_cache[url].uri
  end
  conn:send_ucl {
    maps = maps,
    aliases = aliases
  }
end

local query_json_schema = T.table({
  maps = T.array(T.string()):optional():doc({ summary = "List of map names to query" }),
  report_misses = T.boolean():optional():doc({ summary = "Report keys that do not match" }),
  values = T.array(T.string()):doc({ summary = "Values to check against maps" }),
}):doc({ summary = "Query multiple maps with given values" })

local function handle_query_json(task, conn)
  maybe_fill_maps_cache()

  -- The body comes from a client: the parser applies limits to its depth and size
  local parser = ucl.untrusted_parser()
  local ok, err = parser:parse_text(task:get_rawbody())
  if not ok then
    conn:send_error(400, err)
    return
  end
  local obj = parser:get_object()

  ok, err = query_json_schema:transform(obj)
  if not ok then
    conn:send_error(400, T.format_error(err))
    return
  end

  local maps_to_check = {}

  if obj.maps then
    for _, mn in ipairs(obj.maps) do
      if not select_maps(mn, maps_to_check) then
        conn:send_error(400, 'no such map: ' .. mn)
        return
      end
    end
  else
    maps_to_check = maps_cache
  end

  query_maps(conn, obj.values, maps_to_check, obj.report_misses)
end

return {
  query = {
    handler = handle_query_map,
    enable = false,
  },
  query_json = {
    handler = handle_query_json,
    enable = false,
    need_task = true,
  },
  query_specific = {
    handler = handle_query_specific_map,
    enable = false,
  },
  list = {
    handler = handle_list_maps,
    enable = false,
  },
}
