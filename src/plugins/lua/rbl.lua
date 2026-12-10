--[[
Copyright (c) 2013-2026, Vsevolod Stakhov <vsevolod@rspamd.com>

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

-- Load RBL common module early to register schema for confighelp
local rbl_common = require "plugins/rbl"

if confighelp then
  return
end

local hash = require 'rspamd_cryptobox_hash'
local rspamd_logger = require 'rspamd_logger'
local rspamd_util = require 'rspamd_util'
local rspamd_ip = require "rspamd_ip"
local fun = require 'fun'
local lua_util = require 'lua_util'
local selectors = require "lua_selectors"
local bit = require 'bit'
local lua_maps = require "lua_maps"
local rspamd_url = require "rspamd_url"
local lua_multistage = require 'lua_multistage'

-- This plugin implements various types of RBL checks
-- Documentation can be found here:
-- https://rspamd.com/doc/modules/rbl.html

local E = {}
local N = 'rbl'

-- Checks that could be performed by rbl module
local local_exclusions
local disabled_rbl_suffixes -- Map of disabled rbl suffixes
local white_symbols = {}
local black_symbols = {}
local envelope_whites = {}
-- A whitelist rule with a selector is among them: RBL_ENVELOPE_WHITE then
-- waits for the message and is in no DATA record
local envelope_white_needs_message = false
local envelope_blacks = {}
local message_blacks = {}
local monitored_addresses = {}
local known_selectors = {} -- map from selector string to selector id
-- The whitelist for the envelope checks, defined with the whitelist callbacks
local collect_envelope_whitelist
local url_flag_bits = rspamd_url.flags

local function get_monitored(rbl)
  local function is_random_monitored()
    -- Explicit definition
    if type(rbl.random_monitored) == 'boolean' then
      return rbl.random_monitored
    end

    -- We check 127.0.0.1 for merely RBLs with `from` or `received` and only if
    -- they don't have `no_ip` attribute at the same time
    --
    -- Convert to a boolean variable using the common idiom
    return (not (rbl.from or rbl.received)
        or rbl.no_ip)
        and true or false
  end

  local default_monitored = '1.0.0.127'
  local ret = {
    rcode = 'nxdomain',
    prefix = default_monitored,
    random = is_random_monitored(),
  }

  if rbl.monitored_address then
    ret.prefix = rbl.monitored_address
  end

  lua_util.debugm(N, rspamd_config,
      'added monitored address: %s (%s random)',
      ret.prefix, ret.random)

  return ret
end

local function validate_dns(lstr)
  if lstr:match('%.%.') then
    -- two dots in a row
    return false, "two dots in a row"
  end
  if not rspamd_util.is_valid_utf8(lstr) then
    -- invalid utf8 detected
    return false, "invalid utf8"
  end
  for v in lstr:gmatch('[^%.]+') do
    if v:len() > 63 then
      -- too long label
      return false, "too long label"
    end
    if v:match('^-') or v:match('-$') then
      -- dash at the beginning or end of label
      return false, "dash at the beginning or end of label"
    end
  end
  return true
end

local function maybe_make_hash(data, rule)
  if rule.hash then
    local h = hash.create_specific(rule.hash, data)
    local s
    if rule.hash_format then
      if rule.hash_format == 'base32' then
        s = h:base32()
      elseif rule.hash_format == 'rbase32' then
        -- RFC 4648 alphabet, no '=' padding (the encoder never emits it);
        -- the name is lowercased like any other DNS name, see fold_case
        s = h:base32('rfc')
      elseif rule.hash_format == 'base64' then
        s = h:base64()
      else
        s = h:hex()
      end
    else
      s = h:hex()
    end

    if rule.hash_len then
      s = s:sub(1, rule.hash_len)
    end

    return s
  else
    return data
  end
end

-- Ordering of requests when `max_dns_requests` truncates the work: lower rank
-- is submitted first. Keys are the check labels used by add_dns_request;
-- every named selector shares one class and is ordered by its name inside it
local check_ranks = {
  from = 1,
  received = 2,
  rdns = 3,
  helo = 4,
  dkim = 5,
  replyto = 6,
  email = 7,
  url = 8, -- urls, content_urls, numeric_urls and images all use this label
}
local SELECTOR_RANK = 100
local UNKNOWN_RANK = 99

-- Keep the best (lowest, then lexicographically smallest selector name) rank
local function merge_rank(dst, rank, sel_name)
  if not rank then
    return
  end
  if not dst.rank or rank < dst.rank or
      (rank == dst.rank and sel_name and (not dst.sel_name or sel_name < dst.sel_name)) then
    dst.rank = rank
    dst.sel_name = sel_name
  end
end

-- Merge the labels, origins, forced flag and rank of `req` into `dst`.
-- With `want_delta` returns what was new to `dst` (and whether any origin
-- was), in the shape of a request
local function merge_request(dst, req, want_delta)
  local delta, has_delta
  if want_delta then
    delta = { what = {}, origins = {} }
    has_delta = false
  end
  for label in pairs(req.what) do
    if not dst.what[label] then
      dst.what[label] = true
      if delta then
        delta.what[label] = true
      end
    end
  end
  for origin, labels in pairs(req.origins) do
    local dst_labels = dst.origins[origin]
    if not dst_labels then
      dst_labels = {}
      dst.origins[origin] = dst_labels
    end
    for label in pairs(labels) do
      if not dst_labels[label] then
        dst_labels[label] = true
        if delta then
          delta.origins[origin] = delta.origins[origin] or {}
          delta.origins[origin][label] = true
          has_delta = true
        end
      end
    end
  end
  if req.forced and not dst.forced then
    dst.forced = true
  end
  merge_rank(dst, req.rank, req.sel_name)
  return delta, has_delta
end

-- Total order independent of table iteration order
local function request_less(a, b)
  if a.rank ~= b.rank then
    return a.rank < b.rank
  end
  local sa, sb = a.sel_name or '', b.sel_name or ''
  if sa ~= sb then
    return sa < sb
  end
  if a.n ~= b.n then
    return a.n < b.n
  end
  return (a.resolve_ip and 1 or 0) < (b.resolve_ip and 1 or 0)
end

-- Only the one legal root dot goes, so a malformed "name.." stays invalid
local function strip_root_dot(s)
  if s:sub(-1) == '.' and s:sub(-2) ~= '..' then
    return s:sub(1, -2)
  end

  return s
end

-- DNS names are case-insensitive, but a base64 hash carries data in its case
local function fold_case(rule, name)
  if rule.hash and rule.hash_format == 'base64' then
    return name
  end

  return name:lower()
end

local function is_excluded_ip(rip)
  if local_exclusions and local_exclusions:get_key(rip) then
    return true
  end
  return false
end

local function ip_to_rbl(ip)
  return table.concat(ip:inversed_str_octets(), '.')
end

local function gen_check_rcvd_conditions(rbl, received_total)
  local min_pos = tonumber(rbl.received_min_pos)
  local max_pos = tonumber(rbl.received_max_pos)
  local match_flags = rbl.received_flags
  local nmatch_flags = rbl.received_nflags

  local function basic_received_check(rh)
    if not (rh.real_ip and rh.real_ip:is_valid()) then
      return false
    end
    if ((rh.real_ip:get_version() == 6 and rbl.ipv6) or
        (rh.real_ip:get_version() == 4 and rbl.ipv4)) and
        ((rbl.exclude_local and not rh.real_ip:is_local() or is_excluded_ip(rh.real_ip)) or not rbl.exclude_local) then
      return true
    else
      return false
    end
  end

  local function positioned_received_check(rh, pos)
    if not rh or not basic_received_check(rh) then
      return false
    end
    local got_flags = rh.flags or E
    if min_pos then
      if min_pos < 0 then
        if min_pos == -1 then
          if (pos ~= received_total) then
            return false
          end
        else
          if pos <= (received_total - math.abs(min_pos)) then
            return false
          end
        end
      elseif pos < min_pos then
        return false
      end
    end
    if max_pos then
      if max_pos < -1 then
        if (received_total - math.abs(max_pos)) >= pos then
          return false
        end
      elseif max_pos > 0 then
        if pos > max_pos then
          return false
        end
      end
    end
    if match_flags then
      for _, flag in ipairs(match_flags) do
        if not got_flags[flag] then
          return false
        end
      end
    end
    if nmatch_flags then
      for _, flag in ipairs(nmatch_flags) do
        if got_flags[flag] then
          return false
        end
      end
    end
    return true
  end

  if not (max_pos or min_pos or match_flags or nmatch_flags) then
    return basic_received_check
  else
    return positioned_received_check
  end
end

local matchers = {}

matchers.radix = function(_, _, real_ip, map)
  return map and map:get_key(real_ip) or false
end

matchers.equality = function(codes, to_match)
  if type(codes) ~= 'table' then
    return codes == to_match
  end
  for _, ip in ipairs(codes) do
    if to_match == ip then
      return true
    end
  end
  return false
end

matchers.luapattern = function(codes, to_match)
  if type(codes) ~= 'table' then
    return string.find(to_match, '^' .. codes .. '$') and true or false
  end
  for _, pattern in ipairs(codes) do
    if string.find(to_match, '^' .. pattern .. '$') then
      return true
    end
  end
  return false
end

matchers.regexp = function(_, to_match, _, map)
  return map and map:get_key(to_match) or false
end

matchers.glob = function(_, to_match, _, map)
  return map and map:get_key(to_match) or false
end

-- `late_req` (optional): the already submitted request this call merges into,
-- after its answer was processed; `resolve_table_elt` then only carries the
-- part that is new
local function rbl_dns_process(task, rbl, to_resolve, results, err, resolve_table_elt, match, late_req)
  local function make_option(origin, ip, label)
    if ip then
      return string.format('%s:%s:%s',
          origin,
          label,
          ip)
    else
      return string.format('%s:%s',
          origin,
          label)
    end
  end

  -- merge_checks false restores the pre-4.2.3 one-insertion-per-check behavior
  local merge_checks = rbl.merge_checks ~= false

  -- Symbols that were inserted when the answer was processed first: a late
  -- merge must not score them again, so the outcome does not depend on
  -- whether the answer or the merge came first. Only requests with a budget,
  -- or of a rule split in two parts, keep the record (they are the only ones
  -- merged into later)
  local record = late_req or (resolve_table_elt.answer and resolve_table_elt)
  local prior
  if late_req and late_req.inserted then
    prior = {}
    for k in pairs(late_req.inserted) do
      prior[k] = true
    end
  end

  -- One merged insertion with all the options of a symbol
  local function insert_merged(sym_name, options)
    if prior and prior[sym_name] then
      -- Options only: NaN keeps the score and the shot count. The symbol
      -- might be gone (e.g. dropped by a group limit)
      if task:has_symbol(sym_name) then
        task:adjust_result(sym_name, 0 / 0, options)
      end
      return
    end
    task:insert_result(sym_name, 1.0, options)
    if record then
      record.inserted = record.inserted or {}
      record.inserted[sym_name] = true
    end
  end

  local function insert_results(s, ip)
    -- Symbol name -> origin -> labels; symbols_prefixes may split one origin
    local by_symbol = {}

    for origin, origin_labels in pairs(resolve_table_elt.origins) do
      for label in pairs(origin_labels) do
        local sym_name = s
        if rbl.symbols_prefixes then
          local prefix = rbl.symbols_prefixes[label]
          if not prefix then
            rspamd_logger.warnx(task, 'unlisted symbol prefix for %s', label)
          else
            sym_name = prefix .. '_' .. s
          end
        end
        local sym_origins = by_symbol[sym_name]
        if not sym_origins then
          sym_origins = {}
          by_symbol[sym_name] = sym_origins
        end
        if not sym_origins[origin] then
          sym_origins[origin] = {}
        end
        table.insert(sym_origins[origin], tostring(label))
      end
    end

    for sym_name, sym_origins in pairs(by_symbol) do
      local options = {}
      for origin, labels in pairs(sym_origins) do
        table.sort(labels)
        if merge_checks then
          for _, label in ipairs(labels) do
            options[#options + 1] = make_option(origin, ip, label)
          end
        else
          for _, label in ipairs(labels) do
            task:insert_result(sym_name, 1.0, make_option(origin, ip, label))
          end
        end
      end

      if merge_checks then
        -- A single insertion with one option per check, so the weight is
        -- counted (and a shot spent) once
        table.sort(options)
        insert_merged(sym_name, options)
      end
    end
  end

  if err and (err ~= 'requested record is not found' and
      err ~= 'no records with this name') then
    rspamd_logger.infox(task, 'error looking up %s: %s', to_resolve, err)
    -- Report every merged origin
    local failed_origins = lua_util.keys(resolve_table_elt.origins)
    table.sort(failed_origins)
    local options = {}
    for i, origin in ipairs(failed_origins) do
      options[i] = string.format('%s:%s', origin, err)
    end
    if merge_checks then
      insert_merged(rbl.symbol .. '_FAIL', options)
    else
      for _, opt in ipairs(options) do
        task:insert_result(rbl.symbol .. '_FAIL', 1.0, opt)
      end
    end
    return
  end

  if not results or #results == 0 then
    lua_util.debugm(N, task,
        'DNS RESPONSE: label=%1 results=%2 error=%3 rbl=%4',
        to_resolve, false, err, rbl.symbol)
    return
  else
    lua_util.debugm(N, task,
        'DNS RESPONSE: label=%1 results=%2 error=%3 rbl=%4',
        to_resolve, true, err, rbl.symbol)
  end

  if rbl.returncodes == nil and rbl.returnbits == nil and rbl.symbol ~= nil then
    insert_results(rbl.symbol)
    return
  end

  local returncodes_maps = rbl.returncodes_maps or {}

  for _, result in ipairs(results) do
    local ipstr = result:to_string()
    lua_util.debugm(N, task, '%s DNS result %s', to_resolve, ipstr)
    local foundrc = false
    -- Check return codes
    if rbl.returnbits then
      local ipnum = result:to_number()
      for s, bits in pairs(rbl.returnbits) do
        for _, check_bit in ipairs(bits) do
          if bit.band(ipnum, check_bit) == check_bit then
            foundrc = true
            insert_results(s)
            -- Here, we continue with other bits
          end
        end
      end
    elseif rbl.returncodes then
      for s, codes in pairs(rbl.returncodes) do
        local res = match(codes, ipstr, result, returncodes_maps[s])
        if res then
          foundrc = true
          insert_results(s)
        end
      end
    end

    if not foundrc then
      if rbl.unknown and rbl.symbol then
        insert_results(rbl.symbol, ipstr)
      else
        lua_util.debugm(N, task, '%1 returned unknown result: %2',
            to_resolve, ipstr)
      end
    end
  end

end

-- `split`: the rule has both an envelope and a message part. They are two
-- callbacks for one rule, so they share its DNS answers and its DNS budget
local function gen_rbl_callback(rule, phase, replayable, split)
  local envelope = phase == 'envelope'
  -- The message part is the last one to submit its requests: it is called
  -- after the envelope part and, with a DNS budget, after its answers
  local last = not (envelope and split)
  local cache_key = 'rbl_answers:' .. rule.symbol
  local budget_key = 'rbl_budget:' .. rule.symbol
  local whitelist_key = envelope and 'rbl_envelope_whitelisted' or 'rbl_whitelisted'
  -- An envelope part that waits for RBL_ENVELOPE_WHITE
  local whitelisted_envelope = envelope and not (rule.is_whitelist or rule.ignore_whitelist)

  local function is_whitelisted(task, req, req_str, whitelist, what)
    if rule.ignore_whitelist then
      lua_util.debugm(N, task,
          'ignore whitelisting checks to %s by %s: ignore whitelist is being set',
          req_str, rule.symbol)
      return false
    end

    if rule.whitelist then
      if rule.whitelist:get_key(req) then
        lua_util.debugm(N, task,
            'whitelisted %s on %s',
            req_str, rule.symbol)

        return true
      end
    end

    -- Maybe whitelisted by some other rbl rule
    if whitelist then
      local wl = whitelist[req_str]
      -- Element -> check label -> whitelisting symbol (see collect_whitelist):
      -- one element can be whitelisted for several checks, by several rules
      if wl and wl[what] then
        lua_util.debugm(N, task,
            'whitelisted request to %s by %s (%s)', req_str, wl[what], what)
        -- Adjusting the whitelist symbol here was decided to be a bad idea
        -- as in case of whitelisting a request to blacklist is not even sent

        return true
      end
    end

    return false
  end

  -- Only with `max_dns_requests`: requests are ordered and charged
  local budgeted = rule.max_dns_requests ~= nil
  -- Selector values are already encoded hashes: do not hash them again
  local selector_raw = rule.hash and rule.selector_hash == false

  -- `opts` (optional): selector = true for named selector results,
  -- rank/sel_name to inherit the order of the request this one derives from
  local function add_dns_request(task, req, forced, is_ip, requests_table, label, whitelist, opts)
    local do_hash = rule.hash
    local rank, sel_name

    if opts and opts.selector and selector_raw then
      do_hash = nil
    end

    if budgeted then
      if opts and opts.rank then
        rank, sel_name = opts.rank, opts.sel_name
      elseif opts and opts.selector then
        rank, sel_name = SELECTOR_RANK, label
      else
        rank = check_ranks[label] or UNKNOWN_RANK
      end
    end

    -- Discard empty queries to avoid querying the RBL suffix itself
    if not is_ip and (not req or req == '') then
      lua_util.debugm(N, task, 'skip empty RBL request for %s (%s)',
          rule.symbol, label)
      return
    end

    local req_str = tostring(req)

    if whitelist then
      if is_whitelisted(task, req, req_str, whitelist, label) then
        return
      end

      -- The query below drops a root dot, so the whitelist must see that name too
      if not is_ip and not rule.process_script and (rule.resolve_ip or not do_hash) then
        local stripped = strip_root_dot(req_str)
        if stripped ~= req_str and is_whitelisted(task, stripped, stripped, whitelist, label) then
          return
        end
      end
    end

    if is_ip then
      req = ip_to_rbl(req)
    end

    local resolve_ip = rule.resolve_ip and not is_ip
    -- A name that is resolved first must not share a slot with an address
    -- whose reversed octets are spelled the same
    local req_key = resolve_ip and ('resolve:' .. req_str) or req
    if selector_raw and not do_hash and not is_ip then
      -- The same value must not share a slot with its hashed twin
      req_key = 'raw:' .. req_key
    end

    if requests_table[req_key] then
      -- Duplicate request
      local nreq = requests_table[req_key]
      if forced and not nreq.forced then
        nreq.forced = true
      end
      if budgeted then
        merge_rank(nreq, rank, sel_name)
      end
      if not nreq.what[label] then
        nreq.what[label] = true
        lua_util.debugm(N, task, 'merging duplicate RBL request for %s: %s (%s)',
            rule.symbol, req_str, label)
      end
      if not nreq.origins[req_str] then
        nreq.origins[req_str] = {}
      end
      nreq.origins[req_str][label] = true

      return true, nreq -- Duplicate
    else
      local nreq

      if rule.process_script then
        local processed = rule.process_script(req, rule.rbl, task, resolve_ip)
        local n = processed and strip_root_dot(tostring(processed))

        if n and n ~= '' then
          nreq = {
            forced = forced,
            -- The script owns the name and its case may carry data
            n = n,
            orig = req_str,
            resolve_ip = resolve_ip,
            what = { [label] = true },
            origins = { [req_str] = { [label] = true } },
            rank = rank,
            sel_name = sel_name,
          }
          requests_table[req_key] = nreq
        end
      else
        local to_resolve
        local origin = tostring(req)

        -- A hash covers the value as data, a trailing dot included
        if resolve_ip or not do_hash then
          origin = strip_root_dot(origin)
        end

        if origin == '' then
          lua_util.debugm(N, task, 'skip empty RBL request for %s (%s)',
              rule.symbol, label)
          return
        end

        if not resolve_ip then
          if do_hash then
            origin = maybe_make_hash(origin, rule)
          end
          to_resolve = fold_case(rule, string.format('%s.%s',
              origin,
              rule.rbl))
        else
          -- First, resolve origin stuff without hashing or anything
          to_resolve = origin:lower()
        end

        nreq = {
          forced = forced,
          n = to_resolve,
          orig = req_str,
          resolve_ip = resolve_ip,
          what = { [label] = true },
          origins = { [req_str] = { [label] = true } },
          rank = rank,
          sel_name = sel_name,
        }
        requests_table[req_key] = nreq
      end
      return false, nreq
    end
  end

  -- Here, we have functional approach: we form a pipeline of functions
  -- f1, f2, ... fn. Each function accepts task and return boolean value
  -- that allows to process pipeline further
  -- Each function in the pipeline can add something to `dns_req` vector as a side effect
  local function is_alive(_, _)
    if rule.monitored then
      if not rule.monitored:alive() then
        return false
      end
    end

    return true
  end

  local function is_allowed(task, _)
    if disabled_rbl_suffixes then
      if disabled_rbl_suffixes:get_key(rule.rbl) then
        lua_util.debugm(N, task, 'skip rbl check: %s; disabled by suffix', rule.rbl)
        return false
      end
    end

    return true
  end

  local function check_required_symbols(task, _)
    if rule.require_symbols then
      return fun.all(function(sym)
        return task:has_symbol(sym)
      end, rule.require_symbols)
    end

    return true
  end

  local function check_user(task, _)
    if task:get_user() then
      return false
    end

    return true
  end

  local function check_local(task, _)
    local ip = task:get_from_ip()

    if ip and not ip:is_valid() then
      ip = nil
    end

    if ip and ip:is_local() or is_excluded_ip(ip) then
      return false
    end

    return true
  end

  local function check_helo(task, requests_table, whitelist)
    local helo = task:get_helo()

    if not helo then
      -- Avoid pipeline breaking
      return true
    end

    add_dns_request(task, helo, true, false, requests_table,
        'helo', whitelist)

    return true
  end

  local function check_dkim(task, requests_table, whitelist)
    local das = task:get_symbol('DKIM_TRACE')
    local mime_from_domain

    if das and das[1] and das[1].options then

      if rule.dkim_match_from then
        -- We check merely mime from
        mime_from_domain = ((task:get_from('mime') or E)[1] or E).domain
        if mime_from_domain and rule.dkim_domainonly then
          local mime_from_domain_tld = rspamd_util.get_tld(mime_from_domain)

          if rule.url_compose_map then
            mime_from_domain = rule.url_compose_map:process_url(task, mime_from_domain_tld, mime_from_domain)
          elseif not rule.url_full_hostname then
            mime_from_domain = mime_from_domain_tld
          end
        end
      end

      for _, d in ipairs(das[1].options) do

        local domain, result = d:match('^([^%:]*):([%+%-%~])$')

        -- We must ignore bad signatures, omg
        if domain and result and result == '+' then
          if rule.dkim_match_from then
            -- We check merely mime from
            local domain_tld = domain
            if rule.dkim_domainonly then
              -- Adjust
              domain_tld = rspamd_util.get_tld(domain)

              if rule.url_compose_map then
                domain_tld = rule.url_compose_map:process_url(task, domain_tld, domain)
              elseif rule.url_full_hostname then
                domain_tld = domain
              end
            end

            if mime_from_domain and mime_from_domain == domain_tld then
              add_dns_request(task, domain_tld, true, false, requests_table,
                  'dkim', whitelist)
            end
          else
            if rule.dkim_domainonly then
              local domain_tld = rspamd_util.get_tld(domain)
              if rule.url_compose_map then
                domain_tld = rule.url_compose_map:process_url(task, domain_tld, domain)
              elseif rule.url_full_hostname then
                domain_tld = domain
              end
              add_dns_request(task, domain_tld,
                  false, false, requests_table, 'dkim', whitelist)
            else
              add_dns_request(task, domain, false, false, requests_table,
                  'dkim', whitelist)
            end
          end
        end
      end
    end

    return true
  end

  local function check_urls(task, requests_table, whitelist)
    local esld_lim = 1

    if rule.url_compose_map then
      esld_lim = nil -- Avoid esld limit as we use custom composition rules
    end
    local ex_params = {
      task = task,
      limit = rule.requests_limit,
      ignore_redirected = true,
      ignore_ip = rule.no_ip,
      need_images = rule.images,
      need_emails = false,
      need_content = rule.content_urls,
      esld_limit = esld_lim,
      no_cache = true,
    }

    if rule.numeric_urls then
      if rule.content_urls then
        if not rule.images then
          ex_params.flags_mode = 'explicit'
          ex_params.flags = { 'numeric' }
          ex_params.filter = function(url)
            return (bit.band(url:get_flags_num(), url_flag_bits.image) == 0)
          end
        else
          ex_params.filter = function(url)
            return (bit.band(url:get_flags_num(), url_flag_bits.numeric) ~= 0)
          end
        end
      elseif rule.images then
        ex_params.filter = function(url)
          return (bit.band(url:get_flags_num(), url_flag_bits.numeric) ~= 0)
        end
      else
        ex_params.flags_mode = 'explicit'
        ex_params.flags = { 'numeric' }
        ex_params.filter = function(url)
          return (bit.band(url:get_flags_num(), url_flag_bits.content) == 0)
        end
      end
    elseif not rule.urls and (rule.content_urls or rule.images) then
      ex_params.flags_mode = 'explicit'
      ex_params.flags = {}
      if rule.content_urls then
        table.insert(ex_params.flags, 'content')
      end
      if rule.images then
        table.insert(ex_params.flags, 'image')
      end
    end

    local urls = lua_util.extract_specific_urls(ex_params)

    for _, u in ipairs(urls) do
      local flags = u:get_flags_num()

      if bit.band(flags, url_flag_bits.numeric) ~= 0 then
        -- For numeric urls we convert data to the ip address and
        -- reverse octets. See #3948 for details
        local to_resolve = u:get_host()
        local addr = rspamd_ip.from_string(to_resolve)

        if addr then
          to_resolve = table.concat(addr:inversed_str_octets(), ".")
        end
        add_dns_request(task, to_resolve, false,
            false, requests_table, 'url', whitelist)
      else
        local url_hostname = u:get_host()
        local url_tld = rule.url_full_hostname and url_hostname or u:get_tld()
        if rule.url_compose_map then
          url_tld = rule.url_compose_map:process_url(task, url_tld, url_hostname)
        end
        add_dns_request(task, url_tld, false,
            false, requests_table, 'url', whitelist)
      end
    end

    return true
  end

  local function check_from(task, requests_table, whitelist)
    local ip = task:get_from_ip()

    if not ip or not ip:is_valid() then
      return true
    end
    if (ip:get_version() == 6 and rule.ipv6) or
        (ip:get_version() == 4 and rule.ipv4) then
      add_dns_request(task, ip, true, true,
          requests_table, 'from',
          whitelist)
    end

    return true
  end

  local function check_received(task, requests_table, whitelist)
    local received = fun             .filter(function(h)
      return not h['flags']['artificial']
    end, task:get_received_headers()):totable()

    local received_total = #received
    local check_conditions = gen_check_rcvd_conditions(rule, received_total)
    local from_ip = task:get_from_ip()

    for pos, rh in ipairs(received) do
      if check_conditions(rh, pos) then
        if rh.real_ip ~= from_ip or (rh.real_ip == from_ip and not rule.from) then
          add_dns_request(task, rh.real_ip, false, true,
              requests_table, 'received',
              whitelist)
        else
          lua_util.debugm(N, task, 'rbl %s; skip check_received for %s:' ..
              'Received IP same as From IP and will be checked only in check_from function',
              rule.symbol, rh.real_ip)
        end
      end
    end

    return true
  end

  local function check_rdns(task, requests_table, whitelist)
    local hostname = task:get_hostname()
    if hostname == nil or hostname == 'unknown' then
      return true
    end

    add_dns_request(task, hostname, true, false,
        requests_table, 'rdns', whitelist)

    return true
  end

  local selector_opts = { selector = true }

  local function check_selector(task, requests_table, whitelist)
    for selector_label, selector in pairs(rule.selectors) do
      local res = selector(task)

      if res and type(res) == 'table' then
        for _, r in ipairs(res) do
          add_dns_request(task, r, false, false, requests_table,
              selector_label, whitelist, selector_opts)
        end
      elseif res then
        add_dns_request(task, res, false, false,
            requests_table, selector_label, whitelist, selector_opts)
      end
    end

    return true
  end

  local function check_email_table(task, email_tbl, requests_table, whitelist, what)
    lua_util.remove_email_aliases(email_tbl)
    email_tbl.domain = email_tbl.domain:lower()
    email_tbl.user = email_tbl.user:lower()

    if email_tbl.domain == '' or email_tbl.user == '' then
      rspamd_logger.infox(task, "got an email with some empty parts: '%s@%s'; skip it in the checks",
          email_tbl.user, email_tbl.domain)
      return
    end

    if rule.emails_domainonly then
      add_dns_request(task, email_tbl.domain, false, false, requests_table,
          what, whitelist)
    else
      -- Also check WL for domain only
      if is_whitelisted(task,
          email_tbl.domain,
          email_tbl.domain,
          whitelist,
          what) then
        return
      end
      local delimiter = '.'
      if rule.emails_delimiter then
        delimiter = rule.emails_delimiter
      else
        if rule.hash then
          delimiter = '@'
        end
      end
      add_dns_request(task, string.format('%s%s%s',
          email_tbl.user, delimiter, email_tbl.domain), false, false,
          requests_table, what, whitelist)
    end
  end

  local function check_emails(task, requests_table, whitelist)
    local ex_params = {
      task = task,
      limit = rule.requests_limit,
      filter = function(u)
        return u:get_protocol() == 'mailto'
      end,
      need_emails = true,
      prefix = 'rbl_email'
    }

    if rule.emails_domainonly then
      if not rule.url_compose_map then
        ex_params.esld_limit = 1
      end
      ex_params.prefix = 'rbl_email_domainonly'
    end

    local emails = lua_util.extract_specific_urls(ex_params)

    for _, email in ipairs(emails) do
      local domain
      if rule.emails_domainonly and not rule.url_full_hostname then
        if rule.url_compose_map then
          domain = rule.url_compose_map:process_url(task, email:get_tld(), email:get_host())
        else
          domain = email:get_tld()
        end
      else
        domain = email:get_host()
      end

      local email_tbl = {
        domain = domain or '',
        user = email:get_user() or '',
        addr = tostring(email),
      }
      check_email_table(task, email_tbl, requests_table, whitelist, 'email')
    end

    return true
  end

  local function check_replyto(task, requests_table, whitelist)
    local function get_raw_header(name)
      return ((task:get_header_full(name) or {})[1] or {})['value']
    end

    local replyto = get_raw_header('Reply-To')
    if replyto then
      local rt = rspamd_util.parse_mail_address(replyto, task:get_mempool())
      lua_util.debugm(N, task, 'check replyto %s', rt[1])

      if rt and rt[1] and (rt[1].addr and #rt[1].addr > 0) then
        check_email_table(task, rt[1], requests_table, whitelist, 'replyto')
      end
    end

    return true
  end

  -- Create function pipeline depending on rbl settings
  local pipeline = {
    is_allowed, -- check if rbl is allowed
    is_alive, -- check monitored status
    check_required_symbols -- if we have require_symbols then check those symbols
  }
  local description = {
    'allowed',
    'alive',
    'required_symbols',
  }

  if rule.exclude_users then
    pipeline[#pipeline + 1] = check_user
    description[#description + 1] = 'user'
  end

  if rule.exclude_local then
    pipeline[#pipeline + 1] = check_local
    description[#description + 1] = 'local'
  end

  if envelope and rule.helo then
    pipeline[#pipeline + 1] = check_helo
    description[#description + 1] = 'helo'
  end

  if not envelope and rule.dkim then
    pipeline[#pipeline + 1] = check_dkim
    description[#description + 1] = 'dkim'
  end

  if not envelope and rule.emails then
    pipeline[#pipeline + 1] = check_emails
    description[#description + 1] = 'emails'
  end

  if not envelope and rule.replyto then
    pipeline[#pipeline + 1] = check_replyto
    description[#description + 1] = 'replyto'
  end

  if not envelope and (rule.urls or rule.content_urls or rule.images or rule.numeric_urls) then
    pipeline[#pipeline + 1] = check_urls
    description[#description + 1] = 'urls'
  end

  if envelope and rule.from then
    pipeline[#pipeline + 1] = check_from
    description[#description + 1] = 'ip'
  end

  if not envelope and rule.received then
    pipeline[#pipeline + 1] = check_received
    description[#description + 1] = 'received'
  end

  if envelope and rule.rdns then
    pipeline[#pipeline + 1] = check_rdns
    description[#description + 1] = 'rdns'
  end

  if not envelope and rule.selector then
    pipeline[#pipeline + 1] = check_selector
    description[#description + 1] = 'selector'
  end

  if not rule.returncodes_matcher then
    rule.returncodes_matcher = 'equality'
  end
  local match = matchers[rule.returncodes_matcher]

  -- The budget is per task and per rule, so the two parts of a split rule
  -- share one: the envelope part runs first, the message part goes on with
  -- what is left. `used` counts resolver requests that were really submitted.
  -- With resolve_ip, origin (A/AAAA) lookups may take at most half of the cap
  -- (rounded down), the rest is shared by the direct and the final queries
  local function new_budget(used, origin_used)
    return {
      limit = rule.max_dns_requests,
      origin_limit = math.floor(rule.max_dns_requests / 2),
      used = used,
      origin_used = origin_used,
      dropped = 0,
      -- Requests already counted in `dropped`, see submit
      dropped_keys = {},
      reported = false,
    }
  end

  -- The counters of a replayed envelope part; nil unless they are sane
  local function restore_budget(saved)
    if type(saved) ~= 'table' then
      return nil
    end

    local budget = new_budget(saved.used, saved.origin_used)
    local used, origin_used = budget.used, budget.origin_used

    if type(used) ~= 'number' or type(origin_used) ~= 'number' or
        used % 1 ~= 0 or origin_used % 1 ~= 0 or
        origin_used < 0 or origin_used > used or
        used > budget.limit or origin_used > budget.origin_limit then
      return nil
    end

    return budget
  end

  -- Dropped requests are reported once, when the last phase of the last part
  -- of the rule has been submitted: the envelope part of a split rule leaves
  -- its count to the message part
  local function report_limit(task, budget)
    if last and budget and budget.dropped > 0 and not budget.reported then
      budget.reported = true
      task:insert_result(rule.symbol .. '_LIMIT', 1.0,
          string.format('dropped:%d', budget.dropped))
    end
  end

  -- Iterate requests; with a budget in a fixed priority order, otherwise as before
  local function iter_requests(tbl)
    if not budgeted then
      return pairs(tbl)
    end

    local list = {}
    for k, req in pairs(tbl) do
      list[#list + 1] = { k, req }
    end
    table.sort(list, function(a, b)
      return request_less(a[2], b[2])
    end)

    local i = 0
    return function()
      i = i + 1
      local e = list[i]
      if e then
        return e[1], e[2]
      end
    end
  end

  -- What this part is going to ask, as plain data: the pipeline verdict and
  -- the requests that are left after whitelisting and deduplication. An
  -- envelope part exports it, and is replayed only if the plan is still the same.
  -- `portable`: the plan is exported, or compared with an exported one, so it
  -- also tells what data the answers are matched with
  local function make_plan(task, portable)
    -- DNS requests to issue (might be hashed afterwards)
    local dns_req = {}
    local whitelist = task:cache_get(whitelist_key)

    if not whitelist then
      -- RBL_ENVELOPE_WHITE has not run. It is switched off together with
      -- RBL_CALLBACK_WHITE, and the whitelist is empty then. A settings id
      -- can also deny it by its own name: this part has still waited for
      -- the whitelist rules, so it collects what the callback would have
      whitelist = whitelisted_envelope and collect_envelope_whitelist(task) or {}
    end

    local plan = { stopped = false, requests = {},
                   matchers = portable and rbl_common.matcher_digests(rule) or nil }

    -- Execute functions pipeline
    for i, f in ipairs(pipeline) do
      if not f(task, dns_req, whitelist) then
        lua_util.debugm(N, task,
            "skip rbl check: %s; pipeline condition %s (%s) returned false",
            rule.symbol, i, description[i])
        plan.stopped = description[i]

        return plan
      end
    end

    -- Deduplicate by DNS query name and resolution phase
    local deduped_req = plan.requests
    for _, req in pairs(dns_req) do
      local dedupe_key = (req.resolve_ip and 'resolve:' or 'rbl:') .. req.n
      local existing = deduped_req[dedupe_key]
      if existing then
        merge_request(existing, req)
        -- The value that stays (it is only logged) must not depend on the
        -- iteration order: plans are compared on replay
        local merged_orig = req.orig
        if merged_orig < existing.orig then
          merged_orig, existing.orig = existing.orig, merged_orig
        end
        lua_util.debugm(N, task, 'merging DNS request for %s: %s (same query %s)',
            rule.symbol, merged_orig, req.n)
      else
        deduped_req[dedupe_key] = req
      end
    end

    return plan
  end

  local function replay_callback(task, facts)
    if facts.complete ~= true or not lua_util.table_cmp(facts.plan, make_plan(task, true)) then
      return false
    end

    local answers = rbl_common.decode_answers(facts.answers)

    if not answers then
      return false
    end

    for _, req in pairs(facts.plan.requests) do
      if not req.resolve_ip and validate_dns(req.n) and not answers[req.n] then
        return false
      end
    end

    local budget

    if budgeted then
      -- The message part goes on with what the envelope part has spent
      budget = restore_budget(facts.budget)

      if not budget then
        return false
      end
    end

    task:cache_set(cache_key, answers)

    if budget then
      task:cache_set(budget_key, budget)
    end

    return true
  end

  local function callback_f(task)
    -- The plan, the answers and the budget are stored as facts for a replay
    -- of this part and for nothing else: replay_callback gets them from the
    -- record. Only a DATA checkpoint exports a record, so any other scan
    -- skips the facts and what is kept just to fill them
    local export = replayable and task:is_checkpoint()
    local plan = make_plan(task, export)
    local dns = rbl_common.dns_session(task, cache_key, export)

    -- `sent` holds the requests this callback has submitted, by query name
    local budget, sent
    if budgeted then
      budget = task:cache_get(budget_key)

      if not budget then
        budget = new_budget(0, 0)
        task:cache_set(budget_key, budget)
      end

      sent = {}
    end

    if export and not rbl_common.set_fact(task, 'plan', plan) then
      -- A plan that is not portable (e.g. an oversized HELO) is not a
      -- reason to skip the checks: they run now and again at EOM
      dns.invalidate()
    end

    -- `kind` is 'direct' or 'final' (a query for an address of resolve_ip).
    -- The session calls back with the shared record of the answer and tells
    -- whether the other part of the rule has asked this name before
    local function gen_rbl_dns_callback(resolve_table_elt, kind)
      return function(results, err, answer, foreign)
        local to_resolve = resolve_table_elt.n
        local late_req

        if export and rule.returncodes_maps and
            not lua_util.table_cmp(plan.matchers, rbl_common.matcher_digests(rule)) then
          dns.invalidate()
        end

        if budgeted or split then
          -- Kept for a request that merges in after the answer arrived: a
          -- phase-2 one of this callback, or one of the other part of the rule
          resolve_table_elt.answer = { to_resolve = to_resolve, results = results, err = err }
          -- With a budget, one name is one request for the whole rule. Without
          -- it, only the requests an unsplit rule merges share the record:
          -- the direct ones, and the final ones of resolve_ip
          resolve_table_elt.inserted = rbl_common.answer_marks(answer, budgeted and 'all' or kind)

          if foreign then
            -- The other part has scored this answer: a late merge into it
            late_req = resolve_table_elt
          end
        end

        rbl_dns_process(task, rule, to_resolve, results, err, resolve_table_elt, match, late_req)
      end
    end

    -- A phase-2 request with the name of one already submitted in phase 1:
    -- its labels and origins go to the submitted request, no extra query.
    -- If the answer has already been processed, the new part is reported
    -- from the stored answer (it never adds anything to the budget)
    local function merge_into_sent(sent_req, req)
      local delta, has_delta = merge_request(sent_req, req, true)

      local ans = sent_req.answer
      if ans and has_delta then
        lua_util.debugm(N, task, 'rbl %s; late merge into answered %s',
            rule.symbol, req.n)
        rbl_dns_process(task, rule, ans.to_resolve, ans.results, ans.err, delta, match, sent_req)
      end
    end

    -- Now check all DNS requests pending and emit them
    -- Used for 2 passes ip resolution
    local resolved_req = {}
    local nresolved = 0

    -- Submit one resolver request; without a budget this is a plain call.
    -- A refused request (budget or resolver) is not charged, and neither is
    -- an RBL query that needs no resolver request: the answer is known (the
    -- other part of the rule has asked) or the same query is in flight.
    -- `kind` is 'origin' (the A/AAAA lookups of resolve_ip), 'direct' or
    -- 'final'
    local function submit(rtype, params, kind)
      local is_origin = kind == 'origin'
      local free = not is_origin and dns.known(params.name)

      if budget and not free then
        -- An origin lookup must leave a slot for at least one final query
        if budget.used >= budget.limit or
            (is_origin and (budget.origin_used >= budget.origin_limit or
                budget.used + 1 >= budget.limit)) then
          -- A part never drops one request twice (they are deduplicated),
          -- but both parts of a split rule can: that is one request of the
          -- rule, as for an unsplit rule that deduplicates them
          local drop_key = string.format('%s:%s:%s', kind, rtype, params.name)
          if not budget.dropped_keys[drop_key] then
            budget.dropped_keys[drop_key] = true
            budget.dropped = budget.dropped + 1
          end
          lua_util.debugm(N, task, "rbl %s; max_dns_requests reached, drop %s",
              rule.symbol, params.name)
          -- A truncated part is not replayed: it runs again at EOM
          dns.invalidate()
          return false
        end
      end

      local ok
      if is_origin then
        ok = dns.resolve(rtype, params)
      else
        -- Through the answers of the rule, shared by its parts
        ok = dns.query(params.name, params.forced, params.callback)
      end

      if ok and budget and not free then
        budget.used = budget.used + 1
        if is_origin then
          budget.origin_used = budget.origin_used + 1
        end
      end

      return ok
    end

    -- This is called when doing resolve_ip phase...
    local function gen_rbl_ip_dns_callback(orig_resolve_table_elt)
      return function(_, _, results, err)
        if not err then
          for _, dns_res in ipairs(results) do
            -- Check if we have rspamd{ip} userdata
            if type(dns_res) == 'userdata' then
              -- Add result as an actual RBL request
              local nreq
              local inherit
              if budgeted then
                -- The final query keeps the order of the lookup it comes from
                inherit = { rank = orig_resolve_table_elt.rank,
                            sel_name = orig_resolve_table_elt.sel_name }
              end
              for label in pairs(orig_resolve_table_elt.what) do
                -- Not `_, nreq =`: Lua 5.5 makes the loop variable `_` constant
                nreq = select(2, add_dns_request(task, dns_res, false, true,
                    resolved_req, label, nil, inherit))
              end

              -- No request if process_script dropped the address
              if nreq then
                local ip_str = tostring(dns_res)
                nreq.origins[ip_str] = nil
                for origin, labels in pairs(orig_resolve_table_elt.origins) do
                  local resolved_origin = string.format('%s:%s', ip_str, origin)
                  if not nreq.origins[resolved_origin] then
                    nreq.origins[resolved_origin] = {}
                  end
                  for label in pairs(labels) do
                    nreq.origins[resolved_origin][label] = true
                  end
                end
              end
            end
          end
        end

        nresolved = nresolved - 1

        if nresolved == 0 then
          -- Emit real RBL requests as there are no ip resolution requests
          local final_req = resolved_req
          if budget then
            -- Different addresses can give one query name (process_script):
            -- one request, so it is charged once and reports every origin
            final_req = {}
            for _, req in pairs(resolved_req) do
              if final_req[req.n] then
                merge_request(final_req[req.n], req)
              else
                final_req[req.n] = req
              end
            end
          end

          for _, req in iter_requests(final_req) do
            local val_res, val_error = validate_dns(req.n)
            if sent and sent[req.n] then
              -- Already queried in the first phase: neither resend nor charge,
              -- but keep what this request derived
              lua_util.debugm(N, task, "rbl %s; skip %s, already sent",
                  rule.symbol, req.n)
              merge_into_sent(sent[req.n], req)
            elseif val_res then
              -- The checked value (a resolved address), not the table key
              lua_util.debugm(N, task, "rbl %s; resolve %s -> %s",
                  rule.symbol, req.orig, req.n)
              if submit('a', {
                name = req.n,
                callback = gen_rbl_dns_callback(req, 'final'),
                forced = req.forced
              }, 'final') and sent then
                -- Names are unique here after the grouping above; recorded
                -- to keep one table of everything this callback has sent
                sent[req.n] = req
              end
            else
              rspamd_logger.warnx(task, 'cannot send invalid DNS request %s for %s: %s',
                  req.n, rule.symbol, val_error)
            end
          end

          report_limit(task, budget)
        end
      end
    end

    for _, req in iter_requests(plan.requests) do
      local val_res, val_error = validate_dns(req.n)

      if val_res then
        -- Keyed by query name: log the value itself (hashed lists hide it),
        -- other values sharing the query are logged when merged above
        lua_util.debugm(N, task, "rbl %s; resolve %s -> %s",
            rule.symbol, req.orig, req.n)

        if req.resolve_ip then
          -- Deal with both ipv4 and ipv6
          -- Resolve names first
          if (rule.ipv4 == nil or rule.ipv4) and submit('a', {
            task = task,
            name = req.n,
            callback = gen_rbl_ip_dns_callback(req),
            forced = req.forced
          }, 'origin') then
            nresolved = nresolved + 1
          end

          if (rule.ipv6 == nil or rule.ipv6) and submit('aaaa', {
            task = task,
            name = req.n,
            callback = gen_rbl_ip_dns_callback(req),
            forced = req.forced
          }, 'origin') then
            nresolved = nresolved + 1
          end
        else
          if submit('a', {
            name = req.n,
            callback = gen_rbl_dns_callback(req, 'direct'),
            forced = req.forced
          }, 'direct') and sent then
            sent[req.n] = req
          end
        end

      else
        rspamd_logger.warnx(task, 'cannot send invalid DNS request %s for %s: %s',
            req.n, rule.symbol, val_error)
      end
    end

    -- With lookups in flight the report waits for the final queries
    if nresolved == 0 then
      report_limit(task, budget)
    end

    -- A replayed envelope part hands its spendings over to the message part
    dns.finish(export and budget and function()
      return rbl_common.set_fact(task, 'budget',
          { used = budget.used, origin_used = budget.origin_used })
    end or nil)
  end

  return callback_f, replay_callback, table.concat(description, ',')
end

local map_match_types = {
  glob = true,
  radix = true,
  regexp = true,
}

local function add_rbl(key, rbl, global_opts)
  if not rbl.symbol then
    rbl.symbol = key:upper()
  end

  if rbl.resolve_ip and rbl.max_dns_requests and rbl.max_dns_requests < 2 then
    rspamd_logger.warnx(rspamd_config,
        'rbl %s: max_dns_requests < 2 with resolve_ip: no name can be resolved',
        rbl.symbol)
  end

  local flags_tbl = { 'no_squeeze' }
  if rbl.is_whitelist then
    flags_tbl[#flags_tbl + 1] = 'nice'
  end

  -- Check if rbl is available for empty tasks
  if not (rbl.emails or rbl.urls or rbl.dkim or rbl.received or rbl.selector or rbl.replyto) or
      rbl.is_empty then
    flags_tbl[#flags_tbl + 1] = 'empty'
  end

  if rbl.selector then

    rbl.selectors = {}
    -- Selector strings: the symbols they need are registered as dependencies
    rbl.selector_strings = {}
    if type(rbl.selector) ~= 'table' then
      rbl.selector = { ['selector'] = rbl.selector }
    end

    for selector_label, selector in pairs(rbl.selector) do
      table.insert(rbl.selector_strings, selector)
      if known_selectors[selector] then
        lua_util.debugm(N, rspamd_config, 'reuse selector id %s',
            known_selectors[selector].id)
        rbl.selectors[selector_label] = known_selectors[selector].selector
      else

        if type(rbl.selector_flatten) ~= 'boolean' then
          -- Fail-safety
          rbl.selector_flatten = true
        end
        local sel = selectors.create_selector_closure(rspamd_config, selector, '',
            rbl.selector_flatten)

        if not sel then
          rspamd_logger.errx(rspamd_config, 'invalid selector for rbl rule %s: %s', key, selector)
          return false
        end

        rbl.selector = sel
        known_selectors[selector] = {
          selector = sel,
          id = #lua_util.keys(known_selectors) + 1,
        }
        rbl.selectors[selector_label] = known_selectors[selector].selector
      end
    end

  end

  if rbl.process_script then
    local ret, f = lua_util.callback_from_string(rbl.process_script)

    if ret then
      rbl.process_script = f
    else
      rspamd_logger.errx(rspamd_config,
          'invalid process script for rbl rule %s: %s; %s',
          key, rbl.process_script, f)
      return false
    end
  end

  if rbl.whitelist then
    local def_type = 'set'
    if rbl.from or rbl.received then
      def_type = 'radix'
    end
    rbl.whitelist = lua_maps.map_add_from_ucl(rbl.whitelist, def_type,
        'RBL whitelist for ' .. rbl.symbol)
    rspamd_logger.infox(rspamd_config, 'added %s whitelist for RBL %s',
        def_type, rbl.symbol)
  end

  local match_type = rbl.returncodes_matcher
  if match_type and rbl.returncodes and map_match_types[match_type] then
    if not rbl.returncodes_maps then
      rbl.returncodes_maps = {}
    end
    for label, v in pairs(rbl.returncodes) do
      if type(v) ~= 'table' then
        v = { v }
      end
      rbl.returncodes_maps[label] = lua_maps.map_add_from_ucl(v, match_type,
          string.format('%s_%s RBL returncodes', label, rbl.symbol))
    end
  end

  if rbl.url_compose_map then
    local lua_urls_compose = require "lua_urls_compose"
    rbl.url_compose_map = lua_urls_compose.add_composition_map(rspamd_config, rbl.url_compose_map)

    if rbl.url_compose_map then
      rspamd_logger.infox(rspamd_config, 'added url composition map for RBL %s',
          rbl.symbol)
    end
  end

  if not rbl.whitelist and not rbl.ignore_url_whitelist and (global_opts.url_whitelist or rbl.url_whitelist) and
      (rbl.urls or rbl.emails or rbl.dkim or rbl.replyto) and
      not (rbl.from or rbl.received) then
    local def_type = 'set'
    rbl.whitelist = lua_maps.map_add_from_ucl(rbl.url_whitelist or global_opts.url_whitelist, def_type,
        'RBL url whitelist for ' .. rbl.symbol)
    rspamd_logger.infox(rspamd_config, 'added URL whitelist for RBL %s',
        rbl.symbol)
  end

  local has_envelope, has_message, replayable = rbl_common.rule_phases(rbl)
  local callback = function() end
  local description = {}

  local id

  if rbl.symbols_prefixes then
    id = rspamd_config:register_symbol {
      type = 'callback',
      callback = callback,
      groups = { 'rbl' },
      name = rbl.symbol .. '_CHECK',
      flags = table.concat(flags_tbl, ',')
    }

    for _, prefix in pairs(rbl.symbols_prefixes) do
      -- For unknown results...
      rspamd_config:register_symbol {
        type = 'virtual',
        parent = id,
        group = 'rbl',
        score = 0,
        name = prefix .. '_' .. rbl.symbol,
      }
    end
    if not (rbl.is_whitelist or rbl.ignore_whitelist) then
      table.insert(black_symbols, rbl.symbol .. '_CHECK')
    else
      lua_util.debugm(N, rspamd_config, 'rule %s ignores whitelists: rbl.is_whitelist = %s, ' ..
          'rbl.ignore_whitelist = %s',
          rbl.symbol, rbl.is_whitelist, rbl.ignore_whitelist)
    end
  else
    id = rspamd_config:register_symbol {
      type = 'callback',
      callback = callback,
      name = rbl.symbol,
      groups = { 'rbl' },
      group = 'rbl',
      score = 0,
      flags = table.concat(flags_tbl, ',')
    }
    if not (rbl.is_whitelist or rbl.ignore_whitelist) then
      table.insert(black_symbols, rbl.symbol)
    else
      lua_util.debugm(N, rspamd_config, 'rule %s ignores whitelists: rbl.is_whitelist = %s, ' ..
          'rbl.ignore_whitelist = %s',
          rbl.symbol, rbl.is_whitelist, rbl.ignore_whitelist)
    end
  end

  local check_sym = rbl.symbols_prefixes and rbl.symbol .. '_CHECK' or rbl.symbol
  local envelope_sym = check_sym .. '_ENVELOPE'
  local message_sym = check_sym .. '_MESSAGE'

  local function register_part(name, phase, early)
    local cb, replay, desc = gen_rbl_callback(rbl, phase, early, has_envelope and has_message)

    rspamd_config:register_symbol {
      name = name,
      type = 'callback',
      execution_parent = id,
      callback = cb,
      -- Not `group`: that would make the part a symbol of the metric
      groups = { 'rbl' },
      flags = table.concat(flags_tbl, ','),
      required_inputs = early and { 'connection', 'helo' } or { 'eom' },
      replay_version = early and 1 or nil,
      replay_callback = early and replay or nil,
    }

    description[#description + 1] = phase .. ': ' .. desc
  end

  if has_envelope then
    register_part(envelope_sym, 'envelope', replayable)
    lua_multistage.register_connection_consumer(rspamd_config, envelope_sym)

    if rbl.is_whitelist then
      envelope_whites[#envelope_whites + 1] = envelope_sym
    elseif not rbl.ignore_whitelist then
      envelope_blacks[#envelope_blacks + 1] = envelope_sym
    end
  end

  if has_message then
    register_part(message_sym, 'message', false)

    if has_envelope then
      -- The envelope part goes first: the message part reuses its answers
      -- for a query shared by the two source sets. Each part reports only
      -- its own labels; for a query the envelope part has scored they are
      -- added to the inserted symbol (see merge_checks).
      if rbl.max_dns_requests or rbl.resolve_ip then
        -- The message part needs what the envelope part ends with: the rest
        -- of the DNS budget, or the queries for the addresses it resolves.
        -- Those are sent after its callback has returned and could find a
        -- query of the message part in flight, which the envelope part
        -- must not join (see dns_session). So the message part waits for
        -- the answers of the envelope part.
        rspamd_config:register_dependency(message_sym, envelope_sym)
      else
        -- All queries of the envelope part are sent, or its answers are
        -- replayed, when its callback returns. The message part starts
        -- right after that and joins the queries that are in flight, so
        -- both parts wait for DNS in the same round.
        rspamd_config:register_dependency(message_sym, envelope_sym, { start = true })
      end
    end

    if rbl.is_whitelist and rbl.selector then
      -- Selector labels are arbitrary and can whitelist envelope sources.
      envelope_whites[#envelope_whites + 1] = message_sym
      envelope_white_needs_message = true
    elseif not (rbl.is_whitelist or rbl.ignore_whitelist) then
      message_blacks[#message_blacks + 1] = message_sym
    end
  end

  rspamd_logger.infox(rspamd_config, 'added rbl rule %s: %s',
      rbl.symbol, table.concat(description, '; '))
  lua_util.debugm(N, rspamd_config, 'rule dump for %s: %s', rbl.symbol, rbl)

  for _, selector_str in ipairs(rbl.selector_strings or {}) do
    -- Symbols used by the selector must be checked before the rule
    selectors.register_dependencies(rspamd_config, message_sym, selector_str)
  end

  if rbl.dkim then
    -- Weak: RBL has other query sources; DKIM-domain queries just won't happen
    rspamd_config:register_dependency(message_sym, 'DKIM_CHECK')
  end

  if rbl.require_symbols then
    for _, dep in ipairs(rbl.require_symbols) do
      rspamd_config:register_dependency(check_sym, dep)
    end
  end

  -- Failure symbol
  rspamd_config:register_symbol {
    type = 'virtual',
    flags = 'nostat',
    name = rbl.symbol .. '_FAIL',
    parent = id,
    score = 0.0,
  }

  if rbl.max_dns_requests then
    -- Informational: max_dns_requests dropped some of the work. Named after
    -- the rule symbol even with symbols_prefixes, like the failure symbol
    rspamd_config:register_symbol {
      type = 'virtual',
      flags = 'nostat',
      name = rbl.symbol .. '_LIMIT',
      parent = id,
      score = 0.0,
    }
  end

  -- A return code named as the rule maps to a symbol registered above:
  -- the rule symbol, or one per prefix with symbols_prefixes
  local rule_symbols = { [rbl.symbol] = true }
  if rbl.symbols_prefixes then
    for _, prefix in pairs(rbl.symbols_prefixes) do
      rule_symbols[prefix .. '_' .. rbl.symbol] = true
    end
  end

  local function process_return_code(suffix)
    local function process_specific_suffix(s)
      if not rule_symbols[s] then
        rspamd_config:register_symbol {
          type = 'virtual',
          parent = id,
          name = s,
          group = 'rbl',
          score = 0,
        }
      end
      if rbl.is_whitelist then
        if rbl.whitelist_exception then
          local found_exception = false
          for _, e in ipairs(rbl.whitelist_exception) do
            if e == s then
              found_exception = true
              break
            end
          end
          if not found_exception then
            table.insert(white_symbols, s)
          end
        else
          table.insert(white_symbols, s)
        end
      else
        if not rbl.ignore_whitelist then
          table.insert(black_symbols, s)
        end
      end
    end

    if rbl.symbols_prefixes then
      for _, prefix in pairs(rbl.symbols_prefixes) do
        process_specific_suffix(prefix .. '_' .. suffix)
      end
    else
      process_specific_suffix(suffix)
    end

  end

  if rbl.returncodes then
    for s, _ in pairs(rbl.returncodes) do
      process_return_code(s)
    end
  end

  if rbl.returnbits then
    for s, _ in pairs(rbl.returnbits) do
      process_return_code(s)
    end
  end

  -- Process monitored
  if not rbl.disable_monitoring then
    if not monitored_addresses[rbl.rbl] then
      monitored_addresses[rbl.rbl] = true
      rbl.monitored = rspamd_config:register_monitored(rbl.rbl, 'dns',
          get_monitored(rbl))
    end
  end
  return true
end

-- Configuration
local opts = rspamd_config:get_all_opt(N)
require("lua_dynconf").register_static(N, opts)
if not (opts and type(opts) == 'table') then
  rspamd_logger.infox(rspamd_config, 'Module is unconfigured')
  lua_util.disable_module(N, "config")
  return
end

-- Plugin defaults should not be changed - override these in config
-- New defaults should not alter behaviour


opts = lua_util.override_defaults(rbl_common.default_options, opts)

if opts.rules and opts.rbls then
  -- Common issue :(
  rspamd_logger.infox(rspamd_config, 'merging `rules` and `rbls` keys for compatibility')
  opts.rbls = lua_util.override_defaults(opts.rbls, opts.rules)
end

if (opts['local_exclude_ip_map'] ~= nil) then
  local_exclusions = lua_maps.map_add(N, 'local_exclude_ip_map', 'radix',
      'RBL exclusions map')
end

-- TODO: this code should be universal for all modules that use selectors to allow
-- maps usage from selectors registered for a specific module
if type(opts.attached_maps) == 'table' then
  opts.attached_maps_processed = {}
  for i, map in ipairs(opts.attached_maps) do
    -- Store maps in the configuration table to keep lifetime track
    opts.attached_maps_processed[i] = lua_maps.map_add_from_ucl(map)
    if opts.attached_maps_processed[i] == nil then
      rspamd_logger.warnx(rspamd_config, "cannot parse attached map: %s", map)
    end
  end
end

if opts.disabled_rbl_suffixes_map then
  disabled_rbl_suffixes = lua_maps.map_add_from_ucl(opts.disabled_rbl_suffixes_map, 'set',
      'Disabled suffixes for RBL')
end

for key, rbl in pairs(opts.rbls) do
  if type(rbl) ~= 'table' or rbl.disabled == true or rbl.enabled == false then
    rspamd_logger.infox(rspamd_config, 'disable rbl "%s"', key)
  else
    -- Aliases
    if type(rbl.ignore_default) == 'boolean' then
      rbl.ignore_defaults = rbl.ignore_default
    end
    if type(rbl.ignore_whitelists) == 'boolean' then
      rbl.ignore_whitelist = rbl.ignore_whitelists
    end
    -- Propagate default options from opts to rule
    if not rbl.ignore_defaults then
      for default_opt_key, _ in pairs(rbl_common.default_options) do
        local rbl_opt = default_opt_key:sub(#('default_') + 1)
        if rbl[rbl_opt] == nil then
          rbl[rbl_opt] = opts[default_opt_key]
        end
      end
    end
    -- merge_checks changes scoring, so its global opt-out must also reach
    -- the rules that ignore the other defaults
    if rbl.merge_checks == nil then
      rbl.merge_checks = opts.default_merge_checks
    end

    if not rbl.requests_limit then
      rbl.requests_limit = rspamd_config:get_dns_max_requests()
    end

    local res, err = rbl_common.rule_schema:transform(rbl)
    if not res then
      rspamd_logger.errx(rspamd_config, 'invalid config for %s: %s, RBL is DISABLED',
          key, err)
    else
      -- Aliases must be resolved before convert_checks, as it autodetects
      -- the luapattern matcher by looking at returncodes
      if res.return_codes then
        res.returncodes = res.return_codes
      end
      if res.return_bits then
        res.returnbits = res.return_bits
      end
      res = rbl_common.convert_checks(res, rbl.symbol or key:upper())

      if not res then
        rspamd_logger.errx(rspamd_config, 'invalid config for %s: %s, RBL is DISABLED',
            key, err)
      else
        add_rbl(key, res, opts)
      end
    end
  end -- rbl.enabled
end

-- Split an option produced by `make_option` back into the checked element and
-- the check label. The option is either `<elt>:<label>` or, when the rule
-- reports the DNS reply, `<elt>:<label>:<reply ip>`. `<elt>` is whatever was
-- looked up and may itself contain colons -- an IPv6 address most notably --
-- so the fields have to be taken from the right, not from the left.
local function rbl_split_option(opt)
  local elt, what = opt:match('^(.*):([^:]+)$')

  if not elt then
    return nil
  end

  -- The trailing field is the DNS reply address rather than the label: the
  -- reply is always a dotted quad and a label never is, so this is unambiguous.
  if what:match('^%d+%.%d+%.%d+%.%d+$') then
    elt, what = elt:match('^(.*):([^:]+)$')

    if not elt then
      return nil
    end
  end

  return elt, what
end

-- We now create two symbols:
-- * RBL_CALLBACK_WHITE that depends on all symbols white
-- * RBL_CALLBACK that depends on all symbols black to participate in depends chains
local function collect_whitelist(task, envelope)
  local whitelisted_elements = {}

  for _, w in ipairs(white_symbols) do
    local ws = task:get_symbol(w)

    if ws and ws[1] then
      ws = ws[1]

      for _, opt in ipairs(ws.options or {}) do
        local elt, what = rbl_split_option(opt)
        lua_util.debugm(N, task, 'found whitelist from %s: %s(%s)', w,
            elt, what)

        -- Keyed by the check label, so several whitelist hits for one element
        -- do not overwrite each other. The symbol is only logged; one that
        -- does not depend on the order of the symbols is kept, as the table
        -- is compared on replay
        if elt and what and (not envelope or what == 'from' or what == 'helo' or what == 'rdns') then
          local by_label = whitelisted_elements[elt]

          if not by_label then
            by_label = {}
            whitelisted_elements[elt] = by_label
          end

          if not by_label[what] or w < by_label[what] then
            by_label[what] = w
          end
        end
      end
    end
  end

  return whitelisted_elements
end

local function rbl_callback_white(task)
  task:cache_set('rbl_whitelisted', collect_whitelist(task))

  lua_util.debugm(N, task, "finished rbl whitelists processing")
end

-- RBL_CALLBACK_WHITE is the one switch of the whitelisting, as it was when it
-- collected the whitelist for all checks of a rule: a task that has it disabled,
-- or not selected (`symbols_enabled` and the like), has no envelope whitelist
-- either. In a DATA checkpoint it merely waits for the message, so the hits
-- are collected there; the replay at EOM takes the settings of the EOM scan
collect_envelope_whitelist = function(task)
  if task:is_symbol_disabled('RBL_CALLBACK_WHITE') then
    return {}
  end

  return collect_whitelist(task, true)
end

rspamd_config:register_symbol {
  name = 'RBL_ENVELOPE_WHITE',
  type = 'callback',
  -- explicit_disable: settings that select symbols do not have to name this
  -- internal callback. It keeps the envelope parts of the blacklist rules
  -- after those of the whitelist rules, and whether it runs is decided by
  -- RBL_SWITCH_WHITE. A settings id that denies it by name is the exception:
  -- it does not run then, and the envelope parts collect the whitelist
  -- themselves (see make_plan)
  flags = 'nice,empty,no_squeeze,explicit_disable',
  groups = { 'rbl' },
  required_inputs = { 'connection', 'helo' },
  replay_version = 1,
  augmentations = { string.format("timeout=%f", rspamd_config:get_dns_timeout() or 0.0) },
  callback = function(task)
    local whitelist = collect_envelope_whitelist(task)
    task:cache_set('rbl_envelope_whitelisted', whitelist)

    -- The fact is what a replay is validated with, so it is stored where a
    -- record is exported. Without it (an element that is not portable)
    -- nothing is replayed
    if task:is_checkpoint() then
      rbl_common.set_fact(task, 'whitelist', whitelist)
    end
  end,
  replay_callback = function(task, facts)
    -- A record made with whitelist hits is not for a scan that has the
    -- whitelisting switched off: the checks that used them run again
    local whitelist = collect_envelope_whitelist(task)

    if not lua_util.table_cmp(whitelist, facts.whitelist) then
      return false
    end

    task:cache_set('rbl_envelope_whitelisted', whitelist)

    return true
  end,
}

-- RBL_ENVELOPE_WHITE is given the state of RBL_CALLBACK_WHITE, the switch
-- that settings know.
-- Whitelisting off: it is disabled. Left to run, it would hold the envelope
-- checks of the other rules until the whitelist rules have answered, for a
-- whitelist that is empty anyway.
-- Whitelisting on: it is enabled, also where the settings of the task or a
-- prefilter have disabled it by its own name.
-- `keep`: it is not disabled
local function switch_envelope_white(task, keep)
  if not task:is_symbol_disabled('RBL_CALLBACK_WHITE') then
    task:enable_symbol('RBL_ENVELOPE_WHITE')
  elseif not keep then
    task:disable_symbol('RBL_ENVELOPE_WHITE')
  end
end

-- RBL_ENVELOPE_WHITE depends on the switch, so the symbols cache calls the
-- switch before RBL_ENVELOPE_WHITE, or a check that waits for it, can start.
-- It is a filter: the prefilters of all levels have run by then, as they
-- have when the symbols cache looks at RBL_CALLBACK_WHITE for the message
-- checks of a rule. Without whitelist rules for the envelope there is
-- nothing to wait for and nothing to collect.
-- It has the inputs of RBL_ENVELOPE_WHITE and is replayable, as all that a
-- replayable check depends on must be
if #envelope_whites > 0 then
  rspamd_config:register_symbol {
    name = 'RBL_SWITCH_WHITE',
    type = 'callback',
    flags = 'empty,nostat,explicit_disable',
    required_inputs = { 'connection', 'helo' },
    replay_version = 1,
    callback = function(task)
      -- A DATA scan collects the whitelist for the scan at EOM, whose
      -- settings decide whether it is used
      switch_envelope_white(task, task:is_checkpoint())
    end,
    replay_callback = function(task)
      -- A scan that continues a DATA record: the envelope checks are
      -- replayed only after RBL_ENVELOPE_WHITE has been replayed, and the
      -- whitelist rules it waits for are replayed without DNS. With a
      -- selector whitelist rule none of that is in a record, and keeping
      -- RBL_ENVELOPE_WHITE would only make the checks wait for that rule
      switch_envelope_white(task, not envelope_white_needs_message)

      return true
    end,
  }

  rspamd_config:register_dependency('RBL_ENVELOPE_WHITE', 'RBL_SWITCH_WHITE')
end

for _, name in ipairs(envelope_whites) do
  rspamd_config:register_dependency('RBL_ENVELOPE_WHITE', name)
end

for _, name in ipairs(envelope_blacks) do
  rspamd_config:register_dependency(name, 'RBL_ENVELOPE_WHITE')
end

for _, name in ipairs(message_blacks) do
  rspamd_config:register_dependency(name, 'RBL_CALLBACK_WHITE')
end

local function rbl_callback_fin(task)
  -- Do nothing
  lua_util.debugm(N, task, "finished rbl processing")
end

rspamd_config:register_symbol {
  type = 'callback',
  callback = rbl_callback_white,
  name = 'RBL_CALLBACK_WHITE',
  flags = 'nice,empty,no_squeeze',
  groups = { 'rbl' },
  augmentations = { string.format("timeout=%f", rspamd_config:get_dns_timeout() or 0.0) },
}

rspamd_config:register_symbol {
  type = 'callback',
  callback = rbl_callback_fin,
  name = 'RBL_CALLBACK',
  flags = 'empty,no_squeeze',
  groups = { 'rbl' },
  augmentations = { string.format("timeout=%f", rspamd_config:get_dns_timeout() or 0.0) },
}

for _, w in ipairs(white_symbols) do
  rspamd_config:register_dependency('RBL_CALLBACK_WHITE', w)
end

for _, b in ipairs(black_symbols) do
  rspamd_config:register_dependency('RBL_CALLBACK', b)
end
