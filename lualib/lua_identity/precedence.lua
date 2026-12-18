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
-- @module lua_identity.precedence
-- Who a scan is for: the rules that turn what is known about a request and
-- what the directory says into one identity. Nothing here touches a task or
-- waits for anything: `prepare` makes keys of the facts, `plan` lists the
-- keys that the rules will look at, `decide` applies the rules to the
-- answers. `lua_identity.resolve` does the lookup in between.
--
-- ## Facts
--
-- A table of what the request has told and its source is trusted for:
--
-- * `lane`: `inbound`, `outbound` or `unknown`
-- * `directory`: true if a directory is configured
-- * `trust`: `{ identity, user, ip, deliver_to }`, what the source may tell.
--   A fact that is not covered is dropped: `asserted` needs `identity`,
--   `login` and `cert_subject` need `user`, `ip` needs `ip`, `deliver_to`
--   needs `deliver_to`
-- * `connector`: `{ name, tenant, auth_domain, per_recipient, auth_canon }`
-- * `asserted`: `{ tenant, account }` (the account in its canonical form)
-- * `login`, `cert_subject`: the credentials
-- * `ip`: the directory entry of the network of the SMTP client, if any
--   (`uses_network` tells whether the rules can look at it)
-- * `sender`: the envelope sender as it was received (a string, or a table
--   with `user` and `domain`); nil or an empty one is the null sender
-- * `rcpts`: the envelope recipients as they were received (strings or such
--   tables)
-- * `deliver_to`: the mailbox that the message is delivered to
-- * `verify_tenant`, `max_rcpts`: the options of the `identity` section
-- * `canon`: options of the canonicaliser in place of those of the section
--
-- Nothing else is ever looked at: not the addresses of the message headers,
-- not the address that a rewrite has put in place of a recipient.
--
-- ## Rules
--
-- An entry *names a tenant* when it has one. An entry with the flag
-- `ambiguous` (a broken or contested record is one) that the rules come to
-- makes the identity `ambiguous`. An entry with no tenant decides nothing
-- about the owner: the next key is tried, and what the entry has besides
-- (an account, `no_addrs`, `disabled`) still counts.
--
-- The owner of a domain is the first entry that names a tenant among
-- `d:<domain>`, `d:<its equivalent>` and then the parents, the nearest
-- first; an entry of a parent counts only with the flag `subdomains`. The
-- owner of a mailbox is the first of `a:<address>`, `a:<canonical form>`
-- that names a tenant, else the owner of its domain. A mailbox entry that
-- names another tenant than the owner of its domain is `ambiguous`. Under a
-- domain with `no_addrs` mailbox entries are not looked at.
--
-- 1. **Asserted.** A connector with a `tenant`, or a tenant that a source
--    trusted for `identity` asserts: that is the tenant (`authoritative`),
--    recipients take no part. Both, and different: `ambiguous`. With a
--    directory `t:<tenant>` is looked up: `ambiguous` and `disabled` of the
--    entry count, and with `verify_tenant` it must be there. The account is
--    the asserted one, else the one of the lane rules below, dropped when
--    the directory gives its mailbox or its credential to another tenant.
-- 2. **Outbound**, the first that names a tenant: `c:<certificate
--    subject>`; `u:<login>`; the owner of the domain of the login, if the
--    connector has `auth_domain`; the entry of the network of the SMTP
--    client when the owner of the domain of the envelope sender is the same
--    tenant (with the null sender: when the network entry has `exclusive`).
--    Otherwise `unresolved`. The account is that of the deciding entry, else
--    of a credential entry before it, else the canonical login. A sender
--    whose domain has another owner sets `sender_mismatch` and changes
--    nothing else.
-- 3. **Inbound.** The candidates are `deliver_to` alone when there is one
--    recipient at most or the connector has `per_recipient`, otherwise every
--    distinct recipient. One tenant for all of them and none without an
--    owner: `resolved`. No tenant at all: `unresolved`. Anything else:
--    `cross`, with the counts. An ambiguous candidate makes the whole scan
--    `ambiguous`. The account of a candidate is that of its mailbox entry,
--    else of its domain entry, else its canonical form; the scan has an
--    account when all candidates have the same one, otherwise
--    `multi_account`. Above `max_rcpts` distinct recipients only domains are
--    looked at (`max_rcpts` distinct ones at most, the rest count as having
--    no owner) and there is no account.
-- 4. **No directory.** `implicit`: no tenant, the account is the canonical
--    `deliver_to`, else the first recipient (inbound), or the canonical
--    login (outbound), exactly as the core decides when it is alone.
--
-- There is no fallback to "the first tenant" anywhere. An account comes with
-- `resolved` and `implicit` only.
--]]

local rspamd_util = require "rspamd_util"
local keys = require "lua_identity.keys"

local exports = {}

local default_max_rcpts = 64

local function ascii_lower(s)
  return keys.ascii_lower(s)
end

-- `user`, `domain` of an address that is a string (cut at the last `@`) or a
-- table as tasks give addresses
local function split_address(addr)
  if type(addr) == 'table' then
    local user, domain = addr.user, addr.domain

    return type(user) == 'string' and user or '', type(domain) == 'string' and domain or ''
  elseif type(addr) ~= 'string' then
    return '', ''
  end

  for i = #addr, 1, -1 do
    if addr:byte(i) == 0x40 then
      return addr:sub(1, i - 1), addr:sub(i + 1)
    end
  end

  return addr, ''
end

-- The account as the core makes it of a mailbox: the canonical form, the
-- local part alone when there is no domain, nothing when there is no local
-- part or when the result cannot be an account
local function core_account(addr, canon)
  local canonical, _, user, domain = rspamd_util.mailbox_identity(addr, canon or rspamd_config)

  if not canonical then
    return nil
  elseif domain == '' then
    canonical = user
  end

  return keys.usable(canonical) and canonical or nil
end

-- The account of a login: of a mailbox its canonical form, anything else
-- as it is, lowercased unless the connector compares logins exactly
local function login_account(login, auth_canon, canon)
  local user, domain = split_address(login)
  local account

  if #user == 0 or #domain == 0 then
    account = auth_canon == 'exact' and login or ascii_lower(login)
  else
    account = rspamd_util.mailbox_identity(login, canon or rspamd_config)
  end

  return account and keys.usable(account) and account or nil
end

local function prepare_domain(domain, task, canon)
  local dkeys, wire = keys.domain(domain, task, canon)

  if not dkeys then
    return nil
  end

  local parents, seen = {}, {}

  for _, dkey in ipairs(dkeys) do
    seen[dkey] = true
  end

  for _, dkey in ipairs(dkeys) do
    for _, pkey in ipairs(keys.parent_domains(dkey:sub(3))) do
      if not seen[pkey] then
        seen[pkey] = true
        parents[#parents + 1] = pkey
      end
    end
  end

  return { name = wire, dkeys = dkeys, parents = parents }
end

-- A mailbox with its keys. One that can have none (no local part, no domain,
-- a domain that is no domain) is still a mailbox: it has no owner.
local function prepare_mailbox(addr, task, canon)
  local user, domain = split_address(addr)
  local akeys, alabel = keys.address({ user = user, domain = domain }, task, canon)

  if not akeys then
    return { raw = ascii_lower(user .. '@' .. domain), unusable = alabel or 'not a mailbox' }
  end

  return {
    raw = akeys[1]:sub(3),
    akeys = akeys,
    -- The canonical form with the domain as keys have it
    account = (akeys[2] or akeys[1]):sub(3),
    domain = prepare_domain(alabel, task, canon),
  }
end

--[[[
-- @function lua_identity.precedence.prepare(facts[, task])
-- Makes a case of the facts: drops what the source is not trusted for and
-- gives every mailbox and domain its directory keys.
-- @param {table} facts see the module description
-- @param {rspamd_task} task converts domains that are not ASCII; the configuration does when omitted
-- @return {table} the case for `plan` and `decide`
--]]
local function prepare(facts, task)
  local trust = facts.trust or {}
  local canon = facts.canon
  local conn = facts.connector or {}
  local case = {
    prepared = true,
    lane = facts.lane or 'unknown',
    directory = facts.directory and true or false,
    connector = conn,
    verify_tenant = facts.verify_tenant and true or false,
    max_rcpts = tonumber(facts.max_rcpts) or default_max_rcpts,
    rcpts = {},
    n_rcpts = 0,
    n_skipped = 0,
  }

  if trust.identity and type(facts.asserted) == 'table' then
    case.asserted_tenant = facts.asserted.tenant
    case.asserted_account = facts.asserted.account
  end

  if trust.user and type(facts.login) == 'string' and #facts.login > 0 then
    local login = { raw = facts.login }

    login.key = keys.login(facts.login, conn.auth_canon)
    login.account = login_account(facts.login, conn.auth_canon, canon)

    local user, domain = split_address(facts.login)

    if #user > 0 and #domain > 0 and case.directory then
      local mailbox = prepare_mailbox(facts.login, task, canon)

      if not mailbox.unusable then
        login.mailbox = mailbox
      end
    end

    case.login = login
  end

  if trust.user and type(facts.cert_subject) == 'string' and #facts.cert_subject > 0 then
    case.cert = { key = keys.cert(facts.cert_subject) }
  end

  if trust.ip and type(facts.ip) == 'table' then
    case.ip = facts.ip
  end

  local deliver_to

  if trust.deliver_to and type(facts.deliver_to) == 'string' and #facts.deliver_to > 0 then
    deliver_to = facts.deliver_to
  end

  local rcpts = type(facts.rcpts) == 'table' and facts.rcpts or {}

  if not case.directory then
    -- Nothing is looked up: only the account that the core would give
    if case.lane == 'outbound' then
      case.implicit_account = case.login and case.login.account
    elseif case.lane == 'inbound' then
      if deliver_to then
        case.implicit_account = core_account(deliver_to, canon)
      elseif rcpts[1] ~= nil then
        local user, domain = split_address(rcpts[1])

        case.implicit_account = core_account({ user = user, domain = domain }, canon)
      end
    end

    return case
  end

  if deliver_to then
    case.deliver_to = prepare_mailbox(deliver_to, task, canon)
  end

  local sender = facts.sender

  if sender ~= nil then
    local user, domain = split_address(sender)

    if #user == 0 and #domain == 0 then
      case.sender = { null = true }
    else
      case.sender = { domain = #domain > 0 and prepare_domain(domain, task, canon) or nil }
    end
  else
    case.sender = { null = true }
  end

  -- Distinct recipients, by what they are before any key is made: the list
  -- can be long and is somebody else's
  local distinct, seen = {}, {}

  for _, rcpt in ipairs(rcpts) do
    local user, domain = split_address(rcpt)
    local raw = ascii_lower(user .. '@' .. domain)

    if not seen[raw] then
      seen[raw] = true
      distinct[#distinct + 1] = { user = user, domain = domain }
    end
  end

  if #distinct <= case.max_rcpts then
    seen = {}

    for _, rcpt in ipairs(distinct) do
      local mailbox = prepare_mailbox(rcpt, task, canon)

      -- Two spellings of one domain give one key
      if not seen[mailbox.raw] then
        seen[mailbox.raw] = true
        case.rcpts[#case.rcpts + 1] = mailbox
      end
    end

    case.n_rcpts = #case.rcpts

    return case
  end

  -- Too many: their domains only, and of these not more than the same number
  case.domains_only = true
  case.n_rcpts = #distinct
  seen = {}

  for _, rcpt in ipairs(distinct) do
    local raw = ascii_lower(rcpt.domain)

    if not seen[raw] then
      seen[raw] = true

      if #case.rcpts < case.max_rcpts then
        local domain = #raw > 0 and prepare_domain(rcpt.domain, task, canon) or nil

        if domain then
          case.rcpts[#case.rcpts + 1] = { raw = '@' .. domain.name, domain = domain }
        else
          case.rcpts[#case.rcpts + 1] = { raw = '@' .. raw, unusable = 'not a domain' }
        end
      else
        case.n_skipped = case.n_skipped + 1
      end
    end
  end

  return case
end

exports.prepare = prepare

--[[[
-- @function lua_identity.precedence.uses_network(facts)
-- Tells whether the rules can look at the entry of the network of the SMTP
-- client at all: only the outbound rules do, and only when no tenant is
-- asserted. Whoever fetches that entry for `facts.ip` need not ask for it
-- otherwise, and a directory that cannot tell it is no failure of a scan
-- that would never have looked at it.
-- @param {table} facts the facts, with or without `ip`
-- @return {boolean} true if `facts.ip` can take part in the decision
--]]
local function uses_network(facts)
  if facts.lane ~= 'outbound' or not facts.directory then
    return false
  end

  local trust = facts.trust or {}

  if not trust.ip then
    return false
  end

  local conn = facts.connector or {}

  -- The same claim as `decide` sees: with one the lane rules are for the
  -- account only, and the network has no account to give
  if conn.tenant or (trust.identity and type(facts.asserted) == 'table'
      and facts.asserted.tenant) then
    return false
  end

  return true
end

exports.uses_network = uses_network

-- What the directory says about a domain: the first entry that names a
-- tenant among the domain, its equivalent and the parents that cover it
local function domain_walk(domain, entries)
  local res = {}

  if not domain then
    return res
  end

  local function visit(key, parent)
    local entry = entries[key]

    if not entry then
      return false
    elseif parent and not (entry.flags.subdomains or entry.invalid) then
      -- A record that cannot be read may have had the flag
      return false
    elseif entry.flags.ambiguous then
      res.ambiguous = key

      return true
    end

    if entry.flags.no_addrs then
      res.no_addrs = true
    end

    if entry.flags.disabled then
      res.disabled = true
    end

    if not res.account and entry.account then
      res.account = entry.account
    end

    if entry.tenant then
      res.tenant = entry.tenant
      res.entry = entry
      res.key = key

      return true
    end

    return false
  end

  for _, key in ipairs(domain.dkeys) do
    if visit(key, false) then
      return res
    end
  end

  for _, key in ipairs(domain.parents) do
    if visit(key, true) then
      return res
    end
  end

  return res
end

-- What the directory says about a mailbox
local function mailbox_walk(mailbox, entries)
  local res = {}

  if mailbox.unusable then
    return res
  end

  local dom = domain_walk(mailbox.domain, entries)
  local addr = {}

  if mailbox.akeys and not dom.no_addrs and not dom.ambiguous then
    for _, key in ipairs(mailbox.akeys) do
      local entry = entries[key]

      if entry then
        if entry.flags.ambiguous then
          addr.ambiguous = key
          break
        end

        if entry.flags.disabled then
          addr.disabled = true
        end

        if not addr.account and entry.account then
          addr.account = entry.account
        end

        if not addr.first_key then
          addr.first_key, addr.first = key, entry
        end

        if entry.tenant then
          addr.tenant, addr.key, addr.entry = entry.tenant, key, entry
          break
        end
      end
    end
  end

  if dom.ambiguous or addr.ambiguous then
    res.ambiguous = string.format('the entry of `%s` is ambiguous', dom.ambiguous or addr.ambiguous)
  elseif addr.tenant and dom.tenant and addr.tenant ~= dom.tenant then
    res.ambiguous = string.format('`%s` and `%s` name different tenants', addr.key, dom.key)
  elseif addr.tenant then
    res.tenant, res.by, res.key, res.entry = addr.tenant, 'a', addr.key, addr.entry
  elseif dom.tenant then
    res.tenant, res.by, res.key, res.entry = dom.tenant, 'd', dom.key, dom.entry
  end

  res.account = addr.account or dom.account or mailbox.account
  res.disabled = addr.disabled or dom.disabled or false
  -- The entries that settings layers can come with
  res.dkey, res.dentry = dom.key, dom.entry
  res.akey, res.aentry = addr.key or addr.first_key, addr.entry or addr.first

  return res
end

-- The mailboxes that an inbound scan is for
local function candidates(case)
  if case.deliver_to and (case.n_rcpts <= 1 or case.connector.per_recipient) then
    return { case.deliver_to }, true
  end

  return case.rcpts, false
end

--[[[
-- @function lua_identity.precedence.plan(case[, known, unknown])
-- Lists the directory keys that `decide` will look at: all of them, so one
-- lookup is enough. Parent domains are in the list from the start (eight per
-- domain at most), which is what saves a second lookup for the domains that
-- are covered by an entry with `subdomains`.
--
-- `known` and `unknown` are what `lua_identity.known` tells about the domain
-- keys of the list without waiting. With them the mailbox keys under a
-- domain with `no_addrs` are left out, when everything about that domain is
-- known already.
-- @param {table} case what `prepare` returns
-- @param {table} known entries by key
-- @param {table} unknown list of keys that are not known yet
-- @return {table} list of keys, may be empty
-- @return {table} list of the domain keys among them
-- @return {boolean} true if mailbox keys are among them
--]]
local function plan(case, known, unknown)
  local list, seen, domain_keys = {}, {}, {}
  local has_mailboxes = false

  if not case.directory then
    return list, domain_keys, has_mailboxes
  end

  local unknown_set

  if known then
    unknown_set = {}

    for _, key in ipairs(unknown or {}) do
      unknown_set[key] = true
    end
  end

  local function add(key)
    if key and not seen[key] then
      seen[key] = true
      list[#list + 1] = key

      if key:sub(1, 2) == 'd:' then
        domain_keys[#domain_keys + 1] = key
      end
    end
  end

  local function add_domain(domain)
    if domain then
      for _, key in ipairs(domain.dkeys) do
        add(key)
      end

      for _, key in ipairs(domain.parents) do
        add(key)
      end
    end
  end

  -- True if it is known for sure that mailboxes under the domain have no
  -- entries of their own
  local function no_addrs(domain)
    if not known or not domain then
      return false
    end

    for _, key in ipairs(domain.dkeys) do
      if unknown_set[key] then
        return false
      end
    end

    for _, key in ipairs(domain.parents) do
      if unknown_set[key] then
        return false
      end
    end

    return domain_walk(domain, known).no_addrs or false
  end

  local function add_mailbox(mailbox)
    if mailbox.unusable then
      return
    end

    add_domain(mailbox.domain)

    if mailbox.akeys and not no_addrs(mailbox.domain) then
      has_mailboxes = true

      for _, key in ipairs(mailbox.akeys) do
        add(key)
      end
    end
  end

  local claim = case.connector.tenant or case.asserted_tenant

  if claim then
    add(keys.tenant(claim))
  end

  -- With an asserted tenant the lane rules are for the account only
  local lane_rules = not claim or not case.asserted_account

  if case.lane == 'outbound' then
    if lane_rules then
      add(case.cert and case.cert.key)
      add(case.login and case.login.key)

      if case.login and case.login.mailbox then
        if claim then
          add_mailbox(case.login.mailbox)
        elseif case.connector.auth_domain then
          add_domain(case.login.mailbox.domain)
        end
      end
    end

    if case.sender and case.sender.domain then
      add_domain(case.sender.domain)
    end
  elseif case.lane == 'inbound' and lane_rules then
    for _, mailbox in ipairs((candidates(case))) do
      add_mailbox(mailbox)
    end
  end

  return list, domain_keys, has_mailboxes
end

exports.plan = plan

local function add_layer(evidence, kind, key, entry)
  if entry and entry.apply then
    evidence.layers[#evidence.layers + 1] = {
      kind = kind,
      key = key,
      tenant = entry.tenant,
      apply = entry.apply,
    }
  end
end

-- True if the envelope sender is of a domain that another tenant owns; the
-- evidence gets that tenant, for the log
local function sender_mismatch(case, entries, tenant, evidence)
  if case.lane ~= 'outbound' or not case.sender or not case.sender.domain then
    return false
  end

  local owner = domain_walk(case.sender.domain, entries)

  if owner.tenant ~= nil and owner.tenant ~= tenant then
    evidence.sender_tenant = owner.tenant

    return true
  end

  return false
end

local function decide_inbound(case, entries)
  local list, by_deliver_to = candidates(case)
  local evidence = { rule = 'inbound', layers = {}, tenants = {}, n_candidates = #list }
  local n_tenants, n_unowned, n_ambiguous = 0, case.domains_only and case.n_skipped or 0, 0
  local seen_tenants = {}
  local tenant, account, disabled
  local same_account, all_by_address = true, true
  local dkey, akey, dentry, aentry
  local same_dkey, same_akey = true, true

  if by_deliver_to then
    evidence.n_candidates = 1
  end

  for i, mailbox in ipairs(list) do
    local res = mailbox_walk(mailbox, entries)

    if res.ambiguous then
      n_ambiguous = n_ambiguous + 1
      evidence.why = evidence.why or res.ambiguous
    elseif res.tenant then
      if not seen_tenants[res.tenant] then
        seen_tenants[res.tenant] = true
        n_tenants = n_tenants + 1
        evidence.tenants[n_tenants] = res.tenant
      end

      tenant = res.tenant
      disabled = disabled or res.disabled
      all_by_address = all_by_address and res.by == 'a'
      evidence.key = evidence.key or res.key
    else
      n_unowned = n_unowned + 1
    end

    if i == 1 then
      account = res.account
      dkey, dentry, akey, aentry = res.dkey, res.dentry, res.akey, res.aentry
    else
      same_account = same_account and account ~= nil and account == res.account
      same_dkey = same_dkey and dkey == res.dkey
      same_akey = same_akey and akey == res.akey
    end
  end

  evidence.n_ambiguous = n_ambiguous

  local result = { n_tenants = n_tenants, n_unowned = n_unowned }

  if n_ambiguous > 0 then
    result.status = 'ambiguous'
  elseif n_tenants == 1 and n_unowned == 0 then
    result.status = 'resolved'
    result.tenant = tenant
    result.flags = {}

    if by_deliver_to then
      result.source = 'deliver_to'
    else
      result.source = all_by_address and 'rcpt_addr' or 'rcpt_domain'
    end

    if case.domains_only or not same_account or not account then
      result.flags[#result.flags + 1] = 'multi_account'
    else
      result.account = account
    end

    if disabled then
      result.flags[#result.flags + 1] = 'disabled'
    end

    -- A layer comes with an entry only when it is the entry of every
    -- candidate: two domains of one tenant may say different things
    if same_dkey and dkey then
      add_layer(evidence, 'd', dkey, dentry)
    end

    if same_akey and akey and result.account then
      add_layer(evidence, 'a', akey, aentry)
    end
  elseif n_tenants == 0 then
    result.status = 'unresolved'
    evidence.why = #list == 0 and 'there is no recipient' or 'no recipient has an owner'
  else
    result.status = 'cross'
  end

  return result, evidence
end

local function decide_outbound(case, entries)
  local evidence = { rule = 'outbound', layers = {} }
  local hint

  local function ambiguous(key)
    evidence.why = string.format('the entry of `%s` is ambiguous', key)

    return { status = 'ambiguous' }, evidence
  end

  local function resolved(source, key, entry, account, disabled)
    local result = {
      status = 'resolved',
      tenant = entry.tenant,
      source = source,
      account = account or hint or (case.login and case.login.account) or nil,
      flags = {},
    }

    if disabled then
      result.flags[#result.flags + 1] = 'disabled'
    end

    if sender_mismatch(case, entries, entry.tenant, evidence) then
      result.flags[#result.flags + 1] = 'sender_mismatch'
    end

    evidence.key = key

    return result, evidence
  end

  -- 1 and 2: the credentials
  local disabled = false
  local credentials = {
    { 'cert', 'c', case.cert and case.cert.key },
    { 'auth', 'u', case.login and case.login.key },
  }

  for _, cred in ipairs(credentials) do
    local key = cred[3]
    local entry = key and entries[key]

    if entry then
      if entry.flags.ambiguous then
        return ambiguous(key)
      end

      disabled = disabled or entry.flags.disabled or false
      add_layer(evidence, cred[2], key, entry)

      if entry.tenant then
        return resolved(cred[1], key, entry, entry.account, disabled)
      end

      hint = hint or entry.account
    end
  end

  -- 3: the domain of the login
  if case.connector.auth_domain and case.login and case.login.mailbox then
    local owner = domain_walk(case.login.mailbox.domain, entries)

    if owner.ambiguous then
      return ambiguous(owner.ambiguous)
    elseif owner.tenant then
      add_layer(evidence, 'd', owner.key, owner.entry)

      return resolved('auth_domain', owner.key, owner.entry, hint or owner.account,
          disabled or owner.disabled)
    end
  end

  -- 4: the network of the client together with the domain of the sender
  local net = case.ip

  if net then
    if net.flags.ambiguous then
      return ambiguous('the network of the client')
    elseif net.tenant then
      local sender = case.sender or { null = true }

      if sender.null then
        if net.flags.exclusive then
          add_layer(evidence, 'ip', 'ip', net)

          return resolved('ip_sender', 'ip', net, hint or net.account,
              disabled or net.flags.disabled)
        end

        evidence.why = 'the null sender, and the network of the client is not exclusive'
      elseif sender.domain then
        local owner = domain_walk(sender.domain, entries)

        if owner.ambiguous then
          return ambiguous(owner.ambiguous)
        elseif owner.tenant == net.tenant then
          add_layer(evidence, 'ip', 'ip', net)
          add_layer(evidence, 'd', owner.key, owner.entry)

          return resolved('ip_sender', owner.key, net, hint or net.account or owner.account,
              disabled or net.flags.disabled or owner.disabled)
        end

        evidence.why = 'the network of the client and the domain of the sender have not one owner'
      end
    end
  end

  -- 5
  evidence.layers = {}
  evidence.why = evidence.why or 'no credential, network or sender has an owner'

  return { status = 'unresolved' }, evidence
end

-- The account of a scan whose tenant is asserted: what the lane rules give,
-- unless the directory gives it to somebody else
local function derived_account(case, entries, tenant)
  local function foreign(res)
    return res.ambiguous or (res.tenant ~= nil and res.tenant ~= tenant)
  end

  if case.lane == 'inbound' then
    local list = candidates(case)
    local account

    if case.domains_only then
      return nil, #list > 0
    end

    for i, mailbox in ipairs(list) do
      local res = mailbox_walk(mailbox, entries)

      if foreign(res) then
        return nil, false
      elseif i == 1 then
        account = res.account
      elseif account ~= res.account then
        return nil, true
      end
    end

    return account, false
  elseif case.lane == 'outbound' then
    local account
    local named = false

    for _, key in ipairs({ case.cert and case.cert.key or false, case.login and case.login.key or false }) do
      local entry = key and entries[key]

      if entry then
        if entry.flags.ambiguous or (entry.tenant and entry.tenant ~= tenant) then
          return nil, false
        end

        named = named or entry.tenant ~= nil
        account = account or entry.account
      end
    end

    if case.login then
      -- A credential that the directory gives to the tenant is its own word
      if not named and case.login.mailbox and foreign(mailbox_walk(case.login.mailbox, entries)) then
        return nil, false
      end

      account = account or case.login.account
    end

    return account, false
  end

  return nil, false
end

local function decide_asserted(case, entries, tenant, source)
  local evidence = { rule = 'asserted', layers = {} }
  local result = {
    status = 'resolved',
    tenant = tenant,
    source = source,
    flags = { 'authoritative' },
  }

  if not case.directory then
    result.account = case.asserted_account or case.implicit_account

    return result, evidence
  end

  local key = 't:' .. tenant
  local entry = entries[key]

  evidence.key = key

  if entry and entry.flags.ambiguous then
    evidence.why = string.format('the entry of `%s` is ambiguous', key)

    return { status = 'ambiguous' }, evidence
  elseif not entry and case.verify_tenant then
    evidence.why = string.format('the asserted tenant is not in the directory (`%s`)', key)

    return { status = 'ambiguous' }, evidence
  end

  if entry then
    add_layer(evidence, 't', key, entry)

    if entry.flags.disabled then
      result.flags[#result.flags + 1] = 'disabled'
    end
  end

  if case.asserted_account then
    result.account = case.asserted_account
  else
    local account, multi = derived_account(case, entries, tenant)

    result.account = account

    if multi then
      result.flags[#result.flags + 1] = 'multi_account'
    end
  end

  if sender_mismatch(case, entries, tenant, evidence) then
    result.flags[#result.flags + 1] = 'sender_mismatch'
  end

  return result, evidence
end

--[[[
-- @function lua_identity.precedence.decide(facts, entries)
-- Applies the rules: no task, no lookup, nothing but its arguments (and the
-- options of the canonicaliser when `facts` are not prepared yet).
-- @param {table} facts the facts, or the case that `prepare` has made of them
-- @param {table} entries what the directory has answered: entries by key, a key that is not found is not there
-- @return {table} the identity: `status`, `lane`, `source`, and where they apply `tenant`, `account`, `flags` (a list), `n_tenants`, `n_unowned`
-- @return {table} evidence: `rule` (`asserted`, `outbound`, `inbound`, `implicit`), `key` (the entry that has decided), `why` (a text for the log), `tenants` (ids, inbound), `sender_tenant` (the owner of the domain of the sender, with `sender_mismatch`), `layers` (the settings that came with the deciding entries: `{ kind, key, tenant, apply }`, never to be changed)
--]]
local function decide(facts, entries)
  local case = facts.prepared and facts or prepare(facts)
  local result, evidence

  entries = entries or {}

  local static, asserted = case.connector.tenant, case.asserted_tenant
  local claim = static or asserted

  if claim and not keys.valid_tenant(claim) then
    result = { status = 'ambiguous' }
    evidence = { rule = 'asserted', layers = {}, why = 'the asserted tenant is not valid' }
  elseif static and asserted and static ~= asserted then
    result = { status = 'ambiguous' }
    evidence = {
      rule = 'asserted',
      layers = {},
      why = 'the request asserts another tenant than its connector has',
    }
  elseif claim then
    result, evidence = decide_asserted(case, entries, claim, static and 'connector' or 'asserted')
  elseif not case.directory then
    result = {
      status = 'implicit',
      source = 'implicit',
      account = case.asserted_account or case.implicit_account,
    }
    evidence = { rule = 'implicit', layers = {} }
  elseif case.lane == 'outbound' then
    result, evidence = decide_outbound(case, entries)
  elseif case.lane == 'inbound' then
    result, evidence = decide_inbound(case, entries)
  else
    result = { status = 'unresolved' }
    evidence = { rule = 'none', layers = {}, why = 'the lane is not known' }
  end

  if result.status == 'resolved' then
    if case.asserted_account and result.account ~= case.asserted_account then
      -- A trusted source has told who the scan is for
      result.account = case.asserted_account

      -- The settings of a mailbox are for the scans of that mailbox: what
      -- the rules have found is another one, or none
      local kept = {}

      for _, layer in ipairs(evidence.layers) do
        if layer.kind ~= 'a' then
          kept[#kept + 1] = layer
        end
      end

      evidence.layers = kept

      if result.flags then
        for i, flag in ipairs(result.flags) do
          if flag == 'multi_account' then
            table.remove(result.flags, i)
            break
          end
        end
      end
    end
  elseif result.status ~= 'implicit' then
    result.tenant = nil
    result.account = nil
    result.flags = nil
    evidence.layers = {}
  end

  result.lane = case.lane
  result.source = result.source or 'none'

  return result, evidence
end

exports.decide = decide

return exports
