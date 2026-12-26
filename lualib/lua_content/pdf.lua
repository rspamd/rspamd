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

--[[[
-- @module lua_content/pdf
-- This module contains some heuristics for PDF files
--]]

local rspamd_trie = require "rspamd_trie"
local rspamd_util = require "rspamd_util"
local rspamd_text = require "rspamd_text"
local rspamd_url = require "rspamd_url"
local rspamd_pdf_text = require "rspamd_pdf_text"
local bit = require "bit"
local N = "lua_content"
local lua_util = require "lua_util"
local rspamd_regexp = require "rspamd_regexp"
local lpeg = require "lpeg"
local pdf_patterns = {
  trailer = {
    patterns = {
      [=[[\r\n]trailer[\s<]]=]
    }
  },
  suspicious = {
    patterns = {
      [[netsh\s]],
      [[echo\s]],
      [=[\/[A-Za-z]*#[0-9A-Fa-f]{2}[#A-Za-z<>/\s]]=], -- Hex encode obfuscation
    }
  },
  start_object = {
    patterns = {
      -- Objects are separated by any white space, not only by a line end, and
      -- whatever starts the object can follow the keyword at once
      -- The CRLF alternative is for the regexp fallback of the matcher, which
      -- never starts a match between the two bytes of a line end
      [=[(?:\r\n|[\s\0>\]])\d+\s+\d+\s+obj\b]=]
    }
  },
  end_object = {
    patterns = {
      [=[endobj\b]=]
    }
  },
  start_stream = {
    patterns = {
      -- Blanks before the line end are skipped by readers
      [=[>\s*stream[ \t\f\0]*[\r\n]]=],
    }
  },
  end_stream = {
    patterns = {
      [=[endstream\b]=]
    }
  }
}

local pdf_cmap_patterns = {
  start = {
    patterns = {
      [[\d\s+beginbfchar\s]],
      [[\d\s+beginbfrange\s]]
    }
  },
  stop = {
    patterns = {
      [[\sendbfrange\b]],
      [[\sendbchar\b]]
    }
  }
}

-- index[n] ->
--  t[1] - pattern,
--  t[2] - key in patterns table,
--  t[3] - value in patterns table
--  t[4] - local pattern index
local pdf_indexes = {}
local pdf_cmap_indexes = {}

local pdf_trie
local pdf_cmap_trie

local exports = {}

local config = {
  -- What inflate has really been returning: the old limit was only tested once
  -- the buffer was full, so it doubled past itself and let ~1Mb through. The
  -- binding enforces the limit exactly now, so the knob states the ceiling that
  -- streams have been decoded under for years
  max_extraction_size = 1024 * 1024,
  -- What a grammar is run over. The work is linear, so this bounds a single
  -- object and not the file: a dictionary padded past it is not looked at
  max_processing_size = 256 * 1024,
  text_extraction = true,
  url_extraction = true,
  enabled = true,
  js_fuzzy = true, -- Generate fuzzy hashes from PDF javascripts
  min_js_fuzzy = 256, -- Minimum size of js to be considered as a fuzzy
  openaction_fuzzy_only = false, -- Generate fuzzy from all scripts
  max_pdf_objects = 10000, -- Maximum number of objects to be considered
  min_obj_content_size = 32, -- Skip objects smaller than this (evasion padding)
  max_total_pdf_objects = 50000, -- Hard ceiling on stored objects, including ObjStm members
  max_pattern_matches = 50000, -- Hard ceiling on marker occurrences collected per processor
  max_extracted_text_size = 2 * 1024 * 1024, -- Cumulative budget for text taken out of content streams
  max_stream_filters = 4, -- Maximum number of filters applied to a single stream
  max_decoded_size = 32 * 1024 * 1024, -- Cumulative budget for the output of stream filters
  max_cmap_size = 4 * 1024 * 1024, -- Cumulative budget for the ToUnicode cmaps that are parsed
  max_pdf_trailer = 10 * 1024 * 1024, -- Maximum trailer size (to avoid abuse)
  max_pdf_trailer_lines = 100, -- Maximum number of lines in pdf trailer
  max_pdf_trailer_line = 16 * 1024, -- Maximum bytes examined in a single trailer line
  pdf_process_timeout = 2.0, -- Timeout in seconds for processing of one file
  -- Time in seconds for all the files of a message, two times the one for a file
  -- if it is not set. If they need more together, each file has an equal part of
  -- it, and what a file does not need is for the others
  pdf_message_timeout = nil,
  -- The text of all the files of a message, and the memory for what is parsed of them.
  -- If there is more, each file can still have an equal part of that size of the text,
  -- and the files that have the most in the memory end first
  max_message_text_size = 16 * 1024 * 1024,
  max_message_memory = 256 * 1024 * 1024,
  text_quality_threshold = 0.4, -- Minimum confidence to accept extracted text
  text_quality_min_length = 10, -- Minimum text length to apply quality filtering
  text_quality_enabled = true, -- Enable text quality filtering
}

-- Used to process patterns found in PDF
-- positions for functional processors should be a iter/table from trie matcher in form
---- [{n1, pat_idx1}, ... {nn, pat_idxn}] where
---- pat_idxn is pattern index and n1 ... nn are match positions
local processors = {}
-- PDF objects outer grammar in LPEG style (performing table captures)
local pdf_outer_grammar
local pdf_first_grammar
local pdf_text_grammar
local pdf_broken_text_grammar

-- Used to match objects
local object_re = rspamd_regexp.create_cached([=[/(\d+)\s+(\d+)\s+obj\s*/]=])

local function config_module()
  local opts = rspamd_config:get_all_opt('lua_content')

  if opts and opts.pdf then
    config = lua_util.override_defaults(config, opts.pdf)
  end
end

local function compile_tries()
  local default_compile_flags = bit.bor(rspamd_trie.flags.re,
      rspamd_trie.flags.dot_all,
      rspamd_trie.flags.no_start)
  local function compile_pats(patterns, indexes, compile_flags)
    local strs = {}
    for what, data in pairs(patterns) do
      for i, pat in ipairs(data.patterns) do
        strs[#strs + 1] = pat
        indexes[#indexes + 1] = { what, data, pat, i }
      end
    end

    return rspamd_trie.create(strs, compile_flags or default_compile_flags)
  end

  if not pdf_trie then
    pdf_trie = compile_pats(pdf_patterns, pdf_indexes)
  end
  if not pdf_cmap_trie then
    pdf_cmap_trie = compile_pats(pdf_cmap_patterns, pdf_cmap_indexes)
  end
end

-- Marks a table that is an indirect reference. It is a value that no content
-- of a file can produce: a string would be forged by an array of strings
local pdf_ref_marker = {}

-- Marks a table that is an object of the document, as opposed to a dictionary
-- or an array that is written in place. What is known about an object is kept
-- in its fields (`dict`, `stream`, `major`, ...), and a dictionary of the file
-- can have keys of the same names: only the mark tells one from the other, as
-- the keys of a parsed dictionary are strings
local pdf_obj_marker = {}

local function is_pdf_object(elt)
  return type(elt) == 'table' and elt[pdf_obj_marker] == true
end

-- The dictionary (or the array) that a value stands for: the one of an
-- object, or the value itself when it is written in place
local function dict_of(elt)
  if is_pdf_object(elt) then
    return type(elt.dict) == 'table' and elt.dict or {}
  end

  return elt
end

local function generic_grammar_elts()
  local P = lpeg.P
  local R = lpeg.R
  local S = lpeg.S
  local V = lpeg.V
  local C = lpeg.C
  local D = R '09' -- Digits

  local grammar_elts = {}

  -- Helper functions
  local function pdf_hexstring_unescape(s)
    -- White space is allowed between the digits
    -- (`%z` is not a class in Lua 5.2 and later: all that is not a digit goes)
    if s:find('%X') then
      s = s:gsub('%X', '')
    end
    if #s % 2 == 1 then
      -- The last digit of an odd run stands for a high nibble
      s = s .. '0'
    end

    return (lua_util.unhex(s))
  end

  local simple_escapes = {
    n = '\n', r = '\r', t = '\t', b = '\b', f = '\f',
    -- A backslash at the end of a line continues the string
    ['\n'] = '', ['\r'] = '',
  }

  local function pdf_string_unescape(s)
    if not s:find('\\', 1, true) then
      return s
    end

    if s:find('\\\r\n', 1, true) then
      s = s:gsub('\\\r\n', '')
    end

    -- One pass, so that an escaped backslash is not read again: a backslash,
    -- the character after it and up to two more digits of an octal code
    return (s:gsub('\\(.?)([0-7]?[0-7]?)', function(c, more)
      if c:find('^[0-7]$') then
        -- A value over 255 loses its high order bits, as in a reader
        return string.char(tonumber(c .. more, 8) % 256)
      end

      -- A backslash before any other character is dropped
      return (simple_escapes[c] or c) .. more
    end))
  end

  local function pdf_id_unescape(s)
    if not s:find('#', 1, true) then
      return s
    end

    return (s:gsub('#(%x%x)', function(cc)
      return string.char(tonumber(cc, 16))
    end))
  end

  local delim = S '()<>[]{}/%'
  grammar_elts.ws = S '\0 \r\n\t\f'
  local hex = R 'af' + R 'AF' + D
  -- Comments.
  local eol = P '\r\n' + '\n'
  local line = (1 - S '\r\n\f') ^ 0 * eol ^ -1
  grammar_elts.comment = P '%' * line

  -- Numbers.
  local sign = S '+-' ^ -1
  local decimal = D ^ 1
  local float = D ^ 1 * P '.' * D ^ 0 + P '.' * D ^ 1
  -- The same without a value
  grammar_elts.numeral = sign * (float + decimal)
  grammar_elts.number = C(grammar_elts.numeral) / tonumber

  -- String. Balanced brackets are a part of it, to any depth. Where it ends is
  -- found first, and what is inside is taken as a whole: the strings that it
  -- seems to have inside are not strings
  local plain = ((1 - S '()\\') ^ 1 + P '\\' * 1) ^ 0
  local balanced = P { '(' * ((1 - S '()\\') ^ 1 + P '\\' * 1 + V(1)) ^ 0 * ')' }
  local inside = plain * (balanced * plain) ^ 0 * lpeg.Cp()

  -- Gives the position of the bracket that closes the string, from the first
  -- bracket inside of it
  local function skip_brackets(s, pos)
    local ok, last = pcall(inside.match, inside, s, pos)

    if ok then
      return last
    end

    -- More levels than the matcher can follow: count them
    local rest = type(s) == 'string' and s:sub(pos) or tostring(s:span(pos))
    local depth = 0
    local i = 1

    while i <= #rest do
      local c = rest:byte(i)

      if c == 92 then
        -- A backslash and the byte after it
        i = i + 1
      elseif c == 40 then
        depth = depth + 1
      elseif c == 41 then
        if depth == 0 then
          return pos + i - 1
        end

        depth = depth - 1
      end

      i = i + 1
    end

    return nil
  end

  local content = plain * (#P '(' * P(skip_brackets)) ^ -1
  -- Most of the strings have neither brackets nor escapes inside
  grammar_elts.str = '(' * C((1 - S '()\\') ^ 0) * ')' + '(' * C(content) / pdf_string_unescape * ')'
  -- The same without a value
  grammar_elts.literal = '(' * content * ')'

  grammar_elts.hexstr = P { "<" * C((hex + grammar_elts.ws) ^ 0) / pdf_hexstring_unescape * ">" }

  -- Identifier
  local regular = 1 - (delim + grammar_elts.ws)
  -- The empty name is a valid one
  grammar_elts.id = P { '/' * C(regular ^ 0) / pdf_id_unescape }

  -- Booleans (who care about them?) and null. Any other bare word is not a
  -- part of the syntax, but it must not cost the dictionary around it
  grammar_elts.regular = regular
  grammar_elts.boolean = C((P("true") + P("false") + P("null")) * -regular)
  grammar_elts.keyword = C(regular ^ 1)

  -- Stupid references: any white space separates the parts
  grammar_elts.ref = lpeg.Ct { lpeg.Cc(pdf_ref_marker) * C(D ^ 1) * grammar_elts.ws ^ 1 *
      C(D ^ 1) * grammar_elts.ws ^ 1 * "R" * -regular }

  return grammar_elts
end


-- The dictionaries with the key `URI` in the first value that an outer grammar reads:
-- the search for URLs needs no walk over all the values then
local uri_dicts = {}
local is_first_value = true

local function set_dict_value(dict, key, value)
  if key == 'URI' and dict.URI == nil and is_first_value then
    uri_dicts[#uri_dicts + 1] = dict
  end

  dict[key] = value

  return dict
end

local function first_value_done()
  is_first_value = false
end

-- The values with brackets around them that are read already, for a grammar whose input
-- is a part of a stream. `ends` has the positions after them by their first positions, or
-- false for what cannot be read, `base` is where the input starts, and `skipped` is the
-- number of bytes that were not read again
local no_known_values = { base = 0, skipped = 0, ends = {}, values = {} }
local known_values = no_known_values

-- `pos` is after the first byte of the value here
local function skip_known_value(_, pos)
  local known = known_values
  local after = known.ends[known.base + pos - 1]

  if not after then
    return false
  end

  known.skipped = known.skipped + after - known.base - pos

  return after - known.base
end

local function is_not_known(_, pos)
  return known_values.ends[known_values.base + pos] == nil
end

local function get_known_value(pos)
  return known_values.values[known_values.base + pos]
end

-- Runs one of the outer grammars. Gives what `pcall` gives, and the dictionaries before
-- that, if there are any
local function match_outer_grammar(grammar, input)
  uri_dicts, is_first_value = {}, true

  local ok, value, after = pcall(grammar.match, grammar, input)

  return ok and #uri_dicts > 0 and uri_dicts or nil, ok, value, after
end

-- Generates the grammars to parse outer elements (external objects in PDF
-- notation): all the elements of the input, and only the first one, with the
-- position after it. The second one takes the values that are read already
local function gen_outer_grammar()
  local V = lpeg.V
  local gen = generic_grammar_elts()
  -- A comment is white space wherever it stands, between a key and its value
  -- as well
  local sp = (gen.ws + gen.comment) ^ 0

  local rules = {
    EXPR = sp * (V("ELT") * (lpeg.P(true) / first_value_done) * V("ELT") ^ 0) ^ -1 * gen.ws ^ 0,
    FIRST = sp * V("ELT") * lpeg.Cp(),
    ELT = V("ARRAY") + V("DICT") + V("ATOM"),
    ATOM = gen.ws ^ 0 * (gen.comment + gen.boolean + gen.ref +
        gen.number * -gen.regular + V("STRING") + gen.id + gen.keyword) * gen.ws ^ 0,
    DICT = "<<" * sp * lpeg.Cf(lpeg.Ct("") * V("KV_PAIR") ^ 0, set_dict_value) * sp * ">>",
    KV_PAIR = lpeg.Cg(gen.id * sp * V("ELT") * sp),
    ARRAY = "[" * gen.ws ^ 0 * lpeg.Ct(V("ELT") ^ 0) * gen.ws ^ 0 * "]",
    STRING = lpeg.P { gen.str + gen.hexstr },
  }

  rules[1] = "EXPR"
  local all = lpeg.P(rules)
  local known = lpeg.Cp() * lpeg.Cmt(1, skip_known_value) / get_known_value
  local not_known = lpeg.Cmt(true, is_not_known)

  rules[1] = "FIRST"

  for name, start in pairs({ ARRAY = "[", DICT = "<<", STRING = lpeg.S("(<") - "<<" }) do
    rules[name] = #lpeg.P(start) * (known + not_known * rules[name])
  end

  return all, lpeg.P(rules)
end

-- Calculate text quality confidence score using UTF-8 aware analysis
-- Returns a score between 0.0 (garbage) and 1.0 (high quality text)
local function calculate_text_confidence(text)
  if not text or #text < config.text_quality_min_length then
    return 1.0 -- Don't filter short text
  end

  local stats = rspamd_util.get_text_quality(text)
  if not stats or stats.total == 0 then
    return 0.0
  end

  local score = 0.0
  local non_ws = stats.total - stats.spaces

  -- Printable ratio (weight: 0.25) - target > 0.95
  local printable_ratio = stats.printable / stats.total
  score = score + math.min(printable_ratio / 0.95, 1.0) * 0.25

  -- Letter ratio (weight: 0.20) - target > 0.6
  local letter_ratio = 0
  if non_ws > 0 then
    letter_ratio = stats.letters / non_ws
  end
  score = score + math.min(letter_ratio / 0.6, 1.0) * 0.20

  -- Word ratio (weight: 0.25) - target > 0.7
  local word_ratio = 0
  if non_ws > 0 then
    word_ratio = stats.word_chars / non_ws
  end
  score = score + math.min(word_ratio / 0.7, 1.0) * 0.25

  -- Average word length (weight: 0.15) - ideal: 3-10
  local avg_word_len = 0
  if stats.words > 0 then
    avg_word_len = stats.word_chars / stats.words
  end
  local word_len_score = 0
  if avg_word_len >= 3 and avg_word_len <= 10 then
    word_len_score = 1.0
  elseif avg_word_len >= 2 and avg_word_len < 3 then
    word_len_score = 0.7
  elseif avg_word_len > 10 and avg_word_len <= 15 then
    word_len_score = 0.5
  else
    word_len_score = 0.2
  end
  score = score + word_len_score * 0.15

  -- Space ratio (weight: 0.15) - ideal: 0.08-0.25
  local space_ratio = stats.spaces / stats.total
  local space_score = 0
  if space_ratio >= 0.08 and space_ratio <= 0.25 then
    space_score = 1.0
  elseif space_ratio > 0.25 and space_ratio <= 0.4 then
    space_score = 0.6
  elseif space_ratio > 0 and space_ratio < 0.08 then
    space_score = 0.5
  else
    space_score = 0.2
  end
  score = score + space_score * 0.15

  return score
end

-- Bytes that are white space
local ws_bytes = { [0] = true, [9] = true, [10] = true, [12] = true, [13] = true, [32] = true }
-- Bytes that an array or a dictionary can have inside only as a part of
-- something: `(`, `)`, `<`, `>`, `[`, `]`, `{`, `}`, and `%` that starts a comment
local bracket_bytes = {
  [40] = true, [41] = true, [60] = true, [62] = true, [91] = true, [93] = true,
  [123] = true, [125] = true, [37] = true,
}
local hex_bytes = {}

for c in ('0123456789abcdefABCDEF'):gmatch('.') do
  hex_bytes[c:byte()] = true
end

-- The brackets of a content stream where some of them are never closed.
--
-- A bracket that is not closed says nothing about what is after it, so it is
-- skipped as one byte that means nothing. That it is not closed is known at the
-- end of the stream only, and the way to the end is not taken again for each
-- bracket: one pass finds all the strings, and what ends the reading of an array
-- ends it for all the arrays and dictionaries around that place. What is taken as
-- closed, and where it ends, is the same as in the grammar of the content.
local function open_brackets(input)
  local byte = string.byte
  local data = tostring(input)
  local len = #data
  -- Where the strings after the first one that is not closed start and end. The
  -- strings inside of them are not listed
  local first_open
  local starts, ends, nstrings, last = {}, {}, 0, 0
  -- Arrays and dictionaries that are not closed, by their positions
  local not_closed = {}
  -- The data of an image can have brackets and comments that a walk over an array
  -- takes for its own, so one walk does not always tell about the arrays after the
  -- image. If too much is walked over again, only an array without other containers
  -- inside is taken as a whole, as it is where text is
  local work, max_work = 0, 8 * len + 65536
  local res = {}

  local function find_strings(pos)
    local open, nopen = {}, 0

    first_open, nstrings, last = pos, 0, 0
    work = work + len - pos

    local i = pos + 1

    while i <= len do
      local c = byte(data, i)

      if c == 92 then
        i = i + 1
      elseif c == 40 then
        nopen = nopen + 1
        open[nopen] = i
      elseif c == 41 and nopen > 0 then
        local start = open[nopen]
        nopen = nopen - 1

        while nstrings > 0 and starts[nstrings] > start do
          nstrings = nstrings - 1
        end

        nstrings = nstrings + 1
        starts[nstrings], ends[nstrings] = start, i
      end

      i = i + 1
    end
  end

  -- Gives the position after the string that starts at `pos`, if it is closed
  local function string_end(pos)
    if first_open and pos >= first_open then
      -- The places that are asked for are close to each other
      while last < nstrings and starts[last + 1] <= pos do
        last = last + 1
      end

      while last > 0 and starts[last] > pos do
        last = last - 1
      end

      if last == 0 or ends[last] < pos then
        return nil
      elseif starts[last] == pos then
        return ends[last] + 1
      end
      -- It starts inside of another string, and ends there too
    end

    local depth = 0
    local i = pos

    while i <= len do
      local c = byte(data, i)

      if c == 92 then
        i = i + 1
      elseif c == 40 then
        depth = depth + 1
      elseif c == 41 then
        depth = depth - 1

        if depth == 0 then
          return i + 1
        end
      end

      i = i + 1
    end

    find_strings(pos)

    return nil
  end

  -- The same for an array or a dictionary. `open` has the ones that it is walked
  -- through at the moment
  local open = {}

  local function container_end(pos)
    local nopen = 0
    local i = pos

    res.simple_only = work > max_work

    while i <= len do
      local c = byte(data, i)

      if not bracket_bytes[c] then
        if res.simple_only and not ws_bytes[c] and (c < 43 or c > 57 or c == 47) then
          -- Not a number
          break
        end

        i = i + 1
      elseif c == 40 then
        local after = string_end(i)

        if not after then
          break
        end

        i = after
      elseif c == 37 then
        repeat
          i = i + 1
          c = byte(data, i)
        until not c or c == 10 or c == 13 or c == 12
      elseif c == 91 or (c == 60 and byte(data, i + 1) == 60) then
        if res.simple_only and (nopen > 0 or c == 60) then
          break
        end

        nopen = nopen + 1
        open[nopen] = i
        i = i + (c == 91 and 1 or 2)
      elseif c == 60 then
        local after = i + 1

        while hex_bytes[byte(data, after)] or ws_bytes[byte(data, after)] do
          after = after + 1
        end

        if byte(data, after) ~= 62 then
          break
        end

        i = after + 1
      elseif (c == 93 and byte(data, open[nopen]) == 91) or
          (c == 62 and byte(data, i + 1) == 62 and byte(data, open[nopen]) == 60) then
        nopen = nopen - 1
        i = i + (c == 93 and 1 or 2)

        if nopen == 0 then
          return i
        end
      else
        break
      end
    end

    -- All that is open here is not closed
    for n = 1, nopen do
      not_closed[open[n]] = true
    end

    work = work + i - pos

    return nil
  end

  -- Gives the position after the brackets that are not closed, from `pos` on, and
  -- after the strings between them that no operator shows. If there is nothing to
  -- skip, the bracket at `pos` is closed
  function res.skip(pos)
    local i = pos

    while i ~= res.closed_pos do
      local c = byte(data, i)
      local after

      if c == 40 then
        after = string_end(i)

        if after then
          while ws_bytes[byte(data, after)] do
            after = after + 1
          end

          local op = byte(data, after)

          -- `Tj`, `'` or `"` can be there, or a comment before it
          if not op or op == 84 or op == 39 or op == 34 or op == 37 then
            res.closed_pos = i
            break
          end
        end
      elseif c == 91 or (c == 60 and byte(data, i + 1) == 60) then
        after = not not_closed[i] and container_end(i)

        if after then
          res.closed_pos, res.closed_end = i, after
          break
        end
      elseif not ws_bytes[c] then
        break
      end

      i = after or i + 1
    end

    return i > pos and i
  end

  return res
end

-- Marks the start of a text object in the instructions of a content stream
local text_object_start = { '%bt%' }

-- Generates a grammar that reads a content stream as a whole.
--
-- A content stream is a flat sequence of operands followed by an operator.
-- The operators that draw or place text are turned into instructions, and
-- everything else is walked over: an operator that is not known here, the
-- operands of a graphics operator, an inline image, marked content. Nothing
-- of that may stop the reading, as the text after it is as visible as the
-- text before it.
--
-- One match reads up to a few thousand operators, so that there is a place to
-- look at the clock, and the position where it ends is the last value returned.
-- It ends early only at a string, an array, a dictionary or an inline image that
-- is never closed, which is where a reader loses the rest of the stream too.
--
-- The rest of such a stream is read by another grammar, the one for `broken`
-- streams. It takes the brackets of the stream as an extra argument, see above.
local function gen_text_grammar(broken)
  local V = lpeg.V
  local P = lpeg.P
  local R = lpeg.R
  local S = lpeg.S
  local C = lpeg.C
  local Cc = lpeg.Cc
  local Ct = lpeg.Ct
  local gen = generic_grammar_elts()
  local regular = gen.regular
  -- A comment is white space
  local sp = (gen.ws + gen.comment) ^ 0
  local sp1 = (gen.ws + gen.comment) ^ 1
  local op_end = -regular

  -- What is known about a broken stream
  local Cmt = lpeg.Cmt
  local state = lpeg.Carg(1)

  -- Tokens that are walked over without a capture
  local num = S '+-' ^ -1 * (R '09' ^ 1 * (P '.' * R '09' ^ 0) ^ -1 + P '.' * R '09' ^ 1) * op_end
  local name = P '/' * regular ^ 0
  local hexstring = P '<' * (R '09' + R 'af' + R 'AF' + gen.ws) ^ 0 * P '>'
  local keyword = regular ^ 1
  local operand

  if broken then
    -- An array or a dictionary: it is known that it is closed, and where
    operand = num + gen.literal + hexstring + name + #S '[<' * Cmt(state, function(_, pos, st)
      return pos == st.closed_pos and st.closed_end
    end)
  else
    operand = P {
      'ARG';
      ARG = num + gen.literal + V 'DICT' + hexstring + name + V 'ARRAY',
      ELT = V 'ARG' + keyword,
      ARRAY = '[' * sp * (V 'ELT' * sp) ^ 0 * ']',
      -- Keys and values alike: there is no need to pair them to walk over
      DICT = '<<' * sp * (V 'ELT' * sp) ^ 0 * '>>',
    }
  end

  -- The data of an inline image is binary and ends at `EI` between white space
  local image_start = P 'BI' * op_end
  local inline_image = image_start *
      (1 - (gen.ws * P 'EI' * (gen.ws + -P(1)))) ^ 0 * gen.ws * P 'EI'

  if broken then
    -- If there is no end after one image, there is none after the next ones
    inline_image = #image_start * (Cmt(state, function(_, _, st)
      return not st.no_image_end
    end) * inline_image + Cmt(state, function(_, _, st)
      st.no_image_end = true

      return false
    end))
  end

  local operator = (R 'az' + R 'AZ' + S '*\'"') ^ 1 - image_start

  -- Text operators cannot be decoded here: the meaning of a character code
  -- depends on the font that is current at this point in the stream, which
  -- only the replay knows. So emit an instruction and let the decoder run
  -- once per page, over one buffer.
  local function text_op_handler(t, op)
    -- The pieces of a TJ array stay apart: its numbers are positioning
    -- adjustments, not character codes, so a word gap must not be spliced into
    -- the code stream. A multi byte code would lose its framing from that
    -- point on. `false` marks a gap for the replay to add structurally.
    local pieces = {}

    for _, chunk in ipairs(t) do
      if type(chunk) == 'string' and #chunk > 0 then
        pieces[#pieces + 1] = chunk
      elseif type(chunk) == 'number' and chunk < -200 then
        pieces[#pieces + 1] = false
      end
    end

    if #pieces == 0 then
      if op == "'" or op == '"' then
        return '\n'
      end

      return
    end

    return {
      '%text%',
      pieces,
      op == "'" or op == '"',
    }
  end

  -- The operators that take numbers only: where the text goes and how it is
  -- painted. The operands are the last numbers before the operator
  local function number_op_handler(t)
    local n = #t - 1
    local op = t[n + 1]

    if op == 'Td' or op == 'TD' then
      if n >= 2 then
        return { '%move%', t[n - 1], t[n] }
      end
    elseif op == 'Tm' then
      if n >= 6 then
        return { '%matrix%', t[n - 5], t[n - 4], t[n - 1], t[n] }
      end
    elseif op == 'Tr' then
      if n >= 1 then
        return { '%mode%', t[n] }
      end
    end
  end

  local text_op = sp * C(P 'Tj' + P 'TJ' + S '\'"') * op_end
  -- The values are taken only if the operator is there: any array can start in
  -- the same way, and it can have any number of elements
  local text_array = #('[' * sp * ((gen.numeral + gen.literal + hexstring) * sp) ^ 0 * ']' * text_op) *
      '[' * sp * Ct(((gen.number + gen.str + gen.hexstr) * sp) ^ 0) * ']'
  local text = ((Ct(gen.str + gen.hexstr) + text_array) * text_op) / text_op_handler
  -- The font name is kept: it selects the encoding for the text that follows,
  -- and the size is the measure of the moves between the pieces of text
  local font = Ct(Cc '%font%' * gen.id * sp1 * gen.number) * sp1 * P 'Tf' * op_end
  local form = Ct(Cc '%do%' * gen.id) * sp1 * P 'Do' * op_end
  -- Six operands at most, and the numbers before them are skipped. There can be
  -- any number of them, so the values are taken only if the operator is there
  local operand_number = gen.numeral * sp1
  local six_numbers = operand_number * operand_number * operand_number *
      operand_number * operand_number * operand_number
  local number_op_name = C(P 'Td' + P 'TD' + P 'Tm' + P 'Tr') * op_end
  local last_numbers = Ct(gen.number * sp1 * (gen.number * sp1) ^ -5 * number_op_name) / number_op_handler
  local number_op = last_numbers +
      #(six_numbers * operand_number ^ 1 * number_op_name) *
          (six_numbers * #six_numbers) ^ 0 * (operand_number * #six_numbers) ^ 0 * last_numbers
  local numbers = (num * sp) ^ 1
  -- Most of the numbers are for the operators that draw lines, and all the names
  -- above start with the same letter
  local other_numbers = numbers * -P 'T'
  -- Anything that starts no token. A bracket that is not closed ends the
  -- match, and so does an image without an end
  local junk = broken and P(1) or 1 - S '([<' - image_start
  -- Digits that are not a number, as in `12ab`. No token starts in the middle
  -- of them, so they are skipped together
  local digits = R '09' ^ 1

  local command = other_numbers + text + font + form + number_op + numbers +
      P 'BT' * op_end * Cc(text_object_start) +
      P 'ET' * op_end * Cc '\n' +
      P 'T*' * op_end * Cc '\n' +
      inline_image + operand + operator + digits + junk

  if broken then
    command = #S '([<' * Cmt(state, function(_, pos, st)
      return st.skip(pos)
    end) + command
  end

  -- 64 times 64 operators at most. Where the reading stops at something that is
  -- not closed must not be tried by each of the groups, so a group that ends in
  -- front of a bracket is the last one
  return P {
    'MANY';
    MANY = sp * Ct(V 'SOME' * (-(S '([<' + image_start) * V 'SOME') ^ -63 + -P(1)) * lpeg.Cp(),
    SOME = V 'COMMAND' * V 'COMMAND' ^ -63,
    COMMAND = command * sp,
  }
end


-- Arrays, dictionaries and the brackets of a string nest, and the matcher
-- gives up with an error at its default depth of a few hundred, which loses
-- what was read before it. Real files nest a few levels; this is the depth
-- that a file made to hit the limit has to reach
if lpeg.setmaxstack then
  lpeg.setmaxstack(8192)
end

-- Call immediately on require
compile_tries()
config_module()
pdf_outer_grammar, pdf_first_grammar = gen_outer_grammar()
pdf_text_grammar = gen_text_grammar()
pdf_broken_text_grammar = gen_text_grammar(true)

local function extract_text_data(specific)
  local res = {}

  -- In the order of the pages, which is not the order of the objects
  if specific.text_pages then
    for i, text in ipairs(specific.text_pages) do
      res[i] = tostring(text)
    end
  end

  return res
end

-- Generates index for major/minor pair. It is a string, as the numbers are what the
-- file says, and some of them can have the same place in a table
local function obj_ref(major, minor)
  return string.format('%.17g:%.17g', major, minor)
end

-- Sorts a list of numbers, or a list with the function `less` for its elements. The
-- time for it does not depend on the order that the list has before
local function sort_list(list, less)
  for i = 2, #list do
    local ordered

    if less then
      ordered = not less(list[i], list[i - 1])
    else
      ordered = list[i - 1] <= list[i]
    end

    if not ordered then
      for j = #list, 2, -1 do
        local k = math.random(j)
        list[j], list[k] = list[k], list[j]
      end

      table.sort(list, less)

      return
    end
  end
end

-- Return indirect object reference (if needed)
local function maybe_dereference_object(elt, pdf, task)
  if type(elt) == 'table' and elt[1] == pdf_ref_marker then
    local ref = obj_ref(elt[2], elt[3])

    if pdf.ref[ref] then
      -- No recursion!
      return pdf.ref[ref]
    else
      lua_util.debugm(N, task, 'cannot dereference %s:%s -> %s, no object',
          elt[2], elt[3], obj_ref(elt[2], elt[3]))
      return nil
    end
  end

  return elt
end

-- Adds `size` bytes, or what takes as much time, to the work that is done since the
-- last look at the clock. Returns true if it is time to look at it again
local function pdf_work_done(pdf, size)
  pdf.work = pdf.work + size

  if pdf.work < 65536 then
    return false
  end

  pdf.work = 0

  return true
end

-- The time in seconds that is enough to read a byte of an object or of a content
-- stream, whatever it is
local max_byte_time = 2e-7

-- Forgets the data of the streams that are decoded. It is decoded once more if there
-- is a need
local function drop_decoded_streams(pdf)
  local decoded = pdf.decoded

  for i = #decoded, 1, -1 do
    local obj = decoded[i]
    pdf.decoded_size = pdf.decoded_size - obj.decoded_size
    obj.uncompressed = nil
    decoded[i] = nil
  end
end

-- Returns true if the deadline of this pdf has passed and remembers that. `size` is
-- the number of bytes that are read before the next look at the clock, if there
-- are many of them.
--
-- When there are other files in the message, a file whose time has ended waits
-- here while the others are parsed, and goes on if there is more time for it
local function pdf_deadline_exceeded(pdf, size)
  if not pdf.end_timestamp then
    return false
  end

  local now = rspamd_util.get_ticks()

  if pdf.wait_for_time then
    local needed = (size or 0) * max_byte_time

    if now + needed < pdf.end_timestamp then
      return false
    end

    drop_decoded_streams(pdf)

    local time = pdf.wait_for_time(needed, pdf.kept_size)
    local waited = rspamd_util.get_ticks() - now

    -- The time of the other files is not the time of this one
    now = now + waited
    pdf.start_timestamp = pdf.start_timestamp + waited

    if time then
      pdf.end_timestamp = now + time

      return false
    end

    -- There is no time left, and what is known has to do
    pdf.wait_for_time = nil
    pdf.end_timestamp = now
  end

  if now >= pdf.end_timestamp then
    pdf.timeout_processing = now - pdf.start_timestamp

    return true
  end

  return false
end

-- Apply PDF stream filter
local function apply_pdf_filter(input, filt)
  -- Validate input before processing
  if not input or #input == 0 then
    return nil
  end

  if filt == 'FlateDecode' or filt == 'Fl' then
    -- The second value tells what is wrong with the data
    return (rspamd_util.inflate(input, config.max_extraction_size))
  elseif filt == 'ASCIIHexDecode' or filt == 'AHx' then
    if #input > config.max_extraction_size * 2 + 1024 then
      -- Cannot decode into what a stream is allowed to be
      return nil
    end
    -- The input is a text or a string, and only a string has `gsub`
    local to_decode = tostring(input)
    -- The data ends at `>`, and whatever is not a hex digit is skipped
    local eod = to_decode:find('>', 1, true)
    if eod then
      to_decode = to_decode:sub(1, eod - 1)
    end
    to_decode = to_decode:gsub('%X', '')
    if #to_decode % 2 == 1 then
      -- The last digit of an odd run stands for a high nibble
      to_decode = to_decode .. '0'
    end
    if #to_decode == 0 then
      return nil
    end
    return (lua_util.unhex(to_decode))
  elseif filt == 'ASCII85Decode' or filt == 'A85' then
    return rspamd_util.decode_ascii85(input, config.max_extraction_size)
  end

  return nil
end

-- Conditionally apply a pipeline of stream filters and return uncompressed data
local function maybe_apply_filter(dict, data, pdf, task)
  local uncompressed = data

  if dict.Filter then
    local filt = dict.Filter
    local filts = {}

    if type(filt) == 'string' then
      filts = { filt }
    elseif type(filt) == 'table' then
      filts = filt
    end

    -- Each filter of a chain is a full pass that allocates its output outside
    -- of what the collector accounts for, and a chain of stored deflate blocks
    -- costs a sender nothing: real files use one filter, or two for text
    -- armour over compression
    if #filts > config.max_stream_filters then
      pdf.flags.decode_limit = true
      return nil, string.format('too many filters: %d', #filts)
    end

    if dict.DecodeParms then
      -- The parameters are a dictionary, or an array with a dictionary per
      -- filter, and any of these can be an object of its own
      local decode_params = dict_of(maybe_dereference_object(dict.DecodeParms, pdf, task))

      if type(decode_params) == 'table' then
        local all_params = decode_params

        if decode_params[1] == nil then
          -- One dictionary for the only filter
          all_params = { decode_params }
        end

        for i = 1, math.min(#all_params, config.max_stream_filters) do
          local params = dict_of(maybe_dereference_object(all_params[i], pdf, task))

          if type(params) == 'table' and params.Predictor then
            local predictor = maybe_dereference_object(params.Predictor, pdf, task)
            predictor = type(predictor) ~= 'table' and tonumber(predictor) or 1

            if predictor > 1 then
              pdf.flags.undecoded_streams = (pdf.flags.undecoded_streams or 0) + 1
              return nil, 'predictor exists: ' .. tostring(predictor)
            end
          end
        end
      end
    end

    for _, f in ipairs(filts) do
      if pdf.decoded_size >= config.max_decoded_size then
        pdf.flags.decode_limit = true
        return nil, 'decoded data limit is reached'
      end

      local next_uncompressed = apply_pdf_filter(uncompressed, f)

      if next_uncompressed then
        uncompressed = next_uncompressed
        -- Every stage is charged: the output of each one is allocated
        pdf.decoded_size = pdf.decoded_size + #next_uncompressed
      else
        pdf.flags.undecoded_streams = (pdf.flags.undecoded_streams or 0) + 1
        return nil, 'filter failed: ' .. tostring(f)
      end
    end
  end

  return uncompressed, nil
end

-- Conditionally extract stream data from object and attach it as obj.uncompressed
local function maybe_extract_object_stream(obj, pdf, task)
  if pdf.encrypted then
    -- TODO add decryption some day
    return nil
  end
  -- Only an object has a stream: a dictionary written in place that has a
  -- key of this name is not one
  if not is_pdf_object(obj) or not obj.stream then
    return nil
  end
  -- One stream is commonly shared: pages reference the same content, fonts
  -- reference the same cmap. Decoding is the expensive part of the pipeline, so
  -- the outcome is remembered here, failures included, and a file that
  -- references a bomb a thousand times only pays for it once
  if obj.uncompressed then
    return obj.uncompressed
  end
  if obj.stream_undecodable then
    return nil
  end
  -- Decoding is where the time goes, and the loops that lead here look at the
  -- clock once per many objects. A stream that is skipped for the lack of time
  -- is not marked as undecodable: that is not what it is
  if pdf_deadline_exceeded(pdf) then
    return nil
  end
  -- Defensive checks for stream structure
  if not obj.stream.data or not obj.stream.len then
    lua_util.debugm(N, task, 'malformed stream in object %s:%s',
        obj.major, obj.minor)
    obj.stream_undecodable = true
    return nil
  end
  local dict = obj.dict or {}
  local len = obj.stream.len
  if dict.Length then
    local decl_len = maybe_dereference_object(dict.Length, pdf, task)
    if decl_len then
      local nlen = type(decl_len) ~= 'table' and tonumber(decl_len)
      if nlen and nlen > 0 and nlen < len then
        -- The stream ends at `endstream`. A declared length is taken only if
        -- it ends there too, give or take the line end before the keyword:
        -- a reader that finds no keyword at the declared length looks for
        -- the keyword, so a short length would hide the rest of the data
        local honest = len - nlen <= 2

        if honest then
          for i = nlen + 1, len do
            local b = obj.stream.data:byte(i)

            if b ~= 13 and b ~= 10 then
              honest = false
              break
            end
          end
        end

        if honest then
          len = nlen
        else
          lua_util.debugm(N, task, 'object %s:%s declares a stream of %s bytes, but it has %s',
              obj.major, obj.minor, nlen, len)
        end
      end
    end
  end

  if len > 0 then
    -- Wrap stream extraction in pcall to handle malformed data
    local ret, real_stream = pcall(function()
      return obj.stream.data:span(1, len)
    end)
    if not ret or not real_stream then
      lua_util.debugm(N, task, 'cannot extract stream span from object %s:%s: %s',
          obj.major, obj.minor, real_stream)
      obj.stream_undecodable = true
      return nil
    end

    local decoded_before = pdf.decoded_size
    local uncompressed, filter_err = maybe_apply_filter(dict, real_stream, pdf, task)

    if uncompressed then
      obj.uncompressed = uncompressed
      obj.decoded_size = pdf.decoded_size - decoded_before
      pdf.decoded[#pdf.decoded + 1] = obj

      if obj.decoded_size >= 65536 then
        -- The collector does not know how much memory a text has
        collectgarbage('step', math.floor(obj.decoded_size / 1024))
      end

      lua_util.debugm(N, task, 'extracted object %s:%s: (%s -> %s)',
          obj.major, obj.minor, len, #uncompressed)
      return obj.uncompressed
    else
      lua_util.debugm(N, task, 'cannot extract object %s:%s; len = %s; filter = %s: %s',
          obj.major, obj.minor, len, dict.Filter, filter_err)
      obj.stream_undecodable = true
    end
  else
    lua_util.debugm(N, task, 'cannot extract object %s:%s; len = %s',
        obj.major, obj.minor, len)
    obj.stream_undecodable = true
  end
end

local dict_start_patt = lpeg.S('\0 \r\n\t\f') ^ 0 * lpeg.P('<<')
local bracket_start_patt = lpeg.S('\0 \r\n\t\f') ^ 0 * lpeg.S('<[(')

-- `parsed` is what the matcher has given for the object before, if it was called
local function parse_object_grammar(obj, task, pdf, parsed)
  -- Parse grammar
  local obj_dict_span
  if obj.stream then
    obj_dict_span = obj.data:span(1, obj.stream.start - obj.start)
  else
    obj_dict_span = obj.data
  end

  if obj_dict_span:len() < config.max_processing_size then
    local ret, obj_or_err

    if parsed then
      ret, obj_or_err = parsed.ok, parsed.value
      obj.uri_dicts = parsed.uri_dicts
    else
      obj.uri_dicts, ret, obj_or_err = match_outer_grammar(pdf_outer_grammar, obj_dict_span)
    end

    if ret then
      if type(obj_or_err) ~= 'table' and dict_start_patt:match(obj_dict_span) then
        -- An object may be a number or a string, but this one starts as a
        -- dictionary that the grammar could not read to its end
        pdf.flags.unparsed_objects = (pdf.flags.unparsed_objects or 0) + 1
      end

      if obj.stream then
        if type(obj_or_err) == 'table' then
          obj.dict = obj_or_err
        else
          obj.dict = {}
        end

        lua_util.debugm(N, task, 'stream object %s:%s is parsed to: %s',
            obj.major, obj.minor, obj_or_err)
      else
        -- Direct object
        if type(obj_or_err) == 'table' then
          obj.dict = obj_or_err
          obj.uncompressed = obj_or_err
          lua_util.debugm(N, task, 'direct object %s:%s is parsed to: %s',
              obj.major, obj.minor, obj_or_err)
          pdf.ref[obj_ref(obj.major, obj.minor)] = obj
        else
          lua_util.debugm(N, task, 'direct object %s:%s is parsed to raw data: %s',
              obj.major, obj.minor, obj_or_err)
          pdf.ref[obj_ref(obj.major, obj.minor)] = obj_or_err
          obj.dict = {}
          obj.uncompressed = obj_or_err
        end
      end
    else
      pdf.flags.unparsed_objects = (pdf.flags.unparsed_objects or 0) + 1
      lua_util.debugm(N, task, 'object %s:%s cannot be parsed: %s',
          obj.major, obj.minor, obj_or_err)
    end
  else
    pdf.flags.unparsed_objects = (pdf.flags.unparsed_objects or 0) + 1
    lua_util.debugm(N, task, 'object %s:%s cannot be parsed: too large %s',
        obj.major, obj.minor, obj_dict_span:len())
  end
end

-- Extracts font data and process /ToUnicode mappings
-- NYI in fact as cmap is ridiculously stupid and complicated
--[[
local function process_font(task, pdf, font, fname)
  local dict = font
  if font.dict then
    dict = font.dict
  end

  if type(dict) == 'table' and dict.ToUnicode then
    local cmap = maybe_dereference_object(dict.ToUnicode, pdf, task)

    if cmap and cmap.dict then
      maybe_extract_object_stream(cmap, pdf, task)
      lua_util.debugm(N, task, 'found cmap for font %s: %s',
          fname, cmap.uncompressed)
    end
  end
end
--]]

-- Forward declarations
local process_dict
local process_inline_action

-- This function processes javascript string and returns JS hash and JS rspamd_text
local function process_javascript(task, pdf, js, obj)
  local rspamd_cryptobox_hash = require "rspamd_cryptobox_hash"
  local source = js

  if source ~= nil and pdf.script_sources[source] then
    -- Any number of actions can run the same string or the same stream
    return pdf.script_sources[source]
  end

  if type(js) == 'string' then
    js = rspamd_text.fromstring(js):oneline()
  elseif type(js) == 'userdata' then
    -- This is the object's own decoded stream, which stays cached and readable
    -- for the rest of the run; without the explicit copy an owned buffer is
    -- compacted in place and every later reader gets the leftovers
    js = js:oneline(true)
  else
    return nil
  end

  local hash = rspamd_cryptobox_hash.create(js)
  local bin_hash = hash:bin()

  if not pdf.scripts then
    pdf.scripts = {}
  end

  if pdf.scripts[bin_hash] then
    -- Duplicate
    pdf.script_sources[source] = pdf.scripts[bin_hash]
    return pdf.scripts[bin_hash]
  end

  -- The text, and the stream that it is from
  pdf.kept_size = pdf.kept_size + 2 * #js

  local njs = {
    data = js,
    hash = hash:hex(),
    bin_hash = bin_hash,
    object = obj,
  }
  pdf.scripts[bin_hash] = njs
  pdf.script_sources[source] = njs
  return njs
end

-- Extract interesting stuff from /Action, e.g. javascript
local function process_action(task, pdf, obj)
  if not (obj.js or obj.launch) and (obj.dict and (obj.dict.JS or obj.dict.F or obj.dict.Win)) then
    local js = obj.dict.JS and maybe_dereference_object(obj.dict.JS, pdf, task)

    if js then
      if type(js) == 'table' then
        local extracted_js = maybe_extract_object_stream(js, pdf, task)

        if not extracted_js then
          lua_util.debugm(N, task, 'invalid type for JavaScript from %s:%s: %s',
              obj.major, obj.minor, js)
        else
          js = extracted_js
        end
      end

      js = process_javascript(task, pdf, js, obj)
      if js then
        obj.js = js
        lua_util.debugm(N, task, 'extracted javascript from %s:%s: %s',
            obj.major, obj.minor, obj.js.data)
      else
        lua_util.debugm(N, task, 'invalid type for JavaScript from %s:%s: %s',
            obj.major, obj.minor, js)
      end
    elseif obj.dict.S == 'Launch' and (obj.dict.F or obj.dict.Win) then
      -- The application is a file specification: a string, or a dictionary
      -- that names the file, also inside of the parameters for Windows
      local launch = maybe_dereference_object(obj.dict.F or obj.dict.Win, pdf, task)

      for _ = 1, 2 do
        if type(launch) == 'table' and launch[1] ~= pdf_ref_marker then
          local spec = dict_of(launch)
          launch = maybe_dereference_object(spec.F or spec.UF, pdf, task)
        end
      end

      if launch then
        local text = pdf.launch_sources[launch]

        if text then
          obj.launch = text
        elseif type(launch) == 'string' then
          obj.launch = rspamd_text.fromstring(launch):exclude_chars('%n%c')
        elseif type(launch) == 'userdata' then
          -- Same as the javascript above: an owned buffer is rewritten in place
          -- unless the copy is asked for, and this one is the cached stream
          obj.launch = launch:exclude_chars('%n%c', true)
        end

        if obj.launch then
          -- The same name or stream can be there for any number of actions
          pdf.launch_sources[launch] = obj.launch
          lua_util.debugm(N, task, 'extracted launch from %s:%s: %s',
              obj.major, obj.minor, obj.launch)
        else
          lua_util.debugm(N, task, 'invalid type for launch from %s:%s: %s',
              obj.major, obj.minor, launch)
        end
      end
    else

      lua_util.debugm(N, task, 'no JS attribute in action %s:%s',
          obj.major, obj.minor)
    end
  end
end

-- Extract interesting stuff from /Catalog, e.g. javascript in /OpenAction
local function process_catalog(task, pdf, obj)
  if obj.dict then
    if obj.dict.OpenAction then
      local action = maybe_dereference_object(obj.dict.OpenAction, pdf, task)

      if action and type(action) == 'table' and not is_pdf_object(action) then
        -- Written in place: a dictionary, or an array for a destination
        action = process_inline_action(task, pdf, obj, action, 1)
      end

      if action and type(action) == 'table' then
        -- This also processes action js (if not already processed)
        process_dict(task, pdf, action, action.dict)
        if action.js then
          lua_util.debugm(N, task, 'found openaction JS in %s:%s: %s',
              obj.major, obj.minor, action.js)
          pdf.openaction = action.js
          pdf.has_openaction = true
          action.js.object = obj
        elseif action.launch then
          lua_util.debugm(N, task, 'found openaction launch in %s:%s: %s',
              obj.major, obj.minor, action.launch)
          pdf.launch = action.launch
          pdf.has_openaction = true
        else
          lua_util.debugm(N, task, 'no JS in openaction %s:%s: %s',
              obj.major, obj.minor, action)
        end
      else
        lua_util.debugm(N, task, 'cannot find openaction %s:%s: %s -> %s',
            obj.major, obj.minor, obj.dict.OpenAction, action)
      end
    else
      lua_util.debugm(N, task, 'no openaction in catalog %s:%s',
          obj.major, obj.minor)
    end
  end
end

local function process_xref(task, pdf, obj)
  if obj.dict then
    if obj.dict.Encrypt then
      local encrypt = maybe_dereference_object(obj.dict.Encrypt, pdf, task)
      lua_util.debugm(N, task, 'found encrypt: %s in xref object %s:%s',
          encrypt, obj.major, obj.minor)
      pdf.encrypted = true
    end
  end
end

-- An action can be written in place, as a dictionary inside of the object
-- that triggers it, and not only as an object of its own: the catalog
-- (/OpenAction), a page or an annotation (/A), and the additional actions of
-- any of them (/AA, a dictionary of actions by event)
process_inline_action = function(task, pdf, obj, value, depth)
  local action = maybe_dereference_object(value, pdf, task)

  if type(action) ~= 'table' or action[1] == pdf_ref_marker then
    return nil
  end

  if is_pdf_object(action) then
    -- An object: the loop over the objects deals with it
    return action
  end

  if not action.S then
    return nil
  end

  -- Looks like an object for the code that processes actions
  local wrapper = {
    [pdf_obj_marker] = true,
    major = obj.major,
    minor = obj.minor,
    dict = action,
  }

  process_dict(task, pdf, wrapper, action)

  if action.Next and depth < 4 then
    -- A chain of actions: one or an array of them
    local next_action = maybe_dereference_object(action.Next, pdf, task)

    if type(next_action) == 'table' and not is_pdf_object(next_action) then
      if next_action.S then
        process_inline_action(task, pdf, obj, next_action, depth + 1)
      else
        for i = 1, math.min(#next_action, 16) do
          process_inline_action(task, pdf, obj, next_action[i], depth + 1)
        end
      end
    end
  end

  return wrapper
end

local function process_inline_actions(task, pdf, obj, dict)
  if dict.A then
    process_inline_action(task, pdf, obj, dict.A, 1)
  end

  local additional = dict.AA and maybe_dereference_object(dict.AA, pdf, task)

  if type(additional) == 'table' then
    additional = dict_of(additional)

    if pdf.seen_actions[additional] then
      -- Objects can share one dictionary, and all of its actions are known
      return
    end

    pdf.seen_actions[additional] = true

    local n = 0

    for _, v in pairs(additional) do
      n = n + 1
      if n > 32 then
        break
      end
      process_inline_action(task, pdf, obj, v, 1)
    end
  end
end

process_dict = function(task, pdf, obj, dict)
  if not obj.type and type(dict) == 'table' then
    if (dict.A or dict.AA) and not obj.inline_actions_done then
      obj.inline_actions_done = true
      process_inline_actions(task, pdf, obj, dict)
    end

    if dict.Type and type(dict.Type) == 'string' then
      -- Common stuff
      obj.type = dict.Type
    end

    if not obj.type then
      -- Defensive: check obj.dict exists before accessing its fields
      if obj.dict and type(obj.dict) == 'table' and obj.dict.S == 'Launch' and
          (obj.dict.F or obj.dict.Win) then
        -- An action without a type of its own, as the ones written in place
        obj.type = 'Action'
      elseif obj.dict and type(obj.dict) == 'table' and obj.dict.S and obj.dict.JS then
        obj.type = 'Javascript'
        lua_util.debugm(N, task, 'implicit type for JavaScript object %s:%s',
            obj.major, obj.minor)
      else
        lua_util.debugm(N, task, 'no type for %s:%s',
            obj.major, obj.minor)
        return
      end
    end

    lua_util.debugm(N, task, 'processed stream dictionary for object %s:%s -> %s',
        obj.major, obj.minor, obj.type)
    local contents = dict.Contents
    if contents and type(contents) == 'table' then
      if contents[1] == pdf_ref_marker then
        -- Single reference
        contents = { contents }
      end
      obj.contents = {}

      for _, c in ipairs(contents) do
        local cobj = maybe_dereference_object(c, pdf, task)
        if is_pdf_object(cobj) then
          obj.contents[#obj.contents + 1] = cobj
          -- Only a stream without a type of its own is content and nothing
          -- else. A reader takes no content from an object that is not a
          -- stream, so a page that names an action or a catalog here must not
          -- stop that object from being looked at
          if cobj.stream and not cobj.type and
              not (type(cobj.dict) == 'table' and cobj.dict.Type) then
            cobj.parent = obj
            cobj.type = 'content'
          end
        end
      end

      lua_util.debugm(N, task, 'found content objects for %s:%s -> %s',
          obj.major, obj.minor, #obj.contents)
    end

    local resources = dict.Resources
    if resources and type(resources) == 'table' then
      local res_ref = maybe_dereference_object(resources, pdf, task)

      if type(res_ref) ~= 'table' then
        lua_util.debugm(N, task, 'cannot parse resources from pdf: %s',
            resources)
        obj.resources = {}
      else
        -- An inline dictionary is the resources themselves, not an object
        obj.resources = dict_of(res_ref)
      end
    else
      -- Fucking pdf: we need to inherit from parent
      resources = {}
      if dict.Parent then
        local parent = maybe_dereference_object(dict.Parent, pdf, task)

        if is_pdf_object(parent) and parent.dict then
          if parent.resources then
            lua_util.debugm(N, task, 'propagated resources from %s:%s to %s:%s',
                parent.major, parent.minor, obj.major, obj.minor)
            resources = parent.resources
          end
        end
      end

      obj.resources = resources
    end

    lua_util.debugm(N, task, 'found resources for object %s:%s (%s): %s',
        obj.major, obj.minor, obj.type, obj.resources)

    if obj.type == 'Action' then
      process_action(task, pdf, obj)
    elseif obj.type == 'Catalog' then
      process_catalog(task, pdf, obj)
    elseif obj.type == 'XRef' then
      -- XRef stream instead of trailer from PDF 1.5 (thanks Adobe)
      process_xref(task, pdf, obj)
    elseif obj.type == 'Javascript' then
      local js = maybe_dereference_object(obj.dict.JS, pdf, task)

      if js then
        if type(js) == 'table' then
          local extracted_js = maybe_extract_object_stream(js, pdf, task)

          if not extracted_js then
            lua_util.debugm(N, task, 'invalid type for JavaScript from %s:%s: %s',
                obj.major, obj.minor, js)
          else
            js = extracted_js
          end
        end

        js = process_javascript(task, pdf, js, obj)
        if js then
          obj.js = js
          lua_util.debugm(N, task, 'extracted javascript from %s:%s: %s',
              obj.major, obj.minor, obj.js.data)
        else
          lua_util.debugm(N, task, 'invalid type for JavaScript from %s:%s: %s',
              obj.major, obj.minor, js)
        end
      end
    end
  end -- Already processed dict (obj.type is not empty)
end

-- This function is intended to unpack objects from ObjStm crappy structure
local compound_obj_grammar
-- Gives the position of a value after white space and comments
local value_start_patt
local function compound_obj_grammar_gen()
  if not compound_obj_grammar then
    local gen = generic_grammar_elts()
    compound_obj_grammar = gen.ws ^ 0 * (gen.comment * gen.ws ^ 1) ^ 0 *
        lpeg.Ct(lpeg.Ct(gen.number * gen.ws ^ 1 * gen.number * gen.ws ^ 0) ^ 1)
    value_start_patt = (gen.ws + gen.comment) ^ 0 * lpeg.Cp()
  end

  return compound_obj_grammar
end

-- Tells if what starts at `pos` can only end with a bracket
local function is_bracketed(data, pos)
  return bracket_start_patt:match(data, pos) ~= nil
end

-- Finds the values that start at the offsets `starts` of an object stream, which are in
-- order: gives the positions of their first bytes, after white space and comments, and
-- the positions after their last ones, or false for a bracket that is never closed.
--
-- What there is from some position on depends only on the bytes after it. So one pass
-- from the end of the stream to its start is enough for all the values, whatever of
-- them is inside of others
local function find_values(input, starts)
  local byte = string.byte
  local data = tostring(input)
  local first, last = {}, {}
  local nstart = #starts
  -- The brackets that close something: `)`, and then `]` and `>>` together. For each of
  -- them there is its position and what is known for the position after it
  local str_pos, str_closer, str_outer, nstr = {}, {}, {}, 0
  local pos, outer, npos = {}, {}, 0
  -- For the position after the current one: the closing bracket that comes first and is
  -- not of something that is opened after this position (by its number, 0 if there is
  -- none), when it is inside of a string and when it is not
  local in_str, in_any = 0, 0
  -- The same for the next position
  local in_str2, in_any2 = 0, 0
  -- The value after white space and comments: its first byte, and the end of it
  local value, value_end = #data + 1, false
  -- All of these for the end of the line
  local eol_any, eol_value, eol_end = 0, #data + 1, false
  -- Where a name, a number or a word that has the position in it ends
  local word_end = #data + 1
  -- The end of a string of hex digits that has the position in it, or false
  local hex_end, hex_any = false, 0

  for i = #data, 1, -1 do
    local c = byte(data, i)
    local cur_str, cur_any = in_str, in_any
    local is_word = false

    if ws_bytes[c] then
      if c == 10 or c == 13 or c == 12 then
        eol_any, eol_value, eol_end = cur_any, value, value_end
      end
    elseif c == 37 then
      cur_any, value, value_end = eol_any, eol_value, eol_end
      hex_end = false
    elseif not bracket_bytes[c] then
      value, value_end = i, word_end
      -- A slash starts a name, and is not inside of one
      is_word = c ~= 47

      if c == 92 then
        -- Inside of a string, the byte after it is not a bracket
        cur_str = in_str2
      end

      if not hex_bytes[c] then
        hex_end = false
      end
    else
      value, value_end = i, false

      if c == 40 then
        if in_str > 0 then
          value_end = str_pos[in_str] + 1
          cur_str, cur_any = str_outer[in_str], str_closer[in_str]
        else
          cur_any = 0
        end
      elseif c == 41 then
        nstr = nstr + 1
        str_pos[nstr], str_outer[nstr], str_closer[nstr] = i, in_str, in_any
        cur_str, cur_any = nstr, 0
      elseif c == 93 then
        npos = npos + 1
        pos[npos], outer[npos] = i, in_any
        cur_any = npos
      elseif c == 62 and byte(data, i + 1) == 62 then
        npos = npos + 1
        pos[npos], outer[npos] = i, in_any2
        cur_any = npos
      elseif c == 91 or (c == 60 and byte(data, i + 1) == 60) then
        local closer = c == 91 and in_any or in_any2
        cur_any = 0

        if closer > 0 and byte(data, pos[closer]) == c + 2 then
          value_end = pos[closer] + (c == 91 and 1 or 2)
          cur_any = outer[closer]
        end
      elseif c == 60 and hex_end then
        value_end, cur_any = hex_end, hex_any
      else
        cur_any = 0
      end

      if c == 62 then
        hex_end, hex_any = i + 1, in_any
      else
        hex_end = false
      end
    end

    if not is_word then
      word_end = i
    end

    in_str2, in_any2 = in_str, in_any
    in_str, in_any = cur_str, cur_any

    while nstart > 0 and starts[nstart] == i - 1 do
      first[nstart], last[nstart] = value, value_end
      nstart = nstart - 1
    end
  end

  return first, last
end

-- What is read of an object stream more than once for the members that are not before the
-- next one of the list, if they are inside of the strings or comments of others
local max_shared_size = 4 * 1024 * 1024
-- The memory in kilobytes that the members of an object stream can take in this case
local max_shared_memory = 256 * 1024

-- Reads the members of an object stream that the offset of another member cuts,
-- each of them up to its own end. `members` has what is known by their `starts`, and
-- `next_starts` has where the next pair of the list leads to.
--
-- Members can be inside of each other. The shortest ones are read first, and the ones
-- around them take their values, so the elements of arrays and dictionaries are read
-- once. A string or a comment can also have members inside, and it is read again for
-- each of them. The members that are before the next one of the list, as they normally
-- are, come first, and the limits for them are the time of the file and the memory. The
-- others have a limit for the size as well. Strings are the last ones of both
local function read_cut_members(uncompressed, pdf, starts, members, next_starts)
  if #starts == 0 or pdf_deadline_exceeded(pdf, #uncompressed) then
    return
  end

  local first, last = find_values(uncompressed, starts)
  local total = #uncompressed
  local limit = total + max_shared_size
  local order = {}

  for i = 1, #starts do
    if last[i] then
      local pos = first[i]
      local len = last[i] - pos
      local next_start = next_starts[starts[i]]
      local is_before_next = next_start >= last[i] - 1

      if not is_bracketed(uncompressed, pos) then
        -- A number can be the first part of a reference
        len = math.min(len + 128, (is_before_next and next_start or total) - pos + 1)
      end

      if len < config.max_processing_size then
        local byte1, byte2 = uncompressed:byte(pos, pos + 1)
        local is_container = byte1 == 91 or (byte1 == 60 and byte2 == 60)

        -- By the length, and then by the number
        order[#order + 1] = (is_before_next and 0 or 2 ^ 47) + (is_container and 0 or 2 ^ 46) +
            len * 2 ^ 20 + i
      end
    end
  end

  sort_list(order)

  local known = { base = 0, skipped = 0, ends = {}, values = {} }
  local done, work = 0, 0
  local max_memory = collectgarbage('count') + max_shared_memory

  for n, key in ipairs(order) do
    if done > limit and key >= 2 ^ 47 then
      pdf.flags.decode_limit = true
      break
    end

    local i = key % 2 ^ 20
    local len = (key % 2 ^ 46 - i) / 2 ^ 20

    if n % 100 == 0 or work > 32768 then
      if pdf_deadline_exceeded(pdf, 32768) then
        break
      end

      work = 0

      if collectgarbage('count') > max_memory then
        collectgarbage()

        -- It is too much if the most of it is not garbage
        if collectgarbage('count') > max_memory - max_shared_memory / 2 then
          pdf.flags.decode_limit = true
          break
        end
      end
    end

    known.base, known.skipped = first[i] - 1, 0
    known_values = known

    local dicts, ok, value, after = match_outer_grammar(pdf_first_grammar, uncompressed:span(first[i], len))
    local is_read = ok and after

    local nread = math.max(0, len - known.skipped)

    done, work = done + nread, work + nread

    if is_read then
      members[starts[i]].value = value
      members[starts[i]].uri_dicts = dicts
    end

    if is_bracketed(uncompressed, first[i]) then
      known.values[first[i]] = value
      known.ends[first[i]] = is_read and first[i] + after - 1
    end
  end

  known_values = no_known_values
end

local function pdf_compound_object_unpack(_, uncompressed, pdf, task, first, nobjs)
  -- First, we need to parse data line by line likely to find a line
  -- that consists of pairs of numbers
  compound_obj_grammar_gen()

  local stored = #pdf.objects

  -- The pairs are the /N first things of the stream and end before /First.
  -- The grammar builds a table per pair, so it is given no more than the
  -- members that can be stored need: a stream of digits alone would otherwise
  -- cost a quarter of a million tables, whatever /N says
  nobjs = math.min(nobjs, config.max_total_pdf_objects - stored)
  if nobjs < 1 or first < 1 then
    return
  end
  local header_len = math.min(first, #uncompressed, nobjs * 32)
  local header_ok, header = pcall(uncompressed.span, uncompressed, 1, header_len)
  if not header_ok or not header then
    return
  end
  -- Wrap grammar match in pcall for safety
  local match_ok, elts = pcall(compound_obj_grammar.match, compound_obj_grammar, header)
  if not match_ok then
    lua_util.debugm(N, task, 'compound object grammar match failed: %s', elts)
    return
  end
  if elts and type(elts) == 'table' and #elts > 0 then
    lua_util.debugm(N, task, 'compound elts (chunk length %s): %s',
        #uncompressed, elts)

    for i = #elts, nobjs + 1, -1 do
      elts[i] = nil
    end

    -- A member ends where the next one starts. The pairs can be in any order, and
    -- several of them can name the same place, so the next one is looked for by
    -- the offsets: this way no part of the stream belongs to two members
    local total = #uncompressed
    local member_starts = {}
    local starts = {}
    -- Where the pair after the one for this offset leads to
    local next_starts = {}
    local ordered = true

    for i, pair in ipairs(elts) do
      local offset = type(pair) == 'table' and pair[1] and pair[2] and math.floor(pair[2] + first)

      if offset and offset >= 0 and offset < total then
        local n = #starts
        ordered = ordered and (n == 0 or starts[n] < offset)
        starts[n + 1] = offset
        member_starts[i] = offset

        local next_pair = elts[i + 1]
        next_starts[offset] = math.max(next_starts[offset] or 0,
            math.min(next_pair and next_pair[2] and math.floor(next_pair[2] + first) or total, total))
      else
        lua_util.debugm(N, task, 'invalid pair in compound object at index %s', i)
      end
    end

    if not ordered then
      sort_list(starts)
    end

    local member_ends = {}
    local next_start = total

    for i = #starts, 1, -1 do
      if starts[i] < next_start then
        member_ends[starts[i]] = next_start
        next_start = starts[i]
      end
    end

    -- What the members are, by the places where they start
    local members = {}
    local cut, ncut = {}, 0

    for i, start in ipairs(starts) do
      local span_len = member_ends[start] - start

      if not members[start] and span_len < config.max_processing_size then
        -- An ObjStm is the cheapest way to manufacture objects: a small
        -- compressed stream expands into as many members as it likes, so both the
        -- global ceiling and the deadline have to be honoured while unpacking
        if (i % 100 == 0 or span_len > 32768) and pdf_deadline_exceeded(pdf, span_len) then
          lua_util.debugm(N, task, 'pdf: timeout unpacking a compound object after spending %s seconds, ' ..
              '%s elements processed',
              pdf.timeout_processing, i)
          break
        end

        local span = uncompressed:span(start + 1, span_len)
        local dicts, ok, value = match_outer_grammar(pdf_outer_grammar, span)

        members[start] = { ok = ok, value = value, uri_dicts = dicts }

        if ok and type(value) ~= 'table' and start + span_len < total then
          -- The next offset can lead inside of this member. Then nothing is there but
          -- white space, or a bracket that is not closed, where the matcher gives the
          -- position that it has reached, or a part of a plain value. Such a part
          -- looks like a whole one, so it is not taken for a part if the pairs are
          -- in order
          local value_pos = value_start_patt:match(span)
          local is_cut = not ordered

          if value_pos > span_len then
            is_cut = true
          elseif is_bracketed(span, value_pos) then
            is_cut = type(value) == 'number'
          end

          if is_cut then
            ncut = ncut + 1
            cut[ncut] = start
          end
        end
      end
    end

    read_cut_members(uncompressed, pdf, cut, members, next_starts)

    -- The objects are the ones that the pairs name, in the order of the pairs
    local known = {}

    for i, pair in ipairs(elts) do
      if stored >= config.max_total_pdf_objects then
        lua_util.debugm(N, task, 'pdf: reached the total object limit (%s) while unpacking a compound object',
            config.max_total_pdf_objects)
        break
      end

      if i % 100 == 0 and pdf_deadline_exceeded(pdf) then
        lua_util.debugm(N, task, 'pdf: timeout storing a compound object after spending %s seconds, ' ..
            '%s elements processed',
            pdf.timeout_processing, i)
        break
      end

      local start = member_starts[i]

      if start and known[start] ~= nil then
        -- The same bytes under another number are the same object
        if known[start] then
          pdf.ref[obj_ref(pair[1], 0)] = known[start]
        end
      elseif start and (members[start] or member_ends[start] - start >= config.max_processing_size) then
        local obj_number = pair[1]
        local ref = obj_ref(obj_number, 0)
        local obj = {
          [pdf_obj_marker] = true,
          major = obj_number,
          minor = 0, -- Implicit
          data = uncompressed:span(start + 1, member_ends[start] - start),
          ref = ref
        }

        parse_object_grammar(obj, task, pdf, members[start])
        -- It has the data of the whole stream behind it
        obj.data = nil
        known[start] = false

        if obj.dict then
          stored = stored + 1
          pdf.objects[stored] = obj
          known[start] = pdf.ref[ref]
        end
      end
    end
  end
end

-- PDF 1.5 ObjStmt
local function extract_pdf_compound_objects(task, pdf)
  for i, obj in ipairs(pdf.objects or {}) do
    if obj.stream and obj.dict and type(obj.dict) == 'table' then
      local t = obj.dict.Type
      if t and t == 'ObjStm' and #pdf.objects < config.max_total_pdf_objects then
        -- Each of these is a stream to decode and to unpack, so the clock is
        -- looked at for every one of them and not once per hundred objects
        if pdf_deadline_exceeded(pdf) then
          lua_util.debugm(N, task, 'pdf: timeout processing compound objects after spending %s seconds, ' ..
              '%s elements processed',
              pdf.timeout_processing, i)
          break
        end
        -- We are in troubles sir...
        -- The values come from the file: anything can be there
        local function dict_number(v)
          v = maybe_dereference_object(v, pdf, task)
          if type(v) == 'number' or type(v) == 'string' then
            return tonumber(v)
          end
          return nil
        end
        local nobjs = dict_number(obj.dict.N)
        local first = dict_number(obj.dict.First)

        if nobjs and first then
          --local extend = maybe_dereference_object(obj.dict.Extends, pdf, task)
          lua_util.debugm(N, task, 'extract ObjStm with %s objects (%s first) %s extend',
              nobjs, first, obj.dict.Extends)

          local uncompressed = maybe_extract_object_stream(obj, pdf, task)

          if type(uncompressed) == 'userdata' then
            -- An error in one object must not hide the objects after it
            local kept_size = pdf.kept_size
            pdf.kept_size = kept_size + #uncompressed
            local ok, err = pcall(pdf_compound_object_unpack, obj, uncompressed, pdf, task, first, nobjs)
            pdf.kept_size = kept_size
            if not ok then
              pdf.flags.object_errors = (pdf.flags.object_errors or 0) + 1
              lua_util.debugm(N, task, 'pdf: cannot unpack ObjStm %s:%s: %s',
                  obj.major, obj.minor, err)
            end
          end
        else
          lua_util.debugm(N, task, 'ObjStm object %s:%s has bad dict: %s',
              obj.major, obj.minor, obj.dict)
        end
      end
    end
  end
end

-- The data of a stream is opaque, and whatever looks like a marker in it is
-- not one. A stream whose dictionary gives its length as a number, with
-- `endstream` found right where that length ends, is known for certain, so the
-- markers inside of it are dropped before the objects are paired: a line with
-- `endobj` in the data would otherwise end the object in the middle of its
-- stream, and one with `1 0 obj` would start an object that is not there.
-- A length given by a reference is not resolved at this point, and such a
-- stream is left to the pairing of the markers, as before
local stream_length_re = rspamd_regexp.create_cached([=[/\/Length\s+(\d+)\b(?!\s+\d+\s+R\b)/]=])

local function drop_markers_in_streams(task, input, pdf)
  local starts = pdf.start_streams

  if not starts or #starts == 0 then
    return
  end

  local ranges = {}
  local nranges = 0
  local prev_end = 0
  local input_len = #input

  for i, sp in ipairs(starts) do
    if i % 256 == 0 and pdf_deadline_exceeded(pdf) then
      return
    end

    -- A `stream` keyword inside of a known stream is data as well
    if sp > prev_end then
      local window_start = math.max(1, sp - 1024, prev_end + 1)
      local matches = stream_length_re:search(input:span(window_start, sp - window_start + 1), true, true)

      if matches and matches[1] then
        local declared = tonumber(tostring(matches[#matches][2]))
        -- The keyword is followed by CRLF or by LF, and the pattern ends at
        -- the first byte of that
        local data_start = sp + 1

        if input:byte(sp) == 13 and input:byte(sp + 1) == 10 then
          data_start = sp + 2
        end

        if declared and declared > 0 and data_start + declared + 8 <= input_len then
          local after = data_start + declared

          -- An end of line may stand before the keyword
          for _ = 1, 2 do
            local b = input:byte(after)

            if b ~= 13 and b ~= 10 then
              break
            end

            after = after + 1
          end

          if after + 8 <= input_len and tostring(input:span(after, 9)) == 'endstream' then
            nranges = nranges + 1
            ranges[nranges] = { data_start, data_start + declared - 1 }
            prev_end = data_start + declared - 1
          end
        end
      end
    end
  end

  if nranges == 0 then
    return
  end

  local dropped = 0

  local function filter(key)
    local positions = pdf[key]

    if not positions then
      return
    end

    local out = {}
    local nout = 0
    local r = 1

    for _, pos in ipairs(positions) do
      while r <= nranges and ranges[r][2] < pos do
        r = r + 1
      end

      if r <= nranges and pos >= ranges[r][1] then
        dropped = dropped + 1
      else
        nout = nout + 1
        out[nout] = pos
      end
    end

    pdf[key] = out
  end

  filter('start_objects')
  filter('end_objects')
  filter('start_streams')
  filter('end_streams')

  if dropped > 0 then
    lua_util.debugm(N, task, 'pdf: dropped %s markers found inside of %s streams', dropped, nranges)
  end
end

-- This function arranges starts and ends of all objects and process them into initial
-- set of objects
local function extract_outer_objects(task, input, pdf)
  local start_pos, end_pos = 1, 1
  local obj_count = 0
  local stored = 0
  local total_start = #pdf.start_objects
  local total_end = #pdf.end_objects

  lua_util.debugm(N, task, "pdf: extract objects from %s start positions and %s end positions",
      total_start, total_end)

  while start_pos <= total_start and end_pos <= total_end do
    -- Timeout check every 500 iterations
    if start_pos % 500 == 0 and pdf_deadline_exceeded(pdf) then
      lua_util.debugm(N, task, 'pdf: timeout extracting objects after %s seconds, ' ..
          '%s stored, %s/%s positions',
          pdf.timeout_processing, stored, start_pos, total_start)
      break
    end

    local first = pdf.start_objects[start_pos]
    local last = pdf.end_objects[end_pos]

    local next_first = pdf.start_objects[start_pos + 1]
    local implied_end = false

    -- 7 is length of `endobj\n`
    if first + 6 < last then
      local len = last - first - 6

      if next_first and next_first < last and next_first > first + 7 then
        -- Another object starts before this one ends: this one has no
        -- `endobj`, and it ends where the next one starts. Taking the end of
        -- the next object instead shifts every pair after it, and the last
        -- objects of the file are lost. The shortest header, `1 0 obj`, is
        -- left out; what is left of a longer one is a number after the object
        len = next_first - first - 7
        implied_end = true
      end

      -- The budget below deliberately ignores tiny objects, so on its own it
      -- bounds nothing: a file made of padding stores as many as it can fit
      if stored >= config.max_total_pdf_objects then
        lua_util.debugm(N, task, 'pdf: reached the total object limit (%s), stop extracting',
            config.max_total_pdf_objects)
        break
      end

      -- Only count non-tiny objects toward the limit; small objects (e.g. padding)
      -- are still stored but don't consume the budget
      if len >= config.min_obj_content_size then
        if obj_count >= config.max_pdf_objects then
          break
        end
        obj_count = obj_count + 1
      end

      -- Also get the starting span and try to match it versus obj re to get numbers
      -- Any amount of white space can stand between the parts of the header
      local obj_line_potential = first - 256
      if obj_line_potential < 1 then
        obj_line_potential = 1
      end
      local prev_obj_end = pdf.end_objects[end_pos - 1]
      if end_pos > 1 and prev_obj_end >= obj_line_potential and prev_obj_end < first then
        obj_line_potential = prev_obj_end + 1
      end

      local obj_line_span = input:span(obj_line_potential, first - obj_line_potential + 1)
      local matches = object_re:search(obj_line_span, true, true)

      if matches and matches[1] then
        -- The header of this object is the last one in the window
        local header = matches[#matches]
        stored = stored + 1
        local nobj = {
          [pdf_obj_marker] = true,
          start = first,
          len = len,
          data = input:span(first, len),
          major = tonumber(header[2]),
          minor = tonumber(header[3]),
        }
        pdf.objects[stored] = nobj
        if nobj.major and nobj.minor then
          -- Add reference
          local ref = obj_ref(nobj.major, nobj.minor)
          nobj.ref = ref -- Our internal reference
          pdf.ref[ref] = nobj
        end
      end

      start_pos = start_pos + 1
      if not implied_end then
        end_pos = end_pos + 1
      end
    elseif first > last then
      end_pos = end_pos + 1
    else
      start_pos = start_pos + 1
      end_pos = end_pos + 1
    end
  end

  lua_util.debugm(N, task, 'pdf: stored %s objects (%s non-tiny toward limit) from %s positions',
      stored, obj_count, total_start)
end

-- This function attaches streams to objects and processes outer pdf grammar
local function attach_pdf_streams(task, input, pdf)
  if pdf.start_streams and pdf.end_streams then
    local start_pos, end_pos = 1, 1
    local total_start = #pdf.start_streams
    local total_end = #pdf.end_streams
    local iter_count = 0

    for _, obj in ipairs(pdf.objects) do
      while start_pos <= total_start and end_pos <= total_end do
        -- Timeout check every 500 iterations
        iter_count = iter_count + 1
        if iter_count % 500 == 0 and pdf_deadline_exceeded(pdf) then
          lua_util.debugm(N, task, 'pdf: timeout attaching streams after %s seconds',
              pdf.timeout_processing)
          return
        end

        local first = pdf.start_streams[start_pos]
        local last = pdf.end_streams[end_pos]
        last = last - 10 -- Exclude endstream\n pattern
        lua_util.debugm(N, task, "start: %s, end: %s; obj: %s-%s",
            first, last, obj.start, obj.start + obj.len)
        if first > obj.start and last < obj.start + obj.len and last > first then
          -- In case if we have fake endstream :(
          while pdf.end_streams[end_pos + 1] and pdf.end_streams[end_pos + 1] < obj.start + obj.len do
            end_pos = end_pos + 1
            last = pdf.end_streams[end_pos] - 10
          end
          -- Strip the first \n
          while first < last do
            local chr = input:byte(first)
            if chr ~= 13 and chr ~= 10 then
              break
            end
            first = first + 1
          end
          local len = last - first
          obj.stream = {
            start = first,
            len = len,
            data = input:span(first, len)
          }
          start_pos = start_pos + 1
          end_pos = end_pos + 1
          break
        elseif first < obj.start then
          start_pos = start_pos + 1
        elseif last > obj.start + obj.len then
          -- Not this object
          break
        else
          start_pos = start_pos + 1
          end_pos = end_pos + 1
        end
      end
      if obj.stream then
        lua_util.debugm(N, task, 'found object %s:%s %s start %s len, %s stream start, %s stream length',
            obj.major, obj.minor, obj.start, obj.len, obj.stream.start, obj.stream.len)
      else
        lua_util.debugm(N, task, 'found object %s:%s %s start %s len, no stream',
            obj.major, obj.minor, obj.start, obj.len)
      end
    end
  end
end

-- Processes PDF objects: extracts streams, object numbers, process outer grammar,
-- augment object types
local function postprocess_pdf_objects(task, input, pdf)
  pdf.objects = {} -- objects table
  pdf.ref = {} -- references table
  -- What is known about the actions: dictionaries of additional actions that are
  -- done, scripts and names of programs by the string or the stream they are from
  pdf.seen_actions = {}
  pdf.script_sources = {}
  pdf.launch_sources = {}
  drop_markers_in_streams(task, input, pdf)
  extract_outer_objects(task, input, pdf)

  -- Now we have objects and we need to attach streams that are in bounds
  attach_pdf_streams(task, input, pdf)
  -- Parse grammar for outer objects
  for i, obj in ipairs(pdf.objects) do
    -- The clock is looked at once in a while, and before every large object
    if (i % 100 == 0 or obj.len > 32768) and
        pdf_deadline_exceeded(pdf, obj.stream and obj.stream.start - obj.start or obj.len) then
      lua_util.debugm(N, task, 'pdf: timeout processing grammars after spending %s seconds, ' ..
          '%s elements processed',
          pdf.timeout_processing, i)
      break
    end
    if obj.ref then
      parse_object_grammar(obj, task, pdf)

      -- Special early handling
      if obj.dict and obj.dict.Type and obj.dict.Type == 'XRef' then
        -- An error in one object must not hide the objects after it
        local ok, err = pcall(process_xref, task, pdf, obj)
        if not ok then
          pdf.flags.object_errors = (pdf.flags.object_errors or 0) + 1
          lua_util.debugm(N, task, 'pdf: cannot process xref object %s:%s: %s',
              obj.major, obj.minor, err)
        end
      end
    end
  end

  if not pdf.timeout_processing then
    extract_pdf_compound_objects(task, pdf)
  else
    -- ENOTIME
    return
  end

  -- Now we might probably have all objects being processed
  for i, obj in ipairs(pdf.objects) do
    if obj.dict then
      -- Types processing
      if i % 100 == 0 and pdf_deadline_exceeded(pdf) then
        lua_util.debugm(N, task, 'pdf: timeout processing dicts after spending %s seconds, ' ..
            '%s elements processed',
            pdf.timeout_processing, i)
        break
      end
      -- An error in one object must not hide the objects after it
      local ok, err = pcall(process_dict, task, pdf, obj, obj.dict)
      if not ok then
        pdf.flags.object_errors = (pdf.flags.object_errors or 0) + 1
        lua_util.debugm(N, task, 'pdf: cannot process object %s:%s: %s',
            obj.major, obj.minor, err)
      end
    end
  end
end

-- Returns the text and whether it is already UTF-8. A UTF-16 string is
-- decoded here; anything else is left as raw character codes for the font
-- encoding to interpret.
--
-- What a UTF-16 string is decoded to is kept in `decoded`: a page can draw one
-- string, or one stream, any number of times.
local function sanitize_pdf_text(s, decoded)
  if not s or #s < 4 then return s, false end

  if decoded[s] then
    return decoded[s], true
  end

  local nulls_odd = 0
  local nulls_even = 0
  local len = #s

  local limit = math.min(len, 16)
  for i = 1, limit do
    local b = string.byte(s, i)
    if b == 0 then
      if i % 2 == 1 then
        nulls_odd = nulls_odd + 1
      else
        nulls_even = nulls_even + 1
      end
    end
  end

  if len > 32 then
    for i = len - 15, len do
      local b = string.byte(s, i)
      if b == 0 then
        if i % 2 == 1 then
          nulls_odd = nulls_odd + 1
        else
          nulls_even = nulls_even + 1
        end
      end
    end
  elseif len > 16 then
    for i = 17, len do
      local b = string.byte(s, i)
      if b == 0 then
        if i % 2 == 1 then
          nulls_odd = nulls_odd + 1
        else
          nulls_even = nulls_even + 1
        end
      end
    end
  end

  local total_checked = (len > 32) and 32 or len
  local total_odd = math.ceil(total_checked / 2)
  local total_even = math.floor(total_checked / 2)

  if len > 32 then
      total_odd = 16
      total_even = 16
  end

  local ratio_odd = nulls_odd / total_odd
  local ratio_even = nulls_even / total_even
  local charset

  if ratio_odd > 0.8 and ratio_even < 0.2 then
     charset = 'UTF-16BE'
  elseif ratio_even > 0.8 and ratio_odd < 0.2 then
     charset = 'UTF-16LE'
  end

  if charset and rspamd_util.to_utf8 then
     local conv = rspamd_util.to_utf8(s, charset)
     if conv then
        local garbage_limit = 0
        local clen = #conv
        for i = 1, clen do
          local b = conv:byte(i)
          if b < 32 and b ~= 9 and b ~= 10 and b ~= 13 then
            garbage_limit = garbage_limit + 1
          end
        end

        if garbage_limit > 0 then
           conv = ''
        end

        decoded[s] = conv

        return conv, true
     end
  end

  -- Everything else is character codes: control codes are .notdef in every
  -- simple font encoding, so the decoder drops them without a scan here.
  return s, false
end

-- Gives the encoding with the name `base` and with the changes of `diffs`, which
-- is a table or nil. Fonts of one document share a /Differences array as well as
-- a /ToUnicode stream, so an encoding is made once for each pair, and it is never
-- changed after that
local function encoding_of(base, diffs, pdf, task)
  local known = pdf.encodings[false]

  if base then
    -- A name with a slash is the same one, and a zero byte ends it
    base = base:gsub('^/', '')
    base = base:sub(1, (base:find('\0', 1, true) or 0) - 1)
  end

  if base and known[base] == nil then
    known[base] = rspamd_pdf_text.encoding(base) or false

    if not known[base] then
      lua_util.debugm(N, task, 'unsupported font encoding: %s', base)
    end
  end

  if not diffs then
    return base and known[base] or nil
  end

  -- Differences still need a base encoding to override, and it is the same one
  -- for all the names that are not known
  if not base or not known[base] then
    base = 'StandardEncoding'
  end

  local by_base = pdf.encodings[diffs]

  if not by_base then
    by_base = {}
    pdf.encodings[diffs] = by_base
  end

  local enc = by_base[base]

  if not enc then
    enc = rspamd_pdf_text.encoding(base)

    local napplied = enc:apply_differences(diffs)
    lua_util.debugm(N, task, 'applied %s differences to font encoding', napplied)
    by_base[base] = enc
  end

  return enc
end

-- Resolves a font into a decoder for its character codes.
--
-- A composite font addresses glyphs by index, so only its /ToUnicode CMap can
-- recover text and it takes precedence. A simple font is decoded through its
-- /Encoding: one of the base encoding names, or a dictionary with a
-- /BaseEncoding and a /Differences array. Anything unresolved falls back to the
-- built-in encoding of the font, which for Latin text fonts is
-- StandardEncoding.
--
-- Returns an encoding and a cmap, both only for a simple font that has a
-- cmap, and whether the font is a simple one. The answer is cached by the font
-- in the pdf object: an inline font is a dictionary of the file, and a key
-- in it is what the file can write as well.
local function font_decoder_of(font, pdf, task)
  if type(font) ~= 'table' then
    return nil, nil
  end

  local decoder = pdf.font_decoders[font]

  if decoder ~= nil then
    -- false stands for "resolved to nothing", so it is not retried
    if decoder == false then
      return nil, nil
    end

    return decoder.encoding, decoder.cmap, decoder.simple
  end

  local dict = dict_of(font)
  local enc, cmap

  local tounicode = maybe_dereference_object(dict.ToUnicode, pdf, task)

  if type(tounicode) == 'table' then
    -- Fonts of one document routinely share a /ToUnicode stream, so the parsed
    -- cmap is kept by the stream rather than by each font that wants it
    local cached = pdf.tounicode_cmaps[tounicode]

    if cached ~= nil then
      if type(cached) == 'userdata' then
        cmap = cached
      end
    else
      maybe_extract_object_stream(tounicode, pdf, task)

      -- A CMap that inherits from another names it in the stream dictionary; the
      -- base is a resource that is not in the file, so the local overrides on
      -- their own would decode part of the text and silently lose the rest
      local tu_dict = dict_of(tounicode)

      if type(tu_dict) == 'table' and tu_dict.UseCMap then
        lua_util.debugm(N, task, 'ignoring ToUnicode cmap that inherits via /UseCMap')
      elseif not is_pdf_object(tounicode) or type(tounicode.uncompressed) ~= 'userdata' then
        lua_util.debugm(N, task, 'ToUnicode is not a stream')
      elseif pdf.cmap_size + #tounicode.uncompressed > config.max_cmap_size then
        -- A parsed cmap is several times its source and lives outside of what
        -- the collector accounts for, and a file can carry any number of them
        pdf.flags.decode_limit = true
        lua_util.debugm(N, task, 'ignoring ToUnicode cmap of %s bytes: %s bytes are already parsed',
            #tounicode.uncompressed, pdf.cmap_size)
      elseif pdf_deadline_exceeded(pdf, #tounicode.uncompressed) then
        return nil, nil
      else
        local err
        -- It is decoded again if the file had to wait
        local program = maybe_extract_object_stream(tounicode, pdf, task)

        if not program then
          return nil, nil
        end

        pdf.cmap_size = pdf.cmap_size + #program
        pdf.kept_size = pdf.kept_size + #program * 4
        cmap, err = rspamd_pdf_text.cmap(program)

        if cmap then
          lua_util.debugm(N, task, 'parsed ToUnicode cmap with %s codes', cmap:size())
        else
          lua_util.debugm(N, task, 'cannot use ToUnicode cmap: %s', err)
        end
      end

      -- false stands for "resolved to nothing", so it is not retried
      pdf.tounicode_cmaps[tounicode] = cmap or false
    end
  end

  -- The codes of a composite font are what its cmap says. Any other font is
  -- a simple one: a code is a byte, whatever the codespace of the cmap, and
  -- its encoding stands for the codes that the cmap leaves out
  local simple = dict.Subtype ~= 'Type0'

  if not cmap or simple then
    local spec = maybe_dereference_object(dict.Encoding, pdf, task)
    local base, diffs

    if type(spec) == 'string' then
      base = spec
    elseif type(spec) == 'table' then
      local enc_dict = dict_of(spec)
      base = enc_dict.BaseEncoding
      diffs = maybe_dereference_object(enc_dict.Differences, pdf, task)

      -- It can be an array that is an object of its own
      diffs = dict_of(diffs)
    end

    enc = encoding_of(type(base) == 'string' and base or nil,
        type(diffs) == 'table' and diffs or nil, pdf, task)
  end

  if enc or cmap then
    pdf.font_decoders[font] = { encoding = enc, cmap = cmap, simple = simple }
  else
    pdf.font_decoders[font] = false
  end

  return enc, cmap, simple
end

-- Characters that take no space and leave no mark: they tell nothing about
-- the quality of a text, and enough of them would sink the score of any page
local function strip_invisible_chars(text)
  text = text:gsub('\226\128[\139-\143\170-\174]', '') -- U+200B..200F, U+202A..202E
  text = text:gsub('\226\129[\160-\164]', '') -- U+2060..2064
  text = text:gsub('\239\187\191', '') -- U+FEFF
  text = text:gsub('\194\173', '') -- U+00AD

  return text
end

-- Reads a content stream into instructions, once per stream: pages share
-- streams, and so do the forms that pages draw
local function content_stream_ops(task, pdf, tobj)
  local cached = pdf.stream_ops[tobj]

  if cached ~= nil then
    return cached or nil
  end

  -- Not known yet, or not to be known: a stream that is skipped for the lack
  -- of time or budget is not marked, and a later page does not retry it
  -- either, as both conditions only get worse
  pdf.stream_ops[tobj] = false

  if pdf.text_size >= config.max_extracted_text_size then
    pdf.flags.text_truncated = true
    return nil
  end

  local uncompressed = maybe_extract_object_stream(tobj, pdf, task)

  if type(uncompressed) ~= 'userdata' and type(uncompressed) ~= 'string' then
    return nil
  end

  local len = #uncompressed

  -- The data is not kept while the file waits, but decoded again
  uncompressed = nil

  if pdf_deadline_exceeded(pdf, len) then
    return nil
  end

  uncompressed = maybe_extract_object_stream(tobj, pdf, task)

  if not uncompressed then
    return nil
  end

  local ops = {}
  local nops = 0
  local pos = 1
  local grammar = pdf_text_grammar
  local state

  while pos <= len do
    if pos > 1 and pdf_deadline_exceeded(pdf, len - pos) then
      return nil
    end

    local ok, chunk, stopped = pcall(grammar.match, grammar, uncompressed, pos, state)

    if ok and type(chunk) == 'table' then
      if nops == 0 then
        ops = chunk
        nops = #chunk
      else
        for _, op in ipairs(chunk) do
          nops = nops + 1
          ops[nops] = op
        end
      end

      pos = stopped
    elseif not state then
      -- There is a bracket that is never closed, or an image without an end, or
      -- more brackets in brackets than the matcher can follow
      grammar = pdf_broken_text_grammar
      state = open_brackets(uncompressed)
    else
      pdf.flags.object_errors = (pdf.flags.object_errors or 0) + 1
      pdf.flags.text_truncated = true
      lua_util.debugm(N, task, 'content of %s:%s cannot be parsed: %s',
          tobj.major, tobj.minor, chunk)
      break
    end
  end

  if state and state.simple_only then
    -- Some of the arrays and dictionaries are not taken as a whole
    pdf.flags.text_truncated = true
  end

  pdf.stream_ops[tobj] = ops

  return ops
end

-- Fonts of a resources dictionary by their names
local function resources_fonts(task, pdf, resources)
  if type(resources) ~= 'table' then
    return nil
  end

  local fonts = maybe_dereference_object(resources.Font, pdf, task)

  if type(fonts) ~= 'table' then
    return nil
  end

  -- An inline /Font is the parsed dictionary itself: the cache stays out of
  -- it, or the objects it leads to become a part of the dictionary
  local cache = pdf.resources_fonts

  if not cache then
    cache = {}
    pdf.resources_fonts = cache
  elseif cache[fonts] then
    return cache[fonts]
  end

  local res = {}

  for k, v in pairs(dict_of(fonts)) do
    local font = maybe_dereference_object(v, pdf, task)

    if type(font) == 'table' then
      res[k] = font
    end
  end

  cache[fonts] = res

  return res
end

local function own_resources(task, pdf, dict)
  local resources = maybe_dereference_object(dict.Resources, pdf, task)

  if type(resources) == 'table' and resources[1] ~= pdf_ref_marker then
    return dict_of(resources)
  end

  return nil
end

-- Pages in the order of the document.
--
-- The pages of a document are the leaves of the tree that its catalog points
-- to. An object that says it is a page and hangs on no tree is not shown by
-- any reader, and a file may carry any number of those before the real pages:
-- taking the pages in the order of the objects lets them use up the budget
-- of the text. Resources are inherited down the tree.
local function collect_pages(task, pdf)
  local pages = {}
  local seen = {}
  local nnodes = 0
  -- The arrays of /Kids that are read to the end, by the depth of their node
  local seen_kids = {}
  local nkids = 0

  local function walk(node, resources, depth)
    if not is_pdf_object(node) or seen[node] or depth > 32 or nnodes >= 100000 then
      return
    end

    local dict = node.dict

    if type(dict) ~= 'table' then
      return
    end

    seen[node] = true
    nnodes = nnodes + 1
    resources = own_resources(task, pdf, dict) or resources

    local kids = maybe_dereference_object(dict.Kids, pdf, task)

    if type(kids) == 'table' and dict.Type ~= 'Page' then
      kids = dict_of(kids)

      -- Nodes can share an array that is an object of its own. All the nodes
      -- in it are known after the first time, but for those that were too deep
      -- in the tree, and they are not reached from the same depth or below
      if seen_kids[kids] and seen_kids[kids] <= depth then
        return
      end

      for i = 1, #kids do
        nkids = nkids + 1

        if pdf.timeout_processing or (nkids % 1024 == 0 and pdf_deadline_exceeded(pdf)) then
          return
        end

        walk(maybe_dereference_object(kids[i], pdf, task), resources, depth + 1)
      end

      seen_kids[kids] = depth
    elseif node.contents then
      pages[#pages + 1] = { obj = node, resources = resources }
    end
  end

  -- The catalog is what the last trailer or cross reference stream names
  local roots = {}

  for _, obj in ipairs(pdf.objects) do
    if obj.type == 'XRef' and type(obj.dict) == 'table' and obj.dict.Root then
      roots[#roots + 1] = { obj.start or 0, obj.dict.Root }
    end
  end

  for _, r in ipairs(pdf.trailer_roots or {}) do
    roots[#roots + 1] = r
  end

  table.sort(roots, function(a, b)
    return a[1] > b[1]
  end)

  for _, r in ipairs(roots) do
    local catalog = maybe_dereference_object(r[2], pdf, task)

    if is_pdf_object(catalog) and type(catalog.dict) == 'table' then
      walk(maybe_dereference_object(catalog.dict.Pages, pdf, task), nil, 1)

      if #pages > 0 then
        return pages
      end
    end
  end

  -- No usable trailer: any catalog, the last one first
  for i = #pdf.objects, 1, -1 do
    local obj = pdf.objects[i]

    if obj.type == 'Catalog' and type(obj.dict) == 'table' then
      walk(maybe_dereference_object(obj.dict.Pages, pdf, task), nil, 1)

      if #pages > 0 then
        return pages
      end
    end
  end

  -- No tree at all, as in a file that is cut or damaged: whatever says it
  -- is a page
  for _, obj in ipairs(pdf.objects) do
    if obj.type == 'Page' and obj.contents and type(obj.dict) == 'table' then
      pages[#pages + 1] = { obj = obj, resources = own_resources(task, pdf, obj.dict) or obj.resources }
    end
  end

  return pages
end

-- Gives what reads as a text of the text of a page, or of a part of it
local function readable_text(res, task, obj)
  if #res == 0 or not config.text_quality_enabled or #res < config.text_quality_min_length then
    return res
  end

  -- Page-level confidence check before storing text
  local page_confidence = calculate_text_confidence(strip_invisible_chars(res))

  if page_confidence >= config.text_quality_threshold then
    return res
  end

  -- The page as a whole reads as garbage, which is what a font that
  -- cannot be decoded gives. The lines that read as text are kept
  -- nevertheless: garbage added to a page must not take its text away
  local kept = {}

  for line in res:gmatch('[^\n]+') do
    if #line >= config.text_quality_min_length and
        calculate_text_confidence(strip_invisible_chars(line)) >= config.text_quality_threshold then
      kept[#kept + 1] = line
    end
  end

  lua_util.debugm(N, task, 'low confidence page text for %s:%s (%.2f), %s lines are kept',
      obj.major, obj.minor, page_confidence, #kept)

  if #kept == 0 then
    return ''
  end

  kept[#kept + 1] = ''

  return table.concat(kept, '\n')
end

local function search_text(task, pdf)
  -- What is worked out once per font, cmap or stream is kept here and not in
  -- the tables of the document: a dictionary that is written inline is parsed
  -- from the file, so a key in it is what the file can supply as well
  pdf.font_decoders = {}
  pdf.tounicode_cmaps = {}
  -- Encodings by the table of their differences, or false for the ones without
  -- it, and by the name of their base
  pdf.encodings = { [false] = {} }
  pdf.stream_ops = {}
  pdf.decoded_strings = {}
  -- What is done since the last look at the clock
  pdf.work = 0
  -- Bytes of content read out of streams so far, each stream counted once
  pdf.text_size = 0
  -- Bytes of text that the pages have produced. A cmap can turn two bytes of
  -- content into over a hundred, and every page that shares a stream decodes
  -- it again, so the content read does not bound the text written
  local text_out = 0
  local text_pages = {}
  local invisible = 0

  local max_text = config.max_extracted_text_size

  -- The files of a message share a limit as well. `size` is what the file has now
  local function set_text_limit(size)
    if pdf.text_limit then
      max_text = math.max(text_out, math.min(config.max_extracted_text_size, pdf.text_limit(size)))
    end
  end

  for _, page in ipairs(collect_pages(task, pdf)) do
    local obj = page.obj

    set_text_limit(text_out)

    if text_out >= max_text then
      pdf.flags.text_truncated = true
      lua_util.debugm(N, task, 'pdf: produced %s bytes of text, stop extracting', text_out)
      break
    end

    -- Text extraction inflates and reparses content streams, which is as
    -- expensive as anything the object phases do, so it observes the same
    -- deadline instead of running until it happens to finish
    if pdf_deadline_exceeded(pdf) then
      lua_util.debugm(N, task, 'pdf: timeout extracting text after spending %s seconds',
          pdf.timeout_processing)
      break
    end

    local builder = rspamd_pdf_text.builder(1024)
    local timed_out = false
    local nforms = 0
    -- The state of the text as the instructions change it
    local st = {
      size = 0, -- font size
      scale = 1, -- of the text matrix
      drawn = 0, -- character codes drawn since the last move
      have_pos = false,
      invisible = false,
    }
    local use_cmap = false
    -- The parts of the text of the page that are checked
    local page_text = {}
    local page_len = 0

    -- Checks the text that is in the buffer, and keeps what reads as a text
    local function take_text()
      local text = readable_text(tostring(builder:finish()), task, obj)

      page_len = page_len + #text
      page_text[#page_text + 1] = text
    end

    local function select_font(fonts, fname)
      local font = fonts and fname and fonts[fname]
      local enc, cmap, simple = font_decoder_of(font, pdf, task)

      if cmap and simple then
        builder:set_cmap(cmap, enc or true)
        use_cmap = false
      elseif cmap then
        builder:set_cmap(cmap)
        use_cmap = true
      else
        builder:set_encoding(enc)
        use_cmap = false
      end
    end

    -- Counts what an instruction takes, or a piece of its text, and returns false
    -- if the page has to end there
    local function may_go_on(size)
      if not pdf_work_done(pdf, size) then
        return true
      end

      local len = builder:len()
      set_text_limit(text_out + page_len + len)
      local is_full = len > max_text

      if pdf_deadline_exceeded(pdf, is_full and len) then
        timed_out = true

        return false
      end

      if is_full then
        -- Not all of it has to be a text, and then there is a place for more
        take_text()
      end

      return text_out + page_len <= max_text
    end

    -- Replays instructions into the buffer, decoding each run with the
    -- encoding of the font that was current when it was drawn
    local function replay(ops, resources, depth)
      local fonts = resources_fonts(task, pdf, resources)
      local font_name

      for _, chunk in ipairs(ops) do
        if not may_go_on(16) then
          return false
        end

        if chunk == '\n' then
          -- Structural text produced by an operator, not by a glyph
          builder:add_char('\n')
          st.drawn = 0
        elseif chunk == text_object_start then
          st.have_pos = false
          st.scale = 1
          st.drawn = 0
        else
          local kind = chunk[1]

          if kind == '%text%' then
            if chunk[3] then
              builder:add_char('\n')
              st.drawn = 0
            end

            for _, piece in ipairs(chunk[2]) do
              if not may_go_on(piece and #piece + 16 or 16) then
                return false
              elseif piece == false then
                -- A word gap from a TJ offset, not a character
                builder:add_char(' ')
              else
                if st.invisible then
                  invisible = invisible + #piece
                end

                if use_cmap then
                  -- A composite font emits multi byte codes, which look like
                  -- UTF-16 to a byte level heuristic; the cmap is authoritative
                  builder:add_encoded(piece)
                  st.drawn = st.drawn + builder:count_codes(piece)
                else
                  local decoded, is_utf8 = sanitize_pdf_text(piece, pdf.decoded_strings)

                  if decoded and #decoded > 0 then
                    if is_utf8 then
                      builder:add_utf8(decoded)
                    else
                      builder:add_encoded(decoded)
                    end
                  end

                  st.drawn = st.drawn + #piece
                end
              end
            end
          elseif kind == '%font%' then
            font_name = chunk[2]
            st.size = math.abs(tonumber(chunk[3]) or 0)
            select_font(fonts, font_name)
          elseif kind == '%move%' then
            -- An offset from the start of the current line, in the units that
            -- the font size is in. A move down or up is a new line. A move
            -- along the line is a gap between words if it goes further than
            -- what was drawn takes, by the measure of an average glyph of half
            -- the font size: producers place words, parts of words and single
            -- glyphs this way, and only the first of these is a space
            local tx, ty = chunk[2], chunk[3]

            if ty ~= 0 then
              builder:add_char('\n')
            elseif tx > st.size * (0.5 * st.drawn + 0.3) or tx < -0.3 * st.size then
              if st.drawn > 0 then
                builder:add_char(' ')
              end
            end

            if st.have_pos then
              st.px = st.px + tx * st.scale
              st.py = st.py + ty * st.scale
            end

            st.drawn = 0
          elseif kind == '%matrix%' then
            -- An absolute position; the same reasoning, by the distance from
            -- the previous position, in the units of the page
            local a, b, e, f = chunk[2], chunk[3], chunk[4], chunk[5]
            local scale = math.sqrt(a * a + b * b)

            if scale == 0 then
              scale = 1
            end

            local size = st.size * scale

            if st.have_pos then
              local dx, dy = e - st.px, f - st.py

              if math.abs(dy) > 0.4 * size then
                builder:add_char('\n')
              elseif dx > size * (0.5 * st.drawn + 0.3) or dx < -0.3 * size then
                if st.drawn > 0 then
                  builder:add_char(' ')
                end
              end
            end

            st.px, st.py, st.scale = e, f, scale
            st.have_pos = true
            st.drawn = 0
          elseif kind == '%mode%' then
            -- Neither filled nor stroked: the text is there for a search or
            -- for a selection, and is not seen
            st.invisible = chunk[2] == 3 or chunk[2] == 7
          elseif kind == '%do%' and depth < 4 and nforms < 256 then
            -- A form is a content stream of its own that a page draws
            local xobjects = type(resources) == 'table' and
                maybe_dereference_object(resources.XObject, pdf, task)

            if type(xobjects) == 'table' then
              local form = maybe_dereference_object(dict_of(xobjects)[chunk[2]], pdf, task)

              if is_pdf_object(form) and form.stream and type(form.dict) == 'table' and
                  form.dict.Subtype == 'Form' then
                local form_ops = content_stream_ops(task, pdf, form)

                if form_ops and #form_ops > 0 then
                  nforms = nforms + 1

                  if not replay(form_ops, own_resources(task, pdf, form.dict) or resources, depth + 1) then
                    return false
                  end

                  -- Back to the font of this stream
                  select_font(fonts, font_name)
                end
              end
            end
          end
        end
      end

      return true
    end

    for _, tobj in ipairs(obj.contents) do
      local ops = content_stream_ops(task, pdf, tobj)

      if pdf.timeout_processing then
        timed_out = true
        break
      end

      if ops and not replay(ops, page.resources, 1) then
        break
      end
    end

    if pdf.timeout_processing then
      -- There was no time for a font
      timed_out = true
    elseif pdf.wait_for_time then
      -- The check of the text below takes some time as well
      timed_out = pdf_deadline_exceeded(pdf, builder:len())
    end

    -- A page whose content ran out of time is dropped: half of the
    -- instructions decode into text that was never on the page
    if timed_out then
      lua_util.debugm(N, task, 'pdf: timeout extracting content of %s:%s after spending %s seconds',
          obj.major, obj.minor, pdf.timeout_processing)
      break
    end

    take_text()
    local res = table.concat(page_text)
    set_text_limit(text_out + #res)

    if text_out + #res > max_text then
      -- Keep what fits, cut between characters
      local keep = max_text - text_out

      while keep > 0 do
        local b = res:byte(keep + 1)
        if not b or b < 0x80 or b >= 0xc0 then
          break
        end
        keep = keep - 1
      end

      res = res:sub(1, keep)
      pdf.flags.text_truncated = true
    end

    text_out = text_out + #res

    if #res > 0 then
      obj.text = rspamd_text.fromstring(res)
      text_pages[#text_pages + 1] = obj.text
      lua_util.debugm(N, task, 'object %s:%s is parsed to: %s',
          obj.major, obj.minor, obj.text)
    end
  end

  pdf.text_pages = text_pages

  if invisible > 0 then
    -- Bytes of the strings drawn in the invisible mode
    pdf.flags.invisible_text = invisible
  end
end

-- Makes URLs of the values that the parsed objects have for the key `/URI`
local function search_urls(task, pdf)
  local urls = {}
  pdf.urls = urls
  -- The objects that are parsed are worth a look when the time of the file has
  -- ended as well, and a look costs much less than the parsing did
  local extra_time = rspamd_util.get_ticks() + pdf.url_time
  local work = 0
  -- Strings that are too long for a usual link take the most of the time, and they are
  -- read after all the others
  local long_ones = {}

  -- Returns false if the time has ended
  local function add_url(v, obj)
    -- What an URL takes besides of its length is as much as for some bytes
    work = work + #v + 64

    if work >= 65536 then
      work = 0

      if rspamd_util.get_ticks() >= extra_time and
          (pdf.timeout_processing or pdf_deadline_exceeded(pdf)) then
        lua_util.debugm(N, task, 'pdf: timeout searching for urls after spending %s seconds, %s urls found',
            pdf.timeout_processing, #urls)

        return false
      end
    end

    -- Wrap URL creation in pcall to handle malformed URLs
    local url_ok, url = pcall(rspamd_url.create, task:get_mempool(), v, { 'content' })

    if url_ok and url then
      lua_util.debugm(N, task, 'found url %s in object %s:%s',
          v, obj.major, obj.minor)
      urls[#urls + 1] = url
    end

    return true
  end

  for _, obj in ipairs(pdf.objects) do
    for _, dict in ipairs(obj.uri_dicts or {}) do
      local v = dict.URI

      if type(v) == 'string' then
        if #v > 4096 then
          long_ones[#long_ones + 1] = { v, obj }
        elseif not add_url(v, obj) then
          return
        end
      end
    end
  end

  for _, long in ipairs(long_ones) do
    if not add_url(long[1], long[2]) then
      return
    end
  end
end

-- Parses one file, which has `time` seconds for that, and `url_time` more for the
-- search for URLs. `wait_for_time` is called when more time is needed, if there can
-- be more; it gets the time that the next step needs and the size of the data that the
-- file keeps, and returns the time for the file from now on, or nil. `text_limit` gets
-- the size of the text that the file has, and gives the size that it can have. Gives the
-- output object and the URLs, or nothing if it does not look like a file of this type
local function parse_pdf(input, task, time, url_time, wait_for_time, text_limit)
  -- Matching and collecting the occurrences is where the time goes on a file
  -- built to waste it, so the deadline starts before that work, not after
  local start_ts = rspamd_util.get_ticks()
  local matches = pdf_trie:match(input)

  if matches then
    -- Temp object used to share data between pdf extraction methods
    local pdf_object = {
      tag = 'pdf',
      extract_text = extract_text_data,
      start_timestamp = start_ts,
      end_timestamp = start_ts + time,
      -- Bytes that the stream filters have produced, and those of them that
      -- went into the cmaps
      decoded_size = 0,
      cmap_size = 0,
      -- Shared with the output object
      flags = {},
    }
    -- Output object that excludes all internal stuff
    local pdf_output = lua_util.shallowcopy(pdf_object)

    pdf_object.url_time = url_time
    pdf_object.wait_for_time = wait_for_time
    pdf_object.text_limit = text_limit
    -- Objects whose streams are decoded, and the size of what is kept of the streams
    -- in any case
    pdf_object.decoded = {}
    pdf_object.kept_size = 0

    local grouped_processors = {}
    for npat, matched_positions in pairs(matches) do
      if type(matched_positions) ~= 'table' then
        -- Skip malformed match results
        lua_util.debugm(N, task, 'skipping malformed trie match result: %s', type(matched_positions))
      else
        local index = pdf_indexes[npat]

        local proc_key, loc_npat = index[1], index[4]

        if not grouped_processors[proc_key] then
          grouped_processors[proc_key] = {
            processor_func = processors[proc_key],
            offsets = {},
          }
        end
        local proc = grouped_processors[proc_key]
        -- Fill offsets
        -- A marker can occur once per byte, and every occurrence costs a table
        -- here plus its share of the sort below, all of it before any of the
        -- per-object limits get a say
        local noffsets = #proc.offsets

        for _, pos in ipairs(matched_positions) do
          if noffsets >= config.max_pattern_matches then
            lua_util.debugm(N, task, "pdf: stop collecting %s matches at %s occurrences",
                proc_key, noffsets)
            break
          end

          noffsets = noffsets + 1
          proc.offsets[noffsets] = { pos, loc_npat }
        end
      end
    end

    for name, processor in pairs(grouped_processors) do
      if pdf_deadline_exceeded(pdf_object) then
        lua_util.debugm(N, task, "pdf: timeout before processing group %s after spending %s seconds",
            name, pdf_object.timeout_processing)
        break
      end

      -- Sort by offset
      lua_util.debugm(N, task, "pdf: process group %s with %s matches",
          name, #processor.offsets)
      table.sort(processor.offsets, function(e1, e2)
        return e1[1] < e2[1]
      end)
      -- Wrap processor call in pcall to handle any errors gracefully
      local proc_ok, proc_err = pcall(processor.processor_func, input, task, processor.offsets, pdf_object, pdf_output)
      if not proc_ok then
        lua_util.debugm(N, task, "pdf: processor %s failed: %s", name, proc_err)
      end
    end

    if pdf_object.start_objects and pdf_object.end_objects then
      if #pdf_object.start_objects > config.max_pdf_objects then
        pdf_output.many_objects = #pdf_object.start_objects
        -- Trim
      end

      -- Postprocess objects - wrap in pcall for safety
      local pp_ok, pp_err = pcall(postprocess_pdf_objects, task, input, pdf_object)
      if not pp_ok then
        lua_util.debugm(N, task, "pdf: postprocess_pdf_objects failed: %s", pp_err)
      end
      pdf_output.objects = pdf_object.objects
      -- Skip text extraction if timeout occurred - partial results would be incorrect
      if config.text_extraction and not pdf_object.timeout_processing then
        -- Wrap in pcall for safety
        local st_ok, st_err = pcall(search_text, task, pdf_object)
        if not st_ok then
          lua_util.debugm(N, task, "pdf: search_text failed: %s", st_err)
        end
      end
      if config.url_extraction then
        -- Wrap in pcall for safety
        local su_ok, su_err = pcall(search_urls, task, pdf_object)
        if not su_ok then
          lua_util.debugm(N, task, "pdf: search_urls failed: %s", su_err)
        end
      end

      if config.js_fuzzy and pdf_object.scripts then
        pdf_output.fuzzy_hashes = {}
        if config.openaction_fuzzy_only then
          -- OpenAction only
          if pdf_object.openaction and pdf_object.openaction.bin_hash then
            if config.min_js_fuzzy and #pdf_object.openaction.data >= config.min_js_fuzzy then
              lua_util.debugm(N, task, "pdf: add fuzzy hash from openaction: %s; size = %s; object: %s:%s",
                  pdf_object.openaction.hash,
                  #pdf_object.openaction.data,
                  pdf_object.openaction.object.major, pdf_object.openaction.object.minor)
              table.insert(pdf_output.fuzzy_hashes, pdf_object.openaction.bin_hash)
            else
              lua_util.debugm(N, task, "pdf: skip fuzzy hash from JavaScript: %s, too short: %s",
                  pdf_object.openaction.hash, #pdf_object.openaction.data)
            end
          end
        else
          -- All hashes
          for h, sc in pairs(pdf_object.scripts) do
            if config.min_js_fuzzy and #sc.data >= config.min_js_fuzzy then
              lua_util.debugm(N, task, "pdf: add fuzzy hash from JavaScript: %s; size = %s; object: %s:%s",
                  sc.hash,
                  #sc.data,
                  sc.object.major, sc.object.minor)
              table.insert(pdf_output.fuzzy_hashes, h)
            else
              lua_util.debugm(N, task, "pdf: skip fuzzy hash from JavaScript: %s, too short: %s",
                  sc.hash, #sc.data)
            end
          end

        end
      end
    elseif not pdf_object.timeout_processing then
      pdf_output.flags.no_objects = true
    end

    -- Propagate from object to output
    if pdf_object.encrypted then
      pdf_output.encrypted = true
    end
    if pdf_object.scripts then
      pdf_output.scripts = true
    end
    -- The same goes for what the document does when it is opened
    pdf_output.text_pages = pdf_object.text_pages
    if pdf_object.has_openaction then
      pdf_output.openaction = true
    end
    if pdf_object.launch then
      pdf_output.launch = true
    end
    -- The output object is copied from the processing one before any work
    -- starts, so a deadline that trips during processing only ever lands on the
    -- processing object; without this PDF_TIMEOUT can never fire
    if pdf_object.timeout_processing then
      pdf_output.timeout_processing = pdf_object.timeout_processing
    end

    return pdf_output, pdf_object.urls
  end
end

-- The name of what is kept in the task for all the files of a message
local message_cache_key = 'lua_content_pdf'
-- The part of the time of a file that the search for URLs has in any case. To make an
-- URL takes less than to parse the object that has it
local url_time_share = 0.5

-- A file can wait in the middle of its work if the calls that are protected from
-- errors can be left and entered again, which is not so in the oldest Lua
local can_wait = coroutine.wrap(function()
  return pcall(coroutine.yield, true)
end)() == true

-- Parses a file, or goes on with it, for `time` seconds; without `time` it has to end
-- with what is known. Returns true if there is nothing more to do for the file
local function run_file(file, task, time)
  local function parse(first_time)
    file.output, file.urls = parse_pdf(file.part:get_content(), task, first_time or 0, file.url_time,
        first_time and file.can_wait and coroutine.yield or nil, file.text_limit)
  end

  local memory = collectgarbage('count')
  local ok, needed, kept_size

  if file.can_wait then
    file.thread = file.thread or coroutine.create(parse)
    ok, needed, kept_size = coroutine.resume(file.thread, time)

    if ok and coroutine.status(file.thread) == 'suspended' then
      file.needed = needed
      file.memory = file.memory + math.max(0, collectgarbage('count') - memory)
      file.kept = kept_size / 1024

      return false
    end

    file.thread = nil
  else
    ok, needed = pcall(parse, time)
  end

  if not ok then
    file.err = needed
  end

  return true
end

-- Parses the files of a message.
--
-- Each of them has the time of `pdf_process_timeout`, and there is a limit for all
-- of them. As long as they need less than that together, all are read to their end.
-- If not, each file has an equal part of the time in any case, whatever the others
-- are, and what a file does not need is for the others. To have it so, a file waits
-- when its part has ended, and goes on when all the others had theirs. A step
-- that needs more than there is left of the part waits as well, and the files that
-- need the least go on first
local function parse_files(files, task)
  local nfiles = #files
  local time_limit = config.pdf_message_timeout or config.pdf_process_timeout * 2
  local time_left = time_limit
  local share = math.min(time_limit / nfiles, config.pdf_process_timeout)
  local text_left = config.max_message_text_size
  local text_share = math.floor(text_left / nfiles)
  local max_memory = config.max_message_memory / 1024
  local memory_limit = collectgarbage('count') + max_memory
  local next_check = memory_limit
  local first_turn = true
  local done, waiting = {}, {}

  -- Gives the size of the text that a file can have, which has `size` bytes of it now
  local function text_limit(file, size)
    text_left = text_left - (size - file.text_size)
    file.text_size = size

    return math.max(size + text_left, text_share)
  end

  local function run(file, time)
    local start_ts = rspamd_util.get_ticks()
    local is_done = run_file(file, task, time)
    local spent = rspamd_util.get_ticks() - start_ts

    file.spent = file.spent + spent
    time_left = time_left - spent

    if is_done then
      local size = 0

      for _, text in ipairs(file.output and file.output.text_pages or {}) do
        size = size + #text
      end

      text_limit(file, size)
      done[#done + 1] = file
    else
      waiting[#waiting + 1] = file
    end
  end

  -- What is parsed stays in the memory for the files that wait, and for the rules. If it
  -- is too much, the rules have to do without the objects, and then some files do not
  -- wait any longer: first the ones that had their part of the time, and of them the
  -- ones that have the most. What the files that are done have found is not a reason for
  -- that: a half of the limit is for the files that wait in any case
  local function check_memory()
    local kept, held = 0, 0

    for _, file in ipairs(waiting) do
      kept = kept + file.kept
      held = held + file.kept + file.memory
    end

    if collectgarbage('count') + kept <= next_check then
      return
    end

    local start_ts = rspamd_util.get_ticks()

    for _, file in ipairs(done) do
      if file.output then
        file.output.objects = nil
      end
    end

    collectgarbage()
    time_left = time_left - (rspamd_util.get_ticks() - start_ts)

    local used = collectgarbage('count') + kept
    local excess = math.min(used - memory_limit, held - max_memory / 2)
    -- To collect takes time, so it is not done again before there is much more
    next_check = math.max(memory_limit, used + max_memory / 4)

    if excess <= 0 then
      return
    end

    local files_left = waiting
    waiting = {}
    sort_list(files_left, function(f1, f2)
      local had_part1, had_part2 = f1.spent >= share, f2.spent >= share

      if had_part1 ~= had_part2 then
        return had_part1
      end

      return f1.memory + f1.kept > f2.memory + f2.kept
    end)

    for _, file in ipairs(files_left) do
      if excess > 0 then
        excess = excess - file.memory - file.kept
        run(file)

        if file.output then
          file.output.objects = nil
        end
      else
        waiting[#waiting + 1] = file
      end
    end
  end

  for _, file in ipairs(files) do
    file.spent, file.needed = 0, 0
    file.memory, file.kept, file.text_size = 0, 0, 0
    file.url_time = share * url_time_share
    file.can_wait = can_wait and nfiles > 1
    file.text_limit = function(size)
      return text_limit(file, size)
    end
  end

  while #files > 0 do
    sort_list(files, function(f1, f2)
      if f1.needed ~= f2.needed then
        return f1.needed < f2.needed
      elseif f1.len ~= f2.len then
        return f1.len < f2.len
      end

      return f1.id < f2.id
    end)

    for i, file in ipairs(files) do
      local time = math.min(config.pdf_process_timeout - file.spent,
          math.max(time_left / (#files - i + 1), first_turn and share or file.needed))

      if time_left <= 0 and not first_turn then
        -- A file that waits for a long step can have most of its part left. It has to
        -- have the step then, as long as all these steps take no more than a half of the
        -- limit
        time = time_left > -time_limit / 2 and share - file.spent or 0
      end

      run(file, time > 0 and time or nil)
      check_memory()
    end

    files, waiting, first_turn = waiting, {}, false
  end
end

-- Gives the file of a part. All the files of the message are parsed for the first of
-- them, so that the time is shared
local function parse_in_message(mpart, task)
  local by_id = task:cache_get(message_cache_key)

  if type(by_id) ~= 'table' then
    -- This module is loaded by that one
    local lua_content = require "lua_content"
    local files = {}

    by_id = {}

    for _, part in ipairs(task:get_parts() or {}) do
      if part:get_length() > 0 and lua_content.get_module_name(part) == 'pdf' then
        local file = { id = part:get_id(), part = part, len = part:get_length() }

        files[#files + 1] = file
        by_id[file.id] = file
      end
    end

    task:cache_set(message_cache_key, by_id)
    parse_files(files, task)
  end

  local id = mpart:get_id()
  local file = by_id[id]

  if not file then
    -- It is not known as a file of this type by its part, or it is parsed once more
    file = { id = id, part = mpart, len = mpart:get_length() }
    parse_files({ file }, task)
  end

  by_id[id] = nil

  return file
end

local function process_pdf(input, mpart, task)
  if not config.enabled then
    -- Skip processing
    return {}
  end

  local output, urls

  if mpart and mpart.get_id and task.cache_get and task.get_parts then
    local file = parse_in_message(mpart, task)

    if file.err then
      error(file.err, 0)
    end

    output, urls = file.output, file.urls
  else
    output, urls = parse_pdf(input, task, config.pdf_process_timeout, config.pdf_process_timeout * url_time_share)
  end

  if output then
    if task.inject_part and output.text_pages and #output.text_pages > 0 then
      task:inject_part('text', output.text_pages, mpart)
    end

    if task.inject_url then
      for _, url in ipairs(urls or {}) do
        task:inject_url(url, mpart)
      end
    end
  end

  return output
end

-- Processes the PDF trailer
-- The key of a trailer that tells that the file is encrypted, followed by
-- whatever can start its value
local encrypt_re = rspamd_regexp.create_cached([=[/\/Encrypt(?:[\s\x00<\[\(\/]|$)/]=])

local root_re = rspamd_regexp.create_cached([=[/\/Root\s+(\d+)\s+(\d+)\s+R\b/]=])

processors.trailer = function(input, task, positions, pdf_object, pdf_output)
  -- Defensive checks
  if not positions or #positions == 0 then
    return
  end

  -- A file has a trailer per update, and a reader starts from the one that
  -- `startxref` leads to, which is not always the last one in the file: a few
  -- bytes after the end of the file that look like a trailer must not hide
  -- the real one. The dictionary follows the keyword at once
  for i = math.max(1, #positions - 16), #positions do
    local pos = positions[i]

    if type(pos) == 'table' and pos[1] then
      local span_ok, head = pcall(input.span, input, pos[1],
          math.min(4096, #input - pos[1] + 1))

      if span_ok and head then
        -- The catalog that this trailer names
        local root = root_re:search(head, true, true)

        if root and root[1] then
          pdf_object.trailer_roots = pdf_object.trailer_roots or {}
          table.insert(pdf_object.trailer_roots, { pos[1],
                                                   { pdf_ref_marker, tostring(root[1][2]), tostring(root[1][3]) } })
        end
      end

      if i < #positions and span_ok and head and encrypt_re:match(head) then
        lua_util.debugm(N, task, "pdf: found encrypted trailer at %s", pos[1])
        pdf_output.encrypted = true
        pdf_object.encrypted = true
        break
      end
    end
  end
  local last_pos = positions[#positions]
  if not last_pos or type(last_pos) ~= 'table' or not last_pos[1] then
    return
  end

  local trailer_len = #input - last_pos[1]

  lua_util.debugm(N, task, 'pdf: process trailer at position %s (%s trailer bytes, %s total length)',
      last_pos[1], trailer_len, #input)

  -- The limit bounds the trailer itself, not where the file happens to put it:
  -- a large document with an ordinary trailer must still be checked for /Encrypt
  if trailer_len > config.max_pdf_trailer then
    pdf_output.long_trailer = trailer_len
    return
  end

  -- Wrap span extraction in pcall
  local span_ok, last_span = pcall(input.span, input, last_pos[1])
  if not span_ok or not last_span then
    lua_util.debugm(N, task, 'pdf: cannot extract trailer span')
    return
  end

  local lines_checked = 0
  -- Wrap lines iteration in pcall
  local iter_ok, iter_err = pcall(function()
    -- Lines are taken as spans rather than strings: stringifying copies a line
    -- of any length into lua before the guards here get to run, and a trailer
    -- with no newline in it is one line
    for line in last_span:lines() do
      local head = line

      if line:len() > config.max_pdf_trailer_line then
        head = line:span(1, config.max_pdf_trailer_line)
      end

      if encrypt_re:match(head) then
        lua_util.debugm(N, task, "pdf: found encrypted line in trailer: %s",
            head)
        pdf_output.encrypted = true
        pdf_object.encrypted = true
        break
      end
      lines_checked = lines_checked + 1

      if lines_checked > config.max_pdf_trailer_lines then
        lua_util.debugm(N, task, "pdf: trailer has too many lines, stop checking")
        pdf_output.long_trailer = trailer_len
        break
      end
    end
  end)
  if not iter_ok then
    lua_util.debugm(N, task, 'pdf: error iterating trailer lines: %s', iter_err)
  end
end

processors.suspicious = function(input, task, positions, pdf_object, pdf_output)
  -- Defensive check for positions
  if not positions or type(positions) ~= 'table' then
    return
  end

  local suspicious_factor = 0.0
  local nexec = 0
  local nencoded = 0
  local close_encoded = 0
  local last_encoded
  for _, match in ipairs(positions) do
    -- Defensive check for match structure
    if type(match) ~= 'table' or not match[1] or not match[2] then
      goto continue_suspicious
    end

    if match[2] == 1 then
      -- netsh
      suspicious_factor = suspicious_factor + 0.5
    elseif match[2] == 2 then
      nexec = nexec + 1
    elseif match[2] == 3 then
      -- Wrap input:sub in pcall for safety
      local sub_ok, enc_data = pcall(input.sub, input, match[1] - 2, match[1] - 1)
      local legal_escape = false

      if sub_ok and enc_data then
        -- Two hex digits
        enc_data = tonumber(tostring(enc_data), 16)

        if enc_data then
          -- Writers escape white space, delimiters and other punctuation in
          -- names (`/Identity#2DH`, `/ABCDEF#2BArial`), while an escaped
          -- letter or digit only hides a name such as /JavaScript
          if not string.char(enc_data):find('^[0-9A-Za-z]$') then
            legal_escape = true
          end
        end
      end

      if not legal_escape then
        nencoded = nencoded + 1

        if last_encoded then
          if match[1] - last_encoded < 8 then
            -- likely consecutive encoded chars, increase factor
            close_encoded = close_encoded + 1
          end
        end
        last_encoded = match[1]

      end
    end
    ::continue_suspicious::
  end

  if nencoded > 10 then
    suspicious_factor = suspicious_factor + nencoded / 10
  end
  if nexec > 1 then
    suspicious_factor = suspicious_factor + nexec / 2.0
  end
  if close_encoded > 4 and nencoded - close_encoded < 5 then
    -- Too many close encoded comparing to the total number of encoded characters
    suspicious_factor = suspicious_factor + 0.5
  end

  lua_util.debugm(N, task, 'pdf: found a suspicious patterns: %s exec, %s encoded (%s close), ' ..
      '%s final factor',
      nexec, nencoded, close_encoded, suspicious_factor)

  if suspicious_factor > 1.0 then
    suspicious_factor = 1.0
  end

  pdf_output.suspicious = suspicious_factor
end

local function generic_table_inserter(positions, pdf_object, output_key, delta)
  -- Defensive checks
  if not positions or type(positions) ~= 'table' then
    return
  end
  if not pdf_object or type(pdf_object) ~= 'table' then
    return
  end
  if not pdf_object[output_key] then
    pdf_object[output_key] = {}
  end
  local shift = #pdf_object[output_key]
  for i, pos in ipairs(positions) do
    -- Check pos is a table with valid first element
    if type(pos) == 'table' and pos[1] then
      pdf_object[output_key][i + shift] = pos[1] + (delta or 0)
    end
  end
end

processors.start_object = function(_, task, positions, pdf_object)
  -- The pattern ends at the last letter of the keyword, and the users of the
  -- positions count from the byte after it
  generic_table_inserter(positions, pdf_object, 'start_objects', 1)
end

processors.end_object = function(_, task, positions, pdf_object)
  generic_table_inserter(positions, pdf_object, 'end_objects', 1)
end

processors.start_stream = function(_, task, positions, pdf_object)
  generic_table_inserter(positions, pdf_object, 'start_streams')
end

processors.end_stream = function(_, task, positions, pdf_object)
  generic_table_inserter(positions, pdf_object, 'end_streams', 1)
end

exports.process = process_pdf
-- Exposed so that tests can lower a limit without waiting for the real one
exports.config = config

return exports