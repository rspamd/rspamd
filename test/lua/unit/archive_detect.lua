--[[
Archives that are not at the start of a part, or that lack a part of
themselves, and what the type of such a part is.
]]

context("Archive detection", function()
  local rspamd_task = require "rspamd_task"
  local rspamd_util = require "rspamd_util"
  local rspamd_text = require "rspamd_text"

  local function u16(n)
    return rspamd_util.pack("<I2", n)
  end
  local function u32(n)
    return rspamd_util.pack("<I4", n)
  end

  -- A zip file of stored members; returns its pieces to take it apart
  local function zip_pieces(names)
    local locals, cd = {}, {}
    local pos = 0

    for _, name in ipairs(names) do
      local data = 'data of ' .. name
      local sizes = u32(0) .. u32(#data) .. u32(#data) .. u16(#name) .. u16(0)
      local lh = "PK\3\4" .. u16(20) .. u16(0) .. u16(0) .. u32(0) .. sizes .. name .. data
      cd[#cd + 1] = "PK\1\2" .. u16(20) .. u16(20) .. u16(0) .. u16(0) .. u32(0) .. sizes ..
          u16(0) .. u16(0) .. u16(0) .. u32(0) .. u32(pos) .. name
      locals[#locals + 1] = lh
      pos = pos + #lh
    end

    local dir = table.concat(cd)
    local eocd = "PK\5\6" .. u16(0) .. u16(0) .. u16(#names) .. u16(#names) ..
        u32(#dir) .. u32(pos) .. u16(0)

    return table.concat(locals), cd, eocd
  end

  local function zip(names)
    local locals, cd, eocd = zip_pieces(names)

    return locals .. table.concat(cd) .. eocd
  end

  local two = { 'a.txt', 'evil.exe' }

  -- Loads a message of one part; returns what the part is and holds
  local function look(blob, ct, disposition)
    local msg = table.concat({
      "Subject: archive",
      "MIME-Version: 1.0",
      "Content-Type: " .. (ct or "application/octet-stream"),
      disposition and ("Content-Disposition: " .. disposition) or "X-None: 1",
      "Content-Transfer-Encoding: base64",
      "",
      tostring(rspamd_util.encode_base64(blob, 76)),
      "",
    }, "\r\n")
    local _, task = rspamd_task.load_from_string(msg, rspamd_config)
    task:process_message()

    local res = { names = {} }

    for _, p in ipairs(task:get_parts()) do
      res.ext = p:get_detected_ext()
      res.is_archive = p:is_archive()
      res.is_text = p:is_text()

      if res.is_archive then
        local arch = p:get_archive()
        res.unreadable = arch:is_unreadable()
        res.obfuscated = arch:is_obfuscated()
        res.encrypted = arch:is_encrypted()
        res.type = arch:get_type()
        res.names = arch:get_files()
      end
    end

    task:destroy()

    return res
  end

  -- A 7z file with a plain header: the files information only
  local function wide(str)
    return (str:gsub('.', '%0\0'))
  end
  local function sz_names(names, raw)
    local body = '\0'

    for _, n in ipairs(names) do
      body = body .. (raw and n or wide(n)) .. '\0\0'
    end

    return '\17' .. string.char(#body) .. body
  end
  local function sz(nfiles, props)
    local header = '\1\5' .. string.char(nfiles) .. props .. '\0\0'

    return '7z\188\175\39\28\0\4' .. '\0\0\0\0' .. rspamd_util.pack('<I8', 0) ..
        rspamd_util.pack('<I8', #header) .. '\0\0\0\0' .. header
  end

  local function sorted(names)
    table.sort(names)

    return table.concat(names, '|')
  end

  local koly = 'koly\0\0\0\4\0\0\2\0' .. string.rep('\0', 500)

  test("A zip file is listed as before", function()
    local res = look(zip(two))
    assert_equal('zip', res.ext)
    assert_equal('a.txt|evil.exe', sorted(res.names))
  end)

  test("Data in front of a zip file does not hide it", function()
    local res = look('some junk' .. zip(two))
    assert_true(res.is_archive)
    assert_equal('zip', res.ext)
    assert_equal('a.txt|evil.exe', sorted(res.names))
  end)

  test("A program with a zip file after it is a program with files", function()
    local res = look('MZ' .. string.rep('\0', 4000) .. zip(two))
    assert_true(res.is_archive)
    assert_equal('exe', res.ext)
    assert_equal('a.txt|evil.exe', sorted(res.names))
  end)

  test("A program that holds the magic of an archive is not one", function()
    local body = 'MZ' .. string.rep('\0', 200) .. 'PK\3\4' .. string.rep('\255', 64) ..
        'Rar!\26\7\1\0' .. string.rep('\255', 64) .. '7z\188\175\39\28' .. string.rep('\255', 64) ..
        'PK\5\6' .. string.rep('\0', 18)
    local res = look(body)
    assert_false(res.is_archive)
    assert_equal('exe', res.ext)
  end)

  test("The 7z archive that 7-Zip opens is listed, not only the one at the start", function()
    -- Sets the right checksum of the start header
    local function right(archive)
      local place = archive:sub(13, 32)

      return archive:sub(1, 8) .. u32(rspamd_text.fromstring(place):crc32()) .. place .. archive:sub(33)
    end

    local wrong, evil = sz(1, sz_names({ 'a.txt' })), right(sz(1, sz_names({ 'evil.exe' })))
    local broken = '7z\188\175\39\28\0\4' .. string.rep('\255', 100)
    -- Its header is packed: a.txt, and a name with characters that are not ASCII
    local packed = tostring(rspamd_util.decode_base64(table.concat {
      'N3q8ryccAASx8LXHVwAAAAAAAAASAAAAAAAAAACkRhloZWxsbyEKeAoBBAYAAgkHAgAHCwIA',
      'AQEAAQEADAcCAAgKAQLh/38fCOpGAAAFAhkFAAAAAAARHQBhAC4AdAB4AHQAAACsID3YAN4u',
      'AHQAeAB0AAAAAAAXBgkBCU4ABwsBAAEBAAxOAAA=' }))

    for _, c in ipairs({
      { wrong .. evil, 'a.txt|evil.exe', false },
      { wrong .. 'data' .. wrong .. broken .. evil, 'a.txt|evil.exe', false },
      { sz(1, sz_names({ 'b' })) .. packed, 'a.txt|b|\226\130\172\240\159\152\128.txt', false },
      -- The first one is not what 7-Zip reads, so its state is not told
      { broken .. evil, 'evil.exe', false },
      { broken .. wrong, '', true },
      { wrong .. right(broken), 'a.txt', true },
      -- 7-Zip looks no further than at the first right one
      { wrong .. evil .. right(sz(1, sz_names({ 'c' }))), 'a.txt|evil.exe', false },
      { evil .. right(wrong), 'evil.exe', false },
      -- As before if there is none
      { wrong .. sz(1, sz_names({ 'evil.exe' })), 'a.txt', false },
      { wrong .. evil:sub(1, 31), 'a.txt', false },
    }) do
      local res = look(c[1])
      assert_equal(c[2], sorted(res.names))
      assert_equal(c[3], res.unreadable)
    end

    -- Encrypted files of the first one do not explain that the other one has no names
    local header = '\1\4' .. '\7\11\1\0' .. '\1\36\6\241\7\1\2\0\0' .. '\12\9\0\0' ..
        '\5\1' .. sz_names({ 'a.txt' }) .. '\0\0'
    local encrypted = '7z\188\175\39\28\0\4' .. '\0\0\0\0' .. rspamd_util.pack('<I8', 0) ..
        rspamd_util.pack('<I8', #header) .. '\0\0\0\0' .. header

    for _, c in ipairs({ { evil, 'a.txt|evil.exe', false }, { right(sz(1, '')), 'a.txt', true } }) do
      local res = look(encrypted .. c[1])
      assert_equal(c[2], sorted(res.names))
      assert_true(res.encrypted)
      assert_equal(c[3], res.unreadable)
    end

    -- A program may hold the magic of an archive before the archive itself
    local res = look('MZ' .. string.rep('\0', 200) .. broken .. evil)
    assert_equal('evil.exe', sorted(res.names))
    assert_false(res.unreadable)
  end)

  test("The end of a disk image after a zip file leaves a zip file", function()
    local locals, cd, eocd = zip_pieces(two)
    -- As the comment of the archive
    local res = look(locals .. table.concat(cd) .. eocd:sub(1, -3) .. u16(#koly) .. koly)
    assert_equal('zip', res.ext)
    assert_equal('a.txt|evil.exe', sorted(res.names))
  end)

  test("A disk image is told by its end when its start tells nothing", function()
    assert_equal('dmg', look(string.rep('\1\2\3\4', 512) .. koly).ext)
    -- Images of bzip2 chunks start as a bzip2 stream
    assert_equal('dmg', look('BZh91AY&SY' .. string.rep('\1\2\3\4', 512) .. koly).ext)
  end)

  test("A zip file with no central directory is listed by its local headers", function()
    local locals = zip_pieces(two)
    local res = look(locals)
    assert_true(res.is_archive)
    assert_equal('a.txt|evil.exe', sorted(res.names))
  end)

  test("A record of the directory that does not read does not hide the files", function()
    local locals, cd, eocd = zip_pieces(two)
    local res = look(locals .. cd[1] .. 'XX' .. cd[2]:sub(3) .. eocd)
    assert_true(res.is_archive)
    assert_equal('a.txt|evil.exe', sorted(res.names))
  end)

  test("A rar file after other data is listed", function()
    local function block(body)
      local sized = string.char(#body) .. body
      return u32(rspamd_text.fromstring(sized):crc32()) .. sized
    end
    local name, data = 'evil.exe', 'MZ'
    local rar = "Rar!\26\7\1\0" .. block("\1\0\0") ..
        block("\2\2" .. string.char(#data) .. "\0" .. string.char(#data) .. "\32\0\0" ..
          string.char(#name) .. name) .. data .. block("\5\0\0")

    assert_equal('evil.exe', sorted(look(rar).names))

    local res = look('MZ' .. string.rep('\0', 3000) .. rar)
    assert_true(res.is_archive)
    assert_equal('rar', res.type)
    assert_equal('exe', res.ext)
    assert_equal('evil.exe', sorted(res.names))
  end)

  test("The ids in a 7z header are numbers of any length", function()
    -- 7-Zip shows the last list of names, whatever the length of its id is
    local evil = sz_names({ 'evil.exe' }):sub(2)

    for _, id in ipairs({ '\17', '\128\17', '\192\17\0', '\255\17' .. string.rep('\0', 7) }) do
      local res = look(sz(1, sz_names({ 'a.txt' }) .. id .. evil))
      assert_equal('a.txt|evil.exe', sorted(res.names))
      assert_false(res.unreadable)
    end

    -- These numbers only end as the id of the names
    for _, id in ipairs({ '\129\17', '\255\17\0\0\0\1\0\0\0' }) do
      assert_equal('a.txt', sorted(look(sz(1, sz_names({ 'a.txt' }) .. id .. evil)).names))
    end

    -- All ids of a header take two bytes
    local function id(n)
      return '\128' .. string.char(n)
    end

    local streams = id(6) .. '\0\1' .. id(9) .. '\6' .. id(10) .. '\1\222\173\190\239' .. id(0) ..
        id(7) .. id(11) .. '\1\0' .. '\1\1\0' .. id(12) .. '\6' .. id(10) .. '\1\222\173\190\239' .. id(0) ..
        id(8) .. id(13) .. '\2' .. id(9) .. '\1' .. id(10) .. '\1\222\173\190\239\222\173\190\239' .. id(0) .. id(0)
    local header = id(1) .. id(2) .. id(48) .. '\1x' .. id(0) .. id(3) .. streams .. id(4) .. streams ..
        id(5) .. '\2' .. id(25) .. '\1\0' .. id(17) .. sz_names(two):sub(2) .. id(0) .. id(0)
    local res = look('7z\188\175\39\28\0\4' .. '\0\0\0\0' .. rspamd_util.pack('<I8', 0) ..
      rspamd_util.pack('<I8', #header) .. '\0\0\0\0' .. header)
    assert_equal('a.txt|evil.exe', sorted(res.names))
    assert_false(res.unreadable)
  end)

  test("A 7z file after other data is listed", function()
    local sz = rspamd_util.decode_base64(table.concat {
      'N3q8ryccAASfon6QDAAAAAAAAACmAAAAAAAAAKbERhcBAAdoZWxsbwp4CgABBAYAAQkMAAcL',
      'AQABISEBAAwIAAgNAgkGCgEgMDo2HwjqRgAABQQOAcAPAUARNwBkAAAAZQBtAHAAdAB5AC4A',
      'YgBpAG4AAABhAC4AdAB4AHQAAABkAC8AaQBuAC4AdAB4AHQAAAAZBAAAAAAUIgEAAAhxVS9L',
      '3QEACHFVL0vdAQCpGw8vS90BAAhxVS9L3QEVEgEAEIDtQSCApIEggKSBIICkgQAA',
    })
    local plain = look(tostring(sz))
    assert_true(#plain.names > 0)

    local res = look('MZ' .. string.rep('\0', 3000) .. tostring(sz))
    assert_true(res.is_archive)
    assert_equal('7z', res.type)
    assert_equal(sorted(plain.names), sorted(res.names))
  end)

  test("A 7z folder of several packed streams has one digest", function()
    -- BCJ2 as 7-Zip packs programs: 4 coders, 7 streams in and 4 out, 4 packed
    local lzma = '\35\3\1\1' .. '\5\93\0\0\1\0'
    local folder = '\4' .. '\20\3\3\1\27\4\1' .. lzma .. lzma .. lzma ..
        '\0\1' .. '\1\2' .. '\2\3' .. '\6\5\4\3'
    local header = '\1\4' .. '\7\11\1\0' .. folder .. '\12\9\9\9\9' .. '\10\1\222\173\190\239' .. '\0' ..
        '\8\0' .. '\0' .. '\5\1' .. sz_names({ 'evil.exe' }) .. '\0\0'
    local res = look('7z\188\175\39\28\0\4' .. '\0\0\0\0' .. rspamd_util.pack('<I8', 0) ..
      rspamd_util.pack('<I8', #header) .. '\0\0\0\0' .. header)
    assert_equal('evil.exe', sorted(res.names))
    assert_false(res.unreadable)
  end)

  test("A zip file sent as a text file to save is an archive", function()
    local text = string.rep('Just some words of plain text here. ', 8) .. '\r\n'
    local locals, cd, eocd = zip_pieces(two)
    local body = text .. locals .. table.concat(cd) .. eocd:sub(1, -3) .. u16(#text) .. text
    local res = look(body, 'text/plain', 'attachment; filename="doc.zip"')
    assert_true(res.is_archive)
    assert_equal('a.txt|evil.exe', sorted(res.names))

    -- What a client shows as text stays text
    res = look(body, 'text/plain')
    assert_false(res.is_archive)
    assert_true(res.is_text)
  end)

  test("The names of a plain 7z header stay when a packed one follows", function()
    local header = '\1\5\1' .. sz_names({ 'evil.exe' }) .. '\0' .. '\23'
    local res = look('7z\188\175\39\28\0\4' .. '\0\0\0\0' .. rspamd_util.pack('<I8', 0) ..
      rspamd_util.pack('<I8', #header) .. '\0\0\0\0' .. header)
    assert_equal('evil.exe', sorted(res.names))
  end)

  test("Files in a directory of a document do not make a document", function()
    assert_equal('zip', look(zip({ 'xl/a', 'xl/b', 'evil.exe' })).ext)
    assert_equal('zip', look(zip({ 'word/a', 'word/b', 'word/c' })).ext)
    assert_equal('xlsx', look(zip({ '[Content_Types].xml', 'xl/workbook.xml' })).ext)
    assert_equal('docx', look(zip({ '[Content_Types].xml', 'word/document.xml' })).ext)
  end)

  test("Some folders of a 7z file may have a digest of their own", function()
    local folder = '\1\1\0'

    -- Two folders with a digest of the first or of the second one, and four files in them
    for _, c in ipairs({
      { '\128', '\1\3', 3 },
      { '\64', '\3\1', 3 },
      { '\128', '\3\1', 4 },
      { '\64', '\1\3', 4 },
    }) do
      local digests = '\10\1' .. string.rep('\222\173\190\239', c[3])
      local header = '\1\4' .. '\7\11\2\0' .. folder .. folder .. '\12\9\9' ..
          '\10\0' .. c[1] .. '\222\173\190\239' .. '\0' ..
          '\8\13' .. c[2] .. '\9\1\1' .. digests .. '\0' .. '\0' ..
          '\5\4' .. sz_names({ 'a', 'b', 'c', 'evil.exe' }) .. '\0\0'
      local res = look('7z\188\175\39\28\0\4' .. '\0\0\0\0' .. rspamd_util.pack('<I8', 0) ..
        rspamd_util.pack('<I8', #header) .. '\0\0\0\0' .. header)
      assert_equal('a|b|c|evil.exe', sorted(res.names))
      assert_false(res.unreadable)
    end
  end)

  test("An archive that starts as one and does not read is told", function()
    for _, magic in ipairs({ '7z\188\175\39\28\0\4', 'Rar!\26\7\1\0', 'Rar!\26\7\0',
                             'PK\3\4' }) do
      local res = look(magic .. string.rep('\255', 100))
      assert_true(res.is_archive, magic)
      assert_true(res.unreadable, magic)
      assert_equal(0, #res.names)
    end

    local res = look(zip(two))
    assert_false(res.unreadable)
  end)

  test("What 7-Zip skips in the streams of a 7z header is skipped", function()
    local crc = '\222\173\190\239'
    -- Read as anything but the data of a property, it ends the streams and lists a.txt
    local decoy = '\0\0' .. '\5\1' .. sz_names({ 'a.txt' }) .. '\0\0'

    for _, c in ipairs({
      -- Before a list that 7-Zip waits for only that list is read, and only once
      { '\6\0\1', { 10, 11, 12, 13, 48 }, '\9\6' .. '\0' },
      { '\6\0\1' .. '\9\6', { 9, 11, 48 }, '\10\1' .. crc .. '\0' },
      { '\6\0\1' .. '\9\6' .. '\10\1' .. crc, { 9, 48 }, '\0' },
      { '\7', { 9, 10, 12, 48 }, '\11\1\0\1\1\0' .. '\12\6' .. '\0' },
      { '\7' .. '\11\1\0\1\1\0', { 10, 11, 48 }, '\12\6' .. '\0' },
      { '\7' .. '\11\1\0\1\1\0' .. '\12\6', { 11, 12, 48 }, '\10\1' .. crc .. '\0' },
      { '\7' .. '\11\1\0\1\1\0' .. '\12\6' .. '\10\1' .. crc, { 11, 12, 48 }, '\0' },
      { '\7' .. '\11\1\0\1\1\0' .. '\12\6' .. '\0' .. '\8', { 11, 12, 48 }, '\13\2' .. '\9\1' .. '\0' },
      { '\7' .. '\11\1\0\1\1\0' .. '\12\6' .. '\0' .. '\8' .. '\13\2', { 11, 12, 48 }, '\9\1' .. '\0' },
      { '\7' .. '\11\1\0\1\1\0' .. '\12\6' .. '\0' .. '\8' .. '\13\2' .. '\9\1', { 9, 13, 48 },
        '\10\1' .. crc .. crc .. '\0' },
      { '\7' .. '\11\1\0\1\1\0' .. '\12\6' .. '\0' .. '\8' .. '\10\1' .. crc, { 9, 13, 48 }, '\0' },
    }) do
      for _, id in ipairs(c[2]) do
        local header = '\1\4' .. c[1] .. string.char(id, #decoy) .. decoy .. c[3] .. '\0' ..
            '\5\1' .. sz_names({ 'evil.exe' }) .. '\0\0'
        local res = look('7z\188\175\39\28\0\4' .. '\0\0\0\0' .. rspamd_util.pack('<I8', 0) ..
          rspamd_util.pack('<I8', #header) .. '\0\0\0\0' .. header)
        assert_equal('evil.exe', sorted(res.names), string.format('%d after %q', id, c[1]))
        assert_false(res.unreadable)
      end
    end
  end)

  test("The optional parts of a gzip header are read in their order", function()
    local function gz(flags, optional)
      return '\31\139\8' .. string.char(flags) .. '\0\0\0\0\0\3' .. optional ..
          '\3\0' .. string.rep('\0', 8)
    end

    assert_equal('evil.exe', sorted(look(gz(8, 'evil.exe\0')).names))
    -- A checksum of the header stands after the name, not before it
    assert_equal('evil.exe', sorted(look(gz(8 + 2, 'evil.exe\0\1\2')).names))
    -- An extra field before the name
    assert_equal('evil.exe', sorted(look(gz(8 + 4, '\4\0abcd' .. 'evil.exe\0')).names))
    assert_equal('evil.exe', sorted(look(gz(8 + 4 + 2, '\4\0abcd' .. 'evil.exe\0\1\2')).names))

    -- An empty name is no name: the data after it is not one
    local res = look(gz(8, '\0') .. 'x.pdf.exe\0')
    assert_true(res.is_archive)
    assert_equal(0, #res.names)
    assert_false(res.obfuscated)

    -- No name at all
    res = look(gz(0, ''))
    assert_true(res.is_archive)
    assert_equal(0, #res.names)
  end)

  test("What is known of a gzip file is told", function()
    local function gz(flags, optional)
      return '\31\139\8' .. string.char(flags) .. '\0\0\0\0\0\3' .. optional ..
          '\3\0' .. string.rep('\0', 8)
    end
    local function check(res, names, flag)
      assert_equal('gz', res.type)
      assert_equal(names, sorted(res.names))
      for _, f in ipairs({ 'encrypted', 'unreadable', 'obfuscated' }) do
        assert_equal(f == flag, res[f], f)
      end
    end
    local as_file = 'attachment; filename="doc.txt.gz"'

    -- The name in the header, that of the attachment, and none of them
    check(look(gz(8, 'evil.exe\0'), nil, as_file), 'evil.exe')
    check(look(gz(0, ''), nil, as_file), 'doc.txt')
    check(look(gz(0, '')), '')
    -- Bit 5 is for encryption
    check(look(gz(32 + 8, 'evil.exe\0'), nil, as_file), 'evil.exe', 'encrypted')
    -- The data ends in the name; the name of the attachment does not hide that
    check(look(gz(8, 'evil.exe\0'):sub(1, 14), nil, as_file), '', 'unreadable')
    -- U+202E turns the rest of the name
    check(look(gz(8, 'doc\226\128\174fdp.exe\0')), 'doc\226\128\174fdp.exe', 'obfuscated')
  end)

  test("An encrypted 7z file with a plain header is told", function()
    local header = '\1\4' .. '\7\11\1\0' .. '\1\36\6\241\7\1\2\0\0' .. '\12\9\0' .. '\0' ..
        '\5\1' .. sz_names({ 'evil.exe' }) .. '\0\0'
    local res = look('7z\188\175\39\28\0\4' .. '\0\0\0\0' .. rspamd_util.pack('<I8', 0) ..
      rspamd_util.pack('<I8', #header) .. '\0\0\0\0' .. header)
    assert_equal('evil.exe', sorted(res.names))
    assert_true(res.encrypted)
    assert_false(res.unreadable)
  end)

  test("Files of all archives in a message have one limit", function()
    local function sz_many(n)
      local body = '\0' .. string.rep('a\0\0\0', n)
      local header = '\1\5\240' .. rspamd_util.pack('<I4', n) .. '\17\240' ..
          rspamd_util.pack('<I4', #body) .. body .. '\0\0'

      return '7z\188\175\39\28\0\4' .. '\0\0\0\0' .. rspamd_util.pack('<I8', 0) ..
          rspamd_util.pack('<I8', #header) .. '\0\0\0\0' .. header
    end
    local msg = { "Subject: archives", "MIME-Version: 1.0", 'Content-Type: multipart/mixed; boundary="b1"', "" }

    for _, blob in ipairs({ sz_many(99990), sz_many(20), '\31\139\8\8\0\0\0\0\0\3evil.exe\0\3\0' }) do
      msg[#msg + 1] = "--b1\r\nContent-Type: application/octet-stream\r\nContent-Transfer-Encoding: base64\r\n"
      msg[#msg + 1] = tostring(rspamd_util.encode_base64(blob, 76))
    end

    msg[#msg + 1] = "--b1--\r\n"
    local _, task = rspamd_task.load_from_string(table.concat(msg, "\r\n"), rspamd_config)
    task:process_message()
    local res = {}

    for _, arch in ipairs(task:get_archives()) do
      res[#res + 1] = string.format('%s %d %s', arch:get_type(), #arch:get_files(), arch:is_truncated())
    end

    task:destroy()
    assert_equal('7z 99990 false|7z 10 true|gz 0 true', table.concat(res, '|'))
  end)

  test("The number of digests in a 7z file is not cut to 32 bits", function()
    -- A folder of 2^32 + 1 files and a digest of one
    local header = '\1\4' .. '\7\11\1\0' .. '\1\1\0' .. '\12\1\0' ..
        '\8\13' .. '\248\1\0\0\0\1' .. '\10\1\222\173\190\239' .. '\0' .. '\0' ..
        '\5\1' .. sz_names({ 'evil.exe' }) .. '\0\0'
    local res = look('7z\188\175\39\28\0\4' .. '\0\0\0\0' .. rspamd_util.pack('<I8', 0) ..
      rspamd_util.pack('<I8', #header) .. '\0\0\0\0' .. header)
    assert_equal(0, #res.names)
    assert_true(res.unreadable)
  end)

  test("A 7z file may have any number of folders", function()
    -- As 7-Zip writes with -ms=off: a folder with a digest for each of 10000 files
    local n = 10000
    local num = '\192' .. rspamd_util.pack('<I2', n)
    local crcs = string.rep('\222\173\190\239', n)
    local bitmap = '\0' .. string.rep('\255', n / 8)
    local names = '\0' .. string.rep(wide('a.exe') .. '\0\0', n)
    local pack = '\6\0' .. num .. '\9' .. string.rep('\1', n) .. '\0'
    local folders = '\7\11' .. num .. '\0' .. string.rep('\1\1\0', n) .. '\12' .. string.rep('\1', n)
    local files = '\5' .. num .. '\17\224' .. rspamd_util.pack('<I3', #names) .. names .. '\0'

    for _, streams in ipairs({
      pack .. folders .. '\10\1' .. crcs .. '\0',
      pack .. folders .. '\0' .. '\8\10\1' .. crcs .. '\0',
      -- One bit for each digest
      pack .. folders .. '\10' .. bitmap .. crcs .. '\0',
      pack .. folders .. '\0' .. '\8\10' .. bitmap .. crcs .. '\0',
    }) do
      local header = '\1\4' .. streams .. '\0' .. files .. '\0'
      local res = look('7z\188\175\39\28\0\4' .. '\0\0\0\0' .. rspamd_util.pack('<I8', 0) ..
        rspamd_util.pack('<I8', #header) .. '\0\0\0\0' .. header)
      assert_equal(n, #res.names)
      assert_equal('a.exe', res.names[n])
      assert_false(res.unreadable)
    end
  end)

  test("Names of a 7z file are read past what is not known", function()
    assert_equal('a.txt|evil.exe', sorted(look(sz(2, sz_names({ 'a.txt', 'evil.exe' }))).names))
    -- A property of another kind before the names, and one that is not known
    assert_equal('a.txt|evil.exe',
      sorted(look(sz(2, '\24\1\0' .. sz_names({ 'a.txt', 'evil.exe' }))).names))
    assert_equal('a.txt|evil.exe',
      sorted(look(sz(2, '\48\2\0\0' .. sz_names({ 'a.txt', 'evil.exe' }))).names))
    -- An empty name does not end the list
    local res = look(sz(2, sz_names({ '', 'evil.exe' })))
    assert_equal('evil.exe', sorted(res.names))
    assert_false(res.unreadable)
  end)

  test("Numbers of a 7z file are read in all their lengths", function()
    local body = '\0' .. wide('a.txt') .. '\0\0' .. wide('evil.exe') .. '\0\0'

    -- The first byte has as many leading ones as there are bytes after it
    for more, first in ipairs({ 0x80, 0xc0, 0xe0, 0xf0, 0xf8, 0xfc, 0xfe, 0xff }) do
      local size = string.char(first) .. rspamd_util.pack('<I8', #body):sub(1, more)
      local res = look(sz(2, '\17' .. size .. body))
      assert_equal('a.txt|evil.exe', sorted(res.names), string.format('%d more bytes', more))
      assert_false(res.unreadable)
    end
  end)

  test("Characters that hide a name are told in a 7z file as in a zip file", function()
    assert_false(look(sz(1, sz_names({ 'evil.exe' }))).obfuscated)
    -- U+202E, U+200B and a control character
    for _, hidden in ipairs({ '\46\32', '\11\32', '\1\0' }) do
      local res = look(sz(1, sz_names({ wide('doc') .. hidden .. wide('fdp.exe') }, true)))
      assert_equal(1, #res.names)
      assert_true(res.obfuscated)
    end
  end)

  test("What follows a cut name of a 7z file is not searched again", function()
    -- A section of one file in the names of the one before it, over and over
    local function nested(size)
      local parts, pos = {}, 0

      while pos < size - 80000 do
        local left = size - pos - 7

        -- Two zero bytes would end a name
        while left % 256 == 0 or math.floor(left / 256) % 256 == 0 do
          left = left - 1
        end

        parts[#parts + 1] = '\5\1\17\224' .. rspamd_util.pack('<I4', left):sub(1, 3) .. '\0'
        pos = pos + 8
      end

      return '\1' .. table.concat(parts) .. string.rep('\170', size - pos)
    end

    local function timed(header)
      local blob = '7z\188\175\39\28\0\4' .. '\0\0\0\0' .. rspamd_util.pack('<I8', 0) ..
          rspamd_util.pack('<I8', #header) .. '\0\0\0\0' .. header
      local t = os.clock()
      local res = look(blob)
      assert_equal(0, #res.names)
      assert_true(res.unreadable)

      return os.clock() - t
    end

    local plain_time = timed(string.rep('\170', 1024 * 1024))
    local nested_time = timed(nested(1024 * 1024))
    assert_true(nested_time < plain_time * 4 + 0.5,
      string.format('%.3f s for nested names, %.3f s for others', nested_time, plain_time))

    -- The names before the cut one stay, and the properties after them are read
    local cut = '\0' .. wide('a.txt') .. '\0\0' .. wide('b')
    local res = look(sz(2, '\17' .. string.char(#cut) .. cut .. sz_names({ 'evil.exe' })))
    assert_equal('a.txt|evil.exe', sorted(res.names))
  end)

  test("Text that starts as an archive stays text", function()
    local function alternative(prefix)
      local msg = table.concat({
        "Subject: text", "MIME-Version: 1.0",
        'Content-Type: multipart/alternative; boundary="b1"', "",
        "--b1", "Content-Type: text/plain; charset=utf-8", "Content-Transfer-Encoding: 8bit", "",
        prefix .. " plain words here http://plain.example.com/a", "",
        "--b1", "Content-Type: text/html; charset=utf-8", "Content-Transfer-Encoding: 8bit", "",
        prefix .. ' <a href="http://html.example.com/b">html words here</a>', "",
        "--b1--", "" }, "\r\n")
      local _, task = rspamd_task.load_from_string(msg, rspamd_config)
      task:process_message()
      local ntext, nurls, narch = #task:get_text_parts(), #task:get_urls(), #(task:get_archives() or {})
      task:destroy()

      return ntext, nurls, narch
    end

    for _, prefix in ipairs({ '', '\31\139\8\0', 'PK\3\4', '7z\188\175\39\28\0\4' }) do
      local ntext, nurls, narch = alternative(prefix)
      assert_equal(2, ntext, prefix)
      assert_equal(2, nurls, prefix)
      assert_equal(0, narch, prefix)
    end
  end)

  test("A 7z file with names that are not read is told", function()
    local names = sz_names({ 'a.txt' })

    for what, list in pairs({
      ['in another stream'] = '\17\2\1\0',
      ['with no end'] = '\17\5\0e\0x\0',
      ['longer than the data'] = '\17\127\0',
    }) do
      local archive = sz(1, names .. list)
      local res = look(archive)
      assert_equal('a.txt', sorted(res.names), what)
      assert_true(res.unreadable, what)

      -- What is listed is not dropped for that when the archive is after other data
      res = look('MZ' .. string.rep('\0', 3000) .. archive)
      assert_equal('a.txt', sorted(res.names), what)
      assert_true(res.unreadable, what)
    end

    -- Three files and two names
    local res = look(sz(3, sz_names(two)))
    assert_equal('a.txt|evil.exe', sorted(res.names))
    assert_true(res.unreadable)
    -- More names than files are not shown by 7-Zip either
    res = look(sz(1, sz_names(two)))
    assert_equal('a.txt', sorted(res.names))
    assert_false(res.unreadable)
  end)

  test("A text file with an archive after its text is read as text", function()
    local text = string.rep('Just some words of plain text here. ', 8) .. 'http://example.com/x\r\n'
    local res = look(text .. zip(two), 'text/plain', 'attachment; filename="notes.txt"')
    assert_false(res.is_archive)
    assert_true(res.is_text)
  end)

  test("A 7z file that has data and no header cannot be read", function()
    local archive = sz(1, sz_names({ 'evil.exe' }))
    local before, after = archive:sub(1, 8), 'data' .. archive:sub(33)
    assert_equal('evil.exe', sorted(look(archive).names))

    -- The header has no place and no size, or it has no size only
    for _, start in ipairs({ string.rep('\0', 24),
                             '\0\0\0\0' .. rspamd_util.pack('<I8', 1) .. string.rep('\0', 12) }) do
      local res = look(before .. start .. after)
      assert_true(res.is_archive)
      assert_true(res.unreadable)
      assert_equal(0, #res.names)
    end
  end)

  test("An empty 7z file is not one that cannot be read", function()
    local res = look('7z\188\175\39\28\0\4' .. string.rep('\0', 24))
    assert_true(res.is_archive)
    assert_false(res.unreadable)
    assert_equal(0, #res.names)
  end)

  test("A 7z folder with more streams than it can list is not read", function()
    -- One coder: 2^63 streams in and one out, so 2^63 packed ones to list
    local folder = '\1' .. '\17\0' .. '\255' .. string.rep('\0', 7) .. '\128' .. '\1'
    local header = '\1\4' .. '\7\11\1\0' .. folder .. '\12\1\0' .. '\0' ..
        '\5\1' .. sz_names({ 'evil.exe' }) .. '\0\0'
    local res = look('7z\188\175\39\28\0\4' .. '\0\0\0\0' .. rspamd_util.pack('<I8', 0) ..
      rspamd_util.pack('<I8', #header) .. '\0\0\0\0' .. header)
    assert_true(res.is_archive)
    assert_equal(0, #res.names)
    assert_true(res.unreadable)
  end)

  test("Files listed by local headers are files, not other names of files", function()
    local locals = zip_pieces({ 'setup.exe' })
    local msg = table.concat({
      "Subject: archive", "MIME-Version: 1.0", "Content-Type: application/zip",
      "Content-Transfer-Encoding: base64", "",
      tostring(rspamd_util.encode_base64(locals, 76)), "" }, "\r\n")
    local _, task = rspamd_task.load_from_string(msg, rspamd_config)
    task:process_message()
    local files = task:get_archives()[1]:get_files_full()
    task:destroy()
    assert_equal(1, #files)
    assert_equal('setup.exe', files[1].name)
    assert_false(files[1].alias)
  end)

  test("The header of a 7z file with an empty start header is found from the end", function()
    -- A version, and no place of the header
    local start = '7z\188\175\39\28\0\4' .. string.rep('\0', 24)

    local function header(names, padding)
      return '\1\4\0' .. '\5\1' .. '\14\1\128' .. names .. (padding or '') .. '\0\0'
    end

    -- 7-Zip looks at the last 512 bytes, and at the last header in them
    local a, evil = sz_names({ 'a.txt' }), sz_names({ 'evil.exe' })
    local left = 512 - #header(evil) - 3
    local whole = header(evil, '\25\129' .. string.char(left - 256) .. string.rep('\1', left))
    assert_equal(512, #whole)

    -- One with the right checksum
    local place = rspamd_util.pack('<I8', 0) .. rspamd_util.pack('<I8', 1) .. '\0\0\0\0'
    local later = start:sub(1, 8) .. u32(rspamd_text.fromstring(place):crc32()) .. place ..
        '\1\5\1' .. evil .. '\0\0'
    -- The header is packed: a.txt, and a name with characters that are not ASCII
    local packed = tostring(rspamd_util.decode_base64(table.concat {
      'N3q8ryccAASx8LXHVwAAAAAAAAASAAAAAAAAAACkRhloZWxsbyEKeAoBBAYAAgkHAgAHCwIA',
      'AQEAAQEADAcCAAgKAQLh/38fCOpGAAAFAhkFAAAAAAARHQBhAC4AdAB4AHQAAACsID3YAN4u',
      'AHQAeAB0AAAAAAAXBgkBCU4ABwsBAAEBAAxOAAA=' }))

    for _, c in ipairs({
      { start .. header(evil), 'evil.exe', false },
      { start .. 'data' .. header(evil), 'evil.exe', false },
      { start .. 'data' .. header(a) .. header(evil), 'evil.exe', false },
      { start .. 'data' .. whole, 'evil.exe', false },
      { start .. packed:sub(33), 'a.txt|\226\130\172\240\159\152\128.txt', false },
      -- Further in a file 7-Zip takes no empty start header, but the next right one
      { start .. 'data' .. later .. header(a), 'a.txt|evil.exe', false },
      { start .. header('\17\2\1\0') .. later, 'evil.exe', true },
      -- Not found
      { start .. whole:sub(1, 2) .. '\0' .. whole:sub(3), '', true },
      { start .. header(evil) .. '\1', '', true },
      { start:sub(1, 6) .. '\0\0' .. start:sub(9) .. header(evil), '', true },
      { start .. string.rep('\0', 600), '', true },
      { start .. '\1\4', '', true },
    }) do
      local res = look(c[1])
      assert_equal(c[2], sorted(res.names))
      assert_equal(c[3], res.unreadable)
    end

    local res = look('MZ' .. string.rep('\0', 200) .. start .. 'data' .. later .. header(a))
    assert_equal('a.txt|evil.exe', sorted(res.names))
    assert_false(res.unreadable)
  end)

  test("A packed 7z header is read as 7-Zip reads it", function()
    local function num(n)
      return '\240' .. rspamd_util.pack('<I4', n)
    end
    local function crc(data)
      return u32(rspamd_text.fromstring(data):crc32())
    end
    -- An archive whose header is `data` unpacked by the coders of `folders`, or a copy of it
    local function packed(data, folders, size, digest)
      local info = '\23\6\1\1\9' .. num(#data) .. '\0' .. '\7\11' .. (folders or '\1\0\1\1\0') ..
          '\12' .. num(size or #data) .. '\10\1' .. (digest or crc(data)) .. '\0\0'

      return '7z\188\175\39\28\0\4' .. '\0\0\0\0' .. rspamd_util.pack('<I8', 1 + #data) ..
          rspamd_util.pack('<I8', #info) .. crc(info) .. 'x' .. data .. info
    end
    local function header(names, folders)
      return '\1\4\6\0\1\9\1\0' .. '\7\11' .. (folders or '\1\0\1\1\0') .. '\12\1\0' .. '\8\0\0' ..
          '\5\1' .. names .. '\0\0'
    end

    local a, evil = sz_names({ 'a.txt' }), sz_names({ 'evil.exe' })
    local aes = '\1\0' .. '\1\36\6\241\7\1\2\0\0'
    -- libarchive reads the data of a property of the archive as a header, and
    -- the first byte of a long id as all of it. The rest is a dummy property then
    local real = header(evil):sub(2)
    local in_property = '\0' .. header(a .. '\25' .. num(#real - 1)):sub(2, -3)
    local in_long_id = string.rep('\0', 43) .. a .. '\25' .. num(#evil)
    -- 3 MB of zeros before the names
    local bzip2 = tostring(rspamd_util.decode_base64(table.concat {
      'QlpoOTFBWSZTWePU08oAW/DxjeIAKCAAAwIkAUBAAEEAQAAACCAAUKaZGJiYgmqqMhjU9Q9T',
      'jVIEXGyIEWM84znm9RAi6x2+Z7/vCta1tSBF/F3JFOFCQ49TTyg=' }))
    -- The second file is a symlink: libarchive waits for more data than there is
    local symlink = tostring(rspamd_util.decode_base64(table.concat {
      'N3q8ryccAARW73KHUgAAAAAAAAASAAAAAAAAAJ2z5pR4eHh4eHh4eHh4AQQGAAEJCgAHCwEA',
      'AQEADGQACA0CCRQAAAUCER0AZgAwAC4AdAB4AHQAAABmADEALgB0AHgAdAAAABUKAQAAgKSB',
      'AID/oQAAFwYKAQlIAAcLAQABAQAMSAAA' }))

    for _, c in ipairs({
      { packed(header(evil)), 'evil.exe' },
      { packed('\1\2\48' .. num(#in_property) .. in_property .. '\0' .. real), 'evil.exe' },
      { packed(header('\128\48' .. num(#in_long_id) .. in_long_id .. evil)), 'evil.exe' },
      { symlink, 'f0.txt|f1.txt' },
      -- A directory, an empty file and a directory: the end of the first name is no extension
      { packed('\1\5\3' .. '\14\1\224' .. '\15\1\64' .. sz_names({ 'site.com', 'empty.txt', 'b/' }) .. '\0\0'),
        'b/|empty.txt|site.com/' },
      -- 7-Zip shows some other name for an empty one
      { packed(header(evil .. sz_names({ '' }))), 'evil.exe', 'unreadable' },
      { packed(header(evil, aes)), 'evil.exe', 'encrypted' },
      { packed(header(evil), aes), '', 'encrypted' },
      -- Less than it was, not what it was, BZIP2, two folders of it, one that is packed again
      { packed(header(evil), nil, 200), '', 'unreadable' },
      { packed(header(evil), nil, nil, crc('evil')), '', 'unreadable' },
      { packed(bzip2, '\1\0' .. '\1\3\4\2\2', 3000031, '\137\139\134\216'), '', 'unreadable' },
      { packed(header(evil), '\2\0' .. '\1\1\0' .. '\1\1\0'), '', 'unreadable' },
      { packed(packed(header(evil)):sub(34 + #header(evil))), '', 'unreadable' },
    }) do
      local res = look(c[1])
      assert_equal(c[2], sorted(res.names))
      assert_equal(c[3] == 'unreadable', res.unreadable)
      assert_equal(c[3] == 'encrypted', res.encrypted)
    end
  end)

  test("A 7z file after other data that cannot be read is told", function()
    local front = 'MZ' .. string.rep('\0', 200)
    -- The place, the size and the checksum of the header, with the right checksum of them or not
    local function start(place, size, right)
      local rest = rspamd_util.pack('<I8', place) .. rspamd_util.pack('<I8', size) .. '\0\0\0\0'

      return '7z\188\175\39\28\0\4' .. (right and u32(rspamd_text.fromstring(rest):crc32()) or 'none') .. rest
    end

    local unknown = '\23' .. string.rep('\255', 40)
    local unread = start(0, #unknown, true) .. unknown

    for _, c in ipairs({
      { unread, true },
      { start(4, #unknown, true) .. 'data' .. unknown, true },
      { start(0, #unknown) .. unknown .. unread, true },
      -- As in a program that knows the magic
      { start(0, #unknown) .. unknown, false },
      -- An archive with no files
      { start(0, 0, true) .. unknown, false },
      { start(0, 0, true), false },
    }) do
      local res = look(front .. c[1])
      assert_equal('exe', res.ext)
      assert_equal(c[2], res.is_archive)
      assert_equal('', sorted(res.names))

      if c[2] then
        assert_equal('7z', res.type)
        assert_true(res.unreadable)
      end
    end

    -- An archive after it is listed all the same
    local res = look(front .. unread .. unread .. sz(1, sz_names({ 'evil.exe' })))
    assert_equal('evil.exe', sorted(res.names))
    assert_true(res.unreadable)

    -- Such bytes in a text that is shown do not make it an archive: its words would not be read
    local html = 'MZ <html><body>words <a href="http://html.example.com/a">here</a> ' .. unread .. ' more</body></html>'
    res = look(html, 'text/html')
    assert_equal('exe', res.ext)
    assert_false(res.is_archive)
    assert_true(res.is_text)

    local _, task = rspamd_task.load_from_string(table.concat({
      "Subject: text", "MIME-Version: 1.0", 'Content-Type: multipart/alternative; boundary="b1"', "",
      "--b1", "Content-Type: text/html", "Content-Disposition: attachment", "Content-Transfer-Encoding: base64", "",
      tostring(rspamd_util.encode_base64(html, 76)), "--b1--", "" }, "\r\n"), rspamd_config)
    task:process_message()
    assert_equal(1, #task:get_text_parts())
    assert_equal(1, #task:get_urls())
    task:destroy()
  end)

  test("A 7z header is unpacked as programs pack it, and to its size only", function()
    -- `folder` is the coder of the header, and `size` is what it unpacks to
    local function packed(data, folder, size)
      local info = '\23\6\0\1\9\240' .. u32(#data) .. '\0' .. '\7\11\1\0' .. folder .. '\12\240' .. u32(size) .. '\0\0'

      return '7z\188\175\39\28\0\4' .. '\0\0\0\0' .. rspamd_util.pack('<I8', #data) ..
          rspamd_util.pack('<I8', #info) .. '\0\0\0\0' .. data .. info
    end
    local function unbase64(str)
      return tostring(rspamd_util.decode_base64(str))
    end

    -- LZMA with no mark of the end, as 7-Zip writes it, and with it; LZMA2 has one always
    local lzma_folder, lzma2_folder, copy_folder = '\1\35\3\1\1\5\93\0\0\1\0', '\1\33\33\1\8', '\1\1\0'
    local lzma = unbase64('AACBepT4xAcqse2of1pMJeiZJeMZjODlZHFXbBzJdaS05+hkvZ0AAAAA')
    local lzma_mark = unbase64('AACBepT4xAcqse2of1pMT9nBPiCvORzusjWuuEHUfdZ6NX//6+AAAA==')
    local lzma2 = unbase64('4AAlACJdAACBepT4xAcqse2of1pMT9nBPiCvORzusjWuuEHUfa4oAAAA')
    local header = '\1\5\2' .. sz_names(two) .. '\0\0'
    local deflated = tostring(rspamd_util.gzip_compress(header)):sub(11, -9)

    for _, c in ipairs({
      { packed(lzma, lzma_folder, #header), 'a.txt|evil.exe' },
      { packed(lzma_mark, lzma_folder, #header), 'a.txt|evil.exe' },
      { packed(lzma2, lzma2_folder, #header), 'a.txt|evil.exe' },
      -- A dictionary of 4 GB, and one that LZMA2 cannot have
      { packed(lzma2, '\1\33\33\1\40', #header), 'a.txt|evil.exe' },
      { packed(lzma2, '\1\33\33\1\41', #header), '' },
      { packed('\1\0' .. string.char(#header - 1) .. header .. '\0', lzma2_folder, #header), 'a.txt|evil.exe' },
      { packed(header, copy_folder, #header), 'a.txt|evil.exe' },
      { packed(header, '\1\0', #header), 'a.txt|evil.exe' },
      -- There is more data than that of the header
      { packed(unbase64('AACBepT4xAcqse2of1pMT9nBPiCvORzusjWuuEHUfb9AMkyQ4Qih//3vsAA='), lzma_folder, #header), 'a.txt|evil.exe' },
      { packed(lzma2:sub(1, -2) .. '\1\0\0x\0', lzma2_folder, #header), 'a.txt|evil.exe' },
      { packed(header .. 'more', copy_folder, #header), 'a.txt|evil.exe' },
      -- And there is less, or it is cut in a chunk
      { packed(lzma, lzma_folder, 1000), '' },
      { packed(lzma2, lzma2_folder, #header + 1), '' },
      { packed(lzma2, lzma2_folder, #header - 1), '' },
      { packed(lzma2:sub(1, -4), lzma2_folder, #header), '' },
      { packed(header, copy_folder, #header + 1), '' },
      -- Deflate, and a filter after LZMA
      { packed(deflated, '\1\3\4\1\8', #header), '' },
      { packed(lzma, '\2' .. lzma_folder:sub(2) .. '\33\3\1\0' .. '\1\0', #header), '' },
    }) do
      local res = look(c[1])
      assert_equal(c[2], sorted(res.names))
      assert_equal(c[2] == '', res.unreadable)
    end

    -- Zeros are LZMA data that goes on for as long as there are any
    local function timed(folder)
      local blob = packed(string.rep('\0', 2 * 1024 * 1024), folder, 1)
      local t = os.clock()
      assert_true(look(blob).unreadable)

      return os.clock() - t
    end

    local copy_time, lzma_time = timed(copy_folder), timed(lzma_folder)
    assert_true(lzma_time < copy_time * 4 + 0.5,
      string.format('%.3f s to read one byte of LZMA data, %.3f s of a copy', lzma_time, copy_time))
  end)

  test("Headers of all 7z files in a message have one limit", function()
    -- Loads a message with these attachments, and a text if there is one
    -- Returns what is known of the archives in it, and how many texts and links there are
    local function look_all(blobs, html)
      local msg = { "Subject: archives", "MIME-Version: 1.0", 'Content-Type: multipart/mixed; boundary="b1"', "" }

      for _, blob in ipairs(blobs) do
        msg[#msg + 1] = "--b1\r\nContent-Type: application/octet-stream\r\nContent-Transfer-Encoding: base64\r\n"
        msg[#msg + 1] = tostring(rspamd_util.encode_base64(blob, 76))
      end

      if html then
        msg[#msg + 1] = "--b1\r\nContent-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n"
        msg[#msg + 1] = tostring(rspamd_util.encode_base64(html, 76))
      end

      msg[#msg + 1] = "--b1--\r\n"
      local _, task = rspamd_task.load_from_string(table.concat(msg, "\r\n"), rspamd_config)
      task:process_message()
      local res = {}

      for _, arch in ipairs(task:get_archives()) do
        res[#res + 1] = string.format('%s%s%s', table.concat(arch:get_files(), ','),
          arch:is_unreadable() and ' unreadable' or '', arch:is_truncated() and ' truncated' or '')
      end

      local ntext, nurls = #task:get_text_parts(), #task:get_urls()
      task:destroy()

      return table.concat(res, '|'), ntext, nurls
    end

    -- An archive with a header of 21 MB: zeros, which are zeros in LZMA too
    local size = 21 * 1024 * 1024
    local info = '\23\6\0\1\9\240' .. u32(600000) .. '\0' .. '\7\11\1\0' .. '\1\35\3\1\1\5\0\0\0\1\0' ..
        '\12\240' .. u32(size) .. '\0\0'
    local place = rspamd_util.pack('<I8', 600000) .. rspamd_util.pack('<I8', #info) .. '\0\0\0\0'
    local function long(checksum)
      return '7z\188\175\39\28\0\4' .. checksum .. place .. string.rep('\0', 600000) .. info
    end
    local small = sz(1, sz_names({ 'evil.exe' }))

    assert_equal(' unreadable| unreadable truncated|evil.exe', (look_all({ long('none'), long('none'), small })))
    -- That a header is not read is told if there is other data before it too
    assert_equal(' unreadable| unreadable truncated',
      (look_all({ long('none'), 'MZ' .. string.rep('\0', 200) .. long('none') })))
    -- One header is read once more after a start header with a wrong checksum
    assert_equal(' unreadable truncated', (look_all({ long('none') .. long(u32(rspamd_text.fromstring(place):crc32())) })))

    -- A text that starts as an archive is read as a text after the limit too, and after that on files
    local many = 100000
    local names = '\0' .. string.rep('a\0\0\0', many)
    local header = '\1\5\240' .. u32(many) .. '\17\240' .. u32(#names) .. names .. '\0\0'
    local files = '7z\188\175\39\28\0\4' .. '\0\0\0\0' .. rspamd_util.pack('<I8', 0) ..
        rspamd_util.pack('<I8', #header) .. '\0\0\0\0' .. header

    for limit, blobs in pairs({
      headers = { long('none'), long('none') },
      files = { files },
    }) do
      local archives = look_all(blobs)

      for _, start in ipairs({ '7z\188\175\39\28\0\4', '\31\139\8\0', 'Rar!\26\7\0', 'PK\3\4' }) do
        for _, front in ipairs({ '', 'MZ ' }) do
          local what = string.format('%s: %s%s', limit, front, start:sub(1, 2))
          local res, ntext, nurls = look_all(blobs, front .. start ..
            ' <html><body>words <a href="http://html.example.com/a">here</a>, and more of them</body></html>')
          assert_equal(archives, res, what)
          assert_equal(1, ntext, what)
          assert_equal(1, nurls, what)
        end
      end
    end
  end)

  test("Names that share a hash of no secret cost what other names cost", function()
    -- "Aa" and "BB" have one hash under h * 31 + c, and so has any row of them
    local function many(colliding)
      local names = {}

      for i = 0, 8191 do
        local parts = {}

        for b = 0, 12 do
          if colliding then
            parts[#parts + 1] = (math.floor(i / 2 ^ b) % 2 == 1) and 'Aa' or 'BB'
          else
            parts[#parts + 1] = (math.floor(i / 2 ^ b) % 2 == 1) and 'Ab' or 'Cd'
          end
        end

        names[#names + 1] = table.concat(parts)
      end

      return zip(names)
    end

    local function timed(blob)
      local t = os.clock()
      local res = look(blob)

      return os.clock() - t, #res.names
    end

    local plain_time, plain_n = timed(many(false))
    local coll_time, coll_n = timed(many(true))
    assert_equal(8192, plain_n)
    assert_equal(8192, coll_n)
    assert_true(coll_time < plain_time * 4 + 0.1,
      string.format('%.3f s for names that collide, %.3f s for others', coll_time, plain_time))
  end)

  test("Empty lists of a 7z file cost the same for one folder and for many", function()
    -- A folder with no coders has no sizes; here it holds no files either
    local function timed(nfolders, num, substreams, list)
      local zeros = string.rep('\0', nfolders)
      local header = '\1\4' .. '\7\11' .. num .. '\0' .. zeros ..
          (substreams and ('\0' .. '\8\13' .. zeros) or '') .. list:rep(1024 * 1024 / #list)
      local blob = '7z\188\175\39\28\0\4' .. '\0\0\0\0' .. rspamd_util.pack('<I8', 0) ..
          rspamd_util.pack('<I8', #header) .. '\0\0\0\0' .. header
      local t = os.clock()
      assert_true(look(blob).unreadable)

      return os.clock() - t
    end

    for _, list in ipairs({
      { 'unpacked sizes', false, '\12' },
      { 'sizes of substreams', true, '\9' },
      { 'digests of substreams', true, '\10\1' },
    }) do
      local one_time = timed(1, '\1', list[2], list[3])
      local many_time = timed(8192, '\160\0', list[2], list[3])
      assert_true(many_time < one_time * 4 + 0.5,
        string.format('%s: %.3f s for many folders, %.3f s for one', list[1], many_time, one_time))
    end
  end)
end)

context("File types by fixed places", function()
  local rspamd_util = require "rspamd_util"
  local rspamd_text = require "rspamd_text"
  local magic = require "lua_magic"

  local function detect(s)
    local part = {
      get_content = function()
        return rspamd_text.fromstring(s)
      end,
      get_filename = function()
        return nil
      end,
    }

    return (magic.detect(part, rspamd_config))
  end

  local pe = 'MZ' .. string.rep('\0', 58) .. rspamd_util.pack('<I4', 128) ..
      string.rep('\0', 64) .. 'PE\0\0' .. string.rep('\0', 200)

  test("A program is one whatever else it holds", function()
    assert_equal('exe', detect(pe))
    assert_equal('exe', detect(pe .. 'MSCF\0\0\0\0' .. string.rep('\0', 64)))
    assert_equal('exe', detect(pe .. '\r\n@echo off\r\n'))
    -- The same bytes before the header that the pointer leads to
    assert_equal('exe', detect('MZ' .. string.rep('\0', 58) .. rspamd_util.pack('<I4', 128) ..
      'PE\0\0' .. string.rep('\0', 60) .. 'PE\0\0' .. string.rep('\0', 200) ..
      'MSCF\0\0\0\0' .. string.rep('\0', 64)))
  end)

  test("A pointer that leads nowhere leaves the other signatures", function()
    local stub = 'MZ' .. string.rep('\0', 58) .. rspamd_util.pack('<I4', 0x7fffffff) ..
        string.rep('\0', 64)
    assert_equal('exe', detect(stub))
    assert_equal('cab', detect(stub .. 'MSCF\0\0\0\0' .. string.rep('\0', 64)))
  end)

  test("A tar file is told by its place, whatever its first name is", function()
    local function tar(name)
      return name .. string.rep('\0', 257 - #name) .. 'ustar\0' .. '00' .. string.rep('\0', 512)
    end

    assert_equal('tar', detect(tar('file.txt')))
    assert_equal('tar', detect(tar('ustar/ustar.txt')))
    -- The word is not a tar file elsewhere
    assert_not_equal('tar', detect('a word: ustar' .. string.rep('\0', 600)))
  end)

  test("A disk image is told by its descriptor, whatever stands before it", function()
    local function iso(lead)
      return lead .. string.rep('\0', 0x8000 - #lead) .. '\1CD001\1' .. string.rep('\0', 2048)
    end

    assert_equal('iso', detect(iso('')))
    assert_equal('iso', detect(iso(string.rep('\0', 64) .. '\1CD001\1')))
    assert_not_equal('iso', detect(string.rep('\0', 64) .. '\1CD001\1' .. string.rep('\0', 0x9000)))
  end)

  test("An ace and a zoo archive are told by their places", function()
    assert_equal('ace', detect(string.rep('\1', 7) .. '**ACE**' .. string.rep('\1', 64)))
    assert_equal('zoo', detect(string.rep('\1', 20) .. '\220\167\196\253' .. string.rep('\1', 64)))
  end)
end)

context("Compound file detection", function()
  local rspamd_util = require "rspamd_util"
  local rspamd_text = require "rspamd_text"
  local magic = require "lua_magic"

  local function detect(s)
    local part = {
      get_content = function()
        return rspamd_text.fromstring(s)
      end,
      get_filename = function()
        return nil
      end,
    }

    return (magic.detect(part, rspamd_config))
  end

  -- A header with the directory in the first sector, then the entries
  local function ole(entries)
    local header = '\208\207\17\224\161\177\26\225' .. string.rep('\0', 16) ..
        rspamd_util.pack('<I2', 0x3e) .. rspamd_util.pack('<I2', 3) ..
        rspamd_util.pack('<I2', 0xfffe) .. rspamd_util.pack('<I2', 9) ..
        string.rep('\0', 12) .. rspamd_util.pack('<I4', 0)

    return header .. string.rep('\0', 512 - #header) .. entries
  end

  local function entry(name, dtype, clsid)
    local wide = name:gsub('.', '%0\0')

    return wide .. string.rep('\0', 64 - #wide) .. rspamd_util.pack('<I2', #wide + 2) ..
        string.char(dtype) .. '\0' .. string.rep('\0', 12) .. (clsid or string.rep('\0', 16)) ..
        string.rep('\0', 32)
  end

  test("A document stream tells the document", function()
    assert_equal('doc', detect(ole(entry('Root Entry', 5) .. entry('WordDocument', 2))))
  end)

  test("A compound file of no known stream is one all the same", function()
    assert_equal('ole', detect(ole(entry('Root Entry', 5) .. entry('Macros', 1) .. entry('VBA', 2))))
  end)

  test("A compound file cut inside an entry has a type and no error", function()
    local whole = ole(entry('Root Entry', 5) .. entry('Macros', 1))

    assert_equal('ole', detect(whole:sub(1, 512 + 70)))
    assert_equal('ole', detect(whole:sub(1, 512 + 128 + 66)))
    assert_equal('ole', detect(whole:sub(1, 300)))
  end)
end)

context("Content handler choice", function()
  local lua_content = require "lua_content"
  local rspamd_text = require "rspamd_text"

  test("A document of another kind than declared is read as what it is", function()
    local pdf = '%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n' ..
        '2 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\nendobj\n' ..
        'trailer\n<< /Root 1 0 R >>\n%%EOF\n'
    local specific
    local part = {
      get_type = function()
        return 'application', 'vnd.openxmlformats-officedocument.wordprocessingml.document'
      end,
      get_detected_ext = function()
        return 'pdf'
      end,
      is_archive = function()
        return false
      end,
      is_text = function()
        return false
      end,
      get_filename = function()
        return 'doc.docx'
      end,
      get_content = function()
        return rspamd_text.fromstring(pdf)
      end,
      get_id = function()
        return 77
      end,
      set_specific = function(_, data)
        specific = data
      end,
    }

    lua_content.maybe_process_mime_part(part, {})
    assert_not_nil(specific)
    assert_equal('pdf', specific.tag)
  end)
end)
