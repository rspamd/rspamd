--[[
Names of files in rar archives, as readers (unrar, 7-Zip, bsdtar) show them.
]]

context("Rar archive listing", function()
  local rspamd_task = require "rspamd_task"
  local rspamd_util = require "rspamd_util"
  local rspamd_text = require "rspamd_text"

  local function names_of(rar)
    local msg = table.concat({
      "Subject: rar",
      "MIME-Version: 1.0",
      "Content-Type: application/x-rar; name=\"a.rar\"",
      "Content-Disposition: attachment; filename=\"a.rar\"",
      "Content-Transfer-Encoding: base64",
      "",
      tostring(rspamd_util.encode_base64(rar, 76)),
      "",
    }, "\r\n")
    local _, task = rspamd_task.load_from_string(msg, rspamd_config)
    task:process_message()
    local names = {}
    for _, a in ipairs(task:get_archives() or {}) do
      for _, f in ipairs(a:get_files_full() or {}) do
        names[f.name] = f.alias and "alias" or "file"
      end
    end
    task:destroy()

    return names
  end

  -- Rar 5: headers of a CRC (which bsdtar checks), a size, then fields as small numbers
  -- (one byte each here); the name may have a size other than its own (but less than 128)
  local function rar5_block(body)
    local sized = string.char(#body) .. body
    return rspamd_util.pack("<I4", rspamd_text.fromstring(sized):crc32()) .. sized
  end

  -- File header with data: no time, no CRC, stored, then the name
  local function rar5_file(name, data, name_size)
    return rar5_block("\2\2" .. string.char(#data) .. "\0" .. string.char(#data) .. "\32\0\0" ..
        string.char(name_size or #name) .. name) .. data
  end

  local rar5_start = "Rar!\26\7\1\0" .. rar5_block("\1\0\0")
  local rar5_end = rar5_block("\5\0\0")

  local function rar5(name, data, name_size)
    return rar5_start .. rar5_file(name, data, name_size) .. rar5_end
  end

  -- Rar 4: headers of a CRC, a type, flags and a size
  local function rar4_block(htype, flags, body)
    return "\0\0" .. string.char(htype) .. rspamd_util.pack("<I2", flags) ..
        rspamd_util.pack("<I2", 7 + #body) .. body
  end

  -- A file header of any type and flags, then its data
  local function rar4_head(htype, flags, name, data, name_size)
    local fields = rspamd_util.pack("<I4", #data) .. rspamd_util.pack("<I4", #data) ..
        string.rep("\0", 11) .. rspamd_util.pack("<I2", name_size or #name) ..
        rspamd_util.pack("<I4", 0x20)
    return rar4_block(htype, flags, fields .. name) .. data
  end

  local function rar4_file(name, data, flags, name_size)
    return rar4_head(116, 0x8000 + (flags or 0), name, data, name_size)
  end

  local rar4_start = "Rar!\26\7\0" .. "\0\0\115" .. rspamd_util.pack("<I2", 0) ..
      rspamd_util.pack("<I2", 13) .. string.rep("\0", 6)

  local rar4_end = "\0\0\123" .. rspamd_util.pack("<I2", 0x4000) .. rspamd_util.pack("<I2", 7)

  local function rar4(name, data, flags, name_size)
    return rar4_start .. rar4_file(name, data, flags, name_size)
  end

  test("a rar 5 name is listed up to its first NUL, as readers show it", function()
    local names = names_of(rar5("payload.exe\0.txt", "MZ"))
    assert_equal("alias", names["payload.exe"])
    names = names_of(rar5("payload.exe", "MZ"))
    assert_equal("file", names["payload.exe"])
  end)

  test("a rar 4 name is listed up to its first NUL, as readers show it", function()
    local names = names_of(rar4("payload.exe\0.txt", "MZ"))
    assert_equal("alias", names["payload.exe"])
    -- With nothing after the NUL of a Unicode name, the name before it is the one listed
    names = names_of(rar4("readme.txt\0\0", "MZ", 0x200))
    assert_equal("file", names["readme.txt"])
  end)

  test("a rar 4 Unicode name is listed as unrar, 7-Zip and bsdtar decode it", function()
    -- They show the name after the NUL: a byte for each character
    local names = names_of(rar4("invoice.pdf\0" .. "\0" .. "\0invo\0ice.\0exe", "MZ", 0x200))
    assert_equal("file", names["invoice.exe"])
    assert_equal("alias", names["invoice.pdf"])
    -- A run of the bytes of the name, then three bytes
    names = names_of(rar4("invoice.pdf\0" .. "\0\192\6exe", "MZ", 0x200))
    assert_equal("file", names["invoice.exe"])
    -- Two bytes cut by the end: unrar goes on with the byte left, bsdtar and 7-Zip stop
    names = names_of(rar4("doc.txt\0" .. "\0\0x.ex\128e", "MZ", 0x200))
    assert_equal("file", names["x.exe"])
    assert_equal("alias", names["x.ex"])
    -- 7-Zip shows 1023 characters of a longer name, which is listed by its start and end
    local decoded = string.rep("b", 1020) .. ".exe.txt"
    local enc = {}
    for i = 1, #decoded, 4 do
      enc[#enc + 1] = "\0" .. decoded:sub(i, i + 3)
    end
    names = names_of(rar4("long.txt\0\0" .. table.concat(enc), "MZ", 0x200))
    assert_equal("file", names[string.rep("b", 768) .. "\226\128\166" .. string.rep("b", 248) .. ".exe.txt"])
    assert_equal("alias", names[string.rep("b", 1020) .. ".ex"])
  end)

  test("a rar name is read from its header only, as unrar does", function()
    -- unrar reads zeros after the header, not the data that follows: evil.exe
    local data = "MZ\144\0\3\0"
    assert_not_nil(names_of(rar4("evil.exe", data, 0, 12))["evil.exe"])
    assert_not_nil(names_of(rar4("a\0" .. "\0" .. "\0evil\0.exe", data, 0x200, 17))["evil.exe"])
    assert_not_nil(names_of(rar5("evil.exe", data, 12))["evil.exe"])
    -- A name size past the end of the archive does not hide the files after it
    local names = names_of(rar4_start .. rar4_file("a.txt", "hello", 0, 60000) ..
        rar4_file("payload.exe", "MZ"))
    assert_equal("file", names["a.txt"])
    assert_equal("file", names["payload.exe"])
  end)

  test("a rar 4 Unicode name is listed as unrar shows bytes from 0x80 on in runs", function()
    -- A run without a correction is copied as signed char: unrar on Windows shows
    -- U+FFE9, on macOS nothing, on Linux the name up to it; 7-Zip and bsdtar U+00E9
    local names = names_of(rar4("invoice.exe\233.txt\0" .. "\0\192\14", "MZ", 0x200))
    assert_equal("file", names["invoice.exe\195\169.txt"])
    assert_equal("alias", names["invoice.exe\239\191\169.txt"])
    assert_equal("alias", names["invoice.exe.txt"])
    assert_equal("alias", names["invoice.exe"])
  end)

  test("a long rar 4 Unicode name is listed by its start and its end", function()
    -- Runs over the zeros unrar reads past the header make 12904 characters of 232 bytes
    local runs = {}
    for _ = 1, 25 do
      runs[#runs + 1] = "\255" .. string.rep("\255a", 4)
    end
    local field = "a\0" .. "\0" .. table.concat(runs) .. "\0.exe"
    local rar = rar4(field, "MZ", 0x200, 65535)
    local msg = table.concat({
      "Subject: rar", "MIME-Version: 1.0",
      "Content-Type: application/x-rar; name=\"a.rar\"",
      "Content-Disposition: attachment; filename=\"a.rar\"",
      "Content-Transfer-Encoding: base64", "",
      tostring(rspamd_util.encode_base64(rar, 76)), "",
    }, "\r\n")
    local _, task = rspamd_task.load_from_string(msg, rspamd_config)
    task:process_message()
    local arch = task:get_archives()[1]
    local main = arch:get_files_full()[1]
    assert_false(main.alias)
    assert_true(#main.name <= 3 * 1025, "name of " .. #main.name)
    assert_equal("aaaa.exe", main.name:sub(-8))
    assert_true(arch:is_obfuscated())
    task:destroy()
  end)

  test("files before a broken or cut rar header are listed, as readers list them", function()
    local a4, b4 = rar4_file("invoice.exe", "MZ"), rar4_file("readme.txt", "hello")
    local a5, b5 = rar5_file("invoice.exe", "MZ"), rar5_file("readme.txt", "hello")
    for i, rar in ipairs({
      -- A byte after the files, the next header cut, a block of no size
      rar4_start .. a4 .. "\0",
      rar4_start .. a4 .. b4:sub(1, 12),
      rar4_start .. a4 .. "\0\0\116\0\0\0\0" .. b4 .. rar4_end,
      rar5_start .. a5 .. "\0",
      rar5_start .. a5 .. b5:sub(1, 9),
      rar5_start .. a5 .. "\0\0\0\0\0" .. b5 .. rar5_end,
    }) do
      assert_equal("file", names_of(rar)["invoice.exe"], "case " .. i)
    end
    -- The data of the last file cut: the file is listed
    assert_equal("file", names_of(rar4_start .. a4 .. b4:sub(1, -3))["readme.txt"])
    assert_equal("file", names_of(rar5_start .. a5 .. b5:sub(1, -3))["readme.txt"])
    -- unrar skips a file of no name and goes on
    assert_equal("file", names_of(rar4_start .. a4 .. rar4_file("", "xx") .. b4 .. rar4_end)["readme.txt"])
    assert_equal("file", names_of(rar5_start .. a5 .. rar5_file("", "xx") .. b5 .. rar5_end)["readme.txt"])
    -- Readers stop at a file of no name whose data (with HIGH_PACK_SIZE) runs past the end
    local fields = rspamd_util.pack("<I4", 2) .. rspamd_util.pack("<I4", 2) .. string.rep("\0", 11) ..
        rspamd_util.pack("<I2", 0) .. rspamd_util.pack("<I4", 0x20) ..
        rspamd_util.pack("<I4", 1) .. rspamd_util.pack("<I4", 0)
    local names = names_of(rar4_start .. a4 .. "\0\0\116" .. rspamd_util.pack("<I2", 0x8100) ..
        rspamd_util.pack("<I2", 7 + #fields) .. fields .. "xx" .. rar4_file("fake.scr", "MZ") .. rar4_end)
    assert_equal("file", names["invoice.exe"])
    assert_nil(names["fake.scr"])
  end)

  test("files after the end of a rar archive are listed as readers list them", function()
    local names = names_of(rar4_start .. rar4_file("invoice.exe", "MZ") .. rar4_end ..
        rar4_file("fake.scr", "MZ"))
    assert_equal("file", names["invoice.exe"])
    assert_nil(names["fake.scr"])
    names = names_of(rar5_start .. rar5_file("invoice.exe", "MZ") .. rar5_end ..
        "Rar!\26\7\1\0" .. rar5_file("fake.scr", "MZ") .. rar5_end)
    assert_equal("file", names["invoice.exe"])
    assert_nil(names["fake.scr"])
    -- bsdtar goes on with the next volume of a rar 5 volume, at a signature in the next
    -- 512 bytes, when that many are left
    names = names_of("Rar!\26\7\1\0" .. rar5_block("\1\0\1") .. rar5_file("invoice.txt", "MZ") ..
        rar5_end .. "junk" .. "Rar!\26\7\1\0" .. rar5_file("payload.exe", "MZ") .. rar5_end ..
        string.rep("\0", 512))
    assert_equal("file", names["invoice.txt"])
    assert_equal("file", names["payload.exe"])
  end)

  local rar4_payload = rar4_file("payload.exe", "MZ")

  test("a rar 4 file is skipped with its data whatever its flags, as readers skip it", function()
    -- Headers in the data are not files
    local names = names_of(rar4_start .. rar4_head(116, 0, "invoice.exe", rar4_file("decoy.txt", "x")) ..
        rar4_payload .. rar4_end)
    assert_equal("file", names["invoice.exe"])
    assert_equal("file", names["payload.exe"])
    assert_nil(names["decoy.txt"])
  end)

  test("a rar 4 header of type 2 is a file, as unrar reads it", function()
    local names = names_of(rar4_start .. rar4_head(2, 0, "odd.exe", "MZ") .. rar4_payload .. rar4_end)
    assert_equal("file", names["odd.exe"])
    assert_equal("file", names["payload.exe"])
  end)

  test("files after rar 4 blocks that readers skip in different ways are listed", function()
    -- Without 0x8000, unrar skips the data of these blocks, 7-Zip (and bsdtar for some)
    -- reads the header after them: seven.exe, whose data hides payload.exe from them,
    -- while unrar goes to payload.exe. The files of both are listed
    local seven_data = "xx" .. rar4_payload .. "yy"
    local seven = rar4_file("seven.exe", seven_data)
    local skip = #seven - #seven_data + 2
    for i, block in ipairs({
      rar4_block(0x77, 0, rspamd_util.pack("<I4", skip) .. "\0\0\0"),
      rar4_block(0x78, 0, rspamd_util.pack("<I4", skip) .. string.rep("\0", 9)),
      -- A service header of that size of data
      rar4_head(0x7a, 0, "CMT", string.rep("\0", skip)):sub(1, -skip - 1),
    }) do
      local names = names_of(rar4_start .. block .. seven .. rar4_end)
      assert_equal("file", names["seven.exe"], "case " .. i)
      assert_equal("file", names["payload.exe"], "case " .. i)
    end
    -- unrar reads the data size of a header too short for it as zero, 7-Zip reads it
    -- from the bytes after the header
    local names = names_of(rar4_start .. "\0\0\117" .. rspamd_util.pack("<I2", 0x8000) ..
        rspamd_util.pack("<I2", 9) .. "\0\0" .. "\1\0" .. rar4_payload:sub(3) .. rar4_end)
    assert_equal("file", names["payload.exe"])
  end)

  test("a rar 4 archive of encrypted headers is listed as encrypted", function()
    local rar = "Rar!\26\7\0" .. rar4_block(0x73, 0x80, string.rep("\0", 6)) .. string.rep("\255", 64)
    local msg = table.concat({
      "Subject: rar", "MIME-Version: 1.0",
      "Content-Type: application/x-rar; name=\"a.rar\"",
      "Content-Disposition: attachment; filename=\"a.rar\"",
      "Content-Transfer-Encoding: base64", "",
      tostring(rspamd_util.encode_base64(rar, 76)), "",
    }, "\r\n")
    local _, task = rspamd_task.load_from_string(msg, rspamd_config)
    task:process_message()
    assert_true(task:get_archives()[1]:is_encrypted())
    task:destroy()
  end)

  test("files after a broken rar 4 header before the main one are listed, as unrar lists them", function()
    -- unrar goes on 7 bytes after the start of a broken header
    local names = names_of("Rar!\26\7\0" .. string.rep("\0", 7) .. rar4_payload .. rar4_end)
    assert_equal("file", names["payload.exe"])
    -- unrar looks for the main header past an end block
    names = names_of("Rar!\26\7\0" .. rar4_end .. rar4_start:sub(8) .. rar4_payload .. rar4_end)
    assert_equal("file", names["payload.exe"])
  end)

  test("files bsdtar reads past the end of a rar 4 volume are listed", function()
    -- After a file split into the next volume, bsdtar takes the next file past the end
    -- block as its rest, then lists the files after it, as in concatenated volumes
    local vol_start = "Rar!\26\7\0" .. rar4_block(0x73, 0x1, string.rep("\0", 6))
    local names = names_of(vol_start .. rar4_file("a.txt", "aa", 0x2) .. rar4_end ..
        rar4_file("a.txt", "bb") .. rar4_payload .. rar4_end)
    assert_equal("file", names["payload.exe"])
    -- A name of the rest that bsdtar cannot convert stops the skip of its data, where
    -- it reads headers
    local inner = rar4_file("evil.exe", "MZ") .. rar4_end
    names = names_of(vol_start .. rar4_file("a.txt", "aa", 0x2) .. rar4_file("b\255.txt", inner, 0x200) ..
        rar4_end)
    assert_equal("file", names["evil.exe"])
  end)

  test("a rar 4 file of a packed size over 2^63 is listed, as p7zip lists it", function()
    -- unrar skips the data of the block, p7zip reads the file after its header
    local fields = rspamd_util.pack("<I4", 2) .. rspamd_util.pack("<I4", 2) .. string.rep("\0", 11) ..
        rspamd_util.pack("<I2", #"payload.exe") .. rspamd_util.pack("<I4", 0x20) ..
        rspamd_util.pack("<I4", 0x80000000) .. rspamd_util.pack("<I4", 0)
    local file = rar4_block(116, 0x8100, fields .. "payload.exe") .. "MZ"
    local names = names_of(rar4_start .. rar4_block(0x77, 0, rspamd_util.pack("<I4", #file) .. "\0\0\0") ..
        file .. rar4_end)
    assert_equal("file", names["payload.exe"])
  end)

  local function archive_task(rar)
    local msg = table.concat({
      "Subject: rar", "MIME-Version: 1.0",
      "Content-Type: application/x-rar; name=\"a.rar\"",
      "Content-Disposition: attachment; filename=\"a.rar\"",
      "Content-Transfer-Encoding: base64", "",
      tostring(rspamd_util.encode_base64(rar, 76)), "",
    }, "\r\n")
    local _, task = rspamd_task.load_from_string(msg, rspamd_config)
    task:process_message()
    return task
  end

  test("a rar 5 header is read as unrar reads it, with zeros past its end", function()
    -- unrar reads a data size past the end of a header as zero and lists the next file
    local names = names_of(rar5_start .. rar5_block("\3\2") .. "\5\0\0\0" ..
        rar5_file("payload.exe", "MZ"):sub(5) .. rar5_end)
    assert_equal("file", names["payload.exe"])
  end)

  test("files of a rar 5 archive without a main header are listed, as bsdtar lists them", function()
    local names = names_of("Rar!\26\7\1\0" .. rar5_file("payload.exe", "MZ") .. rar5_end)
    assert_equal("file", names["payload.exe"])
  end)

  test("a rar 5 file is encrypted by a record at the end of its header, as unrar reads it", function()
    -- An encryption record, and bytes between the name and the extra area
    local crypt = "\36\1\0\0\15" .. string.rep("S", 16) .. string.rep("I", 16)
    for _, pad in ipairs({ "", string.rep("\0", 8) }) do
      local rar = rar5_start .. rar5_block("\2\3" .. string.char(#crypt) .. "\2\0\2\32\0\0" ..
          string.char(#"invoice.exe") .. "invoice.exe" .. pad .. crypt) .. "MZ" .. rar5_end
      local task = archive_task(rar)
      local arch = task:get_archives()[1]
      assert_true(arch:is_encrypted(), "padding of " .. #pad)
      assert_true(arch:get_files_full()[1].encrypted, "padding of " .. #pad)
      task:destroy()
    end
  end)

  test("files after a broken rar 5 header before the main one are listed, as unrar lists them", function()
    -- unrar goes on 7 bytes after the start of a broken header
    local names = names_of("Rar!\26\7\1\0" .. "\0\0\0\0\1\0\0" .. rar5_file("payload.exe", "MZ") .. rar5_end)
    assert_equal("file", names["payload.exe"])
    -- unrar looks for the main header past an end block
    names = names_of("Rar!\26\7\1\0" .. rar5_end .. rar5_block("\1\0\0") ..
        rar5_file("payload.exe", "MZ") .. rar5_end)
    assert_equal("file", names["payload.exe"])
  end)

  test("a rar name is listed as unrar decodes its UTF-8", function()
    -- unrar decodes overlong forms (WinRAR extracts invoice.exe) and stops at a byte it
    -- cannot read, for every rar 5 name and for rar 4 names on macOS
    for i, rar in ipairs({
      rar5("invoice\192\174exe", "MZ"),
      rar5("invoice.exe\255.txt", "MZ"),
      rar4("invoice\192\174exe", "MZ"),
    }) do
      assert_equal("alias", names_of(rar)["invoice.exe"], "case " .. i)
    end
    -- A name in UTF-8 has no other name
    local n = 0
    for _ in pairs(names_of(rar5("\209\129\209\135\208\181\209\130.exe", "MZ"))) do
      n = n + 1
    end
    assert_equal(1, n)
  end)

  test("files bsdtar reads in the bytes of a rar 5 header are listed", function()
    -- libarchive reads fields from the stream and never goes to the declared end of a
    -- header: padding in it, or the body of a header of an unknown type that may be
    -- skipped, is read as headers
    local hidden = rar5_file("hidden.exe", "MZ")
    local visible = rar5_file("visible.txt", "hi") .. rar5_end
    for i, rar in ipairs({
      "Rar!\26\7\1\0" .. rar5_block("\1\0\0" .. hidden) .. visible,
      rar5_start .. rar5_block("\9\4" .. hidden) .. visible,
      rar5_start .. rar5_block("\2\2\0\0\0\32\0\0\5a.txt" .. hidden) .. visible,
    }) do
      local names = names_of(rar)
      assert_equal("file", names["hidden.exe"], "case " .. i)
      assert_equal("file", names["visible.txt"], "case " .. i)
    end
  end)

  test("files bsdtar lists in odd places of a rar 5 archive are listed", function()
    -- Archives made for libarchive 3.7, with real CRCs: a solid archive whose service
    -- header marked as a directory has data (bsdtar prints its name, then stops); a file
    -- in header padding whose owner record runs past the end (libarchive goes on with the
    -- next record); a split service whose compressed data lets a later solid file be read
    local archives = {
      -- svc_dir_solid
      "Rar!\26\7\1\0\220\222^5\3\1\0\4a7\169\134\14\2\2\2\0\2 \0\0\5a.txthi\224\255\1694\17\3\2" ..
          "\2\1\2 \0\0\8evil.exeMZ\1di\252\14\2\2\2\0\2 \0\0\5c.txthi\025\178:5\3\5\0\0",
      -- owner_eof
      "Rar!\26\7\1\0\197\02632\3\1\0\0}\29^p,\2\2\0\0\0 \0\0\5a.txt\224\15\2437\18\2\3\19\0\0\0" ..
          " \0\0\8evil.exe\3\6\1\12\2\3\0\025\178:5\3\5\0\0",
      -- split_window
      "Rar!\26\7\1\0\220\222^5\3\1\0\4\251\131\149*\13\3\10\19\0\15 \128\1\0\3CMT\199\141\16\1" ..
          "\0\0\0\0\0\0\0\0\1\182\127\255\230\128\0\5\210$\23%\2\2\0\0\0 \0\0\5a.txt\18\217\223E\18" ..
          "\2\2\0\0\0 \192\1\0\8evil.exe\1di\252\14\2\2\2\0\2 \0\0\5c.txthi\025\178:5\3\5\0\0",
    }
    for i, rar in ipairs(archives) do
      assert_equal("file", names_of(rar)["evil.exe"], "case " .. i)
    end
  end)

  test("files unrar reads from its quick open cache are listed", function()
    -- A locator of the main header points to a service header named QO, whose data hold
    -- copies of headers: unrar reads a header from its copy, which can name another file
    -- or give another size of data
    local function vint4(n)
      return string.char(n % 128 + 128, math.floor(n / 128) % 128 + 128,
          math.floor(n / 16384) % 128 + 128, math.floor(n / 2097152) % 128)
    end
    local function file_head(name, size)
      return rar5_block("\2\2" .. string.char(size) .. "\0" .. string.char(size) .. "\32\0\0" ..
          string.char(#name) .. name)
    end
    -- files: {header, data}; copies: {index of a file, the copy of its header}
    local function with_cache(files, copies)
      local main = function(off)
        return rar5_block("\1\1\7\0" .. "\6\1\1" .. vint4(off))
      end
      local pos, at, body, data = 8 + #main(0), {}, {}, {}
      for i, f in ipairs(files) do
        at[i] = pos
        body[#body + 1] = f[1] .. f[2]
        pos = pos + #f[1] + #f[2]
      end
      for _, c in ipairs(copies) do
        data[#data + 1] = rar5_block("\0" .. string.char(pos - at[c[1]]) .. string.char(#c[2]) .. c[2])
      end
      data = table.concat(data)
      return "Rar!\26\7\1\0" .. main(pos - 8) .. table.concat(body) ..
          rar5_block("\3\2" .. string.char(#data) .. "\0" .. string.char(#data) .. "\32\0\0\2QO") ..
          data .. rar5_end
    end
    local invoice, payload = { file_head("invoice.pdf", 4), "%PDF" }, { file_head("payload.exe", 2), "MZ" }
    -- Another name
    local names = names_of(with_cache({ invoice, payload }, { { 1, file_head("invoice.js", 4) } }))
    assert_equal("file", names["invoice.js"])
    -- No data: unrar reads a header in the data of the file
    local hidden = rar5_file("hidden.exe", "MZ")
    names = names_of(with_cache({ { file_head("invoice.pdf", #hidden), hidden }, payload },
        { { 1, file_head("invoice.pdf", 0) } }))
    assert_equal("file", names["hidden.exe"])
    -- Copies as the headers are: the files are listed once
    local task = archive_task(with_cache({ invoice, payload }, { { 1, invoice[1] }, { 2, payload[1] } }))
    assert_equal(2, #task:get_archives()[1]:get_files_full())
    task:destroy()
  end)

  test("files unrar reads from its quick open cache in odd ways are listed", function()
    -- Archives made for unrar 7, each listing payload.exe with its cache
    local archives = {
      -- a main header whose data size overflows still loads the cache
      "Rar!\26\7\1\0W\2069<\21\1\3\7\128\128\128\128\128\128\128\128\128\1\0\6\1\1\183\128\128" ..
          "\0\234`\168\158\20\2\2\4\0\4 \0\0\11invoice.pdf%PDF\217\145\251*\11\3\2!\0! \0\0\2QO\167" ..
          "5\199(\28\0\29\25\230\217\197\157\20\2\2\4\0\4 \0\0\11payload.exe\025\178:5\3\5\0\0",
      -- a field cut at the end of a copy reads the zeros after it
      "Rar!\26\7\1\0|\217\6\166\11\1\1\7\0\6\1\1\212\128\128\0\245`D\172\20\2\2+\0+ \0\0\11invo" ..
          "ice.pdf\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\135\12(\192\20\2\2\2\0\2 \0\0\11payload.exeMZ" ..
          "\174\235\165\29\11\3\2\16\0\16 \0\0\2QO\241\212\179\131\11\0D\25\0\0\0\0\20\2\2\144\025" ..
          "\178:5\3\5\0\0",
      -- the headers read ahead after a main header without a locator
      "Rar!\26\7\1\0\197\02632\3\1\0\0&\182\140{\20\3\2\0\0\0 \0\0\11ZZZZZZZZZZZj61\176\11\1\1" ..
          "\7\0\6\1\1\173\128\128\0\234`\168\158\20\2\2\4\0\4 \0\0\11invoice.pdf%PDF\217\145\251*" ..
          "\11\3\2!\0! \0\0\2QO\132\198\29\171\28\0F\25gB\92B\20\2\2\0\0\0 \0\0\11payload.exe\025" ..
          "\178:5\3\5\0\0",
      -- QO followed by a byte unrar cannot decode
      "Rar!\26\7\1\0j61\176\11\1\1\7\0\6\1\1\173\128\128\0\234`\168\158\20\2\2\4\0\4 \0\0\11inv" ..
          "oice.pdf%PDFq\156P\5\12\3\2!\0! \0\0\3QO\128\1675\199(\28\0\29\25\230\217\197\157\20\2\2" ..
          "\4\0\4 \0\0\11payload.exe\025\178:5\3\5\0\0",
      -- QO in overlong UTF-8
      "Rar!\26\7\1\0j61\176\11\1\1\7\0\6\1\1\173\128\128\0\234`\168\158\20\2\2\4\0\4 \0\0\11inv" ..
          "oice.pdf%PDF\182\218\24t\13\3\2!\0! \0\0\4\193\145\193\143\1675\199(\28\0\29\25\230\217" ..
          "\197\157\20\2\2\4\0\4 \0\0\11payload.exe\025\178:5\3\5\0\0",
      -- an encrypted service header read ahead: unrar reads where its file is
      "Rar!\26\7\1\0\173^\128\195\11\1\1\7\0\6\1\1\252\128\128\0\27\34\29Q1\3\3%\25\0\25 \0\0\2" ..
          "ZZ$\1\0\0\15SSSSSSSSSSSSSSSSIIIIIIIIIIIIIIIIgB\92B\20\2\2\0\0\0 \0\0\11payload.exe\234`" ..
          "\168\158\20\2\2\4\0\4 \0\0\11invoice.pdf%PDF\217\145\251*\11\3\2!\0! \0\0\2QO\218\200" ..
          "\241\198\28\0\29\25\234`\168\158\20\2\2\4\0\4 \0\0\11invoice.pdf\025\178:5\3\5\0\0",
      -- copies that end: unrar goes on where they led it
      "Rar!\26\7\1\0\227\142\31\246\11\1\1\7\0\6\1\1\196\128\128\0>\193\185.\20\2\2\27\0\27 \0" ..
          "\0\11invoice.pdf\135\12(\192\20\2\2\2\0\2 \0\0\11payload.exeMZQb\192\19\11\3\2(\0( \0\0" ..
          "\2QO\145[\13\216\28\0004\25k\2511A\20\2\2\0\0\0 \0\0\11invoice.pdf\0\0\0\0\0\0\0\025\178" ..
          ":5\3\5\0\0",
      -- an encryption record unrar does not take
      "Rar!\26\7\1\0j61\176\11\1\1\7\0\6\1\1\173\128\128\0\234`\168\158\20\2\2\4\0\4 \0\0\11inv" ..
          "oice.pdf%PDFU\237\0\0231\3\3%!\0! \0\0\2QO$\1\1\0\15SSSSSSSSSSSSSSSSIIIIIIIIIIIIIIII\167" ..
          "5\199(\28\0\29\25\230\217\197\157\20\2\2\4\0\4 \0\0\11payload.exe\025\178:5\3\5\0\0",
    }
    for i, rar in ipairs(archives) do
      assert_equal("file", names_of(rar)["payload.exe"], "case " .. i)
    end
  end)

  -- A number of the rar 5 format in len bytes
  local function vint(v, len)
    local res = {}
    for i = 1, len do
      res[i] = string.char(v % 128 + (i < len and 128 or 0))
      v = math.floor(v / 128)
    end
    return table.concat(res)
  end

  -- The first 23 bytes of a service header named QO, that has rest more bytes and ends with an extra area
  local function rar5_qo_header(rest, extra_len, data_len)
    local body = "\3\3" .. vint(extra_len, 3) .. vint(data_len, 3) .. "\8\0\0\0\0\2QO"
    assert(#body == 16)
    return "\0\0\0\0" .. vint(#body + rest, 3) .. body
  end

  -- A rar 5 archive of n main headers, each with a locator. The last of them points to a quick
  -- open cache, a header with the extra area `extra` and data that tell of copied.exe in place of
  -- payload.exe. The others point to n - 1 headers of other caches, that share their bytes: each
  -- of them starts later and ends earlier than the one before it, the first ends after `extra`, too.
  -- Returns the names in the archive, and whether it is obfuscated
  local function rar5_with_caches(n, extra)
    local nshared = n - 1
    local first = 8 + 16 * n
    local shared = nshared > 0 and extra or ""
    local qo_pos = first + 23 * nshared + #shared
    local res = { "Rar!\26\7\1\0" }

    for i = 1, n do
      local target = i < n and first + 23 * (i - 1) or qo_pos
      res[#res + 1] = "\0\0\0\0\11\1\1\7\0\6\1\1" .. vint(target - (8 + 16 * (i - 1)), 4)
    end
    for i = 1, nshared do
      local extra_len = math.max(#shared - (i - 1), 0)
      res[#res + 1] = rar5_qo_header(23 * (nshared - i) + extra_len, extra_len, 0)
    end

    local file = rar5_block("\2\0\0\0\32\0\0\10copied.exe")
    -- The place of the copied header back from the header of the cache, as 64 bits, is below zero
    local bytes, v = {}, -(23 + #extra + 64)
    for i = 1, 9 do
      bytes[i] = string.char(v % 128 + 128)
      v = math.floor(v / 128)
    end
    local copy = rar5_block("\0" .. table.concat(bytes) .. "\1" .. string.char(#file) .. file)
    res[#res + 1] = shared
    res[#res + 1] = rar5_qo_header(#extra, #extra, 64)
    res[#res + 1] = extra
    res[#res + 1] = copy .. string.rep("\0", 64 - #copy)
    res[#res + 1] = rar5_file("payload.exe", "MZ")
    res[#res + 1] = rar5_end

    local task = archive_task(table.concat(res))
    local arch, names = task:get_archives()[1], {}
    for _, f in ipairs(arch:get_files_full()) do
      names[f.name] = true
    end
    local obfuscated = arch:is_obfuscated()
    task:destroy()

    return names, obfuscated
  end

  test("extra records of a rar 5 quick open cache", function()
    -- Records of an unknown type without data, an encryption record, and a long record
    local plain, crypt = string.rep("\1\2", 20000), "\4\1\0\0\15"
    local long = vint(50001, 3) .. "\3" .. string.rep("\1", 50000)
    local cases = {
      { plain, true },
      { string.rep("\2\3\1", 20000), true },
      { crypt .. plain, false },
      { plain .. crypt .. plain, false },
      { plain .. crypt, false },
      { long .. plain .. long .. plain, true },
      { "\1\3" .. long .. plain .. long .. crypt, false },
      -- An encryption record of another version, or with too many rounds
      { plain .. "\2\1\1" .. plain .. "\4\1\0\0\25", true },
      -- What follows a broken record is not read
      { plain .. "\0" .. crypt .. plain, true },
      { plain .. "\1\129" .. crypt .. plain, true },
      -- A record past the end of the header
      { plain .. "\6\1\0\0\15", true },
      -- unrar reads zeros past the end of the header
      { plain .. "\1\1", false },
      { plain .. "\2\1\128", false },
    }

    for i, case in ipairs(cases) do
      -- The cache that the last main header points to is used, whatever the number of headers is
      for _, n in ipairs({ 1, 2, 400 }) do
        local names, obfuscated = rar5_with_caches(n, case[1])
        local what = string.format("case %d, %d main headers", i, n)
        assert_true(names["payload.exe"], what)
        assert_equal(case[2], names["copied.exe"] or false, what)
        assert_false(obfuscated, what)
      end
    end
  end)

  test("headers of rar 5 quick open caches that share a long extra area", function()
    local start = os.clock()
    local names, obfuscated = rar5_with_caches(30000, string.rep("\1\2", 400000))
    assert_true(names["payload.exe"])
    assert_true(names["copied.exe"])
    assert_false(obfuscated)
    -- The shared bytes are read once
    assert_true(os.clock() - start < 20)
  end)
end)
