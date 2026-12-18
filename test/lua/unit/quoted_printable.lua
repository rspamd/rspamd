context("Quoted-Printable encoding", function()
  local rspamd_util = require "rspamd_util"
  -- These test cases are derived from https://github.com/mathiasbynens/quoted-printable
  local cases = {
    {
      'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx=',
      'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx=3D',
      'Exactly 73 chars of which the last one is `=`'
    },
    {
      'If you believe that truth=beauty, then surely mathematics is the most beautiful branch of philosophy.',
      'If you believe that truth=3Dbeauty, then surely mathematics is the most bea=\r\nutiful branch of philosophy.',
      'Equals sign'
    },
    {
      'Lorem ipsum dolor sit amet, consectetuer adipiscing elit, sed diam nonummy nibh euismod tincidunt ut laoreet dolore magna aliquam erat volutpat. Ut wisi enim ad minim veniam, quis nostrud exerci tation ullamcorper suscipit lobortis nisl ut aliquip ex ea commodo consequat. Duis autem vel eum iriure dolor in hendrerit in vulputate velit esse molestie consequat, vel illum dolore eu feugiat nulla facilisis at vero eros et accumsan et iusto odio dignissim qui blandit praesent luptatum zzril delenit augue duis dolore te feugait nulla facilisi. Nam liber tempor cum soluta nobis eleifend option congue nihil imperdiet doming id quod mazim placerat facer possim assum. Typi non habent claritatem insitam; est usus legentis in iis qui facit eorum claritatem. Investigationes demonstraverunt lectores legere me lius quod ii legunt saepius. Claritas est etiam processus dynamicus, qui sequitur mutationem consuetudium lectorum. Mirum est notare quam littera gothica, quam nunc putamus parum claram, anteposuerit litterarum formas humanitatis per seacula quarta decima et quinta decima. Eodem modo typi, qui nunc nobis videntur parum clari, fiant sollemnes in futurum.',
      'Lorem ipsum dolor sit amet, consectetuer adipiscing elit, sed diam nonummy =\r\nnibh euismod tincidunt ut laoreet dolore magna aliquam erat volutpat. Ut wi=\r\nsi enim ad minim veniam, quis nostrud exerci tation ullamcorper suscipit lo=\r\nbortis nisl ut aliquip ex ea commodo consequat. Duis autem vel eum iriure d=\r\nolor in hendrerit in vulputate velit esse molestie consequat, vel illum dol=\r\nore eu feugiat nulla facilisis at vero eros et accumsan et iusto odio digni=\r\nssim qui blandit praesent luptatum zzril delenit augue duis dolore te feuga=\r\nit nulla facilisi. Nam liber tempor cum soluta nobis eleifend option congue=\r\n nihil imperdiet doming id quod mazim placerat facer possim assum. Typi non=\r\n habent claritatem insitam; est usus legentis in iis qui facit eorum clarit=\r\natem. Investigationes demonstraverunt lectores legere me lius quod ii legun=\r\nt saepius. Claritas est etiam processus dynamicus, qui sequitur mutationem =\r\nconsuetudium lectorum. Mirum est notare quam littera gothica, quam nunc put=\r\namus parum claram, anteposuerit litterarum formas humanitatis per seacula q=\r\nuarta decima et quinta decima. Eodem modo typi, qui nunc nobis videntur par=\r\num clari, fiant sollemnes in futurum.',
      '76-char line limit',
    },
    {
      'foo ',
      'foo=20',
      'Trailing space'
    },
    {
      'foo\t',
      'foo=09',
      'Trailing tab'
    },

    {
      'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx=',
      'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx=\r\n=3D',
      'Exactly 74 chars of which the last one is `=`'
    },
    {
      'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx=',
      'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx=\r\n=3D',
      'Exactly 75 chars of which the last one is `=`'
    },
    {
      'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx=',
      'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx=\r\n=3D',
      'Exactly 76 chars of which the last one is `=`',
    },
    {
      'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx=',
      'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx=\r\nx=3D',
      'Exactly 77 chars of which the last one is `=`'
    },
    {
      'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx ',
      'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx=20',
      'Exactly 73 chars of which the last one is a space'
    },
    {
      'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx ',
      'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx=20',
      'Exactly 74 chars of which the last one is a space'
    },
    {
      'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx ',
      'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx =\r\n',
      'Exactly 75 chars of which the last one is a space'
    },
    {
      'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx ',
      'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx=\r\n=20',
      'Exactly 76 chars of which the last one is a space'
    },
    {
      'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx ',
      'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx=\r\nx=20',
      'Exactly 77 chars of which the last one is a space'
    },
    {
      'fdafadsf\r\n-- • Test\r\n',
      'fdafadsf\r\n-- =E2=80=A2 Test\r\n',
      'Newlines',
    },
  }
  for _,c in ipairs(cases) do
    test("QP sanity test case: " .. c[3], function()
      local res = {
        expect = c[1],
        actual = tostring(rspamd_util.decode_qp((rspamd_util.encode_qp(c[1], 76))))
      }
      assert_rspamd_eq(res)
    end)
    test("QP encoding test case: " .. c[3], function()
      local res = {
        expect = c[2],
        actual = tostring(rspamd_util.encode_qp(c[1], 76))
      }
      assert_rspamd_eq(res)
    end)
  end
  -- A space or tab at the end of a line that also ends near the fold limit:
  -- it is moved after a soft line break, then the line break follows
  for n = 68, 77 do
    for ws, ws_name in pairs({ [' '] = 'space', ['\t'] = 'tab', ['  '] = 'two spaces' }) do
      for nl, nl_name in pairs({ ['\r\n'] = 'CRLF', ['\n'] = 'LF' }) do
        local inp = string.rep('x', n) .. ws .. nl .. 'y'
        test(string.format("QP trailing whitespace near the fold: %d x, %s, %s", n, ws_name, nl_name), function()
          local encoded = tostring(rspamd_util.encode_qp(inp, 76))
          assert_rspamd_eq({
            expect = inp,
            actual = tostring(rspamd_util.decode_qp(encoded))
          })
          for line in encoded:gmatch('[^\r\n]+') do
            assert_true(#line <= 76, encoded)
          end
        end)
      end
    end
  end

  -- Decode issues
  cases = {
    {
      'Mailscape External Mail Flow Outbound Test=',
      'Mailscape External Mail Flow Outbound Test=',
      'asan found'
    },
    {
      'foo=\n\nbar',
      'foo\nbar',
      'Soft newline followed by hard newline (LF)',
    },
    {
      'foo=\r\n\r\nbar',
      'foo\r\nbar',
      'Soft newline followed by hard newline (CRLF)',
    },
    {
      'foo= \t \r\nbar',
      'foobar',
      'Soft newline with transport padding (CRLF)',
    },
    {
      'foo=\t\nbar=  \rbaz',
      'foobarbaz',
      'Soft newline with transport padding (LF and CR)',
    },
    {
      'foo= \r\n\r\nbar',
      'foo\r\nbar',
      'Padded soft newline followed by hard newline',
    },
    {
      'foo= bar=  ',
      'foo= bar=  ',
      'Blanks after = that do not end a line are kept',
    },
    {
      'a==41b',
      'a=Ab',
      'A literal = does not hide the sequence after it',
    },
    {
      'a=4=41b',
      'a=4Ab',
      'A broken sequence does not hide the one after it',
    },
    {
      'a===',
      'a===',
      'Only literal =',
    },
    {
      '=gB',
      '=gB',
      'Second character is okay, the first character is garbage'
    },
    {
      '=bG',
      '=bG',
      'First character okay, the second character is rubbish'
    }
  }

  for _,c in ipairs(cases) do
    test("QP decoding test case: " .. c[3], function()
      local res = {
        expect = c[2],
        actual = tostring(rspamd_util.decode_qp(c[1]))
      }
      assert_rspamd_eq(res)
    end)
  end


  test("A line break right after a full line is kept", function()
    -- A soft break there is of no use, and in CR mode '=\r' with the LF
    -- that follows would read as a soft CRLF break
    for _, how in ipairs({ 'cr', 'lf', 'crlf' }) do
      for _, inp in ipairs({
        string.rep('x', 73) .. '  \ny',
        string.rep('x', 75) .. '\ny',
        string.rep('x', 75) .. '\r\ny',
        string.rep('x', 74) .. ' \ny',
      }) do
        assert_rspamd_eq({
          expect = inp,
          actual = tostring(rspamd_util.decode_qp(rspamd_util.encode_qp(inp, 76, how))),
        })
      end
    end
  end)

  if os.getenv("RSPAMD_LUA_EXPENSIVE_TESTS") then
    -- Fuzz testing
    local charset = {}
    for i = 0, 255 do table.insert(charset, string.char(i)) end

    local function random_string(length)

      if length > 0 then
        return random_string(length - 1) .. charset[math.random(1, #charset)]
      else
        return ""
      end
    end
    for _,l in ipairs({10, 100, 1000, 10000}) do
      test("QP fuzz test max length " .. tostring(l), function()
        for _=1,100 do
          local inp = random_string(math.random() * l + 1)
          local res = {
            expect = inp,
            actual = tostring(rspamd_util.decode_qp((rspamd_util.encode_qp(inp, 0))))
          }
          assert_rspamd_eq(res)
        end
      end)
    end
  end
end)
