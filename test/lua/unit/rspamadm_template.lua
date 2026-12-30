context("rspamadm template", function()
  local template = require "rspamadm.template"

  local files = {}

  local function tmp_file(content)
    local fname = os.tmpname()
    local f = assert(io.open(fname, 'w'))
    f:write(content)
    f:close()
    files[#files + 1] = fname
    return fname
  end

  local function slurp(fname)
    local f = assert(io.open(fname, 'r'))
    local content = f:read('*all')
    f:close()
    return content
  end

  after(function()
    for _, fname in ipairs(files) do
      os.remove(fname)
    end
    files = {}
  end)

  test("--inplace stores the expanded template", function()
    local tmpl = tmp_file('hello {= NAME =}\n')
    local env = tmp_file('NAME=bob\n')

    template.handler({ '-n', '-e', env, '-i', tmpl })
    assert_equal('hello bob\n', slurp(tmpl))
  end)

  test("--suffix stores the expanded template next to the source", function()
    local tmpl = tmp_file('hello {= NAME =}\n')
    local env = tmp_file('NAME=bob\n')
    files[#files + 1] = tmpl .. '.out'

    template.handler({ '-n', '-e', env, '-s', 'out', tmpl })
    assert_equal('hello bob\n', slurp(tmpl .. '.out'))
    assert_equal('hello {= NAME =}\n', slurp(tmpl))
  end)

  test("--lua-env is read from its own files", function()
    local tmpl = tmp_file('{= GREETING =} {= NAME =}\n')
    local env = tmp_file('GREETING=hello\n')
    local lua_env = tmp_file('return { NAME = "bob" }\n')

    template.handler({ '-n', '-e', env, '-l', lua_env, '-i', tmpl })
    assert_equal('hello bob\n', slurp(tmpl))
  end)

  test("only whole lines are comments in --env files", function()
    local tmpl = tmp_file('{= COLOR =}{= HIDDEN =}\n')
    local env = tmp_file('# HIDDEN=1\n  # HIDDEN=2\nCOLOR=#ff0000\n')

    template.handler({ '-n', '-e', env, '-i', tmpl })
    assert_equal('#ff0000\n', slurp(tmpl))
  end)
end)
