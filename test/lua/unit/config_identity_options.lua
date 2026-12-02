-- rspamd_config:get_identity_options(): the options of the `identity`
-- section as the core has read them. The configuration of the unit tests has
-- no such section, so these are the defaults.

context("Identity options of the configuration", function()
  test("The defaults", function()
    local opts = rspamd_config:get_identity_options()

    assert_equal('table', type(opts))
    assert_equal(0.2, opts.timeout)
    assert_equal(64, opts.max_rcpts)
    assert_rspamd_table_eq({
      expect = { inbound = 'neutral', outbound = 'defer', unknown = 'neutral' },
      actual = opts.on_error,
    })
    assert_false(opts.learn_on_error)
    assert_false(opts.verify_tenant)
    assert_equal(0, opts.connectors)
    assert_false(opts.directory)
    assert_false(opts.resolver)
  end)

  test("A resolver that is set shows", function()
    rspamd_config:set_identity_resolver(function()
      return { status = 'unresolved' }
    end)
    assert_true(rspamd_config:get_identity_options().resolver)
    rspamd_config:set_identity_resolver(nil)
    assert_false(rspamd_config:get_identity_options().resolver)
  end)
end)
