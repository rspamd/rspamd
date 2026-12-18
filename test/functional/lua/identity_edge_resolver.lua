-- A resolver for 192_identity_edge that decides what the core would decide
-- alone, and keeps what it was told about the client certificate

rspamd_config:set_identity_resolver(function(task, ctx)
  task:get_mempool():set_variable('edge_ctx_cert', ctx.cert_subject or '-')

  local asserted = ctx.asserted

  if asserted and asserted.tenant then
    return {
      status = 'resolved',
      tenant = asserted.tenant,
      account = ctx.account,
      lane = ctx.lane,
      source = 'asserted',
      flags = { 'authoritative' },
    }
  end

  return { status = 'implicit', lane = ctx.lane, account = ctx.account }
end)
