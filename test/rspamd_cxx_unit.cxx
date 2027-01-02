/*
 * Copyright 2024 Vsevolod Stakhov
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *    http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "config.h"
#include "rspamd.h"
#include <memory>

#define DOCTEST_CONFIG_IMPLEMENTATION_IN_DLL
#include "doctest/doctest.h"

#include "rspamd_cxx_unit_utils.hxx"
#include "rspamd_cxx_unit_symcache_persistence.hxx"
#include "rspamd_cxx_unit_maps.hxx"
#include "rspamd_cxx_unit_map_payload.hxx"
#include "rspamd_cxx_local_ptr.hxx"
#include "rspamd_cxx_unit_dkim.hxx"
#include "rspamd_cxx_unit_fuzzy_wire.hxx"
#include "rspamd_cxx_unit_fuzzy_codec.hxx"
#include "rspamd_cxx_unit_cryptobox.hxx"
#include "rspamd_cxx_unit_rfc2047.hxx"
#include "rspamd_cxx_unit_html_url_rewrite.hxx"
#include "rspamd_cxx_unit_html_cta.hxx"
#include "rspamd_cxx_unit_images.hxx"
#include "rspamd_cxx_unit_upstream_token_bucket.hxx"
#include "rspamd_cxx_unit_upstream_ring_hash.hxx"
#include "rspamd_cxx_unit_upstream_round_robin.hxx"
#include "rspamd_cxx_unit_upstream_p2c.hxx"
#include "rspamd_cxx_unit_upstream_slow_start.hxx"
#include "rspamd_cxx_unit_upstream_latency.hxx"
#include "rspamd_cxx_unit_upstream_srv.hxx"
#include "rspamd_cxx_unit_multipart.hxx"
#include "rspamd_cxx_unit_smime.hxx"
#include "rspamd_cxx_unit_content_type.hxx"
#include "rspamd_cxx_unit_content_negotiation.hxx"
#include "rspamd_cxx_unit_charset.hxx"
#include "rspamd_cxx_unit_settings_merge.hxx"
#include "rspamd_cxx_unit_fpconv.hxx"
#include "rspamd_cxx_unit_symcache_timeout.hxx"
#include "rspamd_cxx_unit_symcache_order.hxx"
#include "rspamd_cxx_unit_text_stats.hxx"
#include "rspamd_cxx_unit_stat_parts.hxx"
#include "rspamd_cxx_unit_multipattern.hxx"
#include "rspamd_cxx_unit_regexp.hxx"
#include "rspamd_cxx_unit_regexp_escape.hxx"
#include "rspamd_cxx_unit_header_fold.hxx"
#include "rspamd_cxx_unit_re_cache.hxx"
#include "rspamd_cxx_unit_compression.hxx"
#include "rspamd_cxx_unit_tokenizer.hxx"
#include "rspamd_cxx_unit_http_timeout.hxx"
#include "rspamd_cxx_unit_http_chunked.hxx"
#include "rspamd_cxx_unit_http_key.hxx"
#include "rspamd_cxx_unit_http_keepalive.hxx"
#include "rspamd_cxx_unit_http_header_values.hxx"
#include "rspamd_cxx_unit_http_request.hxx"
#include "rspamd_cxx_unit_http_pipelined.hxx"
#include "rspamd_cxx_unit_http_error.hxx"
#include "rspamd_cxx_unit_http_origin.hxx"
#include "rspamd_cxx_unit_http_parser.hxx"
#include "rspamd_cxx_unit_milter_lifecycle.hxx"
#include "rspamd_cxx_unit_task_input.hxx"
#include "rspamd_cxx_unit_esmtp_args.hxx"
#include "rspamd_cxx_unit_ucl_limits.hxx"
#include "rspamd_cxx_unit_ucl_objects.hxx"
#include "rspamd_cxx_unit_tld_lookup.hxx"
#include "rspamd_cxx_unit_lru_hash.hxx"
#include "rspamd_cxx_unit_logger.hxx"
#include "rspamd_cxx_unit_str_hash.hxx"
#include "rspamd_cxx_unit_dkim_cache.hxx"
#include "rspamd_cxx_unit_spf.hxx"
#include "rspamd_cxx_unit_mime_expressions.hxx"
#include "rspamd_cxx_unit_html_only.hxx"
#include "rspamd_cxx_unit_fuzzy_key_ips.hxx"
#include "rspamd_cxx_unit_lua_task.hxx"
#include "rspamd_cxx_unit_redis_connection.hxx"
#include "rspamd_cxx_unit_scan_result.hxx"
#include "rspamd_cxx_unit_acism.hxx"
#include "rspamd_cxx_unit_url_find.hxx"
#include "rspamd_cxx_unit_email_addr.hxx"
#include "rspamd_cxx_unit_smtputf8.hxx"
#include "rspamd_cxx_unit_dynconf.hxx"
#include "rspamd_cxx_unit_monotonic_clock.hxx"
#include "rspamd_cxx_unit_symcache_profile.hxx"
#include "rspamd_cxx_unit_fast_random_fork.hxx"
#include "rspamd_cxx_unit_worker_activity.hxx"
#include "rspamd_cxx_unit_rdns_short_reply.hxx"
#include "rspamd_cxx_unit_ip_prefix.hxx"
#include "rspamd_cxx_unit_client.hxx"
#include "rspamd_cxx_unit_radix.hxx"
#include "rspamd_cxx_unit_path_normalize.hxx"
#include "rspamd_cxx_unit_byte_reader.hxx"
#include "rspamd_cxx_unit_archives.hxx"

static gboolean verbose = false;
static const GOptionEntry entries[] =
	{
		{"verbose", 'v', 0, G_OPTION_ARG_NONE, &verbose,
		 "Enable verbose logging", NULL},
		{NULL, 0, 0, G_OPTION_ARG_NONE, NULL, NULL, NULL}};


int main(int argc, char **argv)
{
	struct rspamd_main *rspamd_main;
	rspamd_mempool_t *pool;
	struct rspamd_config *cfg;
	GOptionContext *options_context;

	pool = rspamd_mempool_new(rspamd_mempool_suggest_size(), NULL, 0);
	rspamd_main = (struct rspamd_main *) rspamd_mempool_alloc0(pool, sizeof(*rspamd_main));
	rspamd_main->server_pool = pool;
	cfg = rspamd_config_new(RSPAMD_CONFIG_INIT_DEFAULT);
	cfg->libs_ctx = rspamd_init_libs();
	rspamd_main->cfg = cfg;
	cfg->cfg_pool = pool;

	options_context = g_option_context_new("- run rspamd cxx test");
	g_option_context_add_main_entries(options_context, entries, NULL);
	g_option_context_set_ignore_unknown_options(options_context, true);
	g_option_context_set_help_enabled(options_context, false);

	GError *error = NULL;

	if (!g_option_context_parse(options_context, &argc, &argv, &error)) {
		fprintf(stderr, "option parsing failed: %s\n", error->message);
		g_option_context_free(options_context);
		exit(1);
	}

	if (verbose) {
		rspamd_main->logger = rspamd_log_open_emergency(rspamd_main->server_pool,
														RSPAMD_LOG_FLAG_USEC | RSPAMD_LOG_FLAG_ENFORCED | RSPAMD_LOG_FLAG_RSPAMADM);

		rspamd_log_set_log_level(rspamd_main->logger, G_LOG_LEVEL_DEBUG);
	}
	else {
		rspamd_main->logger = rspamd_log_open_emergency(rspamd_main->server_pool,
														RSPAMD_LOG_FLAG_RSPAMADM);
		rspamd_log_set_log_level(rspamd_main->logger, G_LOG_LEVEL_MESSAGE);
	}

	doctest::Context context(argc, argv);
	int res = context.run();

	if (context.shouldExit()) {
		return res;
	}

	rspamd_mempool_delete(pool);

	return res;
}
