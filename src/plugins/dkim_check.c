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
/***MODULE:dkim
 * rspamd module that checks dkim records of incoming email
 *
 * Allowed options:
 * - symbol_aligned (string): symbol to insert when DKIM d= aligns with From (default: 'R_DKIM_ALIGNED')
 * - symbol_allow (string): symbol to insert in case of allow (default: 'R_DKIM_ALLOW')
 * - symbol_reject (string): symbol to insert (default: 'R_DKIM_REJECT')
 * - symbol_tempfail (string): symbol to insert in case of temporary fail (default: 'R_DKIM_TEMPFAIL')
 * - symbol_permfail (string): symbol to insert in case of permanent failure (default: 'R_DKIM_PERMFAIL')
 * - symbol_na (string): symbol to insert in case of no signing (default: 'R_DKIM_NA')
 * - whitelist (map): map of whitelisted networks
 * - domains (map): map of domains to check
 * - strict_multiplier (number): multiplier for strict domains
 * - time_jitter (number): jitter in seconds to allow time diff while checking
 * - trusted_only (flag): check signatures only for domains in 'domains' map
 * - max_sigs (number): signatures to check, from the top of a message (default: 5)
 * - extra_aligned_sigs (number): signatures beyond 'max_sigs' that are still checked
 *   if they are aligned with the From domain, from the bottom of a message (default: 2)
 */


#include "config.h"
#include "libmime/message.h"
#include "libserver/dkim.h"
#include "libserver/cfg_dynamic.h"
#include "libserver/url.h"
#include "libutil/hash.h"
#include "libserver/maps/map.h"
#include "libserver/maps/map_helpers.h"
#include "rspamd.h"
#include "utlist.h"
#include "unix-std.h"
#include "lua/lua_common.h"
#include "lua/lua_thread_pool.h"
#include <math.h>
#include <limits.h>
#include "libserver/mempool_vars_internal.h"

#define DEFAULT_SYMBOL_ALIGNED "R_DKIM_ALIGNED"
#define DEFAULT_SYMBOL_REJECT "R_DKIM_REJECT"
#define DEFAULT_SYMBOL_TEMPFAIL "R_DKIM_TEMPFAIL"
#define DEFAULT_SYMBOL_ALLOW "R_DKIM_ALLOW"
#define DEFAULT_SYMBOL_NA "R_DKIM_NA"
#define DEFAULT_SYMBOL_PERMFAIL "R_DKIM_PERMFAIL"
#define DEFAULT_CACHE_SIZE 2048
#define DEFAULT_TIME_JITTER 60
#define DEFAULT_MAX_SIGS 5
#define DEFAULT_EXTRA_ALIGNED_SIGS 2
/*
 * How many signature headers beyond max_sigs are looked at, from the bottom
 * of the message, when searching for the ones aligned with the author
 */
#define DKIM_ALIGNED_SCAN_LIMIT 64
#define DKIM_SYMBOL_TRUNCATED "DKIM_SIGS_TRUNCATED"

static const char *M = "rspamd dkim plugin";

static const char default_sign_headers[] = ""
										   "(o)from:(x)sender:(o)reply-to:(o)subject:(x)date:(x)message-id:"
										   "(o)to:(o)cc:(x)mime-version:(x)content-type:(x)content-transfer-encoding:"
										   "resent-to:resent-cc:resent-from:resent-sender:resent-message-id:"
										   "(x)in-reply-to:(x)references:list-id:list-help:list-owner:list-unsubscribe:"
										   "list-unsubscribe-post:list-subscribe:list-post:(x)openpgp:(x)autocrypt";
static const char default_arc_sign_headers[] = ""
											   "(o)from:(x)sender:(o)reply-to:(o)subject:(x)date:(x)message-id:"
											   "(o)to:(o)cc:(x)mime-version:(x)content-type:(x)content-transfer-encoding:"
											   "resent-to:resent-cc:resent-from:resent-sender:resent-message-id:"
											   "(x)in-reply-to:(x)references:list-id:list-help:list-owner:list-unsubscribe:"
											   "list-unsubscribe-post:list-subscribe:list-post:dkim-signature:(x)openpgp:"
											   "(x)autocrypt";

struct dkim_ctx {
	struct module_ctx ctx;
	const char *symbol_aligned;
	const char *symbol_reject;
	const char *symbol_tempfail;
	const char *symbol_allow;
	const char *symbol_na;
	const char *symbol_permfail;

	struct rspamd_radix_map_helper *whitelist_ip;
	struct rspamd_hash_map_helper *dkim_domains;
	unsigned int strict_multiplier;
	unsigned int time_jitter;
	rspamd_lru_hash_t *dkim_hash;
	rspamd_lru_hash_t *dkim_sign_hash;
	const char *sign_headers;
	const char *arc_sign_headers;
	unsigned int max_sigs;
	unsigned int extra_aligned_sigs;
	gboolean trusted_only;
	gboolean check_local;
	gboolean check_authed;
	/* Values of the static configuration: the baseline for dynamic options */
	unsigned int static_strict_multiplier;
	unsigned int static_time_jitter;
	unsigned int static_max_sigs;
	unsigned int static_extra_aligned_sigs;
	gboolean static_trusted_only;
	gboolean has_trusted_map; /* A trusted domains map is configured (it may be not loaded yet) */
};

struct dkim_check_result {
	rspamd_dkim_context_t *ctx;
	rspamd_dkim_key_t *key;
	struct rspamd_task *task;
	struct rspamd_dkim_check_result *res;
	double mult_allow;
	double mult_deny;
	struct rspamd_symcache_dynamic_item *item;
	struct dkim_check_result *next, *prev, *first;
};

static void dkim_symbol_callback(struct rspamd_task *task,
								 struct rspamd_symcache_dynamic_item *item,
								 void *unused);

static int lua_dkim_sign_handler(lua_State *L);
static int lua_dkim_verify_handler(lua_State *L);
static int lua_dkim_canonicalize_handler(lua_State *L);
static int lua_dkim_load_sign_key_handler(lua_State *L);
static int lua_dkim_sign_key_get_alg_handler(lua_State *L);
static int lua_dkim_sign_digest_handler(lua_State *L);

/* Lua userdata classname for DKIM signing keys */
#define rspamd_dkim_sign_key_classname "rspamd{dkim_sign_key}"

static rspamd_dkim_sign_key_t *
lua_check_dkim_sign_key(lua_State *L, int pos)
{
	void *ud = rspamd_lua_check_udata(L, pos, rspamd_dkim_sign_key_classname);
	luaL_argcheck(L, ud != NULL, pos, "'dkim_sign_key' expected");
	return ud ? *((rspamd_dkim_sign_key_t **) ud) : NULL;
}

static int
lua_dkim_sign_key_gc(lua_State *L)
{
	rspamd_dkim_sign_key_t *key = lua_check_dkim_sign_key(L, 1);
	if (key) {
		rspamd_dkim_sign_key_unref(key);
	}
	return 0;
}

/* Initialization */
int dkim_module_init(struct rspamd_config *cfg, struct module_ctx **ctx);
int dkim_module_config(struct rspamd_config *cfg, bool validate);
int dkim_module_reconfig(struct rspamd_config *cfg);

module_t dkim_module = {
	"dkim",
	dkim_module_init,
	dkim_module_config,
	dkim_module_reconfig,
	NULL,
	RSPAMD_MODULE_VER,
	(unsigned int) -1,
};

static inline struct dkim_ctx *
dkim_get_context(struct rspamd_config *cfg)
{
	return (struct dkim_ctx *) g_ptr_array_index(cfg->c_modules,
												 dkim_module.ctx_offset);
}

static void
dkim_module_key_dtor(gpointer k)
{
	rspamd_dkim_key_t *key = k;

	rspamd_dkim_key_unref(key);
}

static void
dkim_module_free_list(gpointer k)
{
	g_list_free_full((GList *) k, rspamd_gstring_free_hard);
}

int dkim_module_init(struct rspamd_config *cfg, struct module_ctx **ctx)
{
	struct dkim_ctx *dkim_module_ctx;

	dkim_module_ctx = rspamd_mempool_alloc0(cfg->cfg_pool,
											sizeof(*dkim_module_ctx));
	dkim_module_ctx->sign_headers = default_sign_headers;
	dkim_module_ctx->arc_sign_headers = default_arc_sign_headers;
	dkim_module_ctx->max_sigs = DEFAULT_MAX_SIGS;
	dkim_module_ctx->extra_aligned_sigs = DEFAULT_EXTRA_ALIGNED_SIGS;

	*ctx = (struct module_ctx *) dkim_module_ctx;

	rspamd_rcl_add_doc_by_path(cfg,
							   NULL,
							   "DKIM check plugin",
							   "dkim",
							   UCL_OBJECT,
							   NULL,
							   0,
							   NULL,
							   0);
	rspamd_rcl_add_doc_by_path(cfg,
							   "dkim",
							   "Map of IP addresses that should be excluded from DKIM checks",
							   "whitelist",
							   UCL_STRING,
							   NULL,
							   0,
							   NULL,
							   0);
	rspamd_rcl_add_doc_by_path(cfg,
							   "dkim",
							   "Symbol that is added when DKIM d= aligns with the From header domain",
							   "symbol_aligned",
							   UCL_STRING,
							   NULL,
							   0,
							   DEFAULT_SYMBOL_ALIGNED,
							   0);
	rspamd_rcl_add_doc_by_path(cfg,
							   "dkim",
							   "Symbol that is added if DKIM check is successful",
							   "symbol_allow",
							   UCL_STRING,
							   NULL,
							   0,
							   DEFAULT_SYMBOL_ALLOW,
							   0);
	rspamd_rcl_add_doc_by_path(cfg,
							   "dkim",
							   "Symbol that is added if DKIM check is unsuccessful",
							   "symbol_reject",
							   UCL_STRING,
							   NULL,
							   0,
							   DEFAULT_SYMBOL_REJECT,
							   0);
	rspamd_rcl_add_doc_by_path(cfg,
							   "dkim",
							   "Symbol that is added if DKIM check can't be completed (e.g. DNS failure)",
							   "symbol_tempfail",
							   UCL_STRING,
							   NULL,
							   0,
							   DEFAULT_SYMBOL_TEMPFAIL,
							   0);
	rspamd_rcl_add_doc_by_path(cfg,
							   "dkim",
							   "Symbol that is added if mail is not signed",
							   "symbol_na",
							   UCL_STRING,
							   NULL,
							   0,
							   DEFAULT_SYMBOL_NA,
							   0);
	rspamd_rcl_add_doc_by_path(cfg,
							   "dkim",
							   "Symbol that is added if permanent failure encountered",
							   "symbol_permfail",
							   UCL_STRING,
							   NULL,
							   0,
							   DEFAULT_SYMBOL_PERMFAIL,
							   0);
	rspamd_rcl_add_doc_by_path(cfg,
							   "dkim",
							   "Size of DKIM keys cache",
							   "dkim_cache_size",
							   UCL_INT,
							   NULL,
							   0,
							   G_STRINGIFY(DEFAULT_CACHE_SIZE),
							   0);
	rspamd_rcl_add_doc_by_path(cfg,
							   "dkim",
							   "Allow this time difference when checking DKIM signature time validity",
							   "time_jitter",
							   UCL_TIME,
							   NULL,
							   0,
							   G_STRINGIFY(DEFAULT_TIME_JITTER),
							   0);
	rspamd_rcl_add_doc_by_path(cfg,
							   "dkim",
							   "Domains to check DKIM for (check all domains if this option is empty)",
							   "domains",
							   UCL_STRING,
							   NULL,
							   0,
							   "empty",
							   0);
	rspamd_rcl_add_doc_by_path(cfg,
							   "dkim",
							   "Map of domains that are treated as 'trusted' meaning that DKIM policy failure has more significant score",
							   "trusted_domains",
							   UCL_STRING,
							   NULL,
							   0,
							   "empty",
							   0);
	rspamd_rcl_add_doc_by_path(cfg,
							   "dkim",
							   "Multiply dkim score by this factor for trusted domains",
							   "strict_multiplier",
							   UCL_FLOAT,
							   NULL,
							   0,
							   NULL,
							   0);
	rspamd_rcl_add_doc_by_path(cfg,
							   "dkim",
							   "Check DKIM policies merely for `trusted_domains`",
							   "trusted_only",
							   UCL_BOOLEAN,
							   NULL,
							   0,
							   "false",
							   0);
	rspamd_rcl_add_doc_by_path(cfg,
							   "dkim",
							   "Lua script that tells if a message should be signed and with what params (obsoleted)",
							   "sign_condition",
							   UCL_STRING,
							   NULL,
							   0,
							   "empty",
							   0);
	rspamd_rcl_add_doc_by_path(cfg,
							   "dkim",
							   "Maximum number of DKIM signatures to check, counted from the top of a message",
							   "max_sigs",
							   UCL_INT,
							   NULL,
							   0,
							   G_STRINGIFY(DEFAULT_MAX_SIGS),
							   0);
	rspamd_rcl_add_doc_by_path(cfg,
							   "dkim",
							   "Number of signatures beyond `max_sigs` that are still checked "
							   "if they are aligned with the From domain (0 to disable)",
							   "extra_aligned_sigs",
							   UCL_INT,
							   NULL,
							   0,
							   G_STRINGIFY(DEFAULT_EXTRA_ALIGNED_SIGS),
							   0);
	rspamd_rcl_add_doc_by_path(cfg,
							   "dkim",
							   "Headers used in signing",
							   "sign_headers",
							   UCL_STRING,
							   NULL,
							   0,
							   default_sign_headers,
							   0);

	return 0;
}

/*
 * Dynamic options: plain scalars that are read for every message. Options that
 * are absent in the update go back to the values of the static configuration.
 * The update is validated completely before it is applied.
 */
static const char *const dkim_dynconf_paths[] = {
	"time_jitter",
	"max_sigs",
	"extra_aligned_sigs",
	"strict_multiplier",
	"trusted_only",
	NULL};

static gboolean
dkim_dynconf_apply(struct rspamd_config *cfg,
				   const char *module,
				   const ucl_object_t *dyn_values,
				   void *ud,
				   struct rspamd_dynconf_apply_info *info,
				   GError **err)
{
	struct dkim_ctx *dkim_module_ctx = (struct dkim_ctx *) ud;
	unsigned int strict_multiplier = dkim_module_ctx->static_strict_multiplier;
	unsigned int time_jitter = dkim_module_ctx->static_time_jitter;
	unsigned int max_sigs = dkim_module_ctx->static_max_sigs;
	unsigned int extra_aligned_sigs = dkim_module_ctx->static_extra_aligned_sigs;
	gboolean trusted_only = dkim_module_ctx->static_trusted_only;
	const ucl_object_t *elt;
	GQuark q = g_quark_from_static_string("dkim");

	if (dyn_values != NULL) {
		double d;
		int64_t v;
		bool b;

		if ((elt = ucl_object_lookup(dyn_values, "time_jitter")) != NULL) {
			/* A value of the static configuration is accepted as it is */
			if (ucl_object_todouble_safe(elt, &d) && isfinite(d) && d >= 0 &&
				d <= (double) UINT_MAX && (unsigned int) d == time_jitter) {
				/* Not changed */
			}
			else if (!ucl_object_todouble_safe(elt, &d) || !isfinite(d) || d < 0 || d > (double) UINT_MAX) {
				g_set_error(err, q, EINVAL, "invalid time_jitter");
				return FALSE;
			}
			else {
				time_jitter = (unsigned int) d;
			}
		}

		if ((elt = ucl_object_lookup(dyn_values, "max_sigs")) != NULL) {
			if (ucl_object_toint_safe(elt, &v) && v >= 0 && v <= INT_MAX &&
				(unsigned int) v == max_sigs) {
				/* The static value is accepted as it is, the load code does not check it */
			}
			else if (!ucl_object_toint_safe(elt, &v) || v < 1 || v > INT_MAX) {
				g_set_error(err, q, EINVAL, "invalid max_sigs");
				return FALSE;
			}
			else {
				max_sigs = (unsigned int) v;
			}
		}

		if ((elt = ucl_object_lookup(dyn_values, "extra_aligned_sigs")) != NULL) {
			if (!ucl_object_toint_safe(elt, &v) || v < 0 ||
				v > DKIM_ALIGNED_SCAN_LIMIT) {
				g_set_error(err, q, EINVAL, "invalid extra_aligned_sigs");
				return FALSE;
			}

			extra_aligned_sigs = (unsigned int) v;
		}

		if ((elt = ucl_object_lookup(dyn_values, "strict_multiplier")) != NULL) {
			if (!ucl_object_toint_safe(elt, &v) || v < 0 || v > INT_MAX) {
				if (!(ucl_object_toint_safe(elt, &v) && v >= 0 &&
					  (unsigned int) v == strict_multiplier)) {
					g_set_error(err, q, EINVAL, "invalid strict_multiplier");
					return FALSE;
				}
			}
			else {
				strict_multiplier = (unsigned int) v;
			}
		}

		if ((elt = ucl_object_lookup(dyn_values, "trusted_only")) != NULL) {
			if (!ucl_object_toboolean_safe(elt, &b)) {
				g_set_error(err, q, EINVAL, "invalid trusted_only");
				return FALSE;
			}

			trusted_only = b;
		}
	}

	/* The same check as at load */
	if (trusted_only && !dkim_module_ctx->has_trusted_map) {
		g_set_error(err, q, EINVAL,
					"trusted_only is set and no trusted domains are defined");
		return FALSE;
	}

	dkim_module_ctx->time_jitter = time_jitter;
	dkim_module_ctx->max_sigs = max_sigs;
	dkim_module_ctx->extra_aligned_sigs = extra_aligned_sigs;
	dkim_module_ctx->strict_multiplier = strict_multiplier;
	dkim_module_ctx->trusted_only = trusted_only;

	msg_info_config("applied dynamic configuration: time_jitter = %ud, max_sigs = %ud, "
					"extra_aligned_sigs = %ud, strict_multiplier = %ud, trusted_only = %d",
					time_jitter, max_sigs, extra_aligned_sigs, strict_multiplier,
					(int) trusted_only);

	return TRUE;
}

int dkim_module_config(struct rspamd_config *cfg, bool validate)
{
	const ucl_object_t *value;
	int res = TRUE, cb_id = -1;
	unsigned int cache_size, sign_cache_size;
	gboolean got_trusted = FALSE;
	struct dkim_ctx *dkim_module_ctx = dkim_get_context(cfg);

	/* Register global methods */
	lua_getglobal(cfg->lua_state, "rspamd_plugins");

	if (lua_type(cfg->lua_state, -1) == LUA_TTABLE) {
		lua_pushstring(cfg->lua_state, "dkim");
		lua_createtable(cfg->lua_state, 0, 1);
		/* Set methods */
		lua_pushstring(cfg->lua_state, "sign");
		lua_pushcfunction(cfg->lua_state, lua_dkim_sign_handler);
		lua_settable(cfg->lua_state, -3);
		lua_pushstring(cfg->lua_state, "verify");
		lua_pushcfunction(cfg->lua_state, lua_dkim_verify_handler);
		lua_settable(cfg->lua_state, -3);
		lua_pushstring(cfg->lua_state, "canon_header_relaxed");
		lua_pushcfunction(cfg->lua_state, lua_dkim_canonicalize_handler);
		lua_settable(cfg->lua_state, -3);
		lua_pushstring(cfg->lua_state, "load_sign_key");
		lua_pushcfunction(cfg->lua_state, lua_dkim_load_sign_key_handler);
		lua_settable(cfg->lua_state, -3);
		lua_pushstring(cfg->lua_state, "sign_key_get_alg");
		lua_pushcfunction(cfg->lua_state, lua_dkim_sign_key_get_alg_handler);
		lua_settable(cfg->lua_state, -3);
		lua_pushstring(cfg->lua_state, "sign_digest");
		lua_pushcfunction(cfg->lua_state, lua_dkim_sign_digest_handler);
		lua_settable(cfg->lua_state, -3);
		/* Finish dkim key */
		lua_settable(cfg->lua_state, -3);
	}

	/* Register metatable for dkim_sign_key userdata */
	luaL_Reg dkim_sign_key_mt[] = {
		{"__gc", lua_dkim_sign_key_gc},
		{NULL, NULL}};
	rspamd_lua_new_class(cfg->lua_state, rspamd_dkim_sign_key_classname, dkim_sign_key_mt);
	lua_pop(cfg->lua_state, 1);

	lua_pop(cfg->lua_state, 1); /* Remove global function */
	dkim_module_ctx->whitelist_ip = NULL;

	value = rspamd_config_get_module_opt(cfg, "dkim", "check_local");

	if (value == NULL) {
		value = rspamd_config_get_module_opt(cfg, "options", "check_local");
	}

	if (value != NULL) {
		dkim_module_ctx->check_local = ucl_object_toboolean(value);
	}
	else {
		dkim_module_ctx->check_local = FALSE;
	}

	value = rspamd_config_get_module_opt(cfg, "dkim",
										 "check_authed");

	if (value == NULL) {
		value = rspamd_config_get_module_opt(cfg, "options",
											 "check_authed");
	}

	if (value != NULL) {
		dkim_module_ctx->check_authed = ucl_object_toboolean(value);
	}
	else {
		dkim_module_ctx->check_authed = FALSE;
	}
	if ((value =
			 rspamd_config_get_module_opt(cfg, "dkim", "symbol_reject")) != NULL) {
		dkim_module_ctx->symbol_reject = ucl_object_tostring(value);
	}
	else {
		dkim_module_ctx->symbol_reject = DEFAULT_SYMBOL_REJECT;
	}
	if ((value =
			 rspamd_config_get_module_opt(cfg, "dkim",
										  "symbol_tempfail")) != NULL) {
		dkim_module_ctx->symbol_tempfail = ucl_object_tostring(value);
	}
	else {
		dkim_module_ctx->symbol_tempfail = DEFAULT_SYMBOL_TEMPFAIL;
	}
	if ((value =
			 rspamd_config_get_module_opt(cfg, "dkim", "symbol_aligned")) != NULL) {
		dkim_module_ctx->symbol_aligned = ucl_object_tostring(value);
	}
	else {
		dkim_module_ctx->symbol_aligned = DEFAULT_SYMBOL_ALIGNED;
	}
	if ((value =
			 rspamd_config_get_module_opt(cfg, "dkim", "symbol_allow")) != NULL) {
		dkim_module_ctx->symbol_allow = ucl_object_tostring(value);
	}
	else {
		dkim_module_ctx->symbol_allow = DEFAULT_SYMBOL_ALLOW;
	}
	if ((value =
			 rspamd_config_get_module_opt(cfg, "dkim", "symbol_na")) != NULL) {
		dkim_module_ctx->symbol_na = ucl_object_tostring(value);
	}
	else {
		dkim_module_ctx->symbol_na = DEFAULT_SYMBOL_NA;
	}
	if ((value =
			 rspamd_config_get_module_opt(cfg, "dkim", "symbol_permfail")) != NULL) {
		dkim_module_ctx->symbol_permfail = ucl_object_tostring(value);
	}
	else {
		dkim_module_ctx->symbol_permfail = DEFAULT_SYMBOL_PERMFAIL;
	}
	if ((value =
			 rspamd_config_get_module_opt(cfg, "dkim",
										  "dkim_cache_size")) != NULL) {
		cache_size = ucl_object_toint(value);
	}
	else {
		cache_size = DEFAULT_CACHE_SIZE;
	}

	if ((value =
			 rspamd_config_get_module_opt(cfg, "dkim",
										  "sign_cache_size")) != NULL) {
		sign_cache_size = ucl_object_toint(value);
	}
	else {
		sign_cache_size = 128;
	}

	if ((value =
			 rspamd_config_get_module_opt(cfg, "dkim", "time_jitter")) != NULL) {
		dkim_module_ctx->time_jitter = ucl_object_todouble(value);
	}
	else {
		dkim_module_ctx->time_jitter = DEFAULT_TIME_JITTER;
	}

	if ((value =
			 rspamd_config_get_module_opt(cfg, "dkim", "max_sigs")) != NULL) {
		dkim_module_ctx->max_sigs = ucl_object_toint(value);
	}

	if ((value =
			 rspamd_config_get_module_opt(cfg, "dkim", "extra_aligned_sigs")) != NULL) {
		int64_t extra = ucl_object_toint(value);

		if (extra < 0 || extra > DKIM_ALIGNED_SCAN_LIMIT) {
			msg_warn_config("extra_aligned_sigs must be between 0 and %d, "
							"using the default of %d",
							DKIM_ALIGNED_SCAN_LIMIT, DEFAULT_EXTRA_ALIGNED_SIGS);
		}
		else {
			dkim_module_ctx->extra_aligned_sigs = (unsigned int) extra;
		}
	}

	if ((value =
			 rspamd_config_get_module_opt(cfg, "dkim", "whitelist")) != NULL) {

		rspamd_config_radix_from_ucl(cfg, value, "DKIM whitelist",
									 &dkim_module_ctx->whitelist_ip, NULL, NULL, "dkim whitelist");
	}

	if ((value =
			 rspamd_config_get_module_opt(cfg, "dkim", "domains")) != NULL) {
		if (!rspamd_map_add_from_ucl(cfg, value,
									 "DKIM domains",
									 rspamd_kv_list_read,
									 rspamd_kv_list_fin,
									 rspamd_kv_list_dtor,
									 (void **) &dkim_module_ctx->dkim_domains,
									 NULL, RSPAMD_MAP_DEFAULT)) {
			msg_warn_config("cannot load dkim domains list from %s",
							ucl_object_tostring(value));
		}
		else {
			got_trusted = TRUE;
		}
	}

	if (!got_trusted && (value =
							 rspamd_config_get_module_opt(cfg, "dkim", "trusted_domains")) != NULL) {
		if (!rspamd_map_add_from_ucl(cfg, value,
									 "DKIM domains",
									 rspamd_kv_list_read,
									 rspamd_kv_list_fin,
									 rspamd_kv_list_dtor,
									 (void **) &dkim_module_ctx->dkim_domains,
									 NULL, RSPAMD_MAP_DEFAULT)) {
			msg_warn_config("cannot load dkim domains list from %s",
							ucl_object_tostring(value));

			if (validate) {
				return FALSE;
			}
		}
		else {
			got_trusted = TRUE;
		}
	}

	if ((value =
			 rspamd_config_get_module_opt(cfg, "dkim",
										  "strict_multiplier")) != NULL) {
		dkim_module_ctx->strict_multiplier = ucl_object_toint(value);
	}
	else {
		dkim_module_ctx->strict_multiplier = 1;
	}

	if ((value =
			 rspamd_config_get_module_opt(cfg, "dkim", "trusted_only")) != NULL) {
		dkim_module_ctx->trusted_only = ucl_object_toboolean(value);
	}
	else {
		dkim_module_ctx->trusted_only = FALSE;
	}

	dkim_module_ctx->static_strict_multiplier = dkim_module_ctx->strict_multiplier;
	dkim_module_ctx->static_time_jitter = dkim_module_ctx->time_jitter;
	dkim_module_ctx->static_max_sigs = dkim_module_ctx->max_sigs;
	dkim_module_ctx->static_extra_aligned_sigs = dkim_module_ctx->extra_aligned_sigs;
	dkim_module_ctx->static_trusted_only = dkim_module_ctx->trusted_only;
	dkim_module_ctx->has_trusted_map = got_trusted;

	/*
	 * We should use sign headers from dkim_signing module as it is the module that
	 * is used actually for signing.
	 * See https://github.com/rspamd/rspamd/issues/5225 for details
	 */
	if ((value =
			 rspamd_config_get_module_opt(cfg, "dkim_signing", "sign_headers")) != NULL) {
		if (ucl_object_type(value) != UCL_STRING) {
			msg_err_config("sign_headers in dkim_signing must be a colon-delimited string, got %s",
						   ucl_object_type_to_string(ucl_object_type(value)));
		}
		else {
			dkim_module_ctx->sign_headers = ucl_object_tostring(value);
		}
	}
	else if ((value =
				  rspamd_config_get_module_opt(cfg, "dkim", "sign_headers")) != NULL) {
		if (ucl_object_type(value) != UCL_STRING) {
			msg_err_config("sign_headers in dkim must be a colon-delimited string, got %s",
						   ucl_object_type_to_string(ucl_object_type(value)));
		}
		else {
			dkim_module_ctx->sign_headers = ucl_object_tostring(value);
		}
	}

	if ((value =
			 rspamd_config_get_module_opt(cfg, "arc", "sign_headers")) != NULL) {
		if (ucl_object_type(value) != UCL_STRING) {
			msg_err_config("sign_headers in arc must be a colon-delimited string, got %s",
						   ucl_object_type_to_string(ucl_object_type(value)));
		}
		else {
			dkim_module_ctx->arc_sign_headers = ucl_object_tostring(value);
		}
	}

	if (cache_size > 0) {
		dkim_module_ctx->dkim_hash = rspamd_lru_hash_new(
			cache_size,
			g_free,
			dkim_module_key_dtor);
		rspamd_mempool_add_destructor(cfg->cfg_pool,
									  (rspamd_mempool_destruct_t) rspamd_lru_hash_destroy,
									  dkim_module_ctx->dkim_hash);
	}

	if (sign_cache_size > 0) {
		dkim_module_ctx->dkim_sign_hash = rspamd_lru_hash_new(
			sign_cache_size,
			g_free,
			(GDestroyNotify) rspamd_dkim_sign_key_unref);
		rspamd_mempool_add_destructor(cfg->cfg_pool,
									  (rspamd_mempool_destruct_t) rspamd_lru_hash_destroy,
									  dkim_module_ctx->dkim_sign_hash);
	}

	if (dkim_module_ctx->trusted_only && !got_trusted) {
		msg_err_config("trusted_only option is set and no trusted domains are defined");
		if (validate) {
			return FALSE;
		}
	}
	else {
		if (!rspamd_config_is_module_enabled(cfg, "dkim")) {
			return TRUE;
		}

		cb_id = rspamd_symcache_add_symbol(cfg->cache,
										   "DKIM_CHECK",
										   0,
										   dkim_symbol_callback,
										   NULL,
										   SYMBOL_TYPE_CALLBACK,
										   -1);
		rspamd_config_add_symbol(cfg,
								 "DKIM_CHECK",
								 0.0,
								 "DKIM check callback",
								 "policies",
								 RSPAMD_SYMBOL_FLAG_IGNORE_METRIC,
								 1,
								 1);
		rspamd_config_add_symbol_group(cfg, "DKIM_CHECK", "dkim");
		rspamd_symcache_add_symbol(cfg->cache,
								   dkim_module_ctx->symbol_reject,
								   0,
								   NULL,
								   NULL,
								   SYMBOL_TYPE_VIRTUAL | SYMBOL_TYPE_FINE,
								   cb_id);
		rspamd_symcache_add_symbol(cfg->cache,
								   dkim_module_ctx->symbol_na,
								   0,
								   NULL, NULL,
								   SYMBOL_TYPE_VIRTUAL | SYMBOL_TYPE_FINE,
								   cb_id);
		rspamd_symcache_add_symbol(cfg->cache,
								   dkim_module_ctx->symbol_permfail,
								   0,
								   NULL, NULL,
								   SYMBOL_TYPE_VIRTUAL | SYMBOL_TYPE_FINE,
								   cb_id);
		rspamd_symcache_add_symbol(cfg->cache,
								   dkim_module_ctx->symbol_tempfail,
								   0,
								   NULL, NULL,
								   SYMBOL_TYPE_VIRTUAL | SYMBOL_TYPE_FINE,
								   cb_id);
		rspamd_symcache_add_symbol(cfg->cache,
								   dkim_module_ctx->symbol_aligned,
								   0,
								   NULL, NULL,
								   SYMBOL_TYPE_VIRTUAL | SYMBOL_TYPE_FINE,
								   cb_id);
		rspamd_symcache_add_symbol(cfg->cache,
								   dkim_module_ctx->symbol_allow,
								   0,
								   NULL, NULL,
								   SYMBOL_TYPE_VIRTUAL | SYMBOL_TYPE_FINE,
								   cb_id);

		rspamd_symcache_add_symbol(cfg->cache,
								   "DKIM_TRACE",
								   0,
								   NULL, NULL,
								   SYMBOL_TYPE_VIRTUAL | SYMBOL_TYPE_NOSTAT,
								   cb_id);
		rspamd_config_add_symbol(cfg,
								 "DKIM_TRACE",
								 0.0,
								 "DKIM trace symbol",
								 "policies",
								 RSPAMD_SYMBOL_FLAG_IGNORE_METRIC,
								 1,
								 1);
		rspamd_config_add_symbol_group(cfg, "DKIM_TRACE", "dkim");

		rspamd_symcache_add_symbol(cfg->cache,
								   DKIM_SYMBOL_TRUNCATED,
								   0,
								   NULL, NULL,
								   SYMBOL_TYPE_VIRTUAL,
								   cb_id);
		rspamd_config_add_symbol(cfg,
								 DKIM_SYMBOL_TRUNCATED,
								 0.0,
								 "Message has more DKIM signatures than have been checked",
								 "policies",
								 0,
								 1,
								 1);
		rspamd_config_add_symbol_group(cfg, DKIM_SYMBOL_TRUNCATED, "dkim");

		rspamd_dynconf_register_module(cfg, "dkim", dkim_dynconf_paths,
									   dkim_dynconf_apply, dkim_module_ctx);

		msg_info_config("init internal dkim module");
#ifndef HAVE_OPENSSL
		msg_warn_config(
			"openssl is not found so dkim rsa check is disabled, only check body hash, it is NOT safe to trust these results");
#endif
	}

	return res;
}


/**
 * Grab a private key from the cache
 * or from the key content provided
 */
rspamd_dkim_sign_key_t *
dkim_module_load_key_format(struct rspamd_task *task,
							struct dkim_ctx *dkim_module_ctx,
							const char *key, gsize keylen,
							enum rspamd_dkim_key_format key_format)

{
	unsigned char h[rspamd_cryptobox_HASHBYTES],
		hex_hash[rspamd_cryptobox_HASHBYTES * 2 + 1];
	rspamd_dkim_sign_key_t *ret = NULL;
	GError *err = NULL;
	struct stat st;

	memset(hex_hash, 0, sizeof(hex_hash));
	rspamd_cryptobox_hash(h, key, keylen, NULL, 0);
	rspamd_encode_hex_buf(h, sizeof(h), hex_hash, sizeof(hex_hash));

	if (dkim_module_ctx->dkim_sign_hash) {
		ret = rspamd_lru_hash_lookup(dkim_module_ctx->dkim_sign_hash,
									 hex_hash, time(NULL));
	}

	/*
	 * This fails for paths that are also valid base64.
	 * Maybe the caller should have specified a format.
	 */
	if (key_format == RSPAMD_DKIM_KEY_UNKNOWN) {
		if (key[0] == '.' || key[0] == '/') {
			if (!rspamd_cryptobox_base64_is_valid(key, keylen)) {
				key_format = RSPAMD_DKIM_KEY_FILE;
			}
		}
		else if (rspamd_cryptobox_base64_is_valid(key, keylen)) {
			key_format = RSPAMD_DKIM_KEY_BASE64;
		}
	}


	if (ret != NULL && key_format == RSPAMD_DKIM_KEY_FILE) {
		msg_debug_task("checking for stale file key");

		if (stat(key, &st) != 0) {
			msg_err_task("cannot stat key file: %s", strerror(errno));
			return NULL;
		}

		if (rspamd_dkim_sign_key_maybe_invalidate(ret, st.st_mtime)) {
			msg_debug_task("removing stale file key");
			/*
			 * Invalidate DKIM key
			 * removal from lru cache also cleanup the key and value
			 */
			if (dkim_module_ctx->dkim_sign_hash) {
				rspamd_lru_hash_remove(dkim_module_ctx->dkim_sign_hash,
									   hex_hash);
			}
			ret = NULL;
		}
	}

	/* found key; done */
	if (ret != NULL) {
		return ret;
	}

	ret = rspamd_dkim_sign_key_load(key, keylen, key_format, &err);

	if (ret == NULL) {
		msg_err_task("cannot load dkim key %s: %e",
					 key, err);
		g_error_free(err);
	}
	else if (dkim_module_ctx->dkim_sign_hash) {
		rspamd_lru_hash_insert(dkim_module_ctx->dkim_sign_hash,
							   g_strdup(hex_hash), ret, time(NULL), 0);
	}
	else {
		/* No cache: the task owns the reference from loading */
		rspamd_mempool_add_destructor(task->task_pool,
									  (rspamd_mempool_destruct_t) rspamd_dkim_sign_key_unref,
									  ret);
	}

	return ret;
}

static int
lua_dkim_sign_handler(lua_State *L)
{
	struct rspamd_task *task = lua_check_task(L, 1);
	int64_t arc_idx = 0, expire = 0;
	enum rspamd_dkim_type sign_type = RSPAMD_DKIM_NORMAL;
	GError *err = NULL;
	GString *hdr;
	GList *sigs = NULL;
	const char *selector = NULL, *domain = NULL, *key = NULL, *rawkey = NULL,
			   *headers = NULL, *sign_type_str = NULL, *arc_cv = NULL,
			   *pubkey = NULL, *auid = NULL;
	rspamd_dkim_sign_context_t *ctx;
	rspamd_dkim_sign_key_t *dkim_key;
	gsize rawlen = 0, keylen = 0;
	gboolean no_cache = FALSE, strict_pubkey_check = FALSE;
	struct dkim_ctx *dkim_module_ctx;

	if (task == NULL) {
		return luaL_error(L, "invalid task");
	}

	luaL_argcheck(L, lua_type(L, 2) == LUA_TTABLE, 2, "'table' expected");
	/*
	 * Get the following elements:
	 * - selector
	 * - domain
	 * - key
	 * - auid (optional)
	 */
	if (!rspamd_lua_parse_table_arguments(L, 2, &err,
										  RSPAMD_LUA_PARSE_ARGUMENTS_DEFAULT,
										  "key=V;rawkey=V;*domain=S;*selector=S;no_cache=B;headers=S;"
										  "sign_type=S;arc_idx=I;arc_cv=S;expire=I;pubkey=S;"
										  "strict_pubkey_check=B;auid=S",
										  &keylen, &key, &rawlen, &rawkey, &domain,
										  &selector, &no_cache, &headers,
										  &sign_type_str, &arc_idx, &arc_cv, &expire, &pubkey,
										  &strict_pubkey_check, &auid)) {
		msg_err_task("cannot parse table arguments: %e",
					 err);
		g_error_free(err);

		lua_pushboolean(L, FALSE);
		return 1;
	}

	dkim_module_ctx = dkim_get_context(task->cfg);

	if (key) {
		dkim_key = dkim_module_load_key_format(task, dkim_module_ctx, key,
											   keylen, RSPAMD_DKIM_KEY_UNKNOWN);
	}
	else if (rawkey) {
		dkim_key = dkim_module_load_key_format(task, dkim_module_ctx, rawkey,
											   rawlen, RSPAMD_DKIM_KEY_UNKNOWN);
	}
	else {
		msg_err_task("neither key nor rawkey are specified");
		lua_pushboolean(L, FALSE);

		return 1;
	}

	if (dkim_key == NULL) {
		lua_pushboolean(L, FALSE);
		return 1;
	}

	if (sign_type_str) {
		if (strcmp(sign_type_str, "dkim") == 0) {
			sign_type = RSPAMD_DKIM_NORMAL;

			if (headers == NULL) {
				headers = dkim_module_ctx->sign_headers;
			}
		}
		else if (strcmp(sign_type_str, "arc-sign") == 0) {
			sign_type = RSPAMD_DKIM_ARC_SIG;

			if (headers == NULL) {
				headers = dkim_module_ctx->arc_sign_headers;
			}

			if (arc_idx == 0) {
				lua_settop(L, 0);
				return luaL_error(L, "no arc idx specified");
			}
		}
		else if (strcmp(sign_type_str, "arc-seal") == 0) {
			sign_type = RSPAMD_DKIM_ARC_SEAL;
			if (arc_cv == NULL) {
				lua_settop(L, 0);
				return luaL_error(L, "no arc cv specified");
			}
			if (arc_idx == 0) {
				lua_settop(L, 0);
				return luaL_error(L, "no arc idx specified");
			}
		}
		else {
			lua_settop(L, 0);
			return luaL_error(L, "unknown sign type: %s",
							  sign_type_str);
		}
	}
	else {
		/* Unspecified sign type, assume plain dkim */
		if (headers == NULL) {
			headers = dkim_module_ctx->sign_headers;
		}
	}

	if (pubkey != NULL) {
		/* Also check if private and public keys match */
		rspamd_dkim_key_t *pk;
		keylen = strlen(pubkey);

		pk = rspamd_dkim_parse_key(pubkey, &keylen, NULL);

		if (pk == NULL) {
			if (strict_pubkey_check) {
				msg_err_task("cannot parse pubkey from string: %s, skip signing",
							 pubkey);
				lua_pushboolean(L, FALSE);

				return 1;
			}
			else {
				msg_warn_task("cannot parse pubkey from string: %s",
							  pubkey);
			}
		}
		else {
			GError *te = NULL;

			/* We have parsed the key, so try to check keys */
			if (!rspamd_dkim_match_keys(pk, dkim_key, &te)) {
				if (strict_pubkey_check) {
					msg_err_task("public key for %s/%s does not match private "
								 "key: %e, skip signing",
								 domain, selector, te);
					g_error_free(te);
					lua_pushboolean(L, FALSE);
					rspamd_dkim_key_unref(pk);

					return 1;
				}
				else {
					msg_warn_task("public key for %s/%s does not match private "
								  "key: %e",
								  domain, selector, te);
					g_error_free(te);
				}
			}

			rspamd_dkim_key_unref(pk);
		}
	}

	ctx = rspamd_create_dkim_sign_context(task, dkim_key,
										  DKIM_CANON_RELAXED, DKIM_CANON_RELAXED,
										  headers, sign_type, &err);

	if (ctx == NULL) {
		msg_err_task("cannot create sign context: %e",
					 err);
		g_error_free(err);

		lua_pushboolean(L, FALSE);
		return 1;
	}

	hdr = rspamd_dkim_sign(task, selector, domain, 0,
						   expire, arc_idx, arc_cv, auid, ctx);

	if (hdr) {

		if (!no_cache) {
			sigs = rspamd_mempool_get_variable(task->task_pool, "dkim-signature");

			if (sigs == NULL) {
				sigs = g_list_append(sigs, hdr);
				rspamd_mempool_set_variable(task->task_pool, "dkim-signature",
											sigs, dkim_module_free_list);
			}
			else {
				sigs = g_list_append(sigs, hdr);
				(void) sigs;
			}
		}

		lua_pushboolean(L, TRUE);
		lua_pushlstring(L, hdr->str, hdr->len);

		if (no_cache) {
			g_string_free(hdr, TRUE);
		}

		return 2;
	}


	lua_pushboolean(L, FALSE);
	lua_pushnil(L);

	return 2;
}

/* Load a DKIM signing key and return it as userdata */
static int
lua_dkim_load_sign_key_handler(lua_State *L)
{
	struct rspamd_task *task = lua_check_task(L, 1);
	GError *err = NULL;
	const char *key = NULL, *rawkey = NULL;
	rspamd_dkim_sign_key_t *dkim_key;
	gsize rawlen = 0, keylen = 0;
	struct dkim_ctx *dkim_module_ctx;
	rspamd_dkim_sign_key_t **pkey;

	if (task == NULL) {
		return luaL_error(L, "invalid task");
	}

	luaL_argcheck(L, lua_type(L, 2) == LUA_TTABLE, 2, "'table' expected");

	if (!rspamd_lua_parse_table_arguments(L, 2, &err,
										  RSPAMD_LUA_PARSE_ARGUMENTS_DEFAULT,
										  "key=V;rawkey=V",
										  &keylen, &key, &rawlen, &rawkey)) {
		msg_err_task("cannot parse table arguments: %e", err);
		g_error_free(err);
		lua_pushnil(L);
		return 1;
	}

	dkim_module_ctx = dkim_get_context(task->cfg);

	if (key) {
		dkim_key = dkim_module_load_key_format(task, dkim_module_ctx, key,
											   keylen, RSPAMD_DKIM_KEY_UNKNOWN);
	}
	else if (rawkey) {
		dkim_key = dkim_module_load_key_format(task, dkim_module_ctx, rawkey,
											   rawlen, RSPAMD_DKIM_KEY_UNKNOWN);
	}
	else {
		msg_err_task("neither key nor rawkey are specified");
		lua_pushnil(L);
		return 1;
	}

	if (dkim_key == NULL) {
		lua_pushnil(L);
		return 1;
	}

	/* Store key in userdata */
	pkey = lua_newuserdata(L, sizeof(rspamd_dkim_sign_key_t *));
	*pkey = rspamd_dkim_sign_key_ref(dkim_key);
	rspamd_lua_setclass(L, rspamd_dkim_sign_key_classname, -1);

	return 1;
}

/* Get algorithm name from a loaded signing key */
static int
lua_dkim_sign_key_get_alg_handler(lua_State *L)
{
	rspamd_dkim_sign_key_t *dkim_key = lua_check_dkim_sign_key(L, 1);
	enum rspamd_dkim_key_type key_type;

	if (dkim_key == NULL) {
		return luaL_error(L, "invalid arguments");
	}

	key_type = rspamd_dkim_sign_key_get_type(dkim_key);

	if (key_type == RSPAMD_DKIM_KEY_RSA) {
		lua_pushstring(L, "rsa-sha256");
	}
	else if (key_type == RSPAMD_DKIM_KEY_EDDSA) {
		lua_pushstring(L, "ed25519-sha256");
	}
	else {
		lua_pushstring(L, "unknown");
	}

	return 1;
}

static int
lua_dkim_sign_digest_handler(lua_State *L)
{
	struct rspamd_task *task = lua_check_task(L, 1);
	GError *err = NULL;
	rspamd_dkim_sign_key_t *dkim_key;
	const char *digest_str = NULL;
	gsize digest_len = 0;
	struct rspamd_lua_text *digest_text = NULL;
	const unsigned char *digest_data;
	char *sig_b64 = NULL;

	if (task == NULL) {
		return luaL_error(L, "invalid task");
	}

	luaL_argcheck(L, lua_type(L, 2) == LUA_TTABLE, 2, "'table' expected");

	/* Get sign_key from table */
	lua_pushstring(L, "sign_key");
	lua_gettable(L, 2);
	dkim_key = lua_check_dkim_sign_key(L, -1);
	lua_pop(L, 1);

	if (dkim_key == NULL) {
		msg_err_task("sign_key is not specified or invalid");
		lua_pushboolean(L, FALSE);
		return 1;
	}

	/* Get digest from table - can be string or rspamd_text */
	lua_pushstring(L, "digest");
	lua_gettable(L, 2);

	if (lua_type(L, -1) == LUA_TSTRING) {
		digest_str = lua_tolstring(L, -1, &digest_len);
		digest_data = (const unsigned char *) digest_str;
	}
	else {
		digest_text = lua_check_text(L, -1);
		if (digest_text) {
			digest_data = (const unsigned char *) digest_text->start;
			digest_len = digest_text->len;
		}
		else {
			lua_pop(L, 1);
			msg_err_task("digest is not specified or invalid");
			lua_pushboolean(L, FALSE);
			return 1;
		}
	}
	lua_pop(L, 1);

	if (digest_len != 32) {
		msg_err_task("digest must be exactly 32 bytes (SHA256), got %zu", digest_len);
		lua_pushboolean(L, FALSE);
		return 1;
	}

	/* Call C function to sign the digest */
	if (!rspamd_dkim_sign_digest(dkim_key, digest_data, digest_len,
								 &sig_b64, &err)) {
		msg_err_task("cannot sign digest: %e", err);
		g_error_free(err);
		lua_pushboolean(L, FALSE);
		return 1;
	}

	lua_pushboolean(L, TRUE);
	lua_pushstring(L, sig_b64);

	g_free(sig_b64);

	return 2;
}

int dkim_module_reconfig(struct rspamd_config *cfg)
{
	return dkim_module_config(cfg, false);
}

/*
 * Parse strict value for domain in format: 'reject_multiplier:deny_multiplier'
 */
static gboolean
dkim_module_parse_strict(const char *value, double *allow, double *deny)
{
	const char *colon;
	char *err = NULL;
	double val;
	char numbuf[64];

	colon = strchr(value, ':');
	if (colon) {
		rspamd_strlcpy(numbuf, value,
					   MIN(sizeof(numbuf), (colon - value) + 1));
		val = strtod(numbuf, &err);

		if (err == NULL || *err == '\0') {
			*deny = val;
			colon++;
			rspamd_strlcpy(numbuf, colon, sizeof(numbuf));
			err = NULL;
			val = strtod(numbuf, &err);

			if (err == NULL || *err == '\0') {
				*allow = val;
				return TRUE;
			}
		}
	}
	return FALSE;
}

/* The author's domain that signatures are aligned with */
struct dkim_author_domain {
	const char *domain; /* In the A-label form */
	gsize len;
	rspamd_ftok_t tld; /* The organisational domain, a part of `domain` */
};

/*
 * Alignment needs an unambiguous author, the same precondition DMARC
 * applies when it refuses a message carrying more than one From. A
 * rewrite appends its address and flags the ones already there, so it
 * is the originals that are counted where any exist.
 */
static gboolean
dkim_module_get_author_domain(struct rspamd_task *task,
							  struct dkim_author_domain *author)
{
	memset(author, 0, sizeof(*author));

	if (MESSAGE_FIELD_CHECK(task, from_mime) &&
		MESSAGE_FIELD(task, from_mime)->len > 0) {
		GPtrArray *from_mime = MESSAGE_FIELD(task, from_mime);
		struct rspamd_email_address *from_addr = NULL, *addr;
		unsigned int noriginal = 0, j;

		PTR_ARRAY_FOREACH(from_mime, j, addr)
		{
			if (addr->flags & RSPAMD_EMAIL_ADDR_ORIGINAL) {
				noriginal++;

				if (from_addr == NULL) {
					from_addr = addr;
				}
			}
		}

		if (noriginal == 0 && from_mime->len == 1) {
			from_addr = g_ptr_array_index(from_mime, 0);
		}
		else if (noriginal != 1) {
			from_addr = NULL;
		}

		if (from_addr && from_addr->domain && from_addr->domain_len > 0) {
			author->domain = from_addr->domain;
			author->len = from_addr->domain_len;

			if (rspamd_str_has_8bit((const unsigned char *) author->domain,
									author->len)) {
				unsigned int alabel_len = 0;

				author->domain = rspamd_dns_resolver_idna_convert_utf8(
					task->resolver, task->task_pool,
					author->domain, author->len, &alabel_len);
				author->len = alabel_len;
			}

			if (author->domain != NULL) {
				(void) rspamd_url_find_tld(author->domain, author->len,
										   &author->tld);
			}
		}
	}

	return author->domain != NULL;
}

/*
 * Alignment of a signing domain with the author's one:
 * 0 = none, 1 = relaxed, 2 = strict
 */
static int
dkim_module_domain_alignment(const struct dkim_author_domain *author,
							 const char *domain, gsize domain_len)
{
	if (author->domain == NULL) {
		return 0;
	}

	if (domain_len == author->len &&
		g_ascii_strncasecmp(domain, author->domain, domain_len) == 0) {
		return 2;
	}

	if (author->tld.len > 0) {
		rspamd_ftok_t sig_tld = {0};

		if (rspamd_url_find_tld(domain, domain_len, &sig_tld) &&
			sig_tld.len == author->tld.len &&
			g_ascii_strncasecmp(sig_tld.begin, author->tld.begin,
								sig_tld.len) == 0) {
			return 1;
		}
	}

	return 0;
}

static void
dkim_module_check(struct dkim_check_result *res)
{
	gboolean all_done = TRUE;
	const char *strict_value;
	struct dkim_check_result *first, *cur = NULL;
	struct dkim_ctx *dkim_module_ctx = dkim_get_context(res->task->cfg);
	struct rspamd_task *task = res->task;

	first = res->first;

	DL_FOREACH(first, cur)
	{
		if (cur->ctx == NULL) {
			continue;
		}

		if (cur->key != NULL && cur->res == NULL) {
			cur->res = rspamd_dkim_check(cur->ctx, cur->key, task);

			if (dkim_module_ctx->dkim_domains != NULL) {
				/* Perform strict check */
				const char *domain = rspamd_dkim_get_domain(cur->ctx);

				if ((strict_value =
						 rspamd_match_hash_map(dkim_module_ctx->dkim_domains,
											   domain,
											   strlen(domain))) != NULL) {
					if (!dkim_module_parse_strict(strict_value, &cur->mult_allow,
												  &cur->mult_deny)) {
						cur->mult_allow = dkim_module_ctx->strict_multiplier;
						cur->mult_deny = dkim_module_ctx->strict_multiplier;
					}
				}
			}
		}
	}

	DL_FOREACH(first, cur)
	{
		if (cur->ctx == NULL) {
			continue;
		}
		if (cur->res == NULL) {
			/* Still need a key */
			all_done = FALSE;
		}
	}

	if (all_done) {
		/* Create zero terminated array of results */
		struct rspamd_dkim_check_result **pres;
		unsigned int nres = 0, i = 0;
		/* 0 = none, 1 = relaxed, 2 = strict */
		int best_align = 0, best_align_tempfail = 0;
		struct dkim_author_domain author;

		(void) dkim_module_get_author_domain(task, &author);

		DL_FOREACH(first, cur)
		{
			if (cur->ctx == NULL || cur->res == NULL) {
				continue;
			}

			nres++;
		}

		pres = rspamd_mempool_alloc(task->task_pool, sizeof(*pres) * (nres + 1));
		pres[nres] = NULL;

		DL_FOREACH(first, cur)
		{
			const char *symbol = NULL, *trace = NULL;
			double symbol_weight = 1.0;

			if (cur->ctx == NULL || cur->res == NULL) {
				continue;
			}

			pres[i++] = cur->res;

			if (cur->res->rcode == DKIM_REJECT) {
				symbol = dkim_module_ctx->symbol_reject;
				trace = "-";
				symbol_weight = cur->mult_deny * 1.0;
			}
			else if (cur->res->rcode == DKIM_CONTINUE) {
				symbol = dkim_module_ctx->symbol_allow;
				trace = "+";
				symbol_weight = cur->mult_allow * 1.0;
			}
			else if (cur->res->rcode == DKIM_PERM_ERROR) {
				trace = "~";
				symbol = dkim_module_ctx->symbol_permfail;
			}
			else if (cur->res->rcode == DKIM_TRYAGAIN) {
				trace = "?";
				symbol = dkim_module_ctx->symbol_tempfail;
			}

			if (symbol != NULL) {
				const char *domain = rspamd_dkim_get_domain(cur->ctx);
				const char *selector = rspamd_dkim_get_selector(cur->ctx);
				gsize tracelen;
				char *tracebuf;

				tracelen = strlen(domain) + strlen(selector) + 4;
				tracebuf = rspamd_mempool_alloc(task->task_pool,
												tracelen);
				rspamd_snprintf(tracebuf, tracelen, "%s:%s", domain, trace);

				rspamd_task_insert_result(cur->task,
										  "DKIM_TRACE",
										  0.0,
										  tracebuf);

				rspamd_snprintf(tracebuf, tracelen, "%s:s=%s", domain, selector);
				rspamd_task_insert_result(task,
										  symbol,
										  symbol_weight,
										  tracebuf);

				/*
				 * Alignment is tracked separately for the signatures that
				 * verified and for those that could not be checked yet: a
				 * consumer that must not report a definitive failure while an
				 * aligned signature is still unresolved needs to tell the two
				 * apart
				 */
				if (author.domain != NULL &&
					(cur->res->rcode == DKIM_CONTINUE ||
					 cur->res->rcode == DKIM_TRYAGAIN)) {
					int *align = (cur->res->rcode == DKIM_CONTINUE) ? &best_align : &best_align_tempfail;

					if (*align < 2) {
						int sig_align = dkim_module_domain_alignment(&author,
																	 domain, strlen(domain));

						if (sig_align > *align) {
							*align = sig_align;
						}
					}
				}
			}
		}

		if (best_align > 0) {
			rspamd_task_insert_result(task,
									  dkim_module_ctx->symbol_aligned,
									  1.0,
									  best_align == 2 ? "strict" : "relaxed");
		}

		/*
		 * Publish the verdict so that policy modules consume it instead of
		 * repeating the comparison: this module is the one that knows both the
		 * signing domain and whether the signature verified
		 */
		if (best_align > 0) {
			rspamd_mempool_set_variable(task->task_pool,
										RSPAMD_MEMPOOL_DKIM_ALIGNMENT,
										(gpointer) (best_align == 2 ? "strict" : "relaxed"),
										NULL);
		}
		if (best_align_tempfail > 0) {
			rspamd_mempool_set_variable(task->task_pool,
										RSPAMD_MEMPOOL_DKIM_ALIGNMENT_TEMPFAIL,
										(gpointer) (best_align_tempfail == 2 ? "strict" : "relaxed"),
										NULL);
		}

		rspamd_mempool_set_variable(task->task_pool,
									RSPAMD_MEMPOOL_DKIM_CHECK_RESULTS,
									pres, NULL);
	}
}

static void
dkim_module_key_handler(rspamd_dkim_key_t *key,
						gsize keylen,
						rspamd_dkim_context_t *ctx,
						gpointer ud,
						GError *err)
{
	struct dkim_check_result *res = ud;
	struct rspamd_task *task;
	struct dkim_ctx *dkim_module_ctx;

	task = res->task;
	dkim_module_ctx = dkim_get_context(task->cfg);

	if (key != NULL) {
		/* Another ref belongs to the check context */
		res->key = rspamd_dkim_key_ref(key);
		/*
		 * We receive the key with refcount = 1: that reference goes to
		 * the lru hash, or is dropped when there is no cache
		 */
		/* Release key when task is processed */
		rspamd_mempool_add_destructor(res->task->task_pool,
									  dkim_module_key_dtor, res->key);

		if (dkim_module_ctx->dkim_hash) {
			rspamd_lru_hash_insert(dkim_module_ctx->dkim_hash,
								   g_strdup(rspamd_dkim_get_dns_key(ctx)),
								   key, res->task->task_timestamp, rspamd_dkim_key_get_ttl(key));

			msg_info_task("stored DKIM key for %s in LRU cache for %d seconds, "
						  "%d/%d elements in the cache",
						  rspamd_dkim_get_dns_key(ctx),
						  rspamd_dkim_key_get_ttl(key),
						  rspamd_lru_hash_size(dkim_module_ctx->dkim_hash),
						  rspamd_lru_hash_capacity(dkim_module_ctx->dkim_hash));
		}
		else {
			rspamd_dkim_key_unref(key);
		}
	}
	else {
		/* Insert tempfail symbol */
		msg_info_task("cannot get key for domain %s: %e",
					  rspamd_dkim_get_dns_key(ctx), err);

		/* No key must mean a result, with or without an error to explain it */
		if (err != NULL && err->code == DKIM_SIGERROR_NOKEY) {
			res->res = rspamd_dkim_create_result(ctx, DKIM_TRYAGAIN, task);
			res->res->fail_reason = "DNS error when getting key";
		}
		else if (err != NULL && err->code == DKIM_SIGERROR_REVOKED) {
			res->res = rspamd_dkim_create_result(ctx, DKIM_PERM_ERROR, task);
			res->res->fail_reason = "key revoked";
		}
		else if (err != NULL && err->code == DKIM_SIGERROR_KEYTYPE) {
			res->res = rspamd_dkim_create_result(ctx, DKIM_PERM_ERROR, task);
			res->res->fail_reason = "unknown key type";
		}
		else {
			res->res = rspamd_dkim_create_result(ctx, DKIM_PERM_ERROR, task);
			res->res->fail_reason = "invalid DKIM record";
		}
	}

	if (err) {
		g_error_free(err);
	}

	dkim_module_check(res);
}

/*
 * Starts the check of a single signature header. An `author` means that the
 * signature is one of those taken beyond max_sigs: it is dropped unless the
 * parsed signature, not the hint it has been chosen by, is aligned with the
 * author.
 *
 * The results of a message are published when every signature that has got a
 * context has a result as well. So a signature either gets no context here,
 * which leaves it out of the results, or it must end with a result on every
 * path: one that has a context and never gets a result hides the results of
 * all the other signatures.
 */
static void
dkim_module_start_signature(struct rspamd_task *task,
							struct rspamd_symcache_dynamic_item *item,
							struct dkim_ctx *dkim_module_ctx,
							struct rspamd_mime_header *rh,
							struct dkim_check_result **pres,
							const struct dkim_author_domain *author)
{
	rspamd_dkim_context_t *ctx;
	rspamd_dkim_key_t *key;
	GError *err = NULL;
	struct dkim_check_result *res = *pres, *cur;
	const char *domain;
	gboolean untrusted;

	if (rh->decoded == NULL || rh->decoded[0] == '\0') {
		msg_info_task("cannot load empty DKIM signature");
		return;
	}

	cur = rspamd_mempool_alloc0(task->task_pool, sizeof(*cur));
	cur->first = res;
	cur->res = NULL;
	cur->task = task;
	cur->mult_allow = 1.0;
	cur->mult_deny = 1.0;
	cur->item = item;

	ctx = rspamd_create_dkim_context(rh->decoded,
									 task->task_pool,
									 task->resolver,
									 dkim_module_ctx->time_jitter,
									 RSPAMD_DKIM_NORMAL,
									 &err);

	if (res == NULL) {
		res = cur;
		res->first = res;
		res->prev = res;
		*pres = res;
	}
	else {
		DL_APPEND(res, cur);
	}

	if (ctx == NULL) {
		if (err != NULL) {
			msg_info_task("cannot parse DKIM signature: %e",
						  err);
			g_error_free(err);
		}
		else {
			msg_info_task("cannot parse DKIM signature: "
						  "unknown error");
		}

		return;
	}

	domain = rspamd_dkim_get_domain(ctx);
	untrusted = dkim_module_ctx->trusted_only &&
				(dkim_module_ctx->dkim_domains == NULL ||
				 rspamd_match_hash_map(dkim_module_ctx->dkim_domains,
									   domain, strlen(domain)) == NULL);

	if (untrusted) {
		msg_debug_task("skip dkim check for %s domain: not trusted", domain);

		return;
	}

	if (author != NULL &&
		dkim_module_domain_alignment(author, domain, strlen(domain)) == 0) {
		msg_debug_task("skip dkim check for %s domain beyond the signatures "
					   "limit: not aligned",
					   domain);

		return;
	}

	/* Get key */
	cur->ctx = ctx;

	if (dkim_module_ctx->dkim_hash) {
		key = rspamd_lru_hash_lookup(dkim_module_ctx->dkim_hash,
									 rspamd_dkim_get_dns_key(ctx),
									 task->task_timestamp);
	}
	else {
		key = NULL;
	}

	if (key != NULL) {
		cur->key = rspamd_dkim_key_ref(key);
		/* Release key when task is processed */
		rspamd_mempool_add_destructor(task->task_pool,
									  dkim_module_key_dtor, cur->key);
	}
	else if (!rspamd_get_dkim_key(ctx,
								  task,
								  dkim_module_key_handler,
								  cur)) {
		/*
		 * No DNS request means no callback, so the result is set here. The
		 * usual reason is a name that can not be requested at all, such as a
		 * d= or s= with a label of more than 63 octets. That is a fault of
		 * the signature, and it must not be reported as a temporary failure:
		 * its author decides what d= claims, and a policy treats an unresolved
		 * aligned signature as a reason not to fail a message. A name that is
		 * valid means that the resolver could not send the request, which is
		 * temporary: the signature has not been verified, it has not failed.
		 */
		const char *dns_key = rspamd_dkim_get_dns_key(ctx);

		if (rspamd_dns_resolver_name_is_valid(task->resolver, dns_key)) {
			msg_info_task("cannot send a request for DKIM key %s", dns_key);
			cur->res = rspamd_dkim_create_result(ctx, DKIM_TRYAGAIN, task);
			cur->res->fail_reason = "cannot request DKIM key";
		}
		else {
			msg_info_task("cannot request DKIM key %s: invalid name", dns_key);
			cur->res = rspamd_dkim_create_result(ctx, DKIM_PERM_ERROR, task);
			cur->res->fail_reason = "invalid DKIM key name";
		}
	}
}

/*
 * Tells if a signature header claims a domain that is aligned with the author.
 * It is a hint to choose signatures by: the header is not parsed here.
 */
static gboolean
dkim_module_signature_looks_aligned(struct rspamd_task *task,
									const struct dkim_author_domain *author,
									const struct rspamd_mime_header *rh)
{
	rspamd_ftok_t tok;
	const char *domain;
	gsize domain_len;

	if (rh->decoded == NULL ||
		!rspamd_dkim_signature_peek_domain(rh->decoded, strlen(rh->decoded),
										   &tok)) {
		return FALSE;
	}

	domain = tok.begin;
	domain_len = tok.len;

	if (rspamd_str_has_8bit((const unsigned char *) domain, domain_len)) {
		/* RFC 8616 allows U-labels in d=, the parser converts them as well */
		unsigned int alabel_len = 0;

		domain = rspamd_dns_resolver_idna_convert_utf8(task->resolver,
													   task->task_pool,
													   domain, domain_len,
													   &alabel_len);
		if (domain == NULL) {
			return FALSE;
		}

		domain_len = alabel_len;
	}

	return dkim_module_domain_alignment(author, domain, domain_len) > 0;
}

/*
 * Deals with the signature headers that max_sigs leaves out, `left` is the
 * first of them. A signature is inserted above the existing ones (RFC 6376
 * section 5.6), so what a positional limit cuts off is the oldest signatures,
 * and the author's one is normally the oldest of all: the only signature that
 * can give DMARC an aligned pass is the first one to be lost. RFC 6376
 * section 6.1 leaves the order of checks to the verifier, so a few of the
 * signatures that claim the author's domain are still checked, from the
 * bottom of the message upwards.
 *
 * The work is bounded: headers are counted by walking the list only, a bounded
 * number of them is scanned for d= with no allocations and no logging, and at
 * most `extra_aligned_sigs` of them reach the parser and a key lookup. A claim
 * of alignment costs a sender nothing, but it buys nothing either: a pass
 * still needs a signature that verifies with a key of the author's domain.
 */
static void
dkim_module_check_beyond_limit(struct rspamd_task *task,
							   struct rspamd_symcache_dynamic_item *item,
							   struct dkim_ctx *dkim_module_ctx,
							   struct rspamd_mime_header *rh,
							   struct rspamd_mime_header *left,
							   unsigned int checked,
							   struct dkim_check_result **pres)
{
	struct rspamd_mime_header *picked[DKIM_ALIGNED_SCAN_LIMIT], *cur;
	struct dkim_author_domain author = {0};
	unsigned int total = checked, scanned = 0, npicked = 0;
	unsigned int max_extra = MIN(dkim_module_ctx->extra_aligned_sigs,
								 G_N_ELEMENTS(picked));
	gboolean has_author = max_extra > 0 &&
						  dkim_module_get_author_domain(task, &author);

	/* The tail of the list is `prev` of its head */
	for (cur = rh->prev;; cur = cur->prev) {
		total++;

		if (has_author && npicked < max_extra &&
			scanned < DKIM_ALIGNED_SCAN_LIMIT) {
			scanned++;

			if (dkim_module_signature_looks_aligned(task, &author, cur)) {
				picked[npicked++] = cur;
			}
		}

		if (cur == left) {
			break;
		}
	}

	/* Results are kept in the order of the message */
	while (npicked > 0) {
		checked++;
		dkim_module_start_signature(task, item, dkim_module_ctx,
									picked[--npicked], pres, &author);
	}

	if (total > checked) {
		struct rspamd_symbol_result *sres;
		char numbuf[64];
		gsize r;

		msg_info_task("message has %ud DKIM signatures, only %ud have been "
					  "checked: max_sigs = %ud, extra_aligned_sigs = %ud",
					  total, checked, dkim_module_ctx->max_sigs,
					  dkim_module_ctx->extra_aligned_sigs);

		sres = rspamd_task_insert_result(task, DKIM_SYMBOL_TRUNCATED, 1.0,
										 NULL);

		if (sres != NULL) {
			r = rspamd_snprintf(numbuf, sizeof(numbuf), "total=%ud", total);
			rspamd_task_add_result_option(task, sres, numbuf, r);
			r = rspamd_snprintf(numbuf, sizeof(numbuf), "checked=%ud", checked);
			rspamd_task_add_result_option(task, sres, numbuf, r);
		}
	}
	else {
		msg_debug_task("message has %ud DKIM signatures, all have been "
					   "checked: max_sigs = %ud",
					   total, dkim_module_ctx->max_sigs);
	}
}

static void
dkim_symbol_callback(struct rspamd_task *task,
					 struct rspamd_symcache_dynamic_item *item,
					 void *unused)
{
	struct rspamd_mime_header *rh, *rh_cur;
	struct dkim_check_result *res = NULL;
	unsigned int checked = 0;
	double *dmarc_checks;
	struct dkim_ctx *dkim_module_ctx = dkim_get_context(task->cfg);

	/* Allow dmarc */
	dmarc_checks = rspamd_mempool_get_variable(task->task_pool,
											   RSPAMD_MEMPOOL_DMARC_CHECKS);

	if (dmarc_checks) {
		(*dmarc_checks)++;
	}
	else {
		dmarc_checks = rspamd_mempool_alloc(task->task_pool,
											sizeof(*dmarc_checks));
		*dmarc_checks = 1;
		rspamd_mempool_set_variable(task->task_pool,
									RSPAMD_MEMPOOL_DMARC_CHECKS,
									dmarc_checks, NULL);
	}

	/* First check if plugin should be enabled */
	if ((!dkim_module_ctx->check_authed && task->auth_user != NULL) || (!dkim_module_ctx->check_local &&
																		rspamd_ip_is_local_cfg(task->cfg, task->from_addr))) {
		msg_info_task("skip DKIM checks for local networks and authorized users");
		rspamd_symcache_finalize_item(task, item);

		return;
	}
	/* Check whitelist */
	if (rspamd_match_radix_map_addr(dkim_module_ctx->whitelist_ip,
									task->from_addr) != NULL) {
		msg_info_task("skip DKIM checks for whitelisted address");
		rspamd_symcache_finalize_item(task, item);

		return;
	}

	rspamd_symcache_item_async_inc(task, item, M);

	/* Now check if a message has its signature */
	rh = rspamd_message_get_header_array(task, RSPAMD_DKIM_SIGNHEADER, FALSE);
	if (rh) {
		msg_debug_task("dkim signature found");

		DL_FOREACH(rh, rh_cur)
		{
			/*
			 * The limit is checked before any work is done for this header and
			 * counts every signature header we look at, not just the ones that
			 * reach a key lookup. Signatures that fail to parse or are skipped
			 * by trusted_only still cost a pool allocation, a parse and a log
			 * line each, and a message may carry up to the global MIME header
			 * limit of them.
			 */
			if (checked >= dkim_module_ctx->max_sigs) {
				break;
			}

			checked++;
			dkim_module_start_signature(task, item, dkim_module_ctx, rh_cur,
										&res, NULL);
		}

		if (rh_cur != NULL) {
			/* The limit has left some signatures out */
			dkim_module_check_beyond_limit(task, item, dkim_module_ctx, rh,
										   rh_cur, checked, &res);
		}
	}
	else {
		rspamd_task_insert_result(task,
								  dkim_module_ctx->symbol_na,
								  1.0,
								  NULL);
	}

	if (res != NULL) {
		dkim_module_check(res);
	}

	rspamd_symcache_item_async_dec_check(task, item, M);
}

struct rspamd_dkim_lua_verify_cbdata {
	rspamd_dkim_context_t *ctx;
	struct rspamd_task *task;
	/*
	 * The state that has called verify(), used only when the config has no
	 * thread pool: it is usually a pooled thread, which is reused, suspended
	 * for somebody else or collected before the key comes
	 */
	lua_State *L;
	rspamd_dkim_key_t *key;
	int cbref;
};

static void
dkim_module_lua_push_verify_result(struct rspamd_dkim_lua_verify_cbdata *cbd,
								   struct rspamd_dkim_check_result *res, GError *err)
{
	struct rspamd_task *task;
	struct lua_callback_state cbs;
	const char *error_str = "unknown error";
	gboolean success = FALSE, pooled = FALSE;
	lua_State *L;

	task = cbd->task;

	switch (res->rcode) {
	case DKIM_CONTINUE:
		error_str = NULL;
		success = TRUE;
		break;
	case DKIM_REJECT:
		if (err) {
			error_str = err->message;
		}
		else {
			error_str = "reject";
		}
		break;
	case DKIM_TRYAGAIN:
		if (err) {
			error_str = err->message;
		}
		else {
			error_str = "tempfail";
		}
		break;
	case DKIM_NOTFOUND:
		if (err) {
			error_str = err->message;
		}
		else {
			error_str = "not found";
		}
		break;
	case DKIM_RECORD_ERROR:
		if (err) {
			error_str = err->message;
		}
		else {
			error_str = "bad record";
		}
		break;
	case DKIM_PERM_ERROR:
		if (err) {
			error_str = err->message;
		}
		else {
			error_str = "permanent error";
		}
		break;
	default:
		break;
	}

	/* A thread of its own: the one that has called verify() can be gone */
	if (task->cfg->lua_thread_pool) {
		lua_thread_pool_prepare_callback(task->cfg->lua_thread_pool, &cbs);
		L = cbs.L;
		pooled = TRUE;
	}
	else {
		L = cbd->L;
	}

	lua_rawgeti(L, LUA_REGISTRYINDEX, cbd->cbref);
	rspamd_lua_task_push(L, task);
	lua_pushboolean(L, success);

	if (error_str) {
		lua_pushstring(L, error_str);
	}
	else {
		lua_pushnil(L);
	}

	if (cbd->ctx) {
		if (res->domain) {
			lua_pushstring(L, res->domain);
		}
		else {
			lua_pushnil(L);
		}

		if (res->selector) {
			lua_pushstring(L, res->selector);
		}
		else {
			lua_pushnil(L);
		}

		if (res->short_b) {
			lua_pushstring(L, res->short_b);
		}
		else {
			lua_pushnil(L);
		}

		if (res->fail_reason) {
			lua_pushstring(L, res->fail_reason);
		}
		else {
			lua_pushnil(L);
		}
	}
	else {
		lua_pushnil(L);
		lua_pushnil(L);
		lua_pushnil(L);
		lua_pushnil(L);
	}

	if (lua_pcall(L, 7, 0, 0) != 0) {
		msg_err_task("call to verify callback failed: %s",
					 lua_tostring(L, -1));
		lua_pop(L, 1);
	}

	if (pooled) {
		lua_thread_pool_restore_callback(&cbs);
		/* The registry is shared by all threads: the main state is alive */
		L = RSPAMD_LUA_CFG_STATE(task->cfg);
	}

	luaL_unref(L, LUA_REGISTRYINDEX, cbd->cbref);
}

static void
dkim_module_lua_on_key(rspamd_dkim_key_t *key,
					   gsize keylen,
					   rspamd_dkim_context_t *ctx,
					   gpointer ud,
					   GError *err)
{
	struct rspamd_dkim_lua_verify_cbdata *cbd = ud;
	struct rspamd_task *task;
	struct rspamd_dkim_check_result *res;
	struct dkim_ctx *dkim_module_ctx;

	task = cbd->task;
	dkim_module_ctx = dkim_get_context(task->cfg);

	if (key != NULL) {
		/* Another ref belongs to the check context */
		cbd->key = rspamd_dkim_key_ref(key);
		/*
		 * We receive the key with refcount = 1: that reference goes to
		 * the lru hash, or is dropped when there is no cache
		 */

		if (dkim_module_ctx->dkim_hash) {
			rspamd_lru_hash_insert(dkim_module_ctx->dkim_hash,
								   g_strdup(rspamd_dkim_get_dns_key(ctx)),
								   key, cbd->task->task_timestamp, rspamd_dkim_key_get_ttl(key));
		}
		else {
			rspamd_dkim_key_unref(key);
		}
		/* Release key when task is processed */
		rspamd_mempool_add_destructor(cbd->task->task_pool,
									  dkim_module_key_dtor, cbd->key);
	}
	else {
		/* Insert tempfail symbol */
		msg_info_task("cannot get key for domain %s: %e",
					  rspamd_dkim_get_dns_key(ctx), err);

		if (err != NULL) {
			if (err->code == DKIM_SIGERROR_NOKEY) {
				res = rspamd_dkim_create_result(ctx, DKIM_TRYAGAIN, task);
				res->fail_reason = "DNS error when getting key";
			}
			else {
				res = rspamd_dkim_create_result(ctx, DKIM_PERM_ERROR, task);
				res->fail_reason = "invalid DKIM record";
			}
		}
		else {
			res = rspamd_dkim_create_result(ctx, DKIM_TRYAGAIN, task);
			res->fail_reason = "DNS error when getting key";
		}

		dkim_module_lua_push_verify_result(cbd, res, err);

		if (err) {
			g_error_free(err);
		}

		return;
	}

	res = rspamd_dkim_check(cbd->ctx, cbd->key, cbd->task);
	dkim_module_lua_push_verify_result(cbd, res, NULL);
}

static int
lua_dkim_verify_handler(lua_State *L)
{
	struct rspamd_task *task = lua_check_task(L, 1);
	const char *sig = luaL_checkstring(L, 2);
	rspamd_dkim_context_t *ctx;
	struct rspamd_dkim_lua_verify_cbdata *cbd;
	rspamd_dkim_key_t *key;
	struct rspamd_dkim_check_result *ret;
	GError *err = NULL;
	const char *type_str = NULL;
	enum rspamd_dkim_type type = RSPAMD_DKIM_NORMAL;
	struct dkim_ctx *dkim_module_ctx;

	if (task && sig && lua_isfunction(L, 3)) {
		if (lua_isstring(L, 4)) {
			type_str = lua_tostring(L, 4);

			if (type_str) {
				if (strcmp(type_str, "dkim") == 0) {
					type = RSPAMD_DKIM_NORMAL;
				}
				else if (strcmp(type_str, "arc-sign") == 0) {
					type = RSPAMD_DKIM_ARC_SIG;
				}
				else if (strcmp(type_str, "arc-seal") == 0) {
					type = RSPAMD_DKIM_ARC_SEAL;
				}
				else {
					lua_settop(L, 0);
					return luaL_error(L, "unknown sign type: %s",
									  type_str);
				}
			}
		}

		dkim_module_ctx = dkim_get_context(task->cfg);

		ctx = rspamd_create_dkim_context(sig,
										 task->task_pool,
										 task->resolver,
										 dkim_module_ctx->time_jitter,
										 type,
										 &err);

		if (ctx == NULL) {
			lua_pushboolean(L, false);

			if (err) {
				lua_pushstring(L, err->message);
				g_error_free(err);
			}
			else {
				lua_pushstring(L, "unknown error");
			}

			return 2;
		}

		cbd = rspamd_mempool_alloc(task->task_pool, sizeof(*cbd));
		cbd->L = L;
		cbd->task = task;
		lua_pushvalue(L, 3);
		cbd->cbref = luaL_ref(L, LUA_REGISTRYINDEX);
		cbd->ctx = ctx;
		cbd->key = NULL;

		if (dkim_module_ctx->dkim_hash) {
			key = rspamd_lru_hash_lookup(dkim_module_ctx->dkim_hash,
										 rspamd_dkim_get_dns_key(ctx),
										 task->task_timestamp);
		}
		else {
			key = NULL;
		}

		if (key != NULL) {
			cbd->key = rspamd_dkim_key_ref(key);
			/* Release key when task is processed */
			rspamd_mempool_add_destructor(task->task_pool,
										  dkim_module_key_dtor, cbd->key);
			ret = rspamd_dkim_check(cbd->ctx, cbd->key, cbd->task);
			dkim_module_lua_push_verify_result(cbd, ret, NULL);
		}
		else if (!rspamd_get_dkim_key(ctx,
									  task,
									  dkim_module_lua_on_key,
									  cbd)) {
			/* No DNS request means no callback, so report an immediate failure */
			luaL_unref(L, LUA_REGISTRYINDEX, cbd->cbref);
			lua_pushboolean(L, false);
			lua_pushfstring(L, "cannot request DKIM key %s",
							rspamd_dkim_get_dns_key(ctx));

			return 2;
		}
	}
	else {
		return luaL_error(L, "invalid arguments");
	}

	lua_pushboolean(L, TRUE);
	lua_pushnil(L);

	return 2;
}

static int
lua_dkim_canonicalize_handler(lua_State *L)
{
	gsize nlen, vlen;
	const char *hname = luaL_checklstring(L, 1, &nlen),
			   *hvalue = luaL_checklstring(L, 2, &vlen);
	static char st_buf[8192];
	char *buf;
	unsigned int inlen;
	gboolean allocated = FALSE;
	goffset r;

	if (hname && hvalue && nlen > 0) {
		inlen = nlen + vlen + sizeof(":" CRLF);

		if (inlen > sizeof(st_buf)) {
			buf = g_malloc(inlen);
			allocated = TRUE;
		}
		else {
			/* Faster */
			buf = st_buf;
		}

		r = rspamd_dkim_canonize_header_relaxed_str(hname, hvalue, buf, inlen);

		if (r == -1) {
			lua_pushnil(L);
		}
		else {
			lua_pushlstring(L, buf, r);
		}

		if (allocated) {
			g_free(buf);
		}
	}
	else {
		return luaL_error(L, "invalid arguments");
	}

	return 1;
}
