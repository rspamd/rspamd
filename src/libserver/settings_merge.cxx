/*
 * Copyright 2026 Vsevolod Stakhov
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

#include "lua/lua_common.h"
#include "settings_merge.h"
#include "cfg_file.h"
#include "task.h"
#include "contrib/ankerl/unordered_dense.h"

#include <algorithm>
#include <array>
#include <string>
#include <string_view>
#include <vector>

#define msg_debug_settings(...) rspamd_conditional_debug_fast(NULL, NULL,                                           \
															  rspamd_settings_merge_log_id, "settings_merge", NULL, \
															  G_STRFUNC,                                            \
															  __VA_ARGS__)

INIT_LOG_MODULE(settings_merge)

/**
 * What a layer is compared by: the level, then the rank inside the level.
 * Every "higher layer" and "same layer" decision in this file is made on this
 * pair, never on the level alone.
 */
struct layer_order {
	enum rspamd_settings_layer level;
	int rank;

	constexpr bool operator==(const layer_order &other) const
	{
		return level == other.level && rank == other.rank;
	}
	constexpr bool operator<(const layer_order &other) const
	{
		return level != other.level ? level < other.level : rank < other.rank;
	}
	constexpr bool operator>(const layer_order &other) const
	{
		return other < *this;
	}
};

/**
 * Tracks per-symbol enable/disable provenance for conflict resolution
 */
struct symbol_resolution {
	enum source_type {
		SOURCE_SYMBOL, /* Explicit per-symbol entry */
		SOURCE_GROUP,  /* Expanded from a group */
	};

	source_type source;
	layer_order layer;
	bool is_enabled;
};

struct layer_entry {
	enum rspamd_settings_layer level;
	/* Order inside the level */
	int rank;
	/* Collection order: breaks ties between layers of the same level and rank */
	std::size_t sequence;
	std::string name;
	uint32_t settings_id;
	const ucl_object_t *settings;

	layer_entry(enum rspamd_settings_layer _level, int _rank, std::size_t _sequence,
				std::string _name, uint32_t _id, const ucl_object_t *_settings)
		: level(_level), rank(_rank), sequence(_sequence), name(std::move(_name)),
		  settings_id(_id), settings(ucl_object_ref(_settings))
	{
	}

	layer_order order() const
	{
		return layer_order{level, rank};
	}
	~layer_entry()
	{
		if (settings) {
			ucl_object_unref(const_cast<ucl_object_t *>(settings));
		}
	}
	layer_entry(const layer_entry &) = delete;
	layer_entry &operator=(const layer_entry &) = delete;
	layer_entry(layer_entry &&other) noexcept
		: level(other.level), rank(other.rank), sequence(other.sequence),
		  name(std::move(other.name)),
		  settings_id(other.settings_id), settings(other.settings)
	{
		other.settings = nullptr;
	}
	layer_entry &operator=(layer_entry &&other) noexcept
	{
		if (this != &other) {
			if (settings) {
				ucl_object_unref(const_cast<ucl_object_t *>(settings));
			}
			level = other.level;
			rank = other.rank;
			sequence = other.sequence;
			name = std::move(other.name);
			settings_id = other.settings_id;
			settings = other.settings;
			other.settings = nullptr;
		}
		return *this;
	}
};

struct rspamd_settings_merge_ctx {
	rspamd_mempool_t *pool;
	struct rspamd_config *cfg;
	std::vector<layer_entry> layers;
	/* Collection counter: independent of what a merge does to the vector */
	std::size_t next_sequence = 0;
};

/* Indexed by enum rspamd_settings_layer */
static constexpr std::array<std::string_view, 5> settings_layer_names = {
	std::string_view{"config"},
	std::string_view{"profile"},
	std::string_view{"rule"},
	std::string_view{"per_user"},
	std::string_view{"http"},
};

extern "C" gboolean
rspamd_settings_layer_from_string(const char *str, enum rspamd_settings_layer *level)
{
	if (str == nullptr || level == nullptr) {
		return FALSE;
	}

	const std::string_view sv{str};

	for (std::size_t i = 0; i < settings_layer_names.size(); i++) {
		const auto &name = settings_layer_names[i];

		if (sv.size() == name.size() &&
			g_ascii_strncasecmp(sv.data(), name.data(), name.size()) == 0) {
			*level = static_cast<enum rspamd_settings_layer>(i);

			return TRUE;
		}
	}

	return FALSE;
}

extern "C" const char *
rspamd_settings_layer_to_string(enum rspamd_settings_layer level)
{
	const auto idx = static_cast<int>(level);

	if (idx < 0 || idx >= static_cast<int>(settings_layer_names.size())) {
		return nullptr;
	}

	/* The names are string literals, so they are NUL terminated */
	return settings_layer_names[idx].data();
}

extern "C" struct rspamd_settings_merge_ctx *
rspamd_settings_merge_ctx_create(rspamd_mempool_t *pool, struct rspamd_config *cfg)
{
	auto *ctx = new rspamd_settings_merge_ctx();
	ctx->pool = pool;
	ctx->cfg = cfg;

	/* Register destructor in the pool */
	rspamd_mempool_add_destructor(pool, [](void *p) {
									  auto *c = static_cast<rspamd_settings_merge_ctx *>(p);
									  delete c; }, ctx);

	return ctx;
}

extern "C" void
rspamd_settings_merge_add_layer_ranked(struct rspamd_settings_merge_ctx *ctx,
									   enum rspamd_settings_layer level,
									   int rank,
									   const char *name,
									   uint32_t settings_id,
									   const ucl_object_t *settings)
{
	if (!ctx || !settings) {
		return;
	}

	const auto &added = ctx->layers.emplace_back(level,
												 rank,
												 ctx->next_sequence++,
												 name ? std::string(name) : std::string("unknown"),
												 settings_id,
												 settings);

	msg_debug_settings("added layer %s: level=%d, rank=%d, id=%ud",
					   added.name.c_str(), (int) level, rank, settings_id);
}

extern "C" void
rspamd_settings_merge_add_layer(struct rspamd_settings_merge_ctx *ctx,
								enum rspamd_settings_layer level,
								const char *name,
								uint32_t settings_id,
								const ucl_object_t *settings)
{
	rspamd_settings_merge_add_layer_ranked(ctx, level, 0, name, settings_id, settings);
}


/**
 * Merge "override" fields: per-key, higher layer wins
 * Used for: actions, scores, variables
 *
 * No layer is compared here: the layers come sorted by (level, rank, sequence),
 * lowest first, and each one overrides what the earlier ones have set. The
 * same holds for merge_scalar_field and merge_unknown_keys.
 */
static void
merge_override_object(ucl_object_t *result, const char *key,
					  const std::vector<layer_entry> &layers)
{
	ucl_object_t *merged = nullptr;

	for (const auto &layer: layers) {
		const auto *obj = ucl_object_lookup(layer.settings, key);
		if (obj && ucl_object_type(obj) == UCL_OBJECT) {
			if (!merged) {
				merged = ucl_object_copy(obj);
			}
			else {
				/* Higher layer overrides per-key */
				ucl_object_iter_t it = nullptr;
				const ucl_object_t *cur;
				while ((cur = ucl_object_iterate(obj, &it, true)) != nullptr) {
					/* Replace existing key or insert new */
					ucl_object_replace_key(merged,
										   ucl_object_ref(cur),
										   ucl_object_key(cur),
										   strlen(ucl_object_key(cur)),
										   true);
				}
			}
		}
	}

	if (merged) {
		ucl_object_insert_key(result, merged, key, strlen(key), false);
	}
}

/**
 * The name that an entry of a list of names holds: nullptr for an entry that
 * is not a string, which is not a name and takes no part in a merge
 */
static const char *
list_entry_name(const ucl_object_t *entry)
{
	return ucl_object_type(entry) == UCL_STRING ? ucl_object_tostring(entry) : nullptr;
}

/**
 * Expand a group name to its symbol names using the config
 */
static void
expand_group_symbols(struct rspamd_config *cfg, const char *group_name,
					 ankerl::unordered_dense::map<std::string, symbol_resolution> &map,
					 layer_order layer, bool is_enabled)
{
	if (!cfg || !cfg->groups) {
		return;
	}

	auto *gr = static_cast<struct rspamd_symbols_group *>(
		g_hash_table_lookup(cfg->groups, group_name));

	if (gr && gr->symbols) {
		GHashTableIter it;
		gpointer k, v;
		g_hash_table_iter_init(&it, gr->symbols);

		while (g_hash_table_iter_next(&it, &k, &v)) {
			auto sym_name = std::string(static_cast<const char *>(k));

			auto existing = map.find(sym_name);
			if (existing == map.end()) {
				map[sym_name] = symbol_resolution{
					symbol_resolution::SOURCE_GROUP,
					layer,
					is_enabled};
			}
			else {
				/*
				 * Conflict resolution: symbol > group, then higher (level, rank),
				 * then disable wins
				 */
				auto &cur = existing->second;
				if (cur.source == symbol_resolution::SOURCE_SYMBOL) {
					/* Existing is per-symbol, keep it */
					continue;
				}
				if (layer > cur.layer) {
					cur.layer = layer;
					cur.is_enabled = is_enabled;
				}
				else if (layer == cur.layer && !is_enabled) {
					/* Same level and rank, disable wins */
					cur.is_enabled = false;
				}
			}
		}
	}
}

/**
 * Process symbols_enabled/symbols_disabled/groups_enabled/groups_disabled
 * from all layers, resolving conflicts
 */
static void
merge_symbol_controls(ucl_object_t *result, struct rspamd_config *cfg,
					  const std::vector<layer_entry> &layers)
{
	ankerl::unordered_dense::map<std::string, symbol_resolution> resolutions;

	for (const auto &layer: layers) {
		const auto order = layer.order();

		/* symbols_enabled: explicit per-symbol enable */
		const auto *se = ucl_object_lookup(layer.settings, "symbols_enabled");
		if (se) {
			ucl_object_iter_t it = nullptr;
			const ucl_object_t *cur;
			while ((cur = ucl_object_iterate(se, &it, true)) != nullptr) {
				const char *entry = list_entry_name(cur);
				if (entry == nullptr) {
					continue;
				}
				auto name = std::string(entry);
				auto existing = resolutions.find(name);
				if (existing == resolutions.end()) {
					resolutions[name] = symbol_resolution{
						symbol_resolution::SOURCE_SYMBOL,
						order,
						true};
				}
				else {
					auto &r = existing->second;
					/*
					 * Per-symbol source always wins over group source; over a
					 * per-symbol one an enable needs a strictly higher
					 * (level, rank)
					 */
					if (r.source == symbol_resolution::SOURCE_GROUP ||
						order > r.layer) {
						r.source = symbol_resolution::SOURCE_SYMBOL;
						r.layer = order;
						r.is_enabled = true;
					}
				}
			}
		}

		/* symbols_disabled: explicit per-symbol disable */
		const auto *sd = ucl_object_lookup(layer.settings, "symbols_disabled");
		if (sd) {
			ucl_object_iter_t it = nullptr;
			const ucl_object_t *cur;
			while ((cur = ucl_object_iterate(sd, &it, true)) != nullptr) {
				const char *entry = list_entry_name(cur);
				if (entry == nullptr) {
					continue;
				}
				auto name = std::string(entry);
				auto existing = resolutions.find(name);
				if (existing == resolutions.end()) {
					resolutions[name] = symbol_resolution{
						symbol_resolution::SOURCE_SYMBOL,
						order,
						false};
				}
				else {
					auto &r = existing->second;
					if (r.source == symbol_resolution::SOURCE_GROUP) {
						/* Per-symbol wins over group */
						r.source = symbol_resolution::SOURCE_SYMBOL;
						r.layer = order;
						r.is_enabled = false;
					}
					else if (order > r.layer) {
						r.layer = order;
						r.is_enabled = false;
					}
					else if (order == r.layer &&
							 r.source == symbol_resolution::SOURCE_SYMBOL) {
						/* Same level and rank, same specificity: disable wins */
						r.is_enabled = false;
					}
				}
			}
		}

		/* groups_enabled: expand to per-symbol with group source */
		const auto *ge = ucl_object_lookup(layer.settings, "groups_enabled");
		if (ge) {
			ucl_object_iter_t it = nullptr;
			const ucl_object_t *cur;
			while ((cur = ucl_object_iterate(ge, &it, true)) != nullptr) {
				const char *group = list_entry_name(cur);
				if (group != nullptr) {
					expand_group_symbols(cfg, group, resolutions, order, true);
				}
			}
		}

		/* groups_disabled: expand to per-symbol with group source */
		const auto *gd = ucl_object_lookup(layer.settings, "groups_disabled");
		if (gd) {
			ucl_object_iter_t it = nullptr;
			const ucl_object_t *cur;
			while ((cur = ucl_object_iterate(gd, &it, true)) != nullptr) {
				const char *group = list_entry_name(cur);
				if (group != nullptr) {
					expand_group_symbols(cfg, group, resolutions, order, false);
				}
			}
		}
	}

	/* Build final symbols_enabled and symbols_disabled arrays */
	ucl_object_t *enabled_arr = nullptr;
	ucl_object_t *disabled_arr = nullptr;

	for (const auto &[name, res]: resolutions) {
		if (res.is_enabled) {
			if (!enabled_arr) {
				enabled_arr = ucl_object_typed_new(UCL_ARRAY);
			}
			ucl_array_append(enabled_arr,
							 ucl_object_fromstring(name.c_str()));
		}
		else {
			if (!disabled_arr) {
				disabled_arr = ucl_object_typed_new(UCL_ARRAY);
			}
			ucl_array_append(disabled_arr,
							 ucl_object_fromstring(name.c_str()));
		}
	}

	if (enabled_arr) {
		ucl_object_insert_key(result, enabled_arr, "symbols_enabled", 0, false);
	}
	if (disabled_arr) {
		ucl_object_insert_key(result, disabled_arr, "symbols_disabled", 0, false);
	}
}

/**
 * Merge scalar fields where highest layer wins
 */
static void
merge_scalar_field(ucl_object_t *result, const char *key,
				   const std::vector<layer_entry> &layers)
{
	const ucl_object_t *winner = nullptr;

	for (const auto &layer: layers) {
		const auto *obj = ucl_object_lookup(layer.settings, key);
		if (obj) {
			winner = obj;
		}
	}

	if (winner) {
		ucl_object_insert_key(result, ucl_object_ref(winner),
							  key, strlen(key), false);
	}
}

/**
 * Merge boolean fields where any layer setting it to true wins
 */
static void
merge_boolean_any(ucl_object_t *result, const char *key,
				  const std::vector<layer_entry> &layers)
{
	for (const auto &layer: layers) {
		const auto *obj = ucl_object_lookup(layer.settings, key);
		if (obj && ucl_object_toboolean(obj)) {
			ucl_object_insert_key(result, ucl_object_frombool(true),
								  key, strlen(key), false);
			return;
		}
	}
}

/**
 * Merge array fields with union semantics: a list of strings
 */
static void
merge_array_union(ucl_object_t *result, const char *key,
				  const std::vector<layer_entry> &layers)
{
	ankerl::unordered_dense::set<std::string> seen;
	ucl_object_t *merged = nullptr;

	for (const auto &layer: layers) {
		const auto *arr = ucl_object_lookup(layer.settings, key);
		if (arr) {
			ucl_object_iter_t it = nullptr;
			const ucl_object_t *cur;
			while ((cur = ucl_object_iterate(arr, &it, true)) != nullptr) {
				const char *entry = list_entry_name(cur);
				if (entry == nullptr) {
					continue;
				}
				auto val = std::string(entry);
				if (seen.insert(val).second) {
					if (!merged) {
						merged = ucl_object_typed_new(UCL_ARRAY);
					}
					ucl_array_append(merged, ucl_object_ref(cur));
				}
			}
		}
	}

	if (merged) {
		ucl_object_insert_key(result, merged, key, strlen(key), false);
	}
}

/**
 * Merge `remove_headers`: an object of `name -> position` or
 * `name -> [positions]`, where the position 0 stands for every header of that
 * name. This is the form that the milter and the protocol output read, so the
 * result keeps it: the header names of all layers are united, and so are the
 * positions that the layers give for one name.
 */
static void
merge_remove_headers(ucl_object_t *result, const std::vector<layer_entry> &layers)
{
	static constexpr const char *key = "remove_headers";
	/* Iterated in the order of insertion: the result does not depend on hashing */
	ankerl::unordered_dense::map<std::string, std::vector<int64_t>> headers;

	for (const auto &layer: layers) {
		const auto *obj = ucl_object_lookup(layer.settings, key);

		if (obj == nullptr || ucl_object_type(obj) != UCL_OBJECT) {
			if (obj != nullptr) {
				msg_debug_settings("layer %s: %s is not an object of header names, ignored",
								   layer.name.c_str(), key);
			}

			continue;
		}

		ucl_object_iter_t it = nullptr;
		const ucl_object_t *cur;

		while ((cur = ucl_object_iterate(obj, &it, true)) != nullptr) {
			const char *hname = ucl_object_key(cur);

			if (hname == nullptr) {
				continue;
			}

			auto add_position = [&](const ucl_object_t *pos) {
				/* Anything else is ignored by the readers as well */
				if (ucl_object_type(pos) != UCL_INT) {
					return;
				}

				auto &positions = headers[hname];
				const auto val = ucl_object_toint(pos);

				if (std::find(positions.begin(), positions.end(), val) == positions.end()) {
					positions.push_back(val);
				}
			};

			if (ucl_object_type(cur) == UCL_ARRAY) {
				ucl_object_iter_t pit = nullptr;
				const ucl_object_t *pos;

				while ((pos = ucl_object_iterate(cur, &pit, true)) != nullptr) {
					add_position(pos);
				}
			}
			else {
				add_position(cur);
			}
		}
	}

	if (headers.empty()) {
		return;
	}

	auto *merged = ucl_object_typed_new(UCL_OBJECT);

	for (const auto &[hname, positions]: headers) {
		ucl_object_t *val;

		if (std::find(positions.begin(), positions.end(), 0) != positions.end()) {
			/* Every header of that name: the other positions add nothing */
			val = ucl_object_fromint(0);
		}
		else if (positions.size() == 1) {
			val = ucl_object_fromint(positions.front());
		}
		else {
			val = ucl_object_typed_new(UCL_ARRAY);

			for (const auto pos: positions) {
				ucl_array_append(val, ucl_object_fromint(pos));
			}
		}

		ucl_object_insert_key(merged, val, hname.c_str(), hname.size(), true);
	}

	ucl_object_insert_key(result, merged, key, strlen(key), false);
}

/**
 * Merge `symbols`, the symbols that the settings insert. A layer gives them
 * as an object (`name -> score` or `name -> {score, options}`) or as a list
 * of names, each of which is inserted with the score 1.0. The result is
 * always an object: per symbol the higher layer wins, as it does for the
 * other override fields, and a name from a list becomes `name -> 1.0`.
 */
static void
merge_inserted_symbols(ucl_object_t *result, const std::vector<layer_entry> &layers)
{
	static constexpr const char *key = "symbols";
	ucl_object_t *merged = nullptr;

	auto set_symbol = [&](ucl_object_t *val, const char *name, std::size_t namelen) {
		if (!merged) {
			merged = ucl_object_typed_new(UCL_OBJECT);
		}

		/* Replace existing key or insert new */
		ucl_object_replace_key(merged, val, name, namelen, true);
	};

	for (const auto &layer: layers) {
		const auto *obj = ucl_object_lookup(layer.settings, key);

		if (obj == nullptr) {
			continue;
		}

		ucl_object_iter_t it = nullptr;
		const ucl_object_t *cur;

		if (ucl_object_type(obj) == UCL_OBJECT) {
			while ((cur = ucl_object_iterate(obj, &it, true)) != nullptr) {
				const char *name = ucl_object_key(cur);

				if (name != nullptr) {
					set_symbol(ucl_object_ref(cur), name, strlen(name));
				}
			}
		}
		else if (ucl_object_type(obj) == UCL_ARRAY) {
			while ((cur = ucl_object_iterate(obj, &it, true)) != nullptr) {
				if (ucl_object_type(cur) == UCL_STRING) {
					std::size_t namelen;
					const char *name = ucl_object_tolstring(cur, &namelen);

					set_symbol(ucl_object_fromdouble(1.0), name, namelen);
				}
			}
		}
		else {
			msg_debug_settings("layer %s: %s is neither an object nor a list of names, ignored",
							   layer.name.c_str(), key);
		}
	}

	if (merged) {
		ucl_object_insert_key(result, merged, key, strlen(key), false);
	}
}

/**
 * Top level keys that this file merges explicitly. Everything else in a layer
 * is an opaque operator defined extension (settings `apply` blocks are a
 * documented extension point: consumers read them back via task:get_settings()),
 * so it must be passed through instead of being dropped.
 */
static constexpr std::array<std::string_view, 15> settings_known_keys = {
	std::string_view{"actions"},
	std::string_view{"add_headers"},
	std::string_view{"flags"},
	std::string_view{"groups_disabled"},
	std::string_view{"groups_enabled"},
	std::string_view{"messages"},
	std::string_view{"remove_headers"},
	std::string_view{"scores"},
	std::string_view{"subject"},
	std::string_view{"symbols"},
	std::string_view{"symbols_disabled"},
	std::string_view{"symbols_enabled"},
	std::string_view{"variables"},
	std::string_view{"whitelist"},
	/* Produced by this function, never taken from a layer */
	std::string_view{"_merge_info"},
};

static bool
settings_is_known_key(std::string_view key)
{
	return std::find(settings_known_keys.begin(), settings_known_keys.end(), key) !=
		   settings_known_keys.end();
}

/**
 * Copy over every top-level key that is not handled by the explicit mergers.
 * Semantics match merge_override_object: per-key, the higher layer wins; the
 * value itself is taken as a whole (an unknown key is opaque to us, so we
 * cannot meaningfully merge its insides).
 */
static void
merge_unknown_keys(ucl_object_t *result, const std::vector<layer_entry> &layers)
{
	for (const auto &layer: layers) {
		if (ucl_object_type(layer.settings) != UCL_OBJECT) {
			continue;
		}

		ucl_object_iter_t it = nullptr;
		const ucl_object_t *cur;

		while ((cur = ucl_object_iterate(layer.settings, &it, true)) != nullptr) {
			const char *key = ucl_object_key(cur);

			if (key == nullptr) {
				continue;
			}

			const auto klen = strlen(key);

			if (settings_is_known_key(std::string_view{key, klen})) {
				continue;
			}

			/* Replace existing key or insert a new one */
			ucl_object_replace_key(result, ucl_object_ref(cur), key, klen, true);

			msg_debug_settings("passed through custom settings key %s from layer %s",
							   key, layer.name.c_str());
		}
	}
}

/**
 * Merge order of two layers: (level, rank), then the collection sequence
 */
static bool
layer_merges_before(const layer_entry &a, const layer_entry &b)
{
	const auto ao = a.order(), bo = b.order();

	if (!(ao == bo)) {
		return ao < bo;
	}

	return a.sequence < b.sequence;
}

extern "C" uint32_t
rspamd_settings_merge_get_settings_id(const struct rspamd_settings_merge_ctx *ctx)
{
	if (!ctx) {
		return 0;
	}

	/* The layer that merges last among those that have an id */
	const layer_entry *best = nullptr;

	for (const auto &layer: ctx->layers) {
		if (layer.settings_id != 0 &&
			(best == nullptr || layer_merges_before(*best, layer))) {
			best = &layer;
		}
	}

	return best ? best->settings_id : 0;
}

extern "C" gsize
rspamd_settings_merge_layers_count(const struct rspamd_settings_merge_ctx *ctx)
{
	return ctx ? ctx->layers.size() : 0;
}

extern "C" struct rspamd_settings_merge_ctx *
rspamd_task_get_settings_layers(struct rspamd_task *task, gboolean create)
{
	if (task->settings_layers == nullptr && create) {
		/* Freed by the destructor that the context registers in the task pool */
		task->settings_layers = rspamd_settings_merge_ctx_create(task->task_pool,
																 task->cfg);
	}

	return task->settings_layers;
}

extern "C" ucl_object_t *
rspamd_settings_merge_finalize(struct rspamd_settings_merge_ctx *ctx)
{
	if (!ctx || ctx->layers.empty()) {
		return nullptr;
	}

	/*
	 * Sort layers by (level, rank), lowest first, so higher layers override;
	 * among layers of the same level and rank the one collected later overrides
	 */
	std::stable_sort(ctx->layers.begin(), ctx->layers.end(), layer_merges_before);

	/* Single layer: just ref and return */
	if (ctx->layers.size() == 1) {
		auto *result = ucl_object_ref(ctx->layers[0].settings);
		msg_debug_settings("single layer %s, no merge needed", ctx->layers[0].name.c_str());
		return const_cast<ucl_object_t *>(result);
	}

	auto *result = ucl_object_typed_new(UCL_OBJECT);

	/* Override fields: per-key, higher layer wins */
	merge_override_object(result, "actions", ctx->layers);
	merge_override_object(result, "scores", ctx->layers);
	merge_override_object(result, "variables", ctx->layers);
	merge_override_object(result, "add_headers", ctx->layers);

	/* Symbol enable/disable with conflict resolution */
	merge_symbol_controls(result, ctx->cfg, ctx->layers);

	/* Scalar fields: highest layer wins */
	merge_scalar_field(result, "subject", ctx->layers);

	/* Boolean any: whitelist */
	merge_boolean_any(result, "whitelist", ctx->layers);

	/* Array union: flags */
	merge_array_union(result, "flags", ctx->layers);

	/* Headers to remove: union of the names and of the positions per name */
	merge_remove_headers(result, ctx->layers);

	/* Messages: per-category override (treat as override object) */
	merge_override_object(result, "messages", ctx->layers);

	/* Symbols to insert: per symbol, higher layer wins; a list or an object */
	merge_inserted_symbols(result, ctx->layers);

	/* Anything else the operator put in the apply block: per-key, higher layer wins */
	merge_unknown_keys(result, ctx->layers);

	/* Build merge metadata */
	auto *meta = ucl_object_typed_new(UCL_ARRAY);
	for (const auto &layer: ctx->layers) {
		auto *entry = ucl_object_typed_new(UCL_OBJECT);
		ucl_object_insert_key(entry,
							  ucl_object_fromint(layer.level),
							  "layer", 0, false);
		ucl_object_insert_key(entry,
							  ucl_object_fromint(layer.rank),
							  "rank", 0, false);
		ucl_object_insert_key(entry,
							  ucl_object_fromstring(layer.name.c_str()),
							  "name", 0, false);
		if (layer.settings_id) {
			ucl_object_insert_key(entry,
								  ucl_object_fromint(layer.settings_id),
								  "settings_id", 0, false);
		}
		ucl_array_append(meta, entry);
	}
	ucl_object_insert_key(result, meta, "_merge_info", 0, false);

	msg_debug_settings("merged %d layers", (int) ctx->layers.size());

	return result;
}
