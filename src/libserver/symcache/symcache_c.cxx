/*
 * Copyright 2025 Vsevolod Stakhov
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

#include "symcache_internal.hxx"
#include "symcache_periodic.hxx"
#include "symcache_item.hxx"
#include "symcache_runtime.hxx"

/**
 * C API for symcache
 */

#define C_API_SYMCACHE(ptr) (reinterpret_cast<rspamd::symcache::symcache *>(ptr))
#define C_API_SYMCACHE_RUNTIME(ptr) (reinterpret_cast<rspamd::symcache::symcache_runtime *>(ptr))
#define C_API_SYMCACHE_ITEM(ptr) (reinterpret_cast<rspamd::symcache::cache_item *>(ptr))
#define C_API_SYMCACHE_DYN_ITEM(ptr) (reinterpret_cast<rspamd::symcache::cache_dynamic_item *>(ptr))

static constexpr std::pair<const char *, unsigned int> input_names[] = {
	{"connection", RSPAMD_SYMCACHE_INPUT_CONNECTION},
	{"helo", RSPAMD_SYMCACHE_INPUT_HELO},
	{"sender", RSPAMD_SYMCACHE_INPUT_SENDER},
	{"recipients", RSPAMD_SYMCACHE_INPUT_RECIPIENTS},
	{"headers", RSPAMD_SYMCACHE_INPUT_HEADERS},
	{"body", RSPAMD_SYMCACHE_INPUT_BODY},
	{"mime", RSPAMD_SYMCACHE_INPUT_MIME},
	{"content", RSPAMD_SYMCACHE_INPUT_CONTENT},
	{"eom", RSPAMD_SYMCACHE_INPUT_EOM},
};

unsigned int rspamd_symcache_input_from_string(const char *name)
{
	for (const auto &[input_name, mask]: input_names) {
		if (name != nullptr && strcmp(name, input_name) == 0) {
			return mask;
		}
	}

	return 0;
}

ucl_object_t *rspamd_symcache_inputs_to_ucl(unsigned int inputs)
{
	auto *out = ucl_object_typed_new(UCL_ARRAY);

	for (const auto &[name, mask]: input_names) {
		if (inputs & mask) {
			ucl_array_append(out, ucl_object_fromstring(name));
		}
	}

	return out;
}

void rspamd_symcache_destroy(struct rspamd_symcache *cache)
{
	auto *real_cache = C_API_SYMCACHE(cache);

	delete real_cache;
}

struct rspamd_symcache *
rspamd_symcache_new(struct rspamd_config *cfg)
{
	auto *ncache = new rspamd::symcache::symcache(cfg);

	return (struct rspamd_symcache *) ncache;
}

gboolean
rspamd_symcache_init(struct rspamd_symcache *cache)
{
	auto *real_cache = C_API_SYMCACHE(cache);

	return real_cache->init();
}

void rspamd_symcache_save(struct rspamd_symcache *cache)
{
	auto *real_cache = C_API_SYMCACHE(cache);

	real_cache->save_items();
}

int rspamd_symcache_add_symbol(struct rspamd_symcache *cache,
							   const char *name,
							   int priority,
							   symbol_func_t func,
							   gpointer user_data,
							   int type,
							   int parent)
{
	auto *real_cache = C_API_SYMCACHE(cache);

	/* Legacy stuff */
	if (name == nullptr) {
		name = "";
	}

	if (parent == -1) {
		return real_cache->add_symbol_with_callback(name, priority, func, user_data, type);
	}
	else {
		return real_cache->add_virtual_symbol(name, parent, type);
	}
}

bool rspamd_symcache_add_symbol_augmentation(struct rspamd_symcache *cache,
											 int sym_id,
											 const char *augmentation,
											 const char *value)
{
	auto *real_cache = C_API_SYMCACHE(cache);
	auto log_tag = [&]() { return real_cache->log_tag(); };

	if (augmentation == nullptr) {
		msg_err_cache("null augmentation is not allowed for item %d", sym_id);
		return false;
	}


	auto *item = real_cache->get_item_by_id_mut(sym_id, false);

	if (item == nullptr) {
		msg_err_cache("item %d is not found", sym_id);
		return false;
	}

	/* Handle empty or absent strings equally */
	if (value == nullptr || value[0] == '\0') {
		/* Check if augmentation uses "key=value" format */
		const char *eq = strchr(augmentation, '=');
		if (eq != nullptr && eq != augmentation && eq[1] != '\0') {
			return item->add_augmentation(*real_cache,
										  std::string_view{augmentation, static_cast<size_t>(eq - augmentation)},
										  std::string_view{eq + 1});
		}
		return item->add_augmentation(*real_cache, augmentation, std::nullopt);
	}

	return item->add_augmentation(*real_cache, augmentation, value);
}

void rspamd_symcache_set_peak_callback(struct rspamd_symcache *cache, int cbref)
{
	auto *real_cache = C_API_SYMCACHE(cache);

	real_cache->set_peak_cb(cbref);
}

gboolean rspamd_symcache_set_symbol_inputs(struct rspamd_symcache *cache,
										   int id, unsigned int inputs)
{
	auto *item = C_API_SYMCACHE(cache)->get_item_by_id_mut(id, false);

	if (item == nullptr || item->is_virtual() || item->planned ||
		(inputs & ~RSPAMD_SYMCACHE_INPUT_ALL) != 0) {
		return FALSE;
	}

	item->required_inputs = inputs;
	return TRUE;
}

gboolean
rspamd_symcache_add_condition_delayed(struct rspamd_symcache *cache,
									  const char *sym, lua_State *L, int cbref)
{
	auto *real_cache = C_API_SYMCACHE(cache);

	real_cache->add_delayed_condition(sym, cbref);

	return TRUE;
}

gboolean rspamd_symcache_set_symbol_replay(struct rspamd_symcache *cache,
										   int id, unsigned int version)
{
	auto *item = C_API_SYMCACHE(cache)->get_item_by_id_mut(id, false);

	if (!item || item->is_virtual() || item->planned || version == 0 ||
		(item->type != rspamd::symcache::symcache_item_type::FILTER &&
		 item->type != rspamd::symcache::symcache_item_type::PREFILTER &&
		 item->type != rspamd::symcache::symcache_item_type::CONNFILTER)) {
		return FALSE;
	}

	item->replay_version = version;
	return TRUE;
}

gboolean rspamd_symcache_set_execution_parent(struct rspamd_symcache *cache,
											  int id, int parent_id)
{
	auto *real_cache = C_API_SYMCACHE(cache);
	auto *item = real_cache->get_item_by_id_mut(id, false);
	auto *parent = real_cache->get_item_by_id_mut(parent_id, false);

	if (!item || !parent || item == parent || item->planned || parent->planned ||
		!item->is_filter() || !parent->is_filter() || item->execution_parent ||
		parent->execution_parent || !item->execution_children.empty()) {
		return FALSE;
	}

	item->execution_parent = parent;
	parent->execution_children.push_back(item);
	real_cache->add_dependency(parent_id, item->symbol, id, -1, false);

	return TRUE;
}

gboolean rspamd_symcache_set_symbol_replay_callback(struct rspamd_symcache *cache,
													int id, lua_State *L, int cbref)
{
	auto *item = C_API_SYMCACHE(cache)->get_item_by_id_mut(id, false);

	if (!item || item->planned || item->replay_version == 0 ||
		!std::holds_alternative<rspamd::symcache::normal_item>(item->specific)) {
		return FALSE;
	}

	std::get<rspamd::symcache::normal_item>(item->specific).set_replay_callback(L, cbref);
	return TRUE;
}

gboolean rspamd_symcache_set_terminal_observer(struct rspamd_symcache *cache, int id)
{
	auto *item = C_API_SYMCACHE(cache)->get_item_by_id_mut(id, false);

	if (!item || item->planned || item->type != rspamd::symcache::symcache_item_type::IDEMPOTENT) {
		return FALSE;
	}

	item->terminal_observer = true;
	return TRUE;
}

int rspamd_symcache_find_symbol(struct rspamd_symcache *cache,
								const char *name)
{
	auto *real_cache = C_API_SYMCACHE(cache);

	/* Legacy stuff but used */
	if (name == nullptr) {
		return -1;
	}

	auto sym_maybe = real_cache->get_item_by_name(name, false);

	if (sym_maybe != nullptr) {
		return sym_maybe->id;
	}

	return -1;
}

gboolean
rspamd_symcache_stat_symbol(struct rspamd_symcache *cache,
							const char *name,
							double *frequency,
							double *freq_stddev,
							double *tm,
							unsigned int *nhits)
{
	auto *real_cache = C_API_SYMCACHE(cache);

	auto sym_maybe = real_cache->get_item_by_name(name, false);

	if (sym_maybe != nullptr) {
		*frequency = sym_maybe->st->avg_frequency;
		*freq_stddev = sqrt(sym_maybe->st->stddev_frequency);
		*tm = sym_maybe->st->time_counter.mean;

		if (nhits) {
			*nhits = sym_maybe->st->hits;
		}

		return TRUE;
	}

	return FALSE;
}


unsigned int rspamd_symcache_stats_symbols_count(struct rspamd_symcache *cache)
{
	auto *real_cache = C_API_SYMCACHE(cache);
	return real_cache->get_stats_symbols_count();
}

uint64_t
rspamd_symcache_get_cksum(struct rspamd_symcache *cache)
{
	auto *real_cache = C_API_SYMCACHE(cache);
	return real_cache->get_cksum();
}

gboolean
rspamd_symcache_validate(struct rspamd_symcache *cache,
						 struct rspamd_config *cfg,
						 gboolean strict)
{
	auto *real_cache = C_API_SYMCACHE(cache);

	return real_cache->validate(strict);
}

ucl_object_t *
rspamd_symcache_counters(struct rspamd_symcache *cache)
{
	auto *real_cache = C_API_SYMCACHE(cache);
	return real_cache->counters();
}

void *
rspamd_symcache_start_refresh(struct rspamd_symcache *cache,
							  struct ev_loop *ev_base, struct rspamd_worker *w)
{
	auto *real_cache = C_API_SYMCACHE(cache);
	return new rspamd::symcache::cache_refresh_cbdata{real_cache, ev_base, w};
}

void rspamd_symcache_inc_frequency(struct rspamd_symcache *cache, struct rspamd_symcache_item *item,
								   const char *sym_name)
{
	auto *real_item = C_API_SYMCACHE_ITEM(item);
	auto *real_cache = C_API_SYMCACHE(cache);

	if (real_item) {
		real_item->inc_frequency(sym_name, *real_cache);
	}
}

void rspamd_symcache_add_delayed_dependency(struct rspamd_symcache *cache,
											const char *from, const char *to,
											gboolean hard)
{
	auto *real_cache = C_API_SYMCACHE(cache);
	real_cache->add_delayed_dependency(from, to, hard);
}

void rspamd_symcache_add_delayed_start_dependency(struct rspamd_symcache *cache,
												  const char *from, const char *to,
												  gboolean hard)
{
	auto *real_cache = C_API_SYMCACHE(cache);
	real_cache->add_delayed_dependency(from, to, hard, true);
}

const char *
rspamd_symcache_get_parent(struct rspamd_symcache *cache,
						   const char *symbol)
{
	auto *real_cache = C_API_SYMCACHE(cache);

	auto *sym = real_cache->get_item_by_name(symbol, false);

	if (sym && sym->is_virtual()) {
		auto *parent = sym->get_parent(*real_cache);

		if (parent) {
			return parent->get_name().c_str();
		}
	}

	return nullptr;
}

const char *
rspamd_symcache_item_name(struct rspamd_symcache_item *item)
{
	auto *real_item = C_API_SYMCACHE_ITEM(item);

	if (real_item == nullptr) {
		return nullptr;
	}

	return real_item->get_name().c_str();
}

int rspamd_symcache_item_flags(struct rspamd_symcache_item *item)
{
	auto *real_item = C_API_SYMCACHE_ITEM(item);

	if (real_item == nullptr) {
		return 0;
	}

	return real_item->get_flags();
}


const char *
rspamd_symcache_dyn_item_name(struct rspamd_task *task,
							  struct rspamd_symcache_dynamic_item *dyn_item)
{
	auto *cache_runtime = C_API_SYMCACHE_RUNTIME(task->symcache_runtime);
	auto *real_dyn_item = C_API_SYMCACHE_DYN_ITEM(dyn_item);

	if (cache_runtime == nullptr || real_dyn_item == nullptr) {
		return nullptr;
	}

	auto static_item = cache_runtime->get_item_by_dynamic_item(real_dyn_item);

	return static_item->get_name().c_str();
}

int rspamd_symcache_item_flags(struct rspamd_task *task,
							   struct rspamd_symcache_dynamic_item *dyn_item)
{
	auto *cache_runtime = C_API_SYMCACHE_RUNTIME(task->symcache_runtime);
	auto *real_dyn_item = C_API_SYMCACHE_DYN_ITEM(dyn_item);

	if (cache_runtime == nullptr || real_dyn_item == nullptr) {
		return 0;
	}

	auto static_item = cache_runtime->get_item_by_dynamic_item(real_dyn_item);

	return static_item->get_flags();
}

unsigned int rspamd_symcache_get_symbol_flags(struct rspamd_symcache *cache,
											  const char *symbol)
{
	auto *real_cache = C_API_SYMCACHE(cache);

	auto *sym = real_cache->get_item_by_name(symbol, false);

	if (sym) {
		return sym->get_flags();
	}

	return 0;
}

unsigned int rspamd_symcache_get_symbol_stage(struct rspamd_symcache *cache,
											  const char *symbol)
{
	auto *real_cache = C_API_SYMCACHE(cache);

	/* Resolve virtual symbols to their parent so the stage reflects where the
	 * symbol is actually produced (e.g. NEURAL_SPAM -> NEURAL_CHECK postfilter). */
	auto *sym = real_cache->get_item_by_name(symbol, true);

	if (sym == nullptr) {
		return 0;
	}

	switch (sym->get_type()) {
	case rspamd::symcache::symcache_item_type::CONNFILTER:
		return SYMBOL_TYPE_CONNFILTER;
	case rspamd::symcache::symcache_item_type::PREFILTER:
		return SYMBOL_TYPE_PREFILTER;
	case rspamd::symcache::symcache_item_type::FILTER:
		return SYMBOL_TYPE_NORMAL;
	case rspamd::symcache::symcache_item_type::POSTFILTER:
		return SYMBOL_TYPE_POSTFILTER;
	case rspamd::symcache::symcache_item_type::IDEMPOTENT:
		return SYMBOL_TYPE_IDEMPOTENT;
	case rspamd::symcache::symcache_item_type::CLASSIFIER:
		return SYMBOL_TYPE_CLASSIFIER;
	case rspamd::symcache::symcache_item_type::COMPOSITE:
		return SYMBOL_TYPE_COMPOSITE;
	case rspamd::symcache::symcache_item_type::VIRTUAL:
		/* Unresolved virtual (parent missing); treat stage as unknown */
		return SYMBOL_TYPE_VIRTUAL;
	}

	return 0;
}

const struct rspamd_symcache_item_stat *
rspamd_symcache_item_stat(struct rspamd_symcache_item *item)
{
	auto *real_item = C_API_SYMCACHE_ITEM(item);
	return real_item->st;
}

bool rspamd_symcache_skipped_by_result(struct rspamd_task *task)
{
	if (task == nullptr || task->symcache_runtime == nullptr) {
		return false;
	}

	return C_API_SYMCACHE_RUNTIME(task->symcache_runtime)->skipped_by_result();
}

GString *
rspamd_symcache_describe_inflight_symbols(struct rspamd_task *task)
{
	if (task == nullptr || task->symcache_runtime == nullptr) {
		return nullptr;
	}

	auto *cache_runtime = C_API_SYMCACHE_RUNTIME(task->symcache_runtime);

	return cache_runtime->describe_inflight_symbols();
}

/* Static admission only: task settings and producer readiness still apply. */
static void
rspamd_symcache_add_input_details(const rspamd::symcache::cache_item &item,
								  const rspamd::symcache::symcache &cache, ucl_object_t *out)
{
	ucl_object_insert_key(out, rspamd_symcache_inputs_to_ucl(item.required_inputs), "required_inputs", 0, false);
	ucl_object_insert_key(out, rspamd_symcache_inputs_to_ucl(item.effective_inputs), "effective_inputs", 0, false);
	ucl_object_insert_key(out, ucl_object_fromint(item.replay_version), "replay_version", 0, false);
	ucl_object_insert_key(out, ucl_object_frombool(item.terminal_observer), "terminal_observer", 0, false);
	ankerl::unordered_dense::map<int, bool> candidates;
	const auto candidate = [&](const rspamd::symcache::cache_item *check, auto &&self) -> bool {
		if (!check) {
			return false;
		}

		check = cache.get_item_by_id(check->id, true);

		if (!check || !check->input_ready(RSPAMD_SYMCACHE_INPUT_ENVELOPE, false, true)) {
			return false;
		}

		if (auto found = candidates.find(check->id); found != candidates.end()) {
			return found->second;
		}

		candidates[check->id] = false;

		for (const auto &[id, dep]: check->deps) {
			if (!self(dep.item, self)) {
				return false;
			}
		}

		candidates[check->id] = true;
		return true;
	};
	auto ready = candidate(&item, candidate);
	auto *blocked = ucl_object_typed_new(UCL_ARRAY);

	for (const auto &[id, dep]: item.deps) {
		if (dep.item && !candidate(dep.item, candidate)) {
			ucl_array_append(blocked, ucl_object_fromstring(dep.item->symbol.c_str()));
		}
	}

	ucl_object_insert_key(out, ucl_object_frombool(ready), "data_candidate", 0, false);
	ucl_object_insert_key(out, blocked, "data_blocking_dependencies", 0, false);
}

void rspamd_symcache_get_symbol_details(struct rspamd_symcache *cache,
										const char *symbol,
										ucl_object_t *this_sym_ucl)
{
	auto *real_cache = C_API_SYMCACHE(cache);

	auto *sym = real_cache->get_item_by_name(symbol, false);

	if (sym) {
		ucl_object_insert_key(this_sym_ucl,
							  ucl_object_fromstring(sym->get_type_str()),
							  "type", strlen("type"), false);
		const auto *producer = sym->is_virtual() ? sym->get_parent(*real_cache) : sym;

		if (producer != nullptr) {
			rspamd_symcache_add_input_details(*producer, *real_cache, this_sym_ucl);

			if (producer->execution_parent) {
				ucl_object_insert_key(this_sym_ucl,
									  ucl_object_fromstring(producer->execution_parent->symbol.c_str()),
									  "execution_parent", 0, false);
			}
		}

		/* Modifier flags; structural types are already covered by `type` */
		static constexpr const std::pair<int, const char *> flag_names[] = {
			{SYMBOL_TYPE_FINE, "fine"},
			{SYMBOL_TYPE_EMPTY, "empty"},
			{SYMBOL_TYPE_EXPLICIT_DISABLE, "explicit_disable"},
			{SYMBOL_TYPE_EXPLICIT_ENABLE, "explicit_enable"},
			{SYMBOL_TYPE_IGNORE_PASSTHROUGH, "ignore_passthrough"},
			{SYMBOL_TYPE_NOSTAT, "nostat"},
			{SYMBOL_TYPE_IDEMPOTENT, "idempotent"},
			{SYMBOL_TYPE_MIME_ONLY, "mime"},
			{SYMBOL_TYPE_TRIVIAL, "trivial"},
			{SYMBOL_TYPE_SKIPPED, "skip"},
			{SYMBOL_TYPE_GHOST, "ghost"},
			{SYMBOL_TYPE_USE_CORO, "coro"},
			{SYMBOL_TYPE_HANG_BLOCKED, "hang_blocked"},
		};

		auto *flags_ucl = ucl_object_typed_new(UCL_ARRAY);

		for (const auto &[flag, name]: flag_names) {
			if (sym->get_flags() & flag) {
				ucl_array_append(flags_ucl, ucl_object_fromstring(name));
			}
		}

		ucl_object_insert_key(this_sym_ucl, flags_ucl,
							  "flags", strlen("flags"), false);

		/* Execution plan: virtual symbols report the values of their parents */
		const auto *exec_sym = sym;

		if (sym->is_virtual()) {
			exec_sym = sym->get_parent(*real_cache);
		}

		if (exec_sym != nullptr && exec_sym->is_executable()) {
			ucl_object_insert_key(this_sym_ucl,
								  ucl_object_fromstring(rspamd::symcache::exec_stage_to_str(exec_sym->get_stage())),
								  "stage", strlen("stage"), false);
			ucl_object_insert_key(this_sym_ucl,
								  ucl_object_fromint(exec_sym->get_level()),
								  "level", strlen("level"), false);
			ucl_object_insert_key(this_sym_ucl,
								  ucl_object_fromint(exec_sym->priority),
								  "priority", strlen("priority"), false);

			if (exec_sym->is_hoisted()) {
				ucl_object_insert_key(this_sym_ucl,
									  ucl_object_fromstring(exec_sym->hoisted_by->get_name().c_str()),
									  "hoisted_by", strlen("hoisted_by"), false);
			}

			if (!exec_sym->deps.empty()) {
				auto *deps_ucl = ucl_object_typed_new(UCL_ARRAY);

				for (const auto &[_id, dep]: exec_sym->deps) {
					if (dep.item != nullptr) {
						auto *dep_ucl = ucl_object_typed_new(UCL_OBJECT);
						ucl_object_insert_key(dep_ucl,
											  ucl_object_fromstring(dep.item->get_name().c_str()),
											  "symbol", strlen("symbol"), false);
						ucl_object_insert_key(dep_ucl,
											  ucl_object_frombool(dep.hard),
											  "hard", strlen("hard"), false);
						ucl_object_insert_key(dep_ucl,
											  ucl_object_frombool(dep.start),
											  "start", strlen("start"), false);
						ucl_array_append(deps_ucl, dep_ucl);
					}
				}

				ucl_object_insert_key(this_sym_ucl, deps_ucl,
									  "dependencies", strlen("dependencies"), false);
			}
		}
	}
}

gboolean rspamd_symcache_get_symbol_exec_info(struct rspamd_symcache *cache,
											  const char *symbol,
											  struct rspamd_symcache_exec_info *info)
{
	auto *real_cache = C_API_SYMCACHE(cache);

	const auto *sym = real_cache->get_item_by_name(symbol, true);

	if (sym == nullptr || !sym->is_executable() || info == nullptr) {
		return FALSE;
	}

	info->stage = rspamd::symcache::exec_stage_to_str(sym->get_stage());
	info->level = sym->get_level();
	info->hoisted_by = sym->is_hoisted() ? sym->hoisted_by->get_name().c_str() : nullptr;
	info->required_inputs = sym->required_inputs;
	info->effective_inputs = sym->effective_inputs;

	return TRUE;
}

ucl_object_t *rspamd_symcache_dump_exec_plan(struct rspamd_symcache *cache)
{
	auto *real_cache = C_API_SYMCACHE(cache);

	real_cache->maybe_resort();
	auto order = real_cache->get_cache_order();
	auto *out = ucl_object_typed_new(UCL_ARRAY);

	if (!order) {
		return out;
	}

	for (const auto &bucket: order->buckets) {
		auto *bucket_ucl = ucl_object_typed_new(UCL_OBJECT);

		ucl_object_insert_key(bucket_ucl,
							  ucl_object_fromstring(rspamd::symcache::exec_stage_to_str(bucket.stage)),
							  "stage", strlen("stage"), false);
		ucl_object_insert_key(bucket_ucl,
							  ucl_object_fromint(bucket.level),
							  "level", strlen("level"), false);

		auto *symbols_ucl = ucl_object_typed_new(UCL_ARRAY);

		for (auto i = bucket.first; i < bucket.first + bucket.count; i++) {
			const auto &sym = order->d[i];
			auto *sym_ucl = ucl_object_typed_new(UCL_OBJECT);

			ucl_object_insert_key(sym_ucl,
								  ucl_object_fromstring(sym->get_name().c_str()),
								  "symbol", strlen("symbol"), false);
			ucl_object_insert_key(sym_ucl,
								  ucl_object_fromstring(sym->get_type_str()),
								  "type", strlen("type"), false);
			rspamd_symcache_add_input_details(*sym, *real_cache, sym_ucl);

			if (sym->is_hoisted()) {
				ucl_object_insert_key(sym_ucl,
									  ucl_object_fromstring(sym->hoisted_by->get_name().c_str()),
									  "hoisted_by", strlen("hoisted_by"), false);
			}

			if (!sym->deps.empty()) {
				auto *deps_ucl = ucl_object_typed_new(UCL_ARRAY);
				/* Those of the dependencies that are waited for merely to start */
				ucl_object_t *start_deps_ucl = nullptr;

				for (const auto &[_id, dep]: sym->deps) {
					if (dep.item != nullptr) {
						ucl_array_append(deps_ucl, ucl_object_fromstring(dep.item->get_name().c_str()));

						if (dep.start) {
							if (start_deps_ucl == nullptr) {
								start_deps_ucl = ucl_object_typed_new(UCL_ARRAY);
							}

							ucl_array_append(start_deps_ucl,
											 ucl_object_fromstring(dep.item->get_name().c_str()));
						}
					}
				}

				ucl_object_insert_key(sym_ucl, deps_ucl,
									  "dependencies", strlen("dependencies"), false);

				if (start_deps_ucl != nullptr) {
					ucl_object_insert_key(sym_ucl, start_deps_ucl,
										  "start_dependencies", strlen("start_dependencies"), false);
				}
			}

			ucl_array_append(symbols_ucl, sym_ucl);
		}

		ucl_object_insert_key(bucket_ucl, symbols_ucl,
							  "symbols", strlen("symbols"), false);
		ucl_array_append(out, bucket_ucl);
	}

	return out;
}

void rspamd_symcache_foreach(struct rspamd_symcache *cache,
							 void (*func)(struct rspamd_symcache_item *item, gpointer /* userdata */),
							 gpointer ud)
{
	auto *real_cache = C_API_SYMCACHE(cache);

	real_cache->symbols_foreach([&](const rspamd::symcache::cache_item *item) {
		func((struct rspamd_symcache_item *) item, ud);
	});
}

void rspamd_symcache_process_settings_elt(struct rspamd_symcache *cache,
										  struct rspamd_config_settings_elt *elt)
{
	auto *real_cache = C_API_SYMCACHE(cache);

	real_cache->process_settings_elt(elt);
}

bool rspamd_symcache_set_allowed_settings_ids(struct rspamd_symcache *cache,
											  const char *symbol,
											  const uint32_t *ids,
											  unsigned int nids)
{
	auto *real_cache = C_API_SYMCACHE(cache);

	auto *item = real_cache->get_item_by_name_mut(symbol, false);

	if (item == nullptr) {
		return false;
	}

	item->allowed_ids.set_ids(ids, nids);
	return true;
}

bool rspamd_symcache_set_forbidden_settings_ids(struct rspamd_symcache *cache,
												const char *symbol,
												const uint32_t *ids,
												unsigned int nids)
{
	auto *real_cache = C_API_SYMCACHE(cache);

	auto *item = real_cache->get_item_by_name_mut(symbol, false);

	if (item == nullptr) {
		return false;
	}

	item->forbidden_ids.set_ids(ids, nids);
	return true;
}

const uint32_t *
rspamd_symcache_get_allowed_settings_ids(struct rspamd_symcache *cache,
										 const char *symbol,
										 unsigned int *nids)
{
	auto *real_cache = C_API_SYMCACHE(cache);

	const auto *item = real_cache->get_item_by_name(symbol, false);
	return item->allowed_ids.get_ids(*nids);
}

const uint32_t *
rspamd_symcache_get_forbidden_settings_ids(struct rspamd_symcache *cache,
										   const char *symbol,
										   unsigned int *nids)
{
	auto *real_cache = C_API_SYMCACHE(cache);

	const auto *item = real_cache->get_item_by_name(symbol, false);
	return item->forbidden_ids.get_ids(*nids);
}

void rspamd_symcache_disable_all_symbols(struct rspamd_task *task,
										 struct rspamd_symcache *_cache,
										 unsigned int skip_mask)
{
	auto *cache_runtime = C_API_SYMCACHE_RUNTIME(task->symcache_runtime);

	if (cache_runtime == nullptr) {
		/* E.g. a learn task that never runs the symbols */
		return;
	}

	cache_runtime->disable_all_symbols(skip_mask);
}

gboolean
rspamd_symcache_disable_symbol(struct rspamd_task *task,
							   struct rspamd_symcache *cache,
							   const char *symbol)
{
	auto *cache_runtime = C_API_SYMCACHE_RUNTIME(task->symcache_runtime);
	auto *real_cache = C_API_SYMCACHE(cache);

	if (cache_runtime == nullptr) {
		return FALSE;
	}

	return cache_runtime->disable_symbol(task, *real_cache, symbol);
}

gboolean
rspamd_symcache_enable_symbol(struct rspamd_task *task,
							  struct rspamd_symcache *cache,
							  const char *symbol)
{
	auto *cache_runtime = C_API_SYMCACHE_RUNTIME(task->symcache_runtime);
	auto *real_cache = C_API_SYMCACHE(cache);

	if (cache_runtime == nullptr) {
		return FALSE;
	}

	return cache_runtime->enable_symbol(task, *real_cache, symbol);
}

void rspamd_symcache_disable_symbol_static(struct rspamd_symcache *cache,
										   const char *symbol)
{
	auto *real_cache = C_API_SYMCACHE(cache);

	real_cache->disable_symbol_delayed(symbol);
}

void rspamd_symcache_enable_symbol_static(struct rspamd_symcache *cache,
										  const char *symbol)
{
	auto *real_cache = C_API_SYMCACHE(cache);

	real_cache->enable_symbol_delayed(symbol);
}

gboolean rspamd_symcache_set_symbol_enabled_runtime(struct rspamd_symcache *cache,
													const char *symbol,
													gboolean enabled)
{
	auto *real_cache = C_API_SYMCACHE(cache);

	return real_cache->set_item_enabled(symbol, enabled);
}

gboolean rspamd_symcache_get_symbol_enabled_runtime(struct rspamd_symcache *cache,
													const char *symbol)
{
	auto *real_cache = C_API_SYMCACHE(cache);

	return real_cache->is_item_enabled(symbol);
}

gboolean rspamd_symcache_is_symbol_disabled_runtime(struct rspamd_symcache *cache,
													const char *symbol)
{
	auto *real_cache = C_API_SYMCACHE(cache);

	return real_cache->is_item_disabled(symbol);
}

/* A real structure to match C results without extra copying */
struct rspamd_symcache_real_timeout_result {
	struct rspamd_symcache_timeout_result c_api_result;
	std::vector<std::pair<double, const rspamd::symcache::cache_item *>> elts;
};

struct rspamd_symcache_timeout_result *
rspamd_symcache_get_max_timeout(struct rspamd_symcache *cache)
{
	auto *real_cache = C_API_SYMCACHE(cache);
	auto *res = new rspamd_symcache_real_timeout_result;

	res->c_api_result.max_timeout = real_cache->get_max_timeout(res->elts);
	res->c_api_result.items = reinterpret_cast<struct rspamd_symcache_timeout_item *>(res->elts.data());
	res->c_api_result.nitems = res->elts.size();

	return &res->c_api_result;
}

void rspamd_symcache_timeout_result_free(struct rspamd_symcache_timeout_result *res)
{
	auto *real_result = reinterpret_cast<rspamd_symcache_real_timeout_result *>(res);
	delete real_result;
}

gboolean
rspamd_symcache_is_checked(struct rspamd_task *task,
						   struct rspamd_symcache *cache,
						   const char *symbol)
{
	auto *cache_runtime = C_API_SYMCACHE_RUNTIME(task->symcache_runtime);
	auto *real_cache = C_API_SYMCACHE(cache);

	if (cache_runtime == nullptr) {
		return FALSE;
	}

	return cache_runtime->is_symbol_checked(*real_cache, symbol);
}

gboolean
rspamd_symcache_process_settings(struct rspamd_task *task,
								 struct rspamd_symcache *cache)
{
	auto *cache_runtime = C_API_SYMCACHE_RUNTIME(task->symcache_runtime);
	auto *real_cache = C_API_SYMCACHE(cache);

	if (cache_runtime == nullptr) {
		return FALSE;
	}

	return cache_runtime->process_settings(task, *real_cache);
}

gboolean
rspamd_symcache_is_item_allowed(struct rspamd_task *task,
								struct rspamd_symcache_item *item,
								gboolean exec_only)
{
	auto *real_item = C_API_SYMCACHE_ITEM(item);

	if (real_item == nullptr) {
		return TRUE;
	}

	return real_item->is_allowed(task, exec_only);
}

gboolean
rspamd_symcache_is_symbol_enabled(struct rspamd_task *task,
								  struct rspamd_symcache *cache,
								  const char *symbol)
{
	auto *cache_runtime = C_API_SYMCACHE_RUNTIME(task->symcache_runtime);
	auto *real_cache = C_API_SYMCACHE(cache);

	if (!cache_runtime) {
		return TRUE;
	}

	return cache_runtime->is_symbol_enabled(task, *real_cache, symbol);
}

gboolean
rspamd_symcache_is_symbol_disabled(struct rspamd_task *task,
								   struct rspamd_symcache *cache,
								   const char *symbol)
{
	auto *cache_runtime = C_API_SYMCACHE_RUNTIME(task->symcache_runtime);
	auto *real_cache = C_API_SYMCACHE(cache);

	if (!cache_runtime) {
		/* Nothing is selected for a task that is not scanned */
		const auto *item = real_cache->get_item_by_name(symbol, true);

		return item == nullptr || !item->is_allowed(task, true);
	}

	return cache_runtime->is_symbol_disabled(task, *real_cache, symbol);
}

struct rspamd_symcache_dynamic_item *
rspamd_symcache_get_cur_item(struct rspamd_task *task)
{
	auto *cache_runtime = C_API_SYMCACHE_RUNTIME(task->symcache_runtime);

	if (!cache_runtime) {
		return nullptr;
	}

	return (struct rspamd_symcache_dynamic_item *) cache_runtime->get_cur_item();
}

struct rspamd_symcache_dynamic_item *
rspamd_symcache_set_cur_item(struct rspamd_task *task, struct rspamd_symcache_dynamic_item *item)
{
	auto *cache_runtime = C_API_SYMCACHE_RUNTIME(task->symcache_runtime);
	auto *real_dyn_item = C_API_SYMCACHE_DYN_ITEM(item);

	if (!cache_runtime || !real_dyn_item) {
		return nullptr;
	}

	return (struct rspamd_symcache_dynamic_item *) cache_runtime->set_cur_item(real_dyn_item);
}

struct rspamd_symcache_dynamic_item *
rspamd_symcache_set_cur_item_scoped(struct rspamd_task *task, struct rspamd_symcache_dynamic_item *item,
									struct rspamd_worker_activity_scope *scope)
{
	auto *cache_runtime = C_API_SYMCACHE_RUNTIME(task->symcache_runtime);
	auto *real_dyn_item = C_API_SYMCACHE_DYN_ITEM(item);

	if (!cache_runtime || !real_dyn_item) {
		return nullptr;
	}

	if (rspamd_worker_activity_slot != nullptr) {
		auto *static_item = cache_runtime->get_item_by_dynamic_item(real_dyn_item);

		if (static_item) {
			rspamd_worker_activity_enter(scope, RSPAMD_WORKER_PHASE_SYMBOL_ASYNC, static_item->id,
										 static_item->stage == rspamd::symcache::exec_stage::connfilters ? 0 : task->msg_fingerprint,
										 task->task_pool->tag.uid, static_item->symbol.c_str());
		}
	}

	return (struct rspamd_symcache_dynamic_item *) cache_runtime->set_cur_item(real_dyn_item);
}

void rspamd_symcache_add_profiled_symbol(struct rspamd_symcache *cache, const char *name)
{
	if (cache != nullptr && name != nullptr) {
		C_API_SYMCACHE(cache)->add_profiled_symbol(name);
	}
}

void rspamd_symcache_add_profiled_group(struct rspamd_symcache *cache, const char *name)
{
	if (cache != nullptr && name != nullptr) {
		C_API_SYMCACHE(cache)->add_profiled_group(name);
	}
}

unsigned int rspamd_symcache_profile_foreach(struct rspamd_task *task, gboolean all,
											 rspamd_symcache_profile_cb cb, gpointer ud)
{
	auto *cache_runtime = C_API_SYMCACHE_RUNTIME(task->symcache_runtime);

	if (cache_runtime == nullptr || cb == nullptr) {
		return 0;
	}

	return cache_runtime->profile_foreach(task, all != FALSE, cb, ud);
}

gboolean rspamd_symcache_has_profile(struct rspamd_task *task)
{
	auto *cache_runtime = C_API_SYMCACHE_RUNTIME(task->symcache_runtime);

	return cache_runtime != nullptr && cache_runtime->has_timings();
}

void rspamd_symcache_enable_profile(struct rspamd_task *task)
{
	auto *cache_runtime = C_API_SYMCACHE_RUNTIME(task->symcache_runtime);
	if (!cache_runtime) {
		return;
	}

	cache_runtime->set_profile_mode(true);
}

unsigned int rspamd_symcache_item_async_inc_full(struct rspamd_task *task,
												 struct rspamd_symcache_dynamic_item *item,
												 const char *subsystem,
												 const char *loc)
{
	auto *cache_runtime = C_API_SYMCACHE_RUNTIME(task->symcache_runtime);
	auto *real_dyn_item = C_API_SYMCACHE_DYN_ITEM(item);

	auto *static_item = cache_runtime->get_item_by_dynamic_item(real_dyn_item);
	msg_debug_cache_task("increase async events counter for %s(%d) = %d + 1; "
						 "subsystem %s (%s)",
						 static_item->symbol.c_str(), static_item->id,
						 real_dyn_item->async_events, subsystem, loc);
	auto nevents = ++real_dyn_item->async_events;

	if (nevents > 1) {
		/* Item is async */
		static_item->internal_flags &= ~rspamd::symcache::cache_item::bit_sync;
		cache_runtime->set_status(real_dyn_item, rspamd::symcache::cache_item_status::pending);
	}

	return nevents;
}

unsigned int rspamd_symcache_item_async_dec_full(struct rspamd_task *task,
												 struct rspamd_symcache_dynamic_item *item,
												 const char *subsystem,
												 const char *loc)
{
	auto *cache_runtime = C_API_SYMCACHE_RUNTIME(task->symcache_runtime);
	auto *real_dyn_item = C_API_SYMCACHE_DYN_ITEM(item);

	auto *static_item = cache_runtime->get_item_by_dynamic_item(real_dyn_item);
	msg_debug_cache_task("decrease async events counter for %s(%d) = %d - 1; "
						 "subsystem %s (%s)",
						 static_item->symbol.c_str(), static_item->id,
						 real_dyn_item->async_events, subsystem, loc);

	if (G_UNLIKELY(real_dyn_item->async_events == 0)) {
		msg_err_cache_task("INTERNAL ERROR: trying decrease async events counter for %s(%d) that is already zero (events: %ud); "
						   "subsystem %s (%s)",
						   static_item->symbol.c_str(), static_item->id,
						   real_dyn_item->async_events, subsystem, loc);
		g_abort();
		g_assert_not_reached();
	}

	return --real_dyn_item->async_events;
}

gboolean
rspamd_symcache_item_async_dec_check_full(struct rspamd_task *task,
										  struct rspamd_symcache_dynamic_item *item,
										  const char *subsystem,
										  const char *loc)
{
	if (rspamd_symcache_item_async_dec_full(task, item, subsystem, loc) == 0) {
		rspamd_symcache_finalize_item(task, item);

		return TRUE;
	}

	return FALSE;
}

struct rspamd_abstract_callback_data *
rspamd_symcache_get_cbdata(struct rspamd_symcache *cache,
						   const char *symbol)
{
	auto *real_cache = C_API_SYMCACHE(cache);

	auto *item = real_cache->get_item_by_name(symbol, true);

	if (item) {
		return (struct rspamd_abstract_callback_data *) item->get_cbdata();
	}

	return nullptr;
}

void rspamd_symcache_composites_foreach(struct rspamd_task *task,
										struct rspamd_symcache *cache,
										GHFunc func,
										gpointer fd)
{
	auto *real_cache = C_API_SYMCACHE(cache);
	auto *cache_runtime = C_API_SYMCACHE_RUNTIME(task->symcache_runtime);

	real_cache->composites_foreach([&](const auto *item) {
		auto *dyn_item = cache_runtime->get_dynamic_item(item->id);

		if (dyn_item && dyn_item->status == rspamd::symcache::cache_item_status::not_started) {
			auto *old_item = cache_runtime->set_cur_item(dyn_item);
			func((void *) item->get_name().c_str(), item->get_cbdata(), fd);
			cache_runtime->set_status(dyn_item, rspamd::symcache::cache_item_status::finished);
			cache_runtime->set_cur_item(old_item);
		}
	});

	cache_runtime->set_cur_item(nullptr);
}

gboolean
rspamd_symcache_process_symbols(struct rspamd_task *task,
								struct rspamd_symcache *cache,
								unsigned int stage)
{
	auto *real_cache = C_API_SYMCACHE(cache);

	if (task->symcache_runtime == nullptr) {
		task->symcache_runtime = rspamd::symcache::symcache_runtime::create(task, *real_cache);
	}

	auto *cache_runtime = C_API_SYMCACHE_RUNTIME(task->symcache_runtime);
	return cache_runtime->process_symbols(task, *real_cache, stage);
}

enum rspamd_symcache_checkpoint_result rspamd_symcache_process_checkpoint(
	struct rspamd_task *task, struct rspamd_symcache *cache, unsigned int inputs)
{
	if (task == nullptr || cache == nullptr || task->s == nullptr ||
		task->processed_stages != 0 || (inputs & ~RSPAMD_SYMCACHE_INPUT_ALL) != 0 ||
		(inputs & RSPAMD_SYMCACHE_INPUT_EOM) != 0) {
		return RSPAMD_SYMCACHE_CHECKPOINT_ERROR;
	}

	auto *real_cache = C_API_SYMCACHE(cache);

	if (task->symcache_runtime == nullptr) {
		rspamd::symcache::symcache_runtime::create(task, *real_cache);
	}

	return C_API_SYMCACHE_RUNTIME(task->symcache_runtime)->process_checkpoint(task, *real_cache, inputs);
}

void rspamd_symcache_finalize_item(struct rspamd_task *task,
								   struct rspamd_symcache_dynamic_item *item)
{
	auto *cache_runtime = C_API_SYMCACHE_RUNTIME(task->symcache_runtime);
	auto *real_dyn_item = C_API_SYMCACHE_DYN_ITEM(item);

	cache_runtime->finalize_item(task, real_dyn_item);
}

void rspamd_symcache_runtime_destroy(struct rspamd_task *task)
{
	auto *cache_runtime = C_API_SYMCACHE_RUNTIME(task->symcache_runtime);
	cache_runtime->savepoint_dtor(task);
}

void rspamd_symcache_promote_resort(struct rspamd_symcache *cache)
{
	auto *real_cache = C_API_SYMCACHE(cache);

	real_cache->promote_resort();
}

gboolean rspamd_symcache_set_symbol_fine(struct rspamd_symcache *cache,
										 const char *symbol)
{
	auto *real_cache = C_API_SYMCACHE(cache);
	auto *item = real_cache->get_item_by_name_mut(symbol, false);

	if (item == nullptr) {
		return FALSE;
	}

	if (!(item->flags & SYMBOL_TYPE_FINE)) {
		item->flags |= SYMBOL_TYPE_FINE;

		/* Also mark parent if this is a virtual symbol */
		if (item->is_virtual()) {
			auto *parent = const_cast<rspamd::symcache::cache_item *>(item->get_parent(*real_cache));
			if (parent && !(parent->flags & SYMBOL_TYPE_FINE)) {
				parent->flags |= SYMBOL_TYPE_FINE;
			}
		}

		/* And mark all virtual children */
		const auto *children = item->get_children();
		if (children) {
			for (auto *child: *children) {
				child->flags |= SYMBOL_TYPE_FINE;
			}
		}
	}

	return TRUE;
}
