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

#include "lua/lua_common.h"
#include "symcache_internal.hxx"
#include "symcache_item.hxx"
#include "symcache_runtime.hxx"
#include "unix-std.h"
#include "libutil/cxx/file_util.hxx"
#include "libutil/cxx/util.hxx"
#include "contrib/fmt/include/fmt/base.h"
#include "contrib/t1ha/t1ha.h"

#ifdef __has_include
#if __has_include(<version>)
#include <version>
#endif
#endif
#include <cmath>

namespace rspamd::symcache {

INIT_LOG_MODULE_PUBLIC(symcache)

auto symcache::init() -> bool
{
	auto res = true;
	reload_time = cfg->cache_reload_time;

	if (cfg->cache_filename != nullptr) {
		msg_debug_cache("loading symcache saved data from %s", cfg->cache_filename);
		load_items();
	}

	ankerl::unordered_dense::set<int> disabled_ids;
	/* Process enabled/disabled symbols */
	for (const auto &[id, it]: items_by_id) {
		if (disabled_symbols) {
			/*
			 * Due to the ability to add patterns, this is now O(N^2), but it is done
			 * once on configuration and the amount of static patterns is usually low
			 * The possible optimization is to store non patterns in a different set to check it
			 * quickly. However, it is unlikely that this would be used to something really heavy.
			 */
			for (const auto &disable_pat: *disabled_symbols) {
				if (disable_pat.matches(it->get_name())) {
					msg_debug_cache("symbol %s matches %*s disable pattern", it->get_name().c_str(),
									(int) disable_pat.to_string_view().size(), disable_pat.to_string_view().data());
					auto need_disable = true;

					if (enabled_symbols) {
						for (const auto &enable_pat: *enabled_symbols) {
							if (enable_pat.matches(it->get_name())) {
								msg_debug_cache("symbol %s matches %*s enable pattern; skip disabling", it->get_name().c_str(),
												(int) enable_pat.to_string_view().size(), enable_pat.to_string_view().data());
								need_disable = false;
								break;
							}
						}
					}

					if (need_disable) {
						disabled_ids.insert(it->id);

						if (it->is_virtual()) {
							auto real_elt = it->get_parent(*this);

							if (real_elt) {
								disabled_ids.insert(real_elt->id);

								const auto *children = real_elt->get_children();
								if (children != nullptr) {
									for (const auto &cld: *children) {
										msg_debug_cache("symbol %s is a virtual sibling of the disabled symbol %s",
														cld->get_name().c_str(), it->get_name().c_str());
										disabled_ids.insert(cld->id);
									}
								}
							}
						}
						else {
							/* Also disable all virtual children of this element */
							const auto *children = it->get_children();

							if (children != nullptr) {
								for (const auto &cld: *children) {
									msg_debug_cache("symbol %s is a virtual child of the disabled symbol %s",
													cld->get_name().c_str(), it->get_name().c_str());
									disabled_ids.insert(cld->id);
								}
							}
						}
					}
				}
			}
		}
	}

	/* Statically disabling a public check also removes its owned parts. */
	for (const auto &[id, item]: items_by_id) {
		if (item->execution_parent && disabled_ids.contains(item->execution_parent->id)) {
			disabled_ids.insert(id);
		}
	}

	/* Deal with the delayed dependencies */
	msg_debug_cache("resolving delayed dependencies: %d in list", (int) delayed_deps->size());
	for (const auto &delayed_dep: *delayed_deps) {
		auto virt_source = get_item_by_name(delayed_dep.from, false);
		auto real_source = get_item_by_name_mut(delayed_dep.from, true);

		auto real_destination = get_item_by_name(delayed_dep.to, true);

		if (virt_source == nullptr || real_source == nullptr || real_destination == nullptr) {
			if (real_source != nullptr) {
				real_source->input_dependency_invalid = true;
			}

			if (real_destination != nullptr) {
				msg_err_cache("cannot register delayed dependency %s -> %s: "
							  "source %s is missing",
							  delayed_dep.from.data(),
							  delayed_dep.to.data(), delayed_dep.from.data());
			}
			else {
				msg_err_cache("cannot register delayed dependency %s -> %s: "
							  "destination %s is missing",
							  delayed_dep.from.data(),
							  delayed_dep.to.data(), delayed_dep.to.data());
			}
		}
		else {

			if (!disabled_ids.contains(real_source->id)) {
				msg_debug_cache("delayed %sbetween %s(%d:%d) -> %s",
								delayed_dep.hard ? "weak " : "",
								delayed_dep.from.data(),
								real_source->id, virt_source->id,
								delayed_dep.to.data());
				add_dependency(real_source->id, delayed_dep.to, real_destination->id,
							   virt_source != real_source ? virt_source->id : -1,
							   delayed_dep.hard, delayed_dep.start);
			}
			else {
				msg_debug_cache("no delayed between %s(%d:%d) -> %s; %s is disabled",
								delayed_dep.from.data(),
								real_source->id, virt_source->id,
								delayed_dep.to.data(),
								delayed_dep.from.data());
			}
		}
	}

	/* Remove delayed dependencies, as they are no longer needed at this point */
	delayed_deps.reset();

	/* Inherit external dependencies before disabled items are removed, while
	 * all dependency pointers and ownership links are still valid. The parent's
	 * structural edges to its own parts must not be inherited. */
	for (const auto &[id, item]: items_by_id) {
		if (auto *parent = item->execution_parent; parent && !disabled_ids.contains(id)) {
			item->input_dependency_invalid |= parent->input_dependency_invalid;

			for (const auto &[dep_id, dep]: parent->deps) {
				if (dep.item->execution_parent != parent) {
					item->deps.try_emplace(dep_id, dep);
				}
			}
		}

		std::erase_if(item->execution_children, [&](const auto *child) {
			return disabled_ids.contains(child->id);
		});
	}

	/* Physically remove ids that are disabled statically */
	for (auto id_to_disable: disabled_ids) {
		/*
		 * This erasure is inefficient, we can swap the last element with the removed id
		 * But in this way, our ids are still sorted by addition
		 */

		/* Preserve refcount here */
		auto deleted_element_refcount = items_by_id[id_to_disable];
		items_by_id.erase(id_to_disable);
		items_by_symbol.erase(deleted_element_refcount->get_name());

		auto &additional_vec = get_item_specific_vector(*deleted_element_refcount);
#if defined(__cpp_lib_erase_if)
		std::erase_if(additional_vec, [id_to_disable](cache_item *elt) {
			return elt->id == id_to_disable;
		});
#else
		auto it = std::remove_if(additional_vec.begin(),
								 additional_vec.end(), [id_to_disable](cache_item *elt) {
									 return elt->id == id_to_disable;
								 });
		additional_vec.erase(it, additional_vec.end());
#endif

		/* Refcount is dropped, so the symbol should be freed, ensure that nothing else owns this symbol */
		g_assert(deleted_element_refcount.use_count() == 1);
	}

	/* Remove no longer used stuff */
	enabled_symbols.reset();
	disabled_symbols.reset();

	/* Deal with the delayed conditions */
	msg_debug_cache("resolving delayed conditions: %d in list", (int) delayed_conditions->size());
	for (const auto &delayed_cond: *delayed_conditions) {
		auto it = get_item_by_name_mut(delayed_cond.sym, true);

		if (it == nullptr) {
			msg_err_cache(
				"cannot register delayed condition for %s",
				delayed_cond.sym.c_str());
			luaL_unref(delayed_cond.L, LUA_REGISTRYINDEX, delayed_cond.cbref);
		}
		else {
			if (!it->add_condition(delayed_cond.L, delayed_cond.cbref)) {
				msg_err_cache(
					"cannot register delayed condition for %s: virtual parent; qed",
					delayed_cond.sym.c_str());
				g_abort();
			}

			msg_debug_cache("added a condition to the symbol %s", it->symbol.c_str());
		}
	}
	delayed_conditions.reset();

	msg_debug_cache("process dependencies");
	for (const auto &[_id, it]: items_by_id) {
		it->process_deps(*this);
	}

	/* The runtime, the planner and the timeouts all walk the graph: it must be acyclic */
	break_dependency_cycles();

	/*
	 * Assign stages and levels once: as the pre/postfilter ordering did before,
	 * this uses the priorities known at the init time; later adjustments
	 * (e.g. by `validate`) merely affect the soft ordering of filters
	 */
	compute_exec_plan();
	resort();

	/* Connect metric symbols with symcache symbols */
	if (cfg->symbols) {
		msg_debug_cache("connect metrics");
		g_hash_table_foreach(cfg->symbols,
							 symcache::metric_connect_cb,
							 (void *) this);
	}

	/* Requests normally arrive during the config load, before this point */
	profiled_resolved = true;
	resolve_profiled(true);

	return res;
}

auto symcache::load_items() -> bool
{
	auto cached_map = util::raii_mmaped_file::mmap_shared(cfg->cache_filename,
														  O_RDONLY, PROT_READ);

	if (!cached_map.has_value()) {
		if (cached_map.error().category == util::error_category::CRITICAL) {
			msg_err_cache("%s", cached_map.error().error_message.data());
		}
		else {
			msg_info_cache("%s", cached_map.error().error_message.data());
		}
		return false;
	}


	if (cached_map->get_size() < (int) sizeof(symcache_header)) {
		msg_info_cache("cannot use file %s, error: %s", cfg->cache_filename,
					   strerror(errno));
		return false;
	}

	const auto *hdr = (struct symcache_header *) cached_map->get_map();

	if (memcmp(hdr->magic, symcache_magic,
			   sizeof(symcache_magic)) != 0) {
		msg_info_cache("cannot use file %s, bad magic", cfg->cache_filename);

		return false;
	}

	auto *parser = ucl_parser_new(UCL_PARSER_SAFE_FLAGS);
	const auto *p = (const std::uint8_t *) (hdr + 1);

	if (!ucl_parser_add_chunk(parser, p, cached_map->get_size() - sizeof(*hdr))) {
		msg_info_cache("cannot use file %s, cannot parse: %s", cfg->cache_filename,
					   ucl_parser_get_error(parser));
		ucl_parser_free(parser);

		return false;
	}

	auto *top = ucl_parser_get_object(parser);
	ucl_parser_free(parser);

	if (top == nullptr || ucl_object_type(top) != UCL_OBJECT) {
		msg_info_cache("cannot use file %s, bad object", cfg->cache_filename);
		ucl_object_unref(top);

		return false;
	}

	auto it = ucl_object_iterate_new(top);
	const ucl_object_t *cur;
	while ((cur = ucl_object_iterate_safe(it, true)) != nullptr) {
		auto item_it = items_by_symbol.find(ucl_object_key(cur));

		if (item_it != items_by_symbol.end()) {
			auto item = item_it->second;
			/* Copy saved info */
			/*
			 * XXX: don't save or load weight, it should be obtained from the
			 * metric
			 */
#if 0
			elt = ucl_object_lookup (cur, "weight");

			if (elt) {
				w = ucl_object_todouble (elt);
				if (w != 0) {
					item->weight = w;
				}
			}
#endif
			const auto *elt = ucl_object_lookup(cur, "time");
			if (elt) {
				item->st->avg_time = ucl_object_todouble(elt);
			}

			elt = ucl_object_lookup(cur, "count");
			if (elt) {
				item->st->total_hits = ucl_object_toint(elt);
				item->last_count = item->st->total_hits;
			}

			elt = ucl_object_lookup(cur, "frequency");
			if (elt && ucl_object_type(elt) == UCL_OBJECT) {
				const ucl_object_t *freq_elt;

				freq_elt = ucl_object_lookup(elt, "avg");

				if (freq_elt) {
					item->st->avg_frequency = ucl_object_todouble(freq_elt);
				}
				freq_elt = ucl_object_lookup(elt, "stddev");

				if (freq_elt) {
					item->st->stddev_frequency = ucl_object_todouble(freq_elt);
				}
			}

			if (item->is_virtual() && !item->is_ghost()) {
				const auto &parent = item->get_parent(*this);

				if (parent) {
					if (parent->st->weight < item->st->weight) {
						parent->st->weight = item->st->weight;
					}
				}
				/*
				 * We maintain avg_time for virtual symbols equal to the
				 * parent item avg_time
				 */
				item->st->avg_time = parent->st->avg_time;
			}

			total_weight += fabs(item->st->weight);
			total_hits += item->st->total_hits;
		}
	}

	ucl_object_iterate_free(it);
	ucl_object_unref(top);

	return true;
}

template<typename T>
static constexpr auto round_to_hundreds(T x)
{
	return ::round(x * 100.0) / 100.0;
}

bool symcache::save_items() const
{
	if (cfg->cache_filename == nullptr) {
		return false;
	}

	auto file_sink = util::raii_file_sink::create(cfg->cache_filename,
												  O_WRONLY, 00644);

	if (!file_sink.has_value()) {
		if (errno == EEXIST) {
			/* Some other process is already writing data, give up silently */
			return false;
		}

		msg_err_cache("%s", file_sink.error().error_message.data());

		return false;
	}

	/* Truncate only after acquiring the lock on the temporary file. */
	if (ftruncate(file_sink->get_fd(), 0) == -1) {
		msg_err_cache("cannot truncate temporary cache file for %s: %s",
					  cfg->cache_filename, strerror(errno));
		return false;
	}

	struct symcache_header hdr;
	memset(&hdr, 0, sizeof(hdr));
	memcpy(hdr.magic, symcache_magic, sizeof(symcache_magic));

	auto *top = ucl_object_typed_new(UCL_OBJECT);

	for (const auto &it: items_by_symbol) {
		auto item = it.second;
		auto elt = ucl_object_typed_new(UCL_OBJECT);
		ucl_object_insert_key(elt,
							  ucl_object_fromdouble(round_to_hundreds(item->st->weight)),
							  "weight", 0, false);
		ucl_object_insert_key(elt,
							  ucl_object_fromdouble(round_to_hundreds(item->st->time_counter.mean)),
							  "time", 0, false);
		ucl_object_insert_key(elt, ucl_object_fromint(item->st->total_hits),
							  "count", 0, false);

		auto *freq = ucl_object_typed_new(UCL_OBJECT);
		ucl_object_insert_key(freq,
							  ucl_object_fromdouble(round_to_hundreds(item->st->frequency_counter.mean)),
							  "avg", 0, false);
		ucl_object_insert_key(freq,
							  ucl_object_fromdouble(round_to_hundreds(item->st->frequency_counter.stddev)),
							  "stddev", 0, false);
		ucl_object_insert_key(elt, freq, "frequency", 0, false);

		ucl_object_insert_key(top, elt, it.first.data(), 0, true);
	}

	/* Keep the sink as the sole descriptor owner; no stdio buffering. */
	size_t len = 0;
	auto *data = ucl_object_emit_len(top, UCL_EMIT_JSON_COMPACT, &len);
	ucl_object_unref(top);

	if (data == nullptr) {
		msg_err_cache("cannot serialize symbols cache for %s", cfg->cache_filename);
		return false;
	}

	auto write_all = [&](const void *buf, size_t remaining) -> bool {
		auto *p = static_cast<const unsigned char *>(buf);

		while (remaining > 0) {
			auto written = write(file_sink->get_fd(), p, remaining);

			if (written == -1 && errno == EINTR) {
				continue;
			}
			if (written <= 0) {
				auto err = written == 0 ? EIO : errno;
				msg_err_cache("cannot write symbols cache %s: %s",
							  cfg->cache_filename, strerror(err));
				return false;
			}

			p += written;
			remaining -= written;
		}

		return true;
	};

	auto ret = write_all(&hdr, sizeof(hdr)) && write_all(data, len);
	free(data);

	if (!ret) {
		return false;
	}

	if (!file_sink->write_output()) {
		msg_err_cache("cannot commit symbols cache %s: %s",
					  cfg->cache_filename, strerror(errno));
		return false;
	}

	return true;
}

auto symcache::metric_connect_cb(void *k, void *v, void *ud) -> void
{
	auto *cache = (symcache *) ud;
	const auto *sym = (const char *) k;
	auto *s = (struct rspamd_symbol *) v;
	auto weight = *s->weight_ptr;
	auto *item = cache->get_item_by_name_mut(sym, false);

	if (item) {
		item->st->weight = weight;
		s->cache_item = (void *) item;
	}
}


auto symcache::set_item_enabled(std::string_view name, bool enabled) -> bool
{
	auto *item = get_item_by_name_mut(name, false);

	if (item == nullptr) {
		return false;
	}

	if (enabled) {
		auto *sdef = reinterpret_cast<struct rspamd_symbol *>(g_hash_table_lookup(cfg->symbols,
																				  item->symbol.c_str()));

		if (sdef != nullptr && (sdef->flags & RSPAMD_SYMBOL_FLAG_DISABLED)) {
			msg_debug_cache("symbol %s is disabled by its definition, keep it disabled",
							item->symbol.c_str());
			return true;
		}

		item->internal_flags |= cache_item::bit_enabled;
	}
	else {
		item->internal_flags &= ~cache_item::bit_enabled;
	}

	msg_debug_cache("symbol %s is switched %s", item->symbol.c_str(), enabled ? "on" : "off");

	return true;
}

auto symcache::is_item_enabled(std::string_view name) const -> bool
{
	const auto *item = get_item_by_name(name, false);

	return item != nullptr && (item->internal_flags & cache_item::bit_enabled);
}

auto symcache::is_item_disabled(std::string_view name) const -> bool
{
	const auto *item = get_item_by_name(name, false);

	return item != nullptr && !(item->internal_flags & cache_item::bit_enabled);
}

auto symcache::get_item_by_id(int id, bool resolve_parent) const -> const cache_item *
{
	if (id < 0 || id >= items_by_id.size()) {
		msg_err_cache("internal error: requested item with id %d, when we have just %d items in the cache",
					  id, (int) items_by_id.size());
		return nullptr;
	}

	const auto &maybe_item = rspamd::find_map(items_by_id, id);

	if (!maybe_item.has_value()) {
		msg_err_cache("internal error: requested item with id %d but it is empty; qed",
					  id);
		return nullptr;
	}

	const auto &item = maybe_item.value().get();

	if (resolve_parent && item->is_virtual()) {
		return item->get_parent(*this);
	}

	return item.get();
}

auto symcache::get_item_by_id_mut(int id, bool resolve_parent) const -> cache_item *
{
	if (id < 0 || id >= items_by_id.size()) {
		msg_err_cache("internal error: requested item with id %d, when we have just %d items in the cache",
					  id, (int) items_by_id.size());
		return nullptr;
	}

	const auto &maybe_item = rspamd::find_map(items_by_id, id);

	if (!maybe_item.has_value()) {
		msg_err_cache("internal error: requested item with id %d but it is empty; qed",
					  id);
		return nullptr;
	}

	const auto &item = maybe_item.value().get();

	if (resolve_parent && item->is_virtual()) {
		return const_cast<cache_item *>(item->get_parent(*this));
	}

	return item.get();
}

auto symcache::get_item_by_name(std::string_view name, bool resolve_parent) const -> const cache_item *
{
	auto it = items_by_symbol.find(name);

	if (it == items_by_symbol.end()) {
		return nullptr;
	}

	if (resolve_parent && it->second->is_virtual()) {
		it->second->resolve_parent(*this);
		return it->second->get_parent(*this);
	}

	return it->second;
}

auto symcache::get_item_by_name_mut(std::string_view name, bool resolve_parent) const -> cache_item *
{
	auto it = items_by_symbol.find(name);

	if (it == items_by_symbol.end()) {
		return nullptr;
	}

	if (resolve_parent && it->second->is_virtual()) {
		return (cache_item *) it->second->get_parent(*this);
	}

	return it->second;
}

auto symcache::add_dependency(int id_from, std::string_view to, int id_to, int virtual_id_from, bool hard,
							  bool start) -> void
{
	g_assert(id_from >= 0 && id_from < (int) items_by_id.size());
	g_assert(id_to >= 0 && id_to < (int) items_by_id.size());
	const auto &source = items_by_id[id_from];
	const auto &dest = items_by_id[id_to];
	g_assert(source.get() != nullptr);
	g_assert(dest.get() != nullptr);

	if (!source->deps.contains(id_to)) {
		msg_debug_cache("add %s%sdependency %s(%d) -> %s(%d)",
						hard ? "hard " : "", start ? "start " : "",
						source->symbol.c_str(), source->id, to.data(), dest->id);
		source->deps.emplace(id_to, cache_dependency{dest.get(),
													 std::string(to),
													 -1, hard, start});
	}
	else {
		msg_debug_cache("duplicate dependency %s -> %s",
						source->symbol.c_str(), to.data());

		if (!start) {
			/* An ordinary dependency on the same symbol is the stronger one */
			source->deps.find(id_to)->second.start = false;
		}

		return;
	}


	if (virtual_id_from >= 0) {
		g_assert(virtual_id_from < (int) items_by_id.size());
		/* We need that for settings id propagation */
		const auto &vsource = items_by_id[virtual_id_from];
		g_assert(vsource.get() != nullptr);

		if (!vsource->deps.contains(id_to)) {
			msg_debug_cache("add virtual %sdependency %s -> %s",
							hard ? "hard " : "",
							vsource->symbol.c_str(), to.data());
			vsource->deps.emplace(id_to, cache_dependency{dest.get(),
														  std::string(to),
														  virtual_id_from, hard, start});
		}
		else {
			msg_debug_cache("duplicate virtual dependency %s -> %s",
							vsource->symbol.c_str(), to.data());
		}
	}
}

auto symcache::break_dependency_cycles() -> void
{
	auto log_func = RSPAMD_LOG_FUNC;

	enum class color : std::uint8_t {
		grey,
		black,
	};
	/* Items not in the map are white (not visited yet) */
	ankerl::unordered_dense::map<int, color> colors;
	std::vector<std::pair<cache_item *, int>> back_edges;

	const auto visit = [&](cache_item *it, auto &&rec) -> void {
		colors[it->id] = color::grey;

		for (auto &[dep_id, dep]: it->deps) {
			auto *dit = dep.item;

			if (dit == nullptr) {
				continue;
			}

			auto found = colors.find(dit->id);

			if (found == colors.end()) {
				rec(dit, rec);
			}
			else if (found->second == color::grey) {
				msg_err_cache_lambda("cyclic dependency: %s depends on %s which (indirectly) depends on it; "
									 "the dependency %s -> %s is dropped",
									 it->symbol.c_str(), dit->symbol.c_str(),
									 it->symbol.c_str(), dit->symbol.c_str());
				back_edges.emplace_back(it, dep_id);
			}
		}

		colors[it->id] = color::black;
	};

	for (const auto &[_id, it]: items_by_id) {
		if (it->is_executable() && !colors.contains(it->id)) {
			visit(it.get(), visit);
		}
	}

	for (auto &[it, dep_id]: back_edges) {
		auto found = it->deps.find(dep_id);

		if (found != it->deps.end()) {
			it->input_dependency_invalid = true;

			if (found->second.item != nullptr) {
				found->second.item->rdeps.erase(it->id);
			}

			it->deps.erase(found);
		}
	}
}

auto symcache::compute_exec_plan() -> void
{
	auto log_func = RSPAMD_LOG_FUNC;
	/* Compute readiness independently of stage hoisting. Recompute on resort
	 * so newly registered producers cannot inherit an obsolete input plan. */
	ankerl::unordered_dense::set<int> inputs_done, inputs_path;
	const auto plan_inputs = [&](cache_item *item, auto &&self) -> unsigned int {
		if (inputs_done.contains(item->id)) {
			return item->effective_inputs;
		}

		if (!inputs_path.insert(item->id).second) {
			return RSPAMD_SYMCACHE_INPUT_EOM;
		}

		auto inputs = item->required_inputs;

		if (item->is_virtual()) {
			auto *parent = item->get_parent_mut(*this);
			inputs = parent ? self(parent, self) : RSPAMD_SYMCACHE_INPUT_EOM;
		}
		else {
			if (item->get_execution_flags() & SYMBOL_TYPE_MIME_ONLY) {
				inputs |= RSPAMD_SYMCACHE_INPUT_MIME;
			}

			if (item->input_dependency_invalid ||
				(item->type != symcache_item_type::FILTER && item->type != symcache_item_type::CONNFILTER &&
				 !(item->type == symcache_item_type::PREFILTER && item->replay_version != 0) &&
				 !item->terminal_observer) ||
				std::get<normal_item>(item->specific).has_conditions() ||
				(item->execution_parent &&
				 (item->execution_parent->input_dependency_invalid ||
				  std::get<normal_item>(item->execution_parent->specific).has_conditions()))) {
				inputs |= RSPAMD_SYMCACHE_INPUT_EOM;
			}

			for (const auto &[id, dep]: item->deps) {
				inputs |= dep.item ? self(dep.item, self) : RSPAMD_SYMCACHE_INPUT_EOM;
			}
		}

		inputs_path.erase(item->id);
		inputs_done.insert(item->id);
		item->effective_inputs = inputs;
		return inputs;
	};

	for (const auto &[id, item]: items_by_id) {
		plan_inputs(item.get(), plan_inputs);
	}

	/*
	 * Seed from the declared types and priorities. Items that already have a
	 * plan keep it: this function runs on every resort, so the symbols
	 * registered after the init (e.g. from maps) get their plan too, while the
	 * levels of the others stay as they were assigned at the init time
	 */
	for (const auto &[_id, it]: items_by_id) {
		if (it->planned) {
			continue;
		}

		it->planned = true;
		it->stage = declared_exec_stage(it->type);
		it->hoisted_by = nullptr;

		switch (it->stage) {
		case exec_stage::connfilters:
		case exec_stage::prefilters:
			it->level = it->priority;
			break;
		case exec_stage::postfilters:
		case exec_stage::idempotent:
			/* A higher priority runs later for these stages */
			it->level = -it->priority;
			break;
		case exec_stage::filters:
		default:
			/* Priority of filters is merely a soft ordering key */
			it->level = 0;
			break;
		}
	}

	/* True if (st1, l1) is executed before (st2, l2) */
	constexpr auto is_earlier = [](exec_stage st1, int l1, exec_stage st2, int l2) {
		return st1 < st2 || (st1 == st2 && l1 > l2);
	};

	/* Items on the current DFS path, to detect cycles */
	ankerl::unordered_dense::set<int> path;

	/*
	 * Push the (stage, level) of an item down to its dependencies: a dependency
	 * must run before the dependent, so it inherits the earliest position among
	 * all dependents. Every push moves an item strictly earlier, so the walk
	 * terminates.
	 */
	const auto propagate = [&](cache_item *it, auto &&rec) -> void {
		path.insert(it->id);

		for (auto &[_dep_id, dep]: it->deps) {
			auto *dit = dep.item;

			if (dit == nullptr || !dit->is_executable()) {
				continue;
			}

			if (path.contains(dit->id)) {
				msg_err_cache_lambda("cyclic dependency: %s depends on %s which (indirectly) depends on it",
									 it->symbol.c_str(), dit->symbol.c_str());
				continue;
			}

			if (is_earlier(it->stage, it->level, dit->stage, dit->level)) {
				auto *cause = it->hoisted_by ? it->hoisted_by : it;

				if (dit->stage != it->stage) {
					msg_info_cache_lambda("symbol %s (%s) is hoisted to the %s stage, level %d, "
										  "as %s depends on it",
										  dit->symbol.c_str(), item_type_to_str(dit->type),
										  exec_stage_to_str(it->stage), it->level,
										  cause->symbol.c_str());
				}
				else {
					msg_debug_cache_lambda("symbol %s is raised to level %d (from %d) at the %s stage, "
										   "as %s depends on it",
										   dit->symbol.c_str(), it->level, dit->level,
										   exec_stage_to_str(it->stage),
										   cause->symbol.c_str());
				}

				dit->stage = it->stage;
				dit->level = it->level;
				dit->hoisted_by = cause;
				rec(dit, rec);
			}
		}

		path.erase(it->id);
	};

	for (const auto &[_id, it]: items_by_id) {
		if (it->is_executable()) {
			propagate(it.get(), propagate);
		}
	}

	/* Virtual symbols are produced by their parents */
	for (const auto &[_id, it]: items_by_id) {
		if (it->is_virtual()) {
			const auto *parent = it->get_parent(*this);

			if (parent != nullptr) {
				it->stage = parent->stage;
				it->level = parent->level;
				it->hoisted_by = parent->hoisted_by;
			}
		}
	}
}

auto symcache::resort() -> void
{
	auto log_func = RSPAMD_LOG_FUNC;

	/* Plan the symbols registered since the last resort (a no-op for the rest) */
	compute_exec_plan();

	auto ord = std::make_shared<order_generation>(items_by_id.size(), cur_order_gen);

	/*
	 * All executable items are ordered together: by stage, then by level, then
	 * topologically (dependencies first), then by the soft ordering keys
	 */
	total_hits = 0;

	for (const auto *vec: {&connfilters, &prefilters, &filters, &postfilters, &idempotent}) {
		for (auto &it: *vec) {
			if (it) {
				if (it->stage == exec_stage::none) {
					/* Must not happen: every executable item is planned above */
					msg_err_cache("internal error: symbol %s (%s) has no execution stage; use the declared one",
								  it->symbol.c_str(), it->get_type_str());
					it->stage = declared_exec_stage(it->type);
				}

				total_hits += it->st->total_hits;
				/* Unmask topological order */
				it->order = 0;
				ord->d.emplace_back(it->getptr());
			}
		}
	}

	enum class tsort_mask {
		PERM,
		TEMP
	};

	constexpr auto tsort_unmask = [](cache_item *it) -> auto {
		return (it->order & ~((1u << 31) | (1u << 30)));
	};

	/* Recursive topological sort helper */
	const auto tsort_visit = [&](cache_item *it, unsigned cur_order, auto &&rec) {
		constexpr auto tsort_mark = [](cache_item *it, tsort_mask how) {
			switch (how) {
			case tsort_mask::PERM:
				it->order |= (1u << 31);
				break;
			case tsort_mask::TEMP:
				it->order |= (1u << 30);
				break;
			}
		};
		constexpr auto tsort_is_marked = [](cache_item *it, tsort_mask how) {
			switch (how) {
			case tsort_mask::PERM:
				return (it->order & (1u << 31));
			case tsort_mask::TEMP:
				return (it->order & (1u << 30));
			}

			return 100500u; /* Because fuck compilers, that's why */
		};

		if (tsort_is_marked(it, tsort_mask::PERM)) {
			if (cur_order > tsort_unmask(it)) {
				/* Need to recalculate the whole chain */
				it->order = cur_order; /* That also removes all masking */
			}
			else {
				/* We are fine, stop DFS */
				return;
			}
		}
		else if (tsort_is_marked(it, tsort_mask::TEMP)) {
			msg_err_cache_lambda("cyclic dependencies found when checking '%s'!",
								 it->symbol.c_str());
			return;
		}

		tsort_mark(it, tsort_mask::TEMP);
		msg_debug_cache_lambda("visiting node: %s (%d)", it->symbol.c_str(), cur_order);

		for (const auto &[id, dep]: it->deps) {
			msg_debug_cache_lambda("visiting dep: %s (%d)", dep.item->symbol.c_str(), cur_order + 1);
			rec(dep.item, cur_order + 1, rec);
		}

		it->order = cur_order;
		tsort_mark(it, tsort_mask::PERM);
	};
	/*
	 * Topological sort
	 */
	auto used_items = ord->d.size();
	msg_debug_cache("topologically sort %z executable items", used_items);

	for (const auto &it: ord->d) {
		if (it->order == 0) {
			tsort_visit(it.get(), 0, tsort_visit);
		}
	}


	/* Main sorting comparator */
	constexpr auto score_functor = [](auto w, auto f, auto t) -> auto {
		auto time_alpha = 1.0, weight_alpha = 0.1, freq_alpha = 0.01;

		return ((w > 0.0 ? w : weight_alpha) * (f > 0.0 ? f : freq_alpha) /
				(t > time_alpha ? t : time_alpha));
	};

	auto cache_order_cmp = [&](const auto &it1, const auto &it2) -> bool {
		/* Stage, then level: this is what the runtime relies on */
		if (it1->stage != it2->stage) {
			return it1->stage < it2->stage;
		}

		if (it1->level != it2->level) {
			return it1->level > it2->level;
		}

		/* Inside a bucket: dependencies go first */
		auto topo1 = tsort_unmask(it1.get()), topo2 = tsort_unmask(it2.get());

		if (topo1 != topo2) {
			return topo1 > topo2;
		}

		if (it1->stage != exec_stage::filters) {
			/* Pre/postfilters keep the registration order, as they always did */
			return it1->id < it2->id;
		}

		/* Filters: soft priority, augmentations and the runtime statistics */
		constexpr const auto priority_mult = 1e6,
							 augmentations1_mult = 1e5;
		auto w1 = it1->priority * priority_mult,
			 w2 = it2->priority * priority_mult;

		w1 += it1->get_augmentation_weight() * augmentations1_mult;
		w2 += it2->get_augmentation_weight() * augmentations1_mult;

		auto avg_freq = ((double) total_hits / used_items);
		auto avg_weight = (total_weight / used_items);
		auto f1 = (double) it1->st->total_hits / avg_freq;
		auto f2 = (double) it2->st->total_hits / avg_freq;
		auto weight1 = std::fabs(it1->st->weight) / avg_weight;
		auto weight2 = std::fabs(it2->st->weight) / avg_weight;
		auto t1 = it1->st->avg_time;
		auto t2 = it2->st->avg_time;
		w1 += score_functor(weight1, f1, t1);
		w2 += score_functor(weight2, f2, t2);

		return w1 > w2;
	};

	std::stable_sort(std::begin(ord->d), std::end(ord->d), cache_order_cmp);

	/* Group the sorted executable items into (stage, level) buckets */
	for (auto &range: ord->stage_buckets) {
		range = {order_generation::no_bucket, order_generation::no_bucket};
	}

	for (const auto [i, it]: rspamd::enumerate(ord->d)) {
		if (ord->buckets.empty() ||
			ord->buckets.back().stage != it->stage ||
			ord->buckets.back().level != it->level) {
			ord->buckets.push_back(exec_bucket{it->stage, it->level, (unsigned int) i, 0});

			auto &range = ord->stage_buckets[static_cast<unsigned int>(it->stage)];

			if (range.first == order_generation::no_bucket) {
				range.first = ord->buckets.size() - 1;
			}

			range.second = ord->buckets.size();
		}

		ord->buckets.back().count++;
		ord->item_bucket.push_back(ord->buckets.size() - 1);
	}

	for (auto &range: ord->stage_buckets) {
		if (range.first == order_generation::no_bucket) {
			/* No items at this stage */
			range = {0, 0};
		}
	}

	for (const auto &bucket: ord->buckets) {
		msg_debug_cache("bucket: stage %s, level %d, %d items starting from %s",
						exec_stage_to_str(bucket.stage), bucket.level, (int) bucket.count,
						ord->d[bucket.first]->symbol.c_str());
	}

	/*
	 * Composites and classifiers are not executed by the runtime, but they need
	 * dynamic items to track whether they have been checked or disabled
	 */
	const auto append_items_vec = [&](const auto &vec, auto &out, const char *what) {
		msg_debug_cache_lambda("append %d items; type = %s", (int) vec.size(), what);
		for (const auto &it: vec) {
			if (it) {
				out.emplace_back(it->getptr());
				ord->item_bucket.push_back(order_generation::no_bucket);
			}
		}
	};

	append_items_vec(composites, ord->d, "composites");
	append_items_vec(classifiers, ord->d, "classifiers");

	/* After sorting is done, we can assign all elements in the by_symbol hash */
	for (const auto [i, it]: rspamd::enumerate(ord->d)) {
		ord->by_symbol.emplace(it->get_name(), i);
		ord->by_cache_id[it->id] = i;
	}
	/* Finally set the current order */
	std::swap(ord, items_by_order);

	/* Cover the symbols registered after init (cheap and idempotent) */
	if (profiled_resolved) {
		resolve_profiled(false);
	}
}

auto symcache::add_symbol_with_callback(std::string_view name,
										int priority,
										symbol_func_t func,
										void *user_data,
										int flags_and_type) -> int
{
	auto real_type_pair_maybe = item_type_from_c(flags_and_type);

	if (!real_type_pair_maybe.has_value()) {
		msg_err_cache("incompatible flags when adding %s: %s", name.data(),
					  real_type_pair_maybe.error().c_str());
		return -1;
	}

	auto real_type_pair = real_type_pair_maybe.value();

	if (real_type_pair.first != symcache_item_type::FILTER) {
		real_type_pair.second |= SYMBOL_TYPE_NOSTAT;
	}
	if (real_type_pair.second & (SYMBOL_TYPE_GHOST | SYMBOL_TYPE_CALLBACK)) {
		real_type_pair.second |= SYMBOL_TYPE_NOSTAT;
	}

	if (real_type_pair.first == symcache_item_type::VIRTUAL) {
		msg_err_cache("trying to add virtual symbol %s as real (no parent)", name.data());
		return -1;
	}

	std::string static_string_name;

	if (name.empty()) {
		static_string_name = fmt::format("AUTO_{}_{}", (void *) func, user_data);
		msg_warn_cache("trying to add an empty symbol name, convert it to %s",
					   static_string_name.c_str());
	}
	else {
		static_string_name = name;
	}

	if ((real_type_pair.second & SYMBOL_TYPE_FINE) && priority == 0) {
		/* Adjust priority for negative weighted symbols */
		priority = 1;
	}

	if (items_by_symbol.contains(static_string_name)) {
		msg_err_cache("duplicate symbol name: %s", static_string_name.data());
		return -1;
	}

	auto id = items_by_id.size();

	auto item = cache_item::create_with_function(static_pool, id,
												 std::move(static_string_name),
												 priority, func, user_data,
												 real_type_pair.first, real_type_pair.second);

	auto *raw_item = item.get();
	items_by_symbol.emplace(item->get_name(), item.get());
	get_item_specific_vector(*item).push_back(item.get());
	items_by_id.emplace(id, std::move(item));// Takes ownership

	if (!(real_type_pair.second & SYMBOL_TYPE_NOSTAT)) {
		cksum = t1ha(name.data(), name.size(), cksum);
		stats_symbols_count++;
	}

	apply_pending_settings(raw_item);

	return id;
}

auto symcache::add_virtual_symbol(std::string_view name, int parent_id, int flags_and_type) -> int
{
	if (name.empty()) {
		msg_err_cache("cannot register a virtual symbol with no name; qed");
		return -1;
	}

	auto real_type_pair_maybe = item_type_from_c(flags_and_type);

	if (!real_type_pair_maybe.has_value()) {
		msg_err_cache("incompatible flags when adding %s: %s", name.data(),
					  real_type_pair_maybe.error().c_str());
		return -1;
	}

	auto real_type_pair = real_type_pair_maybe.value();

	if (items_by_symbol.contains(name)) {
		msg_err_cache("duplicate symbol name: %s", name.data());
		return -1;
	}

	if (items_by_id.size() < parent_id) {
		msg_err_cache("parent id %d is out of bounds for virtual symbol %s", parent_id, name.data());
		return -1;
	}

	auto id = items_by_id.size();

	auto item = cache_item::create_with_virtual(static_pool,
												id,
												std::string{name},
												parent_id, real_type_pair.first, real_type_pair.second);
	auto *raw_item = item.get();
	const auto &parent = items_by_id[parent_id].get();
	parent->add_child(item.get());
	items_by_symbol.emplace(item->get_name(), item.get());
	get_item_specific_vector(*item).push_back(item.get());
	items_by_id.emplace(id, std::move(item));// Takes ownership

	apply_pending_settings(raw_item);

	return id;
}

auto symcache::set_peak_cb(int cbref) -> void
{
	if (peak_cb != -1) {
		luaL_unref(L, LUA_REGISTRYINDEX, peak_cb);
	}

	peak_cb = cbref;
	msg_info_cache("registered peak callback");
}

auto symcache::add_delayed_condition(std::string_view sym, int cbref) -> void
{
	delayed_conditions->emplace_back(sym, cbref, (lua_State *) cfg->lua_state);
}

auto symcache::validate(bool strict) -> bool
{
	total_weight = 1.0;

	for (auto &pair: items_by_symbol) {
		auto &item = pair.second;
		auto skipped = item->st->weight != 0;

		if (item->is_scoreable() && g_hash_table_lookup(cfg->symbols, item->symbol.c_str()) == nullptr) {
			if (!std::isnan(cfg->unknown_weight)) {
				item->st->weight = cfg->unknown_weight;
				auto *s = rspamd_mempool_alloc0_type(static_pool,
													 struct rspamd_symbol);
				/* Legit as we actually never modify this data */
				s->name = (char *) item->symbol.c_str();
				s->weight_ptr = &item->st->weight;
				g_hash_table_insert(cfg->symbols, (void *) s->name, (void *) s);

				msg_info_cache("adding unknown symbol %s with weight: %.2f",
							   item->symbol.c_str(), cfg->unknown_weight);
				skipped = false;
			}
			else {
				/* No `unknown weight`, no static score, and no dynamic score */
				skipped = true;
			}
		}
		else {
			/* We have a score, so we are not skipped */
			skipped = false;
		}

		if (skipped) {
			if (!(item->flags & SYMBOL_TYPE_SKIPPED)) {
				item->flags |= SYMBOL_TYPE_SKIPPED;
				msg_warn_cache("symbol %s has no score registered, skip its check",
							   item->symbol.c_str());
			}
		}

		if (item->st->weight < 0 && item->priority == 0) {
			item->priority++;
		}

		/*
		 * Mark symbols with negative weight as FINE, so they are not skipped
		 * when reject threshold is reached. This ensures whitelist symbols
		 * always have a chance to execute.
		 */
		if (item->st->weight < 0 && !(item->flags & SYMBOL_TYPE_FINE)) {
			item->flags |= SYMBOL_TYPE_FINE;
			msg_debug_cache("symbol %s has negative weight (%.2f), marking as FINE",
							item->symbol.c_str(), item->st->weight);
		}

		if (item->is_virtual()) {
			if (!(item->flags & SYMBOL_TYPE_GHOST)) {
				auto *parent = const_cast<cache_item *>(item->get_parent(*this));

				if (parent == nullptr) {
					item->resolve_parent(*this);
					parent = const_cast<cache_item *>(item->get_parent(*this));
				}

				if (::fabs(parent->st->weight) < ::fabs(item->st->weight)) {
					parent->st->weight = item->st->weight;
				}

				auto p1 = ::abs(item->priority);
				auto p2 = ::abs(parent->priority);

				if (p1 != p2) {
					parent->priority = MAX(p1, p2);
					item->priority = parent->priority;
				}
			}
		}

		total_weight += fabs(item->st->weight);
	}

	/*
	 * Propagate SYMBOL_TYPE_FINE between virtual symbols and their parents until a fixed point.
	 * This avoids order-dependent results when iterating items_by_symbol.
	 */
	bool fine_changed;
	do {
		fine_changed = false;
		for (auto &pair: items_by_symbol) {
			auto &item = pair.second;
			if (item->is_virtual() && !(item->flags & SYMBOL_TYPE_GHOST)) {
				auto *parent = const_cast<cache_item *>(item->get_parent(*this));

				if (parent == nullptr) {
					item->resolve_parent(*this);
					parent = const_cast<cache_item *>(item->get_parent(*this));
				}

				if ((item->flags & SYMBOL_TYPE_FINE) && !(parent->flags & SYMBOL_TYPE_FINE)) {
					parent->flags |= SYMBOL_TYPE_FINE;
					fine_changed = true;
				}
				else if ((parent->flags & SYMBOL_TYPE_FINE) && !(item->flags & SYMBOL_TYPE_FINE)) {
					item->flags |= SYMBOL_TYPE_FINE;
					fine_changed = true;
				}
			}
		}
	} while (fine_changed);

	/* Now check each metric item and find corresponding symbol in a cache */
	auto ret = true;
	GHashTableIter it;
	void *k, *v;
	g_hash_table_iter_init(&it, cfg->symbols);

	while (g_hash_table_iter_next(&it, &k, &v)) {
		auto ignore_symbol = false;
		auto sym_def = (struct rspamd_symbol *) v;

		if (sym_def && (sym_def->flags &
						(RSPAMD_SYMBOL_FLAG_IGNORE_METRIC | RSPAMD_SYMBOL_FLAG_DISABLED))) {
			ignore_symbol = true;
		}

		if (!ignore_symbol) {
			if (!items_by_symbol.contains((const char *) k)) {
				msg_debug_cache(
					"symbol '%s' has its score defined but there is no "
					"corresponding rule registered",
					k);
			}
		}
		else if (sym_def->flags & RSPAMD_SYMBOL_FLAG_DISABLED) {
			auto item = get_item_by_name_mut((const char *) k, false);

			if (item) {
				item->internal_flags &= ~cache_item::bit_enabled;
			}
		}
	}

	return ret;
}

auto symcache::counters() const -> ucl_object_t *
{
	auto *top = ucl_object_typed_new(UCL_ARRAY);
	constexpr const auto round_float = [](const auto x, const int digits) -> auto {
		const auto power10 = ::pow(10, digits);
		return (::round(x * power10) / power10);
	};

	for (auto &pair: items_by_symbol) {
		auto &item = pair.second;
		auto symbol = pair.first;

		auto *obj = ucl_object_typed_new(UCL_OBJECT);
		ucl_object_insert_key(obj, ucl_object_fromlstring(symbol.data(), symbol.size()),
							  "symbol", 0, false);

		if (item->is_virtual()) {
			if (!(item->flags & SYMBOL_TYPE_GHOST)) {
				const auto *parent = item->get_parent(*this);
				ucl_object_insert_key(obj,
									  ucl_object_fromdouble(round_float(item->st->weight, 3)),
									  "weight", 0, false);
				ucl_object_insert_key(obj,
									  ucl_object_fromdouble(round_float(parent->st->avg_frequency, 6)),
									  "frequency", 0, false);
				ucl_object_insert_key(obj,
									  ucl_object_fromdouble(round_float(::sqrt(parent->st->stddev_frequency), 6)),
									  "frequency_stddev", 0, false);
				ucl_object_insert_key(obj,
									  ucl_object_fromint(parent->st->total_hits),
									  "hits", 0, false);
				ucl_object_insert_key(obj,
									  ucl_object_fromdouble(round_float(parent->st->avg_time, 3)),
									  "time", 0, false);
			}
			else {
				ucl_object_insert_key(obj,
									  ucl_object_fromdouble(round_float(item->st->weight, 3)),
									  "weight", 0, false);
				ucl_object_insert_key(obj,
									  ucl_object_fromdouble(0.0),
									  "frequency", 0, false);
				ucl_object_insert_key(obj,
									  ucl_object_fromdouble(0.0),
									  "frequency_stddev", 0, false);
				ucl_object_insert_key(obj,
									  ucl_object_fromdouble(0.0),
									  "hits", 0, false);
				ucl_object_insert_key(obj,
									  ucl_object_fromdouble(0.0),
									  "time", 0, false);
			}
		}
		else {
			ucl_object_insert_key(obj,
								  ucl_object_fromdouble(round_float(item->st->weight, 3)),
								  "weight", 0, false);
			ucl_object_insert_key(obj,
								  ucl_object_fromdouble(round_float(item->st->avg_frequency, 6)),
								  "frequency", 0, false);
			ucl_object_insert_key(obj,
								  ucl_object_fromdouble(round_float(::sqrt(item->st->stddev_frequency), 6)),
								  "frequency_stddev", 0, false);
			ucl_object_insert_key(obj,
								  ucl_object_fromint(item->st->total_hits),
								  "hits", 0, false);
			ucl_object_insert_key(obj,
								  ucl_object_fromdouble(round_float(item->st->avg_time, 3)),
								  "time", 0, false);
		}

		ucl_array_append(top, obj);
	}

	return top;
}

auto symcache::periodic_resort(struct ev_loop *ev_loop, double cur_time, double last_resort) -> void
{
	for (const auto &item: filters) {

		if (item->update_counters_check_peak(L, ev_loop, cur_time, last_resort)) {
			auto cur_value = (item->st->total_hits - item->last_count) /
							 (cur_time - last_resort);
			auto cur_err = (item->st->avg_frequency - cur_value);
			cur_err *= cur_err;
			msg_debug_cache("peak found for %s is %.2f, avg: %.2f, "
							"stddev: %.2f, error: %.2f, peaks: %d",
							item->symbol.c_str(), cur_value,
							item->st->avg_frequency,
							item->st->stddev_frequency,
							cur_err,
							item->frequency_peaks);

			if (peak_cb != -1) {
				struct ev_loop **pbase;

				lua_rawgeti(L, LUA_REGISTRYINDEX, peak_cb);
				pbase = (struct ev_loop **) lua_newuserdata(L, sizeof(*pbase));
				*pbase = ev_loop;
				rspamd_lua_setclass(L, rspamd_ev_base_classname, -1);
				lua_pushlstring(L, item->symbol.c_str(), item->symbol.size());
				lua_pushnumber(L, item->st->avg_frequency);
				lua_pushnumber(L, ::sqrt(item->st->stddev_frequency));
				lua_pushnumber(L, cur_value);
				lua_pushnumber(L, cur_err);

				if (lua_pcall(L, 6, 0, 0) != 0) {
					msg_info_cache("call to peak function for %s failed: %s",
								   item->symbol.c_str(), lua_tostring(L, -1));
					lua_pop(L, 1);
				}
			}
		}
	}
}

symcache::~symcache()
{
	if (peak_cb != -1) {
		luaL_unref(L, LUA_REGISTRYINDEX, peak_cb);
	}
}

auto symcache::maybe_resort() -> bool
{
	if (items_by_order->generation_id != cur_order_gen) {
		/*
		 * Cache has been modified, need to resort it
		 */
		msg_info_cache("symbols cache has been modified since last check:"
					   " old id: %ud, new id: %ud",
					   items_by_order->generation_id, cur_order_gen);
		resort();

		return true;
	}

	return false;
}

auto symcache::resolve_profiled_symbol(std::string_view name) -> bool
{
	/* The const version also resolves the parent of a virtual symbol */
	auto *item = const_cast<cache_item *>(get_item_by_name(name, true));

	if (item == nullptr || item->is_virtual() ||
		item->type == symcache_item_type::COMPOSITE ||
		item->type == symcache_item_type::CLASSIFIER) {
		return false;
	}

	/* A check with parts is one entry of the profile: a part selects all of it */
	if (item->execution_parent != nullptr) {
		item = item->execution_parent;
	}

	if (!(item->internal_flags & cache_item::bit_profiled)) {
		item->internal_flags |= cache_item::bit_profiled;
		profiled_items++;
	}

	/*
	 * The work of such a check is done by its parts, so they are timed with it.
	 * This is repeated for a check that is already selected, as a part can be
	 * registered after it
	 */
	for (auto *part: item->execution_children) {
		part->internal_flags |= cache_item::bit_profiled;
	}

	return true;
}

auto symcache::resolve_profiled_group(std::string_view name) -> bool
{
	if (cfg->groups == nullptr) {
		return false;
	}

	std::string group_name{name};
	/*
	 * A symbol is listed in the `symbols` table of every group it belongs to
	 * (the main one and the secondary ones), so this covers all of them
	 */
	auto *gr = (struct rspamd_symbols_group *) g_hash_table_lookup(cfg->groups, group_name.c_str());

	if (gr == nullptr || gr->symbols == nullptr) {
		return false;
	}

	auto found = false;
	GHashTableIter it;
	gpointer k, v;

	g_hash_table_iter_init(&it, gr->symbols);

	while (g_hash_table_iter_next(&it, &k, &v)) {
		if (resolve_profiled_symbol((const char *) k)) {
			found = true;
		}
	}

	return found;
}

auto symcache::resolve_profiled(bool log_unresolved) -> void
{
	if (profiled_symbols.empty() && profiled_groups.empty()) {
		return;
	}

	for (const auto &gr: profiled_groups) {
		if (!resolve_profiled_group(gr) && log_unresolved) {
			msg_warn_cache("profiled group %s has no executable symbols", gr.c_str());
		}
	}

	for (const auto &sym: profiled_symbols) {
		if (!resolve_profiled_symbol(sym) && log_unresolved) {
			msg_warn_cache("profiled symbol %s is not an executable symbol", sym.c_str());
		}
	}

	if (log_unresolved) {
		msg_info_cache("%ud symbols are selected for precise profiling", profiled_items);
	}
}

auto symcache::add_profiled_symbol(std::string_view name) -> void
{
	auto [_it, inserted] = profiled_symbols.emplace(name);

	if (inserted && profiled_resolved) {
		if (!resolve_profiled_symbol(name)) {
			msg_warn_cache("profiled symbol %s is not an executable symbol",
						   std::string(name).c_str());
		}
	}
}

auto symcache::add_profiled_group(std::string_view name) -> void
{
	auto [_it, inserted] = profiled_groups.emplace(name);

	if (inserted && profiled_resolved) {
		if (!resolve_profiled_group(name)) {
			msg_warn_cache("profiled group %s has no executable symbols",
						   std::string(name).c_str());
		}
	}
}

auto symcache::get_item_specific_vector(const cache_item &it) -> symcache::items_ptr_vec &
{
	switch (it.get_type()) {
	case symcache_item_type::CONNFILTER:
		return connfilters;
	case symcache_item_type::FILTER:
		return filters;
	case symcache_item_type::IDEMPOTENT:
		return idempotent;
	case symcache_item_type::PREFILTER:
		return prefilters;
	case symcache_item_type::POSTFILTER:
		return postfilters;
	case symcache_item_type::COMPOSITE:
		return composites;
	case symcache_item_type::CLASSIFIER:
		return classifiers;
	case symcache_item_type::VIRTUAL:
		return virtual_symbols;
	}

	RSPAMD_UNREACHABLE;
}

auto symcache::process_settings_elt(struct rspamd_config_settings_elt *elt) -> void
{

	auto id = elt->id;

	if (elt->symbols_disabled) {
		/* Process denied symbols */
		ucl_object_iter_t iter = nullptr;
		const ucl_object_t *cur;

		while ((cur = ucl_object_iterate(elt->symbols_disabled, &iter, true)) != NULL) {
			const auto *sym = ucl_object_key(cur);
			auto *item = get_item_by_name_mut(sym, false);

			if (item != nullptr) {
				if (item->is_virtual()) {
					/*
					 * Virtual symbols are special:
					 * we ignore them in symcache but prevent them from being
					 * inserted.
					 */
					item->forbidden_ids.add_id(id);
					msg_debug_cache("deny virtual symbol %s for settings %ud (%s); "
									"parent can still be executed",
									sym, id, elt->name);
				}
				else {
					/* Normal symbol, disable it */
					item->forbidden_ids.add_id(id);
					msg_debug_cache("deny symbol %s for settings %ud (%s)",
									sym, id, elt->name);
				}
			}
			else {
				pending_settings_ops[sym].push_back({elt, false});
				msg_debug_cache("pending disable for unknown symbol %s in settings %ud (%s)",
								sym, id, elt->name);
			}
		}
	}

	if (elt->symbols_enabled) {
		ucl_object_iter_t iter = nullptr;
		const ucl_object_t *cur;

		while ((cur = ucl_object_iterate(elt->symbols_enabled, &iter, true)) != nullptr) {
			/* Here, we resolve parent and explicitly allow it */
			const auto *sym = ucl_object_key(cur);

			auto *item = get_item_by_name_mut(sym, false);

			if (item != nullptr) {
				if (item->is_virtual()) {
					auto *parent = get_item_by_name_mut(sym, true);

					if (parent) {
						if (elt->symbols_disabled &&
							ucl_object_lookup(elt->symbols_disabled, parent->symbol.data())) {
							msg_err_cache("conflict in %s: cannot enable disabled symbol %s, "
										  "wanted to enable symbol %s",
										  elt->name, parent->symbol.data(), sym);
							continue;
						}

						parent->exec_only_ids.add_id(id);
						msg_debug_cache("allow just execution of symbol %s for settings %ud (%s)",
										parent->symbol.data(), id, elt->name);
					}
				}

				item->allowed_ids.add_id(id);
				msg_debug_cache("allow execution of symbol %s for settings %ud (%s)",
								sym, id, elt->name);
			}
			else {
				pending_settings_ops[sym].push_back({elt, true});
				msg_debug_cache("pending enable for unknown symbol %s in settings %ud (%s)",
								sym, id, elt->name);
			}
		}
	}
}

auto symcache::apply_pending_settings(cache_item *item) -> void
{
	auto it = pending_settings_ops.find(std::string(item->get_name()));
	if (it == pending_settings_ops.end()) {
		return;
	}

	auto log_func = RSPAMD_LOG_FUNC;

	for (const auto &op: it->second) {
		auto id = op.elt->id;

		if (op.is_enabled) {
			if (item->is_virtual()) {
				auto *parent = get_item_by_name_mut(item->get_name(), true);

				if (parent) {
					if (op.elt->symbols_disabled &&
						ucl_object_lookup(op.elt->symbols_disabled, parent->symbol.data())) {
						msg_err_cache_lambda("conflict in %s: cannot enable disabled symbol %s, "
											 "wanted to enable symbol %s",
											 op.elt->name, parent->symbol.data(), item->get_name().data());
						continue;
					}

					parent->exec_only_ids.add_id(id);
					msg_debug_cache_lambda("allow just execution of symbol %s for settings %ud (%s) (deferred)",
										   parent->symbol.data(), id, op.elt->name);
				}
			}

			item->allowed_ids.add_id(id);
			msg_debug_cache_lambda("allow execution of symbol %s for settings %ud (%s) (deferred)",
								   item->get_name().data(), id, op.elt->name);
		}
		else {
			item->forbidden_ids.add_id(id);
			if (item->is_virtual()) {
				msg_debug_cache_lambda("deny virtual symbol %s for settings %ud (%s) (deferred); "
									   "parent can still be executed",
									   item->get_name().data(), id, op.elt->name);
			}
			else {
				msg_debug_cache_lambda("deny symbol %s for settings %ud (%s) (deferred)",
									   item->get_name().data(), id, op.elt->name);
			}
		}
	}

	pending_settings_ops.erase(it);
}

auto symcache::get_max_timeout(std::vector<std::pair<double, const cache_item *>> &elts) -> double
{
	auto accumulated_timeout = 0.0;
	auto log_func = RSPAMD_LOG_FUNC;
	ankerl::unordered_dense::set<const cache_item *> seen_items;

	/* E.g. called before init: then merely the declared types are used */
	compute_exec_plan();

	auto get_item_timeout = [](const cache_item *it) {
		return it->get_numeric_augmentation("timeout").value_or(0.0);
	};

	/*
	 * Returns the timeout of an item plus the longest chain of its dependencies
	 * that run in the same bucket (the same stage and level): those run
	 * sequentially, while dependencies from the earlier buckets are accounted
	 * in their own buckets.
	 * This function might have O(N^2) complexity if all symbols are in a single
	 * dependencies chain. But it is not the case in practice
	 */
	/* Items on the current traversal path: cycles are broken at init, this is a safety net */
	ankerl::unordered_dense::set<int> path;

	auto get_chain_timeout = [&](const cache_item *it, auto self) -> double {
		auto own_timeout = get_item_timeout(it);
		auto max_child_timeout = 0.0;

		path.insert(it->id);

		for (const auto &[id, dep]: it->deps) {
			if (dep.item == nullptr || dep.item->stage != it->stage || dep.item->level != it->level) {
				continue;
			}

			if (path.contains(dep.item->id)) {
				msg_err_cache_lambda("cyclic dependency %s -> %s when computing timeouts; ignore it",
									 it->symbol.c_str(), dep.item->symbol.c_str());
				continue;
			}

			auto cld_timeout = self(dep.item, self);

			if (cld_timeout > max_child_timeout) {
				max_child_timeout = cld_timeout;
			}
		}

		path.erase(it->id);

		return own_timeout + max_child_timeout;
	};

	/* Buckets run sequentially, items inside a bucket run concurrently */
	std::vector<const cache_item *> items;
	items.reserve(items_by_id.size());

	for (const auto &[_id, it]: items_by_id) {
		if (it->is_executable()) {
			items.push_back(it.get());
		}
	}

	std::sort(std::begin(items), std::end(items), [](const auto *it1, const auto *it2) {
		if (it1->stage != it2->stage) {
			return it1->stage < it2->stage;
		}

		if (it1->level != it2->level) {
			return it1->level > it2->level;
		}

		return it1->id < it2->id;
	});

	std::array<double, exec_stages_count> stage_timeouts{};

	for (auto i = 0ul; i < items.size();) {
		const auto stage = items[i]->stage;
		const auto level = items[i]->level;
		auto max_timeout = 0.0;
		const cache_item *max_elt = nullptr;

		for (; i < items.size() && items[i]->stage == stage && items[i]->level == level; i++) {
			auto timeout = get_chain_timeout(items[i], get_chain_timeout);

			if (timeout > 0 && !seen_items.contains(items[i])) {
				elts.emplace_back(timeout, items[i]);
				seen_items.insert(items[i]);
			}

			if (timeout > max_timeout) {
				max_timeout = timeout;
				max_elt = items[i];
			}
		}

		if (max_elt != nullptr) {
			accumulated_timeout += max_timeout;
			stage_timeouts[static_cast<unsigned int>(stage)] += max_timeout;

			msg_debug_cache_lambda("added %.2f to the timeout (%.2f) for the stage %s, level %d; "
								   "symbol: %s",
								   max_timeout, accumulated_timeout, exec_stage_to_str(stage), level,
								   max_elt->symbol.c_str());
		}
	}

	/* Sort in decreasing order by timeout */
	std::stable_sort(std::begin(elts), std::end(elts),
					 [](const auto &p1, const auto &p2) {
						 return p1.first > p2.first;
					 });

	msg_debug_cache("overall cache timeout: %.2f, %.2f from connfilters, %.2f from prefilters,"
					" %.2f from postfilters, %.2f from idempotent filters,"
					" %.2f from normal filters",
					accumulated_timeout,
					stage_timeouts[static_cast<unsigned int>(exec_stage::connfilters)],
					stage_timeouts[static_cast<unsigned int>(exec_stage::prefilters)],
					stage_timeouts[static_cast<unsigned int>(exec_stage::postfilters)],
					stage_timeouts[static_cast<unsigned int>(exec_stage::idempotent)],
					stage_timeouts[static_cast<unsigned int>(exec_stage::filters)]);

	return accumulated_timeout;
}

}// namespace rspamd::symcache
