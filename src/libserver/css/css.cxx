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

#include "css.hxx"
#include "contrib/ankerl/unordered_dense.h"
#include "libutil/cxx/mempool_allowance.hxx"
#include "css_parser.hxx"
#include "libserver/html/html_tag.hxx"
#include "libserver/html/html_block.hxx"

#include <algorithm>
#include <optional>
#include <vector>

/* Keep unit tests implementation here (it'll possibly be moved outside one day) */
#define DOCTEST_CONFIG_IMPLEMENTATION_IN_DLL
#define DOCTEST_CONFIG_IMPLEMENT
#include "doctest/doctest.h"

namespace rspamd::css {

INIT_LOG_MODULE_PUBLIC(css);

class css_style_sheet::impl {
public:
	struct selector_entry {
		std::unique_ptr<css_selector> selector;
		/* Index in `blocks`, the same for all selectors of one rule */
		unsigned block;
		/* Source order: at equal specificity a later rule wins */
		unsigned order;
		std::uint64_t specificity;
		/* The views the rule belongs to, see css_media_view */
		std::uint8_t media;
	};
	using selectors_bucket = std::vector<selector_entry>;
	/*
	 * Selectors are indexed by the most specific simple selector of their
	 * subject compound; the rest of the selector (other parts of the
	 * compound, ancestors and siblings) is evaluated against the tag tree
	 * on lookup
	 */
	using selectors_hash = ankerl::unordered_dense::map<css_simple_selector, selectors_bucket>;
	selectors_hash tags_selectors;
	selectors_hash class_selectors;
	selectors_hash id_selectors;
	selectors_bucket universal_selectors;
	/*
	 * The declarations of a rule and what they compile to: that depends on
	 * nothing else, so they are compiled once, when some tag needs them
	 */
	struct rule_block {
		css_declarations_block_ptr decls;
		std::optional<html::html_block> compiled;

		auto get() -> const html::html_block &
		{
			if (!compiled) {
				html::html_block block{};

				decls->compile_into(block);
				compiled = block;
			}

			return *compiled;
		}
	};
	std::vector<rule_block> blocks;
	unsigned next_order = 0;
	/* The screen views that some rule of a media query belongs to */
	std::uint8_t conditional_views = 0;
	/* Scratch space for the lookup, kept to avoid an allocation per tag */
	std::vector<const selector_entry *> matched;
	ankerl::unordered_dense::set<const selectors_bucket *> visited_classes;
	css_match_budget match_budget;
	/* What is left for this document and the next ones of the same message */
	mempool_allowance task_allowance;

	explicit impl(rspamd_mempool_t *pool)
		: task_allowance(pool, "css_match_allowance", css_match_budget::max_task_work)
	{
		match_budget.remaining = std::clamp(task_allowance.remaining(),
											css_match_budget::min_work, css_match_budget::max_work);
	}

	/*
	 * Bound index storage and per-element cascade scratch space. The
	 * shared work budget separately bounds matching across all elements.
	 */
	static constexpr unsigned max_selectors = 4096;
};

css_style_sheet::css_style_sheet(rspamd_mempool_t *pool)
	: pool(pool), pimpl(new impl(pool))
{
}
css_style_sheet::~css_style_sheet()
{
}

auto css_style_sheet::conditional_views() const -> std::uint8_t
{
	return pimpl->conditional_views;
}

auto css_style_sheet::add_selector_rule(std::unique_ptr<css_selector> &&selector,
										css_declarations_block_ptr decls,
										std::uint8_t media) -> void
{
	if (pimpl->next_order >= impl::max_selectors || (media & css_media_all) == 0) {
		return;
	}

	if (!(media & css_media_bit(css_media_view::base))) {
		pimpl->conditional_views |= media & css_media_screens;
	}

	const auto &key = selector->key();
	impl::selectors_bucket *bucket = nullptr;

	switch (key.type) {
	case css_simple_selector::selector_type::SELECTOR_ALL:
		bucket = &pimpl->universal_selectors;
		break;
	case css_simple_selector::selector_type::SELECTOR_CLASS:
		bucket = &pimpl->class_selectors[key];
		break;
	case css_simple_selector::selector_type::SELECTOR_ID:
		bucket = &pimpl->id_selectors[key];
		break;
	case css_simple_selector::selector_type::SELECTOR_TAG:
		bucket = &pimpl->tags_selectors[key];
		break;
	}

	/*
	 * A repeated selector is not merged with the earlier one: it is a new
	 * rule in the cascade, so only its own declarations move forward.
	 * Merging would also drag the earlier declarations past rules that
	 * were written in between
	 */
	msg_debug_css("added selector: %s", selector->debug_str().c_str());
	auto specificity = selector->specificity();

	if (pimpl->blocks.empty() || pimpl->blocks.back().decls != decls) {
		pimpl->blocks.push_back(impl::rule_block{std::move(decls), std::nullopt});
	}

	bucket->push_back(impl::selector_entry{std::move(selector),
										   static_cast<unsigned>(pimpl->blocks.size() - 1),
										   pimpl->next_order++, specificity, media});
}

auto css_style_sheet::check_tag_block(const rspamd::html::html_tag *tag,
									  css_media_view view) -> rspamd::html::html_block *
{
	const auto view_bit = css_media_bit(view);
	const auto is_base = view == css_media_view::base;

	if (!is_base && !(pimpl->conditional_views & view_bit)) {
		/* Nothing is different on this screen */
		return nullptr;
	}

	auto &budget = pimpl->match_budget;
	/* The work for this tag is taken from the allowance of the message on any return */
	struct work_charge {
		const css_match_budget &budget;
		mempool_allowance &allowance;
		std::size_t before = budget.remaining;

		~work_charge()
		{
			allowance.take(before - budget.remaining);
		}
	} charge{budget, pimpl->task_allowance};

	if (!tag || !budget.consume(1 + tag->components.size())) {
		return nullptr;
	}

	auto &matched = pimpl->matched;
	matched.clear();
	if (!pimpl->visited_classes.empty()) {
		pimpl->visited_classes.clear();
	}
	auto has_conditional = false;

	auto collect = [&](const impl::selectors_bucket &bucket) {
		for (const auto &entry: bucket) {
			if (!budget.consume()) {
				return;
			}
			if (!(entry.media & view_bit)) {
				/* A rule of a media query that this view does not match */
				continue;
			}
			if (entry.selector->matches(tag, budget)) {
				if (!matched.empty() && matched.back()->block == entry.block &&
					matched.back()->specificity == entry.specificity) {
					/*
					 * Selectors of one rule stand together in the cascade if
					 * they are of the same specificity, and the same block
					 * adds nothing when it is merged twice in a row
					 */
					matched.back() = &entry;
				}
				else {
					matched.push_back(&entry);
				}

				has_conditional = has_conditional ||
								  !(entry.media & css_media_bit(css_media_view::base));
			}
		}
	};
	auto collect_hash = [&](const impl::selectors_hash &hash, const css_simple_selector &key,
							bool is_class = false) {
		auto found = hash.find(key);

		if (found != hash.end()) {
			if (is_class && !pimpl->visited_classes.insert(&found->second).second) {
				return;
			}
			collect(found->second);
		}
	};

	/* ID part */
	if (!pimpl->id_selectors.empty()) {
		auto id_comp = tag->find_id();

		if (id_comp) {
			if (!budget.consume(id_comp->size())) {
				return nullptr;
			}
			collect_hash(pimpl->id_selectors,
						 css_simple_selector{id_comp.value(),
											 css_simple_selector::selector_type::SELECTOR_ID});
		}
	}

	/* Class part */
	if (!pimpl->class_selectors.empty()) {
		auto class_comp = tag->find_class();

		if (class_comp) {
			auto strv = class_comp.value();
			if (!budget.consume(strv.size())) {
				return nullptr;
			}
			std::size_t start = 0;

			while (start < strv.size()) {
				if (!budget.consume()) {
					return nullptr;
				}
				const auto last = strv.find_first_of(" \t\r\n", start);

				if (start != last) {
					collect_hash(pimpl->class_selectors,
								 css_simple_selector{strv.substr(start, last - start),
													 css_simple_selector::selector_type::SELECTOR_CLASS},
								 true);
				}

				if (last == std::string_view::npos) {
					break;
				}

				start = last + 1;
			}
		}
	}

	/* Tags part: no type selector names an unknown element, whose id is no tag_id_t */
	if (!pimpl->tags_selectors.empty() && tag->id > Tag_UNKNOWN && tag->id < Tag_MAX) {
		collect_hash(pimpl->tags_selectors,
					 css_simple_selector{static_cast<tag_id_t>(tag->id)});
	}

	/* Finally, universal selector */
	collect(pimpl->universal_selectors);

	/* Do not apply a partial cascade when the document budget runs out. */
	if (budget.remaining == 0 || matched.empty() || (!is_base && !has_conditional)) {
		return nullptr;
	}

	/*
	 * Cascade: the most specific selector wins, source order breaks ties.
	 * The winner is copied into the block returned to the caller; the
	 * others only fill in what the block leaves undefined, so a tag costs
	 * one pool allocation however many rules match it
	 */
	std::stable_sort(matched.begin(), matched.end(),
					 [](const impl::selector_entry *a, const impl::selector_entry *b) {
						 auto sa = a->specificity, sb = b->specificity;

						 if (sa != sb) {
							 return sa > sb;
						 }

						 return a->order > b->order;
					 });

	auto *res = rspamd_mempool_alloc_type(pool, rspamd::html::html_block);
	*res = pimpl->blocks[matched.front()->block].get();

	for (auto it = matched.begin() + 1; it != matched.end(); ++it) {
		if ((*it)->block != (*(it - 1))->block) {
			res->set_block(pimpl->blocks[(*it)->block].get());
		}
	}

	return res;
}

auto css_parse_style(rspamd_mempool_t *pool,
					 std::string_view input,
					 std::shared_ptr<css_style_sheet> &&existing)
	-> css_return_pair
{
	auto parse_res = rspamd::css::parse_css(pool, input,
											std::forward<std::shared_ptr<css_style_sheet>>(existing));

	if (parse_res.has_value()) {
		return std::make_pair(parse_res.value(), css_parse_error());
	}

	return std::make_pair(nullptr, parse_res.error());
}

TEST_SUITE("css")
{
	TEST_CASE("budget exhaustion discards an incomplete cascade")
	{
		auto *pool = rspamd_mempool_new(rspamd_mempool_suggest_size(), "css", 0);
		{
			std::string css = ".x { font-size: 0 } ";
			for (auto i = 0; i < css_compound_selector::max_parts; i++) {
				css += ".x";
			}
			css += " { font-size: 14px }";
			auto parsed = css_parse_style(pool, css, nullptr);
			REQUIRE(parsed.first != nullptr);
			html::html_tag tag;
			tag.id = Tag_SPAN;
			std::string classes(65536, 'q');
			classes += " x";
			tag.components.emplace_back(html::html_component_class{classes});
			/* The first rule matches, but the overriding compound runs out. */
			CHECK(parsed.first->check_tag_block(&tag) == nullptr);
			auto control = css_parse_style(pool, ".x { font-size: 0 }", nullptr);
			REQUIRE(control.first != nullptr);
			CHECK(control.first->check_tag_block(&tag) != nullptr);
		}
		rspamd_mempool_delete(pool);
	}

	TEST_CASE("the documents of a message share the matching work")
	{
		auto *pool = rspamd_mempool_new(rspamd_mempool_suggest_size(), "css", 0);
		{
			html::html_tag large, small;
			std::string classes(css_match_budget::min_work, ' ');
			classes += "x";
			large.id = small.id = Tag_SPAN;
			large.components.emplace_back(html::html_component_class{classes});
			small.components.emplace_back(html::html_component_class{"x"});
			/* A new sheet for each document, which looks for the block of a tag up to `n` times */
			auto lookup = [&](const html::html_tag &tag, std::size_t n) -> std::size_t {
				auto parsed = css_parse_style(pool, ".x { color: red }", nullptr);
				REQUIRE(parsed.first != nullptr);
				std::size_t nfound = 0;

				while (nfound < n && parsed.first->check_tag_block(&tag) != nullptr) {
					nfound++;
				}

				return nfound;
			};
			constexpr auto no_limit = css_match_budget::max_task_work;

			/* A document that has used all of its own work leaves the rest to the next ones */
			const auto whole = lookup(large, no_limit);
			CHECK(whole > 1);

			for (std::size_t i = 1; i < css_match_budget::max_task_work / css_match_budget::max_work - 1; i++) {
				CHECK(lookup(large, no_limit) == whole);
			}

			while (lookup(large, no_limit) > 0) {
			}

			/* Nothing is left, still a small document has its styles */
			CHECK(lookup(small, 100) == 100);
			CHECK(lookup(large, 1) == 0);
			CHECK(lookup(small, 100) == 100);
		}
		rspamd_mempool_delete(pool);
	}

	TEST_CASE("rules for other screens are a part of the matching work")
	{
		auto *pool = rspamd_mempool_new(rspamd_mempool_suggest_size(), "css", 0);
		{
			std::string css = "@media (max-width:600px) { *";
			for (auto i = 0; i < 1000; i++) {
				css += ",*";
			}
			css += " { color: red } }";
			auto parsed = css_parse_style(pool, css, nullptr);
			REQUIRE(parsed.first != nullptr);
			html::html_tag tag;
			tag.id = Tag_SPAN;
			CHECK(parsed.first->check_tag_block(&tag) == nullptr);
			CHECK(parsed.first->check_tag_block(&tag, css_media_view::phone) != nullptr);

			for (std::size_t i = 0; i < css_match_budget::max_work / 1000; i++) {
				parsed.first->check_tag_block(&tag);
			}

			CHECK(parsed.first->check_tag_block(&tag, css_media_view::phone) == nullptr);
		}
		rspamd_mempool_delete(pool);
	}

	TEST_CASE("stylesheet matching budget persists across elements and style blocks")
	{
		auto *pool = rspamd_mempool_new(rspamd_mempool_suggest_size(), "css", 0);
		{
			auto parsed = css_parse_style(pool, ".x { color: red }", nullptr);
			REQUIRE(parsed.first != nullptr);
			html::html_tag tag;
			tag.id = Tag_SPAN;
			std::string classes(65536, ' ');
			classes += "x";
			tag.components.emplace_back(html::html_component_class{classes});
			CHECK(parsed.first->check_tag_block(&tag) != nullptr);
			/* Each lookup scans the attribute both for indexing and matching. */
			for (auto i = 0; i < css_match_budget::max_work / classes.size() + 1; i++) {
				parsed.first->check_tag_block(&tag);
			}
			tag.components.clear();
			tag.components.emplace_back(html::html_component_class{"x"});
			CHECK(parsed.first->check_tag_block(&tag) == nullptr);
			parsed = css_parse_style(pool, "span { color: blue }", std::move(parsed.first));
			REQUIRE(parsed.first != nullptr);
			CHECK(parsed.first->check_tag_block(&tag) == nullptr);
			auto fresh = css_parse_style(pool, ".x { color: red }", nullptr);
			REQUIRE(fresh.first != nullptr);
			CHECK(fresh.first->check_tag_block(&tag) != nullptr);
		}
		rspamd_mempool_delete(pool);
	}

	TEST_CASE("a rule with many selectors applies at its heaviest one")
	{
		const css_color red{255, 0, 0}, blue{0, 0, 255};
		auto *pool = rspamd_mempool_new(rspamd_mempool_suggest_size(), "css", 0);
		{
			html::html_tag tag;
			tag.id = Tag_SPAN;
			tag.components.emplace_back(html::html_component_class{"x"});

			auto check = [&](const char *css, const css_color &fg, int font_size) {
				auto parsed = css_parse_style(pool, css, nullptr);
				REQUIRE(parsed.first != nullptr);

				/* The caller may change its block, the next one is the same */
				for (auto i = 0; i < 2; i++) {
					auto *block = parsed.first->check_tag_block(&tag);
					REQUIRE(block != nullptr);
					CHECK_MESSAGE(block->fg_color == fg, std::string{css});
					CHECK_MESSAGE((block->font_mask ? block->font_size : -1) == font_size, std::string{css});
					block->set_fgcolor(css_color{1, 2, 3});
					block->set_font_size(33);
				}
			};

			check("*,.x,*,span{color:red} span{color:blue;font-size:7px}", red, 7);
			check("*,span,*{color:red} .x{font-size:7px} span{color:blue}", blue, 7);
			check("*,span,*,*{color:red} *,.x,*{font-size:7px} *,*{color:blue;font-size:8px}", red, 7);
			check(".x,*{color:red} *,span{color:blue!important;font-size:8px} *{color:red;font-size:9px}", blue, 8);
			check("*,*,*,*{color:red} *,*,*,*{color:blue}", blue, -1);

			/* Rules that are added after a lookup */
			auto parsed = css_parse_style(pool, "*,span{color:red}", nullptr);
			REQUIRE(parsed.first != nullptr);
			CHECK(parsed.first->check_tag_block(&tag)->fg_color == red);
			parsed = css_parse_style(pool, "*,span,*{color:blue}", std::move(parsed.first));
			REQUIRE(parsed.first != nullptr);
			CHECK(parsed.first->check_tag_block(&tag)->fg_color == blue);
		}
		rspamd_mempool_delete(pool);
	}
}

}// namespace rspamd::css
