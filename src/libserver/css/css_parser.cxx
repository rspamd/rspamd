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

#include "css_parser.hxx"
#include "css_tokeniser.hxx"
#include "css_selector.hxx"
#include "css_rule.hxx"
#include "css_util.hxx"
#include "css.hxx"
#include "contrib/fmt/include/fmt/base.h"

#include <vector>
#include <cstring>
#include <unicode/utf8.h>

#define DOCTEST_CONFIG_IMPLEMENTATION_IN_DLL
#include "doctest/doctest.h"

namespace rspamd::css {

const css_consumed_block css_parser_eof_block{};

auto css_consumed_block::attach_block(consumed_block_ptr &&block) -> bool
{
	if (std::holds_alternative<std::monostate>(content)) {
		/* Switch from monostate */
		content = std::vector<consumed_block_ptr>();
	}
	else if (!std::holds_alternative<std::vector<consumed_block_ptr>>(content)) {
		/* A single component, cannot attach a block ! */
		return false;
	}

	auto &value_vec = std::get<std::vector<consumed_block_ptr>>(content);
	value_vec.push_back(std::move(block));

	return true;
}

auto css_consumed_block::add_function_argument(consumed_block_ptr &&block) -> bool
{
	if (!std::holds_alternative<css_function_block>(content)) {
		return false;
	}

	auto &&func_bloc = std::get<css_function_block>(content);
	func_bloc.args.push_back(std::move(block));

	return true;
}

auto css_consumed_block::token_type_str(void) const -> const char *
{
	const auto *ret = "";

	switch (tag) {
	case parser_tag_type::css_top_block:
		ret = "top";
		break;
	case parser_tag_type::css_qualified_rule:
		ret = "qualified rule";
		break;
	case parser_tag_type::css_at_rule:
		ret = "at rule";
		break;
	case parser_tag_type::css_simple_block:
		ret = "simple block";
		break;
	case parser_tag_type::css_function:
		ret = "function";
		break;
	case parser_tag_type::css_function_arg:
		ret = "function arg";
		break;
	case parser_tag_type::css_component:
		ret = "component";
		break;
	case parser_tag_type::css_eof_block:
		ret = "eof";
		break;
	}

	return ret;
}

auto css_consumed_block::debug_str(void) -> std::string
{
	std::string ret = fmt::format(R"("type": "{}", "value": )", token_type_str());

	std::visit([&](auto &arg) {
		using T = std::decay_t<decltype(arg)>;

		if constexpr (std::is_same_v<T, std::vector<consumed_block_ptr>>) {
			/* Array of blocks */
			ret += "[";
			for (const auto &block: arg) {
				ret += "{";
				ret += block->debug_str();
				ret += "}, ";
			}

			if (*(--ret.end()) == ' ') {
				ret.pop_back();
				ret.pop_back(); /* Last ',' */
			}
			ret += "]";
		}
		else if constexpr (std::is_same_v<T, std::monostate>) {
			/* Empty block */
			ret += R"("empty")";
		}
		else if constexpr (std::is_same_v<T, css_function_block>) {
			ret += R"({ "content": {"token": )";
			ret += "\"" + arg.function.debug_token_str() + "\", ";
			ret += R"("arguments":  [)";

			for (const auto &block: arg.args) {
				ret += "{";
				ret += block->debug_str();
				ret += "}, ";
			}
			if (*(--ret.end()) == ' ') {
				ret.pop_back();
				ret.pop_back(); /* Last ',' */
			}
			ret += "]}}";
		}
		else {
			/* Single element block */
			ret += "\"" + arg.debug_token_str() + "\"";
		}
	},
			   content);

	return ret;
}

class css_parser {
public:
	css_parser(void) = delete; /* Require mempool to be set for logging */
	explicit css_parser(rspamd_mempool_t *pool)
		: pool(pool)
	{
		style_object.reset();
		error.type = css_parse_error_type::PARSE_ERROR_NO_ERROR;
	}

	/*
	 * This constructor captures existing via unique_ptr, but it does not
	 * destruct it on errors (we assume that it is owned somewhere else)
	 */
	explicit css_parser(std::shared_ptr<css_style_sheet> &&existing, rspamd_mempool_t *pool)
		: style_object(existing), pool(pool)
	{
		error.type = css_parse_error_type::PARSE_ERROR_NO_ERROR;
	}

	/*
	 * Process input css blocks
	 */
	std::unique_ptr<css_consumed_block> consume_css_blocks(const std::string_view &sv);
	/*
	 * Process a single css rule
	 */
	std::unique_ptr<css_consumed_block> consume_css_rule(const std::string_view &sv);
	std::optional<css_parse_error> consume_input(const std::string_view &sv);

	auto get_object_maybe(void) -> tl::expected<std::shared_ptr<css_style_sheet>, css_parse_error>
	{
		if (style_object) {
			return style_object;
		}

		return tl::make_unexpected(error);
	}

	/* Helper parser methods */
	static bool need_unescape(const std::string_view &sv);

private:
	std::shared_ptr<css_style_sheet> style_object;
	std::unique_ptr<css_tokeniser> tokeniser;

	css_parse_error error;
	rspamd_mempool_t *pool;

	int rec_level = 0;
	const int max_rec = 20;
	/*
	 * Every consumed token becomes a node of the block tree, which is built
	 * completely before any rule is processed, so bound it here: the limits
	 * applied later (e.g. the number of selectors) come too late for that
	 */
	std::size_t ntokens = 0;
	static constexpr std::size_t max_tokens = 1u << 17;
	bool tokens_exhausted = false;
	bool bad_nesting_reported = false;
	bool eof = false;

	auto next_token() -> css_parser_token;
	/* Gives a token back: it is counted once, when it is read again */
	auto unread_token(const css_parser_token &tok) -> void
	{
		tokeniser->pushback_token(tok);

		if (ntokens > 0) {
			ntokens--;
		}
	}

	/* Logged once for a sheet, whatever the number of such rules */
	auto report_bad_nesting() -> void
	{
		if (!bad_nesting_reported) {
			msg_err_css("max nesting reached, ignore the rules that exceed it");
			bad_nesting_reported = true;
		}
	}

	/* Consumers */
	auto component_value_consumer(std::unique_ptr<css_consumed_block> &top) -> bool;
	auto function_consumer(std::unique_ptr<css_consumed_block> &top) -> bool;
	auto simple_block_consumer(std::unique_ptr<css_consumed_block> &top,
							   css_parser_token::token_type expected_end,
							   bool consume_current) -> bool;
	/*
	 * Rules and at-rules; `nested` is set inside the block of an applied @media,
	 * where a stray `}` closes that block
	 */
	auto qualified_rule_consumer(std::unique_ptr<css_consumed_block> &top,
								 bool nested = false) -> bool;
	auto at_rule_consumer(std::unique_ptr<css_consumed_block> &top,
						  bool nested = false) -> bool;
	/* Reads the rules inside of `@media`, as if they were at the top level */
	auto media_block_consumer(std::unique_ptr<css_consumed_block> &top) -> bool;

	enum class skip_mode {
		rule,        /* up to the end of the rule at the top level */
		nested_rule, /* the same, but a stray `}` ends the enclosing block */
		declaration, /* up to the `;` that ends a declaration, which is not consumed */
	};
	/*
	 * Skips the tokens of a rule (or a declaration) that starts at the given
	 * input position, tracking the nesting with a stack of expected closers
	 */
	auto skip_tokens(std::size_t start, skip_mode mode) -> void;
	/* Whether the rules of this at-rule apply to every mail client */
	static auto is_applied_media(const css_consumed_block &at_rule) -> bool;
	/*
	 * The views that the rules of this at-rule belong to: all of them for a
	 * query that every client matches, the screens whose reference device
	 * matches a conditional query, none for anything else
	 */
	static auto media_views(const css_consumed_block &at_rule) -> std::uint8_t;

	/* The views of the media blocks that are open now */
	std::uint8_t cur_media = css_media_all;
};

auto css_parser::next_token() -> css_parser_token
{
	if (tokens_exhausted || ++ntokens > max_tokens) {
		if (!tokens_exhausted) {
			msg_debug_css("too many css tokens, ignore the rest of the style");
			error = css_parse_error(css_parse_error_type::PARSE_ERROR_TOO_LARGE,
									"too many tokens");
			/* It stays so, also when a token is given back */
			tokens_exhausted = true;
		}

		/* Pretend the input ends here, so all consumers unwind */
		return css_parser_token{css_parser_token::token_type::eof_token,
								css_parser_token_placeholder()};
	}

	return tokeniser->next_token();
}

/*
 * Find if we need to unescape css
 */
bool css_parser::need_unescape(const std::string_view &sv)
{
	return css_has_escape(sv);
}

auto css_parser::function_consumer(std::unique_ptr<css_consumed_block> &top) -> bool
{
	auto ret = true, want_more = true;
	/* The function token owns its parenthesis: only the nested ones are counted */
	auto depth = 0u;

	msg_debug_css("consume function block; top block: %s, recursion level %d",
				  top->token_type_str(), rec_level);

	if (++rec_level > max_rec) {
		report_bad_nesting();
		error = css_parse_error(css_parse_error_type::PARSE_ERROR_BAD_NESTING,
								"maximum nesting has reached when parsing function value");
		return false;
	}

	while (ret && want_more && !eof) {
		auto next_token = this->next_token();

		switch (next_token.type) {
		case css_parser_token::token_type::eof_token:
			eof = true;
			break;
		case css_parser_token::token_type::whitespace_token:
			/* Ignore whitespaces */
			break;
		case css_parser_token::token_type::ebrace_token:
			if (depth > 0) {
				depth--;
			}
			else {
				ret = true;
				want_more = false;
			}
			break;
		case css_parser_token::token_type::obrace_token:
			depth++;
			break;
		case css_parser_token::token_type::comma_token:
		case css_parser_token::token_type::delim_token:
			break;
		case css_parser_token::token_type::function_token:
			/* A nested function owns a parenthesis as well */
			depth++;
			[[fallthrough]];
		default:
			/* Attach everything to the function block */
			top->add_function_argument(std::make_unique<css_consumed_block>(
				css::css_consumed_block::parser_tag_type::css_function_arg,
				std::move(next_token)));
			break;
		}
	}

	--rec_level;

	return ret;
}

auto css_parser::simple_block_consumer(std::unique_ptr<css_consumed_block> &top,
									   css_parser_token::token_type expected_end,
									   bool consume_current) -> bool
{
	auto ret = true;
	std::unique_ptr<css_consumed_block> block;

	msg_debug_css("consume simple block; top block: %s, recursion level %d",
				  top->token_type_str(), rec_level);

	if (!consume_current && ++rec_level > max_rec) {
		report_bad_nesting();
		error = css_parse_error(css_parse_error_type::PARSE_ERROR_BAD_NESTING,
								"maximum nesting has reached when parsing simple block value");
		return false;
	}

	if (!consume_current) {
		block = std::make_unique<css_consumed_block>(
			css_consumed_block::parser_tag_type::css_simple_block);
	}


	while (ret && !eof) {
		auto next_token = this->next_token();

		if (next_token.type == expected_end) {
			break;
		}

		switch (next_token.type) {
		case css_parser_token::token_type::eof_token:
			eof = true;
			break;
		case css_parser_token::token_type::whitespace_token:
			/* Ignore whitespaces */
			break;
		default:
			unread_token(next_token);
			ret = component_value_consumer(consume_current ? top : block);
			break;
		}
	}

	if (!consume_current && ret) {
		msg_debug_css("attached node 'simple block' rule %s; length=%d",
					  block->token_type_str(), (int) block->size());
		top->attach_block(std::move(block));
	}

	if (!consume_current) {
		--rec_level;
	}

	return ret;
}

auto css_parser::qualified_rule_consumer(std::unique_ptr<css_consumed_block> &top,
										 bool nested) -> bool
{
	msg_debug_css("consume qualified block; top block: %s, recursion level %d",
				  top->token_type_str(), rec_level);

	if (++rec_level > max_rec) {
		report_bad_nesting();
		error = css_parse_error(css_parse_error_type::PARSE_ERROR_BAD_NESTING,
								"maximum nesting has reached when parsing qualified rule value");
		return false;
	}

	auto ret = true, want_more = true, abandoned = false;
	auto block = std::make_unique<css_consumed_block>(
		css_consumed_block::parser_tag_type::css_qualified_rule);

	while (ret && want_more && !eof) {
		auto next_token = this->next_token();
		switch (next_token.type) {
		case css_parser_token::token_type::eof_token:
			eof = true;
			break;
		case css_parser_token::token_type::cdo_token:
		case css_parser_token::token_type::cdc_token:
			if (top->tag == css_consumed_block::parser_tag_type::css_top_block) {
				/* Ignore */
				ret = true;
			}
			else {
			}
			break;
		case css_parser_token::token_type::ocurlbrace_token:
			ret = simple_block_consumer(block,
										css_parser_token::token_type::ecurlbrace_token, false);
			want_more = false;
			break;
		case css_parser_token::token_type::ecurlbrace_token:
			unread_token(next_token);

			if (nested) {
				/* The enclosing block ends here, so the rule has no body */
				abandoned = true;
				want_more = false;
				break;
			}

			ret = component_value_consumer(block);
			break;
		case css_parser_token::token_type::whitespace_token:
			/*
			 * Whitespace between the components of a prelude is significant:
			 * it is the descendant combinator in a selector, so `div .x` and
			 * `div.x` must reach the selectors parser as different streams.
			 * Leading whitespace carries no information and is dropped
			 */
			if (block->size() > 0) {
				block->attach_block(std::make_unique<css_consumed_block>(
					css_consumed_block::parser_tag_type::css_component,
					std::move(next_token)));
			}
			break;
		default:
			unread_token(next_token);
			ret = component_value_consumer(block);
			break;
		};
	}

	if (ret && !abandoned) {
		if (top->tag == css_consumed_block::parser_tag_type::css_top_block) {
			msg_debug_css("attached node qualified rule %s; length=%d",
						  block->token_type_str(), (int) block->size());
			block->media = cur_media;
			top->attach_block(std::move(block));
		}
	}

	--rec_level;

	return ret;
}

auto css_parser::is_applied_media(const css_consumed_block &at_rule) -> bool
{
	const auto &parts = at_rule.get_blocks_or_empty();

	if (parts.empty() || !parts[0]->is_token()) {
		return false;
	}

	const auto &kw = parts[0]->get_token_or_empty();

	if (kw.type != css_parser_token::token_type::at_keyword_token ||
		g_ascii_strcasecmp(std::string(kw.get_string_or_default("")).c_str(), "media") != 0) {
		return false;
	}

	/* Only the plain media types that every client matches: all, screen, only screen */
	std::vector<std::string> words;

	for (auto i = 1u; i < parts.size(); i++) {
		if (!parts[i]->is_token()) {
			return false;
		}

		const auto &tok = parts[i]->get_token_or_empty();

		if (tok.type != css_parser_token::token_type::ident_token || words.size() >= 2) {
			return false;
		}

		words.emplace_back(tok.get_string_or_default(""));
		for (auto &c: words.back()) {
			c = g_ascii_tolower(c);
		}
	}

	return (words.size() == 1 && (words[0] == "all" || words[0] == "screen")) ||
		   (words.size() == 2 && words[0] == "only" && words[1] == "screen");
}

/* The device that a screen view stands for */
struct css_media_device {
	css_media_view view;
	float width;
	float height;
	float pixel_ratio;
};

static constexpr css_media_device media_devices[] = {
	{css_media_view::phone, 375, 667, 2},
	{css_media_view::desktop, 1024, 800, 1},
};

/*
 * The screens that match a media feature in parentheses, `(max-width: 600px)`.
 * Only the plain `feature: value` form of the features that tell screens apart
 * is read; whatever else is there matches no screen
 */
static auto
media_feature_views(const css_consumed_block &cond) -> std::uint8_t
{
	using tt = css_parser_token::token_type;

	if (cond.tag != css_consumed_block::parser_tag_type::css_simple_block ||
		cond.opener != tt::obrace_token) {
		return 0;
	}

	const auto &parts = cond.get_blocks_or_empty();

	if (parts.size() != 3 || !parts[0]->is_token() || !parts[1]->is_token() ||
		!parts[2]->is_token()) {
		return 0;
	}

	const auto &name_tok = parts[0]->get_token_or_empty();
	const auto &value_tok = parts[2]->get_token_or_empty();

	if (name_tok.type != tt::ident_token || parts[1]->get_token_or_empty().type != tt::colon_token) {
		return 0;
	}

	auto name_sv = name_tok.get_string_or_default("");
	char name_buf[40];

	if (name_sv.empty() || name_sv.size() > sizeof(name_buf)) {
		return 0;
	}

	for (std::size_t i = 0; i < name_sv.size(); i++) {
		name_buf[i] = g_ascii_tolower(name_sv[i]);
	}

	std::string_view name{name_buf, name_sv.size()};
	std::uint8_t res = 0;

	if (name == "orientation") {
		if (value_tok.type != tt::ident_token) {
			return 0;
		}

		auto value_sv = value_tok.get_string_or_default("");
		auto is_orientation = [&](const char *what) -> bool {
			return value_sv.size() == strlen(what) &&
				   g_ascii_strncasecmp(value_sv.data(), what, value_sv.size()) == 0;
		};
		const auto portrait = is_orientation("portrait");

		if (!portrait && !is_orientation("landscape")) {
			return 0;
		}

		for (const auto &dev: media_devices) {
			if ((dev.height >= dev.width) == portrait) {
				res |= css_media_bit(dev.view);
			}
		}

		return res;
	}

	enum class cmp {
		eq,
		min,
		max
	} op = cmp::eq;
	float css_media_device::*what = nullptr;
	auto is_length = true;

	/* The pixel ratio has its range prefix after the vendor one */
	if (name == "-webkit-device-pixel-ratio" || name == "-webkit-min-device-pixel-ratio" ||
		name == "-webkit-max-device-pixel-ratio") {
		op = name[8] == 'd' ? cmp::eq : (name[9] == 'i' ? cmp::min : cmp::max);
		what = &css_media_device::pixel_ratio;
		is_length = false;
	}
	else {
		if (name.starts_with("min-")) {
			op = cmp::min;
			name.remove_prefix(4);
		}
		else if (name.starts_with("max-")) {
			op = cmp::max;
			name.remove_prefix(4);
		}

		/* The page of a mail client is as wide as its screen here */
		if (name == "width" || name == "device-width") {
			what = &css_media_device::width;
		}
		else if (name == "height" || name == "device-height") {
			what = &css_media_device::height;
		}
		else {
			return 0;
		}
	}

	if (value_tok.type != tt::number_token || !std::holds_alternative<float>(value_tok.value) ||
		(value_tok.flags & (css_parser_token::flag_bad_dimension | css_parser_token::number_percent))) {
		return 0;
	}

	/* The tokeniser has turned a length into pixels already */
	const auto value = std::get<float>(value_tok.value);
	const auto has_unit = (value_tok.flags & css_parser_token::number_dimension) != 0;

	if (!(value >= 0) || (is_length ? (!has_unit && value != 0) : has_unit)) {
		/* A negative value, a length without a unit, a ratio with one */
		return 0;
	}

	for (const auto &dev: media_devices) {
		const auto have = dev.*what;

		if (op == cmp::eq ? have == value : (op == cmp::min ? have >= value : have <= value)) {
			res |= css_media_bit(dev.view);
		}
	}

	return res;
}

/*
 * The screens that match one media query, which is the components
 * [first, last) of the prelude: `only screen and (max-width: 600px)`
 */
static auto
media_query_views(const std::vector<css_consumed_block::consumed_block_ptr> &parts,
				  std::size_t first, std::size_t last) -> std::uint8_t
{
	using tt = css_parser_token::token_type;

	auto ident_is = [&](std::size_t i, const char *what) -> bool {
		if (i >= last || !parts[i]->is_token()) {
			return false;
		}

		const auto &tok = parts[i]->get_token_or_empty();
		auto sv = tok.get_string_or_default("");

		return tok.type == tt::ident_token && sv.size() == strlen(what) &&
			   g_ascii_strncasecmp(sv.data(), what, sv.size()) == 0;
	};

	auto res = css_media_screens;
	auto i = first;
	auto need_and = false;

	if (i < last && parts[i]->is_token()) {
		/* A media type, which goes first: `not` and the types but a screen match nothing */
		if (ident_is(i, "only")) {
			i++;
		}

		if (!ident_is(i, "all") && !ident_is(i, "screen")) {
			return 0;
		}

		i++;
		need_and = true;
	}

	if (i == first) {
		/* No type, so a feature is required */
		if (i >= last) {
			return 0;
		}
	}

	while (i < last && res != 0) {
		if (need_and) {
			if (!ident_is(i, "and") || ++i >= last) {
				return 0;
			}
		}

		res &= media_feature_views(*parts[i]);
		need_and = true;
		i++;
	}

	return res;
}

auto css_parser::media_views(const css_consumed_block &at_rule) -> std::uint8_t
{
	if (is_applied_media(at_rule)) {
		return css_media_all;
	}

	const auto &parts = at_rule.get_blocks_or_empty();

	if (parts.empty() || !parts[0]->is_token()) {
		return 0;
	}

	const auto &kw = parts[0]->get_token_or_empty();
	auto kw_sv = kw.get_string_or_default("");

	if (kw.type != css_parser_token::token_type::at_keyword_token || kw_sv.size() != 5 ||
		g_ascii_strncasecmp(kw_sv.data(), "media", 5) != 0) {
		return 0;
	}

	/* A list of queries matches where any of them does */
	std::uint8_t res = 0;
	std::size_t first = 1;

	for (auto i = first; i <= parts.size(); i++) {
		if (i == parts.size() ||
			(parts[i]->is_token() &&
			 parts[i]->get_token_or_empty().type == css_parser_token::token_type::comma_token)) {
			res |= media_query_views(parts, first, i);
			first = i + 1;
		}
	}

	return res;
}

auto css_parser::media_block_consumer(std::unique_ptr<css_consumed_block> &top) -> bool
{
	const auto saved_level = rec_level;

	while (!eof) {
		auto start = tokeniser->get_offset();
		auto next_token = this->next_token();
		auto ret = true;

		switch (next_token.type) {
		case css_parser_token::token_type::eof_token:
			eof = true;
			break;
		case css_parser_token::token_type::whitespace_token:
		case css_parser_token::token_type::cdo_token:
		case css_parser_token::token_type::cdc_token:
			break;
		case css_parser_token::token_type::ecurlbrace_token:
			return true;
		case css_parser_token::token_type::at_keyword_token:
			unread_token(next_token);
			ret = at_rule_consumer(top, true);
			break;
		default:
			unread_token(next_token);
			ret = qualified_rule_consumer(top, true);
			break;
		}

		if (!ret) {
			/* Drop only the offending rule */
			rec_level = saved_level;
			skip_tokens(start, skip_mode::nested_rule);
		}
	}

	return true;
}

auto css_parser::at_rule_consumer(std::unique_ptr<css_consumed_block> &top,
								  bool nested) -> bool
{
	msg_debug_css("consume at-rule block; top block: %s, recursion level %d",
				  top->token_type_str(), rec_level);

	if (++rec_level > max_rec) {
		report_bad_nesting();
		error = css_parse_error(css_parse_error_type::PARSE_ERROR_BAD_NESTING,
								"maximum nesting has reached when parsing at keyword");
		return false;
	}

	auto ret = true, want_more = true, consumed_inline = false;
	auto block = std::make_unique<css_consumed_block>(
		css_consumed_block::parser_tag_type::css_at_rule);

	while (ret && want_more && !eof) {
		auto next_token = this->next_token();
		switch (next_token.type) {
		case css_parser_token::token_type::eof_token:
			eof = true;
			break;
		case css_parser_token::token_type::cdo_token:
		case css_parser_token::token_type::cdc_token:
			if (top->tag == css_consumed_block::parser_tag_type::css_top_block) {
				/* Ignore */
				ret = true;
			}
			else {
			}
			break;
		case css_parser_token::token_type::ocurlbrace_token:
			if (top->tag == css_consumed_block::parser_tag_type::css_top_block &&
				(media_views(*block) & cur_media) != 0) {
				/*
				 * The nested rules are attached to the top block, for the
				 * views that match this query and the enclosing ones
				 */
				const auto saved_media = cur_media;

				cur_media &= media_views(*block);
				ret = media_block_consumer(top);
				cur_media = saved_media;
				consumed_inline = true;
			}
			else {
				ret = simple_block_consumer(block,
											css_parser_token::token_type::ecurlbrace_token, false);
			}
			want_more = false;
			break;
		case css_parser_token::token_type::ecurlbrace_token:
			unread_token(next_token);

			if (nested) {
				/* The enclosing block ends here */
				want_more = false;
				consumed_inline = true;
				break;
			}

			ret = component_value_consumer(block);
			break;
		case css_parser_token::token_type::whitespace_token:
			/* Ignore whitespaces */
			break;
		case css_parser_token::token_type::semicolon_token:
			want_more = false;
			break;
		default:
			unread_token(next_token);
			ret = component_value_consumer(block);
			break;
		};
	}

	if (ret && !consumed_inline) {
		if (top->tag == css_consumed_block::parser_tag_type::css_top_block) {
			msg_debug_css("attached node qualified rule %s; length=%d",
						  block->token_type_str(), (int) block->size());
			top->attach_block(std::move(block));
		}
	}

	--rec_level;

	return ret;
}

auto css_parser::component_value_consumer(std::unique_ptr<css_consumed_block> &top) -> bool
{
	auto ret = true, need_more = true;
	std::unique_ptr<css_consumed_block> block;

	msg_debug_css("consume component block; top block: %s, recursion level %d",
				  top->token_type_str(), rec_level);

	if (++rec_level > max_rec) {
		error = css_parse_error(css_parse_error_type::PARSE_ERROR_BAD_NESTING,
								"maximum nesting has reached when parsing component value");
		return false;
	}

	while (ret && need_more && !eof) {
		auto next_token = this->next_token();

		switch (next_token.type) {
		case css_parser_token::token_type::eof_token:
			eof = true;
			break;
		case css_parser_token::token_type::ocurlbrace_token:
			block = std::make_unique<css_consumed_block>(
				css_consumed_block::parser_tag_type::css_simple_block);
			block->opener = next_token.type;
			ret = simple_block_consumer(block,
										css_parser_token::token_type::ecurlbrace_token,
										true);
			need_more = false;
			break;
		case css_parser_token::token_type::obrace_token:
			block = std::make_unique<css_consumed_block>(
				css_consumed_block::parser_tag_type::css_simple_block);
			block->opener = next_token.type;
			ret = simple_block_consumer(block,
										css_parser_token::token_type::ebrace_token,
										true);
			need_more = false;
			break;
		case css_parser_token::token_type::osqbrace_token:
			block = std::make_unique<css_consumed_block>(
				css_consumed_block::parser_tag_type::css_simple_block);
			block->opener = next_token.type;
			ret = simple_block_consumer(block,
										css_parser_token::token_type::esqbrace_token,
										true);
			need_more = false;
			break;
		case css_parser_token::token_type::whitespace_token:
			/* Ignore whitespaces */
			break;
		case css_parser_token::token_type::function_token: {
			need_more = false;
			block = std::make_unique<css_consumed_block>(
				css_consumed_block::parser_tag_type::css_function,
				std::move(next_token));

			/* Consume the rest */
			ret = function_consumer(block);
			break;
		}
		default:
			block = std::make_unique<css_consumed_block>(
				css_consumed_block::parser_tag_type::css_component,
				std::move(next_token));
			need_more = false;
			break;
		}
	}

	if (ret && block) {
		msg_debug_css("attached node component rule %s; length=%d",
					  block->token_type_str(), (int) block->size());
		top->attach_block(std::move(block));
	}

	--rec_level;

	return ret;
}

auto css_parser::skip_tokens(std::size_t start, skip_mode mode) -> void
{
	using tt = css_parser_token::token_type;
	std::vector<tt> closers;
	auto first = true, at_rule = false;

	tokeniser->seek(start);

	for (;;) {
		auto pos = tokeniser->get_offset();
		auto tok = tokeniser->next_token();

		if (tok.type == tt::eof_token) {
			return;
		}

		if (tok.type == tt::whitespace_token) {
			continue;
		}

		if (first) {
			at_rule = tok.type == tt::at_keyword_token;
			first = false;
		}

		switch (tok.type) {
		case tt::function_token:
		case tt::obrace_token:
			closers.push_back(tt::ebrace_token);
			break;
		case tt::osqbrace_token:
			closers.push_back(tt::esqbrace_token);
			break;
		case tt::ocurlbrace_token:
			closers.push_back(tt::ecurlbrace_token);
			break;
		case tt::ebrace_token:
		case tt::esqbrace_token:
		case tt::ecurlbrace_token:
			if (!closers.empty()) {
				if (closers.back() == tok.type) {
					closers.pop_back();

					if (closers.empty() && tok.type == tt::ecurlbrace_token &&
						mode != skip_mode::declaration) {
						/* The body of the rule is complete */
						return;
					}
				}
			}
			else if (tok.type == tt::ecurlbrace_token && mode == skip_mode::nested_rule) {
				/* Closes the enclosing block, which is not ours to consume */
				tokeniser->seek(pos);
				return;
			}
			break;
		case tt::semicolon_token:
			if (closers.empty()) {
				if (mode == skip_mode::declaration) {
					tokeniser->seek(pos);
					return;
				}
				else if (at_rule) {
					return;
				}
			}
			break;
		default:
			break;
		}
	}
}

auto css_parser::consume_css_blocks(const std::string_view &sv) -> std::unique_ptr<css_consumed_block>
{
	tokeniser = std::make_unique<css_tokeniser>(pool, sv);
	auto ret = true;

	auto consumed_blocks =
		std::make_unique<css_consumed_block>(css_consumed_block::parser_tag_type::css_top_block);

	while (!eof && ret) {
		auto start = tokeniser->get_offset();
		auto next_token = this->next_token();

		switch (next_token.type) {
		case css_parser_token::token_type::whitespace_token:
			/* Ignore whitespaces */
			break;
		case css_parser_token::token_type::eof_token:
			eof = true;
			break;
		case css_parser_token::token_type::at_keyword_token:
			unread_token(next_token);
			ret = at_rule_consumer(consumed_blocks);
			break;
		default:
			unread_token(next_token);
			ret = qualified_rule_consumer(consumed_blocks);
			break;
		}

		if (!ret) {
			/* A bad rule is dropped, the rules after it are still read */
			rec_level = 0;
			skip_tokens(start, skip_mode::rule);
			ret = true;
		}
	}

	tokeniser.reset(nullptr); /* No longer needed */

	return consumed_blocks;
}

auto css_parser::consume_css_rule(const std::string_view &sv) -> std::unique_ptr<css_consumed_block>
{
	tokeniser = std::make_unique<css_tokeniser>(pool, sv);
	auto ret = true;

	auto rule_block =
		std::make_unique<css_consumed_block>(css_consumed_block::parser_tag_type::css_simple_block);

	while (!eof && ret) {
		auto start = tokeniser->get_offset();
		auto next_token = this->next_token();

		switch (next_token.type) {
		case css_parser_token::token_type::eof_token:
			eof = true;
			break;
		case css_parser_token::token_type::whitespace_token:
			/* Ignore whitespaces */
			break;
		default:
			unread_token(next_token);
			ret = component_value_consumer(rule_block);
			break;
		}

		if (!ret) {
			/*
			 * Drop the declaration that holds the offending value: an empty
			 * block in its place makes the declarations parser skip it
			 */
			rec_level = 0;
			skip_tokens(start, skip_mode::declaration);
			rule_block->attach_block(std::make_unique<css_consumed_block>(
				css_consumed_block::parser_tag_type::css_simple_block));
			ret = true;
		}
	}

	tokeniser.reset(nullptr); /* No longer needed */

	return rule_block;
}

std::optional<css_parse_error>
css_parser::consume_input(const std::string_view &sv)
{
	auto &&consumed_blocks = consume_css_blocks(sv);
	const auto &rules = consumed_blocks->get_blocks_or_empty();

	if (rules.empty()) {
		if (error.type == css_parse_error_type::PARSE_ERROR_NO_ERROR) {
			return css_parse_error(css_parse_error_type::PARSE_ERROR_EMPTY,
								   "no css rules consumed");
		}
		else {
			return error;
		}
	}

	if (!style_object) {
		style_object = std::make_shared<css_style_sheet>(pool);
	}

	for (auto &&rule: rules) {
		/*
		 * For now, we do not need any of the at rules, so we can safely ignore them
		 */
		auto &&children = rule->get_blocks_or_empty();

		if (rule->tag != css_consumed_block::parser_tag_type::css_qualified_rule) {
			continue;
		}

		if (children.size() > 1 &&
			children[0]->tag == css_consumed_block::parser_tag_type::css_component) {
			/*
			 * The declarations live in the last nested block: the prelude
			 * may contain nested blocks of its own, e.g. attribute selectors
			 * like `a[href]`, which the selectors parser has to see
			 */
			auto simple_block = children.end();
			auto simple_block_rit = std::find_if(children.rbegin(), children.rend(),
												 [](auto &bl) {
													 return bl->tag == css_consumed_block::parser_tag_type::css_simple_block;
												 });

			if (simple_block_rit != children.rend()) {
				simple_block = std::prev(simple_block_rit.base());
			}

			if (simple_block != children.end()) {
				/*
				 * We have a component and a simple block,
				 * so we can parse a selector and then extract
				 * declarations from a simple block
				 */

				/* First, tag all components as preamble */
				auto selector_it = children.cbegin();

				auto selector_token_functor = [&selector_it, &simple_block](void)
					-> const css_consumed_block & {
					for (;;) {
						if (selector_it == simple_block) {
							return css_parser_eof_block;
						}

						const auto &ret = (*selector_it);

						++selector_it;

						return *ret;
					}
				};

				auto selectors_vec = process_selector_tokens(pool, selector_token_functor);

				if (selectors_vec.size() > 0) {
					msg_debug_css("processed %d selectors", (int) selectors_vec.size());
					auto decls_it = (*simple_block)->get_blocks_or_empty().cbegin();
					auto decls_end = (*simple_block)->get_blocks_or_empty().cend();
					auto declaration_token_functor = [&decls_it, &decls_end](void)
						-> const css_consumed_block & {
						for (;;) {
							if (decls_it == decls_end) {
								return css_parser_eof_block;
							}

							const auto &ret = (*decls_it);

							++decls_it;

							return *ret;
						}
					};

					auto declarations_vec = process_declaration_tokens(pool,
																	   declaration_token_functor);

					if (declarations_vec && !declarations_vec->get_rules().empty()) {
						msg_debug_css("processed %d rules",
									  (int) declarations_vec->get_rules().size());

						for (auto &&selector: selectors_vec) {
							style_object->add_selector_rule(std::move(selector),
															declarations_vec, rule->media);
						}
					}
				}
			}
		}
	}

	if (rspamd_logger_need_log(rspamd_log_default_logger(), G_LOG_LEVEL_DEBUG, rspamd_css_log_id)) {
		/* The whole tree as a string: only when it is going to be logged */
		auto debug_str = consumed_blocks->debug_str();
		msg_debug_css("consumed css: {%*s}", (int) debug_str.size(), debug_str.data());
	}

	return std::nullopt;
}

auto get_selectors_parser_functor(rspamd_mempool_t *pool,
								  const std::string_view &st) -> blocks_gen_functor
{
	css_parser parser(pool);

	auto &&consumed_blocks = parser.consume_css_blocks(st);
	const auto &rules = consumed_blocks->get_blocks_or_empty();

	if (rules.empty()) {
		/* Nothing to consume, e.g. an empty input */
		return [](void) -> const css_consumed_block & {
			return css_parser_eof_block;
		};
	}

	auto rules_it = rules.begin();
	auto &&children = (*rules_it)->get_blocks_or_empty();
	auto cur = children.begin();
	auto last = children.end();

	/*
	 * We use move only wrapper to state the fact that the cosumed blocks
	 * are moved into the closure, not copied.
	 * It prevents us from thinking about copies of the blocks and
	 * functors.
	 * Mutable lambda is required to copy iterators inside of the closure,
	 * as, again, it is C++ where lifetime of the objects must be explicitly
	 * transferred. On the other hand, we could move all stuff inside and remove
	 * mutable.
	 */
	return [cur, consumed_blocks = std::move(consumed_blocks), last](void) mutable
			   -> const css_consumed_block & {
		if (cur != last) {
			const auto &ret = (*cur);

			++cur;

			return *ret;
		}

		return css_parser_eof_block;
	};
}

auto get_rules_parser_functor(rspamd_mempool_t *pool,
							  const std::string_view &st) -> blocks_gen_functor
{
	css_parser parser(pool);

	auto &&consumed_blocks = parser.consume_css_rule(st);
	const auto &rules = consumed_blocks->get_blocks_or_empty();

	auto cur = rules.begin();
	auto last = rules.end();

	return [cur, consumed_blocks = std::move(consumed_blocks), last](void) mutable
			   -> const css_consumed_block & {
		if (cur != last) {
			const auto &ret = (*cur);

			++cur;

			return *ret;
		}

		return css_parser_eof_block;
	};
}


/*
 * Wrapper for the parser
 */
auto parse_css(rspamd_mempool_t *pool, const std::string_view &st,
			   std::shared_ptr<css_style_sheet> &&other)
	-> tl::expected<std::shared_ptr<css_style_sheet>, css_parse_error>
{
	css_parser parser(std::forward<std::shared_ptr<css_style_sheet>>(other), pool);
	std::string_view processed_input;

	if (css_parser::need_unescape(st)) {
		processed_input = rspamd::css::unescape_css(pool, st);
	}
	else {
		/* Lowercase inplace */
		auto *nspace = rspamd_mempool_alloc_buffer(pool, st.size());
		rspamd_str_copy_lc(st.data(), nspace, st.size());
		processed_input = std::string_view{nspace, st.size()};
	}

	auto maybe_error = parser.consume_input(processed_input);
	if (!maybe_error) {
		return parser.get_object_maybe();
	}

	return tl::make_unexpected(maybe_error.value());
}

auto parse_css_declaration(rspamd_mempool_t *pool, const std::string_view &st)
	-> rspamd::html::html_block *
{
	std::string_view processed_input;

	if (css_parser::need_unescape(st)) {
		processed_input = rspamd::css::unescape_css(pool, st);
	}
	else {
		auto *nspace = reinterpret_cast<char *>(rspamd_mempool_alloc(pool, st.size()));
		auto nlen = rspamd_str_copy_lc(st.data(), nspace, st.size());
		processed_input = std::string_view{nspace, nlen};
	}
	auto &&res = process_declaration_tokens(pool,
											get_rules_parser_functor(pool, processed_input));

	if (res) {
		return res->compile_to_block(pool);
	}

	return nullptr;
}

TEST_SUITE("css")
{
	TEST_CASE("parse colors")
	{
		const std::vector<const char *> cases{
			"P { CoLoR: rgb(100%, 50%, 0%); opacity: -1; width: 1em; display: none; } /* very transparent solid orange тест */",
			"p { color: rgb(100%, 50%, 0%); opacity: 2; display: inline; } /* very transparent solid orange */",
			"p { color: rgb(100%, 50%, 0%); opacity: 0.5; } /* very transparent solid orange */\n",
			"p { color: rgb(100%, 50%, 0%); opacity: 1; width: 99%; } /* very transparent solid orange */\n",
			"p { color: rgb(100%, 50%, 0%); opacity: 10%; width: 99%; } /* very transparent solid orange */\n",
			"p { color: rgb(100%, 50%, 0%); opacity: 10%; width: 100px; } /* very transparent solid orange */\n",
			"p { color: rgb(100%, 50%, 0%); opacity: 10% } /* very transparent solid orange */\n",
			"* { color: hsl(0, 100%, 50%) !important }   /* red */\n",
			"* { color: hsl(120, 100%, 50%) important } /* lime */\n",
			"* { color: hsl(120, 100%, 25%) } /* dark green */\n",
			"* { color: hsl(120, 100%, 75%) } /* light green */\n",
			"* { color: hsl(120, 75%, 75%) }  /* pastel green, and so on */\n",
			"em { color: #f00 }              /* #rgb */\n",
			"em { color: #ff0000 }           /* #rrggbb */\n",
			"em { color: rgb(255,0,0) }\n",
			"em { color: rgb(100%, 0%, 0%) }\n",
			"body {color: black; background: white }\n",
			"h1 { color: maroon }\n",
			"h2 { color: olive }\n",
			"em { color: rgb(255,0,0) }       /* integer range 0 - 255 */\n",
			"em { color: rgb(300,0,0) }       /* clipped to rgb(255,0,0) */\n",
			"em { color: rgb(255,-10,0) }     /* clipped to rgb(255,0,0) */\n",
			"em { color: rgb(110%, 0%, 0%) }  /* clipped to rgb(100%,0%,0%) */\n",
			"em { color: rgb(255,0,0) }      /* integer range 0 - 255 */\n",
			"em { color: rgba(255,0,0,1)     /* the same, with explicit opacity of 1 */\n",
			"em { color: rgb(100%,0%,0%) }   /* float range 0.0% - 100.0% */\n",
			"em { color: rgba(100%,0%,0%,1) } /* the same, with explicit opacity of 1 */\n",
			"p { color: rgba(0,0,255,0.5) }        /* semi-transparent solid blue */\n",
			"p { color: rgba(100%, 50%, 0%, 0.1) } /* very transparent solid orange */",
			".chat-icon[_ng-cnj-c0]::before{content:url(group-2.63e87cd21fbf8c966dd.svg);width:60px;height:60px;display:block}",
			"tt{color:#1e3482}",
			"tt{unicode-range: u+0049-u+004a,u+0020;}",
			"@import url(https://fonts.googleapis.com/css?family=arial:300,400,7000;",
			"tt{color:black;\v}",
			"tt{color:black;\f}",
		};

		rspamd_mempool_t *pool = rspamd_mempool_new(rspamd_mempool_suggest_size(),
													"css", 0);
		for (const auto &c: cases) {
			SUBCASE((std::string("parse css: ") + c).c_str())
			{
				CHECK(parse_css(pool, c, nullptr).value().get() != nullptr);
			}
		}

		/* We now merge all styles together */
		SUBCASE("merged css parse")
		{
			std::shared_ptr<css_style_sheet> merged;
			for (const auto &c: cases) {
				auto ret = parse_css(pool, c, std::move(merged));
				merged.swap(ret.value());
			}

			CHECK(merged.get() != nullptr);
		}

		rspamd_mempool_delete(pool);
	}

	/* Number of the qualified rules that the parser delivers for a sheet */
	static auto count_rules(rspamd_mempool_t * pool, const std::string &sheet,
							css_media_view view = css_media_view::base) -> std::size_t
	{
		css_parser parser(pool);
		auto blocks = parser.consume_css_blocks(sheet);
		std::size_t n = 0;

		for (const auto &b: blocks->get_blocks_or_empty()) {
			if (b->tag != css_consumed_block::parser_tag_type::css_qualified_rule ||
				!(b->media & css_media_bit(view))) {
				continue;
			}

			/* Only the rules with a body are of any use */
			for (const auto &child: b->get_blocks_or_empty()) {
				if (child->tag == css_consumed_block::parser_tag_type::css_simple_block) {
					n++;
					break;
				}
			}
		}

		return n;
	}

	TEST_CASE("a bad rule does not drop the rest of the sheet")
	{
		auto *pool = rspamd_mempool_new(rspamd_mempool_suggest_size(), "css", 0);
		const auto deep_open = std::string(30, '[');
		const auto deep_close = std::string(30, ']');
		const auto deep_paren = std::string(30, '(');

		/* The rule that exceeds the nesting limit is the only one that is lost */
		CHECK(count_rules(pool, "a" + deep_open + "x" + deep_close + "{} .h{display:none}") == 1);
		CHECK(count_rules(pool, ".k{} a" + deep_open + "x" + deep_close + "{} .h{}") == 2);
		CHECK(count_rules(pool, "a{x:" + deep_open + deep_close + "} .h{display:none}") == 1);
		CHECK(count_rules(pool, "a{x:" + deep_paren + "} .h{display:none}") == 0);
		CHECK(count_rules(pool, "a{x:" + deep_paren + std::string(30, ')') + "} .h{display:none}") == 1);
		/* Braces of the dropped rule are balanced, so its body is not read as rules */
		CHECK(count_rules(pool, "a" + deep_open + "x" + deep_close + "{ .h{display:none} } .k{}") == 1);
		CHECK(count_rules(pool, "a" + deep_open + "x" + deep_close + "{ b[c]{d:(e)} } .k{}") == 1);
		/* Mismatched closers do not end the block early */
		CHECK(count_rules(pool, "a" + deep_open + "x" + deep_close + "{ ( } ) } .h{}") == 1);
		/* Nothing else is affected */
		CHECK(count_rules(pool, ".a{} .b{} .c{}") == 3);
		CHECK(count_rules(pool, "a[b][c]{d:e} .h{}") == 2);

		/* The bad rule inside of an applied media block is the only one dropped there */
		CHECK(count_rules(pool, "@media all{ .a{} a" + deep_open + "x" + deep_close + "{} .b{} } .c{}") == 3);
		CHECK(count_rules(pool, "@media all{ a" + deep_open + "x" + deep_close + "{ .z{} } .b{} } .c{}") == 2);

		/* A bad at-rule ends at its semicolon */
		CHECK(count_rules(pool, "@foo a" + deep_open + deep_close + "; .h{}") == 1);

		/* A backslash before a newline does not stop the parser, in a bad rule or in a good one */
		for (const std::string nl: {"\n", "\r", "\f"}) {
			CHECK(count_rules(pool, "a" + deep_open + "\\" + nl + deep_close + "{} .h{}") == 1);
			CHECK(count_rules(pool, ".h{} " + deep_paren + "\\" + nl) == 1);
			CHECK(count_rules(pool, "@media all{ a" + deep_open + "\\" + nl + deep_close + "{} .b{} } .c{}") == 2);
			CHECK(count_rules(pool, "a\\" + nl + "{} .h{}") == 2);
		}

		rspamd_mempool_delete(pool);
	}

	TEST_CASE("media rules are read only for queries that every client matches")
	{
		auto *pool = rspamd_mempool_new(rspamd_mempool_suggest_size(), "css", 0);

		const std::vector<std::pair<std::string, std::size_t>> cases{
			{"@media all{.a{}}", 1},
			{"@media screen{.a{}}", 1},
			{"@media only screen{.a{}}", 1},
			{"@media  ONLY   Screen {.a{}}", 1},
			{"@media/**/all/**/{.a{}}", 1},
			{"@MEDIA ALL{.a{}}", 1},
			{"@media all{.a{} .b{}} .c{}", 3},
			{".c{} @media all{.a{}} .d{}", 3},
			/* Nested media follows the same test */
			{"@media all{@media screen{.a{}}}", 1},
			{"@media all{@media only screen{.a{}} .b{}}", 2},
			{"@media all{@media print{.a{}} .b{}}", 1},
			{"@media all{@media (min-width:1px){.a{}}}", 0},
			/* Other queries and other at-rules are ignored */
			{"@media print{.a{}}", 0},
			{"@media (min-width:1px){.a{}}", 0},
			{"@media (max-width:1px){.a{}} .b{}", 1},
			{"@media screen and (min-width:1px){.a{}}", 0},
			{"@media only screen and (max-width:600px){.a{}}", 0},
			{"@media screen,print{.a{}}", 0},
			{"@media all,print{.a{}}", 0},
			{"@media not all{.a{}}", 0},
			{"@media not screen{.a{}}", 0},
			{"@media only{.a{}}", 0},
			{"@media screen print{.a{}}", 0},
			{"@media{.a{}}", 0},
			{"@media all and (x){.a{}}", 0},
			{"@supports (display:grid){.a{}}", 0},
			{"@font-face{font-size:0} .a{}", 1},
			{"@import url(x.css); .a{}", 1},
			{"@page{.a{}} .b{}", 1},
			/* The end of the block and of the input */
			{"@media all{.a{}", 1},
			{"@media all{.a{} .b", 1},
			{"@media all{ .a } .b{}", 1},
			{"@media all{ .a ; } .b{}", 1},
			{"@media all{ @foo bar; .a{} } .b{}", 2},
			{"@media all{ @foo{x} .a{} } .b{}", 2},
			{"@media all{ @foo } .b{}", 1},
		};

		for (const auto &c: cases) {
			CHECK_MESSAGE(count_rules(pool, c.first) == c.second, c.first);
		}

		rspamd_mempool_delete(pool);
	}

	TEST_CASE("rules of a conditional media query are read for the screens it matches")
	{
		auto *pool = rspamd_mempool_new(rspamd_mempool_suggest_size(), "css", 0);

		struct media_case {
			std::string sheet;
			std::size_t phone;
			std::size_t desktop;
		};

		const std::vector<media_case> cases{
			/* What every client matches is there for the screens as well */
			{".a{}", 1, 1},
			{"@media screen{.a{}}", 1, 1},
			/* Widths: the phone is 375px wide, the desktop is 1024px */
			{"@media (max-width:580px){.a{}}", 1, 0},
			{"@media only screen and (max-width: 580px){.a{} .b{}} .c{}", 3, 1},
			{"@media screen and (max-width:600px){.a{}}", 1, 0},
			{"@media all and (max-width:375px){.a{}}", 1, 0},
			{"@media (max-width:374px){.a{}}", 0, 0},
			{"@media (max-width:1px){.a{}}", 0, 0},
			{"@media (max-width:0){.a{}}", 0, 0},
			{"@media (min-width:600px){.a{}}", 0, 1},
			{"@media (min-width:1px){.a{}}", 1, 1},
			{"@media (min-width:1025px){.a{}}", 0, 0},
			{"@media (width:375px){.a{}}", 1, 0},
			{"@media (max-device-width:480px){.a{}}", 1, 0},
			{"@media (min-device-width:320px) and (max-device-width:480px){.a{}}", 1, 0},
			{"@media (min-width:481px) and (max-width:768px){.a{}}", 0, 0},
			{"@media (max-width:30em){.a{}}", 1, 0},
			{"@media (MAX-WIDTH:580PX){.a{}}", 1, 0},
			/* Other features of a screen */
			{"@media (max-height:700px){.a{}}", 1, 0},
			{"@media (orientation:portrait){.a{}}", 1, 0},
			{"@media (orientation:landscape){.a{}}", 0, 1},
			{"@media screen and (-webkit-min-device-pixel-ratio:0){.a{}}", 1, 1},
			{"@media (-webkit-min-device-pixel-ratio:2){.a{}}", 1, 0},
			{"@media (-webkit-max-device-pixel-ratio:1){.a{}}", 0, 1},
			{"@media (-webkit-device-pixel-ratio:2){.a{}}", 1, 0},
			/* A list matches where any of its queries does */
			{"@media print,(max-width:600px){.a{}}", 1, 0},
			{"@media (max-width:600px),(min-width:1000px){.a{}}", 1, 1},
			{"@media screen,print{.a{}}", 1, 1},
			{"@media print,(max-width:1px){.a{}}", 0, 0},
			/* Nested queries must all match */
			{"@media (max-width:600px){@media (min-width:300px){.a{}} .b{}}", 2, 0},
			{"@media (max-width:600px){@media (min-width:400px){.a{}} .b{}}", 1, 0},
			{"@media (max-width:600px){@media (min-width:600px){.a{}}} .b{}", 1, 1},
			{"@media (max-width:600px){@media print{.a{}} .b{}}", 1, 0},
			{"@media all{@media (max-width:600px){.a{}} .b{}}", 2, 1},
			/* What is not understood matches no screen */
			{"@media print and (max-width:600px){.a{}}", 0, 0},
			{"@media not screen and (max-width:600px){.a{}}", 0, 0},
			{"@media not all and (min-width:2000px){.a{}}", 0, 0},
			{"@media (max-width:600px) or (min-width:1px){.a{}}", 0, 0},
			{"@media screen (max-width:600px){.a{}}", 0, 0},
			{"@media screen and{.a{}}", 0, 0},
			{"@media and (max-width:600px){.a{}}", 0, 0},
			{"@media only (max-width:600px){.a{}}", 0, 0},
			{"@media (max-width:600px) and screen{.a{}}", 0, 0},
			{"@media (max-width:600){.a{}}", 0, 0},
			{"@media (max-width:-1px){.a{}}", 0, 0},
			{"@media (max-width:50%){.a{}}", 0, 0},
			{"@media (max-width:600foo){.a{}}", 0, 0},
			{"@media (max-width){.a{}}", 0, 0},
			{"@media (max-width:600px 1px){.a{}}", 0, 0},
			{"@media (width<=600px){.a{}}", 0, 0},
			{"@media (color){.a{}}", 0, 0},
			{"@media (prefers-color-scheme:dark){.a{}}", 0, 0},
			{"@media (min-resolution:2dppx){.a{}}", 0, 0},
			{"@media (-webkit-min-device-pixel-ratio:2px){.a{}}", 0, 0},
			{"@media [max-width:600px]{.a{}}", 0, 0},
			{"@media screen and(max-width:600px){.a{}}", 0, 0},
			{"@supports (max-width:600px){.a{}}", 0, 0},
			{"@media{.a{}}", 0, 0},
		};

		for (const auto &c: cases) {
			CHECK_MESSAGE(count_rules(pool, c.sheet, css_media_view::phone) == c.phone, c.sheet);
			CHECK_MESSAGE(count_rules(pool, c.sheet, css_media_view::desktop) == c.desktop, c.sheet);
		}

		/* A client that applies no conditional rules gets none of them */
		CHECK(count_rules(pool, "@media (max-width:600px){.a{}} @media (min-width:1px){.b{}} .c{}") == 1);

		rspamd_mempool_delete(pool);
	}
}
}// namespace rspamd::css
