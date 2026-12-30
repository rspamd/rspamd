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

#ifndef RSPAMD_MAP_KV_PARSER_HXX
#define RSPAMD_MAP_KV_PARSER_HXX

#pragma once

#include "config.h"

#include <algorithm>
#include <cstddef>
#include <optional>
#include <string_view>

namespace rspamd::maps {

/* Both views point into the parsed text and have no zero bytes */
struct kv_entry {
	std::string_view key;
	/* Not set if only spaces and tabs follow the key. A value made of other blank
	 * characters, such as \f, is set but empty */
	std::optional<std::string_view> value;
};

/**
 * Parser of a text with one entry per line:
 *
 *   key
 *   key value    # comment
 *   "quoted key" value
 *   /slashed key/flags value
 *
 * A map is read by chunks, so an entry can be cut by the end of the text. The
 * parser stops at the start of such an entry (see `consumed`), and the caller
 * repeats it with more data. Hence, `in_comment` is all that must be passed from
 * one chunk to another.
 */
class kv_parser {
public:
	/**
	 * @param text chunk to parse
	 * @param final the text has the end of the map, so its last entry is complete
	 * @param in_comment the text starts inside of a comment
	 */
	kv_parser(std::string_view text, bool final, bool in_comment)
		: text_(text), final_(final), in_comment_(in_comment)
	{
	}

	/* Next complete entry or nullopt if there are no more */
	auto next() -> std::optional<kv_entry>
	{
		skip_to_entry();
		const auto start = pos_;

		if (at_end()) {
			return std::nullopt;
		}

		const auto entry = read_entry();

		if (at_end()) {
			if (!final_) {
				/* The byte that ends this entry is not here yet */
				pos_ = start;
				return std::nullopt;
			}
			if (text_.substr(start) == "\"") {
				/* An opening quote with nothing after it is not an empty key */
				return std::nullopt;
			}
		}

		return entry;
	}

	/* Size of the parsed text, the rest must be parsed again with more data */
	auto consumed() const -> std::size_t
	{
		return pos_;
	}

	auto in_comment() const -> bool
	{
		return in_comment_;
	}

	/* Line of the last entry, counted from zero in this text; for logs only, as
	 * line ends inside of keys are not counted */
	auto line_number() const -> unsigned int
	{
		return line_number_;
	}

private:
	std::string_view text_;
	std::size_t pos_ = 0;
	unsigned int line_number_ = 0;
	bool final_;
	bool in_comment_;

	auto at_end() const -> bool
	{
		return pos_ == text_.size();
	}

	static auto is_eol(char c) -> bool
	{
		return c == '\r' || c == '\n';
	}

	/* Skips spaces, empty lines and comments */
	auto skip_to_entry() -> void
	{
		for (; !at_end(); pos_++) {
			const auto c = text_[pos_];

			if (is_eol(c)) {
				in_comment_ = false;
				line_number_ += c == '\n';
			}
			else if (c == '#') {
				in_comment_ = true;
			}
			else if (!in_comment_ && !g_ascii_isspace(c)) {
				break;
			}
		}
	}

	auto read_entry() -> kv_entry
	{
		std::string_view key;

		switch (text_[pos_]) {
		case '"':
			key = read_quoted_key();
			break;
		case '/':
			key = read_slashed_key();
			break;
		default:
			key = read_plain_key();
			break;
		}

		return {clean(key), read_value()};
	}

	auto read_plain_key() -> std::string_view
	{
		const auto start = pos_;

		/* The first character is never '#', so there is always one before it */
		skip_while([this](char c) {
			return !g_ascii_isspace(c) && (c != '#' || text_[pos_ - 1] == '\\');
		});

		return text_from(start);
	}

	auto read_quoted_key() -> std::string_view
	{
		const auto start = ++pos_;

		skip_to_closing('"');
		const auto key = text_from(start);

		if (!at_end()) {
			pos_++;
		}

		return key;
	}

	/* Slashes and flags are parts of the key */
	auto read_slashed_key() -> std::string_view
	{
		const auto start = pos_++;

		skip_to_closing('/');
		skip_while([](char c) { return !g_ascii_isspace(c) && c != '#'; });

		return text_from(start);
	}

	auto read_value() -> std::optional<std::string_view>
	{
		skip_while([](char c) { return c == ' ' || c == '\t'; });
		const auto start = pos_;
		skip_while([](char c) { return !is_eol(c) && c != '#'; });

		if (pos_ == start) {
			return std::nullopt;
		}

		return clean(text_from(start));
	}

	template<typename Pred>
	auto skip_while(Pred &&pred) -> void
	{
		while (!at_end() && pred(text_[pos_])) {
			pos_++;
		}
	}

	/* Only a backslash is special before the closing character, not '#' or a line end */
	auto skip_to_closing(char closing) -> void
	{
		while (!at_end() && text_[pos_] != closing) {
			pos_ = std::min(pos_ + (text_[pos_] == '\\' ? 2 : 1), text_.size());
		}
	}

	auto text_from(std::size_t start) const -> std::string_view
	{
		return text_.substr(start, pos_ - start);
	}

	/* Strips spaces; a zero byte ends the string as in C */
	static auto clean(std::string_view str) -> std::string_view
	{
		while (!str.empty() && g_ascii_isspace(str.front())) {
			str.remove_prefix(1);
		}

		str = str.substr(0, str.find('\0'));

		while (!str.empty() && g_ascii_isspace(str.back())) {
			str.remove_suffix(1);
		}

		return str;
	}
};

}// namespace rspamd::maps

#endif
