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

#include "config.h"
#include "header_fold.hxx"

#include <algorithm>
#include <array>
#include <utility>

namespace rspamd::util {

namespace {

/* All that g_ascii_isspace takes for a space, without and with the line breaks */
constexpr std::string_view blanks{" \t\f"};
constexpr std::string_view spaces{" \t\f\r\n"};
constexpr std::string_view line_breaks{"\r\n"};

constexpr auto is_line_break(char c) -> bool
{
	return c == '\r' || c == '\n';
}

constexpr auto is_separator(char c) -> bool
{
	return c == ',' || c == ';';
}

constexpr auto word_ends = []() {
	std::array<bool, 256> res{};

	for (const unsigned char c: std::string_view{",;\" \t\f\r\n"}) {
		res[c] = true;
	}

	return res;
}();

constexpr auto fold_sequence(enum rspamd_newlines_type how) -> std::string_view
{
	switch (how) {
	case RSPAMD_TASK_NEWLINES_LF:
		return "\n\t";
	case RSPAMD_TASK_NEWLINES_CR:
		return "\r\t";
	default:
		return "\r\n\t";
	}
}

auto without_first_space(std::string_view text) -> std::string_view
{
	return !text.empty() && g_ascii_isspace(text.front()) ? text.substr(1) : text;
}

/* Moves a value to the result token by token, with folds between some of them */
class header_folder {
public:
	header_folder(std::string_view input, enum rspamd_newlines_type how)
		: text_end(input.find_last_not_of(spaces) + 1), fold(fold_sequence(how))
	{
		/* The line breaks at the end would give a line with nothing in it */
		value = input.substr(0, input.find_first_of(line_breaks, text_end));
		out.reserve(value.size() + value.size() / 4 + fold.size());
	}

	/* Fold where a line is about to be too long */
	auto by_length(std::size_t name_len, unsigned int fold_max) -> std::string
	{
		/* Filter insane values */
		max_len = fold_max < 20 ? 76 : fold_max;
		/* name:<WSP> */
		line_len = name_len + 2;

		while (true) {
			const auto word_start = pos;

			while (pos < value.size() && !word_ends[static_cast<unsigned char>(value[pos])]) {
				pos++;
			}

			line_len += pos - word_start;

			if (pos == value.size()) {
				break;
			}

			if (value[pos] == '"') {
				quoted_string();
			}
			else if (is_line_break(value[pos])) {
				line_break();
			}
			else {
				end_token(is_separator(value[pos]));
			}
		}

		last_token();

		return std::move(out);
	}

	/* Fold after each of `stop_chars` */
	auto by_chars(std::string_view stop_chars) -> std::string
	{
		std::array<bool, 256> is_stop_char{};

		for (const unsigned char c: stop_chars) {
			is_stop_char[c] = true;
		}

		while (pos < value.size()) {
			if (is_stop_char[static_cast<unsigned char>(value[pos++])] && can_fold_here()) {
				fold_after_token();
			}
		}

		copy_token();

		return std::move(out);
	}

private:
	std::string_view value;
	/* Only spaces come after it. They get no line of their own (RFC 5322 3.2.2) */
	std::size_t text_end;
	std::string_view fold;
	std::string out;
	/* The current token is between them */
	std::size_t start = 0;
	std::size_t pos = 0;
	/* The first character at or after `start` that is not a blank */
	std::size_t next_text = 0;
	/* Without separators and tabs of folds */
	std::size_t line_len = 0;
	unsigned int max_len = 0;
	/* Nothing stands before the token in its line, so a fold there is useless */
	bool first_token = true;

	[[nodiscard]] auto token() const -> std::string_view
	{
		return value.substr(start, pos - start);
	}

	[[nodiscard]] auto spaces_here() const -> std::string_view
	{
		auto end = pos;

		while (end < value.size() && g_ascii_isspace(value[end])) {
			end++;
		}

		return value.substr(pos, end - pos);
	}

	/* At the very end, the token itself can go to a new line */
	[[nodiscard]] auto can_fold_here() const -> bool
	{
		return pos < text_end || pos == value.size();
	}

	/* Whether the token, or what follows it on this line, is more than spaces */
	auto line_has_text() -> bool
	{
		if (next_text <= start) {
			next_text = std::min(value.find_first_not_of(blanks, start), value.size());
		}

		return next_text < value.size() && !is_line_break(value[next_text]);
	}

	auto needs_fold_before() -> bool
	{
		return line_len > max_len && !first_token && line_has_text();
	}

	void copy_token()
	{
		out += token();
		start = pos;
	}

	void start_line(std::size_t len)
	{
		start = pos;
		line_len = len;
		first_token = true;
	}

	/* Add a fold and move the spaces before it to the new line, returns their number */
	auto add_fold() -> std::size_t
	{
		const auto old_size = out.size();

		while (!out.empty() && g_ascii_isspace(out.back())) {
			out.pop_back();
		}

		const auto nspaces = old_size - out.size();
		out += fold;
		out.append(nspaces, ' ');

		return nspaces;
	}

	void fold_after_token()
	{
		if (pos == value.size()) {
			if ((out.empty() || !g_ascii_isspace(out.back())) &&
				!is_line_break(value[start]) && start < text_end) {
				out += fold;
			}

			copy_token();
			return;
		}

		const auto has_token = start < pos;
		copy_token();

		if (has_token) {
			add_fold();
		}
		else {
			out += fold;
		}

		if (const auto replaced = spaces_here(); !replaced.empty()) {
			const auto last_break = replaced.find_last_of(line_breaks);

			if (last_break != std::string_view::npos) {
				/* Our fold replaces all line breaks that the value has here */
				pos += last_break;
			}
			else if (has_token && max_len > 0) {
				/*
				 * Each next fold in the same run of spaces would take the place of
				 * this one and turn it into spaces. Count all of them at once, as to
				 * move all the spaces each time is slow
				 */
				const auto full_line = static_cast<std::size_t>(max_len * 0.8) + 1;
				const auto nfolds = (replaced.size() - 1) / (full_line + 1);

				pos += nfolds * (full_line + 1);
				out.append(nfolds * (full_line + fold.size()), ' ');
			}

			/* It also replaces one space, or the last of these line breaks */
			pos++;
		}

		start_line(0);
	}

	void fold_before_token()
	{
		const auto text = without_first_space(token());
		std::size_t nspaces = 0;

		/* Avoid double folding */
		if (out.size() < 2 || !is_line_break(out[out.size() - 2])) {
			nspaces = add_fold();
		}

		out += text;
		start_line(text.empty() ? 0 : nspaces + text.size());
	}

	/* A separator is a part of the token that it ends, a space is a part of the next one */
	void end_token(bool at_separator)
	{
		if (at_separator) {
			pos++;
		}

		const auto almost_full = line_len > max_len * 0.8 && line_len < max_len;

		if (almost_full && can_fold_here()) {
			fold_after_token();
		}
		else if (needs_fold_before()) {
			if (pos == value.size()) {
				fold_after_token();
			}
			else {
				fold_before_token();
			}
		}
		else {
			copy_token();
			first_token = false;

			if (!at_separator) {
				pos++;
				line_len++;
			}
		}
	}

	/*
	 * It is copied as is, together with one character after it. That one may not be
	 * a line break, which has to be looked at
	 */
	void quoted_string()
	{
		copy_token();

		const auto quote = value.find('"', pos + 1);
		auto next = value.size();

		if (quote != std::string_view::npos) {
			next = quote + 1;

			if (next < value.size() && !is_line_break(value[next])) {
				next++;
			}
		}

		line_len += next - pos;
		pos = next;
		copy_token();
		first_token = true;
	}

	void line_break()
	{
		if (needs_fold_before()) {
			/* The line break is read again after that */
			fold_before_token();
			return;
		}

		copy_token();

		const auto found = spaces_here();
		const auto after_break = found.substr(found.substr(0, 2) == "\r\n" ? 2 : 1);

		pos += found.size();

		if (!after_break.empty() && (after_break[0] == ' ' || after_break[0] == '\t') &&
			after_break.find_first_of(line_breaks) == std::string_view::npos) {
			/* It is a fold already */
			copy_token();
			start_line(0);
		}
		else {
			/* A bare line break or an empty line would end the header, a fold does not */
			out += fold;
			start_line(line_len);
		}
	}

	void last_token()
	{
		const auto spaces_before = std::string_view{out}.substr(out.find_last_not_of(spaces) + 1);
		const auto after_fold = spaces_before.find_first_of(line_breaks) != std::string_view::npos;

		if (needs_fold_before() && !after_fold) {
			out += fold;
			out += without_first_space(token());
		}
		else {
			copy_token();
		}
	}
};

}// namespace

auto fold_header_value(std::size_t name_len, std::string_view value, unsigned int fold_max,
					   enum rspamd_newlines_type how) noexcept -> std::string
{
	return header_folder{value, how}.by_length(name_len, fold_max);
}

auto fold_header_value_on(std::string_view stop_chars, std::string_view value,
						  enum rspamd_newlines_type how) noexcept -> std::string
{
	return header_folder{value, how}.by_chars(stop_chars);
}

}// namespace rspamd::util

extern "C" GString *
rspamd_header_value_fold(const char *name, gsize name_len,
						 const char *value,
						 gsize value_len,
						 unsigned int fold_max,
						 enum rspamd_newlines_type how,
						 const char *fold_on_chars)
{
	g_assert(name != nullptr);
	g_assert(value != nullptr);

	const std::string_view input{value, value_len};
	const auto folded = fold_on_chars == nullptr
							? rspamd::util::fold_header_value(name_len, input, fold_max, how)
							: rspamd::util::fold_header_value_on(fold_on_chars, input, how);

	return g_string_new_len(folded.data(), folded.size());
}
