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
#include "path_normalize.hxx"
#include "libutil/util.h"

#include <cstring>
#include <string_view>

namespace rspamd::util {

namespace {

enum class empty_segments {
	skip,
	keep,
};

enum class root {
	/* The path starts right after the root slash */
	yes,
	no,
};

/* What is written always ends with a slash until the last segment */
class segment_writer {
public:
	explicit segment_writer(std::span<char> path) noexcept
		: path(path)
	{
	}

	/* `from` is never before the end of what is written */
	void append(std::size_t from, std::size_t len) noexcept
	{
		if (from != written) {
			std::memmove(path.data() + written, path.data() + from, len);
		}
		written += len;
	}

	/* A segment that `drop_last` cannot remove */
	void append_fixed(std::size_t from, std::size_t len) noexcept
	{
		append(from, len);
		fixed = written;
	}

	auto drop_last() noexcept -> bool
	{
		if (written == fixed) {
			return false;
		}

		const auto rest = std::string_view{path.data() + fixed, written - fixed - 1};
		const auto slash = rest.rfind('/');
		written = slash == std::string_view::npos ? fixed : fixed + slash + 1;

		return true;
	}

	[[nodiscard]] auto size() const noexcept -> std::size_t
	{
		return written;
	}

private:
	std::span<char> path;
	std::size_t written = 0;
	std::size_t fixed = 0;
};

auto remove_dot_segments(std::span<char> path, root rooted, empty_segments empty) noexcept -> std::size_t
{
	const auto in = std::string_view{path.data(), path.size()};
	auto out = segment_writer{path};

	for (std::size_t pos = 0; pos < in.size();) {
		const auto slash = in.find('/', pos);
		const auto next = slash == std::string_view::npos ? in.size() : slash + 1;
		const auto segment = in.substr(pos, slash == std::string_view::npos ? slash : slash - pos);

		if (segment == "..") {
			if (!out.drop_last() && rooted == root::no) {
				out.append_fixed(pos, next - pos);
			}
		}
		else if (segment != "." && (!segment.empty() || empty == empty_segments::keep)) {
			out.append(pos, next - pos);
		}

		pos = next;
	}

	return out.size();
}

/* Slashes at the beginning are removed, as there is one before the path */
auto merge_slashes(std::span<char> path) noexcept -> std::size_t
{
	std::size_t written = 0;
	auto after_slash = true;

	for (const auto c: path) {
		if (c != '/' || !after_slash) {
			path[written++] = c;
		}
		after_slash = c == '/';
	}

	return written;
}

}// namespace

auto normalize_path(std::span<char> path) noexcept -> std::size_t
{
	if (!path.empty() && path.front() == '/') {
		return 1 + remove_dot_segments(path.subspan(1), root::yes, empty_segments::skip);
	}

	return remove_dot_segments(path, root::no, empty_segments::skip);
}

auto normalize_url_path(std::span<char> path) noexcept -> std::size_t
{
	const auto len = remove_dot_segments(path, root::yes, empty_segments::keep);

	return merge_slashes(path.first(len));
}

}// namespace rspamd::util

/* C interface */

void rspamd_normalize_path_inplace(char *path, unsigned int len, gsize *nlen)
{
	const auto normalized = rspamd::util::normalize_path({path, len});

	if (nlen != nullptr) {
		*nlen = normalized;
	}
}

gsize rspamd_normalize_url_path_inplace(char *path, gsize len)
{
	return rspamd::util::normalize_url_path({path, len});
}
