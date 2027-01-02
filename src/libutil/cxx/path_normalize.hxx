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
#ifndef RSPAMD_PATH_NORMALIZE_HXX
#define RSPAMD_PATH_NORMALIZE_HXX
#pragma once

#include <cstddef>
#include <span>

namespace rspamd::util {

/*
 * Both functions work in place, never make a path longer and return its new
 * length. `.` and `..` segments are removed as in rfc3986#section-5.2.4, a run
 * length. `.` and `..` segments are removed as in rfc3986#section-5.2.4, a run
 * of slashes becomes one slash. If the last segment is removed, the slash before
 * it stays: `/a/b/..` is `/a/`. The result can be empty.
, and a path that ended with a dot segment ends
 * with a slash.
 */

/**
 * Normalize a file name or a path of an HTTP request.
 * An empty segment is nothing: `/a//../b` is `/b`. An absolute path never goes
 * above the root, and a relative one keeps the `..` it starts with.
 */
auto normalize_path(std::span<char> path) noexcept -> std::size_t;

/**
 * Normalize a path of a URL, `path` is what follows the first slash, so it is
 * always absolute.
 * As in a browser, an empty segment is a segment for `..`: `a//../b` is `a/b`
 */
auto normalize_url_path(std::span<char> path) noexcept -> std::size_t;

}// namespace rspamd::util

#endif
