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
#ifndef RSPAMD_HEADER_FOLD_HXX
#define RSPAMD_HEADER_FOLD_HXX
#pragma once

#include "libutil/str_util.h"

#include <cstddef>
#include <string>
#include <string_view>

namespace rspamd::util {

/*
 * These are noexcept as they are called from C: with no memory left, the
 * process ends, like in GLib
 */

/**
 * Fold a structured header value at spaces and after ',' or ';' where a line is
 * about to be longer than `fold_max` (76 if it is less than 20). Quoted strings
 * are not folded, and folds that the value has already are kept. A line break at
 * the end of the value is dropped.
 * @param name_len length of the header name, it is a part of the first line
 */
auto fold_header_value(std::size_t name_len, std::string_view value, unsigned int fold_max,
					   enum rspamd_newlines_type how) noexcept -> std::string;

/**
 * Fold a header value after each of `stop_chars`, however short the lines are.
 * Only the line breaks after them and at the end of the value are looked at
 */
auto fold_header_value_on(std::string_view stop_chars, std::string_view value,
						  enum rspamd_newlines_type how) noexcept -> std::string;

}// namespace rspamd::util

#endif
