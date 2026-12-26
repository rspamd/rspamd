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
#ifndef RSPAMD_REGEXP_ESCAPE_HXX
#define RSPAMD_REGEXP_ESCAPE_HXX
#pragma once

#include <string>
#include <string_view>

namespace rspamd::util {

/**
 * Make a regexp for PCRE or Hyperscan from a plain string, a glob or a regexp.
 * It is noexcept as it is called from C: with no memory left, the process ends,
 * like in GLib.
 * @param flags a set of `rspamd_regexp_escape_flags`
 */
auto regexp_escape(std::string_view pattern, unsigned int flags) noexcept -> std::string;

}// namespace rspamd::util

#endif
