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
#ifndef RSPAMD_ARCHIVE_GZIP_HXX
#define RSPAMD_ARCHIVE_GZIP_HXX
#pragma once

#include <optional>
#include <string_view>

namespace rspamd::mime {

struct gzip_header {
	/* As it is stored, in a charset that is not known; may be empty */
	std::string_view name;
	bool encrypted = false;
	/* The data ends in the header */
	bool unreadable = false;
};

/**
 * Reads the header of a gzip file (RFC 1952); nothing if this is not one
 */
auto parse_gzip_header(std::string_view data) noexcept -> std::optional<gzip_header>;

/**
 * The name of a compressed file by the name of its attachment: `foo.exe` for
 * `foo.exe.gz`. A name with no dots tells nothing
 */
auto gzip_name_by_attachment(std::string_view attachment) noexcept -> std::optional<std::string_view>;

}// namespace rspamd::mime

#endif
