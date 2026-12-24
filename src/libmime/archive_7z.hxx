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
#ifndef RSPAMD_ARCHIVE_7Z_HXX
#define RSPAMD_ARCHIVE_7Z_HXX
#pragma once

#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

namespace rspamd::mime {

struct archive_7z_file {
	std::string name; /* In UTF-8 */
	/* The name has characters that hide a part of it, or is not valid */
	bool obfuscated = false;
};

struct archive_7z_limits {
	std::size_t files;
	/* Of headers, both as they are read and as they are unpacked */
	std::size_t bytes;
};

struct archive_7z {
	std::vector<archive_7z_file> files;
	/* What was read, as it is counted for the limit */
	std::size_t bytes = 0;
	/* How many bytes more were to be read when the limit did not let that */
	std::size_t bytes_refused = 0;
	bool encrypted = false;
	/* Of some file, also of the one that did not fit in the limit */
	bool obfuscated = false;
	/* There are more files than the limit */
	bool truncated = false;
	/* It has a header, and a start with the right checksum: that is not there by chance */
	bool checked = false;
	/* Nothing is known of the files, or not all of them may be listed */
	bool unreadable = false;
	/* Why a packed header was not read */
	std::string error;
};

/* Whether the data starts as a 7z archive */
auto is_7z(std::string_view data) noexcept -> bool;

/**
 * Lists the files of a 7z archive that 7-Zip shows, which may start further in
 * the data than the first one: those of the first one are listed too then.
 * Whatever is wrong with an archive, the result has what was found before that
 * place. The time is less than 20 ns for each byte of the limit.
 */
auto parse_7z(std::string_view data, const archive_7z_limits &limits) noexcept -> archive_7z;

}// namespace rspamd::mime

#endif
