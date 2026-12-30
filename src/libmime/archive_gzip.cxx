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
#include "archive_gzip.hxx"
#include "archives_private.h"
#include "message.h"
#include "task.h"
#include "libutil/cxx/byte_reader.hxx"

namespace rspamd::mime {

auto parse_gzip_header(std::string_view data) noexcept -> std::optional<gzip_header>
{
	using namespace std::string_view_literals;

	constexpr auto magic = "\x1F\x8B"sv;
	/* Magic, method, flags, time, extra flags and OS */
	constexpr std::size_t fixed_size = 10;
	constexpr auto has_extra = 1U << 2, has_name = 1U << 3, is_encrypted = 1U << 5;

	if (data.size() <= fixed_size || data.substr(0, magic.size()) != magic) {
		return std::nullopt;
	}

	gzip_header res;
	byte_reader rd{data};

	rd.skip(magic.size() + 1);
	const auto flags = rd.u8();
	rd.skip(6);
	res.encrypted = (flags & is_encrypted) != 0;

	if (flags & has_extra) {
		rd.skip(rd.le16());
		/* There is no compressed data after it */
		res.unreadable = rd.empty();
	}

	/* A comment and a checksum of the header are after the name */
	if (flags & has_name) {
		res.name = rd.cstring();
		res.unreadable = !rd.ok();
	}

	return res;
}

auto gzip_name_by_attachment(std::string_view attachment) noexcept -> std::optional<std::string_view>
{
	const auto dot = attachment.rfind('.');

	if (dot == std::string_view::npos) {
		return std::nullopt;
	}

	if (const auto slash = attachment.rfind('/'); slash != std::string_view::npos && slash < dot) {
		return attachment.substr(slash + 1, dot - slash - 1);
	}

	/* A single dot, as in foo.gzz: the extension may tell something */
	return attachment.find('.') == dot ? attachment : attachment.substr(0, dot);
}

}// namespace rspamd::mime

void rspamd_archive_process_gzip(struct rspamd_task *task,
								 struct rspamd_mime_part *part)
{
	const auto header = rspamd::mime::parse_gzip_header({part->parsed_data.begin, part->parsed_data.len});

	if (!header) {
		return;
	}

	auto *arch = rspamd_archive_new(task, part, RSPAMD_ARCHIVE_GZIP);

	if (rspamd_archive_file_limit_check(task, arch)) {
		unsigned int flags = arch->flags;
		struct rspamd_archive_file *f = nullptr;

		flags |= header->encrypted ? RSPAMD_ARCHIVE_ENCRYPTED : 0;
		flags |= header->unreadable ? RSPAMD_ARCHIVE_CANNOT_READ : 0;

		if (!header->name.empty()) {
			f = g_new0(struct rspamd_archive_file, 1);
			rspamd_archive_file_try_utf(task, arch, f, header->name.data(), header->name.size());
			flags |= (f->flags & RSPAMD_ARCHIVE_FILE_OBFUSCATED) ? RSPAMD_ARCHIVE_HAS_OBFUSCATED_FILES : 0;
		}
		else if (part->cd != nullptr && !header->unreadable) {
			const auto name = rspamd::mime::gzip_name_by_attachment({part->cd->filename.begin,
																	 part->cd->filename.len});

			if (name) {
				f = g_new0(struct rspamd_archive_file, 1);
				f->fname = g_string_new_len(name->data(), name->size());
			}
		}

		arch->flags = static_cast<enum rspamd_archive_flags>(flags);

		/* A file with no name at all is a compressed file all the same */
		if (f != nullptr) {
			rspamd_archive_file_add(task, arch, f);
		}
	}

	part->part_type = RSPAMD_MIME_PART_ARCHIVE;
	part->specific.arch = arch;
}
