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
#ifndef RSPAMD_ARCHIVES_PRIVATE_H
#define RSPAMD_ARCHIVES_PRIVATE_H

#include "config.h"
#include "libutil/fstring.h"
#include "archives.h"

/* What the parsers of archive formats share; archives.c implements the rest */

#ifdef __cplusplus
extern "C" {
#endif

struct rspamd_task;
struct rspamd_mime_part;

/**
 * An archive with no files yet, which lives as long as the task does
 */
struct rspamd_archive *rspamd_archive_new(struct rspamd_task *task,
										  struct rspamd_mime_part *part,
										  enum rspamd_archive_type type);

/**
 * How many files of all archives in a task may still be listed
 */
unsigned int rspamd_archive_files_left(struct rspamd_task *task);

/**
 * FALSE when no more files can be listed: the archive is marked as cut then
 */
gboolean rspamd_archive_file_limit_check(struct rspamd_task *task,
										 struct rspamd_archive *arch);

/**
 * Lists a file, or frees it when no more files can be listed (FALSE)
 */
gboolean rspamd_archive_file_add(struct rspamd_task *task,
								 struct rspamd_archive *arch,
								 struct rspamd_archive_file *f);

/**
 * Sets the name of a file from bytes in a charset that is not known
 */
bool rspamd_archive_file_try_utf(struct rspamd_task *task,
								 struct rspamd_archive *arch,
								 struct rspamd_archive_file *fentry,
								 const char *in, gsize inlen);

/*
 * Parsers of the formats. A part that does not start as such an archive is
 * left as it is
 */
void rspamd_archive_process_7zip(struct rspamd_task *task,
								 struct rspamd_mime_part *part);
void rspamd_archive_process_gzip(struct rspamd_task *task,
								 struct rspamd_mime_part *part);

#ifdef __cplusplus
}
#endif

#endif /* RSPAMD_ARCHIVES_PRIVATE_H */
