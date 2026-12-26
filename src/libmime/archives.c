/*
 * Copyright 2024 Vsevolod Stakhov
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
#include "message.h"
#include "task.h"
#include "archives.h"
#include "libserver/worker_activity.h"
#include "libmime/mime_encoding.h"
#include "contrib/libucl/khash.h"
#include "rspamd_simdutf.h"
#include <unicode/uchar.h>
#include <unicode/utf8.h>
#include <unicode/utf16.h>
#include <unicode/ucnv.h>
#include <unicode/unorm2.h>
#include <unicode/ustring.h>

#include <archive.h>
#include <archive_entry.h>
#include <zlib.h>
#include "ottery.h"

#define msg_debug_archive(...) rspamd_conditional_debug_fast(NULL, NULL,                                                 \
															 rspamd_archive_log_id, "archive", task->task_pool->tag.uid, \
															 G_STRFUNC,                                                  \
															 __VA_ARGS__)
#define msg_debug_archive_taskless(...) rspamd_conditional_debug_fast(NULL, NULL,                             \
																	  rspamd_archive_log_id, "archive", NULL, \
																	  G_STRFUNC,                              \
																	  __VA_ARGS__)

INIT_LOG_MODULE(archive)

static const unsigned int max_archive_files = 100000;

/*
 * All 7z headers of a message may take so many bytes, as they are and unpacked:
 * an attachment of 300 bytes may unpack to 1 MB, a message may have thousands of
 * them, and a part may be read many times. It is less than a second of work.
 * The header of 100000 files needs about 20 MB, and an attachment in base64 has
 * less than 40 MB if the message is not longer than 50 MB
 */
static const gsize max_archive_headers = 40 * 1024 * 1024;

/*
 * Tables here are keyed by names from the archive, which its sender chooses:
 * a hash without a secret seed lets them all fall in one chain
 */
static unsigned int
rspamd_archive_bytes_hash(const void *data, gsize len)
{
	return (unsigned int) rspamd_cryptobox_fast_hash(data, len, rspamd_hash_seed_secure());
}

static unsigned int
rspamd_archive_gstring_hash(gconstpointer key)
{
	const GString *s = (const GString *) key;

	return rspamd_archive_bytes_hash(s->str, s->len);
}

static GQuark
rspamd_archives_err_quark(void)
{
	static GQuark q = 0;
	if (G_UNLIKELY(q == 0)) {
		q = g_quark_from_static_string("archives");
	}

	return q;
}

static void
rspamd_archive_file_free(struct rspamd_archive_file *f)
{
	if (f->fname) {
		g_string_free(f->fname, TRUE);
	}

	g_free(f);
}

static void
rspamd_archive_dtor(gpointer p)
{
	struct rspamd_archive *arch = p;
	struct rspamd_archive_file *f;
	unsigned int i;

	for (i = 0; i < arch->files->len; i++) {
		f = g_ptr_array_index(arch->files, i);
		rspamd_archive_file_free(f);
	}

	g_ptr_array_free(arch->files, TRUE);
}

static gboolean
rspamd_archive_file_limit_check(struct rspamd_task *task,
								struct rspamd_archive *arch)
{
	if (MESSAGE_FIELD(task, narchive_files) >= max_archive_files) {
		arch->flags |= RSPAMD_ARCHIVE_FILES_TRUNCATED;

		if (!MESSAGE_FIELD(task, archive_files_limit_reached)) {
			msg_warn_task("archive file metadata limit of %ud is reached; "
						  "ignoring the remaining entries",
						  max_archive_files);
			MESSAGE_FIELD(task, archive_files_limit_reached) = TRUE;
		}

		return FALSE;
	}

	return TRUE;
}

static gboolean
rspamd_archive_file_add(struct rspamd_task *task,
						struct rspamd_archive *arch,
						struct rspamd_archive_file *f)
{
	if (!rspamd_archive_file_limit_check(task, arch)) {
		rspamd_archive_file_free(f);

		return FALSE;
	}

	MESSAGE_FIELD(task, narchive_files) += 1;
	g_ptr_array_add(arch->files, f);

	return TRUE;
}

static void
rspamd_archive_files_reset(struct rspamd_task *task,
						   struct rspamd_archive *arch)
{
	g_assert(MESSAGE_FIELD(task, narchive_files) >= arch->files->len);
	MESSAGE_FIELD(task, narchive_files) -= arch->files->len;
	rspamd_archive_dtor(arch);
	arch->files = g_ptr_array_new();
	arch->flags &= ~RSPAMD_ARCHIVE_FILES_TRUNCATED;
}

/* Drops the files listed after the first `len` ones */
static void
rspamd_archive_files_truncate(struct rspamd_task *task,
							  struct rspamd_archive *arch,
							  unsigned int len)
{
	while (arch->files->len > len) {
		rspamd_archive_file_free(g_ptr_array_index(arch->files, arch->files->len - 1));
		g_ptr_array_set_size(arch->files, arch->files->len - 1);
		g_assert(MESSAGE_FIELD(task, narchive_files) > 0);
		MESSAGE_FIELD(task, narchive_files) -= 1;
	}
}


static bool
rspamd_archive_file_try_utf(struct rspamd_task *task,
							struct rspamd_archive *arch,
							struct rspamd_archive_file *fentry,
							const char *in, gsize inlen)
{
	const char *charset = NULL, *p, *end;
	GString *res;

	charset = rspamd_mime_charset_find_by_content(in, inlen, TRUE);

	if (charset) {
		UChar *tmp;
		UErrorCode uc_err = U_ZERO_ERROR;
		int32_t r, clen, dlen;
		struct rspamd_charset_converter *conv;
		UConverter *utf8_converter;

		conv = rspamd_mime_get_converter_cached(charset, task->task_pool,
												TRUE, &uc_err);
		utf8_converter = rspamd_get_utf8_converter();

		if (conv == NULL) {
			msg_info_task("cannot open converter for %s: %s",
						  charset, u_errorName(uc_err));
			fentry->flags |= RSPAMD_ARCHIVE_FILE_OBFUSCATED;
			fentry->fname = g_string_new_len(in, inlen);

			return false;
		}

		tmp = g_malloc(sizeof(*tmp) * (inlen + 1));
		r = rspamd_converter_to_uchars(conv, tmp, inlen + 1,
									   in, inlen, &uc_err);
		if (!U_SUCCESS(uc_err)) {
			msg_info_task("cannot convert data to unicode from %s: %s",
						  charset, u_errorName(uc_err));
			g_free(tmp);

			fentry->flags |= RSPAMD_ARCHIVE_FILE_OBFUSCATED;
			fentry->fname = g_string_new_len(in, inlen);

			return false;
		}

		int i = 0;

		while (i < r) {
			UChar32 uc;

			U16_NEXT(tmp, i, r, uc);

			if (IS_ZERO_WIDTH_SPACE(uc) || u_iscntrl(uc)) {
				msg_info_task("control character in archive file name found: 0x%02xd "
							  "(filename=%T)",
							  uc, arch->archive_name);
				fentry->flags |= RSPAMD_ARCHIVE_FILE_OBFUSCATED;
				break;
			}
		}

		clen = ucnv_getMaxCharSize(utf8_converter);
		dlen = UCNV_GET_MAX_BYTES_FOR_STRING(r, clen);
		res = g_string_sized_new(dlen);
		r = ucnv_fromUChars(utf8_converter, res->str, dlen, tmp, r, &uc_err);

		if (!U_SUCCESS(uc_err)) {
			msg_info_task("cannot convert data from unicode from %s: %s",
						  charset, u_errorName(uc_err));
			g_free(tmp);
			g_string_free(res, TRUE);
			fentry->flags |= RSPAMD_ARCHIVE_FILE_OBFUSCATED;
			fentry->fname = g_string_new_len(in, inlen);

			return false;
		}

		g_free(tmp);
		res->len = r;

		msg_debug_archive("converted from %s to UTF-8 inlen: %z, outlen: %d",
						  charset, inlen, r);
		fentry->fname = res;
	}
	else {
		/* Convert unsafe characters to '?' */
		res = g_string_sized_new(inlen);
		p = in;
		end = in + inlen;

		while (p < end) {
			if (g_ascii_isgraph(*p)) {
				g_string_append_c(res, *p);
			}
			else {
				g_string_append_c(res, '?');

				if (*p < 0x7f && (g_ascii_iscntrl(*p) || *p == '\0')) {
					if (!(fentry->flags & RSPAMD_ARCHIVE_FILE_OBFUSCATED)) {
						msg_info_task("suspicious character in archive file name found: 0x%02xd "
									  "(filename=%T)",
									  (int) *p, arch->archive_name);
						fentry->flags |= RSPAMD_ARCHIVE_FILE_OBFUSCATED;
					}
				}
			}

			p++;
		}
		fentry->fname = res;
	}

	return true;
}

/*
 * Another name of a file that readers show, listed after it. FALSE when no
 * more files can be listed
 */
static gboolean
rspamd_archive_file_add_name(struct rspamd_task *task,
							 struct rspamd_archive *arch,
							 const struct rspamd_archive_file *f,
							 const char *name, gsize len)
{
	struct rspamd_archive_file *cf;

	if (len == 0 || f->fname == NULL) {
		return TRUE;
	}

	cf = g_malloc0(sizeof(*cf));
	rspamd_archive_file_try_utf(task, arch, cf, name, len);

	if (cf->fname == NULL || g_string_equal(cf->fname, f->fname)) {
		rspamd_archive_file_free(cf);

		return TRUE;
	}

	cf->compressed_size = f->compressed_size;
	cf->uncompressed_size = f->uncompressed_size;
	cf->flags |= (f->flags & RSPAMD_ARCHIVE_FILE_ENCRYPTED) | RSPAMD_ARCHIVE_FILE_ALIAS |
				 RSPAMD_ARCHIVE_FILE_SAME_ENTRY;

	if (cf->flags & RSPAMD_ARCHIVE_FILE_OBFUSCATED) {
		arch->flags |= RSPAMD_ARCHIVE_HAS_OBFUSCATED_FILES;
	}

	return rspamd_archive_file_add(task, arch, cf);
}

/*
 * Readers that take the name of a file as a C string show it up to its first
 * NUL: that name is listed after the file as another name of it. FALSE when
 * no more files can be listed
 */
static gboolean
rspamd_archive_file_add_cstr_name(struct rspamd_task *task,
								  struct rspamd_archive *arch,
								  const struct rspamd_archive_file *f,
								  const unsigned char *name, gsize len)
{
	const unsigned char *nul = memchr(name, 0, len);

	if (nul == NULL) {
		return TRUE;
	}

	return rspamd_archive_file_add_name(task, arch, f, (const char *) name, nul - name);
}

/*
 * A name as unrar decodes UTF-8, for every rar 5 name and for rar 4 names
 * on macOS: up to the first NUL or the first byte it cannot read, overlong
 * forms (0xC0 0xAE is '.') and surrogates decoded, code points past U+10FFFF
 * dropped. Surrogates are listed as U+FFFD. This name is listed after the
 * file as another name of it. FALSE when no more files can be listed
 */
static gboolean
rspamd_archive_file_add_unrar_utf_name(struct rspamd_task *task,
									   struct rspamd_archive *arch,
									   const struct rspamd_archive_file *f,
									   const unsigned char *name, gsize len)
{
	GString *res;
	gboolean listed, changed = FALSE;
	gsize i = 0;

	res = g_string_sized_new(len);

	while (i < len && name[i] != 0) {
		unsigned int c = name[i], d, n, k;

		if (c < 0x80) {
			d = c;
			n = 1;
		}
		else if ((c >> 5) == 6) {
			d = c & 0x1f;
			n = 2;
		}
		else if ((c >> 4) == 14) {
			d = c & 0x0f;
			n = 3;
		}
		else if ((c >> 3) == 30) {
			d = c & 0x07;
			n = 4;
		}
		else {
			changed = TRUE;
			break;
		}

		for (k = 1; k < n; k++) {
			if (i + k >= len || (name[i + k] & 0xc0) != 0x80) {
				break;
			}

			d = (d << 6) | (name[i + k] & 0x3f);
		}

		if (k < n) {
			/* unrar stops at a sequence cut short */
			changed = TRUE;
			break;
		}

		if (d > 0x10ffff) {
			changed = TRUE;
		}
		else if ((d >= 0xd800 && d <= 0xdfff) || (n > 1 && d < 0x80) ||
				 (n > 2 && d < 0x800) || (n > 3 && d < 0x10000)) {
			/* A surrogate or an overlong form, which UTF-8 does not allow */
			changed = TRUE;

			if (d >= 0xd800 && d <= 0xdfff) {
				d = 0xfffd;
			}
		}

		if (d <= 0x10ffff) {
			char buf[4];
			int blen = 0;

			U8_APPEND_UNSAFE(buf, blen, d);
			g_string_append_len(res, buf, blen);
		}

		i += n;
	}

	/* Only a name that differs from the bytes is listed */
	listed = !changed || rspamd_archive_file_add_name(task, arch, f, res->str, res->len);
	g_string_free(res, TRUE);

	return listed;
}

/* Readers of the Unicode name of a rar 4 file, which stop at different points */
enum rspamd_rar4_unicode_reader {
	RSPAMD_RAR4_UNRAR = 0,
	RSPAMD_RAR4_BSDTAR,
	RSPAMD_RAR4_7ZIP,
	/* unrar copies runs as signed char: bytes from 0x80 on differ */
	RSPAMD_RAR4_UNRAR_WINDOWS, /* U+FF80..U+FFFF in a 16-bit wchar_t */
	RSPAMD_RAR4_UNRAR_MACOS,   /* dropped from the name */
	RSPAMD_RAR4_UNRAR_LINUX,   /* the name stops at them */
	RSPAMD_RAR4_UNICODE_READERS,
};

/*
 * Characters kept of a longer name, from its start and its end (where its
 * extension is): runs over the zeros unrar reads past a header make names of
 * up to 65535 characters of a few bytes
 */
#define RSPAMD_RAR4_NAME_HEAD 768
#define RSPAMD_RAR4_NAME_TAIL 256

/*
 * The UTF-8 of a name in UTF-16 added to `names` unless it is empty or there;
 * `capped` is set when only its start and end are kept
 */
static void
rspamd_archive_rar4_add_unicode(const UChar *s, gsize len, GString **names, unsigned int *nnames,
								gboolean *capped)
{
	UChar kept[RSPAMD_RAR4_NAME_HEAD + 1 + RSPAMD_RAR4_NAME_TAIL];
	UErrorCode err = U_ZERO_ERROR;
	int32_t u8_len;
	GString *res;

	if (len == 0) {
		return;
	}

	if (len > G_N_ELEMENTS(kept)) {
		memcpy(kept, s, RSPAMD_RAR4_NAME_HEAD * sizeof(UChar));
		kept[RSPAMD_RAR4_NAME_HEAD] = 0x2026;
		memcpy(kept + RSPAMD_RAR4_NAME_HEAD + 1, s + len - RSPAMD_RAR4_NAME_TAIL,
			   RSPAMD_RAR4_NAME_TAIL * sizeof(UChar));
		s = kept;
		len = G_N_ELEMENTS(kept);
		*capped = TRUE;
	}

	res = g_string_sized_new(3 * len + 1);
	u_strToUTF8WithSub(res->str, res->allocated_len, &u8_len, s, len, 0xFFFD, NULL, &err);

	if (U_FAILURE(err)) {
		g_string_free(res, TRUE);

		return;
	}

	res->len = u8_len;
	res->str[u8_len] = '\0';

	for (unsigned int i = 0; i < *nnames; i++) {
		if (g_string_equal(names[i], res)) {
			g_string_free(res, TRUE);

			return;
		}
	}

	names[(*nnames)++] = res;
}

/*
 * The Unicode name of a rar 4 file follows the NUL of its name field of `len`
 * bytes, after the name of `ascii_len` bytes; `avail` bytes of the field are
 * in its header, and unrar reads zeros after them. It is encoded against that
 * field: a high byte, then a byte of flags for each four characters, which
 * take a byte, a byte under the high byte, two bytes, or a run of the bytes of
 * the field at the same places (with a correction under the high byte).
 * unrar, bsdtar and 7-Zip decode it alike (EncodeFileName::Decode of unrar 7)
 * and stop at different points (checked with unrar 7.1, bsdtar 3.7, 7-Zip
 * 17.05): unrar goes on to the end of the field; bsdtar and 7-Zip stop at two
 * bytes cut by the end of the field, bsdtar at as many characters as the field
 * has bytes, and 7-Zip one character short of that or of 1024. unrar copies a
 * run without a correction as signed char, so its bytes from 0x80 on are
 * shown otherwise on Windows, macOS and Linux. Each reader shows the name up
 * to its first NUL character, where decoding stops, and unrar and 7-Zip the
 * name before the NUL when nothing follows it. The names they show in UTF-8,
 * distinct, unrar's first; `capped` is set when one is kept in part
 */
static unsigned int
rspamd_archive_rar4_unicode_names(const unsigned char *name, gsize avail, gsize len, gsize ascii_len,
								  GString *names[RSPAMD_RAR4_UNICODE_READERS], gboolean *capped)
{
#define RAR4_NAME_AT(i) ((i) < avail ? name[(i)] : 0)
	gsize enc = ascii_len + 1, dec = 0, size, cut_len = G_MAXSIZE, sevenzip_max = MIN(len, 1024),
		  lens[RSPAMD_RAR4_UNICODE_READERS], nsigned = 0;
	unsigned char high, flags = 0;
	unsigned int bits = 0, nnames = 0, i;
	gboolean nul = FALSE;
	UChar *out, *other;
	unsigned char *as_signed;

	if (enc >= len) {
		return 0;
	}

	size = 2 * MIN(avail, len) + 16;
	out = g_malloc_n(size, sizeof(UChar));
	as_signed = g_malloc(size);
	high = RAR4_NAME_AT(enc);
	enc++;

	/* Each step takes a byte at least, a run at most 129 characters */
	while (enc < len && !nul) {
		unsigned int n = 0, run = 0, step;
		unsigned char correction = 0, run_high = 0;
		gboolean is_run = FALSE, signed_run = FALSE;
		UChar c = 0;

		if (bits == 0) {
			flags = RAR4_NAME_AT(enc);
			enc++;
			bits = 8;
		}

		switch (flags >> 6) {
		case 0:
			if (enc < len) {
				c = RAR4_NAME_AT(enc);
				enc++;
				n = 1;
			}
			break;
		case 1:
			if (enc < len) {
				c = RAR4_NAME_AT(enc) | (high << 8);
				enc++;
				n = 1;
			}
			break;
		case 2:
			if (enc + 1 < len) {
				c = RAR4_NAME_AT(enc) | (RAR4_NAME_AT(enc + 1) << 8);
				enc += 2;
				n = 1;
			}
			else if (cut_len == G_MAXSIZE) {
				/* bsdtar and 7-Zip stop, unrar goes on with the byte left */
				cut_len = dec;
			}
			break;
		default:
			if (enc >= len) {
				break;
			}

			run = RAR4_NAME_AT(enc);
			enc++;

			if (run & 0x80) {
				if (enc >= len) {
					break;
				}

				correction = RAR4_NAME_AT(enc);
				enc++;
				run_high = high;
			}
			else {
				signed_run = TRUE;
			}

			is_run = TRUE;
			n = (run & 0x7f) + 2;
			break;
		}

		if (dec + n > size) {
			size = MAX(size * 2, dec + n);
			out = g_realloc_n(out, size, sizeof(UChar));
			as_signed = g_realloc(as_signed, size);
		}

		for (step = 0; step < n && !nul; step++) {
			if (is_run) {
				unsigned char b;

				if (dec >= len) {
					break;
				}

				b = RAR4_NAME_AT(dec);
				c = ((b + correction) & 0xff) | (run_high << 8);
				as_signed[dec] = signed_run && b >= 0x80;
			}
			else {
				as_signed[dec] = FALSE;
			}

			out[dec++] = c;
			nul = c == 0;
		}

		flags <<= 2;
		bits -= 2;
	}

	lens[RSPAMD_RAR4_UNRAR] = dec;
	lens[RSPAMD_RAR4_BSDTAR] = MIN(MIN(dec, cut_len), len);
	lens[RSPAMD_RAR4_7ZIP] = MIN(MIN(dec, cut_len), sevenzip_max);

	if (lens[RSPAMD_RAR4_7ZIP] == sevenzip_max) {
		/* Its NUL takes the place of the last character */
		lens[RSPAMD_RAR4_7ZIP]--;
	}

	for (i = RSPAMD_RAR4_UNRAR; i <= RSPAMD_RAR4_7ZIP; i++) {
		const UChar *first_nul = u_memchr(out, 0, lens[i]);

		if (first_nul != NULL) {
			lens[i] = first_nul - out;
		}

		rspamd_archive_rar4_add_unicode(out, lens[i], names, &nnames, capped);
	}

	for (gsize k = 0; k < lens[RSPAMD_RAR4_UNRAR]; k++) {
		nsigned += as_signed[k];
	}

	if (nsigned > 0) {
		gsize k, olen;

		other = g_malloc_n(lens[RSPAMD_RAR4_UNRAR], sizeof(UChar));

		for (k = 0; k < lens[RSPAMD_RAR4_UNRAR]; k++) {
			other[k] = as_signed[k] ? (0xFF00 | out[k]) : out[k];
		}

		rspamd_archive_rar4_add_unicode(other, lens[RSPAMD_RAR4_UNRAR], names, &nnames, capped);

		for (k = 0, olen = 0; k < lens[RSPAMD_RAR4_UNRAR]; k++) {
			if (!as_signed[k]) {
				other[olen++] = out[k];
			}
		}

		rspamd_archive_rar4_add_unicode(other, olen, names, &nnames, capped);

		for (k = 0; k < lens[RSPAMD_RAR4_UNRAR] && !as_signed[k]; k++) {
		}

		rspamd_archive_rar4_add_unicode(out, k, names, &nnames, capped);
		g_free(other);
	}

	g_free(out);
	g_free(as_signed);

	return nnames;
#undef RAR4_NAME_AT
}

enum rspamd_zip_eocd_check {
	RSPAMD_ZIP_EOCD_USABLE = 0,
	RSPAMD_ZIP_EOCD_SKIP,
	RSPAMD_ZIP_EOCD_STOP,
};

/* A central directory that an end record describes */
struct rspamd_zip_cd_set {
	uint64_t offset;
	/* Another one, where the record says, or G_MAXUINT64 */
	uint64_t alt_offset;
	uint64_t size;
	/* The size is not known: the directory ends at the first other data */
	gboolean open_end;
	/* The offset the record holds, which counts from the start of its archive */
	uint64_t declared_offset;
	/* The size the record holds */
	uint64_t declared_size;
	/*
	 * Where the archive of the record starts, when its directory is right
	 * before the record (G_MAXUINT64 if not): data in front of it may be
	 * another archive
	 */
	uint64_t front;
};

/*
 * The directory where the record says, or right before the record (`limit`):
 * the offsets of an archive with data in front of it (a self-extracting stub,
 * another archive) count from the start of the archive, and readers such as
 * Python's zipfile or unzip take the directory before the record whatever the
 * offset says. When both are directories and they differ (two archives one
 * after the other), readers do not agree on the files: both are listed then,
 * the one right before the record first
 */
static gboolean
rspamd_archive_zip_cd_set(const unsigned char *start, uint64_t limit,
						  uint64_t cd_offset, uint64_t cd_size,
						  struct rspamd_zip_cd_set *set)
{
	static const unsigned char cd_magic[] = {0x50, 0x4b, 0x01, 0x02};

	if (cd_size > limit) {
		return FALSE;
	}

	gboolean declared = cd_offset <= limit - cd_size &&
						(cd_size < sizeof(cd_magic) ||
						 memcmp(start + cd_offset, cd_magic, sizeof(cd_magic)) == 0);
	gboolean adjacent = cd_size >= sizeof(cd_magic) &&
						memcmp(start + limit - cd_size, cd_magic, sizeof(cd_magic)) == 0;

	set->alt_offset = G_MAXUINT64;
	set->size = cd_size;
	set->open_end = FALSE;
	set->declared_offset = cd_offset;
	set->declared_size = cd_size;
	set->front = G_MAXUINT64;

	if (declared && cd_size < sizeof(cd_magic) && limit - cd_offset >= sizeof(cd_magic) &&
		memcmp(start + cd_offset, cd_magic, sizeof(cd_magic)) == 0) {
		/*
		 * An empty directory, according to the record, where a directory
		 * is (a record appended to an archive): unzip and 7-Zip list it,
		 * up to the record
		 */
		set->offset = cd_offset;
		set->size = limit - cd_offset;
		set->open_end = TRUE;

		return TRUE;
	}

	if ((adjacent || cd_size < sizeof(cd_magic)) && limit - cd_size >= cd_offset) {
		/* An empty directory is right before its record too */
		set->front = limit - cd_size - cd_offset;
	}

	if (adjacent) {
		set->offset = limit - cd_size;

		if (declared && cd_offset != set->offset) {
			set->alt_offset = cd_offset;
		}
	}
	else if (declared) {
		set->offset = cd_offset;
	}
	else {
		return FALSE;
	}

	return TRUE;
}

/*
 * Checks an end of central directory record: the central directory it
 * describes must be within the data before it and start with its magic.
 * With a zip64 locator right before the record, readers (Python, bsdtar)
 * take the values of the zip64 record, whatever the 32-bit fields hold; when
 * these fields are not maxed out, they are the next choice (base readers use
 * them), and when they are, readers do not look any further back either.
 * Without a zip64 record, a maxed offset alone (Info-ZIP `zip -fz` to a pipe)
 * still leaves the directory right before the record, which readers take.
 * Fills up to two sets of directories, in the order to read them.
 */
static enum rspamd_zip_eocd_check
rspamd_archive_zip_check_eocd(const unsigned char *start,
							  const unsigned char *eocd,
							  struct rspamd_zip_cd_set *sets,
							  unsigned int *nsets)
{
	const uint32_t zip64_locator_magic = 0x07064b50, zip64_eocd_magic = 0x06064b50;
	/* Up to the cd size and offset fields, which are the last ones we read */
	const uint64_t zip64_eocd_len = 56, zip64_locator_len = 20;
	uint32_t cd_offset32, cd_size32;
	uint64_t limit = eocd - start, z64_pos = G_MAXUINT64;

	memcpy(&cd_size32, eocd + 12, sizeof(cd_size32));
	cd_size32 = GUINT32_FROM_LE(cd_size32);
	memcpy(&cd_offset32, eocd + 16, sizeof(cd_offset32));
	cd_offset32 = GUINT32_FROM_LE(cd_offset32);

	gboolean maxed = cd_size32 == G_MAXUINT32 || cd_offset32 == G_MAXUINT32;

	/*
	 * The zip64 record is where the locator says, or right before the
	 * locator when the offsets count from an archive with data in front of it
	 */
	if (limit >= zip64_locator_len) {
		const unsigned char *loc = eocd - zip64_locator_len;
		uint64_t loc_off = loc - start, z64_offset;
		uint32_t magic;

		memcpy(&magic, loc, sizeof(magic));

		if (GUINT32_FROM_LE(magic) == zip64_locator_magic) {
			memcpy(&z64_offset, loc + 8, sizeof(z64_offset));
			z64_offset = GUINT64_FROM_LE(z64_offset);

			if (z64_offset <= loc_off && loc_off - z64_offset >= zip64_eocd_len) {
				memcpy(&magic, start + z64_offset, sizeof(magic));

				if (GUINT32_FROM_LE(magic) == zip64_eocd_magic) {
					z64_pos = z64_offset;
				}
			}

			if (z64_pos == G_MAXUINT64 && loc_off >= zip64_eocd_len) {
				memcpy(&magic, loc - zip64_eocd_len, sizeof(magic));

				if (GUINT32_FROM_LE(magic) == zip64_eocd_magic) {
					z64_pos = loc_off - zip64_eocd_len;
				}
			}
		}
	}

	*nsets = 0;

	if (z64_pos != G_MAXUINT64) {
		uint64_t cd_offset, cd_size;

		memcpy(&cd_size, start + z64_pos + 40, sizeof(cd_size));
		cd_size = GUINT64_FROM_LE(cd_size);
		memcpy(&cd_offset, start + z64_pos + 48, sizeof(cd_offset));
		cd_offset = GUINT64_FROM_LE(cd_offset);

		if (rspamd_archive_zip_cd_set(start, z64_pos, cd_offset, cd_size, &sets[*nsets])) {
			(*nsets)++;
		}
	}

	if ((!maxed || (z64_pos == G_MAXUINT64 && cd_size32 != G_MAXUINT32)) &&
		rspamd_archive_zip_cd_set(start, limit, cd_offset32, cd_size32, &sets[*nsets])) {
		if (*nsets == 0 || sets[1].offset != sets[0].offset ||
			sets[1].size != sets[0].size) {
			(*nsets)++;
		}
	}

	if (*nsets == 0) {
		/* Without its zip64 record, readers look no further back either */
		return maxed ? RSPAMD_ZIP_EOCD_STOP : RSPAMD_ZIP_EOCD_SKIP;
	}

	return RSPAMD_ZIP_EOCD_USABLE;
}

/*
 * Where libarchive (bsdtar) shows a name: it compares the CRC of a Unicode
 * Path with that of the name it shows so far only when that name converts to
 * the locale, else it takes the next Unicode Path whatever its CRC. Names in
 * UTF-8 (Unicode Paths, names with the UTF-8 flag) are normalized as they
 * convert, and the CRC is that of the normalized name
 */
enum rspamd_zip_bsdtar_locale {
	RSPAMD_ZIP_BSDTAR_ANY = 0,  /* Names compared as they are stored */
	RSPAMD_ZIP_BSDTAR_UTF8_NFC, /* A UTF-8 locale: valid UTF-8 converts, to NFC */
	RSPAMD_ZIP_BSDTAR_UTF8_NFD, /* The same on macOS, to NFD */
	RSPAMD_ZIP_BSDTAR_ASCII,    /* The C locale: ASCII converts */
	RSPAMD_ZIP_BSDTAR_LOCALES,
};

/* The length of a name up to its first NUL, as readers that take it as a C string do */
static gsize
rspamd_zip_cstr_len(const unsigned char *s, gsize len)
{
	const unsigned char *nul = memchr(s, 0, len);

	return nul ? (gsize) (nul - s) : len;
}

static uint32_t
rspamd_zip_cstr_crc(const unsigned char *s, gsize len)
{
	return crc32(0, (const Bytef *) s, rspamd_zip_cstr_len(s, len));
}

/* Buffers to normalize names, kept over the names of an entry */
struct rspamd_zip_norm_bufs {
	UChar *u16, *norm;
	char *u8;
	int32_t u16_size, norm_size, u8_size;
};

static void
rspamd_zip_norm_bufs_free(struct rspamd_zip_norm_bufs *bufs)
{
	g_free(bufs->u16);
	g_free(bufs->norm);
	g_free(bufs->u8);
}

/*
 * Combining marks in a row past which a name is not normalized, as ICU sorts
 * them in quadratic time (30 is the limit of the stream-safe text format); a
 * character that decomposes to marks counts as one
 */
#define rspamd_zip_norm_max_marks 30

/*
 * The CRC of a name, `u16_len` units of `bufs->u16` from `len` bytes of valid
 * UTF-8 `s`, normalized to NFC or NFD; FALSE if it cannot be normalized.
 * libarchive has normalizers of its own, which compose or decompose pairs by
 * tables of Unicode 6.0 and differ from these on some names (singletons,
 * composition exclusions, order of marks, later marks)
 */
static gboolean
rspamd_zip_normalized_crc(const UNormalizer2 *norm, const char *s, int32_t len,
						  struct rspamd_zip_norm_bufs *bufs, int32_t u16_len, uint32_t *crc)
{
	UErrorCode err = U_ZERO_ERROR;
	int32_t norm_len, u8_len;

	if (unorm2_spanQuickCheckYes(norm, bufs->u16, u16_len, &err) == u16_len && U_SUCCESS(err)) {
		/* Already in that form */
		*crc = crc32(0, (const Bytef *) s, len);

		return TRUE;
	}

	err = U_ZERO_ERROR;
	norm_len = unorm2_normalize(norm, bufs->u16, u16_len, bufs->norm, bufs->norm_size, &err);

	if (err == U_BUFFER_OVERFLOW_ERROR) {
		err = U_ZERO_ERROR;
		bufs->norm_size = norm_len + 1;
		bufs->norm = g_realloc_n(bufs->norm, bufs->norm_size, sizeof(UChar));
		norm_len = unorm2_normalize(norm, bufs->u16, u16_len, bufs->norm, bufs->norm_size, &err);
	}

	if (U_FAILURE(err)) {
		return FALSE;
	}

	u_strToUTF8(bufs->u8, bufs->u8_size, &u8_len, bufs->norm, norm_len, &err);

	if (err == U_BUFFER_OVERFLOW_ERROR || err == U_STRING_NOT_TERMINATED_WARNING) {
		err = U_ZERO_ERROR;
		bufs->u8_size = u8_len + 1;
		bufs->u8 = g_realloc(bufs->u8, bufs->u8_size);
		u_strToUTF8(bufs->u8, bufs->u8_size, &u8_len, bufs->norm, norm_len, &err);
	}

	if (U_FAILURE(err)) {
		return FALSE;
	}

	*crc = crc32(0, (const Bytef *) bufs->u8, u8_len);

	return TRUE;
}

/*
 * What bsdtar shows of a name in UTF-8 in each locale: whether it converts,
 * and the CRC of what it shows (up to a NUL)
 */
struct rspamd_zip_bsdtar_name {
	uint32_t crc;
	gboolean converts;
};

static void
rspamd_zip_bsdtar_utf8_names(const unsigned char *s, gsize len,
							 struct rspamd_zip_norm_bufs *bufs,
							 struct rspamd_zip_bsdtar_name names[RSPAMD_ZIP_BSDTAR_LOCALES])
{
	static const enum rspamd_zip_bsdtar_locale normalized[] = {
		RSPAMD_ZIP_BSDTAR_UTF8_NFC,
		RSPAMD_ZIP_BSDTAR_UTF8_NFD,
	};
	UErrorCode err = U_ZERO_ERROR;
	const UNormalizer2 *norms[G_N_ELEMENTS(normalized)];
	gsize clen = rspamd_zip_cstr_len(s, len);
	uint32_t crc = crc32(0, (const Bytef *) s, clen);
	int32_t u16_len, i, marks = 0, max_marks = 0;
	unsigned int j;

	names[RSPAMD_ZIP_BSDTAR_ANY].crc = crc;
	names[RSPAMD_ZIP_BSDTAR_ANY].converts = TRUE;

	if (!rspamd_str_has_8bit(s, clen)) {
		/* ASCII is the same in all forms and converts to all locales */
		for (j = RSPAMD_ZIP_BSDTAR_ANY + 1; j < RSPAMD_ZIP_BSDTAR_LOCALES; j++) {
			names[j].crc = crc;
			names[j].converts = TRUE;
		}

		return;
	}

	/*
	 * What is not ASCII does not convert to the C locale: libarchive only
	 * composes, which never gives ASCII (NFC of ICU may)
	 */
	for (j = RSPAMD_ZIP_BSDTAR_ANY + 1; j < RSPAMD_ZIP_BSDTAR_LOCALES; j++) {
		names[j].crc = 0;
		names[j].converts = FALSE;
	}

	if (rspamd_fast_utf8_validate(s, clen) != 0) {
		return;
	}

	if (bufs->u16_size < (int32_t) clen + 1) {
		bufs->u16_size = clen + 1;
		bufs->u16 = g_realloc_n(bufs->u16, bufs->u16_size, sizeof(UChar));
	}

	u_strFromUTF8(bufs->u16, bufs->u16_size, &u16_len, (const char *) s, clen, &err);

	if (U_FAILURE(err)) {
		return;
	}

	for (i = 0; i < u16_len;) {
		UChar32 uc;

		U16_NEXT(bufs->u16, i, u16_len, uc);
		/* Marks it decomposes to, at most two, go on with the run (U+0F73 is two) */
		marks = u_getIntPropertyValue(uc, UCHAR_LEAD_CANONICAL_COMBINING_CLASS) != 0 ? marks + 1 : 0;
		max_marks = MAX(max_marks, marks);
	}

	norms[0] = unorm2_getNFCInstance(&err);
	norms[1] = unorm2_getNFDInstance(&err);

	for (j = 0; j < G_N_ELEMENTS(normalized); j++) {
		if (max_marks > rspamd_zip_norm_max_marks || U_FAILURE(err)) {
			/* Taken as it is: libarchive does not sort such marks either */
			names[normalized[j]].crc = crc;
			names[normalized[j]].converts = TRUE;
		}
		else if (rspamd_zip_normalized_crc(norms[j], (const char *) s, clen, bufs, u16_len,
										   &names[normalized[j]].crc)) {
			names[normalized[j]].converts = TRUE;
		}
	}
}

/* Names that readers show of the Unicode Paths of an entry, each in its own way */
#define rspamd_zip_unicode_readers (6 + RSPAMD_ZIP_BSDTAR_LOCALES)
/* Those names and the name, each also up to its first NUL */
#define rspamd_zip_entry_names (2 * (rspamd_zip_unicode_readers + 1))

/*
 * The names readers show in place of the name of an entry from its Info-ZIP
 * Unicode Path fields (0x7075), which hold a version, the CRC of the name they
 * replace, and a name. Readers do not take the same field (checked with 7-Zip
 * 17, Python 3.13, bsdtar 3.7 and the sources of unzip 6.0, yauzl and
 * libarchive):
 * - 7-Zip: the first field, if it has the CRC of the name;
 * - Info-ZIP unzip: the last of the fields from the first one on that have
 *   the CRC of the name (as a C string) and version 1 at most;
 * - Python: the last field with the CRC of the name, version 1 and a name;
 * - yauzl: the first such field;
 * - others may take the first or the last field with the CRC of the name;
 * - bsdtar: each field with the CRC of the name it shows so far (as a C
 *   string) replaces that name, any field when that name does not convert
 *   to the locale; a name with the UTF-8 flag converts from UTF-8, and names
 *   from UTF-8 are normalized (NFD on macOS, NFC elsewhere) before their CRC.
 *   Its decoding of CESU-8 is not done here.
 * Python, unzip and bsdtar show a name up to its first NUL, so the name and
 * each of these names are also there up to it. Each name is in `paths` once,
 * and not when it is the name. The CRC of the name is computed once, and what
 * bsdtar shows of the name and of each field at most once
 */
static unsigned int
rspamd_archive_zip_unicode_paths(const unsigned char *extra, gsize extra_len,
								 const unsigned char *name, gsize name_len, gboolean utf8_name,
								 rspamd_ftok_t paths[rspamd_zip_entry_names])
{
	enum {
		pick_7zip = 0,
		pick_unzip,
		pick_python,
		pick_yauzl,
		pick_first,
		pick_last,
		pick_bsdtar,
	};
	rspamd_ftok_t picks[rspamd_zip_unicode_readers];
	struct rspamd_zip_bsdtar_name shown[RSPAMD_ZIP_BSDTAR_LOCALES];
	struct rspamd_zip_norm_bufs bufs;
	uint32_t name_crc = crc32(0, (const Bytef *) name, name_len),
			 name_cstr_crc = rspamd_zip_cstr_crc(name, name_len);
	gboolean first = TRUE, in_run = TRUE, name_shown = FALSE;
	unsigned int npaths = 0, i, j, k;
	gsize pos = 0;

	memset(picks, 0, sizeof(picks));
	memset(&bufs, 0, sizeof(bufs));

	while (extra_len - pos >= 4) {
		const unsigned char *p = extra + pos;
		uint16_t hid, hlen;
		uint32_t crc;
		unsigned int version;
		gboolean of_name, path_shown = FALSE;
		struct rspamd_zip_bsdtar_name path_names[RSPAMD_ZIP_BSDTAR_LOCALES];
		rspamd_ftok_t path;

		memcpy(&hid, p, sizeof(hid));
		memcpy(&hlen, p + 2, sizeof(hlen));
		hid = GUINT16_FROM_LE(hid);
		hlen = GUINT16_FROM_LE(hlen);

		if (hlen > extra_len - pos - 4) {
			break;
		}

		pos += 4 + hlen;

		if (hid != 0x7075) {
			continue;
		}

		if (hlen < 5) {
			/* No CRC: no reader takes it, and it ends the fields of unzip */
			first = FALSE;
			in_run = FALSE;
			continue;
		}

		version = p[4];
		memcpy(&crc, p + 5, sizeof(crc));
		crc = GUINT32_FROM_LE(crc);
		path.begin = (const char *) p + 9;
		path.len = hlen - 5;
		of_name = crc == name_crc;

		if (first) {
			first = FALSE;

			if (of_name) {
				picks[pick_7zip] = path;
			}
		}

		if (in_run) {
			if (crc == name_cstr_crc && version <= 1) {
				picks[pick_unzip] = path;
			}
			else {
				in_run = FALSE;
			}
		}

		if (of_name && path.len > 0) {
			if (version == 1) {
				picks[pick_python] = path;

				if (picks[pick_yauzl].len == 0) {
					picks[pick_yauzl] = path;
				}
			}

			if (picks[pick_first].len == 0) {
				picks[pick_first] = path;
			}

			picks[pick_last] = path;
		}

		if (!name_shown) {
			/* What bsdtar shows of the name, once a Unicode Path needs it */
			if (utf8_name) {
				rspamd_zip_bsdtar_utf8_names(name, name_len, &bufs, shown);
			}
			else {
				/* Taken as it is, without a conversion */
				for (i = 0; i < RSPAMD_ZIP_BSDTAR_LOCALES; i++) {
					shown[i].crc = name_cstr_crc;
					shown[i].converts = TRUE;
				}
			}

			name_shown = TRUE;
		}

		for (i = 0; i < RSPAMD_ZIP_BSDTAR_LOCALES; i++) {
			if (!shown[i].converts || crc == shown[i].crc) {
				picks[pick_bsdtar + i] = path;

				if (!path_shown) {
					/* A Unicode Path is in UTF-8 */
					rspamd_zip_bsdtar_utf8_names((const unsigned char *) path.begin, path.len,
												 &bufs, path_names);
					path_shown = TRUE;
				}

				shown[i] = path_names[i];
			}
		}
	}

	rspamd_zip_norm_bufs_free(&bufs);

	/* The name, then each pick: each as it is, then up to its first NUL */
	for (i = 0; i <= G_N_ELEMENTS(picks); i++) {
		rspamd_ftok_t forms[2];

		if (i == 0) {
			forms[0].begin = (const char *) name;
			forms[0].len = name_len;
		}
		else {
			forms[0] = picks[i - 1];
		}

		forms[1].begin = forms[0].begin;
		forms[1].len = 0;

		if (forms[0].len > 0) {
			forms[1].len = rspamd_zip_cstr_len((const unsigned char *) forms[0].begin, forms[0].len);
		}

		for (k = 0; k < G_N_ELEMENTS(forms); k++) {
			if (forms[k].len == 0 ||
				(forms[k].len == name_len && memcmp(forms[k].begin, name, name_len) == 0)) {
				continue;
			}

			for (j = 0; j < npaths; j++) {
				if (rspamd_ftok_cmp(&paths[j], &forms[k]) == 0) {
					break;
				}
			}

			if (j == npaths) {
				g_assert(npaths < rspamd_zip_entry_names);
				paths[npaths++] = forms[k];
			}
		}
	}

	return npaths;
}

enum rspamd_zip_cd_read {
	RSPAMD_ZIP_CD_OK = 0,
	/* Stopped at a record that runs past the end record, which is listed */
	RSPAMD_ZIP_CD_PARTIAL,
	RSPAMD_ZIP_CD_INVALID,
	RSPAMD_ZIP_CD_LIMIT,
};

/*
 * Directories read for several end records may be the same one, or run into
 * one another: the records listed so far, one per file of the archive, so that
 * no record is listed twice
 */
struct rspamd_zip_listed {
	GArray *records; /* const unsigned char *, in the order of the files */
	/* Records of the earlier reads, sorted, while a directory is read */
	const unsigned char **prev;
	gsize nprev;
};

static int
rspamd_archive_zip_record_cmp(const void *a, const void *b)
{
	const unsigned char *ra = *(const unsigned char *const *) a,
						*rb = *(const unsigned char *const *) b;

	return ra < rb ? -1 : (ra > rb ? 1 : 0);
}

static void
rspamd_archive_zip_unlist(struct rspamd_task *task,
						  struct rspamd_archive *arch,
						  struct rspamd_zip_listed *listed,
						  unsigned int len)
{
	rspamd_archive_files_truncate(task, arch, len);
	g_array_set_size(listed->records, len);
}

/*
 * Lists the files of the central directory [cd, cd_end); with `open_end`, its
 * size is not known and it ends at the first data that is not a record
 */
static enum rspamd_zip_cd_read
rspamd_archive_zip_read_records(struct rspamd_task *task,
								struct rspamd_archive *arch,
								struct rspamd_zip_listed *listed,
								const unsigned char *cd,
								const unsigned char *cd_end,
								const unsigned char *eocd,
								gboolean open_end)
{
	const uint32_t cd_basic_len = 46;
	const unsigned char cd_magic[] = {0x50, 0x4b, 0x01, 0x02};
	uint32_t comp_size, uncomp_size;
	uint16_t extra_len, fname_len, comment_len;
	struct rspamd_archive_file *f;
	const unsigned char *p;
	unsigned int nrecords = 0;

	while (cd < cd_end) {
		uint16_t flags;

		/*
		 * Listed by an earlier read, which may have stopped before the end of
		 * this directory: skipped, and the next records are read
		 */
		gboolean listed_before = listed->nprev > 0 &&
								 bsearch(&cd, listed->prev, listed->nprev, sizeof(*listed->prev),
										 rspamd_archive_zip_record_cmp) != NULL;

		/* Read central directory record */
		if (eocd - cd < cd_basic_len ||
			memcmp(cd, cd_magic, sizeof(cd_magic)) != 0) {
			if (open_end && nrecords > 0) {
				/* Its size is not known: it ends with the last record that reads */
				return RSPAMD_ZIP_CD_OK;
			}

			msg_info_task("zip archive is invalid (bad cd record)");

			return RSPAMD_ZIP_CD_INVALID;
		}

		memcpy(&flags, cd + 8, sizeof(uint16_t));
		flags = GUINT16_FROM_LE(flags);
		memcpy(&comp_size, cd + 20, sizeof(uint32_t));
		comp_size = GUINT32_FROM_LE(comp_size);
		memcpy(&uncomp_size, cd + 24, sizeof(uint32_t));
		uncomp_size = GUINT32_FROM_LE(uncomp_size);
		memcpy(&fname_len, cd + 28, sizeof(fname_len));
		fname_len = GUINT16_FROM_LE(fname_len);
		memcpy(&extra_len, cd + 30, sizeof(extra_len));
		extra_len = GUINT16_FROM_LE(extra_len);
		memcpy(&comment_len, cd + 32, sizeof(comment_len));
		comment_len = GUINT16_FROM_LE(comment_len);

		if (cd + cd_basic_len + fname_len > eocd) {
			if (open_end && nrecords > 0) {
				return RSPAMD_ZIP_CD_OK;
			}

			msg_info_task("zip archive is invalid (too large cd record)");

			return RSPAMD_ZIP_CD_INVALID;
		}

		/*
		 * The extra field or the comment may run past the end record: readers
		 * (Python, unzip, 7-Zip) still list the file, and no record after it
		 * can be found
		 */
		gboolean overrun = cd + cd_basic_len + fname_len + extra_len + comment_len > eocd;

		if (!listed_before) {
			f = g_malloc0(sizeof(*f));
			rspamd_archive_file_try_utf(task, arch, f, cd + cd_basic_len, fname_len);

			f->compressed_size = comp_size;
			f->uncompressed_size = uncomp_size;

			if (flags & 0x41u) {
				f->flags |= RSPAMD_ARCHIVE_FILE_ENCRYPTED;
			}

			if (f->fname) {
				if (f->flags & RSPAMD_ARCHIVE_FILE_OBFUSCATED) {
					arch->flags |= RSPAMD_ARCHIVE_HAS_OBFUSCATED_FILES;
				}

				if (!rspamd_archive_file_add(task, arch, f)) {
					return RSPAMD_ZIP_CD_LIMIT;
				}
				g_array_append_val(listed->records, cd);
				msg_debug_archive("found file in zip archive: %v", f->fname);
			}
			else {
				g_free(f);

				return RSPAMD_ZIP_CD_INVALID;
			}

			/* Process extra fields */
			const unsigned char *extra = cd + fname_len + cd_basic_len,
								*extra_end = MIN(extra + extra_len, eocd);
			p = extra;

			while (p + sizeof(uint16_t) * 2 < extra_end) {
				uint16_t hid, hlen;

				memcpy(&hid, p, sizeof(uint16_t));
				hid = GUINT16_FROM_LE(hid);
				memcpy(&hlen, p + sizeof(uint16_t), sizeof(uint16_t));
				hlen = GUINT16_FROM_LE(hlen);

				if (hid == 0x0017) {
					f->flags |= RSPAMD_ARCHIVE_FILE_ENCRYPTED;
				}

				if (hlen + sizeof(uint16_t) * 2 > (gsize) (extra_end - p)) {
					/* Truncated or malformed extra field */
					break;
				}

				p += hlen + sizeof(uint16_t) * 2;
			}

			rspamd_ftok_t upaths[rspamd_zip_entry_names];
			unsigned int nupaths = rspamd_archive_zip_unicode_paths(extra, extra_end - extra,
																	cd + cd_basic_len, fname_len,
																	(flags & 0x800u) != 0, upaths);

			for (unsigned int k = 0; k < nupaths; k++) {
				/* The name these readers show, listed as well */
				struct rspamd_archive_file *uf = g_malloc0(sizeof(*uf));

				rspamd_archive_file_try_utf(task, arch, uf, upaths[k].begin, upaths[k].len);

				if (uf->fname == NULL || g_string_equal(uf->fname, f->fname)) {
					rspamd_archive_file_free(uf);
				}
				else {
					uf->compressed_size = f->compressed_size;
					uf->uncompressed_size = f->uncompressed_size;
					uf->flags |= (f->flags & RSPAMD_ARCHIVE_FILE_ENCRYPTED) | RSPAMD_ARCHIVE_FILE_ALIAS |
								 RSPAMD_ARCHIVE_FILE_SAME_ENTRY;

					if (uf->flags & RSPAMD_ARCHIVE_FILE_OBFUSCATED) {
						arch->flags |= RSPAMD_ARCHIVE_HAS_OBFUSCATED_FILES;
					}

					if (!rspamd_archive_file_add(task, arch, uf)) {
						return RSPAMD_ZIP_CD_LIMIT;
					}

					/* Its record, as for any file listed */
					g_array_append_val(listed->records, cd);
				}
			}
		}

		nrecords++;

		if (overrun) {
			/*
			 * Readers that keep it go no further, others refuse the
			 * directory: the next choices are still tried
			 */
			return RSPAMD_ZIP_CD_PARTIAL;
		}

		cd += fname_len + comment_len + extra_len + cd_basic_len;

		if (open_end && cd < cd_end && (cd_end - cd < sizeof(cd_magic) || memcmp(cd, cd_magic, sizeof(cd_magic)) != 0)) {
			/* Its size is not known: the directory ends at the first other data */
			break;
		}
	}

	return RSPAMD_ZIP_CD_OK;
}

static enum rspamd_zip_cd_read
rspamd_archive_zip_read_cd(struct rspamd_task *task,
						   struct rspamd_archive *arch,
						   struct rspamd_zip_listed *listed,
						   const unsigned char *cd,
						   const unsigned char *cd_end,
						   const unsigned char *eocd,
						   gboolean open_end)
{
	enum rspamd_zip_cd_read read;

	listed->nprev = listed->records->len;

	if (listed->nprev > 0) {
		listed->prev = g_malloc(listed->nprev * sizeof(*listed->prev));
		memcpy(listed->prev, listed->records->data, listed->nprev * sizeof(*listed->prev));
		qsort(listed->prev, listed->nprev, sizeof(*listed->prev),
			  rspamd_archive_zip_record_cmp);
	}

	read = rspamd_archive_zip_read_records(task, arch, listed, cd, cd_end, eocd, open_end);

	g_free(listed->prev);
	listed->prev = NULL;
	listed->nprev = 0;

	return read;
}

/*
 * Lists the files of the sets of directories of an end record that read: the
 * zip64 values and the 32-bit ones, when they differ, are what different
 * readers take (Python and bsdtar the former, 7-Zip the latter). A directory
 * that does not read leaves no files; one that stops at a record running past
 * the end record keeps its files. Sets the set that read with the most data
 * in front of its archive, which rspamd_archive_zip_read_first looks into
 */
static enum rspamd_zip_cd_read
rspamd_archive_zip_read_sets(struct rspamd_task *task,
							 struct rspamd_archive *arch,
							 struct rspamd_zip_listed *listed,
							 const unsigned char *start,
							 const unsigned char *eocd,
							 const struct rspamd_zip_cd_set *sets,
							 unsigned int nsets,
							 const struct rspamd_zip_cd_set **pread_set)
{
	enum rspamd_zip_cd_read read, res = RSPAMD_ZIP_CD_INVALID;
	const struct rspamd_zip_cd_set *first_read = NULL;

	for (unsigned int i = 0; i < nsets; i++) {
		const struct rspamd_zip_cd_set *set = &sets[i];
		unsigned int mark = arch->files->len;

		read = rspamd_archive_zip_read_cd(task, arch, listed, start + set->offset,
										  start + set->offset + set->size, eocd,
										  set->open_end);

		if (read == RSPAMD_ZIP_CD_INVALID) {
			rspamd_archive_zip_unlist(task, arch, listed, mark);

			if (set->open_end && set->declared_size == 0) {
				/* Nothing there reads: the directory is empty, as the record says */
				read = RSPAMD_ZIP_CD_OK;
			}
			else if (set->alt_offset != G_MAXUINT64) {
				/* Only the directory where the record says can be read */
				read = rspamd_archive_zip_read_cd(task, arch, listed, start + set->alt_offset,
												  start + set->alt_offset + set->size,
												  eocd, FALSE);

				if (read == RSPAMD_ZIP_CD_INVALID) {
					rspamd_archive_zip_unlist(task, arch, listed, mark);
				}
			}
		}
		else if (read != RSPAMD_ZIP_CD_LIMIT && set->alt_offset != G_MAXUINT64) {
			/*
			 * The other directory, as far as it reads, which some readers
			 * list, also when the first one stops at a record running past
			 * the end record. Its records that the first one has listed
			 * are skipped
			 */
			rspamd_archive_zip_read_cd(task, arch, listed, start + set->alt_offset,
									   start + set->alt_offset + set->size,
									   eocd, FALSE);
		}

		if (read == RSPAMD_ZIP_CD_INVALID) {
			continue;
		}

		if (first_read == NULL ||
			(set->front != G_MAXUINT64 &&
			 (first_read->front == G_MAXUINT64 || set->front > first_read->front))) {
			first_read = set;
		}

		if (read == RSPAMD_ZIP_CD_LIMIT) {
			res = read;
			break;
		}

		if (read == RSPAMD_ZIP_CD_OK || res == RSPAMD_ZIP_CD_INVALID) {
			res = read;
		}
	}

	if (first_read != NULL) {
		*pread_set = first_read;
	}

	return res;
}

/* Whether a local header or a directory record is at `pos` */
static gboolean
rspamd_archive_zip_entry_follows(const unsigned char *start, uint64_t limit, uint64_t pos)
{
	static const unsigned char lh_magic[] = {0x50, 0x4b, 0x03, 0x04},
							   cd_magic[] = {0x50, 0x4b, 0x01, 0x02};

	return pos <= limit && limit - pos >= sizeof(lh_magic) &&
		   (memcmp(start + pos, lh_magic, sizeof(lh_magic)) == 0 ||
			memcmp(start + pos, cd_magic, sizeof(cd_magic)) == 0);
}

/*
 * The local headers a walk reached: one per name and extra field, which
 * copies of a header do not hide another one behind
 */
struct rspamd_zip_locals {
	GArray *lhs;        /* uint64_t offsets */
	GHashTable *seen;   /* rspamd_ftok_t * over the name and extra field */
	gboolean truncated; /* some were dropped at the files limit */
};

static unsigned int
rspamd_archive_ftok_hash(gconstpointer key)
{
	const rspamd_ftok_t *tok = (const rspamd_ftok_t *) key;

	return rspamd_archive_bytes_hash(tok->begin, tok->len);
}

static gboolean
rspamd_archive_ftok_equal(gconstpointer a, gconstpointer b)
{
	return rspamd_ftok_cmp((const rspamd_ftok_t *) a, (const rspamd_ftok_t *) b) == 0;
}

static rspamd_ftok_t *
rspamd_archive_ftok_dup(const rspamd_ftok_t *tok)
{
	rspamd_ftok_t *res = g_new(rspamd_ftok_t, 1);

	*res = *tok;

	return res;
}

static void
rspamd_archive_zip_locals_init(struct rspamd_zip_locals *locals)
{
	locals->lhs = g_array_new(FALSE, FALSE, sizeof(uint64_t));
	locals->seen = g_hash_table_new_full(rspamd_archive_ftok_hash, rspamd_archive_ftok_equal,
										 g_free, NULL);
	locals->truncated = FALSE;
}

static void
rspamd_archive_zip_locals_free(struct rspamd_zip_locals *locals)
{
	g_array_free(locals->lhs, TRUE);
	g_hash_table_unref(locals->seen);
}

/*
 * A data descriptor at `at` for the data from `data`: the size it holds is
 * their distance and an entry follows it. With its signature or without
 * (`signed_only` FALSE), 32 or 64-bit. Returns its end, or G_MAXUINT64
 */
static uint64_t
rspamd_archive_zip_descriptor_at(const unsigned char *start, uint64_t limit,
								 uint64_t data, uint64_t at, gboolean signed_only)
{
	static const unsigned char dd_magic[] = {0x50, 0x4b, 0x07, 0x08};
	gboolean has_magic = at <= limit && limit - at >= sizeof(dd_magic) &&
						 memcmp(start + at, dd_magic, sizeof(dd_magic)) == 0;

	for (unsigned int with_magic = 0; with_magic < 2; with_magic++) {
		/* The sizes follow the CRC, which follows the signature */
		uint64_t size_off = with_magic ? 8 : 4;

		if ((with_magic && !has_magic) || (!with_magic && signed_only)) {
			continue;
		}

		for (unsigned int wide = 0; wide < 2; wide++) {
			uint64_t len = size_off + (wide ? 16 : 8), dsize;

			if (at > limit || limit - at < len) {
				continue;
			}

			if (wide) {
				memcpy(&dsize, start + at + size_off, sizeof(dsize));
				dsize = GUINT64_FROM_LE(dsize);
			}
			else {
				uint32_t dsize32;

				memcpy(&dsize32, start + at + size_off, sizeof(dsize32));
				dsize = GUINT32_FROM_LE(dsize32);
			}

			if (dsize == at - data && rspamd_archive_zip_entry_follows(start, limit, at + len)) {
				return at + len;
			}
		}
	}

	return G_MAXUINT64;
}

/*
 * Walks the archive at the start of the data as 7-Zip and streaming readers
 * do: each local header, its data by the size it holds, its data descriptor,
 * up to the central directory, whose records are walked by their lengths too.
 * Data that looks like a directory and its end record, in a file or in a
 * record, is passed this way. The local headers walked are kept in `locals`.
 * Returns where the end record of that archive is: right after its
 * directory, or, when the walk cannot go on, at the local header it stopped
 * at
 */
static uint64_t
rspamd_archive_zip_walk_first(const unsigned char *start, uint64_t limit,
							  struct rspamd_zip_locals *locals)
{
	static const unsigned char lh_magic[] = {0x50, 0x4b, 0x03, 0x04},
							   cd_magic[] = {0x50, 0x4b, 0x01, 0x02},
							   dd_magic[] = {0x50, 0x4b, 0x07, 0x08},
							   eocd_magic[] = {0x50, 0x4b, 0x05, 0x06},
							   z64_eocd_magic[] = {0x50, 0x4b, 0x06, 0x06},
							   z64_loc_magic[] = {0x50, 0x4b, 0x06, 0x07};
	const uint64_t cd_basic_len = 46, lh_basic_len = 30;
	uint64_t pos = 0, entry = 0;
	/* A search for a descriptor read up to the limit: not done again, which would cost a square */
	gboolean search_failed = FALSE;

	while (limit - pos >= lh_basic_len && memcmp(start + pos, lh_magic, sizeof(lh_magic)) == 0) {
		uint16_t flags, fname_len, extra_len;
		uint32_t csize32;
		uint64_t data, csize, next = G_MAXUINT64;

		entry = pos;
		memcpy(&flags, start + pos + 6, sizeof(flags));
		flags = GUINT16_FROM_LE(flags);
		memcpy(&csize32, start + pos + 18, sizeof(csize32));
		csize = GUINT32_FROM_LE(csize32);
		memcpy(&fname_len, start + pos + 26, sizeof(fname_len));
		memcpy(&extra_len, start + pos + 28, sizeof(extra_len));
		data = pos + lh_basic_len + GUINT16_FROM_LE(fname_len) + GUINT16_FROM_LE(extra_len);

		if (data > limit) {
			return entry;
		}

		if (data > pos + lh_basic_len) {
			rspamd_ftok_t key = {.begin = (const char *) start + pos + lh_basic_len,
								 .len = data - pos - lh_basic_len};

			if (!g_hash_table_contains(locals->seen, &key)) {
				if (locals->lhs->len < max_archive_files) {
					g_hash_table_add(locals->seen, rspamd_archive_ftok_dup(&key));
					g_array_append_val(locals->lhs, entry);
				}
				else {
					locals->truncated = TRUE;
				}
			}
		}

		if (csize == G_MAXUINT32) {
			/* The zip64 extra field: the uncompressed size, then the compressed one */
			uint64_t extra = data - GUINT16_FROM_LE(extra_len);

			csize = G_MAXUINT64;

			while (data - extra >= 4) {
				uint16_t id, len;

				memcpy(&id, start + extra, sizeof(id));
				memcpy(&len, start + extra + 2, sizeof(len));
				len = GUINT16_FROM_LE(len);

				if (data - extra - 4 < len) {
					break;
				}

				if (GUINT16_FROM_LE(id) == 0x0001 && len >= 16) {
					memcpy(&csize, start + extra + 4 + 8, sizeof(csize));
					csize = GUINT64_FROM_LE(csize);
					break;
				}

				extra += 4 + len;
			}

			if (csize == G_MAXUINT64) {
				return entry;
			}
		}

		if (flags & 0x8) {
			/*
			 * The sizes are in the descriptor after the data. 7-Zip takes the
			 * first one whose size is its distance from the data, whatever
			 * the header says, so a size in the header that leads inside the
			 * data does not lead the walk; one at that size, unsigned too, is
			 * the next choice
			 */
			if (!search_failed) {
				const unsigned char *q = start + data, *end = start + limit;

				while (end - q >= 16 && (q = memchr(q, dd_magic[0], end - q - 15)) != NULL) {
					if (memcmp(q, dd_magic, sizeof(dd_magic)) == 0 &&
						(next = rspamd_archive_zip_descriptor_at(start, limit, data, q - start,
																 TRUE)) != G_MAXUINT64) {
						break;
					}

					q++;
				}

				search_failed = next == G_MAXUINT64;
			}

			if (next == G_MAXUINT64 && csize != 0 && csize <= limit - data) {
				next = rspamd_archive_zip_descriptor_at(start, limit, data, data + csize, FALSE);
			}
		}
		else if (csize <= limit - data) {
			next = data + csize;
		}

		if (next == G_MAXUINT64) {
			return entry;
		}

		pos = next;
	}

	if (pos == 0 || limit - pos < sizeof(cd_magic) ||
		memcmp(start + pos, cd_magic, sizeof(cd_magic)) != 0) {
		return entry;
	}

	/* The directory */
	uint64_t cd_start = pos;

	while (limit - pos >= cd_basic_len && memcmp(start + pos, cd_magic, sizeof(cd_magic)) == 0) {
		uint16_t fname_len, extra_len, comment_len;
		uint64_t len;

		memcpy(&fname_len, start + pos + 28, sizeof(fname_len));
		memcpy(&extra_len, start + pos + 30, sizeof(extra_len));
		memcpy(&comment_len, start + pos + 32, sizeof(comment_len));
		len = cd_basic_len + GUINT16_FROM_LE(fname_len) + GUINT16_FROM_LE(extra_len) +
			  GUINT16_FROM_LE(comment_len);

		if (len > limit - pos) {
			break;
		}

		pos += len;
	}

	/*
	 * Records whose lengths run past others, or past the end record, are
	 * not walked through: the end record is then looked for from the start
	 * of the directory
	 */
	if (limit - pos >= 12 && memcmp(start + pos, z64_eocd_magic, sizeof(z64_eocd_magic)) == 0) {
		/* The zip64 end record and its locator, by their sizes: data in them is passed too */
		uint64_t z64_size, after;

		memcpy(&z64_size, start + pos + 4, sizeof(z64_size));
		z64_size = GUINT64_FROM_LE(z64_size);

		if (z64_size <= limit - pos - 12) {
			after = pos + 12 + z64_size;

			if (limit - after >= 20 && memcmp(start + after, z64_loc_magic, sizeof(z64_loc_magic)) == 0) {
				after += 20;
			}

			if (limit - after >= sizeof(eocd_magic) &&
				memcmp(start + after, eocd_magic, sizeof(eocd_magic)) == 0) {
				return after;
			}
		}

		return pos;
	}

	if (limit - pos < sizeof(eocd_magic) ||
		memcmp(start + pos, eocd_magic, sizeof(eocd_magic)) != 0) {
		return cd_start;
	}

	return pos;
}

/*
 * The files of the local headers walked that no directory listed: 7-Zip
 * lists these entries too, and so do readers that go by local headers
 * (bsdtar, macOS), so that a directory that names other files, or data that
 * looks like a directory, does not hide them
 */
static void
rspamd_archive_zip_list_local(struct rspamd_task *task,
							  struct rspamd_archive *arch,
							  struct rspamd_zip_listed *listed,
							  const unsigned char *start,
							  struct rspamd_zip_locals *locals)
{
	const uint64_t lh_basic_len = 30;
	GHashTable *names, *raw_names;

	if (locals->truncated) {
		arch->flags |= RSPAMD_ARCHIVE_FILES_TRUNCATED;
	}

	if (locals->lhs->len == 0) {
		return;
	}

	names = g_hash_table_new(rspamd_archive_gstring_hash, (GEqualFunc) g_string_equal);
	/* Names as they are, each converted once: a name of a record is not again */
	raw_names = g_hash_table_new_full(rspamd_archive_ftok_hash, rspamd_archive_ftok_equal,
									  g_free, NULL);

	for (unsigned int i = 0; i < arch->files->len; i++) {
		struct rspamd_archive_file *f = g_ptr_array_index(arch->files, i);

		if (f->fname) {
			g_hash_table_add(names, f->fname);
		}
	}

	for (unsigned int i = 0; i < listed->records->len; i++) {
		const unsigned char *cd = g_array_index(listed->records, const unsigned char *, i);
		uint16_t fname_len;
		rspamd_ftok_t key;

		memcpy(&fname_len, cd + 28, sizeof(fname_len));
		key.begin = (const char *) cd + 46;
		key.len = GUINT16_FROM_LE(fname_len);
		g_hash_table_add(raw_names, rspamd_archive_ftok_dup(&key));
	}

	for (unsigned int i = 0; i < locals->lhs->len; i++) {
		const unsigned char *lh = start + g_array_index(locals->lhs, uint64_t, i);
		uint16_t flags, fname_len, extra_len;
		uint32_t csize, usize;
		rspamd_ftok_t lh_names[1 + rspamd_zip_entry_names];
		unsigned int nlh_names;
		gboolean stop = FALSE, listed_one = FALSE;

		memcpy(&fname_len, lh + 26, sizeof(fname_len));
		fname_len = GUINT16_FROM_LE(fname_len);
		memcpy(&extra_len, lh + 28, sizeof(extra_len));
		extra_len = GUINT16_FROM_LE(extra_len);
		memcpy(&flags, lh + 6, sizeof(flags));
		memcpy(&csize, lh + 18, sizeof(csize));
		memcpy(&usize, lh + 22, sizeof(usize));

		/* Its name, then the other names readers show of it */
		lh_names[0].begin = (const char *) lh + lh_basic_len;
		lh_names[0].len = fname_len;
		nlh_names = 1 + rspamd_archive_zip_unicode_paths(lh + lh_basic_len + fname_len, extra_len,
														 lh + lh_basic_len, fname_len,
														 (GUINT16_FROM_LE(flags) & 0x800u) != 0, lh_names + 1);

		for (unsigned int k = 0; k < nlh_names; k++) {
			struct rspamd_archive_file *f;
			const rspamd_ftok_t *key = &lh_names[k];

			if (key->len == 0 || g_hash_table_contains(raw_names, key)) {
				continue;
			}

			g_hash_table_add(raw_names, rspamd_archive_ftok_dup(key));
			f = g_malloc0(sizeof(*f));
			rspamd_archive_file_try_utf(task, arch, f, key->begin, key->len);

			if (f->fname == NULL || g_hash_table_contains(names, f->fname)) {
				rspamd_archive_file_free(f);
				continue;
			}

			f->compressed_size = GUINT32_FROM_LE(csize);
			f->uncompressed_size = GUINT32_FROM_LE(usize);
			/*
			 * Mostly a file of the directory under another name: counts of
			 * files go by the directory
			 */
			f->flags |= RSPAMD_ARCHIVE_FILE_ALIAS;

			if (listed_one) {
				/* Another name of this local header, listed after it */
				f->flags |= RSPAMD_ARCHIVE_FILE_SAME_ENTRY;
			}

			if (GUINT16_FROM_LE(flags) & 0x41u) {
				f->flags |= RSPAMD_ARCHIVE_FILE_ENCRYPTED;
			}

			if (f->flags & RSPAMD_ARCHIVE_FILE_OBFUSCATED) {
				arch->flags |= RSPAMD_ARCHIVE_HAS_OBFUSCATED_FILES;
			}

			if (!rspamd_archive_file_add(task, arch, f)) {
				stop = TRUE;
				break;
			}

			listed_one = TRUE;
			g_hash_table_add(names, f->fname);
			msg_debug_archive("found file in a local header of zip archive: %v", f->fname);
		}

		if (stop) {
			break;
		}
	}

	g_hash_table_unref(names);
	g_hash_table_unref(raw_names);
}

/*
 * The local headers of the archive that starts at `base`, up to its
 * directory at `cd_offset`: the files that no directory listed
 */
static void
rspamd_archive_zip_list_main(struct rspamd_task *task,
							 struct rspamd_archive *arch,
							 struct rspamd_zip_listed *listed,
							 const unsigned char *start,
							 uint64_t base,
							 uint64_t cd_offset)
{
	static const unsigned char lh_magic[] = {0x50, 0x4b, 0x03, 0x04};
	struct rspamd_zip_locals locals;

	if (base >= cd_offset || cd_offset - base < sizeof(lh_magic) ||
		memcmp(start + base, lh_magic, sizeof(lh_magic)) != 0) {
		return;
	}

	rspamd_archive_zip_locals_init(&locals);
	rspamd_archive_zip_walk_first(start + base, cd_offset - base, &locals);
	rspamd_archive_zip_list_local(task, arch, listed, start + base, &locals);
	rspamd_archive_zip_locals_free(&locals);
}

/*
 * End records in [p, end) of an archive at the start of the data, whose
 * directory is right before them: the first one that lists files does.
 * Returns whether one did
 */
static gboolean
rspamd_archive_zip_scan_first(struct rspamd_task *task,
							  struct rspamd_archive *arch,
							  struct rspamd_zip_listed *listed,
							  const unsigned char *start,
							  const unsigned char *p,
							  const unsigned char *end)
{
	static const unsigned char cd_magic[] = {0x50, 0x4b, 0x01, 0x02},
							   eocd_magic[] = {0x50, 0x4b, 0x05, 0x06};
	const uint64_t cd_basic_len = 46;
	/* Records tried, each a directory read: not free */
	const unsigned int max_candidates = 8;
	unsigned int candidates = 0;

	while (end - p >= 22 && candidates < max_candidates) {
		p = memchr(p, eocd_magic[0], end - p - 21);

		if (p == NULL) {
			break;
		}

		if (memcmp(p, eocd_magic, sizeof(eocd_magic)) == 0) {
			struct rspamd_zip_cd_set sets[2];
			unsigned int nsets = 0, mark = arch->files->len;
			gboolean read_any = FALSE;

			if (rspamd_archive_zip_check_eocd(start, p, sets, &nsets) == RSPAMD_ZIP_EOCD_USABLE) {
				/* An archive at the start, its directory right before its record */
				for (unsigned int i = 0; i < nsets; i++) {
					const unsigned char *cd = start + sets[i].offset;
					uint16_t fname_len;

					if (sets[i].open_end || sets[i].declared_size < sizeof(cd_magic) ||
						sets[i].front != 0) {
						continue;
					}

					/* Its first record must read, which the directory read checks again */
					if ((uint64_t) (p - cd) < cd_basic_len || memcmp(cd, cd_magic, sizeof(cd_magic)) != 0) {
						continue;
					}

					memcpy(&fname_len, cd + 28, sizeof(fname_len));

					if ((uint64_t) (p - cd) < cd_basic_len + GUINT16_FROM_LE(fname_len)) {
						continue;
					}

					candidates++;

					/*
					 * Both directories, as for the last archive; their records
					 * are kept as far as they read
					 */
					if (rspamd_archive_zip_read_cd(task, arch, listed, cd, cd + sets[i].size,
												   p, FALSE) != RSPAMD_ZIP_CD_INVALID) {
						read_any = TRUE;
					}
				}
			}

			if (read_any || arch->files->len > mark) {
				return TRUE;
			}
		}

		p++;
	}

	return FALSE;
}

/*
 * An archive with data in front of it may follow another archive (`cat a.zip
 * b.zip`, the last one possibly empty): readers that take the record at the
 * end list the last one, but 7-Zip and WinRAR read from the start and list
 * the first one. That is the record after its entries, else the first one,
 * zip64 or not, whose offsets count from the start of the data and describe
 * the directory right before it; its files are listed too, and so are the
 * local headers walked. Sets `*last_start` to where the last archive starts
 * when its offsets count from the start of the data
 */
static void
rspamd_archive_zip_read_first(struct rspamd_task *task,
							  struct rspamd_archive *arch,
							  struct rspamd_zip_listed *listed,
							  const unsigned char *start,
							  const unsigned char *last_eocd,
							  const struct rspamd_zip_cd_set *last_set,
							  uint64_t *last_start)
{
	static const unsigned char lh_magic[] = {0x50, 0x4b, 0x03, 0x04},
							   cd_magic[] = {0x50, 0x4b, 0x01, 0x02};
	const uint64_t cd_basic_len = 46, lh_basic_len = 30;
	uint64_t front = last_set->front, limit = last_eocd - start, walked;
	struct rspamd_zip_locals locals;

	if (front == G_MAXUINT64 || limit < sizeof(lh_magic) ||
		memcmp(start, lh_magic, sizeof(lh_magic)) != 0) {
		return;
	}

	if (front == 0) {
		/*
		 * Offsets that count from the start of the data (`zip -A` after
		 * `cat`): the last archive starts where its entries do (the local
		 * headers its records point to, with their names), or at an empty
		 * directory
		 */
		if (last_set->declared_size < sizeof(cd_magic)) {
			front = last_set->declared_offset;
		}
		else {
			const unsigned char *cd = start + last_set->offset,
								*cd_end = cd + last_set->size;

			front = G_MAXUINT64;

			while (cd < cd_end && (uint64_t) (cd_end - cd) >= cd_basic_len &&
				   memcmp(cd, cd_magic, sizeof(cd_magic)) == 0) {
				uint32_t lh_offset;
				uint16_t fname_len, extra_len, comment_len, lh_fname_len;

				memcpy(&lh_offset, cd + 42, sizeof(lh_offset));
				lh_offset = GUINT32_FROM_LE(lh_offset);
				memcpy(&fname_len, cd + 28, sizeof(fname_len));
				fname_len = GUINT16_FROM_LE(fname_len);
				memcpy(&extra_len, cd + 30, sizeof(extra_len));
				memcpy(&comment_len, cd + 32, sizeof(comment_len));

				if ((uint64_t) (cd_end - cd) >= cd_basic_len + fname_len &&
					(uint64_t) lh_offset + lh_basic_len + fname_len <= limit &&
					memcmp(start + lh_offset, lh_magic, sizeof(lh_magic)) == 0) {
					memcpy(&lh_fname_len, start + lh_offset + 26, sizeof(lh_fname_len));

					if (GUINT16_FROM_LE(lh_fname_len) == fname_len &&
						memcmp(start + lh_offset + lh_basic_len, cd + cd_basic_len, fname_len) == 0) {
						front = MIN(front, lh_offset);
					}
				}

				cd += cd_basic_len + fname_len + GUINT16_FROM_LE(extra_len) +
					  GUINT16_FROM_LE(comment_len);
			}
		}

		if (front != G_MAXUINT64) {
			*last_start = front;
		}

		if (front == G_MAXUINT64 || front == 0) {
			return;
		}
	}

	if (front > limit) {
		return;
	}

	/*
	 * The first archive ends where the last one starts, and its end record
	 * is after its entries. When nothing is found there, the records in
	 * front of that place are tried as well
	 */
	rspamd_archive_zip_locals_init(&locals);
	walked = rspamd_archive_zip_walk_first(start, front, &locals);

	if (!rspamd_archive_zip_scan_first(task, arch, listed, start, start + walked, start + front) &&
		walked > 0) {
		rspamd_archive_zip_scan_first(task, arch, listed, start, start,
									  start + MIN(front, walked + 21));
	}

	rspamd_archive_zip_list_local(task, arch, listed, start, &locals);
	rspamd_archive_zip_locals_free(&locals);
}

/*
 * Whether a local header at `pos` reads as one that a writer of zip files
 * made: a check for a header found by its magic in data of another type,
 * where these four bytes may stand for something else
 */
static gboolean
rspamd_archive_zip_lh_plausible(const unsigned char *start, uint64_t limit, uint64_t pos)
{
	const uint64_t lh_basic_len = 30;
	uint16_t version, method, fname_len, extra_len;

	if (pos > limit || limit - pos < lh_basic_len) {
		return FALSE;
	}

	memcpy(&version, start + pos + 4, sizeof(version));
	memcpy(&method, start + pos + 8, sizeof(method));
	memcpy(&fname_len, start + pos + 26, sizeof(fname_len));
	memcpy(&extra_len, start + pos + 28, sizeof(extra_len));
	version = GUINT16_FROM_LE(version);
	method = GUINT16_FROM_LE(method);
	fname_len = GUINT16_FROM_LE(fname_len);
	extra_len = GUINT16_FROM_LE(extra_len);

	/* The version needed to extract is at most 6.3, with no system in it */
	if (version > 63 || fname_len == 0 ||
		limit - pos - lh_basic_len < (uint64_t) fname_len + extra_len) {
		return FALSE;
	}

	/* Methods of the specification, the last ones being AES and its neighbours */
	if (method > 20 && !(method >= 93 && method <= 99)) {
		return FALSE;
	}

	for (unsigned int i = 0; i < fname_len; i++) {
		if (start[pos + lh_basic_len + i] < 0x20) {
			return FALSE;
		}
	}

	return TRUE;
}

/*
 * An archive with no central directory that reads (cut, or broken on
 * purpose) is still read by what goes by the local headers: readers of a
 * stream, and the repair modes of the others. Its entries are listed from
 * the first local header: the one at the start of the data, else, as for a
 * self-extracting archive, one found in the first part of the data
 * (`search`). Returns whether a file was listed
 */
static gboolean
rspamd_archive_zip_list_stream(struct rspamd_task *task,
							   struct rspamd_archive *arch,
							   struct rspamd_zip_listed *listed,
							   const unsigned char *start,
							   uint64_t len,
							   gboolean strict)
{
	static const unsigned char lh_magic[] = {0x50, 0x4b, 0x03, 0x04};
	/* As far as the readers look for the start of an archive, and a few places only */
	const uint64_t max_front = 1024 * 1024;
	const unsigned int max_candidates = 8;
	unsigned int candidates = 0, mark = arch->files->len;
	uint64_t pos = 0;

	while (len - pos >= sizeof(lh_magic) && pos <= max_front && candidates < max_candidates) {
		const unsigned char *q;

		if (pos == 0 && memcmp(start, lh_magic, sizeof(lh_magic)) == 0) {
			q = start;
		}
		else {
			goffset off = rspamd_substring_search((const char *) start + pos,
												  MIN(len - pos, max_front + sizeof(lh_magic) - pos),
												  (const char *) lh_magic, sizeof(lh_magic));

			if (off == -1) {
				break;
			}

			q = start + pos + off;
		}

		pos = q - start;

		if ((!strict && pos == 0) || rspamd_archive_zip_lh_plausible(start, len, pos)) {
			struct rspamd_zip_locals locals;

			candidates++;
			rspamd_archive_zip_locals_init(&locals);
			rspamd_archive_zip_walk_first(start + pos, len - pos, &locals);
			rspamd_archive_zip_list_local(task, arch, listed, start + pos, &locals);
			rspamd_archive_zip_locals_free(&locals);

			if (arch->files->len > mark) {
				/* There is no directory that these would be other names of */
				for (unsigned int i = mark; i < arch->files->len; i++) {
					struct rspamd_archive_file *f = g_ptr_array_index(arch->files, i);

					if (!(f->flags & RSPAMD_ARCHIVE_FILE_SAME_ENTRY)) {
						f->flags &= ~RSPAMD_ARCHIVE_FILE_ALIAS;
					}
				}

				return TRUE;
			}
		}

		pos++;
	}

	return FALSE;
}

static struct rspamd_archive *
rspamd_archive_zip_new(struct rspamd_task *task, struct rspamd_mime_part *part)
{
	struct rspamd_archive *arch = rspamd_mempool_alloc0(task->task_pool, sizeof(*arch));

	arch->files = g_ptr_array_new();
	arch->type = RSPAMD_ARCHIVE_ZIP;

	if (part->cd) {
		arch->archive_name = &part->cd->filename;
	}

	rspamd_mempool_add_destructor(task->task_pool, rspamd_archive_dtor, arch);

	return arch;
}

/*
 * `sniff`: the part was not detected as a zip file (data in front of the
 * archive, as in a self-extracting one). Nothing is said when it is not an
 * archive, and one with no files is not taken as an archive
 */
static void
rspamd_archive_process_zip(struct rspamd_task *task,
						   struct rspamd_mime_part *part,
						   gboolean sniff)
{
	const unsigned char *p, *start;
	const uint32_t eocd_magic = 0x06054b50;
	/* The record is followed by a comment of up to 64 KB */
	const unsigned int max_processed = G_MAXUINT16;
	struct rspamd_zip_cd_set sets[2];
	unsigned int nsets = 0;
	uint32_t processed = 0;
	/* Directories are read for a few records only: each read is not free */
	unsigned int records_read = 0;
	const unsigned int max_records_read = 4;
	struct rspamd_archive *arch = NULL;
	enum rspamd_zip_cd_read read = RSPAMD_ZIP_CD_INVALID;
	const struct rspamd_zip_cd_set *read_set = NULL;
	const unsigned char *read_eocd = NULL;
	/* The sets of the record that was read, as `sets` changes with each record */
	struct rspamd_zip_cd_set read_set_copy;
	struct rspamd_zip_listed listed = {NULL, NULL, 0};

	/*
	 * Need at least 22 bytes for a minimal EOCD record; otherwise the
	 * scan below would compute a pointer below parsed_data.begin (UB).
	 */
	if (part->parsed_data.len < 22) {
		return;
	}

	/* Zip files have interesting data at the end of archive */
	p = part->parsed_data.begin + part->parsed_data.len - 1;
	start = part->parsed_data.begin;
	listed.records = g_array_new(FALSE, FALSE, sizeof(const unsigned char *));

	/*
	 * Search for EOCD: it is 22 bytes followed by a comment of up to 64 KB,
	 * as far back as zip readers look. They use the last record; the comment
	 * may hold the magic as well, so skip records that describe no central
	 * directory, or none that reads. `p` points to the last character.
	 */
	p -= 21;

	while (p >= start && processed <= max_processed) {
		uint32_t t;

		memcpy(&t, p, sizeof(t));

		if (GUINT32_FROM_LE(t) == eocd_magic) {
			enum rspamd_zip_eocd_check check = rspamd_archive_zip_check_eocd(start, p,
																			 sets, &nsets);

			if (check == RSPAMD_ZIP_EOCD_USABLE) {
				if (arch == NULL) {
					arch = rspamd_archive_zip_new(task, part);

					if (!rspamd_archive_file_limit_check(task, arch)) {
						goto set;
					}
				}

				enum rspamd_zip_cd_read record_read = rspamd_archive_zip_read_sets(task, arch, &listed,
																				   start, p, sets, nsets, &read_set);

				if (record_read != RSPAMD_ZIP_CD_INVALID) {
					read_eocd = p;
					read = record_read;
					read_set_copy = *read_set;
					read_set = &read_set_copy;
				}

				/*
				 * A directory that stopped at a record running past the end
				 * record keeps its files, and earlier records are looked at
				 */
				if ((record_read != RSPAMD_ZIP_CD_INVALID && record_read != RSPAMD_ZIP_CD_PARTIAL) ||
					++records_read >= max_records_read) {
					break;
				}
			}
			else if (check == RSPAMD_ZIP_EOCD_STOP) {
				break;
			}
		}

		p--;
		processed++;
	}

	if (read == RSPAMD_ZIP_CD_INVALID) {
		/* No directory: the local headers are what is left to go by */
		if (arch == NULL) {
			arch = rspamd_archive_zip_new(task, part);
		}

		if (rspamd_archive_file_limit_check(task, arch) &&
			rspamd_archive_zip_list_stream(task, arch, &listed, start,
										   part->parsed_data.len, sniff)) {
			msg_info_task("zip archive has no central directory that reads: "
						  "%ud names are listed by its local headers",
						  arch->files->len);
			goto set;
		}

		if (!sniff) {
			/* Not a zip file */
			msg_info_task("zip archive is invalid (no usable EOCD)");
		}

		g_array_free(listed.records, TRUE);

		return;
	}

	if (read != RSPAMD_ZIP_CD_LIMIT && read_set != NULL) {
		/* Where the archive starts: offsets count from the start of the data when not known */
		uint64_t last_start = read_set->front == G_MAXUINT64 ? 0 : read_set->front;

		/* Data in front of the archive, which may be another archive */
		rspamd_archive_zip_read_first(task, arch, &listed, start, read_eocd, read_set, &last_start);
		rspamd_archive_zip_list_main(task, arch, &listed, start, last_start, read_set->offset);
	}

set:
	g_array_free(listed.records, TRUE);

	if (sniff && arch->files->len == 0) {
		return;
	}

	part->part_type = RSPAMD_MIME_PART_ARCHIVE;
	part->specific.arch = arch;

	arch->size = part->parsed_data.len;
}

/*
 * Readers of rar 4 archives: each goes from a header to the next in its own
 * way. libarchive is followed a second time where it can go two ways
 */
enum rspamd_rar4_walker {
	RSPAMD_RAR4_WALK_UNRAR = 0,
	RSPAMD_RAR4_WALK_7ZIP,
	RSPAMD_RAR4_WALK_LIBARCHIVE,
	RSPAMD_RAR4_WALK_LIBARCHIVE_FORK,
	RSPAMD_RAR4_WALKERS,
};

/* Where a reader is, and what it keeps from a header to the next */
struct rspamd_rar4_walk {
	const unsigned char *at; /* NULL once it stops */
	gboolean opening;        /* unrar looks for the main header */
	gboolean volume;         /* libarchive: the last main header is of a volume */
	unsigned int split_ends; /* libarchive: end blocks it crosses for the rest of a split file */
};

/*
 * A header as unrar reads it: a field that runs past its end reads as zero,
 * and the next field is read from where that one began
 */
struct rspamd_rar_raw {
	const unsigned char *p;
	gsize len; /* bytes there */
	gsize pos;
	gsize size; /* bytes unrar has: zeros past len */
};

static inline unsigned int
rspamd_rar_raw_byte(const struct rspamd_rar_raw *raw, gsize i)
{
	return i < raw->len ? raw->p[i] : 0;
}

static inline unsigned int
rspamd_rar_raw_get1(struct rspamd_rar_raw *raw)
{
	return raw->pos < raw->size ? rspamd_rar_raw_byte(raw, raw->pos++) : 0;
}

static inline unsigned int
rspamd_rar_raw_get2(struct rspamd_rar_raw *raw)
{
	unsigned int v = 0;

	if (raw->pos + 1 < raw->size) {
		v = rspamd_rar_raw_byte(raw, raw->pos) | (rspamd_rar_raw_byte(raw, raw->pos + 1) << 8);
		raw->pos += 2;
	}

	return v;
}

static inline uint32_t
rspamd_rar_raw_get4(struct rspamd_rar_raw *raw)
{
	uint32_t v = 0;

	if (raw->pos + 3 < raw->size) {
		v = (uint32_t) rspamd_rar_raw_byte(raw, raw->pos) | ((uint32_t) rspamd_rar_raw_byte(raw, raw->pos + 1) << 8) |
			((uint32_t) rspamd_rar_raw_byte(raw, raw->pos + 2) << 16) |
			((uint32_t) rspamd_rar_raw_byte(raw, raw->pos + 3) << 24);
		raw->pos += 4;
	}

	return v;
}

/* Fields of a file or service header */
struct rspamd_rar4_file_head {
	uint64_t pack_size;
	uint64_t unp_size;
	gsize name_off;
	unsigned int name_size;
};

static void
rspamd_rar4_read_file_head(struct rspamd_rar_raw *raw, unsigned int flags,
						   struct rspamd_rar4_file_head *fh)
{
	uint32_t low_pack, low_unp, high_pack = 0, high_unp = 0;

	low_pack = rspamd_rar_raw_get4(raw);
	low_unp = rspamd_rar_raw_get4(raw);
	/* Host OS, CRC, time, version and method */
	(void) rspamd_rar_raw_get1(raw);
	(void) rspamd_rar_raw_get4(raw);
	(void) rspamd_rar_raw_get4(raw);
	(void) rspamd_rar_raw_get1(raw);
	(void) rspamd_rar_raw_get1(raw);
	fh->name_size = rspamd_rar_raw_get2(raw);
	/* Attributes */
	(void) rspamd_rar_raw_get4(raw);

	if (flags & 0x100) {
		/* High 32 bits of the sizes */
		high_pack = rspamd_rar_raw_get4(raw);
		high_unp = rspamd_rar_raw_get4(raw);
	}

	fh->pack_size = ((uint64_t) high_pack << 32) | low_pack;
	fh->unp_size = ((uint64_t) high_unp << 32) | low_unp;
	fh->name_off = raw->pos;
}

/* A file header that 7-Zip and libarchive take: whole, with all its fields and its name */
static inline gboolean
rspamd_rar4_file_head_whole(const struct rspamd_rar4_file_head *fh, unsigned int flags,
							uint64_t head_size, uint64_t avail, gboolean name_in_head)
{
	uint64_t fixed = 7 + 25 + ((flags & 0x100) ? 8 : 0);

	return head_size <= avail && head_size >= fixed &&
		   (!name_in_head || fh->name_size <= head_size - fixed);
}

/* The next header after a header and its data, NULL past the end */
static inline const unsigned char *
rspamd_rar_skip(const unsigned char *p, const unsigned char *end,
				uint64_t head_size, uint64_t data)
{
	uint64_t avail = end - p;

	if (head_size > avail || data > avail - head_size) {
		return NULL;
	}

	return p + head_size + data;
}

static gboolean
rspamd_archive_rar4_add_file(struct rspamd_task *task, struct rspamd_archive *arch,
							 const unsigned char *p, gsize avail, unsigned int flags,
							 const struct rspamd_rar4_file_head *fh)
{
	struct rspamd_archive_file *f;
	unsigned int fname_len = fh->name_size;
	/* Names of the Unicode version, and the length of the name before it */
	GString *unicode_names[RSPAMD_RAR4_UNICODE_READERS];
	unsigned int nunicode_names = 0;
	gsize ascii_len = avail;
	gboolean listed = TRUE, capped = FALSE;

	f = g_malloc0(sizeof(*f));

	if (flags & 0x200) {
		/* We have unicode + normal version */
		const unsigned char *tmp;

		tmp = memchr(p, '\0', avail);

		if (tmp != NULL || avail < fname_len) {
			ascii_len = tmp ? (gsize) (tmp - p) : avail;
			nunicode_names = rspamd_archive_rar4_unicode_names(p, avail, fname_len, ascii_len,
															   unicode_names, &capped);
		}

		if (nunicode_names > 0) {
			/* Readers show it instead of the name before the NUL */
			rspamd_archive_file_try_utf(task, arch, f, unicode_names[0]->str,
										unicode_names[0]->len);

			if (capped) {
				/* No file system takes such a name: only its ends are listed */
				f->flags |= RSPAMD_ARCHIVE_FILE_OBFUSCATED;
			}
			msg_debug_archive("found unicode filename in rarv4 archive: %v",
							  f->fname);
		}
		else if (ascii_len < avail || avail < fname_len) {
			/* Just use ASCII version */
			rspamd_archive_file_try_utf(task, arch, f, p, ascii_len);
			msg_debug_archive("found ascii filename in rarv4 archive: %v",
							  f->fname);
		}
		else {
			/* We have UTF8 filename, use it as is */
			rspamd_archive_file_try_utf(task, arch, f, p, avail);
			msg_debug_archive("found utf filename in rarv4 archive: %v",
							  f->fname);
		}
	}
	else {
		rspamd_archive_file_try_utf(task, arch, f, p, avail);
		msg_debug_archive("found ascii (old) filename in rarv4 archive: %v",
						  f->fname);
	}

	f->compressed_size = fh->pack_size;
	f->uncompressed_size = fh->unp_size;

	if (flags & 0x4) {
		f->flags |= RSPAMD_ARCHIVE_FILE_ENCRYPTED;
	}

	if (f->fname) {
		if (f->flags & RSPAMD_ARCHIVE_FILE_OBFUSCATED) {
			arch->flags |= RSPAMD_ARCHIVE_HAS_OBFUSCATED_FILES;
		}

		listed = rspamd_archive_file_add(task, arch, f);

		if (listed && nunicode_names > 0) {
			/* Where other readers stop, and the name older ones show */
			for (unsigned int k = 1; k < nunicode_names && listed; k++) {
				listed = rspamd_archive_file_add_name(task, arch, f, unicode_names[k]->str,
													  unicode_names[k]->len);
			}

			if (listed) {
				listed = rspamd_archive_file_add_name(task, arch, f, (const char *) p, ascii_len);
			}
		}
		else if (listed && !(flags & 0x200)) {
			/* A name with a NUL is shown up to it */
			listed = rspamd_archive_file_add_cstr_name(task, arch, f, p, avail);
		}

		if (listed && nunicode_names == 0) {
			/* unrar on macOS decodes the name as UTF-8 */
			listed = rspamd_archive_file_add_unrar_utf_name(task, arch, f, p, ascii_len);
		}
	}
	else {
		g_free(f);
	}

	for (unsigned int k = 0; k < nunicode_names; k++) {
		g_string_free(unicode_names[k], TRUE);
	}

	return listed;
}

/*
 * libarchive at a header. After a file split into the next volume, it reads
 * the rest of it: the next file header, which it does not list, past up to
 * two end blocks. When it cannot convert the name of that file, it reads the
 * headers in its data instead: *fork is set to where it goes then
 */
static void
rspamd_rar4_libarchive_step(struct rspamd_archive *arch, struct rspamd_rar4_walk *w,
							const unsigned char *p, const unsigned char *end,
							unsigned int type, unsigned int flags, uint64_t head_size,
							uint64_t add_size, const struct rspamd_rar4_file_head *fh,
							gboolean *lists, gboolean *ended, const unsigned char **fork)
{
	static const unsigned char rar4_marker[] = {0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00};
	uint64_t avail = end - p;

	switch (type) {
	case 0x72:
		/* A marker of another archive */
		if (memcmp(p, rar4_marker, sizeof(rar4_marker)) == 0) {
			w->at = p + sizeof(rar4_marker);
		}
		break;
	case 0x73:
		if (head_size >= 13) {
			if (flags & 0x80) {
				arch->flags |= RSPAMD_ARCHIVE_ENCRYPTED;
				*ended = TRUE;
			}
			else {
				w->volume = (flags & 0x1) != 0;
				w->at = rspamd_rar_skip(p, end, head_size, 0);
			}
		}
		break;
	case 0x74:
	case 0x7a:
		/* A service header is read with its data, which can hold its name */
		if (rspamd_rar4_file_head_whole(fh, flags, head_size, avail, type == 0x74) &&
			fh->pack_size < (UINT64_C(1) << 63) && fh->unp_size < (UINT64_C(1) << 63)) {
			w->at = rspamd_rar_skip(p, end, head_size, fh->pack_size);

			if (type == 0x74) {
				if (w->split_ends > 0) {
					/*
					 * The rest of a split file: a name it cannot convert to the
					 * locale, which can be any name of other than ASCII, stops
					 * the skip of its data
					 */
					gboolean ascii = !(flags & 0x200);

					for (unsigned int i = 0; i < fh->name_size && ascii; i++) {
						ascii = p[fh->name_off + i] < 0x80;
					}

					if (!ascii) {
						*fork = p + head_size;
					}
				}
				else {
					*lists = TRUE;
				}

				w->split_ends = (w->volume && (flags & 0x2)) ? 2 : 0;
			}
		}
		break;
	case 0x7b:
		if (w->split_ends == 0) {
			*ended = TRUE;
			break;
		}

		/* Looking for the rest of a split file */
		w->split_ends--;
		/* FALLTHROUGH */
	case 0x75:
	case 0x76:
	case 0x77:
	case 0x78:
	case 0x79:
		if (!(flags & 0x8000)) {
			w->at = rspamd_rar_skip(p, end, head_size, 0);
		}
		else if (head_size >= 11 && head_size <= avail) {
			w->at = rspamd_rar_skip(p, end, head_size, add_size);
		}
		break;
	default:
		break;
	}
}

/*
 * The header at p for the readers there (a mask of walkers): where each of
 * them goes next (NULL once it stops) and the file listed. FALSE once no
 * more files fit. While unrar looks for the main header, it skips the end
 * block, and goes on 7 bytes after the start of a broken header, from where
 * it lists files
 */
static gboolean
rspamd_archive_rar4_header(struct rspamd_task *task, struct rspamd_archive *arch,
						   const unsigned char *start, const unsigned char *end,
						   const unsigned char *p, unsigned int readers,
						   struct rspamd_rar4_walk *w, gboolean *ended)
{
	struct rspamd_rar_raw raw;
	struct rspamd_rar4_file_head fh;
	struct rspamd_rar4_walk *u = &w[RSPAMD_RAR4_WALK_UNRAR], *z = &w[RSPAMD_RAR4_WALK_7ZIP];
	uint64_t avail = end - p, head_size, add_size;
	unsigned int type, flags, lists = 0, r;
	gsize name_len;

	for (r = 0; r < RSPAMD_RAR4_WALKERS; r++) {
		if (readers & (1u << r)) {
			w[r].at = NULL;
		}
	}

	if (avail == 0) {
		*ended = TRUE;

		return TRUE;
	}

	if (avail < 7) {
		msg_debug_archive("rar archive is invalid (truncated block header)");

		return TRUE;
	}

	type = p[2];
	flags = p[3] | (p[4] << 8);
	head_size = p[5] | (p[6] << 8);

	if (head_size < 7) {
		/* Shorter than the fields above: readers stop there */
		msg_debug_archive("rar archive is invalid (block of %L bytes)", head_size);

		if ((readers & (1u << RSPAMD_RAR4_WALK_UNRAR)) && u->opening) {
			u->opening = FALSE;
			u->at = p + 7;
		}

		return TRUE;
	}

	raw.p = p;
	raw.len = raw.size = MIN(head_size, avail);
	raw.pos = 7;
	memset(&fh, 0, sizeof(fh));

	if (type == 0x74 || type == 0x7a || type == 0x02 || type == 0x03) {
		rspamd_rar4_read_file_head(&raw, flags, &fh);
	}

	/* The size of the data after a block, read from its header */
	add_size = raw.len >= 11 ? (uint64_t) p[7] | ((uint64_t) p[8] << 8) |
								   ((uint64_t) p[9] << 16) | ((uint64_t) p[10] << 24)
							 : 0;

	if (readers & (1u << RSPAMD_RAR4_WALK_UNRAR)) {
		/* unrar takes the types of rar 5 headers as the rar 4 ones */
		switch (type) {
		case 0x73:
		case 0x01:
			u->opening = FALSE;

			if (flags & 0x80) {
				/* Headers are encrypted */
				arch->flags |= RSPAMD_ARCHIVE_ENCRYPTED;
				*ended = TRUE;
			}
			else {
				u->at = rspamd_rar_skip(p, end, head_size, 0);
			}
			break;
		case 0x74:
		case 0x02:
			lists |= 1u << RSPAMD_RAR4_WALK_UNRAR;
			/* FALLTHROUGH */
		case 0x7a:
		case 0x03:
			if (u->opening && fh.pack_size > (uint64_t) G_MAXINT64 - (p - start) - head_size) {
				/* Past the largest offset: a broken header, after which unrar lists files */
				u->opening = FALSE;
				u->at = rspamd_rar_skip(p, end, head_size, 0);
			}
			else {
				/* Data of the size in the header, whatever the flags */
				u->at = rspamd_rar_skip(p, end, head_size, fh.pack_size);
			}
			break;
		case 0x7b:
		case 0x05:
			if (u->opening) {
				u->at = rspamd_rar_skip(p, end, head_size, 0);
			}
			else {
				*ended = TRUE;
			}
			break;
		case 0x75:
			/* A comment has no data */
			u->at = rspamd_rar_skip(p, end, head_size, 0);
			break;
		case 0x77:
		case 0x78:
			u->at = rspamd_rar_skip(p, end, head_size, add_size);
			break;
		default:
			u->at = rspamd_rar_skip(p, end, head_size, (flags & 0x8000) ? add_size : 0);
			break;
		}
	}

	if (readers & (1u << RSPAMD_RAR4_WALK_7ZIP)) {
		if (p == start) {
			/* 7-Zip takes an archive that starts with a main header */
			if (type == 0x73 && head_size >= 13) {
				if (flags & 0x80) {
					arch->flags |= RSPAMD_ARCHIVE_ENCRYPTED;
					*ended = TRUE;
				}
				else {
					z->at = rspamd_rar_skip(p, end, head_size, 0);
				}
			}
		}
		else if (type == 0x74) {
			/* p7zip 17 takes any packed size, later versions one under 2^63 */
			if (rspamd_rar4_file_head_whole(&fh, flags, head_size, avail, TRUE)) {
				lists |= 1u << RSPAMD_RAR4_WALK_7ZIP;
				z->at = rspamd_rar_skip(p, end, head_size, fh.pack_size);
			}
		}
		else if (type == 0x7b) {
			*ended = TRUE;
		}
		else if (type >= 0x75 && type <= 0x7a) {
			/* Data of the size after the base fields, read even past a short header */
			if (!(flags & 0x8000)) {
				z->at = rspamd_rar_skip(p, end, head_size, 0);
			}
			else if (avail >= 11) {
				z->at = rspamd_rar_skip(p, end, head_size,
										(uint64_t) p[7] | ((uint64_t) p[8] << 8) |
											((uint64_t) p[9] << 16) | ((uint64_t) p[10] << 24));
			}
		}
	}

	for (r = RSPAMD_RAR4_WALK_LIBARCHIVE; r <= RSPAMD_RAR4_WALK_LIBARCHIVE_FORK; r++) {
		struct rspamd_rar4_walk *fw = &w[RSPAMD_RAR4_WALK_LIBARCHIVE_FORK];
		const unsigned char *fork = NULL;
		gboolean la_lists = FALSE;

		if (!(readers & (1u << r))) {
			continue;
		}

		rspamd_rar4_libarchive_step(arch, &w[r], p, end, type, flags, head_size, add_size, &fh,
									&la_lists, ended, &fork);

		if (la_lists) {
			lists |= 1u << r;
		}

		if (fork != NULL) {
			if (fw->at == NULL && !(readers & (1u << RSPAMD_RAR4_WALK_LIBARCHIVE_FORK))) {
				/* It lists the files from there */
				fw->at = fork;
				fw->volume = w[r].volume;
				fw->split_ends = 0;
			}
			else {
				msg_debug_archive("rar archive has more ways for libarchive than followed");
			}
		}
	}

	if (lists == 0) {
		return TRUE;
	}

	/*
	 * The name is read from the header only: unrar reads zeros after its
	 * end (7-Zip and libarchive refuse such a name), and a name past it
	 * would take bytes of the data or of the next headers
	 */
	name_len = raw.len > fh.name_off ? MIN(raw.len - fh.name_off, fh.name_size) : 0;

	if (name_len == 0) {
		/* unrar skips a file of no name and goes on */
		msg_debug_archive("rar archive has a file of no name");

		return TRUE;
	}

	return rspamd_archive_rar4_add_file(task, arch, p + fh.name_off, name_len, flags, &fh);
}

static void
rspamd_archive_process_rar_v4(struct rspamd_task *task, const unsigned char *start,
							  const unsigned char *end, struct rspamd_mime_part *part)
{
	/*
	 * Each reader, NULL once it stops. Readers agree on the archives rar
	 * writes, and part ways on blocks that only some of them skip with their
	 * data: each is followed, so the files that any of them lists are listed
	 */
	struct rspamd_rar4_walk w[RSPAMD_RAR4_WALKERS];
	struct rspamd_archive *arch;
	gboolean ended = FALSE;
	unsigned int r;

	arch = rspamd_mempool_alloc0(task->task_pool, sizeof(*arch));
	arch->files = g_ptr_array_new();
	arch->type = RSPAMD_ARCHIVE_RAR;
	if (part->cd) {
		arch->archive_name = &part->cd->filename;
	}
	rspamd_mempool_add_destructor(task->task_pool, rspamd_archive_dtor,
								  arch);
	if (!rspamd_archive_file_limit_check(task, arch)) {
		goto end;
	}

	memset(w, 0, sizeof(w));

	for (r = 0; r < RSPAMD_RAR4_WALK_LIBARCHIVE_FORK; r++) {
		w[r].at = start;
	}

	w[RSPAMD_RAR4_WALK_UNRAR].opening = TRUE;

	for (;;) {
		const unsigned char *p = NULL;
		unsigned int readers = 0;

		/* Readers only go forward, so the first header one is at comes first */
		for (r = 0; r < RSPAMD_RAR4_WALKERS; r++) {
			if (w[r].at != NULL && (p == NULL || w[r].at < p)) {
				p = w[r].at;
			}
		}

		if (p == NULL) {
			break;
		}

		for (r = 0; r < RSPAMD_RAR4_WALKERS; r++) {
			if (w[r].at == p) {
				readers |= 1u << r;
			}
		}

		if (!rspamd_archive_rar4_header(task, arch, start, end, p, readers, w, &ended)) {
			goto end;
		}
	}

	if (!ended && arch->files->len == 0) {
		/* Readers list the files before a broken or cut header, if any */
		return;
	}

end:
	part->part_type = RSPAMD_MIME_PART_ARCHIVE;
	part->specific.arch = arch;
	arch->size = part->parsed_data.len;
}

/* A number of the rar 5 format as unrar reads it in a header: zero past its end */
static uint64_t
rspamd_rar_raw_getv(struct rspamd_rar_raw *raw)
{
	uint64_t v = 0;

	for (unsigned int shift = 0; raw->pos < raw->size && shift < 64; shift += 7) {
		unsigned int c = rspamd_rar_raw_byte(raw, raw->pos++);

		v += (uint64_t) (c & 0x7f) << shift;

		if ((c & 0x80) == 0) {
			return v;
		}
	}

	return 0;
}

/* Whether extra records of a rar 5 file header hold an encryption record */
static gboolean
rspamd_rar5_extra_encrypted(const unsigned char *p, gsize len)
{
	struct rspamd_rar_raw raw = {p, len, 0, len};

	while (raw.len - raw.pos >= 2) {
		uint64_t field_size, field_end;

		field_size = rspamd_rar_raw_getv(&raw);

		if (field_size == 0 || field_size > raw.len - raw.pos) {
			break;
		}

		field_end = raw.pos + field_size;

		if (rspamd_rar_raw_getv(&raw) == 0x01) {
			return TRUE;
		}

		if (raw.pos > field_end) {
			break;
		}

		raw.pos = field_end;
	}

	return FALSE;
}

/*
 * Readers of rar 5 archives: unrar, which 7-Zip follows where it does not
 * stop first, and libarchive, which goes its own way
 */
enum rspamd_rar5_walker {
	RSPAMD_RAR5_WALK_UNRAR = 0,
	RSPAMD_RAR5_WALK_LIBARCHIVE,
	RSPAMD_RAR5_WALKERS,
};

/* Where a reader is, and what it keeps from a header to the next */
struct rspamd_rar5_walk {
	const unsigned char *at; /* NULL once it stops */
	gboolean opening;        /* unrar looks for the main header */
	gboolean volume;         /* libarchive: flags of the last main header */
	gboolean solid;
	gboolean window; /* libarchive has decoded the data of a solid file */
	uint64_t vol_no;
	uint64_t expected_vol_no;
};

/*
 * libarchive reads a header field after field from the stream, and never
 * goes to its declared end: the next header starts where its reads end
 */
struct rspamd_rar5_la {
	const unsigned char *p;
	const unsigned char *end;
};

/*
 * A number as libarchive reads it: 8 bytes from its start must be there, at
 * most 8 bytes are read, and a 9th one is taken, whatever it is, after 8
 * that go on
 */
static gboolean
rspamd_rar5_la_peek(const struct rspamd_rar5_la *c, uint64_t *v, unsigned int *len)
{
	uint64_t r = 0;
	unsigned int i;

	if (c->end - c->p < 8) {
		return FALSE;
	}

	for (i = 0; i < 8; i++) {
		r += (uint64_t) (c->p[i] & 0x7f) << (7 * i);

		if (!(c->p[i] & 0x80)) {
			*v = r;
			*len = i + 1;

			return TRUE;
		}
	}

	*v = r;
	*len = 9;

	return TRUE;
}

static gboolean
rspamd_rar5_la_skip(struct rspamd_rar5_la *c, uint64_t n)
{
	if (n > (uint64_t) (c->end - c->p)) {
		c->p = c->end;

		return FALSE;
	}

	c->p += n;

	return TRUE;
}

static gboolean
rspamd_rar5_la_var(struct rspamd_rar5_la *c, uint64_t *v)
{
	unsigned int len;

	return rspamd_rar5_la_peek(c, v, &len) && rspamd_rar5_la_skip(c, len);
}

/* A number that counts against the extra area, by the bytes it takes */
static gboolean
rspamd_rar5_la_extra_var(struct rspamd_rar5_la *c, int64_t *eds, uint64_t *v)
{
	unsigned int len;

	if (!rspamd_rar5_la_peek(c, v, &len)) {
		return FALSE;
	}

	*eds -= len;

	return rspamd_rar5_la_skip(c, len);
}

/*
 * The extra area of a file header, as libarchive 3.7 reads it: record sizes
 * are not used, each record takes what its parser reads, the result of the
 * last record counts, and an unknown record takes what is left of the area
 */
static gboolean
rspamd_rar5_la_extra(struct rspamd_rar5_la *c, int64_t eds)
{
	gboolean ok = FALSE;
	uint64_t v, id, n;
	unsigned int bit;

	while (eds > 0) {
		/* The size of the record, then its type */
		if (!rspamd_rar5_la_extra_var(c, &eds, &v) || !rspamd_rar5_la_extra_var(c, &eds, &id)) {
			return FALSE;
		}

		switch (id) {
		case 2:
			/* Hash: its type, and 32 bytes of BLAKE2sp */
			ok = FALSE;

			if (rspamd_rar5_la_extra_var(c, &eds, &v) && v == 0 && c->end - c->p >= 32) {
				c->p += 32;
				eds -= 32;
				ok = TRUE;
			}
			break;
		case 3:
			/* Times: four bytes each when unix, else eight, skipped when missing */
			ok = rspamd_rar5_la_extra_var(c, &eds, &v);

			if (ok) {
				unsigned int sz = (v & 0x1) ? 4 : 8;

				for (bit = 0x2; bit <= 0x8; bit <<= 1) {
					if ((v & bit) && c->end - c->p >= sz) {
						c->p += sz;
						eds -= sz;
					}
				}

				if (v & 0x10) {
					/* A field that is not there does not move it */
					ok = c->end - c->p >= 4;

					if (ok) {
						c->p += 4;
						eds -= 4;
					}
				}
			}
			break;
		case 5:
			/* Link: its type, flags and target, which counts as a byte and its length */
			ok = rspamd_rar5_la_extra_var(c, &eds, &v) && rspamd_rar5_la_extra_var(c, &eds, &v) &&
				 rspamd_rar5_la_var(c, &n);

			if (ok) {
				eds -= n + 1;
				ok = n <= (uint64_t) (c->end - c->p) && n > 0 && n < 2048;

				if (ok) {
					c->p += n;
				}
			}
			break;
		case 6:
			/* Owner: names that count as a byte and their length, then ids */
			ok = rspamd_rar5_la_extra_var(c, &eds, &v);

			for (bit = 0x1; ok && bit <= 0x2; bit <<= 1) {
				if (v & bit) {
					ok = rspamd_rar5_la_var(c, &n);

					if (ok) {
						eds -= n + 1;
						ok = n <= (uint64_t) (c->end - c->p);

						if (ok) {
							c->p += n;
						}
					}
				}
			}

			for (bit = 0x4; ok && bit <= 0x8; bit <<= 1) {
				if (v & bit) {
					ok = rspamd_rar5_la_extra_var(c, &eds, &n);
				}
			}
			break;
		case 4:
			/* Version: flags and the number */
			ok = rspamd_rar5_la_extra_var(c, &eds, &v) && rspamd_rar5_la_extra_var(c, &eds, &v);
			break;
		default:
			/* Encryption, service data and unknown records: the rest of the area */
			return eds >= 0 && rspamd_rar5_la_skip(c, eds);
		}
	}

	return ok;
}

/* The fields of a file or service header that libarchive reads, FALSE where it stops */
struct rspamd_rar5_la_file {
	uint64_t data_size;
	uint64_t unp_size;
	const unsigned char *name;
	gsize name_len;
	gboolean dir;
	unsigned int method;
};

static gboolean
rspamd_rar5_la_file_head(struct rspamd_rar5_la *c, const struct rspamd_rar5_walk *w,
						 uint64_t hflags, struct rspamd_rar5_la_file *fh)
{
	uint64_t eds = 0, ff, ci, host, ns, v;

	if ((hflags & 0x1) && !rspamd_rar5_la_var(c, &eds)) {
		return FALSE;
	}

	if (!(hflags & 0x2) || !rspamd_rar5_la_var(c, &fh->data_size)) {
		/* No data found in file/service block */
		return FALSE;
	}

	if (!rspamd_rar5_la_var(c, &ff) || !rspamd_rar5_la_var(c, &fh->unp_size) || (ff & 0x8)) {
		/* Files with unknown unpacked size are not supported */
		return FALSE;
	}

	fh->dir = (ff & 0x1) != 0;

	/* Attributes, then the mtime and the CRC */
	if (!rspamd_rar5_la_var(c, &v) ||
		((ff & 0x2) && !rspamd_rar5_la_skip(c, 4)) ||
		((ff & 0x4) && !rspamd_rar5_la_skip(c, 4)) ||
		!rspamd_rar5_la_var(c, &ci)) {
		return FALSE;
	}

	fh->method = (ci >> 7) & 7;

	if (((ci & 0x40) && !w->window) || (!fh->dir && ((ci >> 10) & 0xf) > 9)) {
		/* A solid file before any decoded one, or a window over 64 MiB */
		return FALSE;
	}

	if (!rspamd_rar5_la_var(c, &host) || host > 1 || !rspamd_rar5_la_var(c, &ns) ||
		ns > (uint64_t) (c->end - c->p) || ns == 0 || ns > 2047) {
		return FALSE;
	}

	fh->name = c->p;
	fh->name_len = ns;
	c->p += ns;

	/* The extra area size is signed, but numbers read are under 2^56 */
	return eds == 0 || rspamd_rar5_la_extra(c, (int64_t) eds);
}

/*
 * The data of an entry, as libarchive skips it: in a solid archive, the data
 * of a directory or of an unknown method stops it, and compressed data is
 * decoded (which is taken as a skip here)
 */
static const unsigned char *
rspamd_rar5_la_data(struct rspamd_rar5_la *c, struct rspamd_rar5_walk *w,
					const struct rspamd_rar5_la_file *fh, gboolean service)
{
	if (w->solid && fh->data_size > 0) {
		if (fh->dir || (!service && fh->method > 5)) {
			return NULL;
		}

		if (!service && fh->method > 0) {
			w->window = TRUE;
		}
	}

	return rspamd_rar5_la_skip(c, fh->data_size) ? c->p : NULL;
}

/*
 * libarchive 3.7 at the header at p: where it goes next (NULL once it
 * stops), and the name of the file it lists there, or NULL
 */
static void
rspamd_rar5_la_step(struct rspamd_archive *arch, struct rspamd_rar5_walk *w,
					const unsigned char *p, const unsigned char *end,
					struct rspamd_rar5_la_file *listed, gboolean *ended)
{
	static const unsigned char rar5_marker[] = {0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00};
	struct rspamd_rar5_la c = {p, end};
	struct rspamd_rar5_la_file fh;
	uint64_t raw, hs, type, hflags, v, es;
	unsigned int len;

	w->at = NULL;
	listed->name = NULL;

	if (end - p < 4) {
		return;
	}

	c.p += 4;

	if (!rspamd_rar5_la_peek(&c, &raw, &len)) {
		return;
	}

	hs = raw + len;

	/*
	 * Size limits and the whole header. Its CRC is not checked: libarchive
	 * stops at a bad one, but a CRC over each header, which can be 2 MiB
	 * long and start a few bytes after the one before, takes quadratic time,
	 * and following it past a broken header only lists more
	 */
	if (hs > 2 * 1024 * 1024 || raw == 0 || hs < 3 || hs > (uint64_t) (end - c.p)) {
		return;
	}

	c.p += len;

	if (!rspamd_rar5_la_var(&c, &type) || !rspamd_rar5_la_var(&c, &hflags)) {
		return;
	}

	memset(&fh, 0, sizeof(fh));

	switch (type) {
	case 1:
		/* Main: fields from the stream, without its data, padding or other records */
		es = 0;

		if (((hflags & 0x1) && !rspamd_rar5_la_var(&c, &es)) || !rspamd_rar5_la_var(&c, &v)) {
			return;
		}

		w->volume = (v & 0x1) != 0;
		w->solid = (v & 0x4) != 0;
		w->vol_no = 0;

		if ((v & 0x2) && (!rspamd_rar5_la_var(&c, &w->vol_no) || w->vol_no > G_MAXUINT32)) {
			return;
		}

		if (w->expected_vol_no > 0 && w->vol_no != w->expected_vol_no) {
			return;
		}

		if (es > 0) {
			uint64_t fs, id;

			/* Only a locator record is taken */
			if (!rspamd_rar5_la_var(&c, &fs) || !rspamd_rar5_la_var(&c, &id) || fs == 0 || id != 1 ||
				!rspamd_rar5_la_var(&c, &v) ||
				((v & 0x1) && !rspamd_rar5_la_var(&c, &fs)) ||
				((v & 0x2) && !rspamd_rar5_la_var(&c, &fs))) {
				return;
			}
		}

		w->at = c.p;
		break;
	case 2:
	case 3:
		if (!rspamd_rar5_la_file_head(&c, w, hflags, &fh)) {
			return;
		}

		if ((type == 2 && !(hflags & 0x8)) || (w->solid && fh.dir && fh.data_size > 0)) {
			/*
			 * A file that is not the rest of a split one is listed, and so is
			 * any entry that stops a solid archive with the data of a directory
			 */
			*listed = fh;
		}

		/* The data of the rest of a split service is skipped as that of a file */
		w->at = rspamd_rar5_la_data(&c, w, &fh, type == 3 && !(hflags & 0x8));
		break;
	case 4:
		arch->flags |= RSPAMD_ARCHIVE_ENCRYPTED;
		break;
	case 5:
		if (!w->volume) {
			*ended = TRUE;
		}
		else {
			const unsigned char *s = c.p;
			gboolean found = FALSE;

			/*
			 * The next volume: the signature at the first 504 offsets of
			 * each 512 bytes, else what is left after the last 512 bytes
			 */
			while (end - s >= 512 && !found) {
				goffset off = rspamd_substring_search((const char *) s, 511,
													  (const char *) rar5_marker, sizeof(rar5_marker));

				if (off >= 0) {
					s += off + sizeof(rar5_marker);
					found = TRUE;
				}
				else {
					s += 512;
				}
			}

			if (w->expected_vol_no != G_MAXUINT32) {
				w->expected_vol_no = (w->vol_no + 1) & G_MAXUINT32;
				w->at = s;
			}
		}
		break;
	case 0:
		break;
	default:
		if (hflags & 0x4) {
			/* Skipped if unknown: the rest of the header is read as headers */
			w->at = c.p;
		}
		break;
	}
}

/* A name listed at a header, by any reader: readers reach a header at different times */
struct rspamd_rar5_listed {
	uint64_t pos;
	const unsigned char *name;
	gsize len;
};

static guint
rspamd_rar5_listed_hash(gconstpointer k)
{
	const struct rspamd_rar5_listed *l = k;

	return rspamd_archive_bytes_hash(l->name, l->len) ^ (guint) (l->pos ^ (l->pos >> 32));
}

static gboolean
rspamd_rar5_listed_equal(gconstpointer a, gconstpointer b)
{
	const struct rspamd_rar5_listed *la = a, *lb = b;

	return la->pos == lb->pos && la->len == lb->len && memcmp(la->name, lb->name, la->len) == 0;
}

/*
 * Whether a name read at a header (up to its first NUL) is new there, and
 * remembers it: another reader may have listed it before
 */
static gboolean
rspamd_rar5_listed_new(struct rspamd_task *task, GHashTable *listed_at, uint64_t pos,
					   const unsigned char *name, gsize len)
{
	struct rspamd_rar5_listed key, *l;
	const unsigned char *nul = memchr(name, 0, len);

	if (listed_at == NULL) {
		return TRUE;
	}

	key.pos = pos;
	key.name = name;
	key.len = nul ? (gsize) (nul - name) : len;

	if (g_hash_table_contains(listed_at, &key)) {
		return FALSE;
	}

	l = rspamd_mempool_alloc(task->task_pool, sizeof(*l));
	*l = key;
	g_hash_table_add(listed_at, l);

	return TRUE;
}

/*
 * A file of a rar 5 archive. unrar_names adds the names unrar shows for its
 * bytes, unique lists no name already listed. FALSE once no more files fit
 */
static gboolean
rspamd_archive_rar5_add_file(struct rspamd_task *task, struct rspamd_archive *arch,
							 const unsigned char *name, gsize len, uint64_t uncomp_sz,
							 uint64_t comp_sz, gboolean encrypted, gboolean unrar_names,
							 GHashTable *unique)
{
	struct rspamd_archive_file *f = g_malloc0(sizeof(*f));

	f->uncompressed_size = uncomp_sz;
	f->compressed_size = comp_sz;
	rspamd_archive_file_try_utf(task, arch, f, name, len);

	if (f->fname == NULL) {
		g_free(f);

		return TRUE;
	}

	if (unique) {
		if (g_hash_table_contains(unique, f->fname)) {
			rspamd_archive_file_free(f);

			return TRUE;
		}

		g_hash_table_add(unique, f->fname);
	}

	msg_debug_archive("added rarv5 file: %v", f->fname);

	if (encrypted) {
		f->flags |= RSPAMD_ARCHIVE_FILE_ENCRYPTED;
		arch->flags |= RSPAMD_ARCHIVE_ENCRYPTED;
	}

	if (!rspamd_archive_file_add(task, arch, f)) {
		return FALSE;
	}

	if (f->flags & RSPAMD_ARCHIVE_FILE_OBFUSCATED) {
		arch->flags |= RSPAMD_ARCHIVE_HAS_OBFUSCATED_FILES;
	}

	/* A name with a NUL is shown up to it, and as unrar decodes it */
	return !unrar_names ||
		   (rspamd_archive_file_add_cstr_name(task, arch, f, name, len) &&
			rspamd_archive_file_add_unrar_utf_name(task, arch, f, name, len));
}

/* Where a walk over extra records gets to, by the place where it starts */
static inline khint_t
rspamd_rar5_jump_hash(uint64_t key)
{
	/* The places are often at the starts of blocks, so all bits of them are mixed */
	return (khint_t) ((key * (rspamd_hash_seed_secure() | 1)) >> 32);
}

KHASH_INIT(rspamd_rar5_jumps, uint64_t, uint64_t, true, rspamd_rar5_jump_hash, kh_int64_hash_equal);

/*
 * unrar's quick open cache: a service header named QO, which a locator of
 * the main header points to, holds copies of headers. unrar reads a header
 * from a copy instead of the archive when the read is within one, so the
 * copies can give other names and data sizes than the archive's headers.
 * Its cache data are read in chunks of 64 KiB, which moves the position
 * in the archive file that unrar falls back to in one case
 */
struct rspamd_rar5_qo {
	const unsigned char *begin; /* the archive */
	uint64_t file_len;
	uint64_t qo_pos;     /* where the QO header is */
	uint64_t data_start; /* its data, the cache, and their size */
	uint64_t raw_size;
	uint64_t raw_pos; /* unrar's buffer of the cache data */
	uint64_t buf_size;
	uint64_t buf_pos;
	const unsigned char *last; /* the last copy read: its bytes, zeros past last_avail */
	uint64_t last_avail;
	uint64_t last_pos; /* where it is in the archive, and its size */
	uint64_t last_len;
	uint64_t phys; /* where the archive file is read next */
	uint64_t work; /* copies and reads, and 64 bytes of copies checked */
	gboolean loaded;
	gboolean used; /* a cache has been loaded */
	/* The header that the last locator points to, as main headers can share it */
	uint64_t svc_pos;   /* where it is, 0 for none */
	uint64_t svc_start; /* its data, and their unpacked size */
	uint64_t svc_size;
	gboolean svc_cache; /* it is a cache that unrar loads */
	/* For the extra records of these headers, as headers can share them, too */
	khash_t(rspamd_rar5_jumps) * jumps;
};

/* unrar's ReadBuffer: the next chunk of the cache data */
static uint64_t
rspamd_rar5_qo_fill(struct rspamd_rar5_qo *qo)
{
	uint64_t at = qo->data_start + qo->raw_pos, want, got;

	want = MIN(qo->raw_size - qo->raw_pos, 0x10000 - qo->buf_size);
	got = at < qo->file_len ? MIN(want, qo->file_len - at) : 0;
	qo->raw_pos += got;
	qo->buf_size += got;
	qo->phys = qo->data_start + qo->raw_pos;

	return got;
}

/* Back to the start of the cache data */
static void
rspamd_rar5_qo_rewind(struct rspamd_rar5_qo *qo)
{
	qo->raw_pos = qo->buf_size = qo->buf_pos = 0;
	qo->last = NULL;
	qo->last_avail = qo->last_pos = qo->last_len = 0;
	rspamd_rar5_qo_fill(qo);
}

/* The next copy of a header: FALSE when there is none, or it is broken (a bad CRC) */
static gboolean
rspamd_rar5_qo_next(struct rspamd_rar5_qo *qo)
{
	const unsigned char *b;
	struct rspamd_rar_raw raw;
	unsigned int size_len = 0, i;
	uint64_t block_size = 0, len, off, to_read, total;

	if (0x10000 - qo->buf_pos < 0x100) {
		/* Close to the end of the buffer: keep what is left and read more */
		qo->buf_size -= qo->buf_pos;
		qo->buf_pos = 0;
		rspamd_rar5_qo_fill(qo);
	}

	if (qo->buf_pos + 7 > qo->buf_size) {
		return FALSE;
	}

	b = qo->begin + qo->data_start + qo->raw_pos - qo->buf_size + qo->buf_pos;
	qo->buf_pos += 7;

	/* The size of the block takes 3 bytes at most */
	for (i = 0; i < 3; i++) {
		block_size |= (uint64_t) (b[4 + i] & 0x7f) << (7 * i);

		if (!(b[4 + i] & 0x80)) {
			size_len = i + 1;
			break;
		}
	}

	if (size_len == 0 || block_size == 0 || block_size + size_len < 3) {
		qo->loaded = FALSE;

		return FALSE;
	}

	to_read = block_size + size_len - 3;
	total = 7 + to_read;

	while (to_read > 0) {
		uint64_t cur = MIN(qo->buf_size - qo->buf_pos, to_read);

		qo->buf_pos += cur;
		to_read -= cur;

		if (to_read > 0) {
			qo->buf_pos = qo->buf_size = 0;

			if (rspamd_rar5_qo_fill(qo) == 0) {
				/* Cut */
				return FALSE;
			}
		}
	}

	qo->work += 1 + total / 64;

	if (crc32(0, (const Bytef *) b + 4, total - 4) !=
		((uint32_t) b[0] | ((uint32_t) b[1] << 8) | ((uint32_t) b[2] << 16) | ((uint32_t) b[3] << 24))) {
		return FALSE;
	}

	raw.p = b;
	raw.len = raw.size = total;
	raw.pos = 4 + size_len;
	/* Flags, then the offset back from the QO header, then the size of the copy */
	(void) rspamd_rar_raw_getv(&raw);
	off = rspamd_rar_raw_getv(&raw);
	len = rspamd_rar_raw_getv(&raw);

	if (len > 2 * 1024 * 1024) {
		return FALSE;
	}

	qo->last_pos = qo->qo_pos - off;
	qo->last = b + raw.pos;
	qo->last_avail = MIN(total - raw.pos, len);
	qo->last_len = len;

	return TRUE;
}

/*
 * A read of size bytes at pos: TRUE when the cache gives them (zeros past
 * *avail); else they are read from the archive, which moves its file
 */
static gboolean
rspamd_rar5_qo_read(struct rspamd_rar5_qo *qo, uint64_t pos, uint64_t size,
					const unsigned char **src, uint64_t *avail)
{
	if (qo == NULL) {
		return FALSE;
	}

	qo->work++;

	if (qo->loaded) {
		/* Copies only go forward */
		while (qo->last_pos + qo->last_len <= pos) {
			if (!rspamd_rar5_qo_next(qo)) {
				break;
			}
		}

		if (qo->loaded && pos >= qo->last_pos && pos + size <= qo->last_pos + qo->last_len) {
			*src = qo->last + (pos - qo->last_pos);
			*avail = pos - qo->last_pos < qo->last_avail ? MIN(qo->last_avail - (pos - qo->last_pos), size) : 0;

			return TRUE;
		}
	}

	qo->phys = pos + (pos < qo->file_len ? MIN(size, qo->file_len - pos) : 0);

	return FALSE;
}

/* What unrar reads of a header: its bytes (zeros past len, up to vlen) and its declared size */
struct rspamd_rar5_hdr {
	const unsigned char *h;
	gsize len;
	gsize vlen;
	uint64_t size;
	unsigned int size_len;
	gboolean cached;
};

enum rspamd_rar5_read_result {
	RSPAMD_RAR5_READ_OK = 0,
	RSPAMD_RAR5_READ_STOP,   /* cut or past the end */
	RSPAMD_RAR5_READ_BROKEN, /* broken after the 7 bytes read first */
};

/*
 * A header as unrar reads it at pos: 7 bytes, then the rest, each from a
 * copy of the cache when one holds it, else from the archive
 */
static enum rspamd_rar5_read_result
rspamd_rar5_unrar_read(const unsigned char *begin, uint64_t file_len, struct rspamd_rar5_qo *qo,
					   uint64_t pos, GByteArray *scratch, struct rspamd_rar5_hdr *hdr)
{
	unsigned char first[7];
	const unsigned char *src = NULL, *src2 = NULL;
	uint64_t avail = 0, block_size = 0, head_size, to_read, got;
	unsigned int size_len = 0, i;
	gboolean c1, c2 = FALSE;

	c1 = rspamd_rar5_qo_read(qo, pos, 7, &src, &avail);

	if (c1) {
		memset(first, 0, sizeof(first));
		memcpy(first, src, avail);
	}
	else if (pos >= file_len || file_len - pos < 7) {
		return RSPAMD_RAR5_READ_STOP;
	}
	else {
		memcpy(first, begin + pos, sizeof(first));
	}

	/* A CRC, then the size of the rest in 3 bytes at most */
	for (i = 0; i < 3; i++) {
		block_size |= (uint64_t) (first[4 + i] & 0x7f) << (7 * i);

		if (!(first[4 + i] & 0x80)) {
			size_len = i + 1;
			break;
		}
	}

	head_size = 4 + size_len + block_size;

	if (size_len == 0 || block_size == 0 || head_size < 7) {
		return RSPAMD_RAR5_READ_BROKEN;
	}

	to_read = head_size - 7;
	got = 0;

	if (to_read > 0) {
		c2 = rspamd_rar5_qo_read(qo, pos + 7, to_read, &src2, &got);

		if (!c2) {
			src2 = begin + pos + 7;
			got = pos + 7 < file_len ? MIN(to_read, file_len - pos - 7) : 0;

			if (got < to_read) {
				/* Readers stop at a cut header */
				return RSPAMD_RAR5_READ_STOP;
			}
		}
	}

	if (!c1 && !c2) {
		hdr->h = begin + pos;
		hdr->len = 7 + got;
	}
	else {
		g_byte_array_set_size(scratch, 0);
		g_byte_array_append(scratch, first, sizeof(first));

		if (got > 0) {
			g_byte_array_append(scratch, src2, got);
		}

		hdr->h = scratch->data;
		hdr->len = scratch->len;
	}

	/* A copy holds zeros up to its size */
	hdr->vlen = c2 ? head_size : hdr->len;
	hdr->size = head_size;
	hdr->size_len = size_len;
	hdr->cached = c1 || c2;

	return RSPAMD_RAR5_READ_OK;
}

/*
 * An extra record of a file or service header as unrar reads it: goes to
 * the next one, or returns FALSE when it is the last one that is read,
 * which is broken or an encryption record of version 0 and at most 2^24
 * rounds. It takes at most RSPAMD_RAR5_EXTRA_READ bytes, 4 numbers and
 * the rounds, to tell that
 */
#define RSPAMD_RAR5_EXTRA_READ 41

static gboolean
rspamd_rar5_unrar_extra_next(struct rspamd_rar_raw *raw, gboolean *encrypted)
{
	uint64_t field_size = rspamd_rar_raw_getv(raw), field_end;

	if (field_size == 0 || field_size > raw->size - raw->pos) {
		return FALSE;
	}

	field_end = raw->pos + field_size;
	field_size = rspamd_rar_raw_getv(raw);

	if (raw->pos > field_end) {
		/* The type runs past the record */
		return FALSE;
	}

	if (field_size == 0x01 && rspamd_rar_raw_getv(raw) == 0) {
		/* Flags, then the rounds */
		(void) rspamd_rar_raw_getv(raw);

		if (rspamd_rar_raw_get1(raw) <= 24) {
			*encrypted = TRUE;

			return FALSE;
		}
	}

	raw->pos = field_end;

	return TRUE;
}

/*
 * Whether unrar takes a file or service header as encrypted, by the
 * records of an extra area at the end of the header that starts after the
 * name
 */
static gboolean
rspamd_rar5_unrar_encrypted(const struct rspamd_rar_raw *hraw, uint64_t extra_sz, gsize name_end)
{
	struct rspamd_rar_raw raw = *hraw;
	gboolean encrypted = FALSE;

	if (extra_sz == 0 || raw.size - extra_sz < name_end) {
		return FALSE;
	}

	raw.pos = raw.size - extra_sz;

	while (raw.size - raw.pos >= 2 && rspamd_rar5_unrar_extra_next(&raw, &encrypted)) {
	}

	return encrypted;
}

/* Whether unrar reads a name as want: UTF-8 as it decodes it, up to a NUL or a byte it cannot read */
static gboolean
rspamd_rar5_unrar_name_is(const struct rspamd_rar_raw *hraw, gsize off, uint64_t len, const char *want)
{
	struct rspamd_rar_raw raw = *hraw;
	gsize wlen = strlen(want), got = 0;
	uint64_t n = MIN(len, 0x10000);

	raw.size = MIN(raw.size, off + n);
	raw.pos = off;

	while (raw.pos < raw.size) {
		unsigned int c = rspamd_rar_raw_get1(&raw), d, k, seq;

		if (c == 0) {
			break;
		}
		else if (c < 0x80) {
			d = c;
			seq = 1;
		}
		else if ((c >> 5) == 6) {
			d = c & 0x1f;
			seq = 2;
		}
		else if ((c >> 4) == 14) {
			d = c & 0x0f;
			seq = 3;
		}
		else if ((c >> 3) == 30) {
			d = c & 0x07;
			seq = 4;
		}
		else {
			break;
		}

		for (k = 1; k < seq; k++) {
			unsigned int cc = raw.pos < raw.size ? rspamd_rar_raw_get1(&raw) : 0;

			if ((cc & 0xc0) != 0x80) {
				break;
			}

			d = (d << 6) | (cc & 0x3f);
		}

		if (k < seq) {
			break;
		}

		if (d > 0x10ffff) {
			/* Dropped */
			continue;
		}

		if (got >= wlen || d != (unsigned char) want[got]) {
			return FALSE;
		}

		got++;
	}

	return got == wlen;
}

/*
 * unrar at a header it has read at pos: where it goes next (G_MAXUINT64
 * once it stops), the file it lists (when list is set), where the locator of
 * a main header points (0 when none), whether a main header was read whole
 * (main_ok) and, for a service header, whether unrar takes it as encrypted
 * (service_enc, -1 for other headers). While unrar looks for the main
 * header, it skips the end block and goes on after a broken header, from
 * where it lists files. after_len is how much of the archive follows pos
 * for 7-Zip, which reads extra records right after the name. unique holds
 * the names listed, so none is listed twice (NULL to list them all). FALSE
 * once no more files fit
 */
static gboolean
rspamd_archive_rar5_unrar_parse(struct rspamd_task *task, struct rspamd_archive *arch,
								const struct rspamd_rar5_hdr *hdr, uint64_t pos, gsize after_len,
								struct rspamd_rar5_walk *u, gboolean list, GHashTable *unique,
								GHashTable *listed_at, uint64_t *next, gboolean *ended, const unsigned char **listed,
								gsize *listed_len, uint64_t *qo_offset, gboolean *main_ok,
								int *service_enc)
{
	struct rspamd_rar_raw raw;
	uint64_t type, flags, extra_sz = 0, data_sz = 0, head_size = hdr->size;
	gboolean overflow;

	*next = G_MAXUINT64;
	*listed = NULL;
	*qo_offset = 0;
	*main_ok = FALSE;
	*service_enc = -1;
	raw.p = hdr->h;
	raw.len = hdr->len;
	raw.size = hdr->vlen;
	raw.pos = 4 + hdr->size_len;
	/* unrar keeps 32 bits of these */
	type = (uint32_t) rspamd_rar_raw_getv(&raw);
	flags = (uint32_t) rspamd_rar_raw_getv(&raw);

	if (type == 4) {
		/* We can't read any further information as headers are encrypted */
		arch->flags |= RSPAMD_ARCHIVE_ENCRYPTED;
		*ended = TRUE;

		return TRUE;
	}

	if (flags & 0x1) {
		/* Have extra zone */
		extra_sz = rspamd_rar_raw_getv(&raw);

		if (extra_sz >= head_size) {
			msg_debug_archive("rar archive is invalid (bad extra size)");

			if (u->opening) {
				/* unrar goes on after this header */
				u->opening = FALSE;
				*next = pos + head_size;
			}

			return TRUE;
		}
	}

	if (flags & 0x2) {
		/* Data zone is presented */
		data_sz = rspamd_rar_raw_getv(&raw);
	}

	/* Data past the largest offset: the header is broken, after unrar has read it */
	overflow = pos + head_size > (uint64_t) G_MAXINT64 || data_sz > (uint64_t) G_MAXINT64 - pos - head_size;

	if (type == 1) {
		uint64_t arc_flags = rspamd_rar_raw_getv(&raw);

		if (arc_flags & 0x2) {
			/* Volume number */
			(void) rspamd_rar_raw_getv(&raw);
		}

		/* Extra records at the end of the header: a locator of the quick open cache */
		if (extra_sz > 0 && head_size - extra_sz >= raw.pos) {
			raw.pos = head_size - extra_sz;

			while (raw.pos + 2 <= head_size) {
				uint64_t field_size = rspamd_rar_raw_getv(&raw), field_end;

				if (field_size == 0 || field_size > head_size - raw.pos) {
					break;
				}

				field_end = raw.pos + field_size;
				field_size = rspamd_rar_raw_getv(&raw);

				if (raw.pos > field_end) {
					/* The type runs past the record */
					break;
				}

				if (field_size == 0x01 && (rspamd_rar_raw_getv(&raw) & 0x1)) {
					uint64_t off = rspamd_rar_raw_getv(&raw);

					if (off != 0) {
						*qo_offset = off + pos;
					}
				}

				raw.pos = field_end;
			}
		}

		*main_ok = !overflow;
	}

	if (overflow) {
		/* unrar goes on after this header while it opens the archive */
		if (u->opening) {
			u->opening = FALSE;
			*next = pos + head_size;
		}

		return TRUE;
	}

	if (type == 5 && !u->opening) {
		/* The end of the archive */
		*ended = TRUE;

		return TRUE;
	}

	*next = pos + head_size + data_sz;

	if (type == 1) {
		u->opening = FALSE;
	}
	else if (type == 2 || type == 3) {
		uint64_t file_flags, uncomp_sz, fname_len;
		gsize name_off, avail;

		file_flags = rspamd_rar_raw_getv(&raw);
		uncomp_sz = rspamd_rar_raw_getv(&raw);
		/* Attributes */
		(void) rspamd_rar_raw_getv(&raw);

		if (file_flags & 0x2) {
			/* Unix mtime */
			(void) rspamd_rar_raw_get4(&raw);
		}
		if (file_flags & 0x4) {
			/* Crc32 */
			(void) rspamd_rar_raw_get4(&raw);
		}

		/* Compression and host OS */
		(void) rspamd_rar_raw_getv(&raw);
		(void) rspamd_rar_raw_getv(&raw);
		fname_len = rspamd_rar_raw_getv(&raw);
		name_off = raw.pos;
		/* The name is read from the header only: unrar reads zeros after its end */
		avail = name_off < raw.len ? MIN(raw.len - name_off, fname_len) : 0;

		if (type == 3) {
			*service_enc = rspamd_rar5_unrar_encrypted(
				&raw, extra_sz, name_off + (name_off < raw.size ? MIN(raw.size - name_off, MIN(fname_len, 0x10000)) : 0));
		}
		else if (file_flags & 0x1) {
			/* Ignore directories for sanity purposes */
			msg_debug_archive("skip directory record in a rar archive");
		}
		else if (avail == 0) {
			/* unrar skips a file of no name and goes on */
			msg_debug_archive("rar archive has a file of no name");
		}
		else if (list) {
			gsize after_name = name_off + avail, ex = head_size - extra_sz;
			/*
			 * The extra records: unrar reads them at the end of the header,
			 * past the name, 7-Zip right after the name
			 */
			gboolean encrypted = extra_sz > 0 &&
								 ((ex >= after_name && ex < hdr->len &&
								   rspamd_rar5_extra_encrypted(hdr->h + ex, MIN(extra_sz, hdr->len - ex))) ||
								  (after_name < after_len &&
								   rspamd_rar5_extra_encrypted(hdr->h + after_name,
															   MIN(extra_sz, after_len - after_name))));

			if (rspamd_rar5_listed_new(task, listed_at, pos, hdr->h + name_off, avail) &&
				!rspamd_archive_rar5_add_file(task, arch, hdr->h + name_off, avail, uncomp_sz, data_sz,
											  encrypted, TRUE, unique)) {
				return FALSE;
			}

			*listed = hdr->h + name_off;
			*listed_len = avail;
		}
	}

	return TRUE;
}

/* The sizes of the blocks, as powers of 2, that a walk over extra records goes through at once */
#define RSPAMD_RAR5_JUMP_SMALL 9
#define RSPAMD_RAR5_JUMP_LARGE 15

/*
 * Where a walk over extra records from pos gets to in the archive: to the
 * first record past the block that pos is in, or to the record where the
 * walk ends. The answers that take many steps are kept
 */
static uint64_t
rspamd_rar5_extra_jump(khash_t(rspamd_rar5_jumps) * jumps, const unsigned char *begin,
					   uint64_t file_len, uint64_t pos, unsigned int shift)
{
	uint64_t key = pos << 1 | (shift == RSPAMD_RAR5_JUMP_LARGE), cur = pos, next;
	uint64_t block_end = ((pos >> shift) + 1) << shift;
	unsigned int steps = 0;
	khiter_t k = kh_get(rspamd_rar5_jumps, jumps, key);
	int r;

	if (k != kh_end(jumps)) {
		return kh_value(jumps, k);
	}

	while (cur < block_end) {
		if (shift == RSPAMD_RAR5_JUMP_LARGE) {
			next = rspamd_rar5_extra_jump(jumps, begin, file_len, cur, RSPAMD_RAR5_JUMP_SMALL);
		}
		else {
			struct rspamd_rar_raw raw = {begin, file_len, cur, file_len};
			gboolean encrypted;

			next = rspamd_rar5_unrar_extra_next(&raw, &encrypted) ? raw.pos : cur;
		}

		if (next == cur) {
			break;
		}

		cur = next;
		steps++;
	}

	if (steps >= 16) {
		k = kh_put(rspamd_rar5_jumps, jumps, key, &r);
		kh_value(jumps, k) = cur;
	}

	return cur;
}

/*
 * The extra area of a header in the archive from its first record at pos up
 * to end: a later record, such that the walk from there tells the same. The
 * records before it are whole and do not depend on where the header ends
 */
static uint64_t
rspamd_rar5_extra_skip(khash_t(rspamd_rar5_jumps) * jumps, const unsigned char *begin,
					   uint64_t file_len, uint64_t pos, uint64_t end)
{
	static const unsigned int shifts[] = {RSPAMD_RAR5_JUMP_LARGE, RSPAMD_RAR5_JUMP_SMALL};
	unsigned int i;

	for (i = 0; i < G_N_ELEMENTS(shifts); i++) {
		while ((((pos >> shifts[i]) + 1) << shifts[i]) + RSPAMD_RAR5_EXTRA_READ <= end) {
			uint64_t next = rspamd_rar5_extra_jump(jumps, begin, file_len, pos, shifts[i]);

			if (next == pos || next + RSPAMD_RAR5_EXTRA_READ > end) {
				break;
			}

			pos = next;
		}
	}

	return pos;
}

/*
 * Reads the header at qo_pos, that a locator points to: a quick open cache
 * is a whole service header named QO, not encrypted, whose data are the
 * copies. What it is depends on the bytes of the archive only
 */
static void
rspamd_rar5_qo_read_header(struct rspamd_rar5_qo *qo, const unsigned char *begin, uint64_t file_len,
						   uint64_t qo_pos)
{
	struct rspamd_rar5_hdr hdr;
	struct rspamd_rar_raw raw;
	uint64_t flags, extra_sz = 0, data_sz = 0, file_flags, unp_size, name_len;
	gsize name_off, name_end;

	qo->svc_pos = qo_pos;
	qo->svc_cache = FALSE;

	if (rspamd_rar5_unrar_read(begin, file_len, NULL, qo_pos, NULL, &hdr) != RSPAMD_RAR5_READ_OK) {
		return;
	}

	raw.p = hdr.h;
	raw.len = hdr.len;
	raw.size = hdr.vlen;
	raw.pos = 4 + hdr.size_len;

	if ((uint32_t) rspamd_rar_raw_getv(&raw) != 3) {
		return;
	}

	flags = (uint32_t) rspamd_rar_raw_getv(&raw);

	if (flags & 0x1) {
		extra_sz = rspamd_rar_raw_getv(&raw);
	}

	if (flags & 0x2) {
		data_sz = rspamd_rar_raw_getv(&raw);
	}

	if (extra_sz >= hdr.size) {
		return;
	}

	file_flags = rspamd_rar_raw_getv(&raw);
	unp_size = rspamd_rar_raw_getv(&raw);
	/* Attributes, mtime, CRC, compression and host OS */
	(void) rspamd_rar_raw_getv(&raw);

	if (file_flags & 0x2) {
		(void) rspamd_rar_raw_get4(&raw);
	}
	if (file_flags & 0x4) {
		(void) rspamd_rar_raw_get4(&raw);
	}

	(void) rspamd_rar_raw_getv(&raw);
	(void) rspamd_rar_raw_getv(&raw);
	name_len = rspamd_rar_raw_getv(&raw);
	name_off = raw.pos;
	name_end = name_off + (name_off < raw.size ? MIN(raw.size - name_off, MIN(name_len, 0x10000)) : 0);

	if (data_sz > (uint64_t) G_MAXINT64 - qo_pos - hdr.size ||
		!rspamd_rar5_unrar_name_is(&raw, name_off, name_len, "QO")) {
		/* Broken, or another service */
		return;
	}

	if (extra_sz > 0 && raw.size - extra_sz >= name_end) {
		uint64_t end = qo_pos + hdr.size;

		if (qo->jumps == NULL) {
			qo->jumps = kh_init(rspamd_rar5_jumps);
		}

		extra_sz = end - rspamd_rar5_extra_skip(qo->jumps, begin, file_len, end - extra_sz, end);

		if (rspamd_rar5_unrar_encrypted(&raw, extra_sz, name_end)) {
			/* unrar needs the password */
			return;
		}
	}

	if (file_flags & 0x8) {
		/* An unknown size: up to the end */
		unp_size = G_MAXUINT64;
	}

	qo->svc_start = qo_pos + hdr.size;
	qo->svc_size = unp_size;
	qo->svc_cache = TRUE;
}

/*
 * The quick open cache that a locator points to. unrar reads its header
 * from the archive, then goes back to save_pos. subhead_enc is whether the
 * last service header read is encrypted
 */
static void
rspamd_rar5_qo_load(struct rspamd_rar5_qo *qo, const unsigned char *begin, uint64_t file_len,
					uint64_t qo_pos, uint64_t save_pos, gboolean *subhead_enc)
{
	qo->loaded = FALSE;
	qo->begin = begin;
	qo->file_len = file_len;
	qo->phys = save_pos;

	if (qo->svc_pos != qo_pos) {
		rspamd_rar5_qo_read_header(qo, begin, file_len, qo_pos);
	}

	if (!qo->svc_cache) {
		return;
	}

	/* subhead_enc matters only when a cache is loaded, and this header is not encrypted then */
	*subhead_enc = FALSE;
	qo->qo_pos = qo_pos;
	qo->data_start = qo->svc_start;
	qo->raw_size = qo->svc_size;
	qo->loaded = qo->used = TRUE;
	rspamd_rar5_qo_rewind(qo);
}

/* Whether unrar walking without the cache read a header at pos, as it is in the archive */
static gboolean
rspamd_rar5_qo_seen(const GArray *seen, const unsigned char *begin, uint64_t file_len, uint64_t pos,
					const struct rspamd_rar5_hdr *hdr)
{
	unsigned int lo = 0, hi = seen ? seen->len : 0;

	while (lo < hi) {
		unsigned int mid = (lo + hi) / 2;

		if (g_array_index(seen, uint64_t, mid) < pos) {
			lo = mid + 1;
		}
		else {
			hi = mid;
		}
	}

	if (lo == (seen ? seen->len : 0) || g_array_index(seen, uint64_t, lo) != pos) {
		return FALSE;
	}

	/* The same bytes as the archive's, as unrar without the cache reads them */
	return !hdr->cached ||
		   (pos < file_len && hdr->len == MIN(hdr->size, file_len - pos) && hdr->vlen == hdr->len &&
			memcmp(hdr->h, begin + pos, hdr->len) == 0);
}

/*
 * unrar opening an archive reads the headers after the main one up to a
 * file or the end, then goes back to start: it reads the copies of the
 * cache from the first one again only when it goes back before the last
 * one read, and then, when the last service header read is encrypted, it
 * drops the cache and reads the archive where its file is. Returns where
 * unrar goes on
 */
static uint64_t
rspamd_rar5_qo_probe(struct rspamd_task *task, struct rspamd_archive *arch,
					 const unsigned char *begin, uint64_t file_len, struct rspamd_rar5_qo *qo,
					 uint64_t start, GByteArray *scratch, gboolean *subhead_enc, uint64_t max_work)
{
	struct rspamd_rar5_walk u;
	uint64_t pos = start, seek = start;

	memset(&u, 0, sizeof(u));

	while (qo->work <= max_work) {
		struct rspamd_rar5_hdr hdr;
		struct rspamd_rar_raw raw;
		const unsigned char *listed;
		gsize listed_len;
		uint64_t next, qo_offset, type;
		gboolean ended = FALSE, main_ok;
		int service_enc;

		if (rspamd_rar5_unrar_read(begin, file_len, qo, pos, scratch, &hdr) != RSPAMD_RAR5_READ_OK) {
			seek = pos + 7;
			break;
		}

		seek = pos + hdr.size;
		raw.p = hdr.h;
		raw.len = hdr.len;
		raw.size = hdr.vlen;
		raw.pos = 4 + hdr.size_len;
		type = (uint32_t) rspamd_rar_raw_getv(&raw);
		(void) rspamd_archive_rar5_unrar_parse(task, arch, &hdr, pos, 0, &u, FALSE, NULL, NULL, &next, &ended,
											   &listed, &listed_len, &qo_offset, &main_ok, &service_enc);

		if (service_enc >= 0) {
			*subhead_enc = service_enc;
		}

		if (qo_offset != 0) {
			rspamd_rar5_qo_load(qo, begin, file_len, qo_offset, pos + hdr.size, subhead_enc);
		}

		if (type == 2 || type == 5 || next == G_MAXUINT64) {
			break;
		}

		pos = next;
	}

	if (!qo->loaded) {
		/* The archive file goes back */
		qo->phys = start;

		return start;
	}

	if (start < seek && start < qo->last_pos) {
		if (*subhead_enc) {
			/* The cache cannot be loaded again: the archive is read where its file is */
			qo->loaded = FALSE;

			return qo->phys;
		}

		rspamd_rar5_qo_rewind(qo);
	}

	return start;
}

/*
 * unrar walking with its quick open cache, after the walk without it has
 * seen a locator: the files it lists from copies, or from headers the walk
 * without the cache did not read, are listed. The work it takes is bounded
 * by the size of the archive (unrar reads the copies again each time it
 * loads the cache): past that, the archive is marked as obfuscated. FALSE
 * once no more files fit
 */
static gboolean
rspamd_archive_rar5_unrar_qo(struct rspamd_task *task, struct rspamd_archive *arch,
							 const unsigned char *begin, uint64_t file_len, uint64_t start,
							 const GArray *seen)
{
	struct rspamd_rar5_qo qo;
	struct rspamd_rar5_walk u;
	GByteArray *scratch = g_byte_array_new();
	GHashTable *unique = g_hash_table_new(rspamd_archive_gstring_hash, (GEqualFunc) g_string_equal);
	uint64_t pos = start, max_work = 8 * file_len + 65536;
	gboolean ended = FALSE, fits = TRUE, subhead_enc = FALSE;

	memset(&qo, 0, sizeof(qo));
	qo.begin = begin;
	qo.file_len = file_len;
	memset(&u, 0, sizeof(u));
	u.opening = TRUE;

	for (unsigned int i = 0; i < arch->files->len; i++) {
		struct rspamd_archive_file *f = g_ptr_array_index(arch->files, i);

		if (f->fname) {
			g_hash_table_add(unique, f->fname);
		}
	}

	for (;;) {
		struct rspamd_rar5_hdr hdr;
		const unsigned char *listed;
		gsize listed_len;
		uint64_t next, qo_offset;
		gboolean was_opening = u.opening, main_ok;
		int service_enc;
		enum rspamd_rar5_read_result r;

		if (qo.work > max_work) {
			msg_info_task("rar archive takes too long to read as unrar does with its quick open "
						  "cache: marked as obfuscated");
			arch->flags |= RSPAMD_ARCHIVE_HAS_OBFUSCATED_FILES;
			break;
		}

		r = rspamd_rar5_unrar_read(begin, file_len, &qo, pos, scratch, &hdr);

		if (r == RSPAMD_RAR5_READ_BROKEN && u.opening) {
			u.opening = FALSE;
			pos += 7;
			continue;
		}

		if (r != RSPAMD_RAR5_READ_OK) {
			break;
		}

		if (!rspamd_archive_rar5_unrar_parse(task, arch, &hdr, pos, hdr.cached ? 0 : file_len - pos, &u,
											 qo.used && !rspamd_rar5_qo_seen(seen, begin, file_len, pos, &hdr),
											 unique, NULL, &next, &ended, &listed, &listed_len, &qo_offset,
											 &main_ok, &service_enc)) {
			fits = FALSE;
			break;
		}

		if (service_enc >= 0) {
			subhead_enc = service_enc;
		}

		if (qo_offset != 0) {
			rspamd_rar5_qo_load(&qo, begin, file_len, qo_offset, pos + hdr.size, &subhead_enc);
		}

		if (next == G_MAXUINT64) {
			break;
		}

		if (was_opening && main_ok) {
			/* The main header that opens the archive */
			next = rspamd_rar5_qo_probe(task, arch, begin, file_len, &qo, next, scratch, &subhead_enc,
										max_work);
		}

		pos = next;
	}

	g_hash_table_unref(unique);
	g_byte_array_free(scratch, TRUE);

	if (qo.jumps) {
		kh_destroy(rspamd_rar5_jumps, qo.jumps);
	}

	return fits;
}

/*
 * unrar without its quick open cache at the header at p: sets where it goes
 * next (NULL once it stops), the name listed, and where the locator of a
 * main header points. FALSE once no more files fit
 */
static gboolean
rspamd_archive_rar5_unrar_step(struct rspamd_task *task, struct rspamd_archive *arch,
							   const unsigned char *begin, const unsigned char *end,
							   const unsigned char *p, struct rspamd_rar5_walk *w,
							   gboolean *ended, const unsigned char **listed, gsize *listed_len,
							   uint64_t *qo_offset, GHashTable *listed_at)
{
	struct rspamd_rar5_hdr hdr;
	uint64_t pos = p - begin, file_len = end - begin, next;
	gboolean main_ok;
	int service_enc;

	w->at = NULL;
	*listed = NULL;
	*qo_offset = 0;

	switch (rspamd_rar5_unrar_read(begin, file_len, NULL, pos, NULL, &hdr)) {
	case RSPAMD_RAR5_READ_BROKEN:
		/* No size, or too short for a type and flags */
		msg_debug_archive("rar archive is invalid (bad block size)");

		if (w->opening) {
			/* unrar goes on after the 7 bytes it has read */
			w->opening = FALSE;
			w->at = p + 7;
		}

		return TRUE;
	case RSPAMD_RAR5_READ_STOP:
		/* Readers stop at a cut header */
		msg_debug_archive("rar archive is invalid (truncated block)");

		return TRUE;
	default:
		break;
	}

	if (!rspamd_archive_rar5_unrar_parse(task, arch, &hdr, pos, file_len - pos, w, TRUE, NULL, listed_at,
										 &next, ended, listed, listed_len, qo_offset, &main_ok, &service_enc)) {
		return FALSE;
	}

	if (next != G_MAXUINT64 && next <= file_len) {
		w->at = begin + next;
	}
	else if (next != G_MAXUINT64) {
		/* Readers stop where the data runs past the end */
		msg_debug_archive("rar archive is invalid (truncated data)");
	}

	return TRUE;
}

static void
rspamd_archive_process_rar(struct rspamd_task *task,
						   struct rspamd_mime_part *part)
{
	const unsigned char *p, *end;
	const unsigned char rar_v5_magic[] = {0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00},
						rar_v4_magic[] = {0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00};
	struct rspamd_rar5_walk w[RSPAMD_RAR5_WALKERS];
	struct rspamd_archive *arch;
	/* Headers unrar read without the cache, once a locator points to one */
	GArray *qo_seen = NULL;
	GHashTable *listed_at = NULL;
	gboolean ended = FALSE, fits = TRUE;
	unsigned int r;

	p = part->parsed_data.begin;
	end = p + part->parsed_data.len;

	if ((gsize) (end - p) <= sizeof(rar_v5_magic)) {
		msg_debug_archive("rar archive is invalid (too small)");

		return;
	}

	if (memcmp(p, rar_v5_magic, sizeof(rar_v5_magic)) == 0) {
		p += sizeof(rar_v5_magic);
	}
	else if (memcmp(p, rar_v4_magic, sizeof(rar_v4_magic)) == 0) {
		p += sizeof(rar_v4_magic);

		rspamd_archive_process_rar_v4(task, p, end, part);
		return;
	}
	else {
		msg_debug_archive("rar archive is invalid (no rar magic)");

		return;
	}

	/* Rar v5 format */
	arch = rspamd_mempool_alloc0(task->task_pool, sizeof(*arch));
	arch->files = g_ptr_array_new();
	arch->type = RSPAMD_ARCHIVE_RAR;
	if (part->cd) {
		arch->archive_name = &part->cd->filename;
	}
	rspamd_mempool_add_destructor(task->task_pool, rspamd_archive_dtor,
								  arch);
	if (!rspamd_archive_file_limit_check(task, arch)) {
		goto end;
	}

	/*
	 * Each reader, NULL once it stops. They agree on the archives rar
	 * writes; libarchive reads headers from the stream without going to
	 * their declared end, so bytes that unrar skips can hold other headers
	 * for it, and the files that either lists are listed
	 */
	memset(w, 0, sizeof(w));
	w[RSPAMD_RAR5_WALK_UNRAR].at = p;
	w[RSPAMD_RAR5_WALK_UNRAR].opening = TRUE;
	w[RSPAMD_RAR5_WALK_LIBARCHIVE].at = p;
	listed_at = g_hash_table_new(rspamd_rar5_listed_hash, rspamd_rar5_listed_equal);

	for (;;) {
		const unsigned char *cur = NULL, *listed = NULL;
		gsize listed_len = 0;
		unsigned int readers = 0;

		/* Readers only go forward, so the first header one is at comes first */
		for (r = 0; r < RSPAMD_RAR5_WALKERS; r++) {
			if (w[r].at != NULL && (cur == NULL || w[r].at < cur)) {
				cur = w[r].at;
			}
		}

		if (cur == NULL) {
			break;
		}

		for (r = 0; r < RSPAMD_RAR5_WALKERS; r++) {
			if (w[r].at == cur) {
				readers |= 1u << r;
			}
		}

		if (readers & (1u << RSPAMD_RAR5_WALK_UNRAR)) {
			uint64_t qo_offset, pos = cur - (const unsigned char *) part->parsed_data.begin;

			if (qo_seen) {
				g_array_append_val(qo_seen, pos);
			}

			if (!rspamd_archive_rar5_unrar_step(task, arch, part->parsed_data.begin, end, cur,
												&w[RSPAMD_RAR5_WALK_UNRAR], &ended, &listed, &listed_len,
												&qo_offset, listed_at)) {
				fits = FALSE;
				break;
			}

			if (qo_offset != 0 && qo_seen == NULL) {
				qo_seen = g_array_new(FALSE, FALSE, sizeof(uint64_t));
			}
		}

		if (readers & (1u << RSPAMD_RAR5_WALK_LIBARCHIVE)) {
			struct rspamd_rar5_la_file lf;

			rspamd_rar5_la_step(arch, &w[RSPAMD_RAR5_WALK_LIBARCHIVE], cur, end, &lf, &ended);

			if (lf.name != NULL) {
				/* libarchive shows a name up to its first NUL */
				const unsigned char *nul = memchr(lf.name, 0, lf.name_len);
				gsize len = nul ? (gsize) (nul - lf.name) : lf.name_len;

				if (listed != NULL) {
					const unsigned char *unul = memchr(listed, 0, listed_len);

					if (unul) {
						listed_len = unul - listed;
					}
				}

				if (len > 0 && !(listed && listed_len == len && memcmp(listed, lf.name, len) == 0) &&
					rspamd_rar5_listed_new(task, listed_at, cur - (const unsigned char *) part->parsed_data.begin,
										   lf.name, len) &&
					!rspamd_archive_rar5_add_file(task, arch, lf.name, len, lf.unp_size, lf.data_size,
												  FALSE, FALSE, NULL)) {
					fits = FALSE;
					break;
				}
			}
		}
	}

	g_hash_table_unref(listed_at);

	if (qo_seen != NULL) {
		/* unrar again, with its quick open cache */
		if (fits) {
			fits = rspamd_archive_rar5_unrar_qo(task, arch, part->parsed_data.begin, part->parsed_data.len,
												p - (const unsigned char *) part->parsed_data.begin, qo_seen);
		}

		g_array_free(qo_seen, TRUE);
	}

	if (fits && !ended && arch->files->len == 0) {
		/* Readers list the files before a broken or cut header, if any */
		return;
	}

end:
	part->part_type = RSPAMD_MIME_PART_ARCHIVE;
	part->specific.arch = arch;
	arch->size = part->parsed_data.len;
}

static inline int
rspamd_archive_7zip_read_vint(const unsigned char *start, gsize remain, uint64_t *res)
{
	/*
	 * REAL_UINT64 means real UINT64.
	 * UINT64 means real UINT64 encoded with the following scheme:
	 *
	 * Size of encoding sequence depends from first byte:
	 * First_Byte  Extra_Bytes        Value
	 * (binary)
	 * 0xxxxxxx               : ( xxxxxxx           )
	 * 10xxxxxx    BYTE y[1]  : (  xxxxxx << (8 * 1)) + y
	 * 110xxxxx    BYTE y[2]  : (   xxxxx << (8 * 2)) + y
	 * ...
	 * 1111110x    BYTE y[6]  : (       x << (8 * 6)) + y
	 * 11111110    BYTE y[7]  :                         y
	 * 11111111    BYTE y[8]  :                         y
	 */
	unsigned char t;

	if (remain == 0) {
		return -1;
	}

	t = *start;

	if (!isset(&t, 7)) {
		/* Trivial case */
		*res = t;
		return 1;
	}
	else if (t == 0xFF) {
		if (remain >= sizeof(uint64_t) + 1) {
			memcpy(res, start + 1, sizeof(uint64_t));
			*res = GUINT64_FROM_LE(*res);

			return sizeof(uint64_t) + 1;
		}
	}
	else {
		int cur_bit = 6, intlen = 1;
		const unsigned char bmask = 0xFF;
		uint64_t tgt = 0;

		/* Down to bit 0: 0xFE has 7 more bytes, and no bits of its own */
		while (cur_bit >= 0) {
			if (!isset(&t, cur_bit)) {
				if (remain >= intlen + 1) {
					memcpy(&tgt, start + 1, intlen);
					tgt = GUINT64_FROM_LE(tgt);
					/*
					 * tgt was zero-initialised, so it now holds the
					 * intlen-byte little-endian value directly.
					 */
					/* Add masked value */
					tgt += (uint64_t) (t & (bmask >> (NBBY - cur_bit)))
						   << (NBBY * intlen);
					*res = tgt;

					return intlen + 1;
				}
			}
			cur_bit--;
			intlen++;
		}
	}

	return -1;
}

#define SZ_READ_VINT_SKIP()                                        \
	do {                                                           \
		r = rspamd_archive_7zip_read_vint(p, end - p, &vint);      \
		if (r == -1) {                                             \
			msg_debug_archive("7z archive is invalid (bad vint)"); \
			return;                                                \
		}                                                          \
		p += r;                                                    \
	} while (0)
#define SZ_READ_VINT(var)                                                        \
	do {                                                                         \
		int r;                                                                   \
		r = rspamd_archive_7zip_read_vint(p, end - p, &(var));                   \
		if (r == -1) {                                                           \
			msg_debug_archive("7z archive is invalid (bad vint): %s", G_STRLOC); \
			return NULL;                                                         \
		}                                                                        \
		p += r;                                                                  \
	} while (0)
/*
 * An id is a number like the others, so it may take more than one byte. All
 * the known ones are small: 0xFF stands for any that does not fit in a byte
 */
#define SZ_READ_ID(var)           \
	do {                          \
		uint64_t id;              \
		SZ_READ_VINT(id);         \
		(var) = MIN(id, 0xFFULL); \
	} while (0)

/*
 * 7-Zip waits for the lists of a section in their order, and skips by its size
 * whatever else stands there, one more list of the same kind too. A parser
 * that reads such a list has other bytes for the rest of the header
 */
#define SZ_SKIP_PROPERTY()  \
	do {                    \
		uint64_t len;       \
		SZ_READ_VINT(len);  \
		SZ_SKIP_BYTES(len); \
	} while (0)

#define SZ_READ_UINT64(n)                                                            \
	do {                                                                             \
		if (end - p < (goffset) sizeof(uint64_t)) {                                  \
			msg_debug_archive("7zip archive is invalid (bad uint64): %s", G_STRLOC); \
			return;                                                                  \
		}                                                                            \
		memcpy(&(n), p, sizeof(uint64_t));                                           \
		n = GUINT64_FROM_LE(n);                                                      \
		p += sizeof(uint64_t);                                                       \
	} while (0)
#define SZ_SKIP_BYTES(n)                                                                                                                           \
	do {                                                                                                                                           \
		if (end - p >= (n)) {                                                                                                                      \
			p += (n);                                                                                                                              \
		}                                                                                                                                          \
		else {                                                                                                                                     \
			msg_debug_archive("7zip archive is invalid (truncated); wanted to read %d bytes, %d avail: %s", (int) (n), (int) (end - p), G_STRLOC); \
			return NULL;                                                                                                                           \
		}                                                                                                                                          \
	} while (0)

enum rspamd_7zip_header_mark {
	kEnd = 0x00,
	kHeader = 0x01,
	kArchiveProperties = 0x02,
	kAdditionalStreamsInfo = 0x03,
	kMainStreamsInfo = 0x04,
	kFilesInfo = 0x05,
	kPackInfo = 0x06,
	kUnPackInfo = 0x07,
	kSubStreamsInfo = 0x08,
	kSize = 0x09,
	kCRC = 0x0A,
	kFolder = 0x0B,
	kCodersUnPackSize = 0x0C,
	kNumUnPackStream = 0x0D,
	kEmptyStream = 0x0E,
	kEmptyFile = 0x0F,
	kAnti = 0x10,
	kName = 0x11,
	kCTime = 0x12,
	kATime = 0x13,
	kMTime = 0x14,
	kWinAttributes = 0x15,
	kComment = 0x16,
	kEncodedHeader = 0x17,
	kStartPos = 0x18,
	kDummy = 0x19,
};


#define _7Z_CRYPTO_MAIN_ZIP 0x06F10101        /* Main Zip crypto algo */
#define _7Z_CRYPTO_RAR_29 0x06F10303          /* Rar29 AES-128 + (modified SHA-1) */
#define _7Z_CRYPTO_AES_256_SHA_256 0x06F10701 /* AES-256 + SHA-256 */

#define IS_SZ_ENCRYPTED(codec_id) (((codec_id) == _7Z_CRYPTO_MAIN_ZIP) || \
								   ((codec_id) == _7Z_CRYPTO_RAR_29) ||   \
								   ((codec_id) == _7Z_CRYPTO_AES_256_SHA_256))

/*
 * How a header is packed. The folder and the lists of sizes are kept as they
 * are written in the archive
 */
struct rspamd_7zip_packed {
	uint64_t pos, num_streams, num_folders;
	rspamd_ftok_t pack_sizes, folder, unpack_sizes;
	const unsigned char *digest; /* Of the header, NULL if there is none */
};

static inline void
rspamd_7zip_set_token(rspamd_ftok_t *tok, const unsigned char *p, const unsigned char *end)
{
	tok->begin = (const char *) p;
	tok->len = end - p;
}

static const unsigned char *
rspamd_7zip_read_bits(struct rspamd_task *task,
					  const unsigned char *p, const unsigned char *end,
					  struct rspamd_archive *arch, gsize nbits,
					  unsigned int *pbits_set, unsigned char *bits)
{
	unsigned mask = 0, avail = 0;
	gsize i;
	gboolean bit_set = 0;

	for (i = 0; i < nbits; i++) {
		if (mask == 0) {
			if (p >= end) {
				return NULL;
			}

			avail = *p;
			SZ_SKIP_BYTES(1);
			mask = 0x80;
		}

		bit_set = (avail & mask) ? 1 : 0;

		if (bit_set && pbits_set) {
			(*pbits_set)++;
		}

		if (bits) {
			bits[i] = bit_set;
		}

		mask >>= 1;
	}

	return p;
}

static const unsigned char *
rspamd_7zip_read_digest(struct rspamd_task *task,
						const unsigned char *p, const unsigned char *end,
						struct rspamd_archive *arch,
						uint64_t num_streams,
						unsigned char *defined)
{
	if (p >= end) {
		return NULL;
	}

	unsigned char all_defined = *p;
	uint64_t num_defined = 0;
	/*
	 * BYTE AllAreDefined
	 *  if (AllAreDefined == 0)
	 *  {
	 *    for(NumStreams)
	 *    BIT Defined
	 *  }
	 *  UINT32 CRCs[NumDefined]
	 */
	SZ_SKIP_BYTES(1);

	if (all_defined) {
		num_defined = num_streams;

		if (defined) {
			memset(defined, 1, num_streams);
		}
	}
	else {
		if (num_streams > (uint64_t) (end - p) * NBBY) {
			msg_debug_archive("7zip archive is invalid (truncated bitmap)");
			return NULL;
		}

		unsigned int bits_set = 0;

		p = rspamd_7zip_read_bits(task, p, end, arch, num_streams, &bits_set, defined);

		if (p == NULL) {
			return NULL;
		}

		num_defined = bits_set;
	}

	if (num_defined > (uint64_t) (end - p) / sizeof(uint32_t)) {
		msg_debug_archive("7zip archive is invalid (truncated digests)");
		return NULL;
	}

	p += num_defined * sizeof(uint32_t);

	return p;
}

static const unsigned char *
rspamd_7zip_read_pack_info(struct rspamd_task *task,
						   const unsigned char *p, const unsigned char *end,
						   struct rspamd_archive *arch,
						   struct rspamd_7zip_packed *packed)
{
	uint64_t pack_pos = 0, pack_streams = 0, i, cur_sz;
	unsigned char t, next = kSize;
	const unsigned char *list;
	/*
	 *  UINT64 PackPos
	 *  UINT64 NumPackStreams
	 *
	 *  []
	 *  BYTE NID::kSize    (0x09)
	 *  UINT64 PackSizes[NumPackStreams]
	 *  []
	 *
	 *  []
	 *  BYTE NID::kCRC      (0x0A)
	 *  PackStreamDigests[NumPackStreams]
	 *  []
	 *  BYTE NID::kEnd
	 */

	SZ_READ_VINT(pack_pos);
	SZ_READ_VINT(pack_streams);

	if (packed) {
		packed->pos = pack_pos;
		packed->num_streams = pack_streams;
	}

	while (p != NULL && p < end) {
		SZ_READ_ID(t);
		msg_debug_archive("7zip: read pack info %xd", t);

		if (t != next && t != kEnd) {
			SZ_SKIP_PROPERTY();
			continue;
		}

		switch (t) {
		case kSize:
			/* We need to skip pack_streams VINTS */
			list = p;
			for (i = 0; i < pack_streams; i++) {
				SZ_READ_VINT(cur_sz);
			}
			if (packed) {
				rspamd_7zip_set_token(&packed->pack_sizes, list, p);
			}
			next = kCRC;
			break;
		case kCRC:
			/* CRCs are more complicated */
			p = rspamd_7zip_read_digest(task, p, end, arch, pack_streams,
										NULL);
			break;
		case kEnd:
			goto end;
			break;
		}
	}

end:

	return p;
}

static const unsigned char *
rspamd_7zip_read_folder(struct rspamd_task *task,
						const unsigned char *p, const unsigned char *end,
						struct rspamd_archive *arch, unsigned int *pnstreams)
{
	uint64_t ncoders = 0, i, j, noutstreams = 0, ninstreams = 0;

	SZ_READ_VINT(ncoders);

	for (i = 0; i < ncoders && p != NULL && p < end; i++) {
		uint64_t sz, tmp;
		unsigned char t;
		/*
		 * BYTE
		 * {
		 *   0:3 CodecIdSize
		 *   4:  Is Complex Coder
		 *   5:  There Are Attributes
		 *   6:  Reserved
		 *   7:  There are more alternative methods. (Not used anymore, must be 0).
		 * }
		 * BYTE CodecId[CodecIdSize]
		 * if (Is Complex Coder)
		 * {
		 *   UINT64 NumInStreams;
		 *   UINT64 NumOutStreams;
		 * }
		 * if (There Are Attributes)
		 * {
		 *   UINT64 PropertiesSize
		 *   BYTE Properties[PropertiesSize]
		 * }
		 */
		t = *p;
		SZ_SKIP_BYTES(1);
		sz = t & 0xF;
		/* Codec ID - validate bounds before reading */
		if (end - p < (goffset) sz) {
			msg_debug_archive("7zip archive is invalid (codec id truncated)");
			return NULL;
		}
		tmp = 0;
		for (j = 0; j < sz; j++) {
			tmp <<= 8;
			tmp += p[j];
		}

		msg_debug_archive("7zip: read codec id: %L", tmp);

		if (IS_SZ_ENCRYPTED(tmp)) {
			msg_debug_archive("7zip: encrypted codec: %L", tmp);
			arch->flags |= RSPAMD_ARCHIVE_ENCRYPTED;
		}

		SZ_SKIP_BYTES(sz);

		if (t & (1u << 4)) {
			/*
			 * Complex. Each stream takes some bytes of the lists below, so a
			 * number past 32 bits is only cut to keep the sums from a wrap:
			 * reading the lists fails all the same
			 */
			SZ_READ_VINT(tmp); /* InStreams */
			ninstreams += MIN(tmp, G_MAXUINT32);
			SZ_READ_VINT(tmp); /* OutStreams */
			noutstreams += MIN(tmp, G_MAXUINT32);
		}
		else {
			/* XXX: is it correct ? */
			noutstreams++;
			ninstreams++;
		}
		if (t & (1u << 5)) {
			/* Attributes ... */
			SZ_READ_VINT(tmp); /* Size of attrs */
			SZ_SKIP_BYTES(tmp);
		}
	}

	if (noutstreams > 1) {
		/* BindPairs, WTF, huh */
		for (i = 0; i < noutstreams - 1; i++) {
			uint64_t tmp;

			SZ_READ_VINT(tmp);
			SZ_READ_VINT(tmp);
		}
	}

	int64_t npacked = (int64_t) ninstreams - (int64_t) noutstreams + 1;
	msg_debug_archive("7zip: instreams=%L, outstreams=%L, packed=%L",
					  ninstreams, noutstreams, npacked);

	if (npacked > 1) {
		/* Gah... */
		for (i = 0; i < npacked; i++) {
			uint64_t tmp;

			SZ_READ_VINT(tmp);
		}
	}

	*pnstreams = noutstreams;

	return p;
}

static const unsigned char *
rspamd_7zip_read_coders_info(struct rspamd_task *task,
							 const unsigned char *p, const unsigned char *end,
							 struct rspamd_archive *arch,
							 unsigned int *pnum_folders, unsigned char **pfolder_digests,
							 struct rspamd_7zip_packed *packed)
{
	uint64_t num_folders = 0, num_sizes = 0, i, tmp;
	unsigned char t, next = kFolder, *folder_digests = NULL;
	const unsigned char *list;

	while (p != NULL && p < end) {
		/*
		 * BYTE NID::kFolder  (0x0B)
		 *  UINT64 NumFolders
		 *  BYTE External
		 *  switch(External)
		 *  {
		 * 	case 0:
		 * 	  Folders[NumFolders]
		 * 	case 1:
		 * 	  UINT64 DataStreamIndex
		 *   }
		 *   BYTE ID::kCodersUnPackSize  (0x0C)
		 *   for(Folders)
		 * 	for(Folder.NumOutStreams)
		 * 	 UINT64 UnPackSize;
		 *   []
		 *   BYTE NID::kCRC   (0x0A)
		 *   UnPackDigests[NumFolders]
		 *   []
		 *   BYTE NID::kEnd
		 */

		SZ_READ_ID(t);
		msg_debug_archive("7zip: read coders info %xd", t);

		if (t != next && t != kEnd) {
			SZ_SKIP_PROPERTY();
			continue;
		}

		switch (t) {
		case kFolder:
			SZ_READ_VINT(num_folders);
			msg_debug_archive("7zip: nfolders=%L", num_folders);

			/* Each folder takes a byte at least, and there is one more before them */
			if (num_folders >= (uint64_t) (end - p)) {
				msg_debug_archive("7zip archive is invalid (%L folders); %s", num_folders, G_STRLOC);
				return NULL;
			}

			if (*p != 0) {
				/*
				 * External folders are described in a separate stream that
				 * is not parsed here, so all subsequent folder metadata
				 * would be inconsistent
				 */
				msg_debug_archive("7zip: external folders are not supported");
				return NULL;
			}

			SZ_SKIP_BYTES(1);
			folder_digests = rspamd_mempool_alloc0(task->task_pool, num_folders);
			list = p;

			for (i = 0; i < num_folders && p != NULL && p < end; i++) {
				unsigned int nstreams = 0;

				p = rspamd_7zip_read_folder(task, p, end, arch, &nstreams);
				num_sizes += nstreams;
			}
			if (packed && p != NULL) {
				packed->num_folders = num_folders;
				rspamd_7zip_set_token(&packed->folder, list, p);
			}
			next = kCodersUnPackSize;
			break;
		case kCodersUnPackSize:
			list = p;
			for (i = 0; i < num_sizes; i++) {
				SZ_READ_VINT(tmp); /* Unpacked size */
				msg_debug_archive("7zip: unpacked size (stream=%L) = %L", i, tmp);
			}
			if (packed) {
				rspamd_7zip_set_token(&packed->unpack_sizes, list, p);
			}
			next = kCRC;
			break;
		case kCRC:
			/* One digest per folder; substreams have a list of their own */
			p = rspamd_7zip_read_digest(task, p, end, arch, num_folders,
										folder_digests);
			if (packed && p != NULL && num_folders == 1) {
				packed->digest = folder_digests[0] ? p - sizeof(uint32_t) : NULL;
			}
			break;
		case kEnd:
			goto end;
			break;
		}
	}

end:

	if (pfolder_digests) {
		*pfolder_digests = folder_digests;
	}
	if (pnum_folders) {
		/* Bounded by the check in the kFolder branch */
		*pnum_folders = (unsigned int) num_folders;
	}

	return p;
}

static const unsigned char *
rspamd_7zip_read_substreams_info(struct rspamd_task *task,
								 const unsigned char *p, const unsigned char *end,
								 struct rspamd_archive *arch,
								 unsigned int num_folders, const unsigned char *folder_digests)
{
	unsigned char t;
	/*
	 * Counted once, as an empty list of digests may be repeated and must not
	 * cost a look at all folders. Without kNumUnPackStream, every folder holds
	 * a single stream
	 */
	uint64_t num_sizes = 0, num_digests = 0, i, tmp;
	gboolean digests_only = FALSE;

	/* The digest of a folder with a single stream is not listed if the folder has it */
	for (i = 0; i < num_folders; i++) {
		num_digests += !folder_digests[i];
	}

	while (p != NULL && p < end) {
		/*
		 * []
		 *  BYTE NID::kNumUnPackStream; (0x0D)
		 *  UINT64 NumUnPackStreamsInFolders[NumFolders];
		 *  []
		 *
		 *  []
		 *  BYTE NID::kSize  (0x09)
		 *  UINT64 UnPackSizes[??]
		 *  []
		 *
		 *
		 *  []
		 *  BYTE NID::kCRC  (0x0A)
		 *  Digests[Number of streams with unknown CRC]
		 *  []

		 */
		SZ_READ_ID(t);

		msg_debug_archive("7zip: read substream info %xd", t);

		if (t != kCRC && t != kEnd &&
			(digests_only || (t != kNumUnPackStream && t != kSize))) {
			SZ_SKIP_PROPERTY();
			continue;
		}

		switch (t) {
		case kNumUnPackStream:
			num_sizes = num_digests = 0;

			for (i = 0; i < num_folders; i++) {
				SZ_READ_VINT(tmp);
				/* No data lists that many streams: cut to keep the sums from a wrap */
				tmp = MIN(tmp, G_MAXUINT32);

				if (tmp > 1) {
					num_sizes += tmp - 1;
				}
				if (tmp != 1 || !folder_digests[i]) {
					num_digests += tmp;
				}
			}
			break;
		case kCRC:
			p = rspamd_7zip_read_digest(task, p, end, arch, num_digests, NULL);
			digests_only = TRUE;
			break;
		case kSize:
			/*
			 * Sizes of all streams in a folder but the last one, which
			 * is implied by the folder unpacked size
			 */
			for (i = 0; i < num_sizes; i++) {
				SZ_READ_VINT(tmp); /* Who cares indeed */
			}
			digests_only = TRUE;
			break;
		case kEnd:
			goto end;
			break;
		}
	}

end:
	return p;
}

static const unsigned char *
rspamd_7zip_read_main_streams_info(struct rspamd_task *task,
								   const unsigned char *p, const unsigned char *end,
								   struct rspamd_archive *arch,
								   struct rspamd_7zip_packed *packed)
{
	unsigned char t;
	unsigned int num_folders = 0;
	unsigned char *folder_digests = NULL;
	/*
	 * Each of the sections below allocates per folder, and a repeated one
	 * would allocate again for the same folders: allow each only once
	 */
	unsigned int seen_sections = 0;

	while (p != NULL && p < end) {
		SZ_READ_ID(t);
		msg_debug_archive("7zip: read main streams info %xd", t);

		if (t == kPackInfo || t == kUnPackInfo || t == kSubStreamsInfo) {
			if (seen_sections & (1u << t)) {
				msg_debug_archive("7zip: duplicate streams info section %xd; %s",
								  t, G_STRLOC);
				p = NULL;
				goto end;
			}

			seen_sections |= 1u << t;
		}

		/*
		 *
		 *  []
		 *  PackInfo
		 *  []

		 *  []
		 *  CodersInfo
		 *  []
		 *
		 *  []
		 *  SubStreamsInfo
		 *  []
		 *
		 *  BYTE NID::kEnd
		 */
		switch (t) {
		case kPackInfo:
			p = rspamd_7zip_read_pack_info(task, p, end, arch, packed);
			break;
		case kUnPackInfo:
			p = rspamd_7zip_read_coders_info(task, p, end, arch, &num_folders,
											 &folder_digests, packed);
			break;
		case kSubStreamsInfo:
			p = rspamd_7zip_read_substreams_info(task, p, end, arch, num_folders,
												 folder_digests);
			break;
			break;
		case kEnd:
			goto end;
			break;
		default:
			p = NULL;
			msg_debug_archive("bad 7zip type: %xd; %s", t, G_STRLOC);
			goto end;
			break;
		}
	}

end:
	return p;
}

static const unsigned char *
rspamd_7zip_read_archive_props(struct rspamd_task *task,
							   const unsigned char *p, const unsigned char *end,
							   struct rspamd_archive *arch)
{
	unsigned char proptype;
	uint64_t proplen;

	/*
	 * for (;;)
	 * {
	 *   UINT64 PropertyType;
	 *   if (aType == 0)
	 *     break;
	 *   UINT64 PropertySize;
	 *   BYTE PropertyData[PropertySize];
	 * }
	 */

	if (p != NULL && p < end) {
		SZ_READ_ID(proptype);

		while (proptype != 0) {
			SZ_READ_VINT(proplen);

			/*
			 * proplen is a 64-bit varint; compare sizes to avoid
			 * a pointer-arithmetic wrap (p + proplen < end).
			 */
			if (proplen < (uint64_t) (end - p)) {
				p += proplen;
			}
			else {
				return NULL;
			}

			SZ_READ_ID(proptype);
		}
	}

	return p;
}

/*
 * 7z stores names as UTF-16LE at any offset of the header, so code units are
 * assembled from bytes: a uint16_t load there is misaligned and host-endian
 */
static inline UChar32
rspamd_7zip_utf16le_unit(const unsigned char *p, gsize idx)
{
	return (UChar32) p[idx * 2] | ((UChar32) p[idx * 2 + 1] << 8);
}

/*
 * Converts a UTF-16LE name; an unpaired surrogate becomes U+FFFD and sets
 * `obfuscated` rather than losing the whole name (and its extension)
 */
static GString *
rspamd_7zip_ucs2_to_utf8(struct rspamd_task *task, const unsigned char *p,
						 const unsigned char *end, gboolean *obfuscated)
{
	GString *res;
	goffset dest_pos = 0;
	gsize src_pos = 0;
	const gsize len = (end - p) / sizeof(uint16_t);
	UChar32 wc, trail;
	UBool is_error = 0;

	res = g_string_sized_new((end - p) * 3 / 2 + sizeof(wc) + 1);

	while (src_pos < len) {
		/* U16_NEXT on units read in little-endian order */
		wc = rspamd_7zip_utf16le_unit(p, src_pos++);

		if (U16_IS_LEAD(wc) && src_pos < len) {
			trail = rspamd_7zip_utf16le_unit(p, src_pos);

			if (U16_IS_TRAIL(trail)) {
				src_pos++;
				wc = U16_GET_SUPPLEMENTARY(wc, trail);
			}
		}

		if (U_IS_SURROGATE(wc)) {
			wc = 0xFFFD;
			*obfuscated = TRUE;
		}
		else if (IS_ZERO_WIDTH_SPACE(wc) || u_iscntrl(wc)) {
			/* As in the names of a zip file */
			*obfuscated = TRUE;
		}

		if (wc > 0) {
			U8_APPEND(res->str, dest_pos,
					  res->allocated_len - 1,
					  wc, is_error);
		}

		if (is_error) {
			g_string_free(res, TRUE);

			return NULL;
		}
	}

	g_assert(dest_pos < res->allocated_len);

	res->len = dest_pos;
	res->str[dest_pos] = '\0';

	return res;
}

/* Bitmaps: which items have no data, and which of those are empty files, not directories */
struct rspamd_7zip_empty {
	rspamd_ftok_t streams, files;
};

/* The lists may stand after the names, so they are looked for before these are read */
static void
rspamd_7zip_find_empty(const unsigned char *p, const unsigned char *end,
					   struct rspamd_7zip_empty *empty)
{
	uint64_t id, sz;
	int r;

	while ((r = rspamd_archive_7zip_read_vint(p, end - p, &id)) != -1 && id != kEnd) {
		p += r;
		r = rspamd_archive_7zip_read_vint(p, end - p, &sz);

		if (r == -1 || sz > (uint64_t) (end - p - r)) {
			break;
		}

		p += r;

		if (id == kEmptyStream) {
			rspamd_7zip_set_token(&empty->streams, p, p + sz);
			empty->files.len = 0;
		}
		else if (id == kEmptyFile) {
			rspamd_7zip_set_token(&empty->files, p, p + sz);
		}

		p += sz;
	}
}

static inline gboolean
rspamd_7zip_has_bit(const rspamd_ftok_t *bits, uint64_t i)
{
	return i / NBBY < bits->len && (bits->begin[i / NBBY] & (0x80 >> (i % NBBY))) != 0;
}

/*
 * In a header that was packed, a slash is added to the names of directories, so
 * that one named www.site.com is not taken for a program, and an empty name is
 * told: 7-Zip shows some other name for it. A plain header is listed as it is
 */
static const unsigned char *
rspamd_7zip_read_files_info(struct rspamd_task *task,
							const unsigned char *p, const unsigned char *end,
							struct rspamd_archive *arch, gboolean was_packed)
{
	uint64_t nfiles = 0, sz, i;
	unsigned char t, b;
	struct rspamd_archive_file *fentry;
	struct rspamd_7zip_empty empty;

	SZ_READ_VINT(nfiles);
	memset(&empty, 0, sizeof(empty));

	if (was_packed) {
		rspamd_7zip_find_empty(p, end, &empty);
	}

	for (; p != NULL && p < end;) {
		SZ_READ_ID(t);

		msg_debug_archive("7zip: read file data type %xd", t);

		if (t == kEnd) {
			goto end;
		}

		/* This is SO SPECIAL, gah */
		SZ_READ_VINT(sz);

		switch (t) {
		case kEmptyStream:
		case kEmptyFile:
		case kAnti: /* AntiFile, OMFG */
					/* We don't care about these bits */
		case kCTime:
		case kATime:
		case kMTime:
			/* We don't care of these guys, but we still have to parse them, gah */
			if (sz > 0) {
				SZ_SKIP_BYTES(sz);
			}
			break;
		case kName: {
			/* The most useful part in this whole bloody format */
			const unsigned char *names_end;

			/* The external flag and the names must fit the property */
			if (sz == 0 || sz > (uint64_t) (end - p)) {
				msg_debug_archive("bad 7zip names size; %s", G_STRLOC);
				arch->flags |= RSPAMD_ARCHIVE_CANNOT_READ;
				p = NULL;
				goto end;
			}

			names_end = p + sz;
			b = *p; /* External flag */
			p++;

			if (b) {
				/*
				 * External names are stored in a separate stream and are not
				 * parsed here: 7-Zip shows them, whatever other names there are
				 */
				arch->flags |= RSPAMD_ARCHIVE_CANNOT_READ;
			}
			else {
				uint64_t nempty = 0;

				for (i = 0; i < nfiles; i++) {
					const gboolean no_data = rspamd_7zip_has_bit(&empty.streams, i),
								   is_dir = no_data && !rspamd_7zip_has_bit(&empty.files, nempty);

					nempty += no_data;
					/* Zero terminated wchar_t: happy converting... */
					/* First, find terminator */
					const unsigned char *fend = NULL, *tp = p;
					GString *res;

					while (tp + 1 < names_end) {
						if (*tp == 0 && *(tp + 1) == 0) {
							fend = tp;
							break;
						}

						tp += 2;
					}

					if (fend == NULL) {
						/*
						 * The names end here: go on after the property, as the
						 * bytes searched here are not to be searched again
						 */
						msg_debug_archive("bad 7zip name; %s", G_STRLOC);
						/* There are more files than names */
						arch->flags |= RSPAMD_ARCHIVE_CANNOT_READ;
						break;
					}

					if (fend == p) {
						/* An empty name, which 7-Zip takes: the names after it are read */
						arch->flags |= was_packed ? RSPAMD_ARCHIVE_CANNOT_READ : 0;
						p = fend + 2;
						continue;
					}

					gboolean obfuscated = FALSE;

					res = rspamd_7zip_ucs2_to_utf8(task, p, fend, &obfuscated);

					if (res != NULL) {
						if (is_dir && res->len > 0 && res->str[res->len - 1] != '/') {
							g_string_append_c(res, '/');
						}

						fentry = g_malloc0(sizeof(*fentry));
						fentry->fname = res;

						if (obfuscated) {
							fentry->flags |= RSPAMD_ARCHIVE_FILE_OBFUSCATED;
							arch->flags |= RSPAMD_ARCHIVE_HAS_OBFUSCATED_FILES;
						}

						if (!rspamd_archive_file_add(task, arch, fentry)) {
							p = NULL;
							goto end;
						}
						msg_debug_archive("7zip: found file %v", res);
					}
					else {
						msg_debug_archive("bad 7zip name; %s", G_STRLOC);
					}
					/* Skip zero terminating character */
					p = fend + 2;
				}
			}

			p = names_end;
			break;
		}
		case kDummy:
		case kWinAttributes:
			if (sz > 0) {
				SZ_SKIP_BYTES(sz);
			}
			break;
		default:
			/*
			 * A property that is not known (a start position, a comment, one
			 * of a later version): 7-Zip skips it by its size, and the names
			 * may stand after it
			 */
			msg_debug_archive("skip 7zip property %xd of %L bytes", t, (int64_t) sz);

			if (sz > (uint64_t) (end - p)) {
				p = NULL;
				goto end;
			}

			p += sz;
			break;
		}
	}

end:
	return p;
}

/*
 * The magic (6 bytes), the version (2 bytes), a checksum of the rest, and the
 * place, the size and the checksum of the header
 */
#define SZ_START_HEADER_LEN 32

static const unsigned char rspamd_7zip_magic[] = {'7', 'z', 0xBC, 0xAF, 0x27, 0x1C};

/* Counts the bytes that are to be read. Returns FALSE if that is too many for one message */
static gboolean
rspamd_7zip_spend(struct rspamd_task *task, struct rspamd_archive *arch, uint64_t nbytes)
{
	if (nbytes > max_archive_headers - MESSAGE_FIELD(task, narchive_headers)) {
		arch->flags |= RSPAMD_ARCHIVE_CANNOT_READ | RSPAMD_ARCHIVE_FILES_TRUNCATED;

		if (!MESSAGE_FIELD(task, archive_headers_limit_reached)) {
			msg_info_task("7zip: limit of %uz bytes for the headers in a message is reached: "
						  "%uL more are not read",
						  max_archive_headers, nbytes);
			MESSAGE_FIELD(task, archive_headers_limit_reached) = TRUE;
		}

		return FALSE;
	}

	MESSAGE_FIELD(task, narchive_headers) += nbytes;

	return TRUE;
}

/*
 * Makes an archive with one file, whose data is the packed header: libarchive
 * is only asked to unpack that. It does not read all headers as 7-Zip does, and
 * to list a symlink it unpacks all data before it, which may take hours or not
 * end at all, so it does not get the archive itself. `data` is LZMA2 chunks
 * with no mark of their end, which unpack to what `packed` tells
 */
static GByteArray *
rspamd_7zip_make_archive(const struct rspamd_7zip_packed *packed, const unsigned char *data, gsize len,
						 uint64_t size_unpacked)
{
	/* 0xFF is before a number of 8 bytes */
	static const unsigned char before_size[] = {kHeader, kMainStreamsInfo, kPackInfo, 0, 1, kSize, 0xFF},
							   before_folder[] = {kEnd, kUnPackInfo, kFolder, 1, 0},
							   after_folder[] = {kCodersUnPackSize},
							   after_streams[] = {kEnd, kSubStreamsInfo, kEnd, kEnd};
	/* A file with a name of one letter */
	static const unsigned char files_info[] = {kFilesInfo, 1, kName, 5, 0, 'x', 0, 0, 0, kEnd, kEnd};
	const uint64_t size = GUINT64_TO_LE(len + 1);
	const gsize header = SZ_START_HEADER_LEN + len + 1;
	uint64_t place[2];
	uint32_t crc;
	GByteArray *res = g_byte_array_sized_new(header + 256);
	/* The dictionary of LZMA2 is the last byte: 0 is 4 KB, 1 is 6 KB, 2 is 8 KB and so on to 40 */
	const unsigned char told_dict = packed->folder.begin[packed->folder.len - 1];
	unsigned char dict = 0;

	/* It is allocated, up to 4 GB, but a match cannot be further than the start of the data */
	while (dict < told_dict && ((uint64_t) (2 | (dict & 1)) << (dict / 2 + 11)) < size_unpacked) {
		dict++;
	}

	/* More than 40 is an error */
	dict = told_dict > 40 ? told_dict : dict;

	g_byte_array_set_size(res, SZ_START_HEADER_LEN);
	g_byte_array_append(res, data, len);
	g_byte_array_append(res, (const guint8 *) "", 1); /* The end of the chunks */
	g_byte_array_append(res, before_size, sizeof(before_size));
	g_byte_array_append(res, (const guint8 *) &size, sizeof(size));
	g_byte_array_append(res, before_folder, sizeof(before_folder));
	g_byte_array_append(res, (const guint8 *) packed->folder.begin, packed->folder.len - 1);
	g_byte_array_append(res, &dict, 1);
	g_byte_array_append(res, after_folder, sizeof(after_folder));
	g_byte_array_append(res, (const guint8 *) packed->unpack_sizes.begin, packed->unpack_sizes.len);
	g_byte_array_append(res, after_streams, sizeof(after_streams));
	g_byte_array_append(res, files_info, sizeof(files_info));

	place[0] = GUINT64_TO_LE(header - SZ_START_HEADER_LEN);
	place[1] = GUINT64_TO_LE(res->len - header);
	crc = GUINT32_TO_LE(crc32(0, res->data + header, res->len - header));
	memcpy(res->data, rspamd_7zip_magic, sizeof(rspamd_7zip_magic));
	res->data[6] = 0;
	res->data[7] = 4;
	memcpy(res->data + 12, place, sizeof(place));
	memcpy(res->data + 28, &crc, sizeof(crc));
	crc = GUINT32_TO_LE(crc32(0, res->data + 12, SZ_START_HEADER_LEN - 12));
	memcpy(res->data + 8, &crc, sizeof(crc));

	return res;
}

/* Unpacks the only file of `archive`, and frees both. Returns NULL if `size` bytes cannot be unpacked */
static GByteArray *
rspamd_7zip_read_file(struct archive *a, GByteArray *archive, gsize size)
{
	GByteArray *res = g_byte_array_sized_new(size);
	struct archive_entry *ae;

	g_byte_array_set_size(res, size);

	if (archive_read_open_memory(a, archive->data, archive->len) != ARCHIVE_OK ||
		archive_read_next_header(a, &ae) != ARCHIVE_OK ||
		archive_read_data(a, res->data, size) != (gssize) size) {
		g_byte_array_free(res, TRUE);
		res = NULL;
	}

	archive_read_free(a);
	g_byte_array_free(archive, TRUE);

	return res;
}

/*
 * Unpacks `size` bytes of LZMA data as a file of the .lzma format: its decoder
 * stops after that many bytes. If `is_known` is FALSE, the decoder is not told
 * the size, and 64 KB more may be unpacked
 */
static GByteArray *
rspamd_7zip_unlzma(unsigned char props, const unsigned char *data, gsize len, gsize size, gboolean is_known)
{
	struct archive *a = archive_read_new();
	GByteArray *file = g_byte_array_sized_new(len + 13);
	const uint64_t told_size = is_known ? GUINT64_TO_LE(size) : G_MAXUINT64;
	/* A match cannot be further than the start of the data, whatever dictionary was asked for */
	uint32_t dict = 4096;

	while (dict < size) {
		dict *= 2;
	}

	dict = GUINT32_TO_LE(dict);
	g_byte_array_append(file, &props, 1);
	g_byte_array_append(file, (const guint8 *) &dict, sizeof(dict));
	g_byte_array_append(file, (const guint8 *) &told_size, sizeof(told_size));
	g_byte_array_append(file, data, len);
	archive_read_support_format_raw(a);

	if (archive_read_support_filter_lzma(a) != ARCHIVE_OK) {
		/* There is no LZMA in libarchive, and it runs a program for that */
		archive_read_free(a);
		g_byte_array_free(file, TRUE);

		return NULL;
	}

	archive_read_append_filter(a, ARCHIVE_FILTER_LZMA);

	return rspamd_7zip_read_file(a, file, size);
}

/*
 * Returns the length of the LZMA2 chunks that unpack to `size` bytes, and their
 * number: each one tells its size. Returns -1 if there are no such chunks
 */
static gssize
rspamd_7zip_lzma2_chunks(const unsigned char *data, gsize len, uint64_t size, uint64_t *nchunks)
{
	const unsigned char *p = data, *end = data + len;

	for (*nchunks = 0; size > 0; (*nchunks)++) {
		/* The first byte is 1 or 2 if the data of a chunk is not packed */
		const gboolean is_packed = p < end && *p >= 0x80;
		const gsize head = is_packed ? (*p >= 0xC0 ? 6 : 5) : 3;

		if ((gsize) (end - p) < head || *p == 0) {
			return -1;
		}

		const gsize unpacked = ((is_packed ? *p & 0x1F : 0) << 16) + (p[1] << 8) + p[2] + 1,
					packed = is_packed ? (p[3] << 8) + p[4] + 1 : unpacked;

		if ((gsize) (end - p) - head < packed || unpacked > size) {
			return -1;
		}

		size -= unpacked;
		p += head + packed;
	}

	return p - data;
}

/*
 * Unpacks a header, and no more than the size that it tells: libarchive goes on
 * to the end of the packed data of a 7z file, whatever that size is, and gives
 * nothing till then. `packed` is NULL if it is not known how the header is
 * packed. Returns NULL if it cannot be unpacked
 */
static GByteArray *
rspamd_7zip_unpack_header(struct rspamd_task *task, struct rspamd_archive *arch,
						  const struct rspamd_7zip_packed *packed,
						  const unsigned char *data, gsize len)
{
	/*
	 * The only coder of the folder, as it is written: programs pack a header with
	 * LZMA (all of the 7-Zip family) or LZMA2 (py7zr), or copy it, and the id of
	 * that may have no bytes. With other coders 1 MB may take minutes or gigabytes
	 */
	static const unsigned char copy[] = {1, 1, 0}, copy_no_id[] = {1, 0},
							   lzma[] = {1, 0x23, 3, 1, 1, 5}, lzma2[] = {1, 0x21, 0x21, 1};
	/* It takes time to start a chunk, and real ones are not short */
	const uint64_t chunk_price = 256;
	uint64_t packed_size, size, nchunks;
	const char *error = NULL;
	GByteArray *res = NULL;

	/* A coder takes one stream, which is the first one */
	if (packed == NULL || packed->num_folders != 1 || packed->num_streams == 0 || packed->pos > len ||
		rspamd_archive_7zip_read_vint((const unsigned char *) packed->pack_sizes.begin,
									  packed->pack_sizes.len, &packed_size) == -1 ||
		rspamd_archive_7zip_read_vint((const unsigned char *) packed->unpack_sizes.begin,
									  packed->unpack_sizes.len, &size) == -1 ||
		packed_size > len - packed->pos) {
		error = "it is not one packed folder";
		goto end;
	}

	/* The first number is a size of real data, and the other one is cut not to wrap */
	if (!rspamd_7zip_spend(task, arch, packed_size + MIN(size, G_MAXUINT32))) {
		return NULL;
	}

	data += packed->pos;

#define SZ_CODER_IS(coder, nprops) (packed->folder.len == sizeof(coder) + (nprops) && \
									memcmp(packed->folder.begin, (coder), sizeof(coder)) == 0)
	if (SZ_CODER_IS(copy, 0) || SZ_CODER_IS(copy_no_id, 0)) {
		if (size > packed_size) {
			error = "its data has another size";
			goto end;
		}

		res = g_byte_array_sized_new(size);
		g_byte_array_append(res, data, size);
	}
	else if (SZ_CODER_IS(lzma, 5)) {
		const unsigned char props = packed->folder.begin[sizeof(lzma)];

		res = rspamd_7zip_unlzma(props, data, packed_size, size, TRUE);

		if (res == NULL) {
			/*
			 * There may be a mark of the end, as libarchive writes it. For liblzma
			 * before 5.2.6 such data is wrong if the size is known
			 */
			if (!rspamd_7zip_spend(task, arch, packed_size + size + 64 * 1024)) {
				return NULL;
			}

			res = rspamd_7zip_unlzma(props, data, packed_size, size, FALSE);
		}
	}
	else if (SZ_CODER_IS(lzma2, 1)) {
		const gssize chunks = rspamd_7zip_lzma2_chunks(data, packed_size, size, &nchunks);

		if (chunks == -1) {
			error = "its data has another size";
			goto end;
		}

		if (!rspamd_7zip_spend(task, arch, nchunks * chunk_price)) {
			return NULL;
		}

		struct archive *a = archive_read_new();

		archive_read_support_format_7zip(a);
		res = rspamd_7zip_read_file(a, rspamd_7zip_make_archive(packed, data, chunks, size), size);
	}
	else {
		error = "no known program packs it so";
		goto end;
	}
#undef SZ_CODER_IS

	if (res == NULL) {
		error = "libarchive cannot unpack it";
	}
	else if (packed->digest != NULL) {
		uint32_t crc;

		memcpy(&crc, packed->digest, sizeof(crc));

		if (crc32(0, res->data, res->len) != GUINT32_FROM_LE(crc)) {
			error = "wrong checksum";
		}
	}

end:
	if (error != NULL) {
		msg_info_task("7zip: cannot read the packed header: %s", error);

		if (res != NULL) {
			g_byte_array_free(res, TRUE);
			res = NULL;
		}
	}

	return res;
}

/* `start` is that of the archive, NULL for a header that was packed */
static const unsigned char *
rspamd_7zip_read_next_section(struct rspamd_task *task,
							  const unsigned char *p, const unsigned char *end,
							  struct rspamd_archive *arch,
							  const unsigned char *start, unsigned int nlisted)
{
	if (p >= end) {
		return NULL;
	}

	unsigned char t;

	SZ_READ_ID(t);

	msg_debug_archive("7zip: read section %xd", t);

	switch (t) {
	case kHeader:
		/* We just skip byte and go further */
		break;
	case kEncodedHeader: {
		struct rspamd_7zip_packed packed;
		GByteArray *header;

		if (arch->files->len > nlisted || start == NULL) {
			/*
			 * This byte follows a plain header, whose names are kept, or it is
			 * in a header that was packed, which 7-Zip does not read
			 */
			msg_debug_archive("7zip: encoded header in a plain one; %s", G_STRLOC);
			return NULL;
		}

		msg_debug_archive("7zip: encoded header, needs to be uncompressed");
		memset(&packed, 0, sizeof(packed));
		p = rspamd_7zip_read_main_streams_info(task, p, end, arch, &packed);

		if (!(arch->flags & RSPAMD_ARCHIVE_ENCRYPTED)) {
			start += SZ_START_HEADER_LEN;
			header = rspamd_7zip_unpack_header(task, arch, p != NULL ? &packed : NULL, start, end - start);

			if (header != NULL) {
				p = header->data;
				end = p + header->len;
				while ((p = rspamd_7zip_read_next_section(task, p, end, arch, NULL, nlisted)) != NULL);
				g_byte_array_free(header, TRUE);
			}
		}

		p = NULL;
		break;
	}
	case kArchiveProperties:
		p = rspamd_7zip_read_archive_props(task, p, end, arch);
		break;
	case kMainStreamsInfo:
		p = rspamd_7zip_read_main_streams_info(task, p, end, arch, NULL);
		break;
	case kAdditionalStreamsInfo:
		p = rspamd_7zip_read_main_streams_info(task, p, end, arch, NULL);
		break;
	case kFilesInfo:
		p = rspamd_7zip_read_files_info(task, p, end, arch, start == NULL);
		break;
	case kEnd:
		p = NULL;
		msg_debug_archive("7zip: read final section");
		break;
	default:
		p = NULL;
		msg_debug_archive("bad 7zip type: %xd; %s", t, G_STRLOC);
		break;
	}

	return p;
}

static gboolean
rspamd_7zip_is_right_start(const unsigned char *p)
{
	uint32_t crc;

	memcpy(&crc, p + 8, sizeof(crc));

	return crc32(0, p + 12, SZ_START_HEADER_LEN - 12) == GUINT32_FROM_LE(crc);
}

/*
 * 7-Zip opens the first archive whose start header has the right checksum,
 * wherever it starts. `p` is the start of an archive. Returns NULL if there is
 * none
 */
static const unsigned char *
rspamd_7zip_find_start(struct rspamd_task *task, struct rspamd_archive *arch,
					   const unsigned char *p, const unsigned char *end)
{
	/* So many bytes are searched in the time that it takes to unpack one, or less */
	const gsize search_speed = 16;

	if (end - p < SZ_START_HEADER_LEN) {
		return NULL;
	}

	if (rspamd_7zip_is_right_start(p)) {
		return p;
	}

	if (!rspamd_7zip_spend(task, arch, (end - p) / search_speed)) {
		return NULL;
	}

	for (;;) {
		goffset off;

		p++;
		off = rspamd_substring_search((const char *) p, end - p,
									  (const char *) rspamd_7zip_magic, sizeof(rspamd_7zip_magic));

		if (off == -1 || end - p - off < SZ_START_HEADER_LEN ||
			!rspamd_7zip_spend(task, arch, SZ_START_HEADER_LEN)) {
			return NULL;
		}

		p += off;

		if (rspamd_7zip_is_right_start(p)) {
			return p;
		}
	}
}

/*
 * A start header with a version and with zeros after it is that of an archive
 * which was not finished. 7-Zip looks for the header in the last bytes of such
 * a file then. Returns the header, or NULL if it is not such an archive
 */
static const unsigned char *
rspamd_7zip_recover_header(const unsigned char *start, gsize len)
{
	static const unsigned char zeros[SZ_START_HEADER_LEN - 8];
	const gsize max_look = 512;

	if (len < SZ_START_HEADER_LEN + 3 || (start[6] == 0 && start[7] == 0) ||
		memcmp(start + 8, zeros, sizeof(zeros)) != 0 || start[len - 1] != kEnd) {
		return NULL;
	}

	const gsize first = MAX(SZ_START_HEADER_LEN, len - MIN(len, max_look));

	for (gsize pos = len - 2; pos >= first; pos--) {
		if ((start[pos] == kEncodedHeader && start[pos + 1] == kPackInfo) ||
			(start[pos] == kHeader && start[pos + 1] == kMainStreamsInfo)) {
			return start + pos;
		}
	}

	return NULL;
}

/* `header` is NULL if its place is told by the start header */
static void
rspamd_7zip_read_archive(struct rspamd_task *task, struct rspamd_archive *arch,
						 const unsigned char *start, const unsigned char *end,
						 const unsigned char *header)
{
	const unsigned char *p = start;
	const unsigned int nlisted = arch->files->len;
	uint64_t section_offset = 0, section_length = 0;

	if (end - p < SZ_START_HEADER_LEN) {
		msg_debug_archive("7z archive is invalid (truncated start header)");
		arch->flags |= RSPAMD_ARCHIVE_CANNOT_READ;
		return;
	}

	if (header != NULL) {
		p = header;
	}
	else {
		/* Magic (6 bytes) + version (2 bytes) + crc32 (4 bytes) */
		p += sizeof(uint64_t) + sizeof(uint32_t);

		SZ_READ_UINT64(section_offset);
		SZ_READ_UINT64(section_length);

		p += sizeof(uint32_t); /* The checksum of the header */

		if (section_offset == 0 && section_length == 0) {
			/* An archive with no header is one with no files, unless it has data */
			if (p < end) {
				msg_debug_archive("7z archive has data and no header");
				arch->flags |= RSPAMD_ARCHIVE_CANNOT_READ;
			}

			return;
		}

		if (end - p > section_offset) {
			p += section_offset;
		}
		else {
			msg_debug_archive("7z archive is invalid (incorrect section offset)");
			arch->flags |= RSPAMD_ARCHIVE_CANNOT_READ;
			return;
		}
	}

	/* A header is the last thing in a file, and what follows it may be read too */
	if (!rspamd_7zip_spend(task, arch, end - p)) {
		return;
	}

	while ((p = rspamd_7zip_read_next_section(task, p, end, arch, start, nlisted)) != NULL);

	if (arch->files->len == nlisted &&
		!(arch->flags & (RSPAMD_ARCHIVE_ENCRYPTED | RSPAMD_ARCHIVE_FILES_TRUNCATED))) {
		/* It has data, and no name was read from it */
		arch->flags |= RSPAMD_ARCHIVE_CANNOT_READ;
	}
}

static void
rspamd_archive_process_7zip(struct rspamd_task *task,
							struct rspamd_mime_part *part)
{
	struct rspamd_archive *arch;
	const unsigned char *start, *end;

	start = part->parsed_data.begin;
	end = start + part->parsed_data.len;

	if (end - start <= sizeof(uint64_t) + sizeof(uint32_t) ||
		memcmp(start, rspamd_7zip_magic, sizeof(rspamd_7zip_magic)) != 0) {
		msg_debug_archive("7z archive is invalid (no 7z magic)");

		return;
	}

	arch = rspamd_mempool_alloc0(task->task_pool, sizeof(*arch));
	arch->files = g_ptr_array_new();
	arch->type = RSPAMD_ARCHIVE_7ZIP;
	rspamd_mempool_add_destructor(task->task_pool, rspamd_archive_dtor,
								  arch);

	if (rspamd_archive_file_limit_check(task, arch)) {
		const unsigned char *opened = rspamd_7zip_find_start(task, arch, start, end),
							*recovered = rspamd_7zip_recover_header(start, end - start);

		if (recovered != NULL) {
			msg_debug_archive("7zip: empty start header, the header is found by its first bytes");
		}

		rspamd_7zip_read_archive(task, arch, start, end, recovered);

		if (opened != NULL && opened != start) {
			/*
			 * The names of the first archive stay, as an unpacker may not look
			 * at the checksum, but what is not read of it is not told, if that
			 * is not for a limit. It is told if the start header is empty, as
			 * 7-Zip opens the first archive then, unless there is other data
			 * before it
			 */
			unsigned int kept = arch->flags;

			if (recovered == NULL && !(kept & RSPAMD_ARCHIVE_FILES_TRUNCATED)) {
				kept &= ~RSPAMD_ARCHIVE_CANNOT_READ;
			}

			msg_debug_archive("7zip: wrong checksum of the start header, the next archive is at %z",
							  (gsize) (opened - start));
			/* That the first one is encrypted is not why the other one has no names */
			arch->flags = 0;
			rspamd_7zip_read_archive(task, arch, opened, end, NULL);
			arch->flags |= kept;
		}

		if (opened != NULL) {
			uint64_t header_len;

			memcpy(&header_len, opened + 20, sizeof(header_len));
			/* With no header it is an archive with no files, and nothing to tell of */
			arch->flags |= header_len != 0 ? RSPAMD_ARCHIVE_CHECKED : 0;
		}
	}

	part->part_type = RSPAMD_MIME_PART_ARCHIVE;
	part->specific.arch = arch;
	if (part->cd != NULL) {
		arch->archive_name = &part->cd->filename;
	}
	arch->size = part->parsed_data.len;
}

static void
rspamd_archive_process_gzip(struct rspamd_task *task,
							struct rspamd_mime_part *part)
{
	struct rspamd_archive *arch;
	const unsigned char *start, *p, *end;
	const unsigned char gz_magic[] = {0x1F, 0x8B};
	unsigned char flags;

	start = part->parsed_data.begin;
	p = start;
	end = p + part->parsed_data.len;

	if (end - p <= 10 || memcmp(p, gz_magic, sizeof(gz_magic)) != 0) {
		msg_debug_archive("gzip archive is invalid (no gzip magic)");

		return;
	}

	arch = rspamd_mempool_alloc0(task->task_pool, sizeof(*arch));
	arch->files = g_ptr_array_sized_new(1);
	arch->type = RSPAMD_ARCHIVE_GZIP;
	if (part->cd) {
		arch->archive_name = &part->cd->filename;
	}
	rspamd_mempool_add_destructor(task->task_pool, rspamd_archive_dtor,
								  arch);
	if (!rspamd_archive_file_limit_check(task, arch)) {
		goto set;
	}

	flags = p[3];

	if (flags & (1u << 5)) {
		arch->flags |= RSPAMD_ARCHIVE_ENCRYPTED;
	}

	/* The fixed part, then the optional ones in their order (RFC 1952) */
	p += 10;

	if (flags & (1u << 2)) {
		/* FEXTRA */
		uint16_t optlen = 0;

		if (end - p < (glong) sizeof(uint16_t)) {
			msg_debug_archive("gzip archive is invalid (bad int16)");
			arch->flags |= RSPAMD_ARCHIVE_CANNOT_READ;
			goto set;
		}

		optlen = p[0] + (p[1] << 8);
		p += sizeof(uint16_t);

		if (end - p <= optlen) {
			msg_debug_archive("gzip archive is invalid, bad extra length: %d",
							  (int) optlen);
			arch->flags |= RSPAMD_ARCHIVE_CANNOT_READ;
			goto set;
		}

		p += optlen;
	}

	if (flags & (1u << 3)) {
		/* FNAME: the name of the file, which may be empty */
		const unsigned char *fname_start = p, *fname_end = memchr(p, '\0', end - p);

		if (fname_end == NULL) {
			/* Wrong filename, not zero terminated */
			msg_debug_archive("gzip archive is invalid, bad filename at pos %d",
							  (int) (p - start));
			arch->flags |= RSPAMD_ARCHIVE_CANNOT_READ;
			goto set;
		}

		if (fname_end > fname_start) {
			struct rspamd_archive_file *f;

			f = g_malloc0(sizeof(*f));

			rspamd_archive_file_try_utf(task, arch, f,
										fname_start, fname_end - fname_start);

			if (f->fname) {
				if (f->flags & RSPAMD_ARCHIVE_FILE_OBFUSCATED) {
					arch->flags |= RSPAMD_ARCHIVE_HAS_OBFUSCATED_FILES;
				}

				rspamd_archive_file_add(task, arch, f);
			}
			else {
				/* Invalid filename, skip */
				g_free(f);
			}

			goto set;
		}
	}

	/* Fallback, we need to extract file name from archive name if possible */
	if (part->cd && part->cd->filename.len > 0) {
		const char *dot_pos, *slash_pos;

		dot_pos = rspamd_memrchr(part->cd->filename.begin, '.',
								 part->cd->filename.len);

		if (dot_pos) {
			struct rspamd_archive_file *f;

			slash_pos = rspamd_memrchr(part->cd->filename.begin, '/',
									   part->cd->filename.len);

			if (slash_pos && slash_pos < dot_pos) {
				f = g_malloc0(sizeof(*f));
				f->fname = g_string_sized_new(dot_pos - slash_pos);
				g_string_append_len(f->fname, slash_pos + 1,
									dot_pos - slash_pos - 1);

				msg_debug_archive("fallback to gzip filename based on cd: %v",
								  f->fname);

				if (!rspamd_archive_file_add(task, arch, f)) {
					goto set;
				}

				goto set;
			}
			else {
				const char *fname_start = part->cd->filename.begin;

				f = g_malloc0(sizeof(*f));

				if (memchr(fname_start, '.', part->cd->filename.len) != dot_pos) {
					/* Double dots, something like foo.exe.gz */
					f->fname = g_string_sized_new(dot_pos - fname_start);
					g_string_append_len(f->fname, fname_start,
										dot_pos - fname_start);
				}
				else {
					/* Single dot, something like foo.gzz */
					f->fname = g_string_sized_new(part->cd->filename.len);
					g_string_append_len(f->fname, fname_start,
										part->cd->filename.len);
				}

				msg_debug_archive("fallback to gzip filename based on cd: %v",
								  f->fname);

				if (!rspamd_archive_file_add(task, arch, f)) {
					goto set;
				}

				goto set;
			}
		}
	}

	/* No name at all: a compressed file all the same */

set:
	/* Set archive data */
	part->part_type = RSPAMD_MIME_PART_ARCHIVE;
	part->specific.arch = arch;
	arch->size = part->parsed_data.len;
}

/* An alternative is shown, whatever its disposition says */
static gboolean
rspamd_archive_part_is_alternative(const struct rspamd_mime_part *part)
{
	static const rspamd_ftok_t alternative = {.begin = "alternative", .len = sizeof("alternative") - 1};

	return part->parent_part != NULL && part->parent_part->ct != NULL &&
		   rspamd_ftok_casecmp(&part->parent_part->ct->subtype, &alternative) == 0;
}

/* A part that a mail client shows as text: declared as text and not a file to save */
static gboolean
rspamd_archive_part_is_text(const struct rspamd_mime_part *part)
{
	if (part->cd != NULL && part->cd->type == RSPAMD_CT_ATTACHMENT) {
		return FALSE;
	}

	return (part->flags & RSPAMD_MIME_PART_TEXT_CONTENT) ||
		   (part->ct != NULL && (part->ct->flags & RSPAMD_CONTENT_TYPE_TEXT));
}

/*
 * Whether a part that was not detected as an archive is looked at for one
 * with data in front of it, which the unpackers open: a part of no known
 * type, an executable (a self-extracting archive is one), and what reads as
 * text but is sent as a file to save, not as text to show
 */
static gboolean
rspamd_archive_part_may_hide(const struct rspamd_mime_part *part)
{
	const char *ext = part->detected_ext;

	if (ext == NULL && part->detected_type == NULL) {
		return TRUE;
	}

	if (ext != NULL && g_ascii_strcasecmp(ext, "exe") == 0) {
		return TRUE;
	}

	if ((ext == NULL || g_ascii_strcasecmp(ext, "txt") == 0) &&
		part->cd != NULL && part->cd->type == RSPAMD_CT_ATTACHMENT) {
		/*
		 * Named as an archive, so opened as one. A text file of another
		 * name is read as text, whatever follows the text in it
		 */
		static const char *names[] = {"zip", "rar", "7z"};
		const rspamd_ftok_t *fn = &part->cd->filename;
		gboolean named = FALSE;

		for (unsigned int i = 0; i < G_N_ELEMENTS(names) && !named; i++) {
			gsize elen = strlen(names[i]);

			named = fn->len > elen + 1 && fn->begin[fn->len - elen - 1] == '.' &&
					g_ascii_strncasecmp(fn->begin + fn->len - elen, names[i], elen) == 0;
		}

		return named && !rspamd_archive_part_is_alternative(part);
	}

	return FALSE;
}

/* Runs a parser on the data from `off`, as on a part that starts there */
static void
rspamd_archive_process_at(struct rspamd_task *task, struct rspamd_mime_part *part, gsize off,
						  void (*process)(struct rspamd_task *, struct rspamd_mime_part *))
{
	rspamd_ftok_t saved = part->parsed_data;

	part->parsed_data.begin += off;
	part->parsed_data.len -= off;
	process(task, part);
	part->parsed_data = saved;

	if (part->part_type == RSPAMD_MIME_PART_ARCHIVE) {
		struct rspamd_archive *arch = part->specific.arch;

		if (arch->files->len == 0 && !(arch->flags & (RSPAMD_ARCHIVE_CHECKED | RSPAMD_ARCHIVE_FILES_TRUNCATED)) &&
			(!(arch->flags & RSPAMD_ARCHIVE_ENCRYPTED) || (arch->flags & RSPAMD_ARCHIVE_CANNOT_READ))) {
			/* These bytes in a file do not make it an archive */
			rspamd_archive_files_reset(task, arch);
			part->part_type = RSPAMD_MIME_PART_UNDEFINED;
			part->specific.arch = NULL;
		}
		else {
			arch->size = saved.len;
		}
	}
}

static void
rspamd_archive_sniff(struct rspamd_task *task, struct rspamd_mime_part *part)
{
	static const unsigned char rar_magic[] = {0x52, 0x61, 0x72, 0x21, 0x1A, 0x07},
							   sz_magic[] = {'7', 'z', 0xBC, 0xAF, 0x27, 0x1C};
	static const struct {
		const unsigned char *magic;
		gsize len;
		void (*process)(struct rspamd_task *, struct rspamd_mime_part *);
	} formats[] = {
		{rar_magic, sizeof(rar_magic), rspamd_archive_process_rar},
		{sz_magic, sizeof(sz_magic), rspamd_archive_process_7zip},
	};
	/* How far unrar and 7-Zip look for an archive after a module that unpacks it */
	const gsize max_front = 1024 * 1024;
	const unsigned int max_candidates = 4;
	/* The first archive with nothing that could be read, and the flags that tell that */
	struct rspamd_archive *unread = NULL;
	const unsigned int unread_flags = RSPAMD_ARCHIVE_CANNOT_READ | RSPAMD_ARCHIVE_FILES_TRUNCATED;

	/* A zip file is found from its end, wherever it starts */
	rspamd_archive_process_zip(task, part, TRUE);

	for (unsigned int i = 0; i < G_N_ELEMENTS(formats) && part->part_type == RSPAMD_MIME_PART_UNDEFINED; i++) {
		const unsigned char *start = (const unsigned char *) part->parsed_data.begin, *p = start;
		gsize len = MIN(part->parsed_data.len, max_front + formats[i].len);
		unsigned int candidates = 0;

		while (candidates < max_candidates && (gsize) (p - start) < len) {
			goffset off = rspamd_substring_search((const char *) p, len - (p - start),
												  (const char *) formats[i].magic, formats[i].len);

			if (off == -1) {
				break;
			}

			p += off;
			candidates++;
			rspamd_archive_process_at(task, part, p - start, formats[i].process);

			if (part->part_type != RSPAMD_MIME_PART_UNDEFINED) {
				struct rspamd_archive *arch = part->specific.arch;

				if (arch->files->len > 0 || !(arch->flags & unread_flags)) {
					msg_info_task("found %s archive after %z bytes of other data",
								  rspamd_archive_type_str(arch->type),
								  (gsize) (p - start));
					break;
				}

				/* One that can be read may follow it */
				if (unread == NULL) {
					unread = arch;
				}

				unread->flags |= arch->flags & unread_flags;
				part->part_type = RSPAMD_MIME_PART_UNDEFINED;
				part->specific.arch = NULL;
			}

			p++;
		}
	}

	if (unread != NULL) {
		/*
		 * It is not told in a text that is shown, as an alternative is whatever
		 * its disposition says: a few bytes would hide the words and the links
		 */
		const gboolean is_shown = rspamd_archive_part_is_text(part) ||
								  (part->ct != NULL && (part->ct->flags & RSPAMD_CONTENT_TYPE_TEXT) &&
								   rspamd_archive_part_is_alternative(part));

		msg_info_task("%s archive after other data cannot be read",
					  rspamd_archive_type_str(unread->type));

		if (part->part_type == RSPAMD_MIME_PART_ARCHIVE) {
			part->specific.arch->flags |= unread->flags & unread_flags;
		}
		else if (!is_shown) {
			part->part_type = RSPAMD_MIME_PART_ARCHIVE;
			part->specific.arch = unread;
		}
	}
}

/*
 * The part starts as an archive of a known format, and its parser took
 * nothing from it: it is an archive with no files that are known, which is
 * told, as an unpacker may be less strict
 */
static void
rspamd_archive_unreadable(struct rspamd_task *task, struct rspamd_mime_part *part, const char *ext)
{
	struct rspamd_archive *arch = rspamd_mempool_alloc0(task->task_pool, sizeof(*arch));

	arch->files = g_ptr_array_new();
	arch->flags = RSPAMD_ARCHIVE_CANNOT_READ;
	arch->size = part->parsed_data.len;

	if (g_ascii_strcasecmp(ext, "zip") == 0) {
		arch->type = RSPAMD_ARCHIVE_ZIP;
	}
	else if (g_ascii_strcasecmp(ext, "rar") == 0) {
		arch->type = RSPAMD_ARCHIVE_RAR;
	}
	else if (g_ascii_strcasecmp(ext, "7z") == 0) {
		arch->type = RSPAMD_ARCHIVE_7ZIP;
	}
	else {
		arch->type = RSPAMD_ARCHIVE_GZIP;
	}

	if (part->cd) {
		arch->archive_name = &part->cd->filename;
	}

	rspamd_mempool_add_destructor(task->task_pool, rspamd_archive_dtor, arch);
	msg_info_task("%s archive cannot be read", rspamd_archive_type_str(arch->type));
	part->part_type = RSPAMD_MIME_PART_ARCHIVE;
	part->specific.arch = arch;
}

void rspamd_archives_process(struct rspamd_task *task)
{
	unsigned int i;
	struct rspamd_mime_part *part;

	PTR_ARRAY_FOREACH(MESSAGE_FIELD(task, parts), i, part)
	{
		if (part->parsed_data.len > 0 && part->part_type != RSPAMD_MIME_PART_ARCHIVE) {
			const char *ext = part->detected_ext;
			gboolean known = TRUE;
			struct rspamd_worker_activity_scope act_scope;

			RSPAMD_TASK_STEP_ENTER(&act_scope, task, i, "archive");

			if (ext) {
				if (g_ascii_strcasecmp(ext, "zip") == 0) {
					rspamd_archive_process_zip(task, part, FALSE);
				}
				else if (g_ascii_strcasecmp(ext, "rar") == 0) {
					rspamd_archive_process_rar(task, part);
				}
				else if (g_ascii_strcasecmp(ext, "7z") == 0) {
					rspamd_archive_process_7zip(task, part);
				}
				else if (g_ascii_strcasecmp(ext, "gz") == 0) {
					rspamd_archive_process_gzip(task, part);
				}
				else {
					known = FALSE;
				}

				if (known && rspamd_archive_part_is_text(part)) {
					/*
					 * Text that starts with the magic of an archive is shown
					 * as text: it is an archive only if files are listed
					 * from it, else its words and links would not be read.
					 * If a limit does not let them be listed, that is no reason
					 */
					if (part->part_type == RSPAMD_MIME_PART_ARCHIVE &&
						part->specific.arch->files->len == 0) {
						part->part_type = RSPAMD_MIME_PART_UNDEFINED;
						part->specific.arch = NULL;
					}
				}
				else if (known && part->part_type != RSPAMD_MIME_PART_ARCHIVE) {
					rspamd_archive_unreadable(task, part, ext);
				}
			}

			if (part->part_type == RSPAMD_MIME_PART_UNDEFINED &&
				rspamd_archive_part_may_hide(part)) {
				rspamd_archive_sniff(task, part);
			}

			if (part->ct && (part->ct->flags & RSPAMD_CONTENT_TYPE_TEXT) &&
				part->part_type == RSPAMD_MIME_PART_ARCHIVE &&
				part->specific.arch) {
				struct rspamd_archive *arch = part->specific.arch;

				msg_info_task("found %s archive with incorrect content-type: %T/%T",
							  rspamd_archive_type_str(arch->type),
							  &part->ct->type, &part->ct->subtype);

				if (!(part->ct->flags & RSPAMD_CONTENT_TYPE_MISSING)) {
					part->ct->flags |= RSPAMD_CONTENT_TYPE_BROKEN;
				}
			}

			rspamd_worker_activity_leave(&act_scope);
		}
	}
}


const char *
rspamd_archive_type_str(enum rspamd_archive_type type)
{
	const char *ret = "unknown";

	switch (type) {
	case RSPAMD_ARCHIVE_ZIP:
		ret = "zip";
		break;
	case RSPAMD_ARCHIVE_RAR:
		ret = "rar";
		break;
	case RSPAMD_ARCHIVE_7ZIP:
		ret = "7z";
		break;
	case RSPAMD_ARCHIVE_GZIP:
		ret = "gz";
		break;
	}

	return ret;
}
