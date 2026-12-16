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
#include "libutil/mem_pool.h"
#include "libutil/regexp.h"
#include "libutil/hash.h"
#include "libserver/cfg_file.h"
#include "libserver/task.h"
#include "mime_encoding.h"
#include "message.h"
#include "rspamd_simdutf.h"
#include "contrib/google-ced/ced_c.h"
#include <unicode/ucnv.h>
#if U_ICU_VERSION_MAJOR_NUM >= 44
#include <unicode/unorm2.h>
#endif
#include <math.h>

#define UTF8_CHARSET "UTF-8"
#define RSPAMD_BINARYENC_CHARSET "x-binaryenc"

#define RSPAMD_CHARSET_FLAG_UTF (1 << 0)
#define RSPAMD_CHARSET_FLAG_ASCII (1 << 1)

/*
 * The cache is keyed by ICU canonical names (a couple of hundred converters)
 * plus the internal tables, so every converter stays cached once opened.
 * A slot costs about 40 bytes of the table, and the table grows on demand.
 */
#define RSPAMD_CHARSET_CACHE_SIZE 512
#define RSPAMD_CHARSET_MAX_CONTENT 512

#define SET_PART_RAW(part) ((part)->flags &= ~RSPAMD_MIME_TEXT_PART_FLAG_UTF)
#define SET_PART_UTF(part) ((part)->flags |= RSPAMD_MIME_TEXT_PART_FLAG_UTF)

static rspamd_regexp_t *utf_compatible_re = NULL;

struct rspamd_charset_substitution {
	const char *input;
	const char *canon;
	int flags;
};

#include "mime_encoding_list.h"

static GHashTable *sub_hash = NULL;

static const UChar iso_8859_16_map[] = {
	0x0080, 0x0081, 0x0082, 0x0083, 0x0084, 0x0085, 0x0086, 0x0087,
	0x0088, 0x0089, 0x008A, 0x008B, 0x008C, 0x008D, 0x008E, 0x008F,
	0x0090, 0x0091, 0x0092, 0x0093, 0x0094, 0x0095, 0x0096, 0x0097,
	0x0098, 0x0099, 0x009A, 0x009B, 0x009C, 0x009D, 0x009E, 0x009F,
	0x00A0, 0x0104, 0x0105, 0x0141, 0x20AC, 0x201E, 0x0160, 0x00A7,
	0x0161, 0x00A9, 0x0218, 0x00AB, 0x0179, 0x00AD, 0x017A, 0x017B,
	0x00B0, 0x00B1, 0x010C, 0x0142, 0x017D, 0x201D, 0x00B6, 0x00B7,
	0x017E, 0x010D, 0x0219, 0x00BB, 0x0152, 0x0153, 0x0178, 0x017C,
	0x00C0, 0x00C1, 0x00C2, 0x0102, 0x00C4, 0x0106, 0x00C6, 0x00C7,
	0x00C8, 0x00C9, 0x00CA, 0x00CB, 0x00CC, 0x00CD, 0x00CE, 0x00CF,
	0x0110, 0x0143, 0x00D2, 0x00D3, 0x00D4, 0x0150, 0x00D6, 0x015A,
	0x0170, 0x00D9, 0x00DA, 0x00DB, 0x00DC, 0x0118, 0x021A, 0x00DF,
	0x00E0, 0x00E1, 0x00E2, 0x0103, 0x00E4, 0x0107, 0x00E6, 0x00E7,
	0x00E8, 0x00E9, 0x00EA, 0x00EB, 0x00EC, 0x00ED, 0x00EE, 0x00EF,
	0x0111, 0x0144, 0x00F2, 0x00F3, 0x00F4, 0x0151, 0x00F6, 0x015B,
	0x0171, 0x00F9, 0x00FA, 0x00FB, 0x00FC, 0x0119, 0x021B, 0x00FF};

/* WHATWG x-user-defined: the bytes past ASCII are U+F780 to U+F7FF */
static const UChar x_user_defined_map[] = {
	0xF780, 0xF781, 0xF782, 0xF783, 0xF784, 0xF785, 0xF786, 0xF787,
	0xF788, 0xF789, 0xF78A, 0xF78B, 0xF78C, 0xF78D, 0xF78E, 0xF78F,
	0xF790, 0xF791, 0xF792, 0xF793, 0xF794, 0xF795, 0xF796, 0xF797,
	0xF798, 0xF799, 0xF79A, 0xF79B, 0xF79C, 0xF79D, 0xF79E, 0xF79F,
	0xF7A0, 0xF7A1, 0xF7A2, 0xF7A3, 0xF7A4, 0xF7A5, 0xF7A6, 0xF7A7,
	0xF7A8, 0xF7A9, 0xF7AA, 0xF7AB, 0xF7AC, 0xF7AD, 0xF7AE, 0xF7AF,
	0xF7B0, 0xF7B1, 0xF7B2, 0xF7B3, 0xF7B4, 0xF7B5, 0xF7B6, 0xF7B7,
	0xF7B8, 0xF7B9, 0xF7BA, 0xF7BB, 0xF7BC, 0xF7BD, 0xF7BE, 0xF7BF,
	0xF7C0, 0xF7C1, 0xF7C2, 0xF7C3, 0xF7C4, 0xF7C5, 0xF7C6, 0xF7C7,
	0xF7C8, 0xF7C9, 0xF7CA, 0xF7CB, 0xF7CC, 0xF7CD, 0xF7CE, 0xF7CF,
	0xF7D0, 0xF7D1, 0xF7D2, 0xF7D3, 0xF7D4, 0xF7D5, 0xF7D6, 0xF7D7,
	0xF7D8, 0xF7D9, 0xF7DA, 0xF7DB, 0xF7DC, 0xF7DD, 0xF7DE, 0xF7DF,
	0xF7E0, 0xF7E1, 0xF7E2, 0xF7E3, 0xF7E4, 0xF7E5, 0xF7E6, 0xF7E7,
	0xF7E8, 0xF7E9, 0xF7EA, 0xF7EB, 0xF7EC, 0xF7ED, 0xF7EE, 0xF7EF,
	0xF7F0, 0xF7F1, 0xF7F2, 0xF7F3, 0xF7F4, 0xF7F5, 0xF7F6, 0xF7F7,
	0xF7F8, 0xF7F9, 0xF7FA, 0xF7FB, 0xF7FC, 0xF7FD, 0xF7FE, 0xF7FF};

struct rspamd_charset_converter {
	char *canon_name;
	union {
		UConverter *conv;
		const UChar *cnv_table;
	} d;
	gboolean is_internal;
};

static GQuark
rspamd_charset_conv_error_quark(void)
{
	return g_quark_from_static_string("charset conversion error");
}

static void
rspamd_converter_dtor(gpointer p)
{
	struct rspamd_charset_converter *c = (struct rspamd_charset_converter *) p;

	if (!c->is_internal) {
		ucnv_close(c->d.conv);
	}

	g_free(c->canon_name);
	g_free(c);
}

/* Whether `charset` is UTF-16 without an order and the data has no byte order mark */
static gboolean
rspamd_mime_utf16_unmarked(const char *charset, const char *data, gsize len)
{
	const unsigned char *bom = (const unsigned char *) data;

	return charset != NULL && g_ascii_strcasecmp(charset, "UTF-16") == 0 &&
		   !(len >= 2 && ((bom[0] == 0xfe && bom[1] == 0xff) || (bom[0] == 0xff && bom[1] == 0xfe)));
}

/*
 * UTF-16 without a byte order mark: clients do not agree on it (big-endian in
 * Apple Mail and ICU, little-endian in browsers and Thunderbird), so it is
 * read in the order of the data, where ASCII has its zero bytes;
 * little-endian when that says nothing. The data chooses this order, so the
 * links of the other one are read too (rspamd_mime_utf16_other_order)
 */
static gboolean
rspamd_mime_utf16_data_is_be(const char *data, gsize len)
{
	gsize zeros[2] = {0, 0};

	for (gsize i = 0; i < len; i++) {
		if (data[i] == 0) {
			zeros[i & 1]++;
		}
	}

	return zeros[0] > zeros[1];
}

const char *
rspamd_mime_utf16_other_order(const char *charset, const char *data, gsize len)
{
	if (!rspamd_mime_utf16_unmarked(charset, data, len)) {
		return NULL;
	}

	return rspamd_mime_utf16_data_is_be(data, len) ? "UTF-16LE" : "UTF-16BE";
}

gboolean
rspamd_mime_charset_hides_ascii(const char *charset, rspamd_mempool_t *pool)
{
	UErrorCode uc_err = U_ZERO_ERROR;
	struct rspamd_charset_converter *conv;

	conv = rspamd_mime_get_converter_cached(charset, pool, TRUE, &uc_err);

	if (conv == NULL || conv->is_internal) {
		/* The internal tables are single-byte ones that keep ASCII */
		return FALSE;
	}

	switch (ucnv_getType(conv->d.conv)) {
	case UCNV_SBCS:
	case UCNV_LATIN_1:
	case UCNV_US_ASCII:
	case UCNV_UTF8:
	case UCNV_CESU8:
		return FALSE;
	default:
		return TRUE;
	}
}

int32_t
rspamd_converter_to_uchars(struct rspamd_charset_converter *cnv,
						   UChar *dest,
						   int32_t destCapacity,
						   const char *src,
						   int32_t srcLength,
						   UErrorCode *pErrorCode)
{
	if (!cnv->is_internal) {
		UConverter *conv = cnv->d.conv;

		if (srcLength > 0 && rspamd_mime_utf16_unmarked(cnv->canon_name, src, srcLength)) {
			/* In the order of the data, see rspamd_mime_utf16_data_is_be */
			UErrorCode order_err = U_ZERO_ERROR;
			struct rspamd_charset_converter *ordered;

			/*
			 * A cache insertion may evict and close any other converter, so
			 * `cnv` is not touched after this call; a failed lookup inserts
			 * nothing and evicts nothing
			 */
			ordered = rspamd_mime_get_converter_cached(rspamd_mime_utf16_data_is_be(src, srcLength) ? "UTF-16BE" : "UTF-16LE",
													   NULL, TRUE, &order_err);

			if (ordered != NULL && !ordered->is_internal) {
				conv = ordered->d.conv;
			}
		}

		return ucnv_toUChars(conv,
							 dest, destCapacity,
							 src, srcLength,
							 pErrorCode);
	}
	else {
		UChar *d = dest, *dend = dest + destCapacity;
		const unsigned char *p = src, *end = src + srcLength;

		while (p < end && d < dend) {
			if (*p <= 127) {
				*d++ = (UChar) *p;
			}
			else {
				*d++ = cnv->d.cnv_table[*p - 128];
			}

			p++;
		}

		return d - dest;
	}
}

/*
 * ICU's alias table knows ISO-8859-16, but its default data has no converter
 * for it: every alias resolves to "iso-8859_16-2001", for which ucnv_open
 * fails, so any name of this charset is served by the internal table
 */
static gboolean
rspamd_charset_is_iso_8859_16(const char *name)
{
	UErrorCode uc_err = U_ZERO_ERROR;
	const char *conv_name = ucnv_getAlias(name, 0, &uc_err);

	if (conv_name != NULL && U_SUCCESS(uc_err)) {
		return strcmp(conv_name, "iso-8859_16-2001") == 0;
	}

	return g_ascii_strcasecmp(name, "ISO-8859-16") == 0 ||
		   g_ascii_strcasecmp(name, "latin10") == 0 ||
		   g_ascii_strcasecmp(name, "iso-ir-226") == 0;
}

/* The table of a charset that ICU has no converter for, or NULL */
static const UChar *
rspamd_charset_internal_table(const char *name)
{
	if (rspamd_charset_is_iso_8859_16(name)) {
		return iso_8859_16_map;
	}

	if (g_ascii_strcasecmp(name, "x-user-defined") == 0) {
		return x_user_defined_map;
	}

	return NULL;
}

/*
 * ICU before 78.1 crashes on crafted input in ISO-2022-CN-CNS (ICU-23165): its
 * converter takes the designator of ISO-IR-165 without having that table
 * loaded and reads the next double-byte character through a null pointer.
 * This is the name of that converter as ICU itself reports it
 */
#define RSPAMD_ICU_ISO_2022_CN_CNS "ISO_2022,locale=zh,version=2"
#define RSPAMD_ICU_ISO_2022_CN_CNS_FIXED 78

/* By the version of the library in use, which is not always the headers' one */
static gboolean
rspamd_icu_has_iso_2022_cn_cns_crash(void)
{
	UVersionInfo icu_version;

	u_getVersion(icu_version);

	return icu_version[0] < RSPAMD_ICU_ISO_2022_CN_CNS_FIXED;
}

/*
 * Whether ICU must not convert with this converter. The name is the one of
 * the opened converter and not the requested one: ICU reads the options after
 * a comma on its own ("ISO_2022,locale=zh_TW,version=2"), so this converter
 * can be opened with no alias of it involved
 */
static gboolean
rspamd_icu_converter_is_unsafe(UConverter *conv)
{
	UErrorCode uc_err = U_ZERO_ERROR;
	const char *name;

	if (!rspamd_icu_has_iso_2022_cn_cns_crash()) {
		return FALSE;
	}

	name = ucnv_getName(conv, &uc_err);

	return U_SUCCESS(uc_err) && name != NULL &&
		   strcmp(name, RSPAMD_ICU_ISO_2022_CN_CNS) == 0;
}

gboolean
rspamd_mime_charset_is_safe(const char *charset)
{
	UErrorCode uc_err = U_ZERO_ERROR;
	UConverter *conv;
	gboolean ret = TRUE;

	if (!rspamd_icu_has_iso_2022_cn_cns_crash()) {
		return TRUE;
	}

	conv = ucnv_open(charset, &uc_err);

	if (conv != NULL) {
		ret = !rspamd_icu_converter_is_unsafe(conv);
		ucnv_close(conv);
	}

	return ret;
}

/*
 * The cache key of a charset name: the name ICU resolves it to, so that
 * spellings of one charset share an entry, or the name itself when ICU has
 * no such alias
 */
static const char *
rspamd_charset_cache_key(const char *name)
{
	UErrorCode uc_err = U_ZERO_ERROR;
	const char *conv_name;

	if (g_ascii_strcasecmp(name, "x-user-defined") == 0) {
		return "x-user-defined";
	}

	conv_name = ucnv_getAlias(name, 0, &uc_err);

	if (conv_name != NULL && U_SUCCESS(uc_err)) {
		return conv_name;
	}

	return name;
}

struct rspamd_charset_converter *
rspamd_mime_get_converter_cached(const char *enc,
								 rspamd_mempool_t *pool,
								 gboolean is_canon,
								 UErrorCode *err)
{
	const char *canon_name;
	static rspamd_lru_hash_t *cache;
	struct rspamd_charset_converter *conv;

	if (cache == NULL) {
		cache = rspamd_lru_hash_new_full(RSPAMD_CHARSET_CACHE_SIZE, NULL,
										 rspamd_converter_dtor, rspamd_str_hash,
										 rspamd_str_equal);
	}

	if (enc == NULL) {
		return NULL;
	}

	if (!is_canon) {
		rspamd_ftok_t cset_tok;

		RSPAMD_FTOK_FROM_STR(&cset_tok, enc);
		canon_name = rspamd_mime_detect_charset(&cset_tok, pool);
	}
	else {
		canon_name = enc;
	}

	if (canon_name == NULL) {
		return NULL;
	}

	conv = rspamd_lru_hash_lookup(cache, (gpointer) canon_name, 0);

	if (conv == NULL) {
		/* Other spellings of a cached charset are served by its entry */
		const char *key = rspamd_charset_cache_key(canon_name);

		if (key != canon_name) {
			canon_name = key;
			conv = rspamd_lru_hash_lookup(cache, (gpointer) canon_name, 0);

			if (conv != NULL) {
				return conv;
			}
		}

		const UChar *table = rspamd_charset_internal_table(canon_name);

		if (table == NULL) {
			conv = g_malloc0(sizeof(*conv));
			conv->d.conv = ucnv_open(canon_name, err);

			if (conv->d.conv != NULL && rspamd_icu_converter_is_unsafe(conv->d.conv)) {
				/* As a charset with no converter: nothing is cached for it */
				ucnv_close(conv->d.conv);
				conv->d.conv = NULL;
				*err = U_UNSUPPORTED_ERROR;
			}

			if (conv->d.conv != NULL) {
				conv->canon_name = g_strdup(canon_name);
				ucnv_setToUCallBack(conv->d.conv,
									UCNV_TO_U_CALLBACK_SUBSTITUTE,
									NULL,
									NULL,
									NULL,
									err);
				rspamd_lru_hash_insert(cache, conv->canon_name, conv, 0, 0);
			}
			else {
				g_free(conv);
				conv = NULL;
			}
		}
		else {
			/* ISO-8859-16, x-user-defined */
			conv = g_malloc0(sizeof(*conv));
			conv->is_internal = TRUE;
			conv->d.cnv_table = table;
			conv->canon_name = g_strdup(canon_name);

			rspamd_lru_hash_insert(cache, conv->canon_name, conv, 0, 0);
		}
	}

	return conv;
}

static void
rspamd_mime_encoding_substitute_init(void)
{
	unsigned int i;

	sub_hash = g_hash_table_new(rspamd_strcase_hash, rspamd_strcase_equal);

	for (i = 0; i < G_N_ELEMENTS(sub); i++) {
		g_hash_table_insert(sub_hash, (void *) sub[i].input, (void *) &sub[i]);
	}
}

static void
rspamd_charset_normalize(char *in)
{
	/*
	 * This is a simple routine to validate input charset
	 * we just check that charset starts with alphanumeric and ends
	 * with alphanumeric
	 */
	char *begin, *end;
	gboolean changed = FALSE;

	begin = in;

	while (*begin && !g_ascii_isalnum(*begin)) {
		begin++;
		changed = TRUE;
	}

	end = begin + strlen(begin) - 1;

	while (end > begin && !g_ascii_isalnum(*end)) {
		end--;
		changed = TRUE;
	}

	if (changed) {
		/*
		 * Copy the trimmed content [begin..end] (length = end-begin+1)
		 * and null-terminate at the shifted position. The previous
		 * version copied one extra byte from past `end` and wrote the
		 * terminator at the original (unshifted) offset, leaving stale
		 * bytes in the result.
		 */
		size_t out_len = (size_t) (end - begin + 1);
		memmove(in, begin, out_len);
		in[out_len] = '\0';
	}
}

const char *
rspamd_mime_detect_charset(const rspamd_ftok_t *in, rspamd_mempool_t *pool)
{
	char *ret = NULL, *h, *t;
	struct rspamd_charset_substitution *s;
	const char *cset;
	rspamd_ftok_t utf8_tok;
	UErrorCode uc_err = U_ZERO_ERROR;

	if (sub_hash == NULL) {
		rspamd_mime_encoding_substitute_init();
	}

	/* Fast path */
	RSPAMD_FTOK_ASSIGN(&utf8_tok, "utf-8");

	if (rspamd_ftok_casecmp(in, &utf8_tok) == 0) {
		return UTF8_CHARSET;
	}

	RSPAMD_FTOK_ASSIGN(&utf8_tok, "utf8");

	if (rspamd_ftok_casecmp(in, &utf8_tok) == 0) {
		return UTF8_CHARSET;
	}

	ret = rspamd_mempool_ftokdup(pool, in);
	rspamd_charset_normalize(ret);

	if ((in->len > 3 && rspamd_lc_cmp(in->begin, "cp-", 3) == 0) ||
		(in->len > 4 && (rspamd_lc_cmp(in->begin, "ibm-", 4) == 0))) {
		/* Try to remove '-' chars from encoding: e.g. CP-100 to CP100 */
		h = ret;
		t = ret;

		while (*h != '\0') {
			if (*h != '-') {
				*t++ = *h;
			}

			h++;
		}

		*t = '\0';
	}

	s = g_hash_table_lookup(sub_hash, ret);

	if (s) {
		ret = (char *) s->canon;
	}

	/* Try different aliases */
	cset = ucnv_getCanonicalName(ret, "MIME", &uc_err);

	if (cset == NULL) {
		uc_err = U_ZERO_ERROR;
		cset = ucnv_getCanonicalName(ret, "IANA", &uc_err);
	}

	if (cset == NULL) {
		uc_err = U_ZERO_ERROR;
		cset = ucnv_getCanonicalName(ret, "", &uc_err);
	}

	if (cset == NULL) {
		uc_err = U_ZERO_ERROR;
		cset = ucnv_getAlias(ret, 0, &uc_err);
	}

	return cset;
}

char *
rspamd_mime_text_to_utf8(rspamd_mempool_t *pool,
						 char *input, gsize len, const char *in_enc,
						 gsize *olen, GError **err)
{
	char *d;
	int32_t r, clen, dlen;
	UChar *tmp_buf;

	UErrorCode uc_err = U_ZERO_ERROR;
	UConverter *utf8_converter;
	struct rspamd_charset_converter *conv;
	rspamd_ftok_t cset_tok;

	/* Check if already utf8 */
	RSPAMD_FTOK_FROM_STR(&cset_tok, in_enc);

	if (rspamd_mime_charset_utf_check(&cset_tok, input, len,
									  FALSE)) {
		d = rspamd_mempool_alloc(pool, len);
		memcpy(d, input, len);
		if (olen) {
			*olen = len;
		}

		return d;
	}

	conv = rspamd_mime_get_converter_cached(in_enc, pool, TRUE, &uc_err);
	utf8_converter = rspamd_get_utf8_converter();

	if (conv == NULL) {
		g_set_error(err, rspamd_charset_conv_error_quark(), EINVAL,
					"cannot open converter for %s: %s",
					in_enc, u_errorName(uc_err));

		return NULL;
	}

	tmp_buf = g_new(UChar, len + 1);
	uc_err = U_ZERO_ERROR;
	r = rspamd_converter_to_uchars(conv, tmp_buf, len + 1, input, len, &uc_err);

	if (!U_SUCCESS(uc_err)) {
		g_set_error(err, rspamd_charset_conv_error_quark(), EINVAL,
					"cannot convert data to unicode from %s: %s",
					in_enc, u_errorName(uc_err));
		g_free(tmp_buf);

		return NULL;
	}

	/* Now, convert to utf8 */
	clen = ucnv_getMaxCharSize(utf8_converter);
	dlen = UCNV_GET_MAX_BYTES_FOR_STRING(r, clen);
	d = rspamd_mempool_alloc(pool, dlen);
	r = ucnv_fromUChars(utf8_converter, d, dlen, tmp_buf, r, &uc_err);

	if (!U_SUCCESS(uc_err)) {
		g_set_error(err, rspamd_charset_conv_error_quark(), EINVAL,
					"cannot convert data from unicode from %s: %s",
					in_enc, u_errorName(uc_err));
		g_free(tmp_buf);

		return NULL;
	}

	msg_debug_pool("converted from %s to UTF-8 inlen: %z, outlen: %d",
				   in_enc, len, r);
	g_free(tmp_buf);

	if (olen) {
		*olen = r;
	}

	return d;
}

static gboolean
rspamd_mime_text_part_utf8_convert(struct rspamd_task *task,
								   struct rspamd_mime_text_part *text_part,
								   GByteArray *input,
								   const char *charset,
								   GError **err)
{
	char *d;
	int32_t r, clen, dlen, uc_len;
	UChar *tmp_buf;
	UErrorCode uc_err = U_ZERO_ERROR;
	UConverter *utf8_converter;
	struct rspamd_charset_converter *conv;

	conv = rspamd_mime_get_converter_cached(charset, task->task_pool,
											TRUE, &uc_err);
	utf8_converter = rspamd_get_utf8_converter();

	if (conv == NULL) {
		g_set_error(err, rspamd_charset_conv_error_quark(), EINVAL,
					"cannot open converter for %s: %s",
					charset, u_errorName(uc_err));

		return FALSE;
	}

	tmp_buf = g_new(UChar, input->len + 1);
	uc_err = U_ZERO_ERROR;
	uc_len = rspamd_converter_to_uchars(conv,
										tmp_buf,
										input->len + 1,
										input->data,
										input->len,
										&uc_err);

	if (!U_SUCCESS(uc_err)) {
		g_set_error(err, rspamd_charset_conv_error_quark(), EINVAL,
					"cannot convert data to unicode from %s: %s",
					charset, u_errorName(uc_err));
		g_free(tmp_buf);

		return FALSE;
	}

	/* Now, convert to utf8 */
	clen = ucnv_getMaxCharSize(utf8_converter);
	dlen = UCNV_GET_MAX_BYTES_FOR_STRING(uc_len, clen);
	d = rspamd_mempool_alloc(task->task_pool, dlen);
	r = ucnv_fromUChars(utf8_converter, d, dlen,
						tmp_buf, uc_len, &uc_err);

	if (!U_SUCCESS(uc_err)) {
		g_set_error(err, rspamd_charset_conv_error_quark(), EINVAL,
					"cannot convert data from unicode from %s: %s",
					charset, u_errorName(uc_err));
		g_free(tmp_buf);

		return FALSE;
	}

	if (text_part->mime_part && text_part->mime_part->ct) {
		msg_info_task("converted text part from %s ('%T' announced) to UTF-8 inlen: %d, outlen: %d (%d UTF16 chars)",
					  charset, &text_part->mime_part->ct->charset, input->len, r, uc_len);
	}
	else {
		msg_info_task("converted text part from %s (no charset announced) to UTF-8 inlen: %d, "
					  "outlen: %d (%d UTF16 chars)",
					  charset, input->len, r, uc_len);
	}

	text_part->utf_raw_content = rspamd_mempool_alloc(task->task_pool,
													  sizeof(*text_part->utf_raw_content) + sizeof(gpointer) * 4);
	text_part->utf_raw_content->data = d;
	text_part->utf_raw_content->len = r;
	g_free(tmp_buf);

	return TRUE;
}

gboolean
rspamd_mime_to_utf8_byte_array(GByteArray *in,
							   GByteArray *out,
							   rspamd_mempool_t *pool,
							   const char *enc)
{
	int32_t r, clen, dlen;
	UChar *tmp_buf;
	UErrorCode uc_err = U_ZERO_ERROR;
	UConverter *utf8_converter;
	struct rspamd_charset_converter *conv;
	rspamd_ftok_t charset_tok;

	if (in == NULL || in->len == 0) {
		return FALSE;
	}

	if (enc == NULL) {
		/* Assume utf ? */
		if (rspamd_fast_utf8_validate(in->data, in->len) == 0) {
			g_byte_array_set_size(out, in->len);
			memcpy(out->data, in->data, out->len);

			return TRUE;
		}
		else {
			/* Bad stuff, keep out */
			return FALSE;
		}
	}

	RSPAMD_FTOK_FROM_STR(&charset_tok, enc);

	if (rspamd_mime_charset_utf_check(&charset_tok, (char *) in->data, in->len,
									  FALSE)) {
		g_byte_array_set_size(out, in->len);
		memcpy(out->data, in->data, out->len);

		return TRUE;
	}

	utf8_converter = rspamd_get_utf8_converter();
	conv = rspamd_mime_get_converter_cached(enc, pool, TRUE, &uc_err);

	if (conv == NULL) {
		return FALSE;
	}

	tmp_buf = g_new(UChar, in->len + 1);
	uc_err = U_ZERO_ERROR;
	r = rspamd_converter_to_uchars(conv,
								   tmp_buf, in->len + 1,
								   in->data, in->len, &uc_err);

	if (!U_SUCCESS(uc_err)) {
		g_free(tmp_buf);

		return FALSE;
	}

	/* Now, convert to utf8 */
	clen = ucnv_getMaxCharSize(utf8_converter);
	dlen = UCNV_GET_MAX_BYTES_FOR_STRING(r, clen);
	g_byte_array_set_size(out, dlen);
	r = ucnv_fromUChars(utf8_converter, out->data, dlen, tmp_buf, r, &uc_err);

	if (!U_SUCCESS(uc_err)) {
		g_free(tmp_buf);

		return FALSE;
	}

	g_free(tmp_buf);
	out->len = r;

	return TRUE;
}

void rspamd_mime_charset_utf_enforce(char *in, gsize len)
{
	char *p, *end;
	goffset err_offset;
	UChar32 uc = 0;

	/* Now we validate input and replace bad characters with '?' symbol */
	p = in;
	end = in + len;

	while (p < end && len > 0 && (err_offset = rspamd_fast_utf8_validate(p, len)) > 0) {
		err_offset--; /* As it returns it 1 indexed */
		/*
		 * Keep offsets as goffset (signed long) to avoid truncating to
		 * int32_t on buffers >= 2 GiB: a negative cur_offset would make
		 * `p += cur_offset` walk backwards.
		 */
		goffset cur_offset = err_offset;

		while (cur_offset < (goffset) len) {
			goffset tmp = cur_offset;

			U8_NEXT(p, cur_offset, len, uc);

			/* NUL is valid too: bad bytes followed by NULs must be replaced */
			if (uc >= 0) {
				/* Fill string between err_offset and tmp with `?` character */
				memset(p + err_offset, '?', tmp - err_offset);
				break;
			}
		}

		if (uc < 0) {
			/* Fill till the end */
			memset(p + err_offset, '?', len - err_offset);
			break;
		}

		p += cur_offset;
		len = end - p;
	}
}

/*
 * CED has its own names for a few encodings, and two of them are labels no
 * message would ever declare: it calls EUC-TW either "CNS" or "EUC", and its
 * own tables note both as misnamed. ICU knows neither spelling.
 *
 * These live here rather than in the global substitution table because that
 * table also resolves the charset a message declares, where a bare "EUC" is
 * ambiguous: it is far more likely to be a sloppy EUC-JP or EUC-KR than
 * EUC-TW, and mapping it would turn data that is currently left raw into text
 * that is confidently wrong. The IANA registry has no generic EUC charset to
 * appeal to either way.
 */
static const struct rspamd_ced_substitution {
	const char *ced_name;
	const char *canon;
} ced_substitutions[] = {
	{"CNS", "euc-tw"},
	{"EUC", "euc-tw"},
};

static const char *
rspamd_ced_name_substitute(const char *ced_name)
{
	unsigned int i;

	for (i = 0; i < G_N_ELEMENTS(ced_substitutions); i++) {
		if (g_ascii_strcasecmp(ced_name, ced_substitutions[i].ced_name) == 0) {
			return ced_substitutions[i].canon;
		}
	}

	return ced_name;
}

const char *
rspamd_mime_charset_find_by_content(const char *in, gsize inlen,
									bool check_utf8)
{
	int nconsumed;
	bool is_reliable;
	const char *ced_name;

	if (check_utf8) {
		if (rspamd_fast_utf8_validate(in, inlen) == 0) {
			return UTF8_CHARSET;
		}
	}


	ced_name = ced_encoding_detect(in, inlen, NULL, NULL,
								   NULL, 0, CED_EMAIL_CORPUS,
								   false, &nconsumed, &is_reliable);

	if (ced_name) {

		return rspamd_ced_name_substitute(ced_name);
	}

	return NULL;
}

static const char *
rspamd_mime_charset_find_by_content_maybe_split(const char *in, gsize inlen)
{
	if (inlen < RSPAMD_CHARSET_MAX_CONTENT * 3) {
		return rspamd_mime_charset_find_by_content(in, inlen, false);
	}
	else {
		const char *c1, *c2, *c3;

		c1 = rspamd_mime_charset_find_by_content(in, RSPAMD_CHARSET_MAX_CONTENT, false);
		c2 = rspamd_mime_charset_find_by_content(in + inlen / 2,
												 RSPAMD_CHARSET_MAX_CONTENT, false);
		c3 = rspamd_mime_charset_find_by_content(in + inlen - RSPAMD_CHARSET_MAX_CONTENT,
												 RSPAMD_CHARSET_MAX_CONTENT, false);

		/* 7bit stuff */
		if (c1 && strcmp(c1, "US-ASCII") == 0) {
			c1 = NULL; /* Invalid - we have 8 bit there */
		}
		if (c2 && strcmp(c2, "US-ASCII") == 0) {
			c2 = NULL; /* Invalid - we have 8 bit there */
		}
		if (c3 && strcmp(c3, "US-ASCII") == 0) {
			c3 = NULL; /* Invalid - we have 8 bit there */
		}

		if (!c1) {
			c1 = c2 ? c2 : c3;
		}
		if (!c2) {
			c2 = c3 ? c3 : c1;
		}
		if (!c3) {
			c3 = c1 ? c2 : c1;
		}

		if (c1 && c2 && c3) {
			/* Quorum */
			if (c1 == c2) {
				return c1;
			}
			else if (c2 == c3) {
				return c2;
			}
			else if (c1 == c3) {
				return c3;
			}

			/* All charsets are distinct. Use the one from the top */
			return c1;
		}

		return NULL;
	}
}

gboolean
rspamd_mime_charset_utf_check(rspamd_ftok_t *charset,
							  char *in, gsize len, gboolean content_check)
{
	const char *real_charset;

	if (utf_compatible_re == NULL) {
		utf_compatible_re = rspamd_regexp_new(
			"^(?:utf-?8.*)|(?:us-ascii)|(?:ascii)|(?:ansi.*)|(?:CSASCII)$",
			"i", NULL);
	}

	if (charset->len == 0 ||
		rspamd_regexp_match(utf_compatible_re,
							charset->begin, charset->len, TRUE)) {
		/*
		 * In case of UTF8 charset we still can check the content to find
		 * corner cases
		 */
		if (content_check) {
			if (rspamd_fast_utf8_validate(in, len) != 0) {
				real_charset = rspamd_mime_charset_find_by_content_maybe_split(in, len);

				if (real_charset) {

					if (rspamd_regexp_match(utf_compatible_re,
											real_charset, strlen(real_charset), TRUE)) {
						RSPAMD_FTOK_ASSIGN(charset, UTF8_CHARSET);
						/*
						 * CED only tells that the bytes are meant as UTF-8,
						 * it does not make the broken sequences valid
						 */
						rspamd_mime_charset_utf_enforce(in, len);

						return TRUE;
					}
					else {
						charset->begin = real_charset;
						charset->len = strlen(real_charset);

						return FALSE;
					}
				}

				rspamd_mime_charset_utf_enforce(in, len);
			}
		}

		return TRUE;
	}

	return FALSE;
}

static void
set_part_binary(struct rspamd_task *task,
				struct rspamd_mime_text_part *text_part,
				GByteArray *part_content,
				const char *charset)
{
	msg_debug_task("text part contains binary data (detected charset: %s), skip conversion",
				   charset);
	SET_PART_RAW(text_part);
	text_part->utf_raw_content = part_content;
	text_part->real_charset = charset;
}

void rspamd_mime_text_part_maybe_convert(struct rspamd_task *task,
										 struct rspamd_mime_text_part *text_part)
{
	GError *err = NULL;
	const char *charset = NULL;
	gboolean checked = FALSE, need_charset_heuristic = TRUE, valid_utf8 = FALSE;
	GByteArray *part_content;
	rspamd_ftok_t charset_tok;
	struct rspamd_mime_part *part = text_part->mime_part;

	if (rspamd_str_has_8bit(text_part->raw.begin, text_part->raw.len)) {
		text_part->flags |= RSPAMD_MIME_TEXT_PART_FLAG_8BIT_RAW;
	}

	/* Allocate copy storage */
	part_content = g_byte_array_sized_new(text_part->parsed.len);
	memcpy(part_content->data, text_part->parsed.begin, text_part->parsed.len);
	part_content->len = text_part->parsed.len;
	rspamd_mempool_notify_alloc(task->task_pool,
								part_content->len);
	rspamd_mempool_add_destructor(task->task_pool,
								  (rspamd_mempool_destruct_t) g_byte_array_unref, part_content);

	if (rspamd_str_has_8bit(text_part->parsed.begin, text_part->parsed.len)) {
		if (rspamd_fast_utf8_validate(text_part->parsed.begin, text_part->parsed.len) == 0) {
			/* Valid UTF, likely all good */
			need_charset_heuristic = FALSE;
			valid_utf8 = TRUE;
			checked = TRUE;
		}

		text_part->flags |= RSPAMD_MIME_TEXT_PART_FLAG_8BIT_ENCODED;
	}
	else {
		/* All 7bit characters, assume it valid utf */
		need_charset_heuristic = FALSE;
		valid_utf8 = TRUE;
		checked = TRUE; /* Already valid utf, no need in further checks */
	}

	if (part->ct->charset.len == 0) {
		if (need_charset_heuristic) {
			charset = rspamd_mime_charset_find_by_content_maybe_split(text_part->parsed.begin,
																	  text_part->parsed.len);

			if (charset != NULL) {
				if (g_ascii_strcasecmp(charset, RSPAMD_BINARYENC_CHARSET) == 0) {
					set_part_binary(task, text_part, part_content, charset);
					return;
				}
				msg_info_task("detected charset %s", charset);
			}

			checked = TRUE;
			text_part->real_charset = charset;
			text_part->flags |= RSPAMD_MIME_TEXT_PART_FLAG_CHARSET_GUESSED;
		}
		else if (valid_utf8) {
			SET_PART_UTF(text_part);
			text_part->utf_raw_content = part_content;
			text_part->real_charset = UTF8_CHARSET;

			return;
		}
	}
	else {
		charset = rspamd_mime_detect_charset(&part->ct->charset,
											 task->task_pool);

		if (charset == NULL) {
			/* We don't know the real charset but can try heuristic */
			if (need_charset_heuristic) {
				charset = rspamd_mime_charset_find_by_content_maybe_split(part_content->data,
																		  part_content->len);
				if (charset != NULL && g_ascii_strcasecmp(charset, RSPAMD_BINARYENC_CHARSET) == 0) {
					set_part_binary(task, text_part, part_content, charset);
					return;
				}
				msg_info_task("detected charset: %s", charset);
				checked = TRUE;
				text_part->real_charset = charset;
				text_part->flags |= RSPAMD_MIME_TEXT_PART_FLAG_CHARSET_GUESSED;
			}
			else if (valid_utf8) {
				/* We already know that the input is valid utf, so skip heuristic */
				text_part->real_charset = UTF8_CHARSET;
			}
		}
		else {
			text_part->real_charset = charset;

			if (strcmp(charset, UTF8_CHARSET) != 0) {
				/*
				 * We have detected some charset, but we don't know which one,
				 * so we need to reset valid utf8 flag and enforce it later
				 */
				valid_utf8 = FALSE;
			}
		}
	}

	if (text_part->real_charset == NULL) {
		msg_info_task("<%s>: has invalid charset; original charset: %T; Content-Type: \"%s\"",
					  MESSAGE_FIELD_CHECK(task, message_id), &part->ct->charset,
					  part->ct->cpy);
		SET_PART_RAW(text_part);
		text_part->utf_raw_content = part_content;

		return;
	}

	RSPAMD_FTOK_FROM_STR(&charset_tok, charset);

	if (!valid_utf8) {
		if (part->flags & RSPAMD_MIME_PART_COMPUTED) {
			/*
			 * Synthetically extracted text (e.g. from PDF) that is not valid
			 * UTF-8 is undecodable glyph data, not a real legacy charset. Don't
			 * guess one via CED and don't feed the noise into tokenization:
			 * keep it raw.
			 */
			SET_PART_RAW(text_part);
			text_part->utf_raw_content = part_content;

			return;
		}

		const char *before_check = charset_tok.begin;

		if (rspamd_mime_charset_utf_check(&charset_tok, part_content->data,
										  part_content->len, !checked)) {
			if (checked) {
				/*
				 * The check above has not looked at the content: CED has
				 * already guessed a UTF-8 compatible charset for a part with
				 * no charset or an unknown one, which does not make its bytes
				 * valid UTF-8, or the part is labelled with an ASCII charset
				 */
				rspamd_mime_charset_utf_enforce((char *) part_content->data,
												part_content->len);
			}
			SET_PART_UTF(text_part);
			text_part->utf_raw_content = part_content;
			text_part->real_charset = UTF8_CHARSET;

			return;
		}
		else {
			const char *canon_charset;

			if (charset_tok.begin != before_check) {
				/* Declared as UTF-8 or ASCII, which its data is not: guessed */
				text_part->flags |= RSPAMD_MIME_TEXT_PART_FLAG_CHARSET_GUESSED;
			}

			charset = charset_tok.begin;
			/* CED may emit a non-IANA name; resolve aliases before conversion */
			canon_charset = rspamd_mime_detect_charset(&charset_tok,
													   task->task_pool);
			if (canon_charset != NULL) {
				charset = canon_charset;
			}

			if (g_ascii_strcasecmp(charset, RSPAMD_BINARYENC_CHARSET) == 0) {
				set_part_binary(task, text_part, part_content, charset);
				return;
			}

			if (!rspamd_mime_text_part_utf8_convert(task, text_part,
													part_content, charset, &err)) {
				msg_warn_task("<%s>: cannot convert from %s to utf8: %s",
							  MESSAGE_FIELD(task, message_id),
							  charset,
							  err ? err->message : "unknown problem");
				SET_PART_RAW(text_part);
				g_error_free(err);

				text_part->utf_raw_content = part_content;
				return;
			}

			SET_PART_UTF(text_part);
			text_part->real_charset = charset;
		}
	}
	else {
		SET_PART_UTF(text_part);
		text_part->utf_raw_content = part_content;
	}
}
