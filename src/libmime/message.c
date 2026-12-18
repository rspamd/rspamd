/*
 * Copyright 2025 Vsevolod Stakhov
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
#include "util.h"
#include "rspamd.h"
#include "message.h"
#include "libserver/html/html.h"
#include "images.h"
#include "archives.h"
#include "tokenizers/tokenizers.h"
#include "smtp_parsers.h"
#include "mime_parser.h"
#include "mime_encoding.h"
#include "lang_detection.h"
#include "libutil/multipattern.h"
#include "libserver/mempool_vars_internal.h"

#ifdef WITH_SNOWBALL
#include "libstemmer.h"
#endif

#include <math.h>
#include <unicode/uchar.h>
#include "sodium.h"
#include "libserver/cfg_file_private.h"
#define RSPAMD_TOKENIZER_INTERNAL
#include "contrib/uthash/utlist.h"
#include "contrib/t1ha/t1ha.h"
#include "mime_parser.h"
#include "libstat/tokenizers/custom_tokenizer.h"
#include "received.h"
#include "libserver/worker_activity.h"

#define GTUBE_SYMBOL "GTUBE"

#define SET_PART_RAW(part) ((part)->flags &= ~RSPAMD_MIME_TEXT_PART_FLAG_UTF)
#define SET_PART_UTF(part) ((part)->flags |= RSPAMD_MIME_TEXT_PART_FLAG_UTF)

static const char gtube_pattern_reject[] = "XJS*C4JDBQADN1.NSBN3*2IDNEN*"
										   "GTUBE-STANDARD-ANTI-UBE-TEST-EMAIL*C.34X";
static const char gtube_pattern_add_header[] = "YJS*C4JDBQADN1.NSBN3*2IDNEN*"
											   "GTUBE-STANDARD-ANTI-UBE-TEST-EMAIL*C.34X";
static const char gtube_pattern_rewrite_subject[] = "ZJS*C4JDBQADN1.NSBN3*2IDNEN*"
													"GTUBE-STANDARD-ANTI-UBE-TEST-EMAIL*C.34X";
static const char gtube_pattern_no_action[] = "AJS*C4JDBQADN1.NSBN3*2IDNEN*"
											  "GTUBE-STANDARD-ANTI-UBE-TEST-EMAIL*C.34X";
struct rspamd_multipattern *gtube_matcher = NULL;
static const uint64_t words_hash_seed = 0xdeadbabe;

/* CTA URL configuration */
#define MAX_CTA_URLS_PER_PART 25

static void
free_byte_array_callback(void *pointer)
{
	GByteArray *arr = (GByteArray *) pointer;
	g_byte_array_free(arr, TRUE);
}

static void
rspamd_mime_part_extract_words(struct rspamd_task *task,
							   struct rspamd_mime_text_part *part,
							   gboolean update_stats)
{
	rspamd_stat_token_t *w;
	unsigned int i, total_len = 0, short_len = 0;

	if (part->utf_words.a) {
		rspamd_stem_words(&part->utf_words, task->task_pool, part->language,
						  task->lang_det);

		for (i = 0; i < kv_size(part->utf_words); i++) {
			uint64_t h;

			w = &kv_A(part->utf_words, i);

			if (w->stemmed.len > 0) {
				/*
				 * We use static hash seed if we would want to use that in shingles
				 * computation in future
				 */
				h = rspamd_cryptobox_fast_hash_specific(
					RSPAMD_CRYPTOBOX_HASHFAST_INDEPENDENT,
					w->stemmed.begin, w->stemmed.len, words_hash_seed);
				g_array_append_val(part->normalized_hashes, h);
				total_len += w->stemmed.len;

				if (w->stemmed.len <= 3) {
					short_len++;
				}

				if (w->flags & RSPAMD_STAT_TOKEN_FLAG_TEXT &&
					!(w->flags & RSPAMD_STAT_TOKEN_FLAG_SKIPPED)) {
					part->nwords++;
				}
			}

			if (w->flags & (RSPAMD_STAT_TOKEN_FLAG_BROKEN_UNICODE |
							RSPAMD_STAT_TOKEN_FLAG_NORMALISED |
							RSPAMD_STAT_TOKEN_FLAG_INVISIBLE_SPACES)) {
				task->flags |= RSPAMD_TASK_FLAG_BAD_UNICODE;
			}
		}

		if (update_stats && kv_size(part->utf_words)) {
			double *avg_len_p, *short_len_p;

			avg_len_p = rspamd_mempool_get_variable(task->task_pool,
													RSPAMD_MEMPOOL_AVG_WORDS_LEN);

			if (avg_len_p == NULL) {
				avg_len_p = rspamd_mempool_alloc(task->task_pool,
												 sizeof(double));
				*avg_len_p = total_len;
				rspamd_mempool_set_variable(task->task_pool,
											RSPAMD_MEMPOOL_AVG_WORDS_LEN, avg_len_p, NULL);
			}
			else {
				*avg_len_p += total_len;
			}

			short_len_p = rspamd_mempool_get_variable(task->task_pool,
													  RSPAMD_MEMPOOL_SHORT_WORDS_CNT);

			if (short_len_p == NULL) {
				short_len_p = rspamd_mempool_alloc(task->task_pool,
												   sizeof(double));
				*short_len_p = short_len;
				rspamd_mempool_set_variable(task->task_pool,
											RSPAMD_MEMPOOL_SHORT_WORDS_CNT, short_len_p, NULL);
			}
			else {
				*short_len_p += short_len;
			}
		}
	}
}

/*
 * Bound the words retained for the whole message: the per part decay merely
 * samples words within a single part, so a message built of many small parts
 * can still produce a huge amount of words, and each of them is normalized and
 * stemmed with several allocations from the task pool afterwards
 */
static const uint64_t max_message_words = 100000;
static const uint64_t max_message_words_bytes = 1024 * 1024;

static void
rspamd_mime_part_create_words(struct rspamd_task *task,
							  struct rspamd_mime_text_part *part)
{
	enum rspamd_tokenize_type tok_type;

	if (IS_TEXT_PART_UTF(part)) {

#if U_ICU_VERSION_MAJOR_NUM < 50
		/* Hack to prevent hang with Thai in old libicu */
		const char *p = part->utf_stripped_content->data, *end;
		unsigned int i = 0;
		end = p + part->utf_stripped_content->len;
		int32_t uc, sc;

		tok_type = RSPAMD_TOKENIZE_UTF;

		while (p + i < end) {
			U8_NEXT(p, i, part->utf_stripped_content->len, uc);

			if (((int32_t) uc) < 0) {
				tok_type = RSPAMD_TOKENIZE_RAW;
				break;
			}

			if (u_isalpha(uc)) {
				sc = ublock_getCode(uc);

				if (sc == UBLOCK_THAI) {
					msg_info_task("enable workaround for Thai characters for old libicu");
					tok_type = RSPAMD_TOKENIZE_RAW;
					break;
				}
			}
		}
#else
		tok_type = RSPAMD_TOKENIZE_UTF;
#endif
	}
	else {
		tok_type = RSPAMD_TOKENIZE_RAW;
	}

	/* Initialize kvec for words */
	kv_init(part->utf_words);

	/* Told per part, while the budget is the one of the message */
	MESSAGE_FIELD(task, words_budget).decayed = FALSE;

	rspamd_tokenize_text(
		part->utf_stripped_content->data,
		part->utf_stripped_content->len,
		&part->utf_stripped_text,
		tok_type, task->cfg,
		part->exceptions,
		NULL,
		&part->utf_words,
		&MESSAGE_FIELD(task, words_budget),
		task->task_pool);

	if (MESSAGE_FIELD(task, words_budget).decayed) {
		/*
		 * A long text is represented by its first words and by a sample of
		 * the rest, or by none of the rest when it is long enough. Whoever
		 * looks at the words must be able to tell that they are not all
		 */
		part->flags |= RSPAMD_MIME_TEXT_PART_FLAG_WORDS_SAMPLED;
		msg_debug_task("words of a text part are sampled: %z words are kept of "
					   "%z bytes of text",
					   (gsize) kv_size(part->utf_words),
					   (gsize) part->utf_stripped_content->len);
	}

	if (MESSAGE_FIELD(task, words_budget).exceeded) {
		part->flags |= RSPAMD_MIME_TEXT_PART_FLAG_WORDS_TRUNCATED;

		if (!MESSAGE_FIELD(task, text_words_limit_reached)) {
			msg_warn_task("words limit reached: %uL words of %uL bytes are "
						  "tokenized for the whole message, the remaining text "
						  "is not tokenized",
						  MESSAGE_FIELD(task, words_budget).words,
						  MESSAGE_FIELD(task, words_budget).bytes);
			MESSAGE_FIELD(task, text_words_limit_reached) = TRUE;
		}
	}

	if (part->utf_words.a) {
		part->normalized_hashes = g_array_sized_new(FALSE, FALSE,
													sizeof(uint64_t), kv_size(part->utf_words));
		rspamd_normalize_words(&part->utf_words, task->task_pool);
	}
}

static void
rspamd_mime_part_detect_language(struct rspamd_task *task,
								 struct rspamd_mime_text_part *part)
{
	struct rspamd_lang_detector_res *lang;

	if (!IS_TEXT_PART_EMPTY(part) && part->utf_words.a && kv_size(part->utf_words) > 0 &&
		task->lang_det) {
		if (rspamd_language_detector_detect(task, task->lang_det, part)) {
			lang = g_ptr_array_index(part->languages, 0);
			part->language = lang->lang;

			msg_info_task("detected part language: %s", part->language);
		}
		else {
			part->language = "en"; /* Safe fallback */
		}
	}
}

/* Bound newline metadata for the whole message; the text itself is still normalized fully */
static const unsigned int max_message_newlines = 100000;

static inline void
rspamd_text_part_maybe_add_newline(struct rspamd_task *task,
								   struct rspamd_mime_text_part *part)
{
	if (G_LIKELY(MESSAGE_FIELD(task, ntext_newlines) < max_message_newlines)) {
		g_ptr_array_add(part->newlines,
						(((gpointer) (goffset) (part->utf_stripped_content->len))));
		MESSAGE_FIELD(task, ntext_newlines) += 1;
	}
	else {
		if (!MESSAGE_FIELD(task, text_newlines_limit_reached)) {
			msg_warn_task("too many newlines in message; only %ud newline "
						  "positions are recorded across all text parts",
						  max_message_newlines);
			MESSAGE_FIELD(task, text_newlines_limit_reached) = TRUE;
		}

		part->flags |= RSPAMD_MIME_TEXT_PART_FLAG_NEWLINES_TRUNCATED;
	}
}

/*
 * A piece of the source text that went into the stripped text as it is.
 * What is between two pieces was removed or replaced, so the pieces tell
 * where an offset into the source is in the stripped text.
 */
struct rspamd_strip_segment {
	gsize src;
	gsize dst;
	gsize len;
};

typedef kvec_t(struct rspamd_strip_segment) rspamd_strip_segments_t;

/* Maps an offset into the source text to the stripped text */
static gsize
rspamd_strip_map_offset(const rspamd_strip_segments_t *segs, gsize stripped_len,
						gsize off)
{
	gsize lo = 0, hi = kv_size(*segs);

	/* The first piece that ends after the offset */
	while (lo < hi) {
		gsize mid = lo + (hi - lo) / 2;
		const struct rspamd_strip_segment *seg = &kv_A(*segs, mid);

		if (seg->src + seg->len > off) {
			hi = mid;
		}
		else {
			lo = mid + 1;
		}
	}

	if (lo == kv_size(*segs)) {
		return stripped_len;
	}

	const struct rspamd_strip_segment *seg = &kv_A(*segs, lo);

	if (seg->src <= off) {
		return seg->dst + (off - seg->src);
	}

	/* In what was removed before the piece */
	return seg->dst;
}

static void
rspamd_strip_newlines_parse(struct rspamd_task *task,
							const char *begin, const char *pe,
							struct rspamd_mime_text_part *part,
							rspamd_strip_segments_t *segs)
{
#define STRIP_APPEND_SOURCE(ptr, n)                                              \
	do {                                                                         \
		if (segs != NULL) {                                                      \
			struct rspamd_strip_segment strip_seg = {                            \
				.src = (gsize) ((ptr) - begin),                                  \
				.dst = part->utf_stripped_content->len,                          \
				.len = (gsize) (n),                                              \
			};                                                                   \
			kv_push(struct rspamd_strip_segment, *segs, strip_seg);              \
		}                                                                        \
		g_byte_array_append(part->utf_stripped_content, (const uint8_t *) (ptr), \
							(n));                                                \
	} while (0)

	const char *p = begin, *c = begin;
	gboolean crlf_added = FALSE, is_utf = IS_TEXT_PART_UTF(part);
	gboolean url_open_bracket = FALSE;
	UChar32 uc;

	enum {
		normal_char,
		seen_cr,
		seen_lf,
	} state = normal_char;

	while (p < pe) {
		if (U8_IS_LEAD(*p) && is_utf) {
			int32_t off = p - begin;
			U8_NEXT(begin, off, pe - begin, uc);

			if (uc != -1) {
				while (p < pe && off < (pe - begin)) {
					if (IS_ZERO_WIDTH_SPACE(uc)) {
						/* Invisible space ! */
						task->flags |= RSPAMD_TASK_FLAG_BAD_UNICODE;
						part->spaces++;

						if (p > c) {
							STRIP_APPEND_SOURCE(c, p - c);
						}

						/*
						 * Past the character, also when nothing stands before
						 * it: at the start of the text or right after another
						 * removed one it was counted and then left in place
						 */
						c = begin + off;
						p = c;

						U8_NEXT(begin, off, pe - begin, uc);

						if (!IS_ZERO_WIDTH_SPACE(uc)) {
							break;
						}

						part->double_spaces++;
						p = begin + off;
						c = p;
					}
					else {
						break;
					}
				}
			}
		}

		if (G_UNLIKELY(p >= pe)) {
			/*
			 * This is reached when there is a utf8 part and we
			 * have zero width spaces at the end of the text
			 * So we just check overflow and refuse to access *p if it is
			 * after our real content.
			 */
			break;
		}
		else if (*p == '\r') {
			switch (state) {
			case normal_char:
				state = seen_cr;
				if (p > c) {
					STRIP_APPEND_SOURCE(c, p - c);
				}

				crlf_added = FALSE;
				c = p + 1;
				break;
			case seen_cr:
				/* Double \r\r */
				if (!crlf_added) {
					g_byte_array_append(part->utf_stripped_content,
										(const uint8_t *) " ", 1);
					crlf_added = TRUE;
					rspamd_text_part_maybe_add_newline(task, part);
				}

				part->nlines++;
				part->empty_lines++;
				c = p + 1;
				break;
			case seen_lf:
				/* Likely \r\n\r...*/
				state = seen_cr;
				c = p + 1;
				break;
			}

			url_open_bracket = FALSE;

			p++;
		}
		else if (*p == '\n') {
			switch (state) {
			case normal_char:
				state = seen_lf;

				if (p > c) {
					STRIP_APPEND_SOURCE(c, p - c);
				}

				c = p + 1;

				if (IS_TEXT_PART_HTML(part) || !url_open_bracket) {
					g_byte_array_append(part->utf_stripped_content,
										(const uint8_t *) " ", 1);
					rspamd_text_part_maybe_add_newline(task, part);
					crlf_added = TRUE;
				}
				else {
					crlf_added = FALSE;
				}

				break;
			case seen_cr:
				/* \r\n */
				if (!crlf_added) {
					if (IS_TEXT_PART_HTML(part) || !url_open_bracket) {
						g_byte_array_append(part->utf_stripped_content,
											(const uint8_t *) " ", 1);
						crlf_added = TRUE;
					}

					rspamd_text_part_maybe_add_newline(task, part);
				}

				c = p + 1;
				state = seen_lf;

				break;
			case seen_lf:
				/* Double \n\n */
				if (!crlf_added) {
					g_byte_array_append(part->utf_stripped_content,
										(const uint8_t *) " ", 1);
					crlf_added = TRUE;
					rspamd_text_part_maybe_add_newline(task, part);
				}

				part->nlines++;
				part->empty_lines++;

				c = p + 1;
				break;
			}
			url_open_bracket = FALSE;

			p++;
		}
		else {
			if ((*p) == '<') {
				url_open_bracket = TRUE;
			}
			else if ((*p) == '>') {
				url_open_bracket = FALSE;
			}

			switch (state) {
			case normal_char:
				if (*p == ' ') {
					part->spaces++;

					if (p > begin && *(p - 1) == ' ') {
						part->double_spaces++;
					}
				}
				else {
					part->non_spaces++;

					if ((*p) & 0x80) {
						part->non_ascii_chars++;
					}
					else {
						if (g_ascii_isupper(*p)) {
							part->capital_letters++;
						}
						else if (g_ascii_isdigit(*p)) {
							part->numeric_characters++;
						}

						part->ascii_chars++;
					}
				}
				break;
			case seen_cr:
			case seen_lf:
				part->nlines++;

				if (!crlf_added) {
					rspamd_text_part_maybe_add_newline(task, part);
				}

				/* Skip initial spaces */
				if (*p == ' ') {
					if (!crlf_added) {
						g_byte_array_append(part->utf_stripped_content,
											(const uint8_t *) " ", 1);
					}

					while (p < pe && *p == ' ') {
						p++;
						c++;
						part->spaces++;
					}

					if (p < pe && (*p == '\r' || *p == '\n')) {
						part->empty_lines++;
					}
				}

				state = normal_char;
				continue;
			}

			p++;
		}
	}

	/* Leftover */
	if (p > c) {
		if (p > pe) {
			p = pe;
		}

		switch (state) {
		case normal_char:
			STRIP_APPEND_SOURCE(c, p - c);

			while (c < p) {
				if (*c == ' ') {
					part->spaces++;

					if (c > begin && *(c - 1) == ' ') {
						part->double_spaces++;
					}
				}
				else {
					part->non_spaces++;

					if ((*c) & 0x80) {
						part->non_ascii_chars++;
					}
					else {
						part->ascii_chars++;
					}
				}

				c++;
			}
			break;
		default:

			if (!crlf_added) {
				g_byte_array_append(part->utf_stripped_content,
									(const uint8_t *) " ", 1);
				rspamd_text_part_maybe_add_newline(task, part);
			}

			part->nlines++;
			break;
		}
	}
}

#undef STRIP_APPEND_SOURCE

static void
rspamd_u_text_dtor(void *p)
{
	utext_close((UText *) p);
}

static void
rspamd_normalize_text_part(struct rspamd_task *task,
						   struct rspamd_mime_text_part *part)
{
	const char *p, *end;
	unsigned int i;
	goffset off;
	struct rspamd_process_exception *ex;
	UErrorCode uc_err = U_ZERO_ERROR;

	part->newlines = g_ptr_array_sized_new(128);

	if (IS_TEXT_PART_EMPTY(part)) {
		part->utf_stripped_content = g_byte_array_new();
	}
	else {
		part->utf_stripped_content = g_byte_array_sized_new(part->utf_content.len);

		p = (const char *) part->utf_content.begin;
		end = p + part->utf_content.len;

		rspamd_strip_segments_t segs;

		kv_init(segs);
		/* The map of what is removed serves the exceptions, if there are any */
		rspamd_strip_newlines_parse(task, p, end, part, part->exceptions ? &segs : NULL);

		/*
		 * The exceptions that are there at this point were found in the text
		 * as it was, by the HTML parser, while the words are taken from the
		 * stripped text: every character removed before an exception would
		 * otherwise move it over the words that follow it
		 */
		for (GList *cur = part->exceptions; cur != NULL; cur = g_list_next(cur)) {
			ex = (struct rspamd_process_exception *) cur->data;

			if (ex->pos >= 0) {
				gsize from = rspamd_strip_map_offset(&segs,
													 part->utf_stripped_content->len, ex->pos);
				gsize to = rspamd_strip_map_offset(&segs,
												   part->utf_stripped_content->len,
												   (gsize) ex->pos + ex->len);

				ex->pos = from;
				ex->len = to > from ? to - from : 0;
			}
		}

		kv_destroy(segs);

		for (i = 0; i < part->newlines->len; i++) {
			ex = rspamd_mempool_alloc(task->task_pool, sizeof(*ex));
			off = (goffset) g_ptr_array_index(part->newlines, i);
			g_ptr_array_index(part->newlines, i) = (gpointer) (goffset) (part->utf_stripped_content->data + off);
			ex->pos = off;
			ex->len = 0;
			ex->type = RSPAMD_EXCEPTION_NEWLINE;
			part->exceptions = g_list_prepend(part->exceptions, ex);
		}
	}

	if (IS_TEXT_PART_UTF(part)) {
		utext_openUTF8(&part->utf_stripped_text,
					   part->utf_stripped_content->data,
					   part->utf_stripped_content->len,
					   &uc_err);

		if (!U_SUCCESS(uc_err)) {
			msg_warn_task("cannot open text from utf content");
			/* Probably, should be an assertion */
		}
		else {
			rspamd_mempool_add_destructor(task->task_pool,
										  rspamd_u_text_dtor,
										  &part->utf_stripped_text);
		}
	}

	rspamd_mempool_add_destructor(task->task_pool,
								  (rspamd_mempool_destruct_t) free_byte_array_callback,
								  part->utf_stripped_content);
	rspamd_mempool_notify_alloc(task->task_pool,
								part->utf_stripped_content->len);
	rspamd_mempool_add_destructor(task->task_pool,
								  (rspamd_mempool_destruct_t) rspamd_ptr_array_free_hard,
								  part->newlines);
}

#define MIN3(a, b, c) ((a) < (b) ? ((a) < (c) ? (a) : (c)) : ((b) < (c) ? (b) : (c)))

static unsigned int
rspamd_words_levenshtein_distance(struct rspamd_task *task,
								  GArray *w1, GArray *w2)
{
	unsigned int s1len, s2len, x, y, lastdiag, olddiag;
	unsigned int *column, ret, substitution_cost;
	uint64_t h1, h2;
	static const unsigned int max_words = 8192;

	s1len = w1->len;
	s2len = w2->len;

	if (s1len + s2len > max_words) {
		msg_info_task("cannot direct compare multipart/alternative parts with more than %ud words in total: "
					  "(%ud words in one part and %ud in another)",
					  max_words, s1len, s2len);

		/* Use approximate comparison of number of words */
		if (s1len > s2len) {
			return s1len - s2len;
		}
		else {
			return s2len - s1len;
		}
	}

	column = g_malloc0((s1len + 1) * sizeof(unsigned int));

	for (y = 1; y <= s1len; y++) {
		column[y] = y;
	}

	for (x = 1; x <= s2len; x++) {
		column[0] = x;

		for (y = 1, lastdiag = x - 1; y <= s1len; y++) {
			olddiag = column[y];
			h1 = g_array_index(w1, uint64_t, y - 1);
			h2 = g_array_index(w2, uint64_t, x - 1);
			substitution_cost = (h1 == h2) ? 0 : 2;
			/*
			 * Matching hashes have zero cost. Replacement costs twice as much
			 * as insertion/deletion to normalize by the total number of words.
			 */
			column[y] = MIN3(column[y] + 1, column[y - 1] + 1,
							 lastdiag + substitution_cost);
			lastdiag = olddiag;
		}
	}

	ret = column[s1len];
	g_free(column);

	return ret;
}

static int
rspamd_multipattern_gtube_cb(struct rspamd_multipattern *mp,
							 unsigned int strnum,
							 int match_start,
							 int match_pos,
							 const char *text,
							 gsize len,
							 void *context)
{
	struct rspamd_task *task = (struct rspamd_task *) context;

	if (strnum > 0) {
		if (task->cfg->gtube_patterns_policy == RSPAMD_GTUBE_ALL) {
			return strnum + 1;
		}

		return 0;
	}

	return strnum + 1; /* To distinguish from zero */
}

static enum rspamd_action_type
rspamd_check_gtube(struct rspamd_task *task, struct rspamd_mime_text_part *part)
{
	static const gsize max_check_size = 8 * 1024;
	int ret;
	enum rspamd_action_type act = METRIC_ACTION_NOACTION;
	enum rspamd_gtube_patterns_policy policy = task->cfg ? task->cfg->gtube_patterns_policy : RSPAMD_GTUBE_REJECT;
	g_assert(part != NULL);

	if (gtube_matcher == NULL && policy != RSPAMD_GTUBE_DISABLED) {
		gtube_matcher = rspamd_multipattern_create(RSPAMD_MULTIPATTERN_DEFAULT);

		rspamd_multipattern_add_pattern(gtube_matcher,
										gtube_pattern_reject,
										RSPAMD_MULTIPATTERN_DEFAULT);
		rspamd_multipattern_add_pattern(gtube_matcher,
										gtube_pattern_add_header,
										RSPAMD_MULTIPATTERN_DEFAULT);
		rspamd_multipattern_add_pattern(gtube_matcher,
										gtube_pattern_rewrite_subject,
										RSPAMD_MULTIPATTERN_DEFAULT);
		rspamd_multipattern_add_pattern(gtube_matcher,
										gtube_pattern_no_action,
										RSPAMD_MULTIPATTERN_DEFAULT);

		GError *err = NULL;
		rspamd_multipattern_compile(gtube_matcher, RSPAMD_MULTIPATTERN_COMPILE_NO_FS, &err);

		if (err != NULL) {
			/* It will be expensive, but I don't care, still better than to abort */
			msg_err("cannot compile gtube matcher: %s", err->message);
			g_error_free(err);
		}
	}

	if (part->utf_content.len >= sizeof(gtube_pattern_reject) &&
		part->utf_content.len <= max_check_size &&
		policy != RSPAMD_GTUBE_DISABLED) {
		if ((ret = rspamd_multipattern_lookup(gtube_matcher, part->utf_content.begin,
											  part->utf_content.len,
											  rspamd_multipattern_gtube_cb, task, NULL)) > 0) {

			switch (ret) {
			case 1:
				act = METRIC_ACTION_REJECT;
				break;
			case 2:
				act = METRIC_ACTION_ADD_HEADER;
				break;
			case 3:
				act = METRIC_ACTION_REWRITE_SUBJECT;
				break;
			case 4:
				act = METRIC_ACTION_NOACTION;
				break;
			}

			if (ret != 0) {
				task->flags |= RSPAMD_TASK_FLAG_SKIP;
				task->flags |= RSPAMD_TASK_FLAG_GTUBE;
				msg_info_task(
					"gtube %s pattern has been found in part of length %uz",
					rspamd_action_to_str(act),
					part->utf_content.len);
			}
		}
	}

	return act;
}

static int
exceptions_compare_func(gconstpointer a, gconstpointer b)
{
	const struct rspamd_process_exception *ea = a, *eb = b;

	return ea->pos - eb->pos;
}

static inline int32_t
rspamd_text_part_step_no(const struct rspamd_mime_text_part *text_part)
{
	/* Computed (injected) parts have no meaningful part_number */
	if (text_part->mime_part == NULL || (text_part->mime_part->flags & RSPAMD_MIME_PART_COMPUTED)) {
		return -1;
	}

	return (int32_t) text_part->mime_part->part_number;
}

static gboolean
rspamd_message_process_plain_text_part(struct rspamd_task *task,
									   struct rspamd_mime_text_part *text_part)
{
	if (text_part->parsed.len == 0) {
		text_part->flags |= RSPAMD_MIME_TEXT_PART_FLAG_EMPTY;

		return TRUE;
	}

	struct rspamd_worker_activity_scope act_scope;

	RSPAMD_TASK_STEP_ENTER(&act_scope, task, rspamd_text_part_step_no(text_part), "charset_convert");
	rspamd_mime_text_part_maybe_convert(task, text_part);
	rspamd_worker_activity_leave(&act_scope);

	if (text_part->utf_raw_content != NULL) {
		/* Just have the same content */
		text_part->utf_content.begin = (const char *) text_part->utf_raw_content->data;
		text_part->utf_content.len = text_part->utf_raw_content->len;
	}
	else {
		/*
		 * We ignore unconverted parts from now as it is dangerous
		 * to treat them as text parts
		 */
		text_part->utf_content.begin = NULL;
		text_part->utf_content.len = 0;

		return FALSE;
	}

	return TRUE;
}

static gboolean
rspamd_message_process_html_text_part(struct rspamd_task *task,
									  struct rspamd_mime_text_part *text_part,
									  uint16_t *cur_url_order)
{
	text_part->flags |= RSPAMD_MIME_TEXT_PART_FLAG_HTML;

	if (text_part->parsed.len == 0) {
		text_part->flags |= RSPAMD_MIME_TEXT_PART_FLAG_EMPTY;

		return TRUE;
	}

	struct rspamd_worker_activity_scope act_scope;

	RSPAMD_TASK_STEP_ENTER(&act_scope, task, rspamd_text_part_step_no(text_part), "charset_convert");
	rspamd_mime_text_part_maybe_convert(task, text_part);
	rspamd_worker_activity_leave(&act_scope);

	if (text_part->utf_raw_content == NULL) {
		return FALSE;
	}

	RSPAMD_TASK_STEP_ENTER(&act_scope, task, rspamd_text_part_step_no(text_part), "html");
	text_part->html = rspamd_html_process_part_full(
		task,
		text_part->utf_raw_content,
		&text_part->exceptions,
		MESSAGE_FIELD(task, urls),
		text_part->mime_part->urls,
		task->cfg ? task->cfg->enable_css_parser : true,
		cur_url_order);
	rspamd_worker_activity_leave(&act_scope);

	/* Wire aggregated HTML features */
	text_part->html_features = (struct rspamd_html_features *) rspamd_html_get_features(text_part->html);

	/* Collect top CTA URLs for this HTML part */
	if (text_part->html && text_part->mime_part && text_part->mime_part->urls) {
		rspamd_html_process_cta_urls(text_part, task, MAX_CTA_URLS_PER_PART);
	}

	/* Optionally call CTA/affiliation Lua hook with capped candidates */
	if (task->cfg && task->cfg->lua_state) {
		lua_State *L = task->cfg->lua_state;
		int old_top = lua_gettop(L);
		if (rspamd_lua_require_function(L, "lua_cta", "process_html_links")) {
			/* Build ctx table with summary and limited candidates */
			lua_pushcfunction(L, &rspamd_lua_traceback);
			int err_idx = lua_gettop(L);
			lua_pushvalue(L, -2); /* function */

			/* Arg1: task */
			struct rspamd_task **ptask = lua_newuserdata(L, sizeof(struct rspamd_task *));
			rspamd_lua_setclass(L, rspamd_task_classname, -1);
			*ptask = task;
			/* Arg2: text part */
			struct rspamd_mime_text_part **ptxt = lua_newuserdata(L, sizeof(struct rspamd_mime_text_part *));
			rspamd_lua_setclass(L, rspamd_textpart_classname, -1);
			*ptxt = text_part;
			/* Arg3: ctx table */
			lua_createtable(L, 0, 4);
			/* first_party_etld1 if any */
			if (text_part->html && text_part->html_features) {
				/* Expose as string if derived */
				/* Not directly accessible; skip for now, Lua can derive from From: */
			}
			/* Summary counters */
			lua_pushstring(L, "links_total");
			lua_pushinteger(L, (lua_Integer) text_part->html_features->links.total_links);
			lua_settable(L, -3);
			lua_pushstring(L, "domains_total");
			lua_pushinteger(L, (lua_Integer) text_part->html_features->links.domains_total);
			lua_settable(L, -3);
			lua_pushstring(L, "max_links_single_domain");
			lua_pushinteger(L, (lua_Integer) text_part->html_features->links.max_links_single_domain);
			lua_settable(L, -3);
			/* candidates array */
			lua_pushstring(L, "candidates");
			int max_candidates = 24; /* TODO: make configurable */
			lua_createtable(L, max_candidates, 0);
			int nadded = 0;
			if (text_part->mime_part && text_part->mime_part->urls && text_part->mime_part->urls->len > 0) {
				unsigned int i;
				for (i = 0; i < text_part->mime_part->urls->len && nadded < (unsigned) max_candidates; i++) {
					struct rspamd_url *u = g_ptr_array_index(text_part->mime_part->urls, i);
					if (!u) continue;
					/* filter: only http/https, visible */
					if (!(u->protocol == PROTOCOL_HTTP || u->protocol == PROTOCOL_HTTPS)) continue;
					if (u->flags & RSPAMD_URL_FLAG_INVISIBLE) continue;
					/* Build small table */
					lua_createtable(L, 0, 8);
					/* host */
					lua_pushstring(L, "host");
					if (u->hostlen > 0) lua_pushlstring(L, rspamd_url_host_unsafe(u), u->hostlen);
					else
						lua_pushnil(L);
					lua_settable(L, -3);
					/* flags */
					lua_pushstring(L, "idn");
					lua_pushboolean(L, !!(u->flags & RSPAMD_URL_FLAG_IDN));
					lua_settable(L, -3);
					lua_pushstring(L, "numeric");
					lua_pushboolean(L, !!(u->flags & RSPAMD_URL_FLAG_NUMERIC));
					lua_settable(L, -3);
					lua_pushstring(L, "has_port");
					lua_pushboolean(L, !!(u->flags & RSPAMD_URL_FLAG_HAS_PORT));
					lua_settable(L, -3);
					lua_pushstring(L, "has_query");
					lua_pushboolean(L, !!(u->flags & RSPAMD_URL_FLAG_QUERY));
					lua_settable(L, -3);
					lua_pushstring(L, "display_mismatch");
					lua_pushboolean(L, (u->ext && u->ext->linked_url && u->ext->linked_url != u));
					lua_settable(L, -3);
					/* order */
					lua_pushstring(L, "order");
					lua_pushinteger(L, (lua_Integer) u->order);
					lua_settable(L, -3);
					lua_pushstring(L, "part_order");
					lua_pushinteger(L, (lua_Integer) u->part_order);
					lua_settable(L, -3);
					/* cta weight from C heuristics */
					lua_pushstring(L, "weight");
					lua_pushnumber(L, (lua_Number) rspamd_html_url_button_weight(text_part->html, u));
					lua_settable(L, -3);
					/* etld1 computed in Lua if needed */
					lua_rawseti(L, -2, ++nadded);
				}
			}
			lua_settable(L, -3); /* ctx.candidates = [...] */

			int cta_rc;

			RSPAMD_TASK_STEP_ENTER(&act_scope, task, rspamd_text_part_step_no(text_part), "lua_cta");
			cta_rc = lua_pcall(L, 3, 1, err_idx);
			rspamd_worker_activity_leave(&act_scope);

			if (cta_rc != 0) {
				msg_debug_task("lua_cta.process_html_links error: %s", lua_tostring(L, -1));
			}
			else if (lua_istable(L, -1)) {
				/* read result and expose mempool variables */
				lua_pushstring(L, "cta_affiliated");
				lua_gettable(L, -2);
				if (lua_isboolean(L, -1)) {
					double *val = rspamd_mempool_alloc(task->task_pool, sizeof(double));
					*val = lua_toboolean(L, -1) ? 1.0 : 0.0;
					rspamd_mempool_set_variable(task->task_pool, "html_cta_affiliated", val, NULL);
				}
				lua_pop(L, 1);
				lua_pushstring(L, "cta_weight");
				lua_gettable(L, -2);
				if (lua_isnumber(L, -1)) {
					double *w = rspamd_mempool_alloc(task->task_pool, sizeof(double));
					*w = lua_tonumber(L, -1);
					rspamd_mempool_set_variable(task->task_pool, "html_cta_weight", w, NULL);
				}
				lua_pop(L, 1);
				/* If no weight set by Lua, derive from C heuristic */
				if (!rspamd_mempool_get_variable(task->task_pool, "html_cta_weight") &&
					text_part->html && text_part->mime_part && text_part->mime_part->urls) {
					double best_w = 0.0;
					unsigned int ui;
					for (ui = 0; ui < text_part->mime_part->urls->len; ui++) {
						struct rspamd_url *u = g_ptr_array_index(text_part->mime_part->urls, ui);
						if (!u) continue;
						if (!(u->protocol == PROTOCOL_HTTP || u->protocol == PROTOCOL_HTTPS)) continue;
						if (u->flags & RSPAMD_URL_FLAG_INVISIBLE) continue;
						float cw = rspamd_html_url_button_weight(text_part->html, u);
						if (cw > best_w) best_w = cw;
					}
					if (best_w > 0.0) {
						double *best_w_p = rspamd_mempool_alloc(task->task_pool, sizeof(double));
						*best_w_p = best_w;
						rspamd_mempool_set_variable(task->task_pool, "html_cta_weight", best_w_p, NULL);
					}
				}
				lua_pushstring(L, "affiliated_ratio");
				lua_gettable(L, -2);
				if (lua_isnumber(L, -1)) {
					double *r = rspamd_mempool_alloc(task->task_pool, sizeof(double));
					*r = lua_tonumber(L, -1);
					rspamd_mempool_set_variable(task->task_pool, "html_affiliated_links_ratio", r, NULL);
				}
				lua_pop(L, 1);
				lua_pushstring(L, "trackerish_ratio");
				lua_gettable(L, -2);
				if (lua_isnumber(L, -1)) {
					double *tr = rspamd_mempool_alloc(task->task_pool, sizeof(double));
					*tr = lua_tonumber(L, -1);
					rspamd_mempool_set_variable(task->task_pool, "html_trackerish_ratio", tr, NULL);
				}
				lua_pop(L, 1);
			}

			lua_settop(L, old_top);
		}
	}
	rspamd_html_get_parsed_content(text_part->html, &text_part->utf_content);

	if (text_part->utf_content.len == 0) {
		text_part->flags |= RSPAMD_MIME_TEXT_PART_FLAG_EMPTY;
	}

	return TRUE;
}

enum rspamd_message_part_is_text_result {
	RSPAMD_MESSAGE_PART_IS_TEXT_PLAIN = 0,
	RSPAMD_MESSAGE_PART_IS_TEXT_HTML,
	RSPAMD_MESSAGE_PART_IS_NOT_TEXT
};

static struct rspamd_mime_part *
rspamd_mime_part_find_parent_multipart_subtype(struct rspamd_mime_part *part,
											   const char *subtype, gsize subtype_len)
{
	rspamd_ftok_t srch;

	srch.begin = subtype;
	srch.len = subtype_len;

	while (part) {
		if (part->ct && rspamd_ftok_casecmp(&part->ct->subtype, &srch) == 0) {
			return part;
		}
		part = part->parent_part;
	}

	return NULL;
}

static gboolean
rspamd_mime_part_is_in_multipart_alternative(struct rspamd_mime_part *part)
{
	if (!part) {
		return FALSE;
	}

	return rspamd_mime_part_find_parent_multipart_subtype(part->parent_part,
														  "alternative", 11) != NULL;
}

/*
 * Check if `ancestor` is an ancestor of `part` (or equal to it)
 */
static gboolean
rspamd_mime_part_is_ancestor(struct rspamd_mime_part *part,
							 struct rspamd_mime_part *ancestor)
{
	while (part) {
		if (part == ancestor) {
			return TRUE;
		}
		part = part->parent_part;
	}
	return FALSE;
}

/* Total children visited when linking all alternative text parts of a task */
static const unsigned int max_alt_search_iterations = 1000000;

/*
 * Recursively search for a text part in a subtree.
 * - `root` is the multipart to search in
 * - `exclude` is the subtree to skip (the branch containing the original part)
 * - `want_html` TRUE means we want HTML part, FALSE means we want plain text
 * - `budget` bounds the total number of children visited across all searches
 * - Returns the first matching text part, or NULL
 * - Stops recursion if we hit a message/rfc822 part
 */
static struct rspamd_mime_text_part *
rspamd_mime_part_find_text_in_subtree(struct rspamd_mime_part *root,
									  struct rspamd_mime_part *exclude,
									  gboolean want_html,
									  unsigned int *budget)
{
	if (!root || !IS_PART_MULTIPART(root) || !root->specific.mp) {
		return NULL;
	}

	struct rspamd_mime_multipart *mp = root->specific.mp;

	if (!mp->children) {
		return NULL;
	}

	for (unsigned int i = 0; i < mp->children->len; i++) {
		struct rspamd_mime_part *child = g_ptr_array_index(mp->children, i);

		if (*budget == 0) {
			return NULL;
		}
		(*budget)--;

		/* Skip the excluded subtree */
		if (exclude && rspamd_mime_part_is_ancestor(exclude, child)) {
			continue;
		}

		/* Stop at message/rfc822 parts (embedded messages) */
		if (IS_PART_MESSAGE(child)) {
			continue;
		}

		/* Check if this is the text part we want */
		if (IS_PART_TEXT(child) && child->specific.txt) {
			struct rspamd_mime_text_part *txt = child->specific.txt;

			/* Skip attachments */
			if (IS_TEXT_PART_ATTACHMENT(txt)) {
				continue;
			}

			gboolean is_html = IS_TEXT_PART_HTML(txt) ? TRUE : FALSE;
			if (want_html == is_html) {
				return txt;
			}
		}

		/* Recurse into multiparts */
		if (IS_PART_MULTIPART(child)) {
			struct rspamd_mime_text_part *found =
				rspamd_mime_part_find_text_in_subtree(child, NULL, want_html, budget);
			if (found) {
				return found;
			}
		}
	}

	return NULL;
}

/*
 * Find the alternative text part for a given text part.
 * Algorithm:
 * 1. Walk up from the part's mime_part to find a multipart/alternative ancestor
 * 2. If found, identify which child subtree contains our part
 * 3. Search other children for a text part of the opposite type
 *    (plain for HTML, HTML for plain)
 * 4. Stop if we hit message/rfc822 (embedded message)
 */
static struct rspamd_mime_text_part *
rspamd_mime_text_part_find_alternative(struct rspamd_mime_text_part *text_part,
									   unsigned int *budget)
{
	if (!text_part || !text_part->mime_part) {
		return NULL;
	}

	struct rspamd_mime_part *mime_part = text_part->mime_part;
	gboolean is_html = IS_TEXT_PART_HTML(text_part) ? TRUE : FALSE;

	/* Find the multipart/alternative ancestor */
	struct rspamd_mime_part *alt_parent =
		rspamd_mime_part_find_parent_multipart_subtype(mime_part->parent_part,
													   "alternative", 11);

	if (!alt_parent) {
		/* No alternative parent, no alternative part */
		return NULL;
	}

	/* Find the direct child of alt_parent that contains our mime_part */
	struct rspamd_mime_part *our_branch = mime_part;
	while (our_branch->parent_part && our_branch->parent_part != alt_parent) {
		our_branch = our_branch->parent_part;
	}

	/* Search other branches for a text part of the opposite type */
	return rspamd_mime_part_find_text_in_subtree(alt_parent, our_branch, !is_html,
												 budget);
}

static enum rspamd_message_part_is_text_result
rspamd_message_part_can_be_parsed_as_text(struct rspamd_task *task,
										  struct rspamd_mime_part *mime_part)
{
	enum rspamd_message_part_is_text_result res = RSPAMD_MESSAGE_PART_IS_NOT_TEXT;

	if ((mime_part->ct && (mime_part->ct->flags & RSPAMD_CONTENT_TYPE_TEXT)) ||
		(mime_part->detected_type && strcmp(mime_part->detected_type, "text") == 0)) {

		res = RSPAMD_MESSAGE_PART_IS_TEXT_PLAIN;
		rspamd_ftok_t html_tok, xhtml_tok;

		html_tok.begin = "html";
		html_tok.len = 4;
		xhtml_tok.begin = "xhtml";
		xhtml_tok.len = 5;

		if (rspamd_ftok_casecmp(&mime_part->ct->subtype, &html_tok) == 0 ||
			rspamd_ftok_casecmp(&mime_part->ct->subtype, &xhtml_tok) == 0 ||
			(mime_part->detected_ext &&
			 strcmp(mime_part->detected_ext, "html") == 0)) {
			res = RSPAMD_MESSAGE_PART_IS_TEXT_HTML;
		}
	}

	/* Skip attachments */
	if (res != RSPAMD_MESSAGE_PART_IS_NOT_TEXT &&
		(mime_part->cd && mime_part->cd->type == RSPAMD_CT_ATTACHMENT)) {
		if (!task->cfg->check_text_attachements &&
			!rspamd_mime_part_is_in_multipart_alternative(mime_part)) {
			debug_task("skip attachments for checking as text parts");
			return RSPAMD_MESSAGE_PART_IS_NOT_TEXT;
		}
	}

	return res;
}

static void rspamd_message_utf16_other_order_urls(struct rspamd_task *task,
												  struct rspamd_mime_part *part,
												  const char *charset, gboolean html,
												  enum rspamd_url_find_type how,
												  enum rspamd_url_flags url_flags,
												  uint16_t *cur_url_order);
static void rspamd_message_guessed_charset_urls(struct rspamd_task *task,
												struct rspamd_mime_part *part,
												struct rspamd_mime_text_part *text_part,
												uint16_t *cur_url_order);

static gboolean
rspamd_message_process_text_part_maybe(struct rspamd_task *task,
									   struct rspamd_mime_part *mime_part,
									   enum rspamd_message_part_is_text_result is_text,
									   uint16_t *cur_url_order)
{
	struct rspamd_mime_text_part *text_part;
	unsigned int flags = 0;
	enum rspamd_action_type act;

	/* Skip attachments */
	if ((mime_part->cd && mime_part->cd->type == RSPAMD_CT_ATTACHMENT)) {
		if (!rspamd_mime_part_is_in_multipart_alternative(mime_part)) {
			flags |= RSPAMD_MIME_TEXT_PART_ATTACHMENT;
		}
	}

	text_part = rspamd_mempool_alloc0(task->task_pool,
									  sizeof(struct rspamd_mime_text_part));
	text_part->mime_part = mime_part;
	text_part->raw.begin = mime_part->raw_data.begin;
	text_part->raw.len = mime_part->raw_data.len;
	text_part->parsed.begin = mime_part->parsed_data.begin;
	text_part->parsed.len = mime_part->parsed_data.len;
	text_part->utf_stripped_text = (UText) UTEXT_INITIALIZER;
	text_part->flags |= flags;

	struct rspamd_worker_activity_scope act_scope;

	if (is_text == RSPAMD_MESSAGE_PART_IS_TEXT_HTML) {
		if (!rspamd_message_process_html_text_part(task, text_part, cur_url_order)) {
			return FALSE;
		}
	}
	else {
		if (!rspamd_message_process_plain_text_part(task, text_part)) {
			return FALSE;
		}
	}

	g_ptr_array_add(MESSAGE_FIELD(task, text_parts), text_part);
	mime_part->part_type = RSPAMD_MIME_PART_TEXT;
	mime_part->specific.txt = text_part;

	act = rspamd_check_gtube(task, text_part);
	if (act != METRIC_ACTION_NOACTION) {
		struct rspamd_action *action;
		double score = NAN;

		action = rspamd_config_get_action_by_type(task->cfg, act);

		if (action) {
			score = action->threshold;

			rspamd_add_passthrough_result(task, action,
										  RSPAMD_PASSTHROUGH_CRITICAL,
										  score, "Gtube pattern",
										  "GTUBE", 0, NULL);
		}

		rspamd_task_insert_result(task, GTUBE_SYMBOL, 0, NULL);

		return TRUE;
	}

	/* Post process part */
	RSPAMD_TASK_STEP_ENTER(&act_scope, task, rspamd_text_part_step_no(text_part), "text_normalize");
	rspamd_normalize_text_part(task, text_part);
	rspamd_worker_activity_leave(&act_scope);

	enum rspamd_url_find_type how = RSPAMD_URL_FIND_STRICT;

	if (!IS_TEXT_PART_HTML(text_part)) {
		struct rspamd_mime_part *parent = mime_part->parent_part;

		/*
		 * Use strict extraction mode when we will extract missing urls from
		 * an html part if needed, full text extraction using TLD patterns
		 * otherwise
		 */
		if (!(parent && IS_PART_MULTIPART(parent) && parent->specific.mp->children &&
			  parent->specific.mp->children->len == 2)) {
			how = RSPAMD_URL_FIND_ALL;
		}
	}

	RSPAMD_TASK_STEP_ENTER(&act_scope, task, rspamd_text_part_step_no(text_part), "text_urls");
	rspamd_url_text_extract(task->task_pool, task, text_part, cur_url_order, how);

	if (IS_TEXT_PART_UTF(text_part)) {
		rspamd_message_utf16_other_order_urls(task, mime_part, text_part->real_charset,
											  IS_TEXT_PART_HTML(text_part), how,
											  RSPAMD_URL_FLAG_FROM_TEXT, cur_url_order);
		rspamd_message_guessed_charset_urls(task, mime_part, text_part, cur_url_order);
	}
	rspamd_worker_activity_leave(&act_scope);

	if (text_part->exceptions) {
		text_part->exceptions = g_list_sort(text_part->exceptions,
											exceptions_compare_func);
		rspamd_mempool_add_destructor(task->task_pool,
									  (rspamd_mempool_destruct_t) g_list_free,
									  text_part->exceptions);
	}

	RSPAMD_TASK_STEP_ENTER(&act_scope, task, rspamd_text_part_step_no(text_part), "text_words");
	rspamd_mime_part_create_words(task, text_part);
	rspamd_worker_activity_leave(&act_scope);

	return TRUE;
}

void rspamd_message_process_injected_text_part(struct rspamd_task *task,
											   struct rspamd_mime_text_part *text_part,
											   uint16_t *cur_url_order)
{
	if (IS_TEXT_PART_HTML(text_part)) {
		/*
		 * Linked URLs come from the HTML parser; bare URLs in the visible
		 * text are extracted in strict mode, as for real HTML parts
		 */
		if (!rspamd_message_process_html_text_part(task, text_part, cur_url_order)) {
			return;
		}

		rspamd_normalize_text_part(task, text_part);
		rspamd_url_text_extract(task->task_pool, task, text_part, cur_url_order,
								RSPAMD_URL_FIND_STRICT);
	}
	else {
		if (!rspamd_message_process_plain_text_part(task, text_part)) {
			return;
		}

		rspamd_normalize_text_part(task, text_part);
		rspamd_url_text_extract(task->task_pool, task, text_part, cur_url_order,
								RSPAMD_URL_FIND_ALL);
	}

	if (text_part->exceptions) {
		text_part->exceptions = g_list_sort(text_part->exceptions,
											exceptions_compare_func);
		rspamd_mempool_add_destructor(task->task_pool,
									  (rspamd_mempool_destruct_t) g_list_free,
									  text_part->exceptions);
	}

	rspamd_mime_part_create_words(task, text_part);

	/*
	 * Parts injected during MIME processing are finalized by the regular loop.
	 * For later injections, complete the words here without adding raw totals
	 * to the message-wide statistics that have already been averaged.
	 */
	if (MESSAGE_FIELD(task, text_words_processed)) {
		if (!text_part->language) {
			rspamd_mime_part_detect_language(task, text_part);
		}

		rspamd_mime_part_extract_words(task, text_part, FALSE);
	}
}

struct rspamd_mime_text_part *
rspamd_message_get_alternative_html_part(struct rspamd_task *task)
{
	struct rspamd_mime_text_part *text_part;
	unsigned int i;

	PTR_ARRAY_FOREACH(MESSAGE_FIELD(task, text_parts), i, text_part)
	{
		if (IS_TEXT_PART_HTML(text_part) &&
			!IS_TEXT_PART_ATTACHMENT(text_part) &&
			text_part->alt_text_part) {
			return text_part;
		}
	}

	return NULL;
}

/* Creates message from various data using libmagic to detect type */
static void
rspamd_message_from_data(struct rspamd_task *task, const unsigned char *start,
						 gsize len)
{
	struct rspamd_content_type *ct = NULL;
	struct rspamd_mime_part *part;
	const char *mb = "application/octet-stream";
	char *mid;
	rspamd_ftok_t srch, *tok;
	char cdbuf[1024];

	g_assert(start != NULL);

	part = rspamd_mempool_alloc0(task->task_pool, sizeof(*part));

	part->raw_data.begin = start;
	part->raw_data.len = len;
	part->parsed_data.begin = start;
	part->parsed_data.len = len;
	part->part_number = MESSAGE_FIELD(task, parts)->len;
	part->urls = g_ptr_array_new();
	part->raw_headers = rspamd_message_headers_new();
	part->headers_order = NULL;

	tok = rspamd_task_get_request_header(task, "Content-Type");

	if (tok) {
		/* We have Content-Type defined */
		ct = rspamd_content_type_parse(tok->begin, tok->len,
									   task->task_pool);
		part->ct = ct;
	}
	else if (task->cfg && task->cfg->libs_ctx) {
		lua_State *L = task->cfg->lua_state;
		int old_top = lua_gettop(L);

		if (task->cfg->mime_parser_cfg &&
			rspamd_mime_parser_get_lua_magic_cbref(task->cfg->mime_parser_cfg) != -1) {
			struct rspamd_mime_part **pmime;
			struct rspamd_task **ptask;

			lua_rawgeti(L, LUA_REGISTRYINDEX, rspamd_mime_parser_get_lua_magic_cbref(task->cfg->mime_parser_cfg));
			pmime = lua_newuserdata(L, sizeof(struct rspamd_mime_part *));
			rspamd_lua_setclass(L, rspamd_mimepart_classname, -1);
			*pmime = part;
			ptask = lua_newuserdata(L, sizeof(struct rspamd_task *));
			rspamd_lua_setclass(L, rspamd_task_classname, -1);
			*ptask = task;

			if (lua_pcall(L, 2, 2, 0) != 0) {
				msg_err_task("cannot detect type: %s", lua_tostring(L, -1));
			}
			else {
				if (lua_istable(L, -1)) {
					lua_pushstring(L, "ct");
					lua_gettable(L, -2);

					if (lua_isstring(L, -1)) {
						mb = rspamd_mempool_strdup(task->task_pool,
												   lua_tostring(L, -1));
					}
				}
			}

			lua_settop(L, old_top);
		}
		else if (rspamd_lua_require_function(L,
											 "lua_magic", "detect_mime_part")) {

			struct rspamd_mime_part **pmime;
			struct rspamd_task **ptask;

			pmime = lua_newuserdata(L, sizeof(struct rspamd_mime_part *));
			rspamd_lua_setclass(L, rspamd_mimepart_classname, -1);
			*pmime = part;
			ptask = lua_newuserdata(L, sizeof(struct rspamd_task *));
			rspamd_lua_setclass(L, rspamd_task_classname, -1);
			*ptask = task;

			if (lua_pcall(L, 2, 2, 0) != 0) {
				msg_err_task("cannot detect type: %s", lua_tostring(L, -1));
			}
			else {
				if (lua_istable(L, -1)) {
					lua_pushstring(L, "ct");
					lua_gettable(L, -2);

					if (lua_isstring(L, -1)) {
						mb = rspamd_mempool_strdup(task->task_pool,
												   lua_tostring(L, -1));
					}
				}
			}

			lua_settop(L, old_top);
		}
		else {
			msg_err_task("cannot require lua_magic.detect_mime_part");
		}

		if (mb) {
			srch.begin = mb;
			srch.len = strlen(mb);
			ct = rspamd_content_type_parse(srch.begin, srch.len,
										   task->task_pool);

			if (!part->ct) {
				msg_info_task("construct fake mime of type: %s", mb);
				part->ct = ct;
			}
			else {
				/* Check sanity */
				if (part->ct && (part->ct->flags & RSPAMD_CONTENT_TYPE_TEXT)) {
					RSPAMD_FTOK_FROM_STR(&srch, "application");

					if (rspamd_ftok_cmp(&ct->type, &srch) == 0) {
						msg_info_task("construct fake mime of type: %s", mb);
						part->ct = ct;
					}
				}
				else {
					msg_info_task("construct fake mime of type: %T/%T, detected %s",
								  &part->ct->type, &part->ct->subtype, mb);
				}
			}

			part->detected_ct = ct;
		}
	}


	tok = rspamd_task_get_request_header(task, "Filename");

	if (tok) {
		rspamd_snprintf(cdbuf, sizeof(cdbuf), "inline; filename=\"%T\"", tok);
	}
	else {
		rspamd_snprintf(cdbuf, sizeof(cdbuf), "inline");
	}

	part->cd = rspamd_content_disposition_parse(cdbuf, strlen(cdbuf),
												task->task_pool);

	g_ptr_array_add(MESSAGE_FIELD(task, parts), part);
	rspamd_mime_parser_calc_digest(part);

	/* Generate message ID */
	mid = rspamd_mime_message_id_generate("localhost.localdomain");
	rspamd_mempool_add_destructor(task->task_pool,
								  (rspamd_mempool_destruct_t) g_free, mid);
	MESSAGE_FIELD(task, message_id) = mid;
	task->queue_id = mid;
}

static void
rspamd_message_dtor(struct rspamd_message *msg)
{
	unsigned int i;
	struct rspamd_mime_part *p;
	struct rspamd_mime_text_part *tp;


	PTR_ARRAY_FOREACH(msg->parts, i, p)
	{
		if (p->raw_headers) {
			rspamd_message_headers_unref(p->raw_headers);
		}

		if (IS_PART_MULTIPART(p)) {
			if (p->specific.mp->children) {
				g_ptr_array_free(p->specific.mp->children, TRUE);
			}
		}

		if (p->part_type == RSPAMD_MIME_PART_CUSTOM_LUA &&
			p->specific.lua_specific.cbref != -1) {
			luaL_unref(msg->task->cfg->lua_state,
					   LUA_REGISTRYINDEX,
					   p->specific.lua_specific.cbref);
		}

		if (p->urls) {
			g_ptr_array_unref(p->urls);
		}
	}

	PTR_ARRAY_FOREACH(msg->text_parts, i, tp)
	{
		if (tp->utf_words.a) {
			kv_destroy(tp->utf_words);
		}
		if (tp->normalized_hashes) {
			g_array_free(tp->normalized_hashes, TRUE);
		}
		if (tp->languages) {
			g_ptr_array_unref(tp->languages);
		}
	}

	rspamd_message_headers_unref(msg->raw_headers);

	g_ptr_array_unref(msg->text_parts);
	g_ptr_array_unref(msg->parts);

	kh_destroy(rspamd_url_hash, msg->urls);
}

struct rspamd_message *
rspamd_message_new(struct rspamd_task *task)
{
	struct rspamd_message *msg;

	msg = rspamd_mempool_alloc0(task->task_pool, sizeof(*msg));

	msg->raw_headers = rspamd_message_headers_new();
	msg->urls = kh_init(rspamd_url_hash);
	msg->parts = g_ptr_array_sized_new(4);
	msg->text_parts = g_ptr_array_sized_new(2);
	msg->task = task;
	msg->words_budget.max_words = max_message_words;
	msg->words_budget.max_bytes = max_message_words_bytes;

	REF_INIT_RETAIN(msg, rspamd_message_dtor);

	return msg;
}

/*
 * The client parsed the message and sent it written again as a canonical
 * MIME message. Its parts and its From, To, Cc, Bcc, Subject and Message-ID
 * replace the ones read from the message, so that rules see what the client
 * shows. The headers and the raw content stay those of the message: DKIM, ARC
 * and raw regexps work on what was received.
 * If the canonical message cannot be parsed whole, the message is kept as it
 * was parsed.
 */
static void
rspamd_message_apply_canonical(struct rspamd_task *task)
{
	struct rspamd_message *msg = task->message, *canon;
	struct rspamd_task_data_storage saved = task->msg;
	/* Flags such as broken headers describe the message as received */
	uint32_t saved_flags = task->flags;
	enum rspamd_mime_parse_error ret;
	GError *err = NULL;
	GPtrArray *tmp;
	struct rspamd_worker_activity_scope act_scope;

	canon = rspamd_message_new(task);
	task->message = canon;
	task->msg.begin = task->canonical_msg.begin;
	task->msg.len = task->canonical_msg.len;

	RSPAMD_TASK_STEP_ENTER(&act_scope, task, -1, "mime_parse_canonical");
	ret = rspamd_mime_parse_task(task, &err);
	rspamd_worker_activity_leave(&act_scope);

	task->message = msg;
	task->msg = saved;
	task->flags = saved_flags;

	if (ret != RSPAMD_MIME_PARSE_OK) {
		msg_warn_task("cannot parse canonical message, use the message as received: %e",
					  err);

		if (err) {
			g_error_free(err);
		}

		rspamd_message_unref(canon);

		return;
	}

	/* The parts read from the message are freed with canon */
	tmp = msg->parts;
	msg->parts = canon->parts;
	canon->parts = tmp;
	tmp = msg->text_parts;
	msg->text_parts = canon->text_parts;
	canon->text_parts = tmp;

	/* Allocated in the task pool */
	msg->from_mime = canon->from_mime;
	msg->rcpt_mime = canon->rcpt_mime;
	msg->subject = canon->subject;
	msg->message_id = canon->message_id;

	msg_info_task("use canonical message: %ud parts (length %uz)",
				  msg->parts->len, task->canonical_msg.len);

	rspamd_message_unref(canon);
}

gboolean
rspamd_message_parse(struct rspamd_task *task)
{
	const char *p;
	gsize len;
	unsigned int i;
	GError *err = NULL;
	uint64_t n[2], seed;

	if (task->cfg) {
		rspamd_mime_parser_init_shared(task->cfg);
	}

	if (RSPAMD_TASK_IS_EMPTY(task)) {
		/* Don't do anything with empty task */
		task->flags |= RSPAMD_TASK_FLAG_SKIP_PROCESS;
		return TRUE;
	}

	p = task->msg.begin;
	len = task->msg.len;

	/* Skip any space characters to avoid some bad messages to be unparsed */
	while (len > 0 && g_ascii_isspace(*p)) {
		p++;
		len--;
	}

	/*
	 * Exim somehow uses mailbox format for messages being scanned:
	 * From xxx@xxx.com Fri May 13 19:08:48 2016
	 *
	 * So we check if a task has this line to avoid possible issues
	 */
	if (len > sizeof("From ") - 1) {
		if (memcmp(p, "From ", sizeof("From ") - 1) == 0) {
			const char *colon = p + sizeof("From ") - 1, *end = p + len;

			while (colon < end && (*colon == ' ' || *colon == '\t')) {
				colon++;
			}

			/* An obs-from field is not a mailbox separator. */
			if (colon == end || *colon != ':') {
				/* Skip to CRLF */
				msg_info_task("mailbox input detected, enable workaround");
				p += sizeof("From ") - 1;
				len -= sizeof("From ") - 1;

				while (len > 0 && *p != '\n') {
					p++;
					len--;
				}
				while (len > 0 && g_ascii_isspace(*p)) {
					p++;
					len--;
				}
			}
		}
	}

	task->msg.begin = p;
	task->msg.len = len;

	/* Cleanup old message */
	if (task->message) {
		rspamd_message_unref(task->message);
	}

	task->message = rspamd_message_new(task);

	if (task->flags & RSPAMD_TASK_FLAG_MIME) {
		enum rspamd_mime_parse_error ret;
		struct rspamd_worker_activity_scope act_scope;

		debug_task("construct mime parser from string length %d",
				   (int) task->msg.len);
		RSPAMD_TASK_STEP_ENTER(&act_scope, task, -1, "mime_parse");
		ret = rspamd_mime_parse_task(task, &err);
		rspamd_worker_activity_leave(&act_scope);

		switch (ret) {
		case RSPAMD_MIME_PARSE_FATAL:
			msg_err_task("cannot construct mime from stream: %e", err);

			if (task->cfg && (!task->cfg->allow_raw_input)) {
				msg_err_task("cannot construct mime from stream");
				if (err) {
					task->err = err;
				}

				return FALSE;
			}
			else {
				task->flags &= ~RSPAMD_TASK_FLAG_MIME;
				RSPAMD_TASK_STEP_ENTER(&act_scope, task, -1, "raw_message");
				rspamd_message_from_data(task, p, len);
				rspamd_worker_activity_leave(&act_scope);
			}
			break;
		case RSPAMD_MIME_PARSE_NESTING:
		case RSPAMD_MIME_PARSE_LIMIT:
			msg_warn_task("cannot construct full mime from stream: %e", err);
			task->flags |= RSPAMD_TASK_FLAG_BROKEN_HEADERS;
			break;
		case RSPAMD_MIME_PARSE_OK:
		default:
			break;
		}

		if (err) {
			g_error_free(err);
		}
	}
	else {
		struct rspamd_worker_activity_scope act_scope;

		RSPAMD_TASK_STEP_ENTER(&act_scope, task, -1, "raw_message");
		rspamd_message_from_data(task, p, len);
		rspamd_worker_activity_leave(&act_scope);
	}

	if (task->canonical_msg.len > 0) {
		rspamd_message_apply_canonical(task);
	}

	if (MESSAGE_FIELD(task, message_id) == NULL) {
		MESSAGE_FIELD(task, message_id) = "undef";
	}

	debug_task("found %ud parts in message", MESSAGE_FIELD(task, parts)->len);
	if (task->queue_id == NULL) {
		task->queue_id = "undef";
	}

	rspamd_received_maybe_fix_task(task);

	struct rspamd_mime_part *part;

	/* Blake2b applied to string 'rspamd' */
	static const unsigned char RSPAMD_ALIGNED(32) hash_key[] = {
		0xef,
		0x43,
		0xae,
		0x80,
		0xcc,
		0x8d,
		0xc3,
		0x4c,
		0x6f,
		0x1b,
		0xd6,
		0x18,
		0x1b,
		0xae,
		0x87,
		0x74,
		0x0c,
		0xca,
		0xf7,
		0x8e,
		0x5f,
		0x2e,
		0x54,
		0x32,
		0xf6,
		0x79,
		0xb9,
		0x27,
		0x26,
		0x96,
		0x20,
		0x92,
		0x70,
		0x07,
		0x85,
		0xeb,
		0x83,
		0xf7,
		0x89,
		0xe0,
		0xd7,
		0x32,
		0x2a,
		0xd2,
		0x1a,
		0x64,
		0x41,
		0xef,
		0x49,
		0xff,
		0xc3,
		0x8c,
		0x54,
		0xf9,
		0x67,
		0x74,
		0x30,
		0x1e,
		0x70,
		0x2e,
		0xb7,
		0x12,
		0x09,
		0xfe,
	};

	memcpy(&seed, hash_key, sizeof(seed));

	PTR_ARRAY_FOREACH(MESSAGE_FIELD(task, parts), i, part)
	{
		n[0] = t1ha2_atonce128(&n[1],
							   part->digest, sizeof(part->digest),
							   seed);

		seed = n[0] ^ n[1];
	}

	memcpy(MESSAGE_FIELD(task, digest), n, sizeof(n));

	if (MESSAGE_FIELD(task, subject)) {
		p = MESSAGE_FIELD(task, subject);
		len = strlen(p);
		n[0] = t1ha2_atonce128(&n[1],
							   p, len,
							   seed);
		memcpy(MESSAGE_FIELD(task, digest), n, sizeof(n));
	}

	if (task->queue_id) {
		msg_info_task("loaded message; id: <%s>; queue-id: <%s>; size: %z; "
					  "checksum: <%*xs>",
					  MESSAGE_FIELD(task, message_id), task->queue_id, task->msg.len,
					  (int) sizeof(MESSAGE_FIELD(task, digest)), MESSAGE_FIELD(task, digest));
	}
	else {
		msg_info_task("loaded message; id: <%s>; size: %z; "
					  "checksum: <%*xs>",
					  MESSAGE_FIELD(task, message_id), task->msg.len,
					  (int) sizeof(MESSAGE_FIELD(task, digest)), MESSAGE_FIELD(task, digest));
	}

	return TRUE;
}


/*
 * A helper structure to store text parts positions, if it was C++, I could just use std::pair,
 * but here I have to make it all manually, sigh...
 */
struct rspamd_mime_part_text_position {
	unsigned pos;
	enum rspamd_message_part_is_text_result res;
};

/* Place html parts first during analysis */
static int
rspamd_mime_text_part_position_compare_func(const void *v1, const void *v2)
{
	const struct rspamd_mime_part_text_position *p1 = (const struct rspamd_mime_part_text_position *) v1;
	const struct rspamd_mime_part_text_position *p2 = (const struct rspamd_mime_part_text_position *) v2;

	if (p1->res == p2->res) {
		return (int) p2->pos - (int) p1->pos;
	}
	else {
		if (p1->res == RSPAMD_MESSAGE_PART_IS_TEXT_HTML) {
			return -1;
		}
		else {
			return 1;
		}
	}
}

struct rspamd_message_content_url_cbd {
	struct rspamd_task *task;
	struct rspamd_mime_part *part;
	/* Another read of the part found its URLs: add new ones only, uncounted */
	gboolean only_new;
	/* Where the URLs are found */
	enum rspamd_url_flags url_flags;
};

/* Takes a URL found in such a part; FALSE once no more URLs are taken */
static gboolean
rspamd_message_content_add_url(struct rspamd_message_content_url_cbd *cbd, struct rspamd_url *url)
{
	struct rspamd_task *task = cbd->task;
	unsigned int max_urls = task->cfg ? task->cfg->max_urls : 0;

	if (max_urls > 0 && kh_size(MESSAGE_FIELD(task, urls)) >= max_urls) {
		return FALSE;
	}

	if (url->protocol == PROTOCOL_MAILTO && url->userlen == 0) {
		return TRUE;
	}

	if (cbd->only_new && rspamd_url_set_has(MESSAGE_FIELD(task, urls), url)) {
		return TRUE;
	}

	url->flags |= cbd->url_flags;

	/* An earlier url object, if any: rspamd_url_set_add_or_increase may
	 * replace it in the set with this one, but it stays referenced by
	 * the urls lists of the parts it was found in */
	struct rspamd_url *earlier = rspamd_url_set_get(
		MESSAGE_FIELD(task, urls), url);

	/* Keep the provenance of an ordinary link even if this occurrence
	 * replaces it in the task's URL set. */
	const unsigned int extracted_flags = RSPAMD_URL_FLAG_CONTENT | RSPAMD_URL_FLAG_QUERY;
	if (earlier != NULL && !(earlier->flags & (RSPAMD_URL_FLAG_IMAGE | extracted_flags))) {
		url->flags &= ~extracted_flags;
	}

	if (rspamd_url_set_add_or_increase(MESSAGE_FIELD(task, urls), url, false,
									   max_urls)) {
		if (cbd->part->urls) {
			g_ptr_array_add(cbd->part->urls, url);
		}
	}
	else if (earlier != NULL && earlier != url) {
		/* The same url has been found earlier, e.g. as an image
		 * source of an html part: the flags of this occurrence
		 * extend the earlier one, so a url that also appears in the
		 * displayed text is not taken for a mere image one */
		earlier->flags |= url->flags;
	}

	return TRUE;
}

/*
 * A URL in the query of one found in such a part: rspamd_url_find_in_query
 * already looks into its own query, up to its nesting limit
 */
static gboolean
rspamd_message_content_query_callback(struct rspamd_url *url, gsize start_offset,
									  gsize end_offset, gpointer ud)
{
	url->flags |= RSPAMD_URL_FLAG_QUERY;

	return rspamd_message_content_add_url(ud, url);
}

/* URLs in a part read as a file that clients show as text */
static gboolean
rspamd_message_content_url_callback(struct rspamd_url *url, gsize start_offset,
									gsize end_offset, gpointer ud)
{
	struct rspamd_message_content_url_cbd *cbd = ud;
	struct rspamd_task *task = cbd->task;

	if (!rspamd_message_content_add_url(cbd, url)) {
		/* No more URLs are taken: stop reading */
		return FALSE;
	}

	if (url->querylen > 0) {
		rspamd_url_find_in_query(task->task_pool, url, RSPAMD_URL_FIND_ALL,
								 rspamd_message_content_query_callback, cbd,
								 task->cfg ? task->cfg->lua_state : NULL);
	}

	return TRUE;
}

/*
 * A URL that the HTML of another read of a part has: added when the task has
 * no such URL, else what that read shows of it (a phished link) is kept on
 * the one the task has, which is not counted again
 */
static void
rspamd_message_other_read_url(struct rspamd_task *task, struct rspamd_mime_part *part,
							  struct rspamd_url *url, gboolean of_part,
							  enum rspamd_url_flags other_flags)
{
	khash_t(rspamd_url_hash) *set = MESSAGE_FIELD(task, urls);
	khiter_t k = kh_get(rspamd_url_hash, set, url);
	struct rspamd_url *existing, *shown, *other_shown;
	gboolean shown_as_other;

	if (k == kh_end(set)) {
		url->flags |= other_flags;

		if (rspamd_url_set_add_or_increase(set, url, false, task->cfg ? task->cfg->max_urls : 0) &&
			of_part && part->urls) {
			g_ptr_array_add(part->urls, url);
		}

		return;
	}

	existing = kh_key(set, k);

	if (existing == url) {
		return;
	}

	/*
	 * A linked URL is the name a link is shown under when it is displayed
	 * (phished), else the link a URL is in the query of, or none (a phished
	 * link shown under an obscured name)
	 */
	shown = existing->ext ? existing->ext->linked_url : NULL;
	other_shown = url->ext ? url->ext->linked_url : NULL;

	if (other_shown && !(other_shown->flags & RSPAMD_URL_FLAG_HTML_DISPLAYED)) {
		other_shown = NULL;
	}

	shown_as_other = (existing->flags & RSPAMD_URL_FLAG_REDIRECTED) ||
					 ((existing->flags & RSPAMD_URL_FLAG_PHISHED) && shown &&
					  (shown->flags & RSPAMD_URL_FLAG_HTML_DISPLAYED));
	/*
	 * A link that this read only shows as text is not shown so in the task:
	 * one read gives such text a URL of its own
	 */
	existing->flags |= url->flags & ~RSPAMD_URL_FLAG_HTML_DISPLAYED;

	if ((url->flags & RSPAMD_URL_FLAG_PHISHED) && !shown_as_other && (other_shown || shown)) {
		/*
		 * Phished as this read shows it, as a first read does: the link it is
		 * in the query of (if any) gives way to the name it is shown under
		 */
		if (existing->ext == NULL) {
			existing->ext = rspamd_mempool_alloc0_type(task->task_pool, struct rspamd_url_ext);
		}

		existing->ext->linked_url = other_shown;
		existing->ext->visible_part = url->ext ? url->ext->visible_part : NULL;
	}
}

/*
 * The links of a part as clients that read it in the charset `other` show
 * them: only those that the first read of the part did not find are added,
 * with `other_flags`; `url_flags` tell where the ones in its text are found
 */
static void
rspamd_message_other_charset_urls(struct rspamd_task *task,
								  struct rspamd_mime_part *part,
								  const char *other, gboolean html,
								  enum rspamd_url_find_type how,
								  enum rspamd_url_flags url_flags,
								  enum rspamd_url_flags other_flags,
								  uint16_t *cur_url_order)
{
	struct rspamd_message_content_url_cbd cbd = {.task = task, .part = part, .only_new = TRUE, .url_flags = url_flags | other_flags};
	GByteArray in, *utf;
	GPtrArray *newlines = NULL;
	rspamd_ftok_t text;

	in.data = (uint8_t *) part->parsed_data.begin;
	in.len = part->parsed_data.len;
	utf = g_byte_array_new();
	rspamd_mempool_add_destructor(task->task_pool,
								  (rspamd_mempool_destruct_t) g_byte_array_unref, utf);

	if (!rspamd_mime_to_utf8_byte_array(&in, utf, task->task_pool, other)) {
		return;
	}

	text.begin = (const char *) utf->data;
	text.len = utf->len;

	if (html) {
		/* Its links in their order, then the other URLs it finds (displayed ones) */
		khash_t(rspamd_url_hash) *other_urls = kh_init(rspamd_url_hash);
		GPtrArray *other_part_urls = g_ptr_array_new();
		struct rspamd_url *url;
		void *other_html;

		other_html = rspamd_html_process_part_full(task, utf, NULL, other_urls, other_part_urls,
												   task->cfg ? task->cfg->enable_css_parser : true,
												   cur_url_order);

		for (unsigned int i = 0; i < other_part_urls->len; i++) {
			rspamd_message_other_read_url(task, part, g_ptr_array_index(other_part_urls, i), TRUE,
										  other_flags);
		}

		kh_foreach_key(other_urls, url, {
			rspamd_message_other_read_url(task, part, url, FALSE, other_flags);
		});

		kh_destroy(rspamd_url_hash, other_urls);
		g_ptr_array_free(other_part_urls, TRUE);

		if (other_html == NULL || !rspamd_html_get_parsed_content(other_html, &text)) {
			return;
		}

		how = RSPAMD_URL_FIND_STRICT;
	}
	else {
		/* Its lines joined as those of a text part, for links over lines */
		struct rspamd_mime_text_part *lines = rspamd_mempool_alloc0(task->task_pool, sizeof(*lines));

		lines->flags = RSPAMD_MIME_TEXT_PART_FLAG_UTF;
		lines->utf_stripped_content = g_byte_array_sized_new(text.len);
		lines->newlines = g_ptr_array_new();
		rspamd_mempool_add_destructor(task->task_pool,
									  (rspamd_mempool_destruct_t) free_byte_array_callback,
									  lines->utf_stripped_content);
		rspamd_mempool_add_destructor(task->task_pool,
									  (rspamd_mempool_destruct_t) rspamd_ptr_array_free_hard,
									  lines->newlines);
		unsigned int bad_unicode = task->flags & RSPAMD_TASK_FLAG_BAD_UNICODE;

		rspamd_strip_newlines_parse(task, text.begin, text.begin + text.len, lines, NULL);
		/* What a read of junk looks like is not what clients show */
		task->flags = (task->flags & ~RSPAMD_TASK_FLAG_BAD_UNICODE) | bad_unicode;

		for (unsigned int i = 0; i < lines->newlines->len; i++) {
			goffset off = (goffset) g_ptr_array_index(lines->newlines, i);

			g_ptr_array_index(lines->newlines, i) = (gpointer) (lines->utf_stripped_content->data + off);
		}

		text.begin = (const char *) lines->utf_stripped_content->data;
		text.len = lines->utf_stripped_content->len;
		newlines = lines->newlines;
	}

	if (text.len > 0) {
		rspamd_url_find_multiple(task->task_pool, text.begin, text.len, how, newlines,
								 rspamd_message_content_url_callback, &cbd,
								 task->cfg ? task->cfg->lua_state : NULL);
	}
}

/*
 * UTF-16 without a byte order mark is read in the byte order its data looks
 * like, which padding can choose: clients that read it in the other order
 * show the links of that read, which are added as well
 */
static void
rspamd_message_utf16_other_order_urls(struct rspamd_task *task,
									  struct rspamd_mime_part *part,
									  const char *charset, gboolean html,
									  enum rspamd_url_find_type how,
									  enum rspamd_url_flags url_flags,
									  uint16_t *cur_url_order)
{
	const char *other = rspamd_mime_utf16_other_order(charset, part->parsed_data.begin,
													  part->parsed_data.len);

	if (other != NULL) {
		rspamd_message_other_charset_urls(task, part, other, html, how, url_flags, 0,
										  cur_url_order);
	}
}

/*
 * A charset guessed from the data of a part (it declares none, or one that
 * is not known or that its data does not fit) is chosen by the sender of the
 * data. Where a byte that is ASCII may be a part of something else in that
 * charset, text around a link can hide it from this read, while clients that
 * do not guess read the bytes in a single-byte charset and show the link.
 * The links of such a read are added: only those with a scheme, as what is
 * around a name is not the text that the first read has
 */
static void
rspamd_message_guessed_charset_urls(struct rspamd_task *task,
									struct rspamd_mime_part *part,
									struct rspamd_mime_text_part *text_part,
									uint16_t *cur_url_order)
{
	if (!(text_part->flags & RSPAMD_MIME_TEXT_PART_FLAG_CHARSET_GUESSED) ||
		text_part->real_charset == NULL ||
		!rspamd_mime_charset_hides_ascii(text_part->real_charset, task->task_pool)) {
		return;
	}

	rspamd_message_other_charset_urls(task, part, "windows-1252", IS_TEXT_PART_HTML(text_part),
									  RSPAMD_URL_FIND_STRICT, RSPAMD_URL_FLAG_FROM_TEXT,
									  RSPAMD_URL_FLAG_CHARSET_HIDDEN, cur_url_order);
}

void rspamd_message_process(struct rspamd_task *task)
{
	unsigned int i;
	struct rspamd_mime_text_part *p1, *p2;
	double diff, *pdiff;
	unsigned int tw, *ptw, dw;
	struct rspamd_mime_part *part;
	lua_State *L = NULL;
	int content_func_pos = -1, old_top = -1, funcs_top = -1;
	struct rspamd_worker_activity_scope act_scope;

	MESSAGE_FIELD(task, text_words_processed) = FALSE;

	if (task->cfg) {
		L = task->cfg->lua_state;
	}

	rspamd_archives_process(task);

	/* Second pass: fill detected_* for parts not decided during parsing */
	if (L && task->cfg->mime_parser_cfg &&
		rspamd_mime_parser_get_lua_magic_cbref(task->cfg->mime_parser_cfg) != -1) {
		unsigned int j;
		struct rspamd_mime_part *pp;
		int second_pass_old_top = lua_gettop(L);
		PTR_ARRAY_FOREACH(MESSAGE_FIELD(task, parts), j, pp)
		{
			gboolean needs_refine = FALSE;
			if (pp->parsed_data.len > 0) {
				if (pp->detected_type == NULL && pp->detected_ext == NULL) {
					needs_refine = TRUE;
				}
				else if (pp->part_type == RSPAMD_MIME_PART_ARCHIVE) {
					needs_refine = TRUE;
				}
			}

			if (needs_refine) {
				msg_debug_mime("second-pass lua_magic for part #%ud: reason=%s; ext=%s type=%s",
							   pp->part_number,
							   (pp->detected_type == NULL && pp->detected_ext == NULL) ? "undetected" : "archive",
							   pp->detected_ext ? pp->detected_ext : "(nil)",
							   pp->detected_type ? pp->detected_type : "(nil)");
				struct rspamd_mime_part **pmime;
				struct rspamd_task **ptask;
				lua_pushcfunction(L, &rspamd_lua_traceback);
				int err_idx2 = lua_gettop(L);
				lua_rawgeti(L, LUA_REGISTRYINDEX, rspamd_mime_parser_get_lua_magic_cbref(task->cfg->mime_parser_cfg));
				pmime = lua_newuserdata(L, sizeof(struct rspamd_mime_part *));
				rspamd_lua_setclass(L, rspamd_mimepart_classname, -1);
				*pmime = pp;
				ptask = lua_newuserdata(L, sizeof(struct rspamd_task *));
				rspamd_lua_setclass(L, rspamd_task_classname, -1);
				*ptask = task;

				RSPAMD_TASK_STEP_ENTER(&act_scope, task, j, "lua_magic_pass2");
				int magic_rc = lua_pcall(L, 2, 2, err_idx2);
				rspamd_worker_activity_leave(&act_scope);

				if (magic_rc == 0) {
					if (lua_istable(L, -1)) {
						const char *mb;
						const char *old_ext = pp->detected_ext;
						const char *old_type = pp->detected_type;
						if (lua_isstring(L, -2)) {
							pp->detected_ext = rspamd_mempool_strdup(task->task_pool, lua_tostring(L, -2));
						}
						lua_pushstring(L, "ct");
						lua_gettable(L, -2);
						if (lua_isstring(L, -1)) {
							mb = lua_tostring(L, -1);
							if (mb) {
								rspamd_ftok_t srch;
								srch.begin = mb;
								srch.len = strlen(mb);
								pp->detected_ct = rspamd_content_type_parse(srch.begin, srch.len, task->task_pool);
							}
						}
						lua_pop(L, 1);
						lua_pushstring(L, "type");
						lua_gettable(L, -2);
						if (lua_isstring(L, -1)) {
							pp->detected_type = rspamd_mempool_strdup(task->task_pool, lua_tostring(L, -1));
						}
						lua_pop(L, 1);
						lua_pushstring(L, "no_text");
						lua_gettable(L, -2);
						if (lua_isboolean(L, -1) && lua_toboolean(L, -1)) {
							pp->flags |= RSPAMD_MIME_PART_NO_TEXT_EXTRACTION;
						}
						lua_pop(L, 1);
						msg_debug_mime("second-pass result for part #%ud: ext %s->%s, type %s->%s",
									   pp->part_number,
									   old_ext ? old_ext : "(nil)", pp->detected_ext ? pp->detected_ext : "(nil)",
									   old_type ? old_type : "(nil)", pp->detected_type ? pp->detected_type : "(nil)");
					}
				}
				else {
					msg_err_task("second-pass detect type: %s", lua_tostring(L, -1));
				}
				lua_settop(L, second_pass_old_top);
			}
		}
	}

	if (L) {
		old_top = lua_gettop(L);
	}

	/* lua_magic is preloaded by mime parser init; do not require here */

	if (L && rspamd_lua_require_function(L,
										 "lua_content", "maybe_process_mime_part")) {
		content_func_pos = lua_gettop(L);
	}
	else {
		msg_err_task("cannot require lua_content.maybe_process_mime_part");
	}

	if (L) {
		funcs_top = lua_gettop(L);
	}

	GArray *detected_text_parts = g_array_sized_new(FALSE, FALSE, sizeof(struct rspamd_mime_part_text_position), 2);

	PTR_ARRAY_FOREACH(MESSAGE_FIELD(task, parts), i, part)
	{
		/* detected_* are already set by mime_parser; no extra lua_magic call here */

		/* Now detect content */
		if (content_func_pos != -1 && part->parsed_data.len > 0 &&
			(part->part_type == RSPAMD_MIME_PART_UNDEFINED ||
			 part->part_type == RSPAMD_MIME_PART_ARCHIVE)) {
			struct rspamd_mime_part **pmime;
			struct rspamd_task **ptask;

			lua_pushcfunction(L, &rspamd_lua_traceback);
			int err_idx = lua_gettop(L);
			lua_pushvalue(L, content_func_pos);
			pmime = lua_newuserdata(L, sizeof(struct rspamd_mime_part *));
			rspamd_lua_setclass(L, rspamd_mimepart_classname, -1);
			*pmime = part;
			ptask = lua_newuserdata(L, sizeof(struct rspamd_task *));
			rspamd_lua_setclass(L, rspamd_task_classname, -1);
			*ptask = task;
			/*
			 * Text that only looks like a format (e.g. "%PDF-1.4" in a
			 * text/plain part) is read by the content module, but stays text:
			 * taking it over would hide its text
			 */
			lua_pushboolean(L, !!(part->flags & RSPAMD_MIME_PART_TEXT_CONTENT));

			RSPAMD_TASK_STEP_ENTER(&act_scope, task, i, "lua_content");
			int content_rc = lua_pcall(L, 3, 0, err_idx);
			rspamd_worker_activity_leave(&act_scope);

			if (content_rc != 0) {
				msg_err_task("cannot detect content: %s", lua_tostring(L, -1));
			}

			lua_settop(L, funcs_top);
		}

		/* Try to detect image before checking for text */
		RSPAMD_TASK_STEP_ENTER(&act_scope, task, i, "image");
		rspamd_images_process_mime_part_maybe(task, part);
		rspamd_worker_activity_leave(&act_scope);

		if (part->part_type == RSPAMD_MIME_PART_UNDEFINED &&
			!(part->flags & RSPAMD_MIME_PART_NO_TEXT_EXTRACTION)) {
			enum rspamd_message_part_is_text_result res = rspamd_message_part_can_be_parsed_as_text(task, part);

			if (res != RSPAMD_MESSAGE_PART_IS_NOT_TEXT) {
				struct rspamd_mime_part_text_position p = {
					.pos = i,
					.res = res};
				g_array_append_val(detected_text_parts, p);
			}
		}
	}

	uint16_t cur_url_order = 0;
	g_array_sort(detected_text_parts, rspamd_mime_text_part_position_compare_func);
	/* One more iteration to process text parts in a more specific order */
	for (i = 0; i < detected_text_parts->len; i++) {
		part = g_ptr_array_index(MESSAGE_FIELD(task, parts),
								 g_array_index(detected_text_parts, struct rspamd_mime_part_text_position, i).pos);
		rspamd_message_process_text_part_maybe(task, part,
											   g_array_index(detected_text_parts, struct rspamd_mime_part_text_position, i).res, &cur_url_order);
	}

	g_array_free(detected_text_parts, TRUE);

	if (old_top != -1) {
		lua_settop(L, old_top);
	}

	/* Parse urls inside Subject header */
	if (MESSAGE_FIELD(task, subject)) {
		RSPAMD_TASK_STEP_ENTER(&act_scope, task, -1, "subject_urls");
		rspamd_url_find_multiple(task->task_pool, MESSAGE_FIELD(task, subject),
								 strlen(MESSAGE_FIELD(task, subject)),
								 RSPAMD_URL_FIND_STRICT, NULL,
								 rspamd_url_task_subject_callback,
								 task,
								 task->cfg ? task->cfg->lua_state : NULL);
		rspamd_worker_activity_leave(&act_scope);
	}

	/* Calculate average words length and number of short words */
	struct rspamd_mime_text_part *text_part;
	double *var;
	unsigned int total_words = 0;

	PTR_ARRAY_FOREACH(MESSAGE_FIELD(task, text_parts), i, text_part)
	{
		if (!text_part->language) {
			RSPAMD_TASK_STEP_ENTER(&act_scope, task, rspamd_text_part_step_no(text_part), "lang_detect");
			rspamd_mime_part_detect_language(task, text_part);
			rspamd_worker_activity_leave(&act_scope);
		}

		RSPAMD_TASK_STEP_ENTER(&act_scope, task, rspamd_text_part_step_no(text_part), "extract_words");
		rspamd_mime_part_extract_words(task, text_part, TRUE);
		rspamd_worker_activity_leave(&act_scope);

		if (text_part->utf_words.a) {
			total_words += text_part->nwords;
		}
	}

	/* Compute alternative text parts for each text part */
	unsigned int alt_budget = max_alt_search_iterations;

	RSPAMD_TASK_STEP_ENTER(&act_scope, task, -1, "alt_link");
	PTR_ARRAY_FOREACH(MESSAGE_FIELD(task, text_parts), i, text_part)
	{
		if (alt_budget == 0) {
			msg_warn_task("alternative text parts linking limit of %ud iterations "
						  "is reached; %ud of %ud text parts are not linked",
						  max_alt_search_iterations,
						  MESSAGE_FIELD(task, text_parts)->len - i,
						  MESSAGE_FIELD(task, text_parts)->len);
			break;
		}

		text_part->alt_text_part = rspamd_mime_text_part_find_alternative(text_part,
																		  &alt_budget);
	}
	rspamd_worker_activity_leave(&act_scope);

	/* Calculate distance for alternative parts */
	struct rspamd_mime_text_part *html_part = rspamd_message_get_alternative_html_part(task);

	if (html_part) {
		p1 = html_part;
		p2 = html_part->alt_text_part;

		/* alt_text_part already ensures they share a multipart/alternative parent */
		if (!IS_TEXT_PART_EMPTY(p1) && !IS_TEXT_PART_EMPTY(p2) &&
			p1->normalized_hashes && p2->normalized_hashes) {
			/*
			 * We also detect language on one part and propagate it to
			 * another one. Prefer HTML as text part is not displayed normally.
			 */
			struct rspamd_mime_text_part *sel = p1; /* p1 is always HTML here */

			if (sel->language && sel->language[0]) {
				/* Propagate language from HTML to text part */
				if (p2->languages) {
					g_ptr_array_unref(p2->languages);
				}

				p2->language = sel->language;
				p2->languages = g_ptr_array_ref(sel->languages);
			}

			tw = p1->normalized_hashes->len + p2->normalized_hashes->len;

			if (tw > 0) {
				RSPAMD_TASK_STEP_ENTER(&act_scope, task, -1, "alt_distance");
				dw = rspamd_words_levenshtein_distance(task,
													   p1->normalized_hashes,
													   p2->normalized_hashes);
				rspamd_worker_activity_leave(&act_scope);
				diff = dw / (double) tw;

				msg_debug_task(
					"different words: %d, total words: %d, "
					"got diff between parts of %.2f",
					dw, tw,
					diff);

				pdiff = rspamd_mempool_alloc(task->task_pool,
											 sizeof(double));
				*pdiff = diff;
				rspamd_mempool_set_variable(task->task_pool,
											"parts_distance",
											pdiff,
											NULL);
				ptw = rspamd_mempool_alloc(task->task_pool,
										   sizeof(int));
				*ptw = tw;
				rspamd_mempool_set_variable(task->task_pool,
											"total_words",
											ptw,
											NULL);
			}
		}
		else {
			/*
			 * Handle cases where parts differ significantly:
			 * - One part is empty, another is not
			 * - One part has words, another has none (but isn't empty)
			 * In both cases, treat as 100% difference
			 */
			gboolean p1_has_words = p1->normalized_hashes &&
									p1->normalized_hashes->len > 0;
			gboolean p2_has_words = p2->normalized_hashes &&
									p2->normalized_hashes->len > 0;

			if (p1_has_words != p2_has_words) {
				struct rspamd_mime_text_part *non_empty =
					p1_has_words ? p1 : p2;

				tw = non_empty->normalized_hashes->len;

				msg_debug_task(
					"one part has no words, another has %d words, "
					"got diff between parts of 1.0",
					tw);

				pdiff = rspamd_mempool_alloc(task->task_pool,
											 sizeof(double));
				*pdiff = 1.0;
				rspamd_mempool_set_variable(task->task_pool,
											"parts_distance",
											pdiff,
											NULL);
				ptw = rspamd_mempool_alloc(task->task_pool,
										   sizeof(int));
				*ptw = tw;
				rspamd_mempool_set_variable(task->task_pool,
											"total_words",
											ptw,
											NULL);
			}
		}
	}

	if (total_words > 0) {
		var = rspamd_mempool_get_variable(task->task_pool,
										  RSPAMD_MEMPOOL_AVG_WORDS_LEN);

		if (var) {
			*var /= (double) total_words;
		}

		var = rspamd_mempool_get_variable(task->task_pool,
										  RSPAMD_MEMPOOL_SHORT_WORDS_CNT);

		if (var) {
			*var /= (double) total_words;
		}
	}

	MESSAGE_FIELD(task, text_words_processed) = TRUE;

	RSPAMD_TASK_STEP_ENTER(&act_scope, task, -1, "images_link");
	rspamd_images_link(task);
	rspamd_worker_activity_leave(&act_scope);

	/*
	 * Parts read as a file that clients show as text: their links, after
	 * those of the text parts, which come first when there are too many.
	 * Not an image that the HTML shows by its Content-ID
	 */
	PTR_ARRAY_FOREACH(MESSAGE_FIELD(task, parts), i, part)
	{
		if ((part->flags & RSPAMD_MIME_PART_SHOWN_AS_TEXT) && part->parsed_data.len > 0 &&
			part->part_type != RSPAMD_MIME_PART_TEXT &&
			part->part_type != RSPAMD_MIME_PART_MESSAGE &&
			part->part_type != RSPAMD_MIME_PART_MULTIPART &&
			!(part->part_type == RSPAMD_MIME_PART_IMAGE && part->specific.img &&
			  part->specific.img->html_image)) {
			struct rspamd_message_content_url_cbd cbd = {.task = task, .part = part, .only_new = FALSE, .url_flags = RSPAMD_URL_FLAG_CONTENT};
			const char *text = part->parsed_data.begin, *charset = NULL;
			gsize text_len = part->parsed_data.len;

			RSPAMD_TASK_STEP_ENTER(&act_scope, task, i, "file_urls");

			if (part->ct && part->ct->charset.len > 0) {
				/*
				 * Clients decode UTF-16 as it declares, which hides all ASCII
				 * from a read of the bytes. Other charsets keep ASCII, and the
				 * bytes are read as they are: a label clients do not know
				 * (utf-32, EBCDIC) turns the data into junk once converted
				 */
				charset = rspamd_mime_detect_charset(&part->ct->charset, task->task_pool);

				if (charset != NULL && g_ascii_strncasecmp(charset, "UTF-16", sizeof("UTF-16") - 1) == 0) {
					GByteArray in = {.data = (uint8_t *) part->parsed_data.begin,
									 .len = part->parsed_data.len};
					GByteArray *utf = g_byte_array_new();

					rspamd_mempool_add_destructor(task->task_pool,
												  (rspamd_mempool_destruct_t) g_byte_array_unref, utf);

					if (rspamd_mime_to_utf8_byte_array(&in, utf, task->task_pool, charset)) {
						text = (const char *) utf->data;
						text_len = utf->len;
					}
				}
			}

			if (part->ct && !(part->ct->flags & RSPAMD_CONTENT_TYPE_MISSING) &&
				rspamd_ftok_cstr_equal(&part->ct->type, "text", TRUE) &&
				rspamd_ftok_cstr_equal(&part->ct->subtype, "html", TRUE)) {
				/*
				 * Clients show text/html as HTML whatever bytes it holds: it is
				 * read as an HTML part, its links as browsers read them
				 * (entities, base) and its text, with the same counts
				 */
				GByteArray html_in = {.data = (uint8_t *) text, .len = text_len};
				rspamd_ftok_t html_text;
				void *html = rspamd_html_process_part_full(task, &html_in, NULL,
														   MESSAGE_FIELD(task, urls), part->urls,
														   task->cfg ? task->cfg->enable_css_parser : true,
														   &cur_url_order);

				if (html && rspamd_html_get_parsed_content(html, &html_text) && html_text.len > 0) {
					rspamd_url_find_multiple(task->task_pool, html_text.begin, html_text.len,
											 RSPAMD_URL_FIND_STRICT, NULL,
											 rspamd_message_content_url_callback, &cbd,
											 task->cfg ? task->cfg->lua_state : NULL);
				}

				if (text != part->parsed_data.begin) {
					rspamd_message_utf16_other_order_urls(task, part, charset, TRUE,
														  RSPAMD_URL_FIND_STRICT, RSPAMD_URL_FLAG_CONTENT,
														  &cur_url_order);
				}

				rspamd_worker_activity_leave(&act_scope);
				continue;
			}

			if (text != part->parsed_data.begin) {
				rspamd_url_find_multiple(task->task_pool, text, text_len, RSPAMD_URL_FIND_STRICT, NULL,
										 rspamd_message_content_url_callback, &cbd,
										 task->cfg ? task->cfg->lua_state : NULL);
				rspamd_message_utf16_other_order_urls(task, part, charset, FALSE,
													  RSPAMD_URL_FIND_STRICT, RSPAMD_URL_FLAG_CONTENT,
													  &cur_url_order);
				/* The bytes as they are, for what the charset does not show */
				cbd.only_new = TRUE;
			}

			rspamd_url_find_multiple(task->task_pool, part->parsed_data.begin, part->parsed_data.len,
									 RSPAMD_URL_FIND_STRICT, NULL,
									 rspamd_message_content_url_callback, &cbd,
									 task->cfg ? task->cfg->lua_state : NULL);
			rspamd_worker_activity_leave(&act_scope);
		}
	}

	RSPAMD_TASK_STEP_ENTER(&act_scope, task, -1, "meta_words");
	rspamd_tokenize_meta_words(task);
	rspamd_worker_activity_leave(&act_scope);
}


struct rspamd_message *
rspamd_message_ref(struct rspamd_message *msg)
{
	REF_RETAIN(msg);

	return msg;
}

void rspamd_message_unref(struct rspamd_message *msg)
{
	if (msg) {
		REF_RELEASE(msg);
	}
}

void rspamd_message_update_digest(struct rspamd_message *msg,
								  const void *input, gsize len)
{
	uint64_t n[2];
	/* Sanity */
	G_STATIC_ASSERT(sizeof(n) == sizeof(msg->digest));

	memcpy(n, msg->digest, sizeof(msg->digest));
	n[0] = t1ha2_atonce128(&n[1], input, len, n[0]);
	memcpy(msg->digest, n, sizeof(msg->digest));
}
