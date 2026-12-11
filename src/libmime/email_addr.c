/*-
 * Copyright 2016 Vsevolod Stakhov
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "config.h"
#include "email_addr.h"
#include "message.h"
#include "printf.h"
#include "smtp_parsers.h"

static void
rspamd_email_address_unescape(struct rspamd_email_address *addr)
{
	const char *h, *end;
	char *t, *d;

	if (addr->user_len == 0) {
		return;
	}

	d = g_malloc(addr->user_len);
	t = d;
	h = addr->user;
	end = h + addr->user_len;

	while (h < end) {
		if (*h == '\\' && h + 1 < end) {
			h++;
		}
		*t++ = *h++;
	}

	addr->user = d;
	addr->user_len = t - d;
	addr->flags |= RSPAMD_EMAIL_ADDR_USER_ALLOCATED;
}

struct rspamd_email_address *
rspamd_email_address_from_smtp(const char *str, unsigned int len)
{
	struct rspamd_email_address addr, *ret;
	gsize nlen;

	if (str == NULL || len == 0) {
		return NULL;
	}

	rspamd_smtp_addr_parse(str, len, &addr);

	if (addr.flags & RSPAMD_EMAIL_ADDR_VALID) {
		ret = g_malloc(sizeof(*ret));
		memcpy(ret, &addr, sizeof(addr));

		if ((ret->flags & RSPAMD_EMAIL_ADDR_QUOTED) && ret->addr[0] == '"') {
			if (ret->flags & RSPAMD_EMAIL_ADDR_HAS_BACKSLASH) {
				/* We also need to unquote user */
				rspamd_email_address_unescape(ret);
			}

			/* We need to unquote addr */
			nlen = ret->domain_len + ret->user_len + 2;
			ret->addr = g_malloc(nlen + 1);
			ret->addr_len = rspamd_snprintf((char *) ret->addr, nlen, "%*s@%*s",
											(int) ret->user_len, ret->user,
											(int) ret->domain_len, ret->domain);
			ret->flags |= RSPAMD_EMAIL_ADDR_ADDR_ALLOCATED;
		}

		return ret;
	}

	return NULL;
}

void rspamd_email_address_free(struct rspamd_email_address *addr)
{
	if (addr) {
		if (addr->flags & RSPAMD_EMAIL_ADDR_ADDR_ALLOCATED) {
			g_free((void *) addr->addr);
		}

		if (addr->flags & RSPAMD_EMAIL_ADDR_USER_ALLOCATED) {
			g_free((void *) addr->user);
		}

		g_free(addr);
	}
}

static inline void
rspamd_email_address_add(rspamd_mempool_t *pool,
						 GPtrArray *ar,
						 struct rspamd_email_address *addr,
						 GString *name)
{
	struct rspamd_email_address *elt;
	unsigned int nlen;

	elt = g_malloc0(sizeof(*elt));
	rspamd_mempool_notify_alloc(pool, sizeof(*elt));

	if (addr != NULL) {
		memcpy(elt, addr, sizeof(*addr));
	}
	else {
		elt->addr = "";
		elt->domain = "";
		elt->raw = "<>";
		elt->raw_len = 2;
		elt->user = "";
		elt->flags |= RSPAMD_EMAIL_ADDR_EMPTY;
	}

	if ((elt->flags & RSPAMD_EMAIL_ADDR_QUOTED) && elt->addr[0] == '"') {
		if (elt->flags & RSPAMD_EMAIL_ADDR_HAS_BACKSLASH) {
			/* We also need to unquote user */
			rspamd_email_address_unescape(elt);
		}

		/* We need to unquote addr */
		nlen = elt->domain_len + elt->user_len + 2;
		elt->addr = g_malloc(nlen + 1);
		rspamd_mempool_notify_alloc(pool, nlen + 1);
		elt->addr_len = rspamd_snprintf((char *) elt->addr, nlen, "%*s@%*s",
										(int) elt->user_len, elt->user,
										(int) elt->domain_len, elt->domain);
		elt->flags |= RSPAMD_EMAIL_ADDR_ADDR_ALLOCATED;
	}

	if (name->len > 0) {
		rspamd_gstring_strip(name, " \t\v");
		elt->name = rspamd_mime_header_decode(pool, name->str, name->len, NULL);
	}

	rspamd_mempool_notify_alloc(pool, name->len);
	g_ptr_array_add(ar, elt);
}

/*
 * Tries to parse an email address that doesn't conform RFC
 */
static gboolean
rspamd_email_address_parse_heuristic(const char *data, size_t len,
									 struct rspamd_email_address *addr)
{
	const char *p = data, *at = NULL, *end = data + len;
	gboolean ret = FALSE;

	memset(addr, 0, sizeof(*addr));

	if (*p == '<' && len > 1) {
		/* Angled address */
		addr->addr_len = rspamd_memcspn(p + 1, len - 1, ">", 1);
		addr->addr = p + 1;
		addr->raw = p;
		addr->raw_len = len;
		ret = TRUE;

		p = p + 1;
		len = addr->addr_len;
		end = p + len;
	}
	else if (len > 0) {
		addr->addr = p;
		addr->addr_len = len;
		addr->raw = p;
		addr->raw_len = len;
		ret = TRUE;
	}

	if (ret) {
		at = rspamd_memrchr(p, '@', len);

		if (at != NULL && at + 1 < end) {
			addr->domain = at + 1;
			addr->domain_len = end - (at + 1);
			addr->user = p;
			addr->user_len = at - p;
		}

		if (rspamd_str_has_8bit(p, len)) {
			addr->flags |= RSPAMD_EMAIL_ADDR_HAS_8BIT;
		}
	}

	return ret;
}

/*
 * RFC 5322 allows CFWS around `@' in an addr-spec: `alice @ example.com'.
 * Comments are already stripped, so drop the spaces next to the last unquoted
 * `@', the one that separates the domain. Other ones (e.g. in an obsolete
 * route) are left alone, such an address stays as invalid as it was.
 * Returns the input itself if there is nothing to do, a pool copy otherwise.
 */
static const char *
rspamd_email_address_squeeze_at(rspamd_mempool_t *pool, const char *start,
								gsize *plen)
{
	const char *p, *end = start + *plen, *at = NULL, *before, *after;
	gboolean in_quote = FALSE;
	char *res;

	for (p = start; p < end; p++) {
		if (*p == '\\') {
			p++;
		}
		else if (*p == '"') {
			in_quote = !in_quote;
		}
		else if (*p == '@' && !in_quote) {
			at = p;
		}
	}

	if (at == NULL) {
		return start;
	}

	before = at;
	after = at + 1;

	while (before > start && g_ascii_isspace(before[-1])) {
		before--;
	}

	while (after < end && g_ascii_isspace(*after)) {
		after++;
	}

	if (before == at && after == at + 1) {
		return start;
	}

	if (before == start || after == end) {
		/* No local part or no domain, nothing to join */
		return start;
	}

	res = rspamd_mempool_alloc(pool, *plen + 1);
	memcpy(res, start, before - start);
	res[before - start] = '@';
	memcpy(res + (before - start) + 1, after, end - after);
	*plen = (before - start) + 1 + (end - after);
	res[*plen] = '\0';

	return res;
}

/*
 * Whether the quoted string that ends at `quote' is the local part of a bare
 * addr-spec: `"alice"@example.com', or with CFWS around `@' (the comments are
 * stripped already), `"alice" @ example.com'. A quoted string is far more
 * often a display name, and `@' can stand in one: `"Name" @home <a@b.c>'. So
 * with spaces before `@' the mailbox must also end after the domain.
 * The lookahead stops at the next quote, so it never reads a byte twice.
 */
static gboolean
rspamd_email_address_is_quoted_local_part(const char *quote, const char *end)
{
	const char *p = quote + 1, *domain;

	if (p < end && *p == '@') {
		return TRUE;
	}

	while (p < end && g_ascii_isspace(*p)) {
		p++;
	}

	if (p >= end || *p != '@') {
		return FALSE;
	}

	p++;

	while (p < end && g_ascii_isspace(*p)) {
		p++;
	}

	domain = p;

	while (p < end && !g_ascii_isspace(*p) && *p != ',' && *p != ';' &&
		   *p != '<' && *p != '"') {
		p++;
	}

	if (p == domain) {
		return FALSE;
	}

	while (p < end && g_ascii_isspace(*p)) {
		p++;
	}

	return p == end || *p == ',' || *p == ';';
}

static inline int
rspamd_email_address_check_and_add(const char *start, gsize len,
								   GPtrArray *res,
								   rspamd_mempool_t *pool,
								   GString *ns,
								   int max_elements)
{
	struct rspamd_email_address addr;
	/* The address as it is written, which is what `raw' reports */
	const char *raw = start;
	gsize raw_len = len;

	g_assert(res != NULL);

	if (max_elements > 0 && res->len >= max_elements) {
		msg_info_pool_check("reached maximum number of elements %d when adding %v",
							max_elements,
							ns);

		return -1;
	}

	start = rspamd_email_address_squeeze_at(pool, start, &len);

	/* The whole email is likely address */
	memset(&addr, 0, sizeof(addr));
	rspamd_smtp_addr_parse(start, len, &addr);

	if (addr.flags & RSPAMD_EMAIL_ADDR_VALID) {
		addr.raw = raw;
		addr.raw_len = raw_len;
		rspamd_email_address_add(pool, res, &addr, ns);
	}
	else {
		/* Try heuristic */
		if (rspamd_email_address_parse_heuristic(start,
												 len, &addr)) {
			addr.raw = raw;
			addr.raw_len = raw_len;
			rspamd_email_address_add(pool, res, &addr, ns);

			return 1;
		}
		else {
			return 0;
		}
	}

	return 1;
}

GPtrArray *
rspamd_email_address_from_mime(rspamd_mempool_t *pool, const char *hdr,
							   unsigned int len,
							   GPtrArray *src,
							   int max_elements)
{
	GPtrArray *res = src;
	gboolean seen_at = FALSE, seen_obrace = FALSE;

	const char *p = hdr, *end = hdr + len, *c = hdr, *t;
	const char *quote_start = NULL, *quote_scanned = NULL;
	gsize name_before_quote = 0;
	GString *ns, *cpy;
	unsigned int comment_depth;
	enum {
		parse_name = 0,
		parse_quoted,
		parse_addr,
		skip_spaces
	} state = parse_name,
	  next_state = parse_name;

	if (res == NULL) {
		res = g_ptr_array_sized_new(2);
		rspamd_mempool_add_destructor(pool, rspamd_email_address_list_destroy,
									  res);
	}
	else if (max_elements > 0 && res->len >= max_elements) {
		msg_info_pool_check("reached maximum number of elements %d", max_elements);

		return res;
	}

	ns = g_string_sized_new(len);
	cpy = g_string_sized_new(len);

	rspamd_mempool_add_destructor(pool, rspamd_gstring_free_hard, cpy);

	/*
	 * First, we need to remove all comments as they are terrible.
	 * Comments can be nested (RFC 5322 3.2.2), so track the nesting depth and
	 * examine every character exactly once: nothing inside a comment is
	 * special except `(', `)' and a quoted pair, in particular a `"' there
	 * does not start a quoted string.
	 */
	comment_depth = 0;

	while (p < end) {
		if (state == parse_name) {
			if (comment_depth > 0) {
				if (*p == '\\') {
					/* Quoted pair inside a comment, skip the escaped char */
					p++;
				}
				else if (*p == '(') {
					comment_depth++;
				}
				else if (*p == ')') {
					comment_depth--;
				}
			}
			else if (*p == '\\') {
				g_string_append_c(cpy, *p);
				p++;

				if (p < end) {
					g_string_append_c(cpy, *p);
				}
			}
			else if (*p == '(') {
				comment_depth = 1;
			}
			else {
				if (*p == '"') {
					state = parse_quoted;
				}

				/* An unbalanced `)' is not a comment, keep it as is */
				g_string_append_c(cpy, *p);
			}
		}
		else {
			/* Quoted elt */
			if (*p == '\\') {
				g_string_append_c(cpy, *p);
				p++;
			}
			else {
				if (*p == '"') {
					state = parse_name;
				}
			}

			if (p < end) {
				g_string_append_c(cpy, *p);
			}
		}

		p++;
	}

	state = parse_name;

	p = cpy->str;
	c = p;
	end = p + cpy->len;

	while (p < end) {
		switch (state) {
		case parse_name:
			if (*p == '"') {
				/* We need to strip last spaces and update `ns` */
				if (p > c) {
					unsigned int nspaces = 0;

					t = p - 1;

					while (t > c && g_ascii_isspace(*t)) {
						t--;
						nspaces++;
					}

					g_string_append_len(ns, c, t - c + 1);

					if (nspaces > 0) {
						g_string_append_c(ns, ' ');
					}
				}

				quote_start = p;
				name_before_quote = ns->len;
				state = parse_quoted;
				c = p + 1;
			}
			else if (*p == '<') {
				if (p > c) {
					t = p - 1;

					while (t > c && g_ascii_isspace(*t)) {
						t--;
					}

					g_string_append_len(ns, c, t - c + 1);
				}

				c = p;
				state = parse_addr;
			}
			else if (*p == ',' || *p == ';') {
				/*
				 * Semicolon is not an RFC 5322 list separator (it merely
				 * terminates a group construct), but Outlook-style
				 * `;'-separated address lists are pervasive in real mail and
				 * are split by most MTAs, so treat it exactly like a comma;
				 * a `;' inside a quoted string is handled by parse_quoted
				 */
				if (p > c && seen_at) {
					/*
					 * Last token must be the address:
					 * e.g. Some name name@domain.com
					 */
					t = p - 1;

					while (t > c && g_ascii_isspace(*t)) {
						t--;
					}

					int check = rspamd_email_address_check_and_add(c, t - c + 1,
																   res, pool, ns, max_elements);

					if (check == 0 && res->len == 0) {
						/* Insert fake address */
						rspamd_email_address_add(pool, res, NULL, ns);
					}
					else if (check != 1) {
						goto end;
					}

					/* Cleanup for the next use */
					g_string_set_size(ns, 0);
					seen_at = FALSE;
				}

				state = skip_spaces;
				next_state = parse_name;
			}
			else if (*p == '@') {
				seen_at = TRUE;
			}

			p++;
			break;
		case parse_quoted:
			if (*p == '\\') {
				if (p > c) {
					g_string_append_len(ns, c, p - c);
				}

				p++;
				c = p;
			}
			else if (*p == '"') {
				if (rspamd_email_address_is_quoted_local_part(p, end)) {
					/* A bare quoted local part belongs to the mailbox. */
					g_string_truncate(ns, name_before_quote);
					c = quote_start;
					state = parse_name;
					p++;
					break;
				}

				if (p > c) {
					g_string_append_len(ns, c, p - c);
				}

				if (p + 1 < end && g_ascii_isspace(p[1])) {
					g_string_append_c(ns, ' ');
				}

				state = skip_spaces;
				next_state = parse_name;
			}
			else if (*p == '@' && seen_obrace) {
				seen_at = TRUE;
			}
			else if (*p == '<') {
				seen_obrace = TRUE;
			}
			p++;
			break;
		case parse_addr:
			if (*p == '"') {
				/*
				 * A quoted local part can hold any specials including `>',
				 * e.g. <"a>b"@example.com>, so the address does not end
				 * there. Be conservative: skip only a closed quoted string
				 * that is followed by `@', which makes it a local part.
				 *
				 * A quote that a failed lookahead has passed over is an
				 * escaped one, and a lookahead from it would walk the same
				 * bytes to the same end, so it is not repeated: every byte
				 * is looked at once, however many quotes there are.
				 */
				if (quote_scanned == NULL || p >= quote_scanned) {
					const char *q = p + 1;

					while (q < end && *q != '"') {
						if (*q == '\\' && q + 1 < end) {
							q++;
						}

						q++;
					}

					quote_scanned = q;

					if (q < end) {
						const char *at = q + 1;

						while (at < end && g_ascii_isspace(*at)) {
							at++;
						}

						if (at < end && *at == '@') {
							seen_at = TRUE;
							p = at;
						}
					}
				}
			}
			else if (*p == '>') {
				int check = rspamd_email_address_check_and_add(c, p - c + 1,
															   res, pool, ns, max_elements);
				if (check == 0 && res->len == 0) {
					/* Insert a fake address */
					rspamd_email_address_add(pool, res, NULL, ns);
				}
				else if (check != 1) {
					goto end;
				}

				/* Cleanup for the next use */
				g_string_set_size(ns, 0);
				seen_at = FALSE;
				state = skip_spaces;
				next_state = parse_name;
			}
			else if (*p == '@') {
				seen_at = TRUE;
			}
			p++;
			break;
		case skip_spaces:
			if (!g_ascii_isspace(*p)) {
				c = p;
				state = next_state;
			}
			else {
				p++;
			}
			break;
		}
	}

	/* Handle leftover */
	switch (state) {
	case parse_name:
		/* Assume the whole header as name (bad thing) */
		if (p > c) {
			while (p > c && g_ascii_isspace(*p)) {
				p--;
			}

			if (p > c) {
				if (seen_at) {
					/* The whole email is likely address */
					int check = rspamd_email_address_check_and_add(c, p - c,
																   res, pool, ns, max_elements);
					if (check == 0 && res->len == 0) {
						/* Insert a fake address */
						rspamd_email_address_add(pool, res, NULL, ns);
					}
					else if (check != 1) {
						goto end;
					}
				}
				else {
					/* No @ seen */
					g_string_append_len(ns, c, p - c);

					if (res->len == 0) {
						rspamd_email_address_add(pool, res, NULL, ns);
					}
				}
			}
			else if (res->len == 0) {
				rspamd_email_address_add(pool, res, NULL, ns);
			}
		}
		break;
	case parse_addr:
		if (p > c) {
			if (rspamd_email_address_check_and_add(c, p - c,
												   res, pool, ns, max_elements) == 0) {
				if (res->len == 0) {
					rspamd_email_address_add(pool, res, NULL, ns);
				}
			}
		}
		break;
	case parse_quoted:
		/* Unfinished quoted string or a comment */
		/* If we have seen obrace + at, then we still can try to resolve address */
		if (seen_at && seen_obrace) {
			p = rspamd_memrchr(cpy->str, '<', cpy->len);
			g_assert(p != NULL);
			if (rspamd_email_address_check_and_add(p, end - p,
												   res, pool, ns, max_elements) == 0) {
				if (res->len == 0) {
					rspamd_email_address_add(pool, res, NULL, ns);
				}
			}
		}
		break;
	default:
		/* Do nothing */
		break;
	}
end:
	rspamd_mempool_notify_alloc(pool, cpy->len);
	g_string_free(ns, TRUE);

	return res;
}

void rspamd_email_address_list_destroy(gpointer ptr)
{
	GPtrArray *ar = ptr;
	unsigned int i;
	struct rspamd_email_address *addr;

	PTR_ARRAY_FOREACH(ar, i, addr)
	{
		rspamd_email_address_free(addr);
	}

	g_ptr_array_free(ar, TRUE);
}
