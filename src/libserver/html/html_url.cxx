/*-
 * Copyright 2021 Vsevolod Stakhov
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

#include "html_url.hxx"
#include "libutil/str_util.h"
#include "libserver/url.h"
#include "libserver/logger.h"
#include "libutil/cxx/hash_util.hxx"
#include "libutil/cxx/mempool_allowance.hxx"
#include "contrib/ankerl/unordered_dense.h"
#include "rspamd.h"

#include <algorithm>
#include <functional>
#include <string_view>
#include <unicode/idna.h>

namespace rspamd::html {

static const std::size_t max_visible_part_len = 4096; /* Check only this prefix of a link text */
/*
 * How many characters of long displayed texts are read as urls in a message, and
 * how long the prefix is that is read of each of them after that
 */
static const std::size_t max_task_displayed_len = 1024 * 1024;
static const std::size_t short_displayed_len = 256;

static auto
rspamd_url_is_subdomain(std::string_view t1, std::string_view t2) -> bool
{
	const auto *p1 = t1.data() + t1.size() - 1;
	const auto *p2 = t2.data() + t2.size() - 1;

	/* Skip trailing dots */
	while (p1 > t1.data()) {
		if (*p1 != '.') {
			break;
		}

		p1--;
	}

	while (p2 > t2.data()) {
		if (*p2 != '.') {
			break;
		}

		p2--;
	}

	while (p1 > t1.data() && p2 > t2.data()) {
		if (*p1 != *p2) {
			break;
		}

		p1--;
		p2--;
	}

	if (p2 == t2.data()) {
		/* p2 can be subdomain of p1 if *p1 is '.' */
		if (p1 != t1.data() && *(p1 - 1) == '.') {
			return true;
		}
	}
	else if (p1 == t1.data()) {
		if (p2 != t2.data() && *(p2 - 1) == '.') {
			return true;
		}
	}

	return false;
}


static auto
get_icu_idna_instance(void) -> auto
{
	auto uc_err = U_ZERO_ERROR;
	static auto *udn = icu::IDNA::createUTS46Instance(UIDNA_DEFAULT, uc_err);

	return udn;
}

/*
 * The names of a message that were converted from IDNA, so that each is converted
 * once. A name that is not valid is kept as it is
 */
using idna_names_map = ankerl::unordered_dense::map<std::string_view, std::string_view,
													rspamd::smart_str_hash_secure, std::equal_to<>>;

static auto
get_idna_names(rspamd_mempool_t *pool) -> idna_names_map &
{
	static const char names_var[] = "html_idna_names";
	auto *names = static_cast<idna_names_map *>(rspamd_mempool_get_variable(pool, names_var));

	if (names == nullptr) {
		names = new idna_names_map;
		rspamd_mempool_set_variable(pool, names_var, names, [](void *ptr) {
			delete static_cast<idna_names_map *>(ptr);
		});
	}

	return *names;
}

static auto
convert_idna_hostname_maybe(rspamd_mempool_t *pool, struct rspamd_url *url, bool use_tld)
	-> std::string_view
{
	std::string_view ret = use_tld ? std::string_view{rspamd_url_tld_unsafe(url), url->tldlen} : std::string_view{rspamd_url_host_unsafe(url), url->hostlen};

	/* Handle IDN url's */
	if (ret.size() > 4 &&
		rspamd_substring_search_caseless(ret.data(), ret.size(), "xn--", 4) != -1) {

		auto &names = get_idna_names(pool);

		if (auto it = names.find(ret); it != names.end()) {
			return it->second;
		}

		/* The url can be gone before the pool, so the name is copied */
		auto *name_buf = rspamd_mempool_alloc_buffer(pool, ret.size());
		std::copy(ret.begin(), ret.end(), name_buf);
		ret = {name_buf, ret.size()};
		const auto name = ret;

		const auto buf_capacity = ret.size() * 2 + 1;
		auto *idn_hbuf = (char *) rspamd_mempool_alloc(pool, buf_capacity);
		icu::CheckedArrayByteSink byte_sink{idn_hbuf, (int) buf_capacity};

		/* We need to convert it to the normal value first */
		icu::IDNAInfo info;
		auto uc_err = U_ZERO_ERROR;
		auto *udn = get_icu_idna_instance();
		udn->nameToUnicodeUTF8(icu::StringPiece(ret.data(), ret.size()),
							   byte_sink, info, uc_err);

		if (uc_err == U_ZERO_ERROR && !info.hasErrors()) {
			/* idn_hbuf is allocated in mempool, so it is safe to use */
			ret = std::string_view{idn_hbuf, (std::size_t) byte_sink.NumberOfBytesWritten()};
		}
		else {
			msg_err_pool("cannot convert to IDN: %s (0x%xd)",
						 u_errorName(uc_err), info.getErrors());
		}

		names.emplace(name, ret);
	}

	return ret;
};

constexpr auto sv_equals(std::string_view s1, std::string_view s2) -> auto
{
	return (s1.size() == s2.size()) &&
		   std::equal(s1.begin(), s1.end(), s2.begin(), s2.end(),
					  [](const auto c1, const auto c2) {
						  return g_ascii_tolower(c1) == g_ascii_tolower(c2);
					  });
}

constexpr auto
is_transfer_proto(struct rspamd_url *u) -> bool
{
	return (u->protocol & (PROTOCOL_HTTP | PROTOCOL_HTTPS | PROTOCOL_FTP)) != 0;
}

auto html_url_is_phished(rspamd_mempool_t *pool,
						 struct rspamd_url *href_url,
						 std::string_view text_data,
						 lua_State *L) -> std::optional<rspamd_url *>
{
	struct rspamd_url *text_url;
	std::string_view disp_tok, href_tok;
	char *url_str = NULL;

	auto sz = text_data.size();
	const auto *trimmed = rspamd_string_unicode_trim_inplace(text_data.data(), &sz);
	text_data = std::string_view(trimmed, sz);

	/* An url at some offset is not what the whole text shows */
	if (text_data.size() > 4 &&
		rspamd_url_find_at_start(pool, text_data.data(), text_data.size(), &url_str) &&
		url_str != nullptr) {

		text_url = rspamd_mempool_alloc0_type(pool, struct rspamd_url);
		auto rc = rspamd_url_parse(text_url, url_str, strlen(url_str), pool,
								   RSPAMD_URL_PARSE_TEXT, (void *) L);

		if (rc == URI_ERRNO_OK) {
			text_url->flags |= RSPAMD_URL_FLAG_HTML_DISPLAYED;
			href_url->flags |= RSPAMD_URL_FLAG_DISPLAY_URL;

			/* Check for phishing */
			if (is_transfer_proto(text_url) == is_transfer_proto(href_url)) {
				disp_tok = convert_idna_hostname_maybe(pool, text_url, false);
				href_tok = convert_idna_hostname_maybe(pool, href_url, false);

				if (!sv_equals(disp_tok, href_tok) &&
					text_url->tldlen > 0 && href_url->tldlen > 0) {

					/* Apply the same logic for TLD */
					disp_tok = convert_idna_hostname_maybe(pool, text_url, true);
					href_tok = convert_idna_hostname_maybe(pool, href_url, true);

					if (!sv_equals(disp_tok, href_tok)) {
						/* Check if one url is a subdomain for another */

						/* Preserve the mismatch; Lua decides whether a wrapper or
						 * another exception makes it harmless. Query parameters
						 * alone cannot establish the actual destination. */
						if (!rspamd_url_is_subdomain(disp_tok, href_tok)) {
							href_url->flags |= RSPAMD_URL_FLAG_PHISHED;
							text_url->flags |= RSPAMD_URL_FLAG_HTML_DISPLAYED;

							if (href_url->ext == nullptr) {
								href_url->ext = rspamd_mempool_alloc0_type(pool, rspamd_url_ext);
							}
							href_url->ext->linked_url = text_url;
						}
					}
				}
			}

			return text_url;
		}
		else {
			/*
			 * We have found something that looks like an url but it was
			 * not parsed correctly.
			 * Sometimes it means an obfuscation attempt, so we have to check
			 * what's inside of the text
			 */
			gboolean obfuscation_found = FALSE;

			if (text_data.size() > 4 && g_ascii_strncasecmp(text_data.data(), "http", 4) == 0 &&
				rspamd_substring_search(text_data.data(), text_data.size(), "://", 3) != -1) {
				/* Clearly an obfuscation attempt */
				obfuscation_found = TRUE;
			}

			/* The text of a link can be long */
			constexpr const std::size_t max_logged_len = 128;

			msg_info_pool("extract of url '%*s' failed: %s; obfuscation detected: %s",
						  (int) std::min(strlen(url_str), max_logged_len), url_str,
						  rspamd_url_strerror(rc),
						  obfuscation_found ? "yes" : "no");

			if (obfuscation_found) {
				href_url->flags |= RSPAMD_URL_FLAG_PHISHED | RSPAMD_URL_FLAG_OBSCURED;
			}
		}
	}

	return std::nullopt;
}

/* A prefix of a text that does not split a multibyte character */
static auto
html_text_prefix(std::string_view text, std::size_t len) -> std::string_view
{
	if (text.size() <= len) {
		return text;
	}

	while (len > 0 && (text[len] & 0xC0) == 0x80) {
		len--;
	}

	return text.substr(0, len);
}

/*
 * Whether the prefix of a text has all of the authority of the url that it
 * starts with: a host cannot be told from a user name otherwise
 */
static auto
html_has_whole_authority(std::string_view text) -> bool
{
	auto scheme = text.find("://");
	auto start = scheme == std::string_view::npos ? 0 : scheme + 3;

	return text.find_first_of("/\\?# \t\r\n", start) != std::string_view::npos;
}

void html_check_displayed_url(rspamd_mempool_t *pool,
							  GList **exceptions,
							  void *url_set,
							  std::string_view visible_part,
							  goffset href_offset,
							  struct rspamd_url *url,
							  lua_State *L,
							  unsigned int max_urls)
{
	struct rspamd_url *displayed_url = nullptr;
	struct rspamd_url *turl;
	struct rspamd_process_exception *ex;
	unsigned int saved_flags = 0;
	gsize dlen;

	if (visible_part.empty()) {
		/* No displayed url, just some text within <a> tag */
		return;
	}

	/*
	 * An unclosed <a> spans the rest of the part, so N nested links would
	 * each copy and scan the whole tail
	 */
	visible_part = html_text_prefix(visible_part, max_visible_part_len);

	if (url->ext == nullptr) {
		url->ext = rspamd_mempool_alloc0_type(pool, rspamd_url_ext);
	}

	/*
	 * A link that is found many times has one buffer for its text, and an url that is
	 * not tracked (there are too many of them) does not keep the text
	 */
	char untracked_buf[max_visible_part_len + 1];
	auto *visible = url->ext->visible_part;
	auto *buf = untracked_buf;

	if (url_set == nullptr ||
		rspamd_url_set_get(static_cast<khash_t(rspamd_url_hash) *>(url_set), url) == url) {
		const auto needed = visible_part.size() + 1;

		if (visible == nullptr || visible->buf_len < needed) {
			/* The next text of this link can be longer once more */
			const auto buf_len = visible == nullptr ? needed : std::max(needed, std::min(visible->buf_len * 2, sizeof(untracked_buf)));

			visible = static_cast<struct rspamd_url_visible_part *>(
				rspamd_mempool_alloc(pool, sizeof(*visible) + buf_len));
			visible->buf_len = buf_len;
		}

		buf = reinterpret_cast<char *>(visible + 1);
	}
	else {
		visible = nullptr;
	}

	std::copy(visible_part.begin(), visible_part.end(), buf);
	buf[visible_part.size()] = '\0';
	dlen = visible_part.size();

	/* Strip unicode spaces from the start and the end */
	buf = const_cast<char *>(rspamd_string_unicode_trim_inplace(buf, &dlen));

	std::optional<rspamd_url *> maybe_url;
	std::string_view displayed{buf, dlen};
	/* Whether the end of the text is not read, as the message has had too much of it */
	auto is_cut = false;

	if (dlen > short_displayed_len) {
		mempool_allowance allowance{pool, "html_displayed_allowance", max_task_displayed_len};

		if (!allowance.take(dlen)) {
			displayed = html_text_prefix(displayed, short_displayed_len);
			is_cut = true;
		}
	}

	if (!is_cut || html_has_whole_authority(displayed)) {
		maybe_url = html_url_is_phished(pool, url, displayed, L);
	}

	if (maybe_url) {
		url->flags |= saved_flags;
		displayed_url = maybe_url.value();
	}

	if (exceptions && displayed_url != nullptr) {
		ex = rspamd_mempool_alloc_type(pool, struct rspamd_process_exception);
		ex->pos = href_offset;
		ex->len = dlen;
		ex->type = RSPAMD_EXCEPTION_URL;
		ex->ptr = url;

		*exceptions = g_list_prepend(*exceptions, ex);
	}

	/* A part of an url is not an url of the message */
	if (displayed_url && url_set && !is_cut) {
		turl = rspamd_url_set_add_or_return((khash_t(rspamd_url_hash) *) url_set,
											displayed_url, max_urls);

		if (turl != nullptr) {
			/* Here, we assume the following:
			 * if we have a URL in the text part which
			 * is the same as displayed URL in the
			 * HTML part, we assume that it is also
			 * hint only.
			 */
			if (turl->flags & RSPAMD_URL_FLAG_FROM_TEXT) {

				/*
				 * We have the same URL for href and displayed url, so we
				 * know that this url cannot be both target and display (as
				 * it breaks logic in many places), so we do not
				 * propagate html flags
				 */
				if (!(turl->flags & RSPAMD_URL_FLAG_DISPLAY_URL)) {
					turl->flags |= displayed_url->flags;
				}
				turl->flags &= ~RSPAMD_URL_FLAG_FROM_TEXT;
			}

			turl->count++;
		}
		else {
			/* Too many urls in the set; the displayed url is not tracked */
		}
	}

	if (rspamd_unicode_has_long_marks(buf, dlen)) {
		/* The marks stay in the visible part, so the link is told from the others */
		url->flags |= RSPAMD_URL_FLAG_OBSCURED | RSPAMD_URL_FLAG_UNNORMALISED;
	}

	if (visible != nullptr) {
		buf[dlen] = '\0';
		visible->begin = buf;
		visible->len = dlen;
		visible->is_normalised = FALSE;
	}

	url->ext->visible_part = visible;
}

auto html_process_url(rspamd_mempool_t *pool, std::string_view &input, lua_State *L)
	-> std::optional<struct rspamd_url *>
{
	struct rspamd_url *url;
	unsigned int saved_flags = 0;
	int rc;
	const char *s, *prefix = "http://";
	char *d;
	gsize dlen;
	gboolean has_bad_chars = FALSE, no_prefix = FALSE;
	static const char hexdigests[] = "0123456789abcdef";

	auto sz = input.length();
	const auto *trimmed = rspamd_string_unicode_trim_inplace(input.data(), &sz);

	/* Browsers also strip C0 controls around a link: `\x01https://...` works */
	while (sz > 0 && (unsigned char) *trimmed <= 0x20) {
		trimmed++;
		sz--;
	}

	while (sz > 0 && (unsigned char) trimmed[sz - 1] <= 0x20) {
		sz--;
	}

	input = {trimmed, sz};

	const auto *start = input.data();

	/*
	 * Browsers remove tabs and line breaks anywhere in a link before they
	 * read it: `mai<tab>lto:` is `mailto:` and `/<tab>/host` is `//host`.
	 * The link as written stays in `input`
	 */
	auto is_tab_or_newline = [](char c) { return c == '\t' || c == '\n' || c == '\r'; };

	if (std::any_of(input.begin(), input.end(), is_tab_or_newline)) {
		auto *buf = rspamd_mempool_alloc_buffer(pool, sz);
		sz = std::remove_copy_if(input.begin(), input.end(), buf, is_tab_or_newline) - buf;
		start = buf;
	}

	s = start;
	dlen = 0;

	for (auto i = 0; i < sz; i++) {
		if (G_UNLIKELY(((unsigned int) s[i]) < 0x80 && !g_ascii_isgraph(s[i]))) {
			dlen += 3;
		}
		else {
			dlen++;
		}
	}

	if (sz > 2 && (s[0] == '/' || s[0] == '\\') && (s[1] == '/' || s[1] == '\\')) {
		/*
		 * Relative to the scheme, as `\\host` is in browsers too, whatever
		 * follows: `//host/?next=https://...` is not absolute
		 */
		prefix = "http:";
		dlen += sizeof("http:") - 1;
		no_prefix = TRUE;
	}
	else if (rspamd_substring_search(start, sz, "://", 3) == -1) {
		if (sz >= sizeof("mailto:") &&
			(memcmp(start, "mailto:", sizeof("mailto:") - 1) == 0 ||
			 memcmp(start, "tel:", sizeof("tel:") - 1) == 0 ||
			 memcmp(start, "callto:", sizeof("callto:") - 1) == 0)) {
			/* Exclusion, has valid but 'strange' prefix */
		}
		else {
			/*
			 * Guess the missing scheme from the first *structural* character.
			 * `.`, `-`, `_` and `+` are legal both in a hostname and in an
			 * email local part, so they carry no information and must not
			 * terminate the scan: otherwise `user.name@example.com` stops at
			 * the dot, gets an `http://` prefix and the address ends up parsed
			 * as userinfo of a http url (a URL_USER_PASSWORD false positive).
			 * They are only skipped at i != 0, so a leading `.`/`-` (e.g. the
			 * relative href `./page.html`) is still rejected as before.
			 */
			auto benign_seen = false;
			auto structural_seen = false;

			for (auto i = 0; i < sz; i++) {
				if (!((s[i] & 0x80) || g_ascii_isalnum(s[i]))) {
					if (i != 0 && (s[i] == '.' || s[i] == '-' ||
								   s[i] == '_' || s[i] == '+')) {
						/* Ambiguous character, keep looking for a structural one */
						benign_seen = true;
						continue;
					}

					structural_seen = true;

					if (s[i] == '@') {
						/* Likely email prefix */
						/*
						 * mailto: is non-hierarchical (RFC 6068); inject the
						 * bare scheme without // so it canonicalises to the
						 * same string as a parsed mailto: URL and dedups.
						 */
						prefix = "mailto:";
						dlen += sizeof("mailto:") - 1;
						no_prefix = TRUE;
					}
					else if (s[i] == ':' && i != 0) {
						/* Special case */
						no_prefix = FALSE;
					}
					else {
						if (i == 0) {
							/* No valid data */
							return std::nullopt;
						}
						else {
							no_prefix = TRUE;
							dlen += strlen(prefix);
						}
					}

					break;
				}
			}

			if (!structural_seen && benign_seen) {
				/*
				 * Nothing but alnum and ambiguous characters, e.g. the bare
				 * hostname `www.example.com`. Before the skip above, the first
				 * dot took the generic branch, so reproduce it here to keep
				 * the `http://` prefix.
				 */
				no_prefix = TRUE;
				dlen += strlen(prefix);
			}
		}
	}

	/* One more for a slash added after a special scheme */
	auto *decoded = rspamd_mempool_alloc_buffer(pool, dlen + 2);
	d = decoded;

	if (no_prefix) {
		gsize plen = strlen(prefix);
		memcpy(d, prefix, plen);
		d += plen;
	}

	/*
	 * Browsers do not decode the separators in the authority: the host of
	 * http://a.com%2F@b.com/ is b.com, while a decoded slash would make it
	 * a.com. Follow the output to know when it is in the authority.
	 */
	enum {
		url_scheme,
		url_scheme_end,
		url_first_slash,
		url_special_slashes,
		url_authority,
		url_rest,
	} url_part = url_scheme;
	/*
	 * For these schemes the authority follows any number of '/' and '\\',
	 * none included (http:a.com and http:///a.com are a.com), as in browsers
	 * and in rspamd_url_parse
	 */
	auto is_special_scheme = [](std::string_view scheme) {
		for (const auto *special: {"http", "https", "ftp", "ws", "wss"}) {
			if (scheme.size() == strlen(special) &&
				g_ascii_strncasecmp(scheme.data(), special, scheme.size()) == 0) {
				return true;
			}
		}

		return false;
	};
	auto follow_output = [&url_part, &is_special_scheme, decoded](const char *p, const char *end) {
		for (; p < end && url_part != url_rest; p++) {
			auto c = *p;

			switch (url_part) {
			case url_scheme:
				if (c == ':') {
					url_part = is_special_scheme({decoded, (std::size_t) (p - decoded)}) ? url_special_slashes : url_scheme_end;
				}
				else if (!g_ascii_isalnum(c) && c != '+' && c != '-' && c != '.') {
					url_part = url_rest;
				}
				break;
			case url_scheme_end:
				url_part = (c == '/' || c == '\\') ? url_first_slash : url_rest;
				break;
			case url_first_slash:
				url_part = (c == '/' || c == '\\') ? url_authority : url_rest;
				break;
			case url_special_slashes:
				if (c == '/' || c == '\\') {
					break;
				}
				/* The first character of the authority */
				url_part = (c == '?' || c == '#') ? url_rest : url_authority;
				break;
			default:
				if (c == '/' || c == '\\' || c == '?' || c == '#') {
					url_part = url_rest;
				}
				break;
			}
		}
	};

	follow_output(decoded, d);
	/* Slashes after a special scheme so far: `http:/host` is `http://host` */
	auto special_slashes = 0u;

	for (const auto *q = d; q > decoded && (q[-1] == '/' || q[-1] == '\\'); q--) {
		special_slashes++;
	}

	/*
	 * We also need to remove all internal newlines, spaces
	 * and encode unsafe characters
	 * Another obfuscation find in the wild was encoding of the SAFE url characters,
	 * including essential ones
	 */
	for (auto i = 0; i < sz; i++) {
		const auto *emitted = d;

		if (G_UNLIKELY(g_ascii_isspace(s[i]))) {
			continue;
		}
		else if (G_UNLIKELY(((unsigned int) s[i]) < 0x80 && !g_ascii_isgraph(s[i]))) {
			/* URL encode */
			*d++ = '%';
			*d++ = hexdigests[(s[i] >> 4) & 0xf];
			*d++ = hexdigests[s[i] & 0xf];
			has_bad_chars = TRUE;
		}
		else if (G_UNLIKELY(s[i] == '%')) {
			if (i + 2 < sz) {
				auto c1 = s[i + 1];
				auto c2 = s[i + 2];

				if (g_ascii_isxdigit(c1) && g_ascii_isxdigit(c2)) {
					auto codepoint = 0;

					if (c1 >= '0' && c1 <= '9') codepoint = c1 - '0';
					else if (c1 >= 'A' && c1 <= 'F')
						codepoint = c1 - 'A' + 10;
					else if (c1 >= 'a' && c1 <= 'f')
						codepoint = c1 - 'a' + 10;

					codepoint <<= 4;

					if (c2 >= '0' && c2 <= '9') codepoint += c2 - '0';
					else if (c2 >= 'A' && c2 <= 'F')
						codepoint += c2 - 'A' + 10;
					else if (c2 >= 'a' && c2 <= 'f')
						codepoint += c2 - 'a' + 10;

					/* Now check for 'interesting' codepoints */
					if ((url_part == url_authority &&
						 (codepoint == '/' || codepoint == '\\' || codepoint == '?')) ||
						(url_part == url_special_slashes && codepoint == '?')) {
						/*
						 * Data in the authority, keep it encoded. Before its first
						 * character, an encoded slash is still taken as a slash
						 */
						*d++ = s[i];
					}
					else if (codepoint == '@' || codepoint == ':' || codepoint == '|' ||
							 codepoint == '?' || codepoint == '\\' || codepoint == '/') {
						/* Replace it back */
						*d++ = (char) (codepoint & 0xff);
						i += 2;
					}
					else {
						*d++ = s[i];
					}
				}
				else {
					*d++ = s[i];
				}
			}
			else {
				*d++ = s[i];
			}
		}
		else {
			*d++ = s[i];
		}

		if (url_part == url_special_slashes && d > emitted) {
			if (std::all_of(emitted, (const char *) d, [](char c) { return c == '/' || c == '\\'; })) {
				special_slashes += d - emitted;
			}
			else if (special_slashes == 1 && *emitted != '?' && *emitted != '#') {
				/*
				 * The authority after a single slash, which URL parsers do
				 * not read: browsers do, as after two
				 */
				memmove((char *) emitted + 1, emitted, d - emitted);
				*(char *) emitted = '/';
				d++;
				special_slashes++;
			}
		}

		follow_output(emitted, d);
	}

	*d = '\0';
	dlen = d - decoded;

	url = rspamd_mempool_alloc0_type(pool, struct rspamd_url);
	rspamd_url_normalise_propagate_flags(pool, decoded, &dlen, saved_flags);
	rc = rspamd_url_parse(url, decoded, dlen, pool, RSPAMD_URL_PARSE_HREF, (void *) L);

	/* Filter some completely damaged urls */
	if (rc == URI_ERRNO_OK && url->hostlen > 0 &&
		!((url->protocol & PROTOCOL_UNKNOWN))) {
		url->flags |= saved_flags;

		if (has_bad_chars) {
			url->flags |= RSPAMD_URL_FLAG_OBSCURED;
		}

		if (no_prefix) {
			url->flags |= RSPAMD_URL_FLAG_SCHEMALESS;

			if (url->tldlen == 0 || (url->flags & RSPAMD_URL_FLAG_NO_TLD)) {
				/* Ignore urls with both no schema and no tld */
				return std::nullopt;
			}
		}

		/*
		 * Preserve the verbatim (trimmed) href as url->raw so that get_raw()
		 * returns the URL text as it appeared in the message rather than the
		 * partially percent-decoded scratch buffer used for parsing.  Without
		 * this, when the same URL appears in both the HTML and plain-text
		 * parts, the HTML variant wins deduplication (HTML parts are processed
		 * first) and get_raw() would return the decoded form (issue #5986).
		 * The copy lives in the task mempool, matching the URL's lifetime.
		 */
		const auto raw_cap = std::min<gsize>(input.size(), G_MAXUINT16 / 2);
		auto *original_raw = rspamd_mempool_alloc_buffer(pool, raw_cap + 1);
		memcpy(original_raw, trimmed, raw_cap);
		original_raw[raw_cap] = '\0';
		url->raw = original_raw;
		url->rawlen = (uint16_t) raw_cap;
		if (raw_cap < input.size()) {
			url->flags |= RSPAMD_URL_FLAG_TRUNCATED;
		}

		decoded = url->string;

		input = {decoded, url->urllen};

		/* Spaces in href usually mean an attempt to obfuscate URL */
		/* See https://github.com/vstakhov/rspamd/issues/593 */
#if 0
		if (has_spaces) {
			url->flags |= RSPAMD_URL_FLAG_OBSCURED;
		}
#endif

		return url;
	}

	return std::nullopt;
}

}// namespace rspamd::html
