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
#include "http_message.h"
#include "http_connection.h"
#include "http_private.h"
#include "libutil/printf.h"
#include "libserver/logger.h"
#include "utlist.h"
#include "unix-std.h"

struct rspamd_http_message *
rspamd_http_new_message(enum rspamd_http_message_type type)
{
	struct rspamd_http_message *new;

	new = g_malloc0(sizeof(struct rspamd_http_message));

	if (type == HTTP_REQUEST) {
		new->url = rspamd_fstring_new();
	}
	else {
		new->url = NULL;
		new->code = 200;
	}

	new->port = 80;
	new->type = type;
	new->method = HTTP_INVALID;
	new->headers = kh_init(rspamd_http_headers_hash);
	/*
	 * `shm_fd` lives past the pointer that `normal` shares the union with, so
	 * initialising it here is safe for both storage kinds. It must never be
	 * left as a valid looking zero: a message can be flagged as shared before
	 * a segment is actually created for it, and the cleanup would then close a
	 * completely unrelated descriptor 0.
	 */
	new->body_buf.c.shared.shm_fd = -1;

	REF_INIT_RETAIN(new, rspamd_http_message_free);

	return new;
}

struct rspamd_http_message *
rspamd_http_message_from_url(const char *url)
{
	struct http_parser_url pu;
	struct rspamd_http_message *msg;
	const char *host, *path;
	size_t pathlen, urllen;
	unsigned int flags = 0;

	if (url == NULL) {
		return NULL;
	}

	urllen = strlen(url);
	memset(&pu, 0, sizeof(pu));

	if (http_parser_parse_url(url, urllen, FALSE, &pu) != 0) {
		msg_warn("cannot parse URL: %s", url);
		return NULL;
	}

	if ((pu.field_set & (1 << UF_HOST)) == 0) {
		msg_warn("no host argument in URL: %s", url);
		return NULL;
	}

	if ((pu.field_set & (1 << UF_SCHEMA))) {
		if (pu.field_data[UF_SCHEMA].len == sizeof("https") - 1 &&
			memcmp(url + pu.field_data[UF_SCHEMA].off, "https", 5) == 0) {
			flags |= RSPAMD_HTTP_FLAG_WANT_SSL;
		}
	}

	if ((pu.field_set & (1 << UF_PATH)) == 0) {
		path = "/";
		pathlen = 1;
	}
	else {
		path = url + pu.field_data[UF_PATH].off;
		pathlen = pu.field_data[UF_PATH].len;

		if (path > url && *(path - 1) == '/') {
			path--;
			pathlen++;
		}


		/* Include query if needed */
		if ((pu.field_set & (1 << UF_QUERY)) != 0) {
			/* Include both ? and query */
			pathlen += pu.field_data[UF_QUERY].len + 1;
		}

		/* Do not include fragment here! */
	}

	msg = rspamd_http_new_message(HTTP_REQUEST);
	host = url + pu.field_data[UF_HOST].off;
	msg->flags = flags;

	if ((pu.field_set & (1 << UF_PORT)) != 0) {
		msg->port = pu.port;
	}
	else {
		/* XXX: magic constant */
		if (flags & RSPAMD_HTTP_FLAG_WANT_SSL) {
			msg->port = 443;
		}
		else {
			msg->port = 80;
		}
	}

	msg->host = g_string_new_len(host, pu.field_data[UF_HOST].len);
	msg->url = rspamd_fstring_append(msg->url, path, pathlen);

	if ((pu.field_set & (1 << UF_PATH)) == 0 &&
		(pu.field_set & (1 << UF_QUERY)) != 0) {
		/*
		 * URL has a query but no path (e.g. http://host?a=b): the default
		 * path "/" was used above, which is a literal not pointing into the
		 * query, so the query was not included. Append "?<query>" explicitly,
		 * otherwise the request-target would be just "/" and the query string
		 * would be silently dropped.
		 */
		msg->url = rspamd_fstring_append(msg->url, "?", 1);
		msg->url = rspamd_fstring_append(msg->url,
										 url + pu.field_data[UF_QUERY].off,
										 pu.field_data[UF_QUERY].len);
	}

	REF_INIT_RETAIN(msg, rspamd_http_message_free);

	return msg;
}

const char *
rspamd_http_message_get_body(struct rspamd_http_message *msg,
							 gsize *blen)
{
	const char *ret = NULL;

	if (msg->body_buf.len > 0) {
		ret = msg->body_buf.begin;
	}

	if (blen) {
		*blen = msg->body_buf.len;
	}

	return ret;
}

static void
rspamd_http_shname_dtor(void *p)
{
	struct rspamd_storage_shmem *n = p;

#ifdef HAVE_SANE_SHMEM
	shm_unlink(n->shm_name);
#else
	unlink(n->shm_name);
#endif
	g_free(n->shm_name);
	g_free(n);
}

struct rspamd_storage_shmem *
rspamd_http_message_shmem_ref(struct rspamd_http_message *msg)
{
	if ((msg->flags & RSPAMD_HTTP_FLAG_SHMEM) && msg->body_buf.c.shared.name) {
		REF_RETAIN(msg->body_buf.c.shared.name);
		return msg->body_buf.c.shared.name;
	}

	return NULL;
}

unsigned int rspamd_http_message_get_flags(struct rspamd_http_message *msg)
{
	return msg->flags;
}

void rspamd_http_message_shmem_unref(struct rspamd_storage_shmem *p)
{
	REF_RELEASE(p);
}

static struct rspamd_storage_shmem *
rspamd_http_shmem_create(int *fd)
{
	struct rspamd_storage_shmem *name = g_malloc(sizeof(*name));

	REF_INIT_RETAIN(name, rspamd_http_shname_dtor);
#ifdef HAVE_SANE_SHMEM
#if defined(__DragonFly__)
	// DragonFly uses regular files for shm. User rspamd is not allowed to create
	// files in the root.
	name->shm_name = g_strdup("/tmp/rhm.XXXXXXXXXXXXXXXXXXXX");
#else
	name->shm_name = g_strdup("/rhm.XXXXXXXXXXXXXXXXXXXX");
#endif
	*fd = rspamd_shmem_mkstemp(name->shm_name);
#else
	/* XXX: assume that tempdir is /tmp */
	name->shm_name = g_strdup("/tmp/rhm.XXXXXXXXXXXXXXXXXXXX");
	*fd = mkstemp(name->shm_name);
#endif

	return name;
}

gboolean
rspamd_http_message_set_body(struct rspamd_http_message *msg,
							 const char *data, gsize len)
{
	union _rspamd_storage_u *storage;
	storage = &msg->body_buf.c;

	rspamd_http_message_storage_cleanup(msg);

	if (msg->flags & RSPAMD_HTTP_FLAG_SHMEM) {
		if (len == G_MAXSIZE) {
			/* Unknown length is treated as an empty body */
			len = 0;
		}

		/*
		 * The segment created below is ours and is mapped writable, so the
		 * message is no longer immutable even if the previous body was
		 */
		msg->flags &= ~RSPAMD_HTTP_FLAG_SHMEM_IMMUTABLE;

		storage->shared.name = NULL;
		storage->shared.shm_fd = -1;

		if (msg->flags & RSPAMD_HTTP_FLAG_SHMEM_ANONYMOUS) {
			storage->shared.shm_fd = rspamd_shmem_anonymous("rhm");
		}

		/* Fall back to a named segment if there are no anonymous ones */
		if (storage->shared.shm_fd == -1) {
			storage->shared.name = rspamd_http_shmem_create(&storage->shared.shm_fd);
		}

		if (storage->shared.shm_fd == -1) {
			goto shm_fail;
		}

		if (len != 0) {
			if (ftruncate(storage->shared.shm_fd, len) == -1) {
				goto shm_fail;
			}

			msg->body_buf.str = mmap(NULL, len,
									 PROT_WRITE | PROT_READ, MAP_SHARED,
									 storage->shared.shm_fd, 0);

			if (msg->body_buf.str == MAP_FAILED) {
				goto shm_fail;
			}

			msg->body_buf.begin = msg->body_buf.str;
			msg->body_buf.allocated_len = len;

			if (data != NULL) {
				memcpy(msg->body_buf.str, data, len);
				msg->body_buf.len = len;
			}
		}
		else {
			msg->body_buf.len = 0;
			msg->body_buf.begin = NULL;
			msg->body_buf.str = NULL;
			msg->body_buf.allocated_len = 0;
		}
	}
	else {
		if (len != 0 && len != G_MAXSIZE) {
			if (data == NULL) {
				storage->normal = rspamd_fstring_sized_new(len);
				msg->body_buf.len = 0;
			}
			else {
				storage->normal = rspamd_fstring_new_init(data, len);
				msg->body_buf.len = len;
			}
		}
		else {
			storage->normal = rspamd_fstring_new();
		}

		msg->body_buf.begin = storage->normal->str;
		msg->body_buf.str = storage->normal->str;
		msg->body_buf.allocated_len = storage->normal->allocated;
	}

	msg->flags |= RSPAMD_HTTP_FLAG_HAS_BODY;

	return TRUE;

shm_fail:
	/*
	 * Release the descriptor and the segment we have just created and reset the
	 * body description: `begin` and `allocated_len` must never keep describing
	 * a mapping that we have failed to establish.
	 */
	rspamd_http_message_storage_cleanup(msg);
	msg->flags &= ~RSPAMD_HTTP_FLAG_HAS_BODY;

	return FALSE;
}

gboolean
rspamd_http_message_set_method(struct rspamd_http_message *msg,
							   const char *method)
{
	int i;

	/* Linear search: not very efficient method */
	for (i = 0; i < HTTP_SYMBOLS; i++) {
		if (g_ascii_strcasecmp(method, http_method_str(i)) == 0) {
			msg->method = i;

			return TRUE;
		}
	}

	return FALSE;
}

gboolean
rspamd_http_message_set_body_from_fd(struct rspamd_http_message *msg,
									 int fd)
{
	union _rspamd_storage_u *storage;
	struct stat st;

	rspamd_http_message_storage_cleanup(msg);

	storage = &msg->body_buf.c;
	msg->flags |= RSPAMD_HTTP_FLAG_SHMEM | RSPAMD_HTTP_FLAG_SHMEM_IMMUTABLE;

	/* We do not own the segment, so there is no name to unlink afterwards */
	storage->shared.name = NULL;
	storage->shared.shm_fd = dup(fd);
	msg->body_buf.str = MAP_FAILED;

	if (storage->shared.shm_fd == -1) {
		goto fd_fail;
	}

	if (fstat(storage->shared.shm_fd, &st) == -1) {
		goto fd_fail;
	}

	if (!S_ISREG(st.st_mode) || st.st_size <= 0) {
		/* Nothing that can be mapped: not a regular file or an empty one */
		goto fd_fail;
	}

	/*
	 * The object behind `fd` belongs to the caller and stays mutable: it can be
	 * resized and rewritten while we keep it mapped. Hence `allocated_len`
	 * records the length passed to mmap here (the only length that may ever be
	 * unmapped) and consumers of such a body must snapshot the bytes they need
	 * instead of parsing them in place.
	 */
	msg->body_buf.str = mmap(NULL, st.st_size,
							 PROT_READ, MAP_SHARED,
							 storage->shared.shm_fd, 0);

	if (msg->body_buf.str == MAP_FAILED) {
		goto fd_fail;
	}

	msg->body_buf.begin = msg->body_buf.str;
	msg->body_buf.len = st.st_size;
	msg->body_buf.allocated_len = st.st_size;

	return TRUE;

fd_fail:
	/*
	 * Close the descriptor we have dup'ed and switch the message back to the
	 * ordinary heap storage, so that neither the flags nor the body pointers
	 * describe a shared segment that we do not have
	 */
	rspamd_http_message_drop_shared_body(msg);
	msg->flags &= ~RSPAMD_HTTP_FLAG_HAS_BODY;

	return FALSE;
}

gboolean
rspamd_http_message_set_body_from_fstring_steal(struct rspamd_http_message *msg,
												rspamd_fstring_t *fstr)
{
	union _rspamd_storage_u *storage;

	rspamd_http_message_storage_cleanup(msg);

	storage = &msg->body_buf.c;
	msg->flags &= ~(RSPAMD_HTTP_FLAG_SHMEM | RSPAMD_HTTP_FLAG_SHMEM_IMMUTABLE);

	storage->normal = fstr;
	msg->body_buf.str = fstr->str;
	msg->body_buf.begin = msg->body_buf.str;
	msg->body_buf.len = fstr->len;
	msg->body_buf.allocated_len = fstr->allocated;

	return TRUE;
}

gboolean
rspamd_http_message_set_body_from_fstring_copy(struct rspamd_http_message *msg,
											   const rspamd_fstring_t *fstr)
{
	union _rspamd_storage_u *storage;

	rspamd_http_message_storage_cleanup(msg);

	storage = &msg->body_buf.c;
	msg->flags &= ~(RSPAMD_HTTP_FLAG_SHMEM | RSPAMD_HTTP_FLAG_SHMEM_IMMUTABLE);

	storage->normal = rspamd_fstring_new_init(fstr->str, fstr->len);
	msg->body_buf.str = storage->normal->str;
	msg->body_buf.begin = msg->body_buf.str;
	msg->body_buf.len = storage->normal->len;
	msg->body_buf.allocated_len = storage->normal->allocated;

	return TRUE;
}


gboolean
rspamd_http_message_grow_body(struct rspamd_http_message *msg, gsize len)
{
	union _rspamd_storage_u *storage;
	gsize newlen;

	storage = &msg->body_buf.c;

	if (msg->flags & RSPAMD_HTTP_FLAG_SHMEM) {
		if (msg->flags & RSPAMD_HTTP_FLAG_SHMEM_IMMUTABLE) {
			/*
			 * The segment is not ours: it is mapped read only and resizing it
			 * would affect every other holder of the very same object
			 */
			return FALSE;
		}

		if (storage->shared.shm_fd == -1) {
			return FALSE;
		}

		if (len > G_MAXSIZE - msg->body_buf.len) {
			/* Integer overflow in the requested size */
			return FALSE;
		}

		/*
		 * `allocated_len` is the length that was passed to the mmap which
		 * produced the current mapping. The underlying object can be resized by
		 * any other holder of it, so its current size is unrelated to the size
		 * of our mapping and must never be used to reason about it.
		 */
		if (msg->body_buf.allocated_len < msg->body_buf.len + len) {
			/* Need to grow */
			newlen = rspamd_fstring_suggest_size(msg->body_buf.len,
												 msg->body_buf.allocated_len,
												 len);
			/* Unmap as we need another size of segment */
			if (RSPAMD_HTTP_BODY_IS_MAPPED(msg)) {
				munmap(msg->body_buf.str, msg->body_buf.allocated_len);
			}

			/*
			 * From this point on there is no mapping: nothing may look at
			 * `begin` or `allocated_len` until a new one is established, hence
			 * they are reset before anything that can fail
			 */
			msg->body_buf.str = MAP_FAILED;
			msg->body_buf.begin = NULL;
			msg->body_buf.allocated_len = 0;

			if (ftruncate(storage->shared.shm_fd, newlen) == -1) {
				msg->body_buf.len = 0;

				return FALSE;
			}

			msg->body_buf.str = mmap(NULL, newlen,
									 PROT_WRITE | PROT_READ, MAP_SHARED,
									 storage->shared.shm_fd, 0);
			if (msg->body_buf.str == MAP_FAILED) {
				msg->body_buf.len = 0;

				return FALSE;
			}

			msg->body_buf.begin = msg->body_buf.str;
			msg->body_buf.allocated_len = newlen;
		}
	}
	else {
		storage->normal = rspamd_fstring_grow(storage->normal, len);

		/* Append might cause realloc */
		msg->body_buf.begin = storage->normal->str;
		msg->body_buf.len = storage->normal->len;
		msg->body_buf.str = storage->normal->str;
		msg->body_buf.allocated_len = storage->normal->allocated;
	}

	return TRUE;
}

gboolean
rspamd_http_message_append_body(struct rspamd_http_message *msg,
								const char *data, gsize len)
{
	union _rspamd_storage_u *storage;

	storage = &msg->body_buf.c;

	if (msg->flags & RSPAMD_HTTP_FLAG_SHMEM) {
		if (msg->flags & RSPAMD_HTTP_FLAG_SHMEM_IMMUTABLE) {
			/* Read only mapping of a segment that we do not own */
			return FALSE;
		}

		if (!rspamd_http_message_grow_body(msg, len)) {
			return FALSE;
		}

		if (!RSPAMD_HTTP_BODY_IS_MAPPED(msg) ||
			msg->body_buf.allocated_len < msg->body_buf.len ||
			msg->body_buf.allocated_len - msg->body_buf.len < len) {
			/* Should not happen after a successful grow, but never write out of the mapping */
			return FALSE;
		}

		memcpy(msg->body_buf.str + msg->body_buf.len, data, len);
		msg->body_buf.len += len;
	}
	else {
		storage->normal = rspamd_fstring_append(storage->normal, data, len);

		/* Append might cause realloc */
		msg->body_buf.begin = storage->normal->str;
		msg->body_buf.len = storage->normal->len;
		msg->body_buf.str = storage->normal->str;
		msg->body_buf.allocated_len = storage->normal->allocated;
	}

	return TRUE;
}

void rspamd_http_message_set_body_iov(struct rspamd_http_message *msg,
									  struct iovec *iov, gsize count,
									  gsize total_len)
{
	rspamd_http_message_storage_cleanup(msg);

	msg->body_iov = iov;
	msg->body_iov_count = count;
	msg->body_buf.len = total_len;
	msg->body_buf.begin = NULL;
	msg->body_buf.str = NULL;
	msg->body_buf.allocated_len = 0;
	msg->flags |= RSPAMD_HTTP_FLAG_HAS_BODY;
}

void rspamd_http_message_storage_cleanup(struct rspamd_http_message *msg)
{
	union _rspamd_storage_u *storage;

	/* Free piecewise body iov if present */
	if (msg->body_iov) {
		g_free(msg->body_iov);
		msg->body_iov = NULL;
		msg->body_iov_count = 0;
	}

	if (msg->flags & RSPAMD_HTTP_FLAG_SHMEM) {
		storage = &msg->body_buf.c;

		/*
		 * Unmap exactly what has been mapped: `allocated_len` is the length
		 * that was passed to mmap. The underlying object may have been resized
		 * by any other holder of it since then, so its current size is not the
		 * length of our mapping. The mapping is also independent of the
		 * descriptor, hence it is released even if the fd is gone already.
		 */
		if (RSPAMD_HTTP_BODY_IS_MAPPED(msg)) {
			munmap(msg->body_buf.str, msg->body_buf.allocated_len);
		}

		if (storage->shared.shm_fd >= 0) {
			close(storage->shared.shm_fd);
		}

		if (storage->shared.name != NULL) {
			REF_RELEASE(storage->shared.name);
		}

		/*
		 * `name` shares the storage with `normal` (it is a union), so it must
		 * be reset unconditionally: leaving a dangling pointer here would make
		 * the next cleanup release it for the second time
		 */
		storage->shared.name = NULL;
		storage->shared.shm_fd = -1;
		msg->body_buf.str = MAP_FAILED;
	}
	else {
		if (msg->body_buf.c.normal) {
			rspamd_fstring_free(msg->body_buf.c.normal);
		}

		msg->body_buf.c.normal = NULL;
		msg->body_buf.str = NULL;
	}

	/*
	 * There is no storage anymore, so nothing may describe one: `begin` would
	 * otherwise dangle into an unmapped or freed range whilst `allocated_len`
	 * would still claim a size for it
	 */
	msg->body_buf.begin = NULL;
	msg->body_buf.len = 0;
	msg->body_buf.allocated_len = 0;
}

void rspamd_http_message_drop_shared_body(struct rspamd_http_message *msg)
{
	if (!(msg->flags & RSPAMD_HTTP_FLAG_SHMEM)) {
		return;
	}

	/* Cleanup whilst the flags still describe the storage we actually have */
	rspamd_http_message_storage_cleanup(msg);

	msg->flags &= ~(RSPAMD_HTTP_FLAG_SHMEM | RSPAMD_HTTP_FLAG_SHMEM_IMMUTABLE);
	msg->body_buf.c.normal = NULL;
	msg->body_buf.begin = NULL;
	msg->body_buf.str = NULL;
	msg->body_buf.len = 0;
	msg->body_buf.allocated_len = 0;
}

void rspamd_http_message_clear_headers(struct rspamd_http_message *msg)
{
	struct rspamd_http_header *hdr, *hcur, *hcurtmp;

	for (khiter_t k = kh_begin(msg->headers); k != kh_end(msg->headers); ++k) {
		if (!kh_exist(msg->headers, k)) {
			continue;
		}

		hdr = kh_value(msg->headers, k);

		DL_FOREACH_SAFE(hdr, hcur, hcurtmp)
		{
			rspamd_fstring_free(hcur->combined);
			g_free(hcur);
		}
	}

	/* The keys point into the headers freed above */
	kh_clear(rspamd_http_headers_hash, msg->headers);
}

void rspamd_http_message_free(struct rspamd_http_message *msg)
{
	rspamd_http_message_clear_headers(msg);

	kh_destroy(rspamd_http_headers_hash, msg->headers);
	rspamd_http_message_storage_cleanup(msg);

	if (msg->url != NULL) {
		rspamd_fstring_free(msg->url);
	}
	if (msg->status != NULL) {
		rspamd_fstring_free(msg->status);
	}
	if (msg->host != NULL) {
		g_string_free(msg->host, TRUE);
	}
	if (msg->peer_key != NULL) {
		rspamd_pubkey_unref(msg->peer_key);
	}

	g_free(msg);
}

void rspamd_http_message_set_peer_key(struct rspamd_http_message *msg,
									  struct rspamd_cryptobox_pubkey *pk)
{
	if (msg->peer_key != NULL) {
		rspamd_pubkey_unref(msg->peer_key);
	}

	if (pk) {
		msg->peer_key = rspamd_pubkey_ref(pk);
	}
	else {
		msg->peer_key = NULL;
	}
}

/*
 * Control bytes in a header value would be refused by the peer's parser
 * (and CR/LF would inject headers), so they are replaced by spaces. HT is
 * legal in a value. Space rather than '?': leading blanks are skipped by
 * the peer's parser and structured values (JSON, UCL) stay valid; trailing
 * blanks are kept.
 */
static void
rspamd_http_header_neutralise_value(struct rspamd_http_header *hdr)
{
	char *p = (char *) hdr->value.begin;
	char *end = p + hdr->value.len;

	for (; p < end; p++) {
		unsigned char c = (unsigned char) *p;

		if ((c < 0x20 && c != '\t') || c == 0x7f) {
			*p = ' ';
		}
	}
}

void rspamd_http_message_add_header_len(struct rspamd_http_message *msg,
										const char *name,
										const char *value,
										gsize len)
{
	struct rspamd_http_header *hdr, *found;
	unsigned int nlen, vlen;
	khiter_t k;
	int r;

	if (msg != NULL && name != NULL && value != NULL) {
		hdr = g_malloc0(sizeof(struct rspamd_http_header));
		nlen = strlen(name);
		vlen = len;

		if (g_ascii_strcasecmp(name, "host") == 0) {
			msg->flags |= RSPAMD_HTTP_FLAG_HAS_HOST_HEADER;
		}
		else if (g_ascii_strcasecmp(name, "connection") == 0) {
			msg->flags |= RSPAMD_HTTP_FLAG_HAS_CONNECTION_HEADER;
		}

		hdr->combined = rspamd_fstring_sized_new(nlen + vlen + 4);
		rspamd_printf_fstring(&hdr->combined, "%s: %*s\r\n", name, (int) vlen,
							  value);
		hdr->name.begin = hdr->combined->str;
		hdr->name.len = nlen;
		hdr->value.begin = hdr->combined->str + nlen + 2;
		hdr->value.len = vlen;
		rspamd_http_header_neutralise_value(hdr);
		hdr->order = msg->header_cnt++;

		k = kh_put(rspamd_http_headers_hash, msg->headers, &hdr->name,
				   &r);

		if (r != 0) {
			kh_value(msg->headers, k) = hdr;
			found = NULL;
		}
		else {
			found = kh_value(msg->headers, k);
		}

		DL_APPEND(found, hdr);
	}
}

void rspamd_http_message_add_header(struct rspamd_http_message *msg,
									const char *name,
									const char *value)
{
	if (value) {
		rspamd_http_message_add_header_len(msg, name, value, strlen(value));
	}
}

void rspamd_http_message_add_header_fstr(struct rspamd_http_message *msg,
										 const char *name,
										 rspamd_fstring_t *value)
{
	struct rspamd_http_header *hdr, *found = NULL;
	unsigned int nlen, vlen;
	khiter_t k;
	int r;

	if (msg != NULL && name != NULL && value != NULL) {
		hdr = g_malloc0(sizeof(struct rspamd_http_header));
		nlen = strlen(name);
		vlen = value->len;
		hdr->combined = rspamd_fstring_sized_new(nlen + vlen + 4);
		rspamd_printf_fstring(&hdr->combined, "%s: %V\r\n", name, value);
		hdr->name.begin = hdr->combined->str;
		hdr->name.len = nlen;
		hdr->value.begin = hdr->combined->str + nlen + 2;
		hdr->value.len = vlen;
		rspamd_http_header_neutralise_value(hdr);
		hdr->order = msg->header_cnt++;

		k = kh_put(rspamd_http_headers_hash, msg->headers, &hdr->name,
				   &r);

		if (r != 0) {
			kh_value(msg->headers, k) = hdr;
			found = NULL;
		}
		else {
			found = kh_value(msg->headers, k);
		}

		DL_APPEND(found, hdr);
	}
}

const rspamd_ftok_t *
rspamd_http_message_find_header(struct rspamd_http_message *msg,
								const char *name)
{
	const rspamd_ftok_t *res = NULL;
	rspamd_ftok_t srch;
	unsigned int slen = strlen(name);
	khiter_t k;

	if (msg != NULL) {
		srch.begin = name;
		srch.len = slen;

		k = kh_get(rspamd_http_headers_hash, msg->headers, &srch);

		if (k != kh_end(msg->headers)) {
			res = &(kh_value(msg->headers, k)->value);
		}
	}

	return res;
}

GPtrArray *
rspamd_http_message_find_header_multiple(
	struct rspamd_http_message *msg,
	const char *name)
{
	GPtrArray *res = NULL;
	struct rspamd_http_header *hdr, *cur;
	rspamd_ftok_t srch;
	khiter_t k;
	unsigned int cnt = 0;

	unsigned int slen = strlen(name);

	if (msg != NULL) {
		srch.begin = name;
		srch.len = slen;

		k = kh_get(rspamd_http_headers_hash, msg->headers, &srch);

		if (k != kh_end(msg->headers)) {
			hdr = kh_value(msg->headers, k);

			LL_COUNT(hdr, cur, cnt);
			res = g_ptr_array_sized_new(cnt);

			LL_FOREACH(hdr, cur)
			{
				g_ptr_array_add(res, &cur->value);
			}
		}
	}


	return res;
}


gboolean
rspamd_http_message_remove_header(struct rspamd_http_message *msg,
								  const char *name)
{
	struct rspamd_http_header *hdr, *hcur, *hcurtmp;
	gboolean res = FALSE;
	unsigned int slen = strlen(name);
	rspamd_ftok_t srch;
	khiter_t k;

	if (msg != NULL) {
		srch.begin = name;
		srch.len = slen;

		k = kh_get(rspamd_http_headers_hash, msg->headers, &srch);

		if (k != kh_end(msg->headers)) {
			hdr = kh_value(msg->headers, k);
			kh_del(rspamd_http_headers_hash, msg->headers, k);
			res = TRUE;

			DL_FOREACH_SAFE(hdr, hcur, hcurtmp)
			{
				rspamd_fstring_free(hcur->combined);
				g_free(hcur);
			}
		}
	}

	return res;
}

const char *
rspamd_http_message_get_http_host(struct rspamd_http_message *msg,
								  gsize *hostlen)
{
	if (msg->flags & RSPAMD_HTTP_FLAG_HAS_HOST_HEADER) {
		rspamd_ftok_t srch;

		RSPAMD_FTOK_ASSIGN(&srch, "Host");

		khiter_t k = kh_get(rspamd_http_headers_hash, msg->headers, &srch);

		if (k != kh_end(msg->headers)) {
			*hostlen = (kh_value(msg->headers, k)->value).len;
			return (kh_value(msg->headers, k)->value).begin;
		}
		else if (msg->host) {
			*hostlen = msg->host->len;
			return msg->host->str;
		}
	}
	else {
		if (msg->host) {
			*hostlen = msg->host->len;
			return msg->host->str;
		}
	}

	return NULL;
}

bool rspamd_http_message_is_standard_port(struct rspamd_http_message *msg)
{
	if (msg->flags & RSPAMD_HTTP_FLAG_WANT_SSL) {
		return msg->port == 443;
	}

	return msg->port == 80;
}

const char *rspamd_http_message_get_url(struct rspamd_http_message *msg, gsize *len)
{
	if (msg->url) {
		*len = msg->url->len;
		return msg->url->str;
	}

	return NULL;
}
