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
#ifndef RSPAMD_MAP_PAYLOAD_H
#define RSPAMD_MAP_PAYLOAD_H

#include "config.h"
#include "libutil/fstring.h"

#ifdef __cplusplus
extern "C" {
#endif

struct rspamd_map_backend;

#define RSPAMD_MAP_SECRETBOX_KEY_LEN 32

enum rspamd_map_payload_error {
	RSPAMD_MAP_PAYLOAD_ERROR_DECRYPT = 0,
	RSPAMD_MAP_PAYLOAD_ERROR_DECOMPRESS,
};

/**
 * Content of a map, zero filled if there is none
 */
struct rspamd_map_payload {
	/* Must not be modified: it is the input itself if that is plain */
	char *data;
	gsize len;
	/* Size before the decompression, if there was any */
	gsize compressed_len;
	gboolean decompressed;
	/* What is owned, private for the functions below */
	rspamd_fstring_t *storage;
	gboolean secret;
};

/**
 * Decrypts and then decompresses data from a source of a map, if that is needed
 * @param bk backend of these data: its flags and its key are used
 * @param in data, they must outlive the result
 * @param max_size limit for the decompressed data, zero if there is none
 * @param out result to be released with rspamd_map_payload_free
 * @param err error with a code from `enum rspamd_map_payload_error`; the reason
 *        why data cannot be decrypted is logged here and is not included
 */
gboolean rspamd_map_payload_decode(const struct rspamd_map_backend *bk,
								   const void *in, gsize inlen, gsize max_size,
								   struct rspamd_map_payload *out,
								   GError **err);

/**
 * Releases a result, the content of an encrypted map is wiped before that
 */
void rspamd_map_payload_free(struct rspamd_map_payload *payload);

/**
 * Makes a key for encrypted maps from a secret that is hex, base64 or any string
 * @return FALSE if the secret is empty
 */
gboolean rspamd_map_decode_secretbox_key(const char *in, gsize inlen,
										 unsigned char out[RSPAMD_MAP_SECRETBOX_KEY_LEN]);

#ifdef __cplusplus
}
#endif

#endif
