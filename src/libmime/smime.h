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

#ifndef RSPAMD_SMIME_H
#define RSPAMD_SMIME_H

#include "config.h"
#include "mem_pool.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Get the content that is inside of a signed S/MIME structure (CMS or PKCS#7
 * ContentInfo with SignedData, BER or DER). Signatures are not checked, and the
 * certificates, CRLs and signer infos are not decoded, so they may be of any
 * kind and may even be broken.
 * @param pool memory pool for the content
 * @param in encoded structure, data after its end is ignored
 * @param inlen length of the input
 * @param outlen length of the content
 * @return content allocated from the pool or NULL if there is no content of the
 * type `data`: another structure, a detached signature or an empty content
 */
char *rspamd_smime_signed_content(rspamd_mempool_t *pool,
								  const char *in, gsize inlen,
								  gsize *outlen);

#ifdef __cplusplus
}
#endif

#endif
