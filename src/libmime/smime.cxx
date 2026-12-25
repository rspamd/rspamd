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

#include "smime.h"

#include <climits>
#include <cstddef>
#include <cstring>
#include <memory>

#include <openssl/asn1.h>
#include <openssl/asn1t.h>
#include <openssl/err.h>
#include <openssl/objects.h>

namespace {

/*
 * ContentInfo with SignedData from RFC 5652, sections 3 and 5. The types of
 * OpenSSL for it (CMS_ContentInfo and PKCS7) decode the certificates with their
 * keys as well. Only the content is needed here, so all the sets are kept as
 * they are, in the encoded form: their elements are not looked at.
 */
struct smime_encap_content {
	ASN1_OBJECT *type;
	ASN1_OCTET_STRING *content;
};

struct smime_signed_data {
	ASN1_INTEGER *version;
	ASN1_STRING *digest_algorithms;
	smime_encap_content *encap;
	ASN1_STRING *certificates;
	ASN1_STRING *crls;
	ASN1_STRING *signer_infos;
};

struct smime_content_info {
	ASN1_OBJECT *type;
	smime_signed_data *signed_data;
};

/* clang-format off */

/* Any element that is copied with its tag and length */
ASN1_ITEM_start(smime_raw)
	ASN1_ITYPE_PRIMITIVE, V_ASN1_OTHER, nullptr, 0, nullptr, 0, "smime_raw"
ASN1_ITEM_end(smime_raw)

/* A field with the universal tag of SET */
#define SMIME_RAW_SET(stname, field) \
	ASN1_EX_TYPE(ASN1_TFLG_IMPTAG | ASN1_TFLG_UNIVERSAL, V_ASN1_SET, stname, field, smime_raw)

ASN1_SEQUENCE(smime_encap_content) = {
	ASN1_SIMPLE(smime_encap_content, type, ASN1_OBJECT),
	ASN1_EXP_OPT(smime_encap_content, content, ASN1_OCTET_STRING, 0)
} ASN1_SEQUENCE_END(smime_encap_content)

ASN1_SEQUENCE(smime_signed_data) = {
	ASN1_SIMPLE(smime_signed_data, version, ASN1_INTEGER),
	SMIME_RAW_SET(smime_signed_data, digest_algorithms),
	ASN1_SIMPLE(smime_signed_data, encap, smime_encap_content),
	ASN1_IMP_OPT(smime_signed_data, certificates, smime_raw, 0),
	ASN1_IMP_OPT(smime_signed_data, crls, smime_raw, 1),
	SMIME_RAW_SET(smime_signed_data, signer_infos)
} ASN1_SEQUENCE_END(smime_signed_data)

ASN1_SEQUENCE(smime_content_info) = {
	ASN1_SIMPLE(smime_content_info, type, ASN1_OBJECT),
	ASN1_EXP(smime_content_info, signed_data, smime_signed_data, 0)
} ASN1_SEQUENCE_END(smime_content_info)

}// namespace
/* clang-format on */

namespace {

struct smime_content_info_deleter {
	void operator()(smime_content_info *ci) const
	{
		ASN1_item_free(reinterpret_cast<ASN1_VALUE *>(ci),
					   ASN1_ITEM_rptr(smime_content_info));
	}
};

}// namespace

char *
rspamd_smime_signed_content(rspamd_mempool_t *pool,
							const char *in, gsize inlen,
							gsize *outlen)
{
	if (in == nullptr || inlen == 0 || inlen > LONG_MAX) {
		return nullptr;
	}

	const auto *p = reinterpret_cast<const unsigned char *>(in);
	std::unique_ptr<smime_content_info, smime_content_info_deleter> ci{
		reinterpret_cast<smime_content_info *>(
			ASN1_item_d2i(nullptr, &p, static_cast<long>(inlen),
						  ASN1_ITEM_rptr(smime_content_info)))};

	if (!ci) {
		/* Do not leave errors for the next user of OpenSSL */
		ERR_clear_error();

		return nullptr;
	}

	if (OBJ_obj2nid(ci->type) != NID_pkcs7_signed) {
		return nullptr;
	}

	const auto *encap = ci->signed_data->encap;

	if (OBJ_obj2nid(encap->type) != NID_pkcs7_data || encap->content == nullptr) {
		return nullptr;
	}

	/* ASN1_STRING is opaque since OpenSSL 4.0, use accessors */
	const auto len = ASN1_STRING_length(encap->content);
	const auto *data = ASN1_STRING_get0_data(encap->content);

	if (len <= 0 || data == nullptr) {
		return nullptr;
	}

	auto *out = reinterpret_cast<char *>(rspamd_mempool_alloc(pool, len));
	memcpy(out, data, len);
	*outlen = len;

	return out;
}
