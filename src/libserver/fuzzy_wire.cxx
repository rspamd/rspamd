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

#include "config.h"
#include "fuzzy_wire.h"
#include "ottery.h"

#include <algorithm>
#include <cstddef>
#include <cstring>
#include <initializer_list>
#include <optional>
#include <span>

namespace {

using const_bytes = std::span<const unsigned char>;

struct wire_extension {
	unsigned char type;
	const_bytes payload;

	/* The rest is skipped, as it comes from newer clients */
	[[nodiscard]] auto is_known() const -> bool
	{
		return type < RSPAMD_FUZZY_EXT_SKIPPABLE_MIN || type == RSPAMD_FUZZY_EXT_SENDER_FACTS;
	}
};

/*
 * Takes one extension from a non-empty buffer, nullopt if it is malformed.
 * Inline, as each packet is parsed twice.
 */
inline auto next_extension(const_bytes &in) -> std::optional<wire_extension>
{
	const auto type = in.front();
	std::size_t len;

	in = in.subspan(1);

	if (type == RSPAMD_FUZZY_EXT_SOURCE_IP4) {
		len = sizeof(struct in_addr);
	}
	else if (type == RSPAMD_FUZZY_EXT_SOURCE_IP6) {
		len = sizeof(struct in6_addr);
	}
	else if (type == RSPAMD_FUZZY_EXT_SOURCE_DOMAIN || type >= RSPAMD_FUZZY_EXT_SKIPPABLE_MIN) {
		if (in.empty()) {
			return std::nullopt;
		}

		len = in.front();
		in = in.subspan(1);
	}
	else {
		/* The length depends on the type, so there is no way to find the end */
		return std::nullopt;
	}

	/* A wider payload has to use a new type, see the header */
	if (type == RSPAMD_FUZZY_EXT_SENDER_FACTS && len != RSPAMD_FUZZY_SENDER_FACTS_LEN) {
		return std::nullopt;
	}

	if (len > in.size()) {
		return std::nullopt;
	}

	const auto payload = in.first(len);
	in = in.subspan(len);

	return wire_extension{type, payload};
}

/* nullopt if the version is unknown or does not allow this length */
auto command_epoch(const rspamd_fuzzy_cmd &cmd, std::size_t len) -> std::optional<rspamd_fuzzy_epoch>
{
	const auto need = cmd.shingles_count > 0 ? sizeof(rspamd_fuzzy_shingle_cmd) : sizeof(rspamd_fuzzy_cmd);

	if (len < need) {
		return std::nullopt;
	}

	switch (cmd.version & RSPAMD_FUZZY_VERSION_MASK) {
	case 5:
		return RSPAMD_FUZZY_EPOCH12;
	case 4:
		return (cmd.version & RSPAMD_FUZZY_V2_CAP) ? RSPAMD_FUZZY_EPOCH12 : RSPAMD_FUZZY_EPOCH11;
	case 3:
		/* There were no extensions in this version */
		return len == need ? std::make_optional(RSPAMD_FUZZY_EPOCH10) : std::nullopt;
	default:
		return std::nullopt;
	}
}

/* So a reply can be handled with no regard to its layout */
static_assert(offsetof(rspamd_fuzzy_encrypted_reply, rep) == offsetof(rspamd_fuzzy_encrypted_reply_v2, rep));

/* Size of a reply without the encryption header */
constexpr auto reply_size(rspamd_fuzzy_epoch epoch) -> std::size_t
{
	switch (epoch) {
	case RSPAMD_FUZZY_EPOCH10:
		return sizeof(rspamd_fuzzy_reply_v1);
	case RSPAMD_FUZZY_EPOCH11:
		return sizeof(rspamd_fuzzy_reply);
	default:
		return sizeof(rspamd_fuzzy_reply_v2);
	}
}

/* A packet starts with either of two headers and its body is decrypted in place */
template<class Header>
auto decrypt_packet(std::span<unsigned char> packet, const unsigned char *nm) -> bool
{
	Header hdr;
	const auto body = packet.subspan(sizeof(hdr));

	memcpy(&hdr, packet.data(), sizeof(hdr));

	return rspamd_cryptobox_decrypt_nm_inplace(body.data(), body.size(), hdr.nonce, nm, hdr.mac);
}

}// namespace

gboolean
rspamd_fuzzy_extensions_from_wire(const unsigned char *buf, gsize buflen,
								  struct rspamd_fuzzy_cmd_extension **res)
{
	std::size_t n_ext = 0, payload_len = 0;

	g_assert(res != nullptr);
	*res = nullptr;

	/* Validate everything first to know the size of the allocation */
	for (const_bytes in{buf, buflen}; !in.empty();) {
		const auto ext = next_extension(in);

		if (!ext) {
			return FALSE;
		}
		if (ext->is_known()) {
			n_ext++;
			payload_len += ext->payload.size();
		}
	}

	if (n_ext == 0) {
		return TRUE;
	}

	/* All the list elements go first, then all the payloads */
	auto *exts = static_cast<rspamd_fuzzy_cmd_extension *>(g_malloc(n_ext * sizeof(rspamd_fuzzy_cmd_extension) + payload_len));
	auto *payload = reinterpret_cast<unsigned char *>(exts + n_ext);
	auto *cur = exts;

	for (const_bytes in{buf, buflen}; !in.empty();) {
		const auto ext = next_extension(in);

		if (!ext->is_known()) {
			continue;
		}

		cur->ext = static_cast<rspamd_fuzzy_extension_type>(ext->type);
		cur->length = ext->payload.size();
		cur->payload = payload;
		cur->next = cur + 1;
		payload = std::copy(ext->payload.begin(), ext->payload.end(), payload);
		cur++;
	}

	exts[n_ext - 1].next = nullptr;
	*res = exts;

	return TRUE;
}

const char *
rspamd_fuzzy_wire_strerror(enum rspamd_fuzzy_wire_status status)
{
	switch (status) {
	case RSPAMD_FUZZY_WIRE_OK:
		return "no error";
	case RSPAMD_FUZZY_WIRE_TRUNCATED:
		return "truncated packet";
	case RSPAMD_FUZZY_WIRE_BAD_MAC:
		return "decryption failed";
	case RSPAMD_FUZZY_WIRE_BAD_COMMAND:
		return "invalid version or size";
	case RSPAMD_FUZZY_WIRE_BAD_EXTENSIONS:
		return "malformed extensions";
	}

	return "unknown error";
}

const struct rspamd_fuzzy_encrypted_req_hdr *
rspamd_fuzzy_cmd_encryption_hdr(const unsigned char *buf, gsize len)
{
	if (len < sizeof(rspamd_fuzzy_encrypted_cmd) ||
		memcmp(buf, fuzzy_encrypted_magic, sizeof(fuzzy_encrypted_magic)) != 0) {
		return nullptr;
	}

	return reinterpret_cast<const rspamd_fuzzy_encrypted_req_hdr *>(buf);
}

enum rspamd_fuzzy_wire_status
rspamd_fuzzy_cmd_from_wire(unsigned char *buf, gsize len, const unsigned char *nm,
						   struct rspamd_fuzzy_shingle_cmd *cmd,
						   enum rspamd_fuzzy_epoch *epoch,
						   struct rspamd_fuzzy_cmd_extension **extensions)
{
	std::span<unsigned char> in{buf, len};

	if (nm != nullptr) {
		if (in.size() < sizeof(rspamd_fuzzy_encrypted_req_hdr)) {
			return RSPAMD_FUZZY_WIRE_TRUNCATED;
		}
		if (!decrypt_packet<rspamd_fuzzy_encrypted_req_hdr>(in, nm)) {
			return RSPAMD_FUZZY_WIRE_BAD_MAC;
		}

		in = in.subspan(sizeof(rspamd_fuzzy_encrypted_req_hdr));
	}

	if (in.size() < sizeof(cmd->basic)) {
		return RSPAMD_FUZZY_WIRE_TRUNCATED;
	}

	memcpy(&cmd->basic, in.data(), sizeof(cmd->basic));

	const auto cmd_epoch = command_epoch(cmd->basic, in.size());

	if (!cmd_epoch) {
		return RSPAMD_FUZZY_WIRE_BAD_COMMAND;
	}

	*epoch = *cmd_epoch;
	in = in.subspan(sizeof(cmd->basic));

	if (cmd->basic.shingles_count > 0) {
		memcpy(&cmd->sgl, in.data(), sizeof(cmd->sgl));
		in = in.subspan(sizeof(cmd->sgl));
	}

	if (!rspamd_fuzzy_extensions_from_wire(in.data(), in.size(), extensions)) {
		return RSPAMD_FUZZY_WIRE_BAD_EXTENSIONS;
	}

	return RSPAMD_FUZZY_WIRE_OK;
}

void rspamd_fuzzy_reply_encrypt(union rspamd_fuzzy_reply_buf *reply,
								enum rspamd_fuzzy_epoch epoch,
								const unsigned char *nm)
{
	auto &hdr = reply->v2.hdr;

	ottery_rand_bytes(hdr.nonce, sizeof(hdr.nonce));
	rspamd_cryptobox_encrypt_nm_inplace(reinterpret_cast<unsigned char *>(&reply->v2.rep),
										reply_size(epoch), hdr.nonce, nm, hdr.mac);
}

const unsigned char *
rspamd_fuzzy_reply_to_wire(const union rspamd_fuzzy_reply_buf *reply,
						   enum rspamd_fuzzy_epoch epoch,
						   gboolean encrypted,
						   gsize *len)
{
	*len = reply_size(epoch);

	if (encrypted) {
		*len += sizeof(reply->v2.hdr);
		return reinterpret_cast<const unsigned char *>(reply);
	}

	return reinterpret_cast<const unsigned char *>(&reply->v2.rep);
}

gsize rspamd_fuzzy_reply_wire_size(gsize len, gboolean encrypted)
{
	const auto hdr_len = encrypted ? sizeof(rspamd_fuzzy_encrypted_rep_hdr) : 0;

	for (const auto size: {sizeof(rspamd_fuzzy_reply_v2), sizeof(rspamd_fuzzy_reply)}) {
		if (len >= hdr_len + size) {
			return hdr_len + size;
		}
	}

	return 0;
}

enum rspamd_fuzzy_wire_status
rspamd_fuzzy_reply_from_wire(const unsigned char *buf, gsize len,
							 const unsigned char *nm,
							 struct rspamd_fuzzy_decoded_reply *reply)
{
	unsigned char packet[sizeof(rspamd_fuzzy_encrypted_reply_v2)];
	const auto size = rspamd_fuzzy_reply_wire_size(len, nm != nullptr);
	std::size_t hdr_len = 0;

	if (size == 0) {
		return RSPAMD_FUZZY_WIRE_TRUNCATED;
	}

	/* The caller may try other keys, so do not touch the buffer */
	memcpy(packet, buf, size);

	if (nm != nullptr) {
		if (!decrypt_packet<rspamd_fuzzy_encrypted_rep_hdr>({packet, size}, nm)) {
			return RSPAMD_FUZZY_WIRE_BAD_MAC;
		}

		hdr_len = sizeof(rspamd_fuzzy_encrypted_rep_hdr);
	}

	memset(reply, 0, sizeof(*reply));

	if (size - hdr_len < sizeof(rspamd_fuzzy_reply_v2)) {
		memcpy(&reply->rep, packet + hdr_len, sizeof(reply->rep));

		return RSPAMD_FUZZY_WIRE_OK;
	}

	rspamd_fuzzy_reply_v2 v2;
	memcpy(&v2, packet + hdr_len, sizeof(v2));

	reply->rep.v1 = v2.v1;
	memcpy(reply->rep.digest, v2.digest, sizeof(reply->rep.digest));
	reply->rep.ts = v2.ts;
	reply->rep.reserved[0] = v2.reserved[0];
	memcpy(reply->extra_flags, v2.extra_flags, sizeof(reply->extra_flags));
	reply->n_extra_flags = std::min<unsigned int>(v2.n_extra_flags, RSPAMD_FUZZY_MAX_EXTRA_FLAGS);
	reply->is_v2 = TRUE;

	return RSPAMD_FUZZY_WIRE_OK;
}

void rspamd_fuzzy_frame_reader_init(struct rspamd_fuzzy_frame_reader *reader, gsize max_len)
{
	g_assert(max_len <= RSPAMD_FUZZY_TCP_MAX_FRAME);

	reader->max_len = max_len;
	reader->start = 0;
	reader->end = 0;
}

unsigned char *
rspamd_fuzzy_frame_reader_space(struct rspamd_fuzzy_frame_reader *reader, gsize *space)
{
	if (reader->start > 0) {
		memmove(reader->buf, reader->buf + reader->start, reader->end - reader->start);
		reader->end -= reader->start;
		reader->start = 0;
	}

	*space = sizeof(reader->buf) - reader->end;

	return reader->buf + reader->end;
}

void rspamd_fuzzy_frame_reader_add(struct rspamd_fuzzy_frame_reader *reader, gsize len)
{
	g_assert(len <= sizeof(reader->buf) - reader->end);

	reader->end += len;
}

enum rspamd_fuzzy_frame_status
rspamd_fuzzy_frame_reader_next(struct rspamd_fuzzy_frame_reader *reader,
							   unsigned char **frame, gsize *len)
{
	auto *data = reader->buf + reader->start;
	const auto avail = reader->end - reader->start;

	if (avail < sizeof(uint16_t)) {
		return RSPAMD_FUZZY_FRAME_WANT_MORE;
	}

	*len = data[0] | (data[1] << 8);

	if (*len == 0 || *len > reader->max_len) {
		return RSPAMD_FUZZY_FRAME_BAD_LENGTH;
	}

	if (avail - sizeof(uint16_t) < *len) {
		return RSPAMD_FUZZY_FRAME_WANT_MORE;
	}

	*frame = data + sizeof(uint16_t);
	reader->start += sizeof(uint16_t) + *len;

	return RSPAMD_FUZZY_FRAME_READY;
}
