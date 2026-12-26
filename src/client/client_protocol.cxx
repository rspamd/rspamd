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
#include "client_protocol.hxx"
#include "libmime/content_type.h"
#include "libserver/multipart_form.hxx"
#include "libutil/compression.h"
#include "libutil/mem_pool.h"
#include "libutil/str_util.h"
#include "contrib/fmt/include/fmt/format.h"

#include <cstdlib>
#include <cstring>

namespace rspamd::client {

namespace {

template<typename... T>
auto failure(int code, fmt::format_string<T...> fmt, T &&...args) -> tl::unexpected<util::error>
{
	return tl::make_unexpected(util::error{fmt::format(fmt, std::forward<T>(args)...), code});
}

auto contains_caseless(std::string_view haystack, std::string_view needle) -> bool
{
	return rspamd_substring_search_caseless(haystack.data(), haystack.size(),
											needle.data(), needle.size()) != -1;
}

auto is_zstd(std::string_view compression) -> bool
{
	return compression.size() == 4 && g_ascii_strncasecmp(compression.data(), "zstd", 4) == 0;
}

/* The result lives in `storage`, an error is "decompression error: <reason>" */
auto zstd_decompress(std::string_view in, std::vector<fstring_ptr> &storage)
	-> tl::expected<std::string_view, std::string>
{
	GError *err = nullptr;
	auto out = fstring_ptr{rspamd_zstd_decompress_bounded(nullptr, in.data(), in.size(), 0, &err)};

	if (!out) {
		auto message = std::string{err->message};
		g_error_free(err);

		return tl::make_unexpected(std::move(message));
	}

	return to_view(storage.emplace_back(std::move(out)).get());
}

auto parse_ucl(std::string_view text, int code, enum ucl_parse_type type)
	-> tl::expected<ucl_object_ptr, util::error>
{
	auto parser = std::unique_ptr<struct ucl_parser, c_deleter<ucl_parser_free>>{
		ucl_parser_new(UCL_PARSER_SAFE_FLAGS)};

	if (!ucl_parser_add_chunk_full(parser.get(), (const unsigned char *) text.data(), text.size(),
								   ucl_parser_get_default_priority(parser.get()),
								   UCL_DUPLICATE_APPEND, type)) {
		return failure(code, "Cannot parse UCL: {}", ucl_parser_get_error(parser.get()));
	}

	return ucl_object_ptr{ucl_parser_get_object(parser.get())};
}

auto is_success(int code) -> bool
{
	return code / 100 == 2;
}

auto http_failure(const raw_reply &raw) -> tl::unexpected<util::error>
{
	return failure(raw.code, "HTTP error: {}, {}", raw.code, raw.status);
}

auto find_boundary(std::string_view content_type) -> std::string
{
	auto pool = std::unique_ptr<rspamd_mempool_t, c_deleter<rspamd_mempool_delete>>{
		rspamd_mempool_new(256, "v3-client", 0)};
	const auto *ct = rspamd_content_type_parse(content_type.data(), content_type.size(), pool.get());

	/* The other one is in lower case, but boundaries are case sensitive */
	return ct ? std::string{ct->orig_boundary.begin, ct->orig_boundary.len} : std::string{};
}

/* Both fill everything in `rep` but the result, which they return */
auto decode_v2(const raw_reply &raw, bool success, reply &rep) -> tl::expected<ucl_object_ptr, util::error>
{
	if (!success || raw.body.empty()) {
		return http_failure(raw);
	}

	auto text = raw.body;

	if (raw.compression) {
		if (!is_zstd(*raw.compression)) {
			return failure(500, "Invalid compression method");
		}

		auto unpacked = zstd_decompress(text, rep.storage);
		if (!unpacked) {
			auto &message = unpacked.error();
			message.front() = g_ascii_toupper(message.front());
			return failure(500, "{}", message);
		}
		text = *unpacked;
	}

	if (raw.message_offset) {
		gulong offset = 0;

		if (rspamd_strtoul(raw.message_offset->data(), raw.message_offset->size(), &offset) &&
			offset < text.size()) {
			rep.body = text.substr(offset);
			text = text.substr(0, offset);
		}
	}

	return parse_ucl(text, raw.code, UCL_PARSE_AUTO);
}

auto decode_v3(const raw_reply &raw, reply &rep) -> tl::expected<ucl_object_ptr, util::error>
{
	if (!is_success(raw.code) || raw.body.empty()) {
		return http_failure(raw);
	}

	auto content = raw.body;

	/* A proxy may compress the reply as a whole */
	if (raw.compression && is_zstd(*raw.compression)) {
		auto unpacked = zstd_decompress(content, rep.storage);
		if (!unpacked) {
			return failure(500, "Whole-body {}", unpacked.error());
		}
		content = *unpacked;
	}

	if (!raw.content_type || !contains_caseless(*raw.content_type, "multipart/")) {
		return parse_ucl(content, raw.code, UCL_PARSE_UCL);
	}

	auto boundary = find_boundary(*raw.content_type);
	if (boundary.empty()) {
		return failure(500, "No boundary in multipart Content-Type");
	}

	auto form = http::parse_multipart_form(content, boundary);
	if (!form) {
		return failure(500, "Cannot parse multipart response");
	}

	const auto *result_part = http::find_part(*form, "result");
	if (result_part == nullptr) {
		return failure(500, "No 'result' part in multipart response");
	}

	auto text = result_part->data;

	if (contains_caseless(result_part->content_encoding, "zstd")) {
		auto unpacked = zstd_decompress(text, rep.storage);
		if (!unpacked) {
			return failure(500, "result {}", unpacked.error());
		}
		text = *unpacked;
	}

	const auto *body_part = http::find_part(*form, "body");

	if (body_part != nullptr && !body_part->data.empty()) {
		rep.body = body_part->data;

		if (contains_caseless(body_part->content_encoding, "zstd")) {
			/* A broken body is passed as it is: the result is still of use */
			if (auto unpacked = zstd_decompress(*rep.body, rep.storage)) {
				rep.body = *unpacked;
			}
		}
	}

	return parse_ucl(text, raw.code,
					 contains_caseless(result_part->content_type, "msgpack") ? UCL_PARSE_MSGPACK : UCL_PARSE_UCL);
}

}// namespace

auto decode_reply_v2(const raw_reply &raw) -> reply
{
	reply rep;
	rep.result = decode_v2(raw, is_success(raw.code), rep);
	return rep;
}

auto decode_learn_reply_v2(const raw_reply &raw) -> reply
{
	reply rep;
	rep.result = decode_v2(raw, is_success(raw.code) || raw.code == 422, rep);
	return rep;
}

auto decode_reply_v3(const raw_reply &raw) -> reply
{
	reply rep;
	rep.result = decode_v3(raw, rep);
	return rep;
}

auto read_input(FILE *in) -> tl::expected<fstring_ptr, util::error>
{
	auto input = fstring_ptr{rspamd_fstring_sized_new(BUFSIZ)};

	while (!feof(in)) {
		if (input->len == input->allocated) {
			input.reset(rspamd_fstring_grow(input.release(), BUFSIZ));
		}
		input->len += fread(input->str + input->len, 1, input->allocated - input->len, in);
	}

	if (auto err = ferror(in); err != 0) {
		return failure(err, "input IO error: {}", strerror(err));
	}

	return input;
}

auto is_zstd_frame(std::string_view data) -> bool
{
	return data.size() > 4 && data.substr(0, 4) == "\x28\xb5\x2f\xfd";
}

auto zstd_compress(std::string_view data, std::string_view dictionary) -> tl::expected<fstring_ptr, util::error>
{
	auto ctx = std::unique_ptr<ZSTD_CCtx, c_deleter<ZSTD_freeCCtx>>{ZSTD_createCCtx()};
	auto out = fstring_ptr{rspamd_fstring_sized_new(ZSTD_compressBound(data.size()))};
	out->len = ZSTD_compress_usingDict(ctx.get(), out->str, out->allocated, data.data(), data.size(),
									   dictionary.data(), dictionary.size(), 1);

	if (ZSTD_isError(out->len)) {
		return failure(500, "compression error");
	}

	return out;
}

auto make_request_body_v3(std::string_view boundary, const ucl_object_t *metadata, bool msgpack,
						  std::string_view message, bool compressed) -> tl::expected<fstring_ptr, util::error>
{
	std::size_t len = 0;
	auto emitted = std::unique_ptr<unsigned char, c_deleter<free>>{
		ucl_object_emit_len(metadata, msgpack ? UCL_EMIT_MSGPACK : UCL_EMIT_JSON_COMPACT, &len)};

	/* There is no need to grow it with the usual headers and boundary */
	auto body = fstring_ptr{rspamd_fstring_sized_new(len + message.size() + 512)};
	auto append = [&](std::string_view data) {
		body.reset(rspamd_fstring_append(body.release(), data.data(), data.size()));
	};
	auto add_part = [&](std::string_view name, std::string_view headers, std::string_view data) {
		append(fmt::format("--{}\r\nContent-Disposition: form-data; name=\"{}\"\r\n{}\r\n",
						   boundary, name, headers));
		append(data);
		append("\r\n");
	};

	add_part("metadata", msgpack ? "Content-Type: application/msgpack\r\n" : "Content-Type: application/json\r\n",
			 {(const char *) emitted.get(), len});

	if (!message.empty()) {
		if (compressed) {
			auto packed = zstd_compress(message);
			if (!packed) {
				return tl::make_unexpected(packed.error());
			}
			add_part("message", "Content-Type: application/octet-stream\r\nContent-Encoding: zstd\r\n",
					 to_view(packed->get()));
		}
		else {
			add_part("message", "Content-Type: application/octet-stream\r\n", message);
		}
	}

	append(fmt::format("--{}--\r\n", boundary));

	return body;
}

}// namespace rspamd::client
