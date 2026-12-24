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
#ifndef RSPAMD_BYTE_READER_HXX
#define RSPAMD_BYTE_READER_HXX
#pragma once

#include <cstddef>
#include <cstdint>
#include <string_view>

namespace rspamd {

/*
 * Reads the fields of untrusted data one after another. A read that needs
 * more than is left gives zero or an empty string and makes the reader fail:
 * nothing is left in it then, so all later reads fail too. A row of reads
 * needs a single check after it. A loop over a count from the data must stop
 * when the reader is empty or not ok(), as the count may be anything.
 */
class byte_reader {
public:
	constexpr explicit byte_reader(std::string_view input) noexcept
		: data(input)
	{
	}

	constexpr auto ok() const noexcept -> bool
	{
		return !failed;
	}

	constexpr auto empty() const noexcept -> bool
	{
		return data.empty();
	}

	constexpr auto remaining() const noexcept -> std::size_t
	{
		return data.size();
	}

	/* For data that is read well and makes no sense */
	constexpr auto fail() noexcept -> void
	{
		data = {};
		failed = true;
	}

	constexpr auto bytes(std::uint64_t n) noexcept -> std::string_view
	{
		if (n > data.size()) {
			fail();
			return {};
		}

		const auto res = data.substr(0, n);
		data.remove_prefix(n);

		return res;
	}

	constexpr auto skip(std::uint64_t n) noexcept -> void
	{
		(void) bytes(n);
	}

	/* A reader of the next n bytes; both readers fail if there are less */
	constexpr auto sub(std::uint64_t n) noexcept -> byte_reader
	{
		auto res = byte_reader{bytes(n)};
		res.failed = failed;

		return res;
	}

	/* A string that ends with a zero byte, which is skipped */
	constexpr auto cstring() noexcept -> std::string_view
	{
		const auto res = bytes(data.find('\0'));
		skip(1);

		return res;
	}

	constexpr auto u8() noexcept -> std::uint8_t
	{
		return le<std::uint8_t>();
	}

	constexpr auto le16() noexcept -> std::uint16_t
	{
		return le<std::uint16_t>();
	}

	constexpr auto le32() noexcept -> std::uint32_t
	{
		return le<std::uint32_t>();
	}

	constexpr auto le64() noexcept -> std::uint64_t
	{
		return le<std::uint64_t>();
	}

private:
	template<typename T>
	constexpr auto le() noexcept -> T
	{
		if (data.size() < sizeof(T)) {
			fail();
			return 0;
		}

		std::uint64_t res = 0;

		for (std::size_t i = 0; i < sizeof(T); i++) {
			res |= std::uint64_t{static_cast<unsigned char>(data[i])} << (i * 8);
		}

		data.remove_prefix(sizeof(T));

		return static_cast<T>(res);
	}

	std::string_view data;
	bool failed = false;
};

}// namespace rspamd

#endif
