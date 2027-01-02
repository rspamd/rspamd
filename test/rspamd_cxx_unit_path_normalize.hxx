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

/* Normalisation of file names and of paths in urls */

#ifndef RSPAMD_CXX_UNIT_PATH_NORMALIZE_HXX
#define RSPAMD_CXX_UNIT_PATH_NORMALIZE_HXX

#define DOCTEST_CONFIG_IMPLEMENTATION_IN_DLL
#include "doctest/doctest.h"

#include "libutil/cxx/path_normalize.hxx"

#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

TEST_SUITE("path normalize")
{
	using normalize_fn = std::size_t (*)(std::span<char>) noexcept;

	static auto normalized(normalize_fn fn, std::string_view in) -> std::string
	{
		/* No byte more than the path, so sanitizers can see a bad access */
		std::vector<char> buf(in.begin(), in.end());
		const auto len = fn(buf);
		REQUIRE(len <= in.size());

		return {buf.data(), len};
	}

	static auto split(std::string_view path) -> std::vector<std::string>
	{
		std::vector<std::string> res(1);

		for (const auto c: path) {
			if (c == '/') {
				res.emplace_back();
			}
			else {
				res.back() += c;
			}
		}

		return res;
	}

	/* The path state of the URL standard, word for word, and then the slashes are merged */
	static auto url_model(std::string_view path) -> std::string
	{
		std::vector<std::string> out;
		const auto segments = split(path);

		for (std::size_t i = 0; i < segments.size(); i++) {
			const auto last = i + 1 == segments.size();

			if (segments[i] == "..") {
				if (!out.empty()) {
					out.pop_back();
				}
				if (last) {
					out.emplace_back();
				}
			}
			else if (segments[i] == ".") {
				if (last) {
					out.emplace_back();
				}
			}
			else {
				out.push_back(segments[i]);
			}
		}

		std::string res;

		for (std::size_t i = 0; i < out.size(); i++) {
			if (!out[i].empty()) {
				res += out[i];
				res += i + 1 < out.size() ? "/" : "";
			}
		}

		return res;
	}

	/* Names in a file system: where do we get from the start, step by step */
	static auto file_model(std::string_view path) -> std::string
	{
		const auto absolute = path.starts_with('/');
		std::vector<std::string> out;
		auto up = 0, dir = 0;

		for (const auto &segment: split(path)) {
			dir = 1;

			if (segment == "..") {
				if (!out.empty()) {
					out.pop_back();
				}
				else if (!absolute) {
					up++;
					dir = 0;
				}
			}
			else if (!segment.empty() && segment != ".") {
				out.push_back(segment);
				dir = 0;
			}
		}

		std::string res = absolute ? "/" : "";

		for (auto i = 0; i < up; i++) {
			res += "../";
		}
		for (const auto &segment: out) {
			res += segment + "/";
		}
		if (!dir && !res.empty() && res != "/") {
			res.pop_back();
		}

		return res;
	}

	TEST_CASE("file names and paths of requests")
	{
		const std::vector<std::pair<std::string_view, std::string_view>> cases{
			{"", ""},
			{"/", "/"},
			{"///", "/"},
			{"/foo/bar/..", "/foo/"},
			{"/foo/..", "/"},
			{"/foo/bar/../", "/foo/"},
			{"/../../foo", "/foo"},
			{"/..", "/"},
			{"/a//../b", "/b"},
			/* Dots inside a segment are ordinary characters */
			{"/foo./bar", "/foo./bar"},
			{"/a.../b", "/a.../b"},
			{"/.../", "/.../"},
			{"/..foo/.bar", "/..foo/.bar"},
			{"/.a", "/.a"},
			{"/a../b", "/a../b"},
			/* Relative names */
			{".", ""},
			{"./", ""},
			{"./foo", "foo"},
			{"foo/..", ""},
			{"foo//bar", "foo/bar"},
			{"..", ".."},
			{"../", "../"},
			{"../foo", "../foo"},
			{"../../foo/../bar", "../../bar"},
			{"foo/../../bar", "../bar"},
			{"../foo/..", "../"},
			/* A relative name never becomes an absolute one */
			{".//foo", "foo"},
			{"foo/..//bar", "bar"},
			{"../foo/../..", "../.."},
		};

		for (const auto &[in, expected]: cases) {
			CAPTURE(in);
			CHECK(normalized(rspamd::util::normalize_path, in) == expected);
		}
	}

	TEST_CASE("paths of urls")
	{
		const std::vector<std::pair<std::string_view, std::string_view>> cases{
			{"", ""},
			{"foo/bar/..", "foo/"},
			{"foo/..", ""},
			{"..", ""},
			{"../evil", "evil"},
			{"a/../evil", "evil"},
			{"foo./bar", "foo./bar"},
			{"a.../b", "a.../b"},
			{"...", "..."},
			{".b", ".b"},
			{"a/.", "a/"},
			{"a/..;x/b", "a/..;x/b"},
			{"a;p/../b", "b"},
			/* An empty segment is a segment for a browser */
			{"a//../b", "a/b"},
			{"a//..", "a/"},
			{"a//b///c//", "a/b/c/"},
			{"/x", "x"},
			{"a/..//b", "b"},
		};

		for (const auto &[in, expected]: cases) {
			CAPTURE(in);
			CHECK(normalized(rspamd::util::normalize_url_path, in) == expected);
		}
	}

	TEST_CASE("all short paths are normalized as in the models")
	{
		const std::string_view alphabet = "ab./";
		std::vector<std::string> paths{""};
		std::size_t bad = 0;

		/* 21845 paths: up to 7 characters */
		for (std::size_t i = 0; i < paths.size() && paths[i].size() < 7; i++) {
			for (const auto c: alphabet) {
				paths.push_back(paths[i] + c);
			}
		}

		const auto check = [&](normalize_fn fn, const std::string &in, const std::string &expected) {
			const auto res = normalized(fn, in);

			/* The second time changes nothing */
			if (res != expected || normalized(fn, res) != res) {
				bad++;
				CAPTURE(in);
				CHECK(res == expected);
			}
		};

		for (const auto &path: paths) {
			check(rspamd::util::normalize_path, path, file_model(path));
			check(rspamd::util::normalize_url_path, path, url_model(path));
		}

		CHECK(paths.size() == 21845);
		CHECK(bad == 0);
	}
}

#endif// RSPAMD_CXX_UNIT_PATH_NORMALIZE_HXX
