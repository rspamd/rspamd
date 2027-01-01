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

#ifndef RSPAMD_RSPAMD_CXX_UNIT_UCL_OBJECTS_HXX
#define RSPAMD_RSPAMD_CXX_UNIT_UCL_OBJECTS_HXX

#define DOCTEST_CONFIG_IMPLEMENTATION_IN_DLL
#include "doctest/doctest.h"

#include "ucl.h"
#include "lua_ucl.h"

#include <unistd.h>

#include <filesystem>
#include <fstream>
#include <memory>
#include <string>
#include <string_view>
#include <utility>

/*
 * What rspamd relies on in the trees that the embedded libucl builds: who owns
 * the keys, what .inherit adds and which inputs are complete.
 */
TEST_SUITE("ucl objects")
{
	struct ucl_obj_deleter {
		void operator()(ucl_object_t *o) const
		{
			ucl_object_unref(o);
		}
	};
	using ucl_obj_ptr = std::unique_ptr<ucl_object_t, ucl_obj_deleter>;

	/* Returns an empty pointer if the input is refused */
	static ucl_obj_ptr parse_ucl(std::string_view in, int flags,
								 enum ucl_parse_type type = UCL_PARSE_UCL)
	{
		std::unique_ptr<struct ucl_parser, decltype(&ucl_parser_free)>
			parser{ucl_parser_new(flags), ucl_parser_free};

		if (!ucl_parser_add_chunk_full(parser.get(),
									   reinterpret_cast<const unsigned char *>(in.data()),
									   in.size(), 0, UCL_DUPLICATE_APPEND, type)) {
			return {};
		}

		return ucl_obj_ptr{ucl_parser_get_object(parser.get())};
	}

	static std::string keys_of(const ucl_object_t *obj)
	{
		std::string res;
		ucl_object_iter_t it = nullptr;
		const ucl_object_t *cur;

		while ((cur = ucl_object_iterate(obj, &it, true)) != nullptr) {
			std::size_t klen;
			const auto *key = ucl_object_keyl(cur, &klen);
			res.append(key, klen);
			res += ' ';
		}

		return res;
	}

	TEST_CASE("a copy does not need its source")
	{
		auto top = parse_ucl(R"({"scores": {"SYM": 1, "SYM": 2, "OTHER": 3}})",
							 UCL_PARSER_SAFE_FLAGS);
		REQUIRE(top);

		ucl_obj_ptr copy{ucl_object_copy(ucl_object_lookup(top.get(), "scores"))};
		REQUIRE(copy);
		top.reset();

		CHECK(keys_of(copy.get()) == "SYM OTHER ");

		const auto *values = ucl_object_lookup(copy.get(), "SYM");
		REQUIRE(values != nullptr);
		REQUIRE(ucl_object_type(values) == UCL_ARRAY);
		CHECK(ucl_array_size(values) == 2);
		CHECK(ucl_object_toint(ucl_array_head(values)) == 1);
		CHECK(ucl_object_toint(ucl_array_tail(values)) == 2);
	}

	TEST_CASE("a copy has all values of a repeated key")
	{
		/* The config syntax makes a chain of them */
		auto top = parse_ucl("obj { a = 1 }\nobj { a = 2 }\n"
							 "arr = [1]\narr = [2, 3]\n"
							 "num = 1\nnum = 2\n",
							 UCL_PARSER_DEFAULT);
		REQUIRE(top);
		const std::string expected = R"({"obj":[{"a":1},{"a":2}],"arr":[[1],[2,3]],"num":[1,2]})";

		const auto emit = [](const ucl_object_t *obj) {
			std::unique_ptr<unsigned char, decltype(&free)>
				out{ucl_object_emit(obj, UCL_EMIT_JSON_COMPACT), free};
			return std::string{reinterpret_cast<const char *>(out.get())};
		};
		REQUIRE(emit(top.get()) == expected);

		ucl_obj_ptr copy{ucl_object_copy(top.get())};
		REQUIRE(copy);
		/* A copy of the first value has the others as well */
		ucl_obj_ptr values{ucl_object_copy(ucl_object_lookup(top.get(), "obj"))};
		REQUIRE(values);
		top.reset();

		CHECK(emit(copy.get()) == expected);
		REQUIRE(values->next != nullptr);
		CHECK(ucl_object_toint(ucl_object_lookup(values->next, "a")) == 2);
	}

	TEST_CASE("a merged object has all values of a repeated key")
	{
		auto top = parse_ucl("sect { a = 1 }\n", UCL_PARSER_DEFAULT);
		auto add = parse_ucl("sect { obj { b = 1 }\n obj { b = 2 }\n num = 1; num = 2; a = 2 }\n",
							 UCL_PARSER_DEFAULT);
		REQUIRE(top);
		REQUIRE(add);
		/* It takes the reference */
		REQUIRE(ucl_object_insert_key_merged(top.get(),
											 ucl_object_ref(ucl_object_lookup(add.get(), "sect")),
											 "sect", 0, true));
		add.reset();

		std::unique_ptr<unsigned char, decltype(&free)>
			out{ucl_object_emit(top.get(), UCL_EMIT_JSON_COMPACT), free};
		CHECK(std::string{reinterpret_cast<const char *>(out.get())} ==
			  R"({"sect":{"a":[1,2],"obj":[{"b":1},{"b":2}],"num":[1,2]}})");
	}

	TEST_CASE("an object with a destructor is not copied")
	{
		int released = 0;
		const auto dtor = [](void *ud) { ++*static_cast<int *>(ud); };

		ucl_obj_ptr top{ucl_object_typed_new(UCL_OBJECT)};
		ucl_object_insert_key(top.get(), ucl_object_fromint(1), "a", 0, false);
		ucl_object_insert_key(top.get(), ucl_object_new_userdata(dtor, nullptr, &released),
							  "ud", 0, false);

		CHECK(ucl_object_copy(top.get()) == nullptr);
		CHECK(released == 0);
		top.reset();
		CHECK(released == 1);
	}

	TEST_CASE("an array of repeated keys does not need its first value")
	{
		auto top = parse_ucl(R"({"SYM": 1, "SYM": 2})", UCL_PARSER_SAFE_FLAGS);
		REQUIRE(top);

		auto *values = const_cast<ucl_object_t *>(ucl_object_lookup(top.get(), "SYM"));
		REQUIRE(values != nullptr);
		REQUIRE(ucl_object_type(values) == UCL_ARRAY);

		ucl_obj_ptr first{ucl_array_pop_first(values)};
		REQUIRE(first);
		first.reset();

		CHECK(keys_of(top.get()) == "SYM ");
		CHECK(ucl_object_lookup(top.get(), "SYM") == values);
	}

	TEST_CASE("inherit")
	{
		SUBCASE("a sibling")
		{
			auto top = parse_ucl("base { a = 1; b = 2; }\n"
								 "derived { .inherit \"base\"; c = 3; }\n",
								 UCL_PARSER_DEFAULT);
			REQUIRE(top);
			CHECK(ucl_object_toint(ucl_object_lookup_path(top.get(), "derived.a")) == 1);
			CHECK(ucl_object_toint(ucl_object_lookup_path(top.get(), "derived.b")) == 2);
			CHECK(ucl_object_toint(ucl_object_lookup_path(top.get(), "derived.c")) == 3);
		}

		SUBCASE("the object itself")
		{
			/* Nothing to add, unless its values are to be replaced by themselves */
			auto top = parse_ucl("base { a = 1; .inherit \"base\"; }\n", UCL_PARSER_DEFAULT);
			REQUIRE(top);
			CHECK(keys_of(ucl_object_lookup(top.get(), "base")) == "a ");
			CHECK_FALSE(parse_ucl("base { a = 1; .inherit(replace=true) \"base\"; }\n",
								  UCL_PARSER_DEFAULT));
		}

		SUBCASE("an enclosing object")
		{
			CHECK_FALSE(parse_ucl("base { a = 1; in { .inherit \"base\"; } }\n", UCL_PARSER_DEFAULT));
		}
	}

	TEST_CASE("names of included files as keys")
	{
		namespace fs = std::filesystem;
		/* The names start at different offsets of the paths */
		const auto dir = fs::temp_directory_path() / ("rspamd-ucl-" + std::to_string(getpid()));
		for (const auto *name: {"a/one.conf", "longer/two.conf", "z/three.ucl"}) {
			fs::create_directories((dir / name).parent_path());
			std::ofstream{dir / name} << "v = 1;\n";
		}

		auto top = parse_ucl(".include(glob=true; prefix=true) \"" + dir.string() + "/*/*\"\n",
							 UCL_PARSER_DEFAULT);
		fs::remove_all(dir);
		REQUIRE(top);
		CHECK(keys_of(top.get()) == "one two three ");
	}

	TEST_CASE("msgpack containers")
	{
		using namespace std::string_view_literals;
		const auto parse = [](std::string_view in) -> std::string {
			auto top = parse_ucl(in, UCL_PARSER_SAFE_FLAGS, UCL_PARSE_MSGPACK);

			if (!top) {
				return "error";
			}

			std::unique_ptr<unsigned char, decltype(&free)>
				out{ucl_object_emit(top.get(), UCL_EMIT_JSON_COMPACT), free};
			return reinterpret_cast<const char *>(out.get());
		};

		SUBCASE("an empty document")
		{
			CHECK(parse("\x80"sv) == "{}");
			CHECK(parse("\x90"sv) == "[]");
			CHECK(parse("\xde\0\0"sv) == "{}");
			CHECK(parse("\xdd\0\0\0\0"sv) == "[]");
			CHECK(parse("\x80\x80"sv) == "error");
			CHECK(parse("\x81"sv) == "error");
			CHECK(parse("\x81\xa1\x61\x80"sv) == R"({"a":{}})");
		}

		SUBCASE("extension types are skipped")
		{
			/* fixext1 of type 1 */
			CHECK(parse("\x92\xd4\x01\x00\x05"sv) == "[5]");
			CHECK(parse("\x92\x05\xd4\x01\x00"sv) == "[5]");
			CHECK(parse("\x82\xa1\x61\xd4\x01\x00\xa1\x62\x02"sv) == R"({"b":2})");
			CHECK(parse("\x82\xa1o\x81\xa1\x61\xd4\x01\x00\xa1z\x09"sv) == R"({"o":{},"z":9})");
		}
	}

	TEST_CASE("csexp has one document")
	{
		CHECK(parse_ucl("(3:abc)", UCL_PARSER_SAFE_FLAGS, UCL_PARSE_CSEXP));
		CHECK_FALSE(parse_ucl("(3:abc)(3:def)", UCL_PARSER_SAFE_FLAGS, UCL_PARSE_CSEXP));
		CHECK_FALSE(parse_ucl("((3:abc)", UCL_PARSER_SAFE_FLAGS, UCL_PARSE_CSEXP));
	}

	TEST_CASE("a table that contains itself is not imported")
	{
		std::unique_ptr<lua_State, decltype(&lua_close)> L{luaL_newstate(), lua_close};
		REQUIRE(luaL_dostring(L.get(), "local t = {1, 2}; t[3] = {a = {b = t}}; return t") == 0);

		CHECK(ucl_object_lua_import(L.get(), 1) == nullptr);
		CHECK(ucl_object_lua_import_escape(L.get(), -1) == nullptr);
		CHECK(lua_gettop(L.get()) == 1);
	}

	TEST_CASE("the table of a repeated key is imported as its first value with the others")
	{
		std::unique_ptr<lua_State, decltype(&lua_close)> L{luaL_newstate(), lua_close};
		luaopen_ucl(L.get());
		lua_settop(L.get(), 0);

		/* As in a settings rule with two `apply` blocks */
		const auto conf = parse_ucl("apply { whitelist = true } apply { scores { B = 1 } }", 0);
		REQUIRE(conf);
		ucl_object_push_lua(L.get(), ucl_object_lookup(conf.get(), "apply"), true);

		for (auto import: {ucl_object_lua_import, ucl_object_lua_import_escape}) {
			const ucl_obj_ptr obj{import(L.get(), -1)};
			REQUIRE(obj);
			CHECK(ucl_object_type(obj.get()) == UCL_OBJECT);
			CHECK(ucl_object_lookup(obj.get(), "whitelist") != nullptr);
			REQUIRE(obj->next != nullptr);
			CHECK(ucl_object_lookup(obj->next, "scores") != nullptr);
			CHECK(obj->next->next == nullptr);
			CHECK(lua_gettop(L.get()) == 1);
		}
	}

	TEST_CASE("a function is emitted without a change of the Lua stack")
	{
		std::unique_ptr<lua_State, decltype(&lua_close)> L{luaL_newstate(), lua_close};
		REQUIRE(luaL_dostring(L.get(), "return {function() return 'res' end}") == 0);
		const ucl_obj_ptr obj{ucl_object_lua_import(L.get(), 1)};
		REQUIRE(obj);
		lua_pushinteger(L.get(), 42);

		std::unique_ptr<unsigned char, decltype(&free)> out{
			ucl_object_emit(obj.get(), UCL_EMIT_JSON_COMPACT), free};
		CHECK(std::string_view{reinterpret_cast<const char *>(out.get())} == "[\"res\"]");
		REQUIRE(lua_gettop(L.get()) == 2);
		CHECK(lua_tointeger(L.get(), 2) == 42);
	}

	TEST_CASE("external references of a schema are kept in an object")
	{
		char path[] = "/tmp/rspamd-ucl-schema-XXXXXX";
		const auto fd = mkstemp(path);
		REQUIRE(fd != -1);
		close(fd);
		std::ofstream{path} << R"({"type": "integer"})";

		const auto schema = parse_ucl("{\"$ref\": \"" + std::string{path} + "#\"}", 0);
		const auto value = parse_ucl("{\"v\": 1}", 0);
		const auto *elt = ucl_object_lookup(value.get(), "v");
		struct ucl_schema_error err;

		const auto refs = parse_ucl("{}", 0);
		CHECK(ucl_object_validate_root_ext(schema.get(), elt, schema.get(), refs.get(), &err));
		CHECK(ucl_object_lookup(refs.get(), path) != nullptr);

		/* It cannot be stored there */
		const auto arr = parse_ucl("[1]", 0);
		CHECK(!ucl_object_validate_root_ext(schema.get(), elt, schema.get(), arr.get(), &err));
		CHECK(err.code == UCL_SCHEMA_INTERNAL_ERROR);
		CHECK(std::string_view{err.msg}.find("cannot store reference") != std::string_view::npos);

		std::filesystem::remove(path);
	}

	TEST_CASE("control characters survive a round trip")
	{
		using namespace std::string_literals;

		const std::pair<std::string, int> values[] = {
			{"a\0b\001\033\037\177c"s, 0},
			/* Long enough for a heredoc */
			{std::string(100, 'x') + "\nand a NUL \0 in the second line"s, 0},
			{"x\0y"s, UCL_OBJECT_SQUOTED},
		};

		for (auto how: {UCL_EMIT_JSON, UCL_EMIT_JSON_COMPACT, UCL_EMIT_CONFIG, UCL_EMIT_YAML}) {
			ucl_obj_ptr obj{ucl_object_typed_new(UCL_ARRAY)};

			for (const auto &[str, flags]: values) {
				auto *elt = ucl_object_fromlstring(str.data(), str.size());
				elt->flags |= flags;
				ucl_array_append(obj.get(), elt);
			}

			std::unique_ptr<unsigned char, decltype(&free)> out{ucl_object_emit(obj.get(), how), free};
			CAPTURE(out.get());
			/* YAML has no brackets around the array on the top, so put it under a key */
			const auto parsed = parse_ucl("a: "s + reinterpret_cast<const char *>(out.get()), 0);
			REQUIRE(parsed);
			const auto *arr = ucl_object_lookup(parsed.get(), "a");
			REQUIRE(ucl_array_size(arr) == std::size(values));

			for (unsigned int i = 0; i < std::size(values); i++) {
				std::size_t len;
				const auto *str = ucl_object_tolstring(ucl_array_find_index(arr, i), &len);
				CHECK(std::string(str, len) == values[i].first);
			}
		}
	}

	TEST_CASE("surrogate pairs in JSON strings")
	{
		const std::pair<std::string, std::string> cases[] = {
			{R"(\ud83d\ude00)", "\xF0\x9F\x98\x80"},
			{R"(a\uD800\uDC00b\udbff\udfff)", "a\xF0\x90\x80\x80"
											  "b\xF4\x8F\xBF\xBF"},
			{R"(\uffff\ud83d\ude00\n)", "\xEF\xBF\xBF\xF0\x9F\x98\x80\n"},
			/* A half without the other one is left as it was */
			{R"(\ud83d)", "\xED\xA0\xBD"},
			{R"(\ud83dx)", "\xED\xA0\xBDx"},
			{R"(\ud83d\n12345)", "\xED\xA0\xBD\n12345"},
			{R"(\ud83d\ud83d)", "\xED\xA0\xBD\xED\xA0\xBD"},
			{R"(\ude00\ud83d)", "\xED\xB8\x80\xED\xA0\xBD"},
			{R"(\ud83d\u0041)", "\xED\xA0\xBD"
								"A"},
		};

		for (const auto &[in, expected]: cases) {
			CAPTURE(in);
			const auto obj = parse_ucl("{\"" + in + "\": \"" + in + "\"}", 0);
			REQUIRE(obj);
			ucl_object_iter_t it = nullptr;
			const auto *elt = ucl_object_iterate(obj.get(), &it, true);
			std::size_t klen, vlen;
			const auto *key = ucl_object_keyl(elt, &klen);
			const auto *val = ucl_object_tolstring(elt, &vlen);
			CHECK(std::string(key, klen) == expected);
			CHECK(std::string(val, vlen) == expected);
		}
	}
}

#endif
