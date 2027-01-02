/*
 * Copyright 2026 Alexander Moisseev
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

/* Unit tests for maps helpers */

#ifndef RSPAMD_RSPAMD_CXX_UNIT_MAPS_HXX
#define RSPAMD_RSPAMD_CXX_UNIT_MAPS_HXX

#define DOCTEST_CONFIG_IMPLEMENTATION_IN_DLL
#include "doctest/doctest.h"

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <unistd.h>
#ifdef __GLIBC__
#include <malloc.h>
#endif
#include <sodium.h>
#include <cerrno>
#include <csignal>
#include <list>
#include <vector>
#include <utility>
#include <string>
#include <string_view>
#include <cstring>
#include <filesystem>
#include <fstream>

#include "rspamd.h"
#include "libcryptobox/cryptobox.h"
#include "libserver/cfg_file.h"
#include "libserver/http/http_context.h"
#include "libserver/http/http_message.h"
#include "libserver/maps/map_helpers.h"
#include "libserver/maps/map_kv_parser.hxx"
#include "libserver/maps/map_private.h"
#include "contrib/libev/ev.h"
#include "libserver/dns.h"
#include "libserver/http/http_private.h"
#include "libutil/compression.h"

/* Declared non-static in src/libserver/maps/map.c for unit testing */
extern "C" char *rspamd_map_uri_redacted(const char *uri);

TEST_SUITE("rspamd_maps")
{

	TEST_CASE("rspamd_map_uri_redacted")
	{
		std::vector<std::pair<std::string, std::string>> cases{
			/* No scheme separator: returned verbatim */
			{"not-a-url", "not-a-url"},
			{"/etc/rspamd/list.map", "/etc/rspamd/list.map"},
			/* No userinfo: returned verbatim */
			{"http://example.com/path", "http://example.com/path"},
			{"http://example.com:8080/path", "http://example.com:8080/path"},
			{"http://[::1]:8080/path", "http://[::1]:8080/path"},
			{"http://[::1]/path", "http://[::1]/path"},
			/* Userinfo redacted */
			{"http://user:pass@example.com/path", "http://***@example.com/path"},
			{"http://user@example.com/path", "http://***@example.com/path"},
			{"http://@example.com/path", "http://***@example.com/path"},
			{"https://u:p@host:8443/p?q#f", "https://***@host:8443/p?q#f"},
			{"https://u:p@host", "https://***@host"},
			/* IPv6 host literal is preserved (it follows the userinfo) */
			{"http://user:pass@[::1]:8080/path", "http://***@[::1]:8080/path"},
			{"http://u:p@[2001:db8::1]/path", "http://***@[2001:db8::1]/path"},
			/* Malformed input with several '@': redact up to the last one */
			{"http://a@b:p@host/path", "http://***@host/path"},
			/* '@' outside of the authority (in path / query) must not be touched */
			{"http://host/path@x", "http://host/path@x"},
			{"http://host?u@p", "http://host?u@p"},
		};

		for (const auto &c: cases) {
			SUBCASE(("redact " + c.first).c_str())
			{
				auto *out = rspamd_map_uri_redacted(c.first.c_str());
				CHECK(std::string{out} == c.second);
				g_free(out);
			}
		}
	}

	TEST_CASE("credentials in a map uri are left out of the names used for logging")
	{
		const std::string uri = "http://user:pass@example.com:8080/list?q#f",
						  uri_log = "http://***@example.com:8080/list?q#f";
		auto *cfg = rspamd_config_new(RSPAMD_CONFIG_INIT_DEFAULT);
		void *data = nullptr;

		auto check_backend = [&](struct rspamd_map *map) {
			REQUIRE(map->backends->len == 1);
			auto *bk = (struct rspamd_map_backend *) g_ptr_array_index(map->backends, 0);

			/* It is a key in the configuration and what the request is made of */
			CHECK(std::string{bk->uri} == uri);
			CHECK(std::string{bk->uri_log} == uri_log);
			REQUIRE(bk->protocol == MAP_PROTO_HTTP);
			CHECK(std::string{bk->data.hd->userinfo} == "Basic dXNlcjpwYXNz");
			CHECK(std::string{bk->data.hd->host} == "example.com");
			CHECK(int(bk->data.hd->port) == 8080);
			CHECK(std::string{bk->data.hd->path} == "/list");
			CHECK(std::string{bk->data.hd->rest} == "?q#f");
		};

		SUBCASE("a plain uri")
		{
			auto *map = rspamd_map_add(cfg, uri.c_str(), "test", nullptr, nullptr,
									   nullptr, &data, nullptr, 0);
			REQUIRE(map != nullptr);
			CHECK(std::string{map->name} == uri);
			CHECK(std::string{map->name_log} == uri_log);
			check_backend(map);
		}

		SUBCASE("a list of uris")
		{
			auto *obj = ucl_object_typed_new(UCL_ARRAY);
			ucl_array_append(obj, ucl_object_fromstring(uri.c_str()));
			auto *map = rspamd_map_add_from_ucl(cfg, obj, "test", nullptr, nullptr,
												nullptr, &data, nullptr, 0);
			ucl_object_unref(obj);
			REQUIRE(map != nullptr);
			CHECK(std::string{map->name} == uri);
			CHECK(std::string{map->name_log} == uri_log);
			check_backend(map);
		}

		SUBCASE("an object with a name")
		{
			auto *obj = ucl_object_typed_new(UCL_OBJECT);
			ucl_object_insert_key(obj, ucl_object_fromstring(uri.c_str()), "url", 0, false);
			ucl_object_insert_key(obj, ucl_object_fromstring("my map"), "name", 0, false);
			auto *map = rspamd_map_add_from_ucl(cfg, obj, "test", nullptr, nullptr,
												nullptr, &data, nullptr, 0);
			ucl_object_unref(obj);
			REQUIRE(map != nullptr);
			CHECK(std::string{map->name} == "my map");
			CHECK(std::string{map->name_log} == "my map");
			check_backend(map);
		}

		SUBCASE("an unknown protocol")
		{
			CHECK(rspamd_map_add(cfg, "ftp://user:pass@example.com/", "test", nullptr,
								 nullptr, nullptr, &data, nullptr, 0) == nullptr);
		}

		rspamd_config_free(cfg);
	}

	TEST_CASE("regexp map skips an invalid regexp given twice")
	{
		struct rspamd_map map;
		memset(&map, 0, sizeof(map));
		map.name = (char *) "test";
		rspamd_strlcpy(map.tag, "test", sizeof(map.tag));

		auto *re_map = rspamd_map_helper_new_regexp(&map, (enum rspamd_regexp_map_flags) 0);

		/* The second line used to read the value the first one never stored, and crash */
		rspamd_map_helper_insert_re(re_map, "[invalid", "1");
		rspamd_map_helper_insert_re(re_map, "[invalid", "2");
		rspamd_map_helper_insert_re(re_map, "^valid$", "3");

		auto *found = (const char *) rspamd_match_regexp_map_single(re_map, "valid", 5);
		REQUIRE(found != nullptr);
		CHECK(std::string{found} == "3");
		CHECK(rspamd_match_regexp_map_single(re_map, "[invalid", 8) == nullptr);

		rspamd_map_helper_destroy_regexp(re_map);
	}

	TEST_CASE("regexp map leaves out an invalid regexp")
	{
		/* On x86, finalising the map reads the CPU flags from the config */
		struct rspamd_external_libs_ctx libs_ctx;
		memset(&libs_ctx, 0, sizeof(libs_ctx));
		libs_ctx.crypto_ctx = rspamd_cryptobox_init();
		auto *cfg = rspamd_config_new(RSPAMD_CONFIG_INIT_DEFAULT);
		cfg->libs_ctx = &libs_ctx;

		struct rspamd_map map;
		memset(&map, 0, sizeof(map));
		map.name = (char *) "test";
		map.cfg = cfg;
		rspamd_strlcpy(map.tag, "test", sizeof(map.tag));

		struct map_cb_data cbd;
		memset(&cbd, 0, sizeof(cbd));
		cbd.map = &map;

		char data[] = "[invalid\n^valid$\n";
		rspamd_regexp_list_read_single(data, sizeof(data) - 1, &cbd, TRUE);
		void *re_map = nullptr;
		rspamd_regexp_list_fin(&cbd, &re_map);
		REQUIRE(re_map != nullptr);

		/*
		 * The key of the invalid regexp used to stay in the map with no value:
		 * it was counted, and walking the map (WebUI, map:foreach) crashed on it
		 */
		CHECK(map.nelts == 1);

		int nkeys = 0;
		auto count_key = [](gconstpointer, gconstpointer, gsize, gpointer ud) -> gboolean {
			(*(int *) ud)++;
			return TRUE;
		};
		map.traverse_function(re_map, count_key, &nkeys, FALSE);
		CHECK(nkeys == 1);

		rspamd_map_helper_destroy_regexp((struct rspamd_regexp_map_helper *) re_map);
		cfg->libs_ctx = nullptr;
		rspamd_config_free(cfg);
	}

	TEST_CASE("compression and encryption of a map are found by its name")
	{
		struct {
			const char *name;
			bool compressed;
			bool encrypted;
		} cases[] = {
			{"/nonexistent/test.map", false, false},
			{"/nonexistent/test.map.zst", true, false},
			{"/nonexistent/test.map.zstd", true, false},
			{"/nonexistent/test.map.enc", false, true},
			{"/nonexistent/test.map.zst.enc", true, true},
			{"/nonexistent/test.map.ZSTD.Enc", true, true},
			{"http://127.0.0.1/test.map.zst.enc", true, true},
			/* Encryption is always the last step */
			{"/nonexistent/test.map.enc.zst", true, false},
			{"/nonexistent/zst.enc", false, true},
		};

		auto *cfg = rspamd_config_new(RSPAMD_CONFIG_INIT_DEFAULT);
		void *user_data = nullptr;

		for (const auto &c: cases) {
			CAPTURE(std::string{c.name});
			auto *map = rspamd_map_add(cfg, c.name, nullptr, nullptr, nullptr, nullptr,
									   &user_data, nullptr, RSPAMD_MAP_DEFAULT);
			REQUIRE(map != nullptr);
			REQUIRE(map->backends->len == 1);
			const auto *bk = (const struct rspamd_map_backend *) g_ptr_array_index(map->backends, 0);
			CHECK(bool(bk->is_compressed) == c.compressed);
			CHECK(bool(bk->is_encrypted) == c.encrypted);
		}

		rspamd_map_remove_all(cfg);
		rspamd_config_free(cfg);
	}

	TEST_CASE("map HTTP failures are classified")
	{
		for (int code: {301, 302, 400, 401, 403, 404, 410, 451}) {
			CAPTURE(code);
			CHECK(rspamd_map_http_error_class(code, false) == RSPAMD_MAP_ERROR_PERMANENT);
			CHECK(rspamd_map_http_error_class(code, true) == RSPAMD_MAP_ERROR_PERMANENT);
		}

		for (int code: {408, 500, 502, 503, 504}) {
			CAPTURE(code);
			CHECK(rspamd_map_http_error_class(code, false) == RSPAMD_MAP_ERROR_TRANSIENT);
		}

		/* Rate limiting with no time given backs off as hard as a refusal */
		CHECK(rspamd_map_http_error_class(429, false) == RSPAMD_MAP_ERROR_PERMANENT);
		CHECK(rspamd_map_http_error_class(429, true) == RSPAMD_MAP_ERROR_TRANSIENT);
	}

	TEST_CASE("map retry delay after a failure")
	{
		const double poll = 300.0;
		const auto delays = [&](enum rspamd_map_error_class cls, bool has_data) {
			std::vector<double> out;

			for (unsigned int streak = 1; streak <= 7; streak++) {
				out.push_back(rspamd_map_error_delay(poll, cls, streak, has_data, false, 0));
			}

			return out;
		};

		SUBCASE("transient failure of a map with no data never waits past the poll interval")
		{
			CHECK(delays(RSPAMD_MAP_ERROR_TRANSIENT, false) ==
				  std::vector<double>{10, 20, 40, 80, 160, 300, 300});
			CHECK(rspamd_map_error_delay(poll, RSPAMD_MAP_ERROR_TRANSIENT, 1000000, false, false, 0) == poll);
		}

		SUBCASE("transient failure of a map with data backs off up to 20 poll intervals")
		{
			CHECK(delays(RSPAMD_MAP_ERROR_TRANSIENT, true) ==
				  std::vector<double>{300, 600, 1200, 2400, 4800, 6000, 6000});
			CHECK(rspamd_map_error_delay(poll, RSPAMD_MAP_ERROR_TRANSIENT, 1000000, true, false, 0) == 6000);
		}

		SUBCASE("permanent failure of a map with no data is tried once more at the poll interval")
		{
			CHECK(delays(RSPAMD_MAP_ERROR_PERMANENT, false) ==
				  std::vector<double>{300, 6000, 6000, 6000, 6000, 6000, 6000});
		}

		SUBCASE("permanent failure of a map with data backs off at once")
		{
			CHECK(delays(RSPAMD_MAP_ERROR_PERMANENT, true) ==
				  std::vector<double>{6000, 6000, 6000, 6000, 6000, 6000, 6000});
		}

		SUBCASE("Retry-After is honoured within limits")
		{
			for (auto cls: {RSPAMD_MAP_ERROR_TRANSIENT, RSPAMD_MAP_ERROR_PERMANENT}) {
				for (bool has_data: {false, true}) {
					CHECK(rspamd_map_error_delay(poll, cls, 1, has_data, true, 120) == 120);
					CHECK(rspamd_map_error_delay(poll, cls, 5, has_data, true, 120) == 120);
					CHECK(rspamd_map_error_delay(poll, cls, 1, has_data, true, 100000) == 6000);
					CHECK(rspamd_map_error_delay(poll, cls, 1, has_data, true, 0.5) == 2);
					/* Zero is a valid request to retry at once, not a missing header */
					CHECK(rspamd_map_error_delay(poll, cls, 1, has_data, true, 0) == 2);
				}
			}

			/* Without the header, a zero value means nothing */
			CHECK(rspamd_map_error_delay(poll, RSPAMD_MAP_ERROR_TRANSIENT, 1, false, false, 0) == 10);
			CHECK(rspamd_map_error_delay(poll, RSPAMD_MAP_ERROR_PERMANENT, 1, false, false, 0) == poll);
		}

		SUBCASE("poll interval shorter than the first transient retry")
		{
			CHECK(rspamd_map_error_delay(5, RSPAMD_MAP_ERROR_TRANSIENT, 1, false, false, 0) == 5);
			CHECK(rspamd_map_error_delay(5, RSPAMD_MAP_ERROR_TRANSIENT, 4, false, false, 0) == 5);
			CHECK(rspamd_map_error_delay(5, RSPAMD_MAP_ERROR_TRANSIENT, 4, true, false, 0) == 40);
		}
	}

	TEST_CASE("map Retry-After header parsing")
	{
		/* Thu, 01 Jan 2026 00:00:00 GMT */
		const time_t now = 1767225600;
		const auto parse = [&](const char *value, double &delay) -> bool {
			rspamd_ftok_t tok;
			tok.begin = value;
			tok.len = strlen(value);

			return rspamd_map_parse_retry_after(&tok, now, &delay);
		};
		double delay = -1;

		CHECK(parse("30", delay));
		CHECK(delay == 30);
		CHECK(parse("0", delay));
		CHECK(delay == 0);
		CHECK(parse("Thu, 01 Jan 2026 00:02:00 GMT", delay));
		CHECK(delay == 120);
		/* A date that has passed asks to retry at once */
		CHECK(parse("Wed, 31 Dec 2025 23:59:00 GMT", delay));
		CHECK(delay == 0);

		CHECK_FALSE(parse("", delay));
		CHECK_FALSE(parse("soon", delay));
		CHECK_FALSE(parse("-5", delay));
		CHECK_FALSE(rspamd_map_parse_retry_after(nullptr, now, &delay));
	}

	TEST_CASE("static map with compressed data")
	{
		/* A frame of zstd with one block that is stored as is */
		const std::string frame{"\x28\xb5\x2f\xfd\x20\x04\x21\0\0abc\n", 13};
		auto *cfg = rspamd_config_new(RSPAMD_CONFIG_INIT_DEFAULT);
		auto *obj = ucl_object_typed_new(UCL_OBJECT);
		auto *data = ucl_object_fromlstring(frame.data(), frame.size());
		std::string expected{"abc\n"}, content;
		void *user_data = &content;

		SUBCASE("one string")
		{
		}

		SUBCASE("array of strings")
		{
			auto *array = ucl_object_typed_new(UCL_ARRAY);
			ucl_array_append(array, data);
			ucl_array_append(array, ucl_object_fromlstring(frame.data(), frame.size()));
			data = array;
			expected += expected;
		}

		ucl_object_insert_key(obj, ucl_object_fromstring("zst+static"), "url", 0, false);
		ucl_object_insert_key(obj, data, "data", 0, false);

		auto *map = rspamd_map_add_from_ucl(
			cfg, obj, "test",
			[](char *chunk, int len, struct map_cb_data *cbd, gboolean) -> char * {
				static_cast<std::string *>(cbd->prev_data)->append(chunk, len);
				return nullptr;
			},
			[](struct map_cb_data *, void **) {}, nullptr, &user_data, nullptr, RSPAMD_MAP_DEFAULT);
		REQUIRE(map != nullptr);
		rspamd_map_preload(cfg);
		CHECK(content == expected);

		rspamd_map_remove_all(cfg);
		rspamd_config_free(cfg);
		ucl_object_unref(obj);
	}

	TEST_CASE("HTTP map polling uses each backend's expiry")
	{
		struct rspamd_map map{};
		struct http_map_data data[2]{};
		struct rspamd_map_backend backends[2]{};
		void *user_data = nullptr;
		map.name = (char *) "test";
		rspamd_strlcpy(map.tag, "test", sizeof(map.tag));
		map.user_data = &user_data;
		map.event_loop = ev_loop_new(EVFLAG_AUTO);
		map.poll_timeout = 60;
		map.non_trivial = true;
		map.active_http = true;
		map.has_data = true;
		map.backends = g_ptr_array_new();

		for (unsigned int i = 0; i < 2; i++) {
			backends[i].protocol = MAP_PROTO_HTTP;
			backends[i].data.hd = &data[i];
			g_ptr_array_add(map.backends, &backends[i]);
		}

		const auto now = (time_t) rspamd_get_calendar_ticks();
		double min_delay = 25, max_delay = 35;
		bool initial = false;
		data[0].next_check = now + 3600;
		data[1].next_check = now + 3600;

		SUBCASE("a later backend does not postpone an earlier expiry")
		{
			data[0].next_check = now + 30;
		}

		SUBCASE("the first backend does not postpone a later backend's expiry")
		{
			data[1].next_check = now + 30;
		}

		SUBCASE("a backend without expiry is polled at the normal interval")
		{
			data[0].next_check = now + 3600;
			data[1].next_check = 0;
			min_delay = 60;
			max_delay = 120;
		}

		SUBCASE("a backend without expiry does not postpone an earlier expiry")
		{
			data[0].next_check = now + 30;
			data[1].next_check = 0;
		}

		SUBCASE("a backend without expiry does not postpone an expired backend")
		{
			data[0].next_check = now - 1;
			data[1].next_check = 0;
			min_delay = 2;
			max_delay = 4;
		}

		SUBCASE("an expired backend is checked at the minimum interval")
		{
			data[0].next_check = now - 1;
			min_delay = 2;
			max_delay = 4;
		}

		SUBCASE("a cached URL does not postpone an uncached URL at startup")
		{
			initial = true;
			map.next_check = now + 3600;
			data[1].next_check = 0;
			min_delay = 0;
			max_delay = 4;
		}

		struct rspamd_config cfg{};
		struct rspamd_worker worker{};
		if (initial) {
			cfg.maps = g_list_append(nullptr, &map);
			worker.state = rspamd_worker_state_running;
			rspamd_map_watch(&cfg, map.event_loop, nullptr, &worker,
							 RSPAMD_MAP_WATCH_PRIMARY_CONTROLLER);
			g_list_free(cfg.maps);
		}
		else {
			rspamd_map_schedule_periodic(&map, RSPAMD_MAP_SCHEDULE_NORMAL);
		}
		REQUIRE(map.scheduled_check != nullptr);
		auto delay = ev_timer_remaining(map.event_loop, &map.scheduled_check->ev);
		CHECK(delay >= min_delay);
		CHECK(delay <= max_delay);
		ev_timer_stop(map.event_loop, &map.scheduled_check->ev);
		g_free(map.scheduled_check);
		g_ptr_array_free(map.backends, TRUE);
		ev_loop_destroy(map.event_loop);
	}

	TEST_CASE("map retry after a failure is not moved by the data expiry")
	{
		struct rspamd_map map;
		memset(&map, 0, sizeof(map));
		map.name = (char *) "test";
		rspamd_strlcpy(map.tag, "test", sizeof(map.tag));
		void *data = nullptr;
		map.user_data = &data;
		map.event_loop = ev_loop_new(EVFLAG_AUTO);
		map.poll_timeout = 60;
		map.non_trivial = true;
		map.active_http = true;
		map.error_class = RSPAMD_MAP_ERROR_TRANSIENT;
		map.error_streak = 1;

		/* Arms the timer the way a failed update does, returns its delay */
		const auto retry_delay = [&]() {
			rspamd_map_schedule_periodic(&map, RSPAMD_MAP_SCHEDULE_ERROR);
			REQUIRE(map.scheduled_check != nullptr);
			auto delay = ev_timer_remaining(map.event_loop, &map.scheduled_check->ev);
			ev_timer_stop(map.event_loop, &map.scheduled_check->ev);
			g_free(map.scheduled_check);
			map.scheduled_check = nullptr;

			return delay;
		};
		const auto now = (time_t) rspamd_get_calendar_ticks();

		SUBCASE("Retry-After of one backend wins over a far expiry from another")
		{
			map.next_check = now + 3600;
			map.error_has_retry_after = true;
			map.error_retry_after = 30;
			auto delay = retry_delay();
			CHECK(delay >= 30);
			CHECK(delay <= 60);
			CHECK(map.next_check == 0);
		}

		SUBCASE("Retry-After wins over a near expiry")
		{
			map.next_check = now + 5;
			map.error_has_retry_after = true;
			map.error_retry_after = 30;
			auto delay = retry_delay();
			CHECK(delay >= 30);
			CHECK(delay <= 60);
		}

		SUBCASE("Retry-After: 0 retries at the minimum interval")
		{
			map.next_check = now + 3600;
			map.error_has_retry_after = true;
			map.error_retry_after = 0;
			auto delay = retry_delay();
			CHECK(delay >= 2);
			CHECK(delay <= 4);
		}

		SUBCASE("backoff without Retry-After ignores the expiry too")
		{
			map.next_check = now + 3600;
			auto delay = retry_delay();
			/* First transient failure of a map with no data: 10s, jittered */
			CHECK(delay >= 10);
			CHECK(delay <= 20);
		}

		ev_loop_destroy(map.event_loop);
	}

	TEST_CASE("size limit of an HTTP map is the same in all processes")
	{
		/* The process that downloads a map has checked it against this limit */
		const std::string text(64 * 1024, 'x');
		gsize map_limit = 0;
		bool loaded = false;

		SUBCASE("the limit of the map is larger than the common one")
		{
			map_limit = text.size();
			loaded = true;
		}

		SUBCASE("the limit of the map is less than the data")
		{
			map_limit = text.size() - 1;
		}

		SUBCASE("only the common limit")
		{
			map_limit = 0;
		}

		std::string compressed(ZSTD_compressBound(text.size()), '\0');
		auto r = ZSTD_compress(compressed.data(), compressed.size(), text.data(), text.size(), 1);
		REQUIRE(!ZSTD_isError(r));

		/* Shared memory with the reply, as the downloading process leaves it */
		auto *msg = rspamd_http_new_message(HTTP_RESPONSE);
		msg->flags |= RSPAMD_HTTP_FLAG_SHMEM;
		REQUIRE(rspamd_http_message_set_body(msg, compressed.data(), r));
		auto *shm = rspamd_http_message_shmem_ref(msg);
		REQUIRE(shm != nullptr);

		struct rspamd_http_map_cache cache{};
		cache.available = 1;
		cache.len = r;
		cache.last_modified = 1;
		rspamd_strlcpy(cache.shmem_name, shm->shm_name, sizeof(cache.shmem_name));

		struct rspamd_config cfg{};
		struct rspamd_map map{};
		struct rspamd_map_shared_data shared{};
		struct rspamd_worker worker{};
		struct rspamd_dns_resolver no_resolver{};
		struct http_map_data data{};
		struct rspamd_map_backend backend{};
		void *user_data = nullptr;
		struct {
			std::string content;
			bool finished = false;
		} result;

		cfg.max_map_size = text.size() / 2;
		map.cfg = &cfg;
		map.name = (char *) "test";
		rspamd_strlcpy(map.tag, "test", sizeof(map.tag));
		map.user_data = &user_data;
		map.shared = &shared;
		map.wrk = &worker;
		/* The map is downloaded if the shared memory is not good, so do not allow that */
		map.r = &no_resolver;
		map.event_loop = ev_loop_new(EVFLAG_AUTO);
		map.poll_timeout = 60;
		map.on_load_ud = &result;
		map.read_callback = [](char *chunk, int len, struct map_cb_data *cbd, gboolean) -> char * {
			static_cast<decltype(result) *>(cbd->map->on_load_ud)->content.append(chunk, len);
			return nullptr;
		};
		map.fin_callback = [](struct map_cb_data *cbd, void **) {
			static_cast<decltype(result) *>(cbd->map->on_load_ud)->finished = !cbd->errored;
		};
		map.backends = g_ptr_array_new();
		g_ptr_array_add(map.backends, &backend);

		backend.protocol = MAP_PROTO_HTTP;
		backend.uri = backend.uri_log = (char *) "http://map.invalid/map.zst";
		backend.map = &map;
		backend.data.hd = &data;
		data.cache = &cache;
		data.host = (char *) "map.invalid";
		data.max_size = map_limit;

		rspamd_map_schedule_periodic(&map, RSPAMD_MAP_SCHEDULE_INIT);
		REQUIRE(map.scheduled_check != nullptr);
		ev_invoke(map.event_loop, &map.scheduled_check->ev, EV_TIMER);
		/* Not decomposed, as a failure would print the whole map */
		CHECK((result.content == (loaded ? text : std::string{})));
		CHECK(result.finished == loaded);

		if (map.scheduled_check != nullptr) {
			ev_timer_stop(map.event_loop, &map.scheduled_check->ev);
			g_free(map.scheduled_check);
		}
		g_ptr_array_free(map.backends, TRUE);
		ev_loop_destroy(map.event_loop);
		rspamd_http_message_shmem_unref(shm);
		rspamd_http_message_unref(msg);
	}

	TEST_CASE("map is reread once all backends are checked, and again after a failure")
	{
		static struct {
			unsigned int loaded;
			unsigned int failed;
		} stats;
		stats = {};

		struct rspamd_map map{};
		struct rspamd_map_shared_data shared{};
		struct rspamd_worker worker{};
		struct file_map_data files[2]{};
		struct rspamd_map_backend backends[2]{};
		std::string names[2];
		void *user_data = nullptr;

		map.name = (char *) "test";
		rspamd_strlcpy(map.tag, "test", sizeof(map.tag));
		map.user_data = &user_data;
		map.shared = &shared;
		map.wrk = &worker;
		map.event_loop = ev_loop_new(EVFLAG_AUTO);
		map.poll_timeout = 60;
		map.file_only = true;
		map.backends = g_ptr_array_new();
		/* The whole map is one string, every backend adds its file to it */
		map.read_callback = [](char *chunk, int len, struct map_cb_data *cbd, gboolean) -> char * {
			if (cbd->cur_data == nullptr) {
				cbd->cur_data = new std::string;
			}
			static_cast<std::string *>(cbd->cur_data)->append(chunk, len);

			return nullptr;
		};
		map.fin_callback = [](struct map_cb_data *cbd, void **target) {
			if (cbd->errored) {
				delete static_cast<std::string *>(cbd->cur_data);
				cbd->cur_data = nullptr;
				stats.failed++;
			}
			else if (cbd->cur_data != nullptr) {
				delete static_cast<std::string *>(cbd->prev_data);
				*target = cbd->cur_data;
				stats.loaded++;
			}
		};

		const auto ignore_stat = +[](struct ev_loop *, ev_stat *, int) {};

		for (unsigned int i = 0; i < 2; i++) {
			char templ[] = "/tmp/rspamd-map-test-XXXXXX";
			int fd = mkstemp(templ);
			REQUIRE(fd != -1);
			const char *line = i == 0 ? "one\n" : "two\n";
			REQUIRE(write(fd, line, strlen(line)) == (ssize_t) strlen(line));
			close(fd);
			names[i] = templ;

			files[i].filename = names[i].data();
			files[i].need_modify = TRUE;
			ev_stat_init(&files[i].st_ev, ignore_stat, files[i].filename, 0.);
			backends[i].protocol = MAP_PROTO_FILE;
			backends[i].data.fd = &files[i];
			g_ptr_array_add(map.backends, &backends[i]);
		}

		/* Runs the check that is scheduled now; files are read synchronously */
		const auto run_scheduled = [&]() {
			REQUIRE(map.scheduled_check != nullptr);
			ev_invoke(map.event_loop, &map.scheduled_check->ev, EV_TIMER);
		};
		const auto content = [&]() {
			return user_data ? *static_cast<std::string *>(user_data) : std::string{};
		};

		/* The second file has no signature, so reading it fails */
		backends[1].is_signed = TRUE;
		rspamd_map_schedule_periodic(&map, RSPAMD_MAP_SCHEDULE_INIT);
		run_scheduled();

		/* Both backends are checked before the reread, not just the first one */
		CHECK_FALSE(files[0].need_modify);
		CHECK_FALSE(files[1].need_modify);
		CHECK(stats.failed == 1);
		CHECK(stats.loaded == 0);
		CHECK(content() == "");
		CHECK(map.rebuild_pending);

		/* No file is flagged now, but the failed reread is still owed */
		backends[1].is_signed = FALSE;
		run_scheduled();
		CHECK(stats.loaded == 1);
		CHECK(content() == "one\ntwo\n");
		CHECK(map.has_data);
		CHECK_FALSE(map.rebuild_pending);

		/* Nothing has changed and nothing is owed: no more rereads */
		run_scheduled();
		CHECK(stats.loaded == 1);
		CHECK(stats.failed == 1);

		if (map.scheduled_check != nullptr) {
			ev_timer_stop(map.event_loop, &map.scheduled_check->ev);
			g_free(map.scheduled_check);
		}
		delete static_cast<std::string *>(user_data);
		for (const auto &name: names) {
			unlink(name.c_str());
		}
		g_ptr_array_free(map.backends, TRUE);
		ev_loop_destroy(map.event_loop);
	}

	/* Every insertion in order, so a repeated one is visible as well */
	using kv_entries = std::vector<std::string>;

	static void insert_kv_entry(gpointer st, gconstpointer key, gconstpointer value)
	{
		static_cast<kv_entries *>(st)->push_back(std::string{(const char *) key} + " => " +
												 (const char *) value);
	}

	/* Feeds pieces of a map the way the reader of map files does it */
	static auto parse_kv_pieces(const std::string &text, const std::vector<std::size_t> &borders) -> kv_entries
	{
		kv_entries res;
		struct rspamd_map map{};
		map.name = (char *) "test";
		rspamd_strlcpy(map.tag, "test", sizeof(map.tag));

		struct map_cb_data cbd{};
		cbd.map = &map;
		cbd.cur_data = &res;

		std::vector<char> buf;
		std::size_t start = 0;

		for (std::size_t i = 0; i <= borders.size(); i++) {
			const bool final = i == borders.size();
			const auto end = final ? text.size() : borders[i];

			/* A new vector has no spare space, so ASan sees a read past the piece */
			std::vector<char> piece{buf};
			piece.insert(piece.end(), text.begin() + start, text.begin() + end);
			piece.shrink_to_fit();
			start = end;

			auto *piece_end = piece.data() + piece.size();
			auto *rest = rspamd_parse_kv_list(piece.data(), (int) piece.size(), &cbd,
											  insert_kv_entry, "default", final);
			const bool inside = rest >= piece.data() && rest <= piece_end;
			REQUIRE(inside);
			buf.assign(rest, piece_end);
		}

		return res;
	}

	TEST_CASE("key/value map does not depend on how its data is split")
	{
		const std::string text =
			"# comment\n"
			"plain\n"
			"  indented  \n"
			"key value\n"
			"tab\tvalue with spaces   # comment\n"
			"\"quoted key\" quoted value\r\n"
			"\"esc \\\" quote\" v\n"
			"\"\" empty key\n"
			"/re[0-9]\\/x/i 5\n"
			"/slash only/\n"
			"escaped\\#hash v3\n"
			"\n \t\n\r\n"
			"glued#comment\n"
			"10.0.0.0/8 net\n"
			"last entry";
		const kv_entries expected{
			"plain => default",
			"indented => default",
			"key => value",
			"tab => value with spaces",
			"quoted key => quoted value",
			"esc \\\" quote => v",
			" => empty key",
			"/re[0-9]\\/x/i => 5",
			"/slash only/ => default",
			"escaped\\#hash => v3",
			"glued => default",
			"10.0.0.0/8 => net",
			"last => entry",
		};

		REQUIRE(parse_kv_pieces(text, {}) == expected);

		SUBCASE("two pieces")
		{
			for (std::size_t i = 0; i <= text.size(); i++) {
				CAPTURE(i);
				CHECK(parse_kv_pieces(text, {i}) == expected);
			}
		}

		SUBCASE("pieces of the same size")
		{
			for (std::size_t size = 1; size < text.size(); size++) {
				CAPTURE(size);
				std::vector<std::size_t> borders;
				for (auto i = size; i < text.size(); i += size) {
					borders.push_back(i);
				}
				CHECK(parse_kv_pieces(text, borders) == expected);
			}
		}
	}

	TEST_CASE("key/value map does not need a newline after its last line")
	{
		const std::vector<std::pair<std::string, std::string>> cases{
			{"key", "key => default"},
			{"key ", "key => default"},
			{"key \t ", "key => default"},
			{"key value", "key => value"},
			{"key value ", "key => value"},
			{"\"quoted key\"", "quoted key => default"},
			{"\"quoted key\" ", "quoted key => default"},
			{"\"quoted key\" value", "quoted key => value"},
			{"\"\"", " => default"},
			{"/re/", "/re/ => default"},
			{"/re/i", "/re/i => default"},
			{"/re/ ", "/re/ => default"},
			{"/re/ 5", "/re/ => 5"},
			/* Not closed */
			{"\"key", "key => default"},
			{"\"key\\", "key\\ => default"},
			{"/re", "/re => default"},
			{"/re\\", "/re\\ => default"},
		};

		for (const auto &c: cases) {
			const auto &line = c.first;
			CAPTURE(line);
			const kv_entries expected{"first => 1", c.second};
			CHECK(parse_kv_pieces("first 1\n" + line + "\n", {}) == expected);
			CHECK(parse_kv_pieces("first 1\n" + line, {}) == expected);
		}
	}

	TEST_CASE("key/value map with unusual lines")
	{
		using namespace std::string_literals;

		const std::vector<std::pair<std::string, kv_entries>> cases{
			{"", {}},
			{" \t\f\r\n# only a comment", {}},
			/* A backslash protects '#' in a plain key only */
			{"a#b c", {"a => default"}},
			{"a\\#b c", {"a\\#b => c"}},
			{"\\#a b", {"\\#a => b"}},
			{"/a#b/ c", {"/a#b/ => c"}},
			{"/a/\\#b c", {"/a/\\ => default"}},
			{"a b\\#c", {"a => b\\"}},
			{"\"a#b\"#c", {"a#b => default"}},
			/* Quotes and slashes hold everything up to the closing one */
			{"\"a\r\nb\" c", {"a\r\nb => c"}},
			{"/a\nb/ c", {"/a\nb/ => c"}},
			{"\" a \" b", {"a => b"}},
			{"\" \" b", {" => b"}},
			{"\"a\\\\\" b", {"a\\\\ => b"}},
			{"\"a\"b", {"a => b"}},
			{"/a/b/c d", {"/a/b/c => d"}},
			{"/", {"/ => default"}},
			/* Nothing after the quote: not an entry */
			{"a b\n\"", {"a => b"}},
			/* CR is a line end as well */
			{"a\rb c\rd", {"a => default", "b => c", "d => default"}},
			/* A key ends on \f, but only spaces and tabs are skipped before a value */
			{"a\fb", {"a => b"}},
			{"a \f\nb", {"a => ", "b => default"}},
			{"a \f#b", {"a => "}},
			/* \v is not a space */
			{"\va\vb \v", {"\va\vb => \v"}},
			/* A zero byte ends a string, but not a line */
			{"a\0b c\0d\ne"s, {"a => c", "e => default"}},
			{"\"a \0b\" c \0d"s, {"a => c"}},
			{"\0"s, {" => default"}},
			{"a \0"s, {"a => "}},
		};

		for (const auto &c: cases) {
			const auto &text = c.first;
			CAPTURE(text);
			CHECK(parse_kv_pieces(text, {}) == c.second);

			for (std::size_t i = 0; i <= text.size(); i++) {
				CAPTURE(i);
				CHECK(parse_kv_pieces(text, {i}) == c.second);
			}
		}
	}

	TEST_CASE("key/value map is not read past its end")
	{
		const auto page_size = (std::size_t) sysconf(_SC_PAGESIZE);
		auto *pages = (char *) mmap(nullptr, page_size * 2, PROT_READ | PROT_WRITE,
									MAP_PRIVATE | MAP_ANON, -1, 0);
		REQUIRE((void *) pages != MAP_FAILED);
		REQUIRE(mprotect(pages + page_size, page_size, PROT_NONE) == 0);

		const std::vector<std::pair<std::string, std::string>> cases{
			{"\"\n", " => default"},
			{"\"  ", " => default"},
			{"key \f", "key => "},
			{"key ", "key => default"},
			{"key", "key => default"},
			{"\"key\"", "key => default"},
		};

		for (const auto &c: cases) {
			const auto &text = c.first;
			CAPTURE(text);
			kv_entries res;
			struct rspamd_map map{};
			map.name = (char *) "test";
			struct map_cb_data cbd{};
			cbd.map = &map;
			cbd.cur_data = &res;

			/* The next byte after the text is not accessible */
			auto *chunk = pages + page_size - text.size();
			memcpy(chunk, text.data(), text.size());
			rspamd_parse_kv_list(chunk, (int) text.size(), &cbd, insert_kv_entry, "default", TRUE);
			CHECK(res == kv_entries{c.second});
		}

		munmap(pages, page_size * 2);
	}

	TEST_CASE("key/value map from several backends")
	{
		kv_entries res;
		struct rspamd_map map{};
		map.name = (char *) "test";
		/* All backends of a map are parsed with the same data */
		struct map_cb_data cbd{};
		cbd.map = &map;
		cbd.cur_data = &res;

		for (std::string text: {"a 1\n# no line end", "b 2\nc 3\n"}) {
			auto *end = rspamd_parse_kv_list(text.data(), (int) text.size(), &cbd,
											 insert_kv_entry, "default", TRUE);
			const bool all_parsed = end == text.data() + text.size();
			CHECK(all_parsed);
		}

		/* The comment ends with its backend, so "b" is not a part of it */
		CHECK(res == kv_entries{"a => 1", "b => 2", "c => 3"});
	}

	TEST_CASE("key/value map with nothing to parse")
	{
		kv_entries res;
		struct rspamd_map map{};
		map.name = (char *) "test";
		struct map_cb_data cbd{};
		cbd.map = &map;
		cbd.cur_data = &res;

		char text[] = "key value\n";
		const std::vector<std::pair<char *, int>> cases{{nullptr, 0}, {text, 0}, {text, -1}};

		for (const auto &c: cases) {
			for (const bool final: {false, true}) {
				const bool not_moved = rspamd_parse_kv_list(c.first, c.second, &cbd, insert_kv_entry,
															"default", final) == c.first;
				CHECK(not_moved);
			}
		}

		CHECK(res.empty());
	}

	TEST_CASE("key/value parser: a missing value is not an empty one")
	{
		const auto parse_line = [](std::string_view line) {
			auto entry = rspamd::maps::kv_parser{line, true, false}.next();
			REQUIRE(entry.has_value());
			CHECK(entry->key == "key");
			return entry->value;
		};

		CHECK_FALSE(parse_line("key").has_value());
		CHECK_FALSE(parse_line("key \t \n").has_value());
		CHECK_FALSE(parse_line("key #").has_value());
		CHECK(parse_line("key \f") == "");
		CHECK(parse_line(std::string_view{"key \0", 5}) == "");
		CHECK(parse_line("key value") == "value");
	}

	TEST_CASE("key/value parser: an incomplete entry is not consumed")
	{
		/* What is parsed and what is left in a text that is not the end of a map */
		struct test_case {
			std::string_view parsed;
			std::string_view rest;
			bool in_comment;
		};
		const std::vector<test_case> cases{
			{"", "", false},
			{"a b\n", "", false},
			{"a b\r", "", false},
			{"a b\n \t", "", false},
			{"a b\n", "key", false},
			{"a b\n  ", "key", false},
			{"a b\n", "key ", false},
			{"a b\n", "key value", false},
			{"a b\n", "\"", false},
			{"a b\n", "\"quoted # \n key", false},
			{"a b\n", "\"quoted key\\", false},
			{"a b\n", "\"quoted key\"", false},
			{"a b\n", "/re", false},
			{"a b\n", "/re\\", false},
			{"a b\n", "/re/i", false},
			{"a b#", "", true},
			{"a b\n# comment", "", true},
			{"a b\n# comment\n", "", false},
		};

		for (const auto &c: cases) {
			const auto text = std::string{c.parsed} + std::string{c.rest};
			CAPTURE(text);
			rspamd::maps::kv_parser parser{text, false, false};

			if (!c.parsed.empty()) {
				const auto entry = parser.next();
				REQUIRE(entry.has_value());
				CHECK(entry->key == "a");
			}

			CHECK_FALSE(parser.next().has_value());
			CHECK(parser.consumed() == c.parsed.size());
			CHECK(parser.in_comment() == c.in_comment);
		}
	}

	TEST_CASE("key/value parser: text that starts inside of a comment")
	{
		rspamd::maps::kv_parser parser{"\"comment\" # /\r\nkey value\r\n", true, true};

		const auto entry = parser.next();
		REQUIRE(entry.has_value());
		CHECK(entry->key == "key");
		CHECK(entry->value == "value");
		/* CR LF is one line end */
		CHECK(parser.line_number() == 1);
		CHECK_FALSE(parser.next().has_value());
	}

	/* Loads a key/value map from a file with the reader that is used in production */
	static auto load_kv_file(const std::string &content) -> kv_entries
	{
		kv_entries res;
		char fname[] = "/tmp/rspamd-map-test-XXXXXX";
		int fd = mkstemp(fname);
		REQUIRE(fd != -1);
		auto written = write(fd, content.data(), content.size());
		close(fd);

		struct rspamd_map map{};
		struct rspamd_map_shared_data shared{};
		struct file_map_data file{};
		struct rspamd_map_backend backend{};
		void *user_data = &res;

		map.name = (char *) "test";
		rspamd_strlcpy(map.tag, "test", sizeof(map.tag));
		map.user_data = &user_data;
		map.shared = &shared;
		map.event_loop = ev_loop_new(EVFLAG_AUTO);
		map.backends = g_ptr_array_new();
		map.read_callback = [](char *chunk, int len, struct map_cb_data *cbd, gboolean final) -> char * {
			cbd->cur_data = cbd->prev_data;
			return rspamd_parse_kv_list(chunk, len, cbd, insert_kv_entry, "default", final);
		};
		map.fin_callback = [](struct map_cb_data *, void **) {};

		file.filename = fname;
		ev_stat_init(&file.st_ev, +[](struct ev_loop *, ev_stat *, int) {}, fname, 0.);
		backend.protocol = MAP_PROTO_FILE;
		backend.data.fd = &file;
		g_ptr_array_add(map.backends, &backend);

		struct rspamd_config cfg{};
		cfg.maps = g_list_append(nullptr, &map);
		rspamd_map_preload(&cfg);

		g_list_free(cfg.maps);
		g_ptr_array_free(map.backends, TRUE);
		ev_loop_destroy(map.event_loop);
		unlink(fname);
		REQUIRE(written == (ssize_t) content.size());

		return res;
	}

	TEST_CASE("key/value map file that is larger than one read")
	{
		/* Map files are read by this size */
		constexpr std::size_t read_size = 1024 * 1024;

		SUBCASE("an entry on the border of two reads")
		{
			const std::string entries = "first value1\nsecond value2\nthird\nfourth  value4\n";
			const kv_entries expected{
				"first => value1",
				"second => value2",
				"third => default",
				"fourth => value4",
			};

			for (std::size_t in_first_read = 0; in_first_read < entries.size(); in_first_read++) {
				CAPTURE(in_first_read);
				std::string content(read_size - in_first_read, '#');
				content.back() = '\n';
				CHECK(load_kv_file(content + entries) == expected);
			}
		}

		SUBCASE("an entry that is larger than one read")
		{
			const std::string big(read_size * 5 / 2, 'v');

			for (const auto &before: {std::string{}, std::string{"first value1\n"}}) {
				CAPTURE(before);
				auto res = load_kv_file(before + "big " + big + "\nlast value2\n");
				if (!before.empty()) {
					REQUIRE(!res.empty());
					CHECK(res.front() == "first => value1");
					res.erase(res.begin());
				}
				REQUIRE(res.size() == 2);
				/* Not decomposed, as a failure would print megabytes */
				CHECK((res[0] == "big => " + big));
				CHECK(res[1] == "last => value2");
			}
		}
	}

	/*
	 * An event loop with a server that gives the same body for each request. The
	 * client lives in the same loop, so nothing in the server may block.
	 */
	struct map_http_server {
		struct connection {
			map_http_server &server;
			std::string request, reply;
			ev_io ev;

			connection(map_http_server &srv, int conn)
				: server(srv)
			{
				rspamd_socket_nonblocking(conn);
				ev_io_init(&ev, ready_cb, conn, EV_READ);
				ev.data = this;
				ev_io_start(server.loop, &ev);
			}

			~connection()
			{
				ev_io_stop(server.loop, &ev);
				close(ev.fd);
			}

			connection(const connection &) = delete;
			connection &operator=(const connection &) = delete;

			/* Returns false if there is nothing more to do */
			auto on_ready() -> bool
			{
				if (!reply.empty()) {
					const auto r = write(ev.fd, reply.data(), reply.size());
					if (r > 0) {
						reply.erase(0, r);
					}
					return r > 0 ? !reply.empty() : errno == EAGAIN;
				}

				char buf[1024];
				const auto r = read(ev.fd, buf, sizeof(buf));
				if (r <= 0) {
					return r < 0 && errno == EAGAIN;
				}

				request.append(buf, r);
				if (request.find("\r\n\r\n") != std::string::npos) {
					reply = server.make_reply(request.compare(0, 5, "HEAD ") == 0);
					ev_io_stop(server.loop, &ev);
					ev_io_set(&ev, ev.fd, EV_WRITE);
					ev_io_start(server.loop, &ev);
				}
				return true;
			}

			static void ready_cb(struct ev_loop *, ev_io *w, int)
			{
				auto *self = static_cast<connection *>(w->data);

				if (!self->on_ready()) {
					self->server.connections.remove_if([self](const auto &c) { return &c == self; });
				}
			}
		};

		struct ev_loop *loop = ev_loop_new(EVFLAG_AUTO);
		struct rspamd_http_context *ctx;
		std::string body;
		std::list<connection> connections;
		/* A client can close a connection before it has got the whole reply */
		void (*old_sigpipe)(int) = signal(SIGPIPE, SIG_IGN);
		int fd;
		std::uint16_t port;
		ev_io ev;

		explicit map_http_server(std::string content)
			: body(std::move(content))
		{
			struct rspamd_http_context_cfg http_cfg;
			memset(&http_cfg, 0, sizeof(http_cfg));
			/* The default context of all HTTP connections of the maps */
			ctx = rspamd_http_context_create_config(&http_cfg, loop, nullptr);

			struct sockaddr_in sin{};
			socklen_t slen = sizeof(sin);
			sin.sin_family = AF_INET;
			sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

			fd = socket(AF_INET, SOCK_STREAM, 0);
			REQUIRE(fd != -1);
			REQUIRE(bind(fd, (struct sockaddr *) &sin, sizeof(sin)) == 0);
			REQUIRE(listen(fd, 8) == 0);
			REQUIRE(getsockname(fd, (struct sockaddr *) &sin, &slen) == 0);
			port = ntohs(sin.sin_port);
			rspamd_socket_nonblocking(fd);

			ev_io_init(&ev, accept_cb, fd, EV_READ);
			ev.data = this;
			ev_io_start(loop, &ev);
		}

		~map_http_server()
		{
			connections.clear();
			ev_io_stop(loop, &ev);
			close(fd);
			rspamd_http_context_free(ctx);
			ev_loop_destroy(loop);
			signal(SIGPIPE, old_sigpipe);
		}

		map_http_server(const map_http_server &) = delete;
		map_http_server &operator=(const map_http_server &) = delete;

		auto make_reply(bool is_head) const -> std::string
		{
			char date[128];
			rspamd_http_date_format(date, sizeof(date), (time_t) rspamd_get_calendar_ticks());
			const auto head = std::string{"HTTP/1.1 200 OK\r\nConnection: close\r\nDate: "} + date +
							  "\r\nContent-Length: ";

			return is_head ? head + "0\r\n\r\n" : head + std::to_string(body.size()) + "\r\n\r\n" + body;
		}

		static void accept_cb(struct ev_loop *, ev_io *w, int)
		{
			auto *self = static_cast<map_http_server *>(w->data);
			const int conn = accept(w->fd, nullptr, nullptr);

			if (conn != -1) {
				self->connections.emplace_back(*self, conn);
			}
		}
	};

	static auto secretbox_encrypt(const std::string &text, const unsigned char *key) -> std::string
	{
		std::string out(crypto_secretbox_NONCEBYTES + crypto_secretbox_MACBYTES + text.size(), '\0');
		auto *nonce = reinterpret_cast<unsigned char *>(out.data());
		randombytes_buf(nonce, crypto_secretbox_NONCEBYTES);
		crypto_secretbox_easy(nonce + crypto_secretbox_NONCEBYTES,
							  reinterpret_cast<const unsigned char *>(text.data()), text.size(),
							  nonce, key);

		return out;
	}

	/* Bytes that are allocated now, zero if there is no way to know it */
	static auto allocated_bytes() -> std::size_t
	{
		/* Other systems do not have the second macro at all */
#ifdef __GLIBC__
#if __GLIBC_PREREQ(2, 33)
		const auto info = mallinfo2();
		return info.uordblks + info.hblkhd;
#endif
#endif
		return 0;
	}

	TEST_CASE("encrypted HTTP map is released if it cannot be cached")
	{
		static unsigned int failed;
		failed = 0;

		struct rspamd_config cfg{};
		struct rspamd_map map{};
		struct rspamd_map_shared_data shared{};
		struct rspamd_worker worker{};
		struct rspamd_http_map_cache cache{};
		struct http_map_data data{};
		struct rspamd_map_backend backend{};
		void *user_data = nullptr;

		cfg.maps_cache_dir = (char *) "/nonexistent-maps-cache-dir";
		map.cfg = &cfg;
		map.name = (char *) "test";
		rspamd_strlcpy(map.tag, "test", sizeof(map.tag));
		map.user_data = &user_data;
		map.shared = &shared;
		map.wrk = &worker;
		map.poll_timeout = 0.01;
		map.active_http = true;
		map.read_callback = [](char *, int, struct map_cb_data *, gboolean) -> char * {
			return nullptr;
		};
		map.fin_callback = [](struct map_cb_data *cbd, void **) {
			failed += cbd->errored;
		};
		map.backends = g_ptr_array_new();
		g_ptr_array_add(map.backends, &backend);

		const std::string text(32 * 1024, 'x');
		randombytes_buf(backend.secretbox_key, sizeof(backend.secretbox_key));
		backend.has_secretbox_key = TRUE;
		backend.is_encrypted = TRUE;
		backend.protocol = MAP_PROTO_HTTP;
		backend.uri = backend.uri_log = (char *) "http://127.0.0.1/map.enc";
		backend.map = &map;
		backend.data.hd = &data;

		map_http_server server{secretbox_encrypt(text, backend.secretbox_key)};
		map.event_loop = server.loop;
		data.cache = &cache;
		data.host = (char *) "127.0.0.1";
		data.path = (char *) "/map.enc";
		data.rest = (char *) "";
		data.port = server.port;

		/* The first ones also fill all kinds of caches and pools */
		constexpr unsigned int warmup = 4, checked = 16;
		std::size_t before = 0;

		rspamd_map_schedule_periodic(&map, RSPAMD_MAP_SCHEDULE_INIT);
		for (unsigned int i = 0; i < warmup + checked; i++) {
			REQUIRE(map.scheduled_check != nullptr);
			ev_invoke(server.loop, &map.scheduled_check->ev, EV_TIMER);

			/* The shared memory of the reply is released by a timer */
			while (failed == i || data.cur_cache_cbd != nullptr) {
				ev_run(server.loop, EVRUN_ONCE);
			}
			REQUIRE(failed == i + 1);

			if (i + 1 == warmup) {
				before = allocated_bytes();
			}
		}

		/* It used to leak a decrypted copy of the map each time */
		CHECK(allocated_bytes() < before + checked * text.size() / 2);

		if (map.scheduled_check != nullptr) {
			ev_timer_stop(server.loop, &map.scheduled_check->ev);
			g_free(map.scheduled_check);
		}
		g_ptr_array_free(map.backends, TRUE);
	}

	/* What a source of a map has and what must come out of it */
	struct encoded_map {
		std::string name;
		std::string body;
		/* The only limit that is large enough */
		std::size_t limit;
		bool loaded;
	};

	static auto encoded_maps(const std::string &text, const unsigned char *key) -> std::vector<encoded_map>
	{
		std::string compressed(ZSTD_compressBound(text.size()), '\0');
		auto r = ZSTD_compress(compressed.data(), compressed.size(), text.data(), text.size(), 1);
		REQUIRE(!ZSTD_isError(r));
		compressed.resize(r);

		const auto encrypted = secretbox_encrypt(text, key);
		auto damaged = encrypted;
		damaged.back() ^= 1;
		/* Nothing but the name tells that it is compressed */
		const auto skippable = std::string{"\x50\x2a\x4d\x18\x01\0\0\0x", 9} + compressed;

		return {
			{"map", text, text.size(), true},
			{"map", compressed, text.size(), true},
			{"map.zst", compressed, text.size(), true},
			{"map.zst", skippable, text.size(), true},
			{"map.zst", compressed, text.size() - 1, false},
			{"map.zst", text, text.size(), false},
			{"map.enc", encrypted, encrypted.size(), true},
			{"map.enc", damaged, damaged.size(), false},
			{"map.enc", secretbox_encrypt(compressed, key), text.size(), true},
			{"map.zst.enc", secretbox_encrypt(compressed, key), text.size(), true},
			{"map.zst.enc", secretbox_encrypt(skippable, key), text.size(), true},
			{"map.zst.enc", secretbox_encrypt(compressed, key), text.size() - 1, false},
			{"map.zst.enc", encrypted, encrypted.size(), false},
		};
	}

	static auto numbered_hosts() -> std::string
	{
		std::string text;
		for (unsigned int i = 0; i < 1000; i++) {
			text += "host" + std::to_string(i) + ".example.com\n";
		}

		return text;
	}

	/* A map that only stores its content, encrypted ones have the key already */
	static auto add_content_map(const ucl_object_t *source,
								struct rspamd_config *cfg, void **user_data,
								const unsigned char *key) -> struct rspamd_map *
	{
		auto *map = rspamd_map_add_from_ucl(
			cfg, source, "test",
			[](char *chunk, int len, struct map_cb_data *cbd, gboolean) -> char * {
				static_cast<std::string *>(cbd->prev_data)->append(chunk, len);
				return nullptr;
			},
			[](struct map_cb_data *cbd, void **) {
				cbd->map->has_data = !cbd->errored;
			},
			nullptr, user_data, nullptr, RSPAMD_MAP_DEFAULT);
		REQUIRE(map != nullptr);
		REQUIRE(map->backends->len == 1);

		auto *bk = (struct rspamd_map_backend *) g_ptr_array_index(map->backends, 0);
		memcpy(bk->secretbox_key, key, sizeof(bk->secretbox_key));
		bk->has_secretbox_key = TRUE;

		return map;
	}

	/* The first rounds also fill all kinds of caches and pools */
	template<typename F>
	static auto check_no_leaks(std::size_t map_size, F &&load) -> void
	{
		constexpr unsigned int warmup = 2, checked = 4;
		std::size_t before = 0;

		for (unsigned int i = 0; i < warmup + checked; i++) {
			if (i == warmup) {
				before = allocated_bytes();
			}
			load();
		}

		CHECK(allocated_bytes() < before + map_size);
	}

	TEST_CASE("HTTP map is decoded in the same way in all processes")
	{
		const auto text = numbered_hosts();
		unsigned char key[crypto_secretbox_KEYBYTES];
		randombytes_buf(key, sizeof(key));

		char cache_dir[] = "/tmp/rspamd-map-cache-XXXXXX";
		REQUIRE(mkdtemp(cache_dir) != nullptr);

		for (const auto &c: encoded_maps(text, key)) {
			CAPTURE(c.name);
			CAPTURE(c.body.size());
			CAPTURE(c.limit);
			map_http_server server{c.body};
			auto *cfg = rspamd_config_new(RSPAMD_CONFIG_INIT_DEFAULT);
			cfg->maps_cache_dir = cache_dir;
			/* A map can have a larger limit than others */
			cfg->max_map_size = 100;

			std::string content;
			std::vector<std::string> segments;
			void *user_data = &content;
			const auto uri = "http://127.0.0.1:" + std::to_string(server.port) + "/" + c.name;
			auto *source = ucl_object_fromstring(uri.c_str());
			auto *map = add_content_map(source, cfg, &user_data, key);
			ucl_object_unref(source);

			struct rspamd_worker worker{};
			auto *hd = ((struct rspamd_map_backend *) g_ptr_array_index(map->backends, 0))->data.hd;
			hd->max_size = c.limit;
			map->event_loop = server.loop;
			map->wrk = &worker;
			map->poll_timeout = 0.001;
			map->active_http = true;
			/* The same map in a process that does not download it */
			auto passive = *map;
			passive.active_http = false;

			const auto load = [&](struct rspamd_map *m) {
				content.clear();
				m->has_data = false;
				rspamd_map_schedule_periodic(m, RSPAMD_MAP_SCHEDULE_INIT);
				REQUIRE(m->scheduled_check != nullptr);
				ev_invoke(server.loop, &m->scheduled_check->ev, EV_TIMER);
				/* The next check is scheduled when this one is over */
				while (m->scheduled_check == nullptr) {
					ev_run(server.loop, EVRUN_ONCE);
				}
				ev_timer_stop(server.loop, &m->scheduled_check->ev);
				g_free(m->scheduled_check);
				m->scheduled_check = nullptr;

				CHECK(m->has_data == c.loaded);
				/* Not decomposed, as a failure would print the whole map */
				CHECK((content == (c.loaded ? text : std::string{})));
				segments.emplace_back(hd->cache->shmem_name);
			};

			check_no_leaks(text.size(), [&]() {
				/* Otherwise only the first round would download it */
				hd->cache->available = 0;
				load(map);
				CHECK(hd->cache->available == c.loaded);
				load(&passive);

				/* Replies are released by timers, but the last good one is kept */
				for (unsigned int i = 0; i < 10 && hd->cur_cache_cbd != nullptr; i++) {
					ev_run(server.loop, EVRUN_ONCE);
				}
				CHECK((hd->cur_cache_cbd != nullptr) == c.loaded);

				/* After a restart there is only the file with the decoded content */
				content.clear();
				rspamd_map_preload(cfg);
				CHECK((content == (c.loaded ? text : std::string{})));
			});

			rspamd_map_remove_all(cfg);
			rspamd_config_free(cfg);

			for (const auto &name: segments) {
				CHECK(shm_open(name.c_str(), O_RDONLY, 0) == -1);
			}
		}

		std::filesystem::remove_all(cache_dir);
	}

	TEST_CASE("file and static maps are decoded")
	{
		const auto text = numbered_hosts();
		unsigned char key[crypto_secretbox_KEYBYTES];
		randombytes_buf(key, sizeof(key));

		char dir[] = "/tmp/rspamd-map-files-XXXXXX";
		REQUIRE(mkdtemp(dir) != nullptr);

		const auto check = [&](const encoded_map &c, const ucl_object_t *source, const std::string &expected) {
			CAPTURE(c.name);
			CAPTURE(c.body.size());
			CAPTURE(c.limit);
			auto *cfg = rspamd_config_new(RSPAMD_CONFIG_INIT_DEFAULT);
			cfg->max_map_size = c.limit;
			std::string content;
			void *user_data = &content;
			auto *map = add_content_map(source, cfg, &user_data, key);

			check_no_leaks(text.size(), [&]() {
				content.clear();
				map->has_data = false;
				rspamd_map_preload(cfg);
				CHECK(map->has_data == c.loaded);
				CHECK((content == expected));
			});

			rspamd_map_remove_all(cfg);
			rspamd_config_free(cfg);
		};

		for (const auto &c: encoded_maps(text, key)) {
			const auto path = std::string{dir} + "/" + c.name;
			std::ofstream{path, std::ios::binary} << c.body;
			auto *file = ucl_object_fromstring(path.c_str());
			/* Unlike HTTP, a file is read as is if its name has no suffix */
			check(c, file, c.name == "map" ? c.body : c.loaded ? text
															   : std::string{});
			ucl_object_unref(file);

			if (c.name == "map.zst") {
				auto *obj = ucl_object_typed_new(UCL_OBJECT);
				ucl_object_insert_key(obj, ucl_object_fromstring("zst+static"), "url", 0, false);
				ucl_object_insert_key(obj, ucl_object_fromlstring(c.body.data(), c.body.size()), "data", 0, false);
				check(c, obj, c.loaded ? text : std::string{});
				ucl_object_unref(obj);
			}
		}

		std::filesystem::remove_all(dir);
	}

	TEST_CASE("a new worker reads a map file that has changed since it was preloaded")
	{
		char dir[] = "/tmp/rspamd-map-files-XXXXXX";
		REQUIRE(mkdtemp(dir) != nullptr);
		const auto path = std::string{dir} + "/map", other = std::string{dir} + "/other";
		std::ofstream{path} << "old\n";

		const unsigned char key[crypto_secretbox_KEYBYTES]{};
		auto *cfg = rspamd_config_new(RSPAMD_CONFIG_INIT_DEFAULT);
		auto *source = ucl_object_fromstring(path.c_str());
		std::string content, read_again;
		void *user_data = &content;
		auto *map = add_content_map(source, cfg, &user_data, key);
		rspamd_map_preload(cfg);
		REQUIRE(content == "old\n");

		SUBCASE("not changed")
		{
		}

		SUBCASE("written in place")
		{
			read_again = "old\nnew\n";
			std::ofstream{path} << read_again;
		}

		SUBCASE("replaced by a file of the same size and time")
		{
			read_again = "new\n";
			std::ofstream{other} << read_again;
			std::filesystem::last_write_time(other, std::filesystem::last_write_time(path));
			std::filesystem::rename(other, path);
		}

		SUBCASE("removed")
		{
			std::filesystem::remove(path);
		}

		content.clear();
		struct rspamd_worker worker{};
		auto *loop = ev_loop_new(EVFLAG_AUTO);
		rspamd_map_watch(cfg, loop, nullptr, &worker, RSPAMD_MAP_WATCH_SCANNER);
		REQUIRE(map->scheduled_check != nullptr);
		ev_invoke(loop, &map->scheduled_check->ev, EV_TIMER);
		CHECK(content == read_again);

		REQUIRE(map->scheduled_check != nullptr);
		ev_timer_stop(loop, &map->scheduled_check->ev);
		g_free(map->scheduled_check);
		rspamd_map_remove_all(cfg);
		rspamd_config_free(cfg);
		ev_loop_destroy(loop);
		ucl_object_unref(source);
		std::filesystem::remove_all(dir);
	}
}

#endif
