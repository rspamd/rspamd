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
#include "map_helpers.h"
#include "map_private.h"
#include "map_kv_parser.hxx"

#include <string>

char *
rspamd_parse_kv_list(
	char *chunk,
	int len,
	struct map_cb_data *data,
	rspamd_map_insert_func func,
	const char *default_value,
	gboolean final)
{
	const auto *map = data->map;
	const auto text = std::string_view{chunk, len > 0 ? (std::size_t) len : 0};
	rspamd::maps::kv_parser parser{text, final != FALSE, data->state != 0};
	/* Zero terminated copies of a key and its value, one after another */
	std::string buf;

	while (const auto entry = parser.next()) {
		buf.assign(entry->key);

		if (entry->value) {
			buf.push_back('\0');
			buf.append(*entry->value);

			const auto *key = buf.c_str();
			const auto *value = key + entry->key.size() + 1;
			func(data->cur_data, key, value);
			msg_debug_map("insert key value pair: %s -> %s; line: %d",
						  key, value, parser.line_number());
		}
		else {
			func(data->cur_data, buf.c_str(), default_value);
			msg_debug_map("insert key only pair: %s -> %s; line: %d",
						  buf.c_str(), default_value, parser.line_number());
		}
	}

	/* The next map backend is parsed with the same data */
	data->state = !final && parser.in_comment();

	return chunk + parser.consumed();
}
