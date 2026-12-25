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

/* Tests for the MIME expression has_only_html_part */

#ifndef RSPAMD_CXX_UNIT_HTML_ONLY_HXX
#define RSPAMD_CXX_UNIT_HTML_ONLY_HXX

#define DOCTEST_CONFIG_IMPLEMENTATION_IN_DLL
#include "doctest/doctest.h"

#include "config.h"
#include "libmime/content_type.h"
#include "libmime/message.h"
#include "libserver/task.h"

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

/* It has no header, as expressions find it by its name */
extern "C" gboolean rspamd_has_only_html_part(struct rspamd_task *task, GArray *args, void *unused);

namespace rspamd_html_only_test {

/* A task with a tree of parts that is made by a test, without the text of a message */
class parts_tree {
public:
	parts_tree()
	{
		task = rspamd_task_new(nullptr, nullptr, nullptr, nullptr, nullptr, FALSE);
		task->message = rspamd_message_new(task);
	}

	parts_tree(const parts_tree &) = delete;
	parts_tree &operator=(const parts_tree &) = delete;

	~parts_tree()
	{
		rspamd_task_free(task);
	}

	auto multipart(struct rspamd_mime_part *parent, const char *subtype) -> struct rspamd_mime_part *
	{
		auto *part = add(parent, RSPAMD_MIME_PART_MULTIPART, "multipart", subtype,
						 RSPAMD_CONTENT_TYPE_MULTIPART);
		part->specific.mp = rspamd_mempool_alloc0_type(task->task_pool, struct rspamd_mime_multipart);
		part->specific.mp->children = g_ptr_array_new();
		rspamd_mempool_add_destructor(task->task_pool, rspamd_ptr_array_free_hard,
									  part->specific.mp->children);

		return part;
	}

	/* A leaf part; when text_flags are set, it is also one of the text parts */
	auto leaf(struct rspamd_mime_part *parent, const char *type, const char *subtype, int text_flags = -1)
		-> struct rspamd_mime_text_part *
	{
		auto is_text = std::string{type} == "text";
		auto *part = add(parent, is_text ? RSPAMD_MIME_PART_TEXT : RSPAMD_MIME_PART_UNDEFINED, type, subtype,
						 is_text ? RSPAMD_CONTENT_TYPE_TEXT : 0);

		if (text_flags < 0) {
			return nullptr;
		}

		auto *txt = rspamd_mempool_alloc0_type(task->task_pool, struct rspamd_mime_text_part);
		txt->mime_part = part;
		txt->flags = text_flags;
		g_ptr_array_add(MESSAGE_FIELD(task, text_parts), txt);

		return txt;
	}

	auto html(struct rspamd_mime_part *parent) -> struct rspamd_mime_text_part *
	{
		return leaf(parent, "text", "html", RSPAMD_MIME_TEXT_PART_FLAG_HTML);
	}

	auto only_html() const -> bool
	{
		return rspamd_has_only_html_part(task, nullptr, nullptr);
	}

	/* The same answer by its definition: looks at all siblings of each HTML part */
	auto only_html_by_definition() const -> bool
	{
		const auto *text_parts = MESSAGE_FIELD(task, text_parts);

		for (unsigned int i = 0; i < text_parts->len; i++) {
			const auto *txt = (const struct rspamd_mime_text_part *) g_ptr_array_index(text_parts, i);

			if (IS_TEXT_PART_HTML(txt) && !IS_TEXT_PART_ATTACHMENT(txt) &&
				txt->alt_text_part == nullptr && !has_alternative(txt->mime_part)) {
				return true;
			}
		}

		return false;
	}

private:
	struct rspamd_task *task;

	static auto is_subtype(const struct rspamd_mime_part *part, const char *subtype) -> bool
	{
		return std::string{part->ct->subtype.begin, part->ct->subtype.len} == subtype;
	}

	static auto has_alternative(const struct rspamd_mime_part *part) -> bool
	{
		const auto *parent = part->parent_part;

		while (parent && !is_subtype(parent, "alternative")) {
			part = parent;
			parent = parent->parent_part;
		}

		if (!parent) {
			return false;
		}

		for (unsigned int i = 0; i < parent->specific.mp->children->len; i++) {
			const auto *sibling = (const struct rspamd_mime_part *)
				g_ptr_array_index(parent->specific.mp->children, i);

			if (sibling != part && (sibling->ct->flags & RSPAMD_CONTENT_TYPE_TEXT) &&
				!is_subtype(sibling, "html")) {
				return true;
			}
		}

		return false;
	}

	auto add(struct rspamd_mime_part *parent, enum rspamd_mime_part_type part_type,
			 const char *type, const char *subtype, unsigned int ct_flags) -> struct rspamd_mime_part *
	{
		auto *part = rspamd_mempool_alloc0_type(task->task_pool, struct rspamd_mime_part);
		part->ct = rspamd_mempool_alloc0_type(task->task_pool, struct rspamd_content_type);
		part->ct->type = {strlen(type), type};
		part->ct->subtype = {strlen(subtype), subtype};
		part->ct->flags = (enum rspamd_content_type_flags) ct_flags;
		part->part_type = part_type;
		part->parent_part = parent;

		if (parent) {
			g_ptr_array_add(parent->specific.mp->children, part);
		}

		return part;
	}
};

}// namespace rspamd_html_only_test

TEST_SUITE("html_only")
{
	using namespace rspamd_html_only_test;

	TEST_CASE("has_only_html_part")
	{
		parts_tree tree;

		SUBCASE("no parts")
		{
			CHECK(!tree.only_html());
		}
		SUBCASE("html without a multipart")
		{
			tree.html(nullptr);
			CHECK(tree.only_html());
		}
		SUBCASE("many html parts with one alternative")
		{
			auto *alt = tree.multipart(nullptr, "alternative");
			for (int i = 0; i < 1000; i++) {
				tree.html(alt);
			}
			CHECK(tree.only_html());
			tree.leaf(alt, "text", "calendar");
			CHECK(!tree.only_html());
		}
		SUBCASE("other types are no alternative")
		{
			auto *alt = tree.multipart(nullptr, "alternative");
			tree.html(alt);
			tree.leaf(alt, "application", "pdf");
			CHECK(tree.only_html());
		}
		SUBCASE("a part is not its own alternative")
		{
			/* Declared as text/plain, but the content is HTML */
			auto *alt = tree.multipart(nullptr, "alternative");
			tree.leaf(alt, "text", "plain", RSPAMD_MIME_TEXT_PART_FLAG_HTML);
			CHECK(tree.only_html());

			/* Two of them are alternatives of each other */
			tree.leaf(alt, "text", "plain", RSPAMD_MIME_TEXT_PART_FLAG_HTML);
			CHECK(!tree.only_html());
		}
		SUBCASE("a part is an alternative of the others only")
		{
			auto *alt = tree.multipart(nullptr, "alternative");
			tree.html(alt);
			CHECK(tree.only_html());
			auto *txt = tree.leaf(alt, "text", "plain", RSPAMD_MIME_TEXT_PART_FLAG_HTML);
			CHECK(tree.only_html());
			txt->alt_text_part = txt;
			CHECK(!tree.only_html());
		}
		SUBCASE("html in a branch of the alternative")
		{
			auto *alt = tree.multipart(nullptr, "alternative");
			auto *related = tree.multipart(alt, "related");
			tree.html(related);
			tree.leaf(related, "text", "css");
			CHECK(tree.only_html());
			tree.leaf(alt, "text", "calendar");
			CHECK(!tree.only_html());
		}
		SUBCASE("attachments do not count")
		{
			tree.leaf(nullptr, "text", "html",
					  RSPAMD_MIME_TEXT_PART_FLAG_HTML | RSPAMD_MIME_TEXT_PART_ATTACHMENT);
			CHECK(!tree.only_html());
		}
	}

	TEST_CASE("has_only_html_part of many trees")
	{
		std::uint32_t state = 42;
		auto next = [&state](unsigned int max) -> unsigned int {
			state = state * 1664525u + 1013904223u;
			return (state >> 16) % max;
		};
		unsigned int positive = 0;

		for (unsigned int i = 0; i < 20000; i++) {
			parts_tree tree;
			std::vector<struct rspamd_mime_part *> multiparts{
				tree.multipart(nullptr, next(4) ? "alternative" : "mixed")};

			for (unsigned int j = next(12); j > 0; j--) {
				auto *parent = multiparts[next(multiparts.size())];
				static const char *subtypes[] = {"alternative", "alternative", "mixed", "related"};

				switch (next(8)) {
				case 0:
				case 1:
					multiparts.push_back(tree.multipart(parent, subtypes[next(4)]));
					break;
				case 2:
					tree.leaf(parent, "text", "calendar");
					break;
				case 3:
					tree.leaf(parent, "text", "plain", next(2) ? RSPAMD_MIME_TEXT_PART_FLAG_HTML : 0);
					break;
				case 4:
					tree.leaf(parent, "image", "gif");
					break;
				default: {
					auto *txt = tree.html(parent);
					if (next(3) == 0) {
						/* An alternative was found when the message was read */
						txt->alt_text_part = txt;
					}
					break;
				}
				}
			}

			const auto expected = tree.only_html_by_definition();
			positive += expected;
			REQUIRE_MESSAGE(tree.only_html() == expected, "tree ", i);
		}

		CHECK(positive > 1000);
		CHECK(positive < 19000);
	}
}

#endif
