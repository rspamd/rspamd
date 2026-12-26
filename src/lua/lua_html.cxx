/*-
 * Copyright 2016 Vsevolod Stakhov
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
#include "lua_common.h"
#include "message.h"
#include "libserver/html/html.h"
#include "libserver/html/html.hxx"
#include "libserver/html/html_tag.hxx"
#include "libserver/html/html_block.hxx"
#include "images.h"

#include <bitset>
#include <frozen/string.h>
#include <frozen/unordered_map.h>

/***
 * @module rspamd_html
 * This module provides different methods to access HTML tags. To get HTML context
 * from an HTML part you could use method `part:get_html()`
 * @example
rspamd_config.R_EMPTY_IMAGE = function(task)
  local tp = task:get_text_parts() -- get text parts in a message

  for _,p in ipairs(tp) do -- iterate over text parts array using `ipairs`
    if p:is_html() then -- if the current part is html part
      local hc = p:get_html() -- we get HTML context
      local len = p:get_length() -- and part's length

      if len < 50 then -- if we have a part that has less than 50 bytes of text
        local images = hc:get_images() -- then we check for HTML images

        if images then -- if there are images
          for _,i in ipairs(images) do -- then iterate over images in the part
            if i['height'] + i['width'] >= 400 then -- if we have a large image
              return true -- add symbol
            end
          end
        end
      end
    end
  end
end
 */

/***
 * @method html:has_tag(name)
 * Checks if a specified tag `name` is presented in a part
 * @param {string} name name of tag to check
 * @return {boolean} `true` if the tag exists in HTML tree
 */
LUA_FUNCTION_DEF(html, has_tag);

/***
 * @method html:check_property(name)
 * Checks if the HTML has a specific property. Here is the list of available properties:
 *
 * - `no_html` - no html tag presented
 * - `bad_element` - part has some broken elements
 * - `xml` - part is xhtml
 * - `unknown_element` - part has some unknown elements
 * - `duplicate_element` - part has some duplicate elements that should be unique (namely, `title` tag)
 * - `unbalanced` - part has unbalanced tags
 * @param {string} name name of property
 * @return {boolean} true if the part has the specified property
 */
LUA_FUNCTION_DEF(html, has_property);

/***
 * @method html:get_images()
 * Returns a table of images found in html. Each image is, in turn, a table with the following fields:
 *
 * - `src` - link to the source
 * - `height` - height in pixels
 * - `width` - width in pixels
 * - `embedded` - `true` if an image is embedded in a message
 * @return {table} table of images in html part
 */
LUA_FUNCTION_DEF(html, get_images);

/***
 * @method html:foreach_tag(tagname, callback)
 * Processes HTML tree calling the specified callback for each tag of the specified
 * type.
 *
 * Callback is called with the following attributes:
 *
 * - `tag`: html tag structure
 * - `content_length`: length of content within a tag
 *
 * Callback function should return `true` to **stop** processing and `false` to continue
 * @return nothing
 */
LUA_FUNCTION_DEF(html, foreach_tag);

/***
 * @method html:get_invisible()
 * Returns invisible content of the HTML data
 * @return
 */
LUA_FUNCTION_DEF(html, get_invisible);
/***
 * @method html:get_features()
 * Returns aggregated HTML features as a Lua table
 * @return {table} features table
 */
LUA_FUNCTION_DEF(html, get_features);

static const struct luaL_reg htmllib_m[] = {
	LUA_INTERFACE_DEF(html, has_tag),
	LUA_INTERFACE_DEF(html, has_property),
	LUA_INTERFACE_DEF(html, get_images),
	LUA_INTERFACE_DEF(html, foreach_tag),
	LUA_INTERFACE_DEF(html, get_invisible),
	LUA_INTERFACE_DEF(html, get_features),
	{"__tostring", rspamd_lua_class_tostring},
	{NULL, NULL}};

/***
 * @method html_tag:get_type()
 * Returns string representation of HTML type for a tag
 * @return {string} type of tag
 */
LUA_FUNCTION_DEF(html_tag, get_type);
/***
 * @method html_tag:get_extra()
 * Returns extra data associated with the tag
 * @return {url|image|nil} extra data associated with the tag
 */
LUA_FUNCTION_DEF(html_tag, get_extra);
/***
 * @method html_tag:get_parent()
 * Returns parent node for a specified tag
 * @return {html_tag} parent object for a specified tag
 */
LUA_FUNCTION_DEF(html_tag, get_parent);

/***
 * @method html_tag:has_anchor_parent()
 * Checks if a tag is inside of an `a` tag, at any depth. It is the same as to look
 * for `a` with `get_parent()` up to the root, but the parents are passed
 * once for all the tags of a part
 * @return {boolean} true if any parent of the tag is `a`
 */
LUA_FUNCTION_DEF(html_tag, has_anchor_parent);

/***
 * @method html_tag:get_flags()
 * Returns flags a specified tag:
 *
 * - `closed`: tag is properly closed
 * - `closing`: tag is a closing tag
 * - `broken`: tag is somehow broken
 * - `unbalanced`: tag is unbalanced
 * - `xml`: tag is xml tag
 * @return {table} table of flags
 */
LUA_FUNCTION_DEF(html_tag, get_flags);
/***
 * @method html_tag:get_content()
 * Returns content of tag (approximate for some cases)
 * @return {rspamd_text} rspamd text with tag's content
 */
LUA_FUNCTION_DEF(html_tag, get_content);
/***
 * @method html_tag:get_content_length()
 * Returns length of a tag's content
 * @return {number} size of content enclosed within a tag
 */
LUA_FUNCTION_DEF(html_tag, get_content_length);

/***
 * @method html_tag:get_style()
 * Returns style calculated for the element
 * @return {table} table associated with the style
 */
LUA_FUNCTION_DEF(html_tag, get_style);

/***
 * @method html_tag:get_attribute(name)
 * Returns value of attribute for the element
 * Refer to `html_components_map` in `src/libserver/html/html.cxx` for recognised names
 * @return {string|nil} value of the attribute
 */
LUA_FUNCTION_DEF(html_tag, get_attribute);

/***
 * @method html_tag:get_all_attributes()
 * Returns table of all attributes for the element
 * @return {table} table with attribute names as keys and values as strings
 */
LUA_FUNCTION_DEF(html_tag, get_all_attributes);

/***
 * @method html_tag:get_unknown_attributes()
 * Returns table of unknown/unrecognized attributes for the element
 * @return {table} table with unknown attribute names as keys and values as strings
 */
LUA_FUNCTION_DEF(html_tag, get_unknown_attributes);

/***
 * @method html_tag:get_children()
 * Returns array of child tags for the element
 * @return {table} array of child html_tag objects
 */
LUA_FUNCTION_DEF(html_tag, get_children);

/***
 * @method html_tag:has_attribute(name)
 * Checks if element has the specified attribute
 * @param {string} name attribute name to check
 * @return {boolean} true if attribute exists
 */
LUA_FUNCTION_DEF(html_tag, has_attribute);

/***
 * @method html_tag:get_numeric_attribute(name)
 * Returns numeric value of attribute (if supported and parseable)
 * Works for attributes like width, height, font-size, etc.
 * @param {string} name attribute name
 * @return {number|nil} numeric value or nil if not numeric/parseable
 */
LUA_FUNCTION_DEF(html_tag, get_numeric_attribute);

static const struct luaL_reg taglib_m[] = {
	LUA_INTERFACE_DEF(html_tag, get_type),
	LUA_INTERFACE_DEF(html_tag, get_extra),
	LUA_INTERFACE_DEF(html_tag, get_parent),
	LUA_INTERFACE_DEF(html_tag, has_anchor_parent),
	LUA_INTERFACE_DEF(html_tag, get_flags),
	LUA_INTERFACE_DEF(html_tag, get_content),
	LUA_INTERFACE_DEF(html_tag, get_content_length),
	LUA_INTERFACE_DEF(html_tag, get_style),
	LUA_INTERFACE_DEF(html_tag, get_attribute),
	LUA_INTERFACE_DEF(html_tag, get_all_attributes),
	LUA_INTERFACE_DEF(html_tag, get_unknown_attributes),
	LUA_INTERFACE_DEF(html_tag, get_children),
	LUA_INTERFACE_DEF(html_tag, has_attribute),
	LUA_INTERFACE_DEF(html_tag, get_numeric_attribute),
	{"__tostring", rspamd_lua_class_tostring},
	{NULL, NULL}};

static struct rspamd::html::html_content *
lua_check_html(lua_State *L, int pos)
{
	void *ud = rspamd_lua_check_udata(L, pos, rspamd_html_classname);
	luaL_argcheck(L, ud != NULL, pos, "'html' expected");
	return ud ? *((struct rspamd::html::html_content **) ud) : NULL;
}

struct lua_html_tag {
	rspamd::html::html_content *html;
	const rspamd::html::html_tag *tag;
};

static struct lua_html_tag *
lua_check_html_tag(lua_State *L, int pos)
{
	void *ud = rspamd_lua_check_udata(L, pos, rspamd_html_tag_classname);
	luaL_argcheck(L, ud != NULL, pos, "'html_tag' expected");
	return ud ? ((struct lua_html_tag *) ud) : NULL;
}

static int
lua_html_has_tag(lua_State *L)
{
	LUA_TRACE_POINT;
	auto *hc = lua_check_html(L, 1);
	const char *tagname = luaL_checkstring(L, 2);
	gboolean ret = FALSE;

	if (hc && tagname) {
		if (rspamd_html_tag_seen(hc, tagname)) {
			ret = TRUE;
		}
	}

	lua_pushboolean(L, ret);

	return 1;
}

constexpr const auto prop_map = frozen::make_unordered_map<frozen::string, int>({
	{"no_html", RSPAMD_HTML_FLAG_BAD_START},
	{"bad_start", RSPAMD_HTML_FLAG_BAD_START},
	{"bad_element", RSPAMD_HTML_FLAG_BAD_ELEMENTS},
	{"bad_elements", RSPAMD_HTML_FLAG_BAD_ELEMENTS},
	{"xml", RSPAMD_HTML_FLAG_XML},
	{"unknown_element", RSPAMD_HTML_FLAG_UNKNOWN_ELEMENTS},
	{"unknown_elements", RSPAMD_HTML_FLAG_UNKNOWN_ELEMENTS},
	{"duplicate_element", RSPAMD_HTML_FLAG_DUPLICATE_ELEMENTS},
	{"duplicate_elements", RSPAMD_HTML_FLAG_DUPLICATE_ELEMENTS},
	{"unbalanced", RSPAMD_HTML_FLAG_UNBALANCED},
	{"data_urls", RSPAMD_HTML_FLAG_HAS_DATA_URLS},
	{"cdata_in_html", RSPAMD_HTML_FLAG_CDATA_IN_HTML},
});

static int
lua_html_has_property(lua_State *L)
{
	LUA_TRACE_POINT;
	auto *hc = lua_check_html(L, 1);
	const char *propname = luaL_checkstring(L, 2);
	gboolean ret = FALSE;

	if (hc && propname) {
		auto found_prop = prop_map.find(frozen::string(propname));

		if (found_prop != prop_map.end()) {
			ret = hc->flags & found_prop->second;
		}
	}

	lua_pushboolean(L, ret);

	return 1;
}

static void
lua_html_push_image(lua_State *L, const struct html_image *img)
{
	LUA_TRACE_POINT;
	struct lua_html_tag *ltag;
	struct rspamd_url **purl;

	lua_createtable(L, 0, 7);

	if (img->src) {
		lua_pushstring(L, "src");

		if (img->flags & RSPAMD_HTML_FLAG_IMAGE_DATA) {
			struct rspamd_lua_text *t;

			t = static_cast<rspamd_lua_text *>(lua_newuserdata(L, sizeof(*t)));
			t->start = img->src;
			t->len = strlen(img->src);
			t->flags = 0;

			rspamd_lua_setclass(L, rspamd_text_classname, -1);
		}
		else {
			lua_pushstring(L, img->src);
		}

		lua_settable(L, -3);
	}

	if (img->url) {
		lua_pushstring(L, "url");
		purl = static_cast<rspamd_url **>(lua_newuserdata(L, sizeof(gpointer)));
		*purl = img->url;
		rspamd_lua_setclass(L, rspamd_url_classname, -1);
		lua_settable(L, -3);
	}

	if (img->tag) {
		lua_pushstring(L, "tag");
		ltag = static_cast<lua_html_tag *>(lua_newuserdata(L, sizeof(struct lua_html_tag)));
		ltag->tag = static_cast<rspamd::html::html_tag *>(img->tag);
		ltag->html = NULL;
		rspamd_lua_setclass(L, rspamd_html_tag_classname, -1);
		lua_settable(L, -3);
	}

	lua_pushstring(L, "height");
	lua_pushinteger(L, img->height);
	lua_settable(L, -3);
	lua_pushstring(L, "width");
	lua_pushinteger(L, img->width);
	lua_settable(L, -3);
	lua_pushstring(L, "embedded");
	lua_pushboolean(L, img->flags & RSPAMD_HTML_FLAG_IMAGE_EMBEDDED);
	lua_settable(L, -3);
	lua_pushstring(L, "data");
	lua_pushboolean(L, img->flags & RSPAMD_HTML_FLAG_IMAGE_DATA);
	lua_settable(L, -3);
}

static int
lua_html_get_images(lua_State *L)
{
	LUA_TRACE_POINT;
	auto *hc = lua_check_html(L, 1);
	unsigned int i = 1;

	if (hc != NULL) {
		lua_createtable(L, hc->images.size(), 0);

		for (const auto *img: hc->images) {
			lua_html_push_image(L, img);
			lua_rawseti(L, -2, i++);
		}
	}
	else {
		lua_newtable(L);
	}

	return 1;
}

static void
lua_html_push_block(lua_State *L, const struct rspamd::html::html_block *bl)
{
	LUA_TRACE_POINT;

	lua_createtable(L, 0, 6);

	if (bl->fg_color_mask) {
		lua_pushstring(L, "color");
		lua_createtable(L, 4, 0);
		lua_pushinteger(L, bl->fg_color.r);
		lua_rawseti(L, -2, 1);
		lua_pushinteger(L, bl->fg_color.g);
		lua_rawseti(L, -2, 2);
		lua_pushinteger(L, bl->fg_color.b);
		lua_rawseti(L, -2, 3);
		lua_pushinteger(L, bl->fg_color.alpha);
		lua_rawseti(L, -2, 4);
		lua_settable(L, -3);
	}
	if (bl->bg_color_mask) {
		lua_pushstring(L, "bgcolor");
		lua_createtable(L, 4, 0);
		lua_pushinteger(L, bl->bg_color.r);
		lua_rawseti(L, -2, 1);
		lua_pushinteger(L, bl->bg_color.g);
		lua_rawseti(L, -2, 2);
		lua_pushinteger(L, bl->bg_color.b);
		lua_rawseti(L, -2, 3);
		lua_pushinteger(L, bl->bg_color.alpha);
		lua_rawseti(L, -2, 4);
		lua_settable(L, -3);
	}

	if (bl->font_mask) {
		lua_pushstring(L, "font_size");
		lua_pushinteger(L, bl->font_size);
		lua_settable(L, -3);
	}

	lua_pushstring(L, "visible");
	lua_pushboolean(L, bl->is_visible());
	lua_settable(L, -3);

	lua_pushstring(L, "transparent");
	lua_pushboolean(L, bl->is_transparent());
	lua_settable(L, -3);
}

static int
lua_html_foreach_tag(lua_State *L)
{
	LUA_TRACE_POINT;
	auto *hc = lua_check_html(L, 1);
	const char *tagname;
	int id;
	auto any = false;
	/*
	 * Trivially destructible: luaL_error/luaL_checkstring may longjmp out
	 * of this frame without running destructors (PUC Lua built as C)
	 */
	std::bitset<Tag_MAX> tags;


	if (lua_type(L, 2) == LUA_TSTRING) {
		tagname = luaL_checkstring(L, 2);
		if (strcmp(tagname, "any") == 0) {
			any = true;
		}
		else {
			id = rspamd_html_tag_by_name(tagname);

			if (id < 0 || id >= Tag_MAX) {
				return luaL_error(L, "invalid tagname: %s", tagname);
			}


			tags.set(id);
		}
	}
	else if (lua_type(L, 2) == LUA_TTABLE) {
		lua_pushvalue(L, 2);

		for (lua_pushnil(L); lua_next(L, -2); lua_pop(L, 1)) {
			tagname = luaL_checkstring(L, -1);
			if (strcmp(tagname, "any") == 0) {
				any = TRUE;
			}
			else {
				id = rspamd_html_tag_by_name(tagname);

				if (id < 0 || id >= Tag_MAX) {
					return luaL_error(L, "invalid tagname: %s", tagname);
				}
				tags.set(id);
			}
		}

		lua_pop(L, 1);
	}

	if (hc && (any || tags.any()) && lua_isfunction(L, 3)) {
		hc->traverse_all_tags([&](const rspamd::html::html_tag *tag) -> bool {
			if (tag && (any || (tag->id >= 0 && tag->id < Tag_MAX && tags.test(tag->id)))) {
				lua_pushcfunction(L, &rspamd_lua_traceback);
				auto err_idx = lua_gettop(L);
				lua_pushvalue(L, 3);

				auto *ltag = static_cast<lua_html_tag *>(lua_newuserdata(L, sizeof(lua_html_tag)));
				ltag->tag = tag;
				ltag->html = hc;
				rspamd_lua_setclass(L, rspamd_html_tag_classname, -1);
				/*
				 * Offsets based length: transparent text is written as spaces
				 * and may be trimmed away from the visible buffer afterwards,
				 * which would make the content view shorter than the text
				 */
				lua_pushinteger(L, tag->get_content_length());

				/* Leaf flag */
				if (tag->children.empty()) {
					lua_pushboolean(L, true);
				}
				else {
					lua_pushboolean(L, false);
				}

				if (lua_pcall(L, 3, 1, err_idx) != 0) {
					msg_err("error in foreach_tag callback: %s", lua_tostring(L, -1));
					lua_settop(L, err_idx - 1);
					return false;
				}

				if (lua_toboolean(L, -1)) {
					lua_settop(L, err_idx - 1);
					return false;
				}

				lua_settop(L, err_idx - 1);
			}

			return true;
		});
	}
	else {
		return luaL_error(L, "invalid arguments");
	}

	return 0;
}

static int
lua_html_get_invisible(lua_State *L)
{
	LUA_TRACE_POINT;
	auto *hc = lua_check_html(L, 1);

	if (hc != NULL) {
		lua_new_text(L, hc->invisible.c_str(), hc->invisible.size(), false);
	}
	else {
		lua_newtable(L);
	}

	return 1;
}

static int
lua_html_get_features(lua_State *L)
{
	LUA_TRACE_POINT;
	auto *hc = lua_check_html(L, 1);

	if (hc == NULL) {
		lua_pushnil(L);
		return 1;
	}

	const struct rspamd_html_features *hf = &hc->features;

	/* Top-level table */
	lua_createtable(L, 0, 16);

	/* version */
	lua_pushstring(L, "version");
	lua_pushinteger(L, hf->version);
	lua_settable(L, -3);

	/* links subtable */
	lua_pushstring(L, "links");
	lua_createtable(L, 0, 20);

#define PUSH_FIELD(name)                \
	lua_pushstring(L, #name);           \
	lua_pushinteger(L, hf->links.name); \
	lua_settable(L, -3)

	PUSH_FIELD(total_links);
	PUSH_FIELD(affiliated_links);
	PUSH_FIELD(unaffiliated_links);
	PUSH_FIELD(confusable_like_from_links);
	PUSH_FIELD(punycode_links);
	PUSH_FIELD(ip_links);
	PUSH_FIELD(port_links);
	PUSH_FIELD(long_query_links);
	PUSH_FIELD(trackerish_links);
	PUSH_FIELD(display_mismatch_links);
	PUSH_FIELD(js_scheme_links);
	PUSH_FIELD(data_scheme_links);
	PUSH_FIELD(mailto_links);
	PUSH_FIELD(http_links);
	PUSH_FIELD(query_links);
	PUSH_FIELD(same_etld1_links);
	PUSH_FIELD(domains_total);
	PUSH_FIELD(max_links_single_domain);

#undef PUSH_FIELD

	/* set links */
	lua_settable(L, -3);

	/* forms */
	lua_pushstring(L, "forms_count");
	lua_pushinteger(L, hf->forms_count);
	lua_settable(L, -3);
	lua_pushstring(L, "forms_post_unaffiliated");
	lua_pushinteger(L, hf->forms_post_unaffiliated);
	lua_settable(L, -3);
	lua_pushstring(L, "forms_post_affiliated");
	lua_pushinteger(L, hf->forms_post_affiliated);
	lua_settable(L, -3);
	lua_pushstring(L, "has_password_input");
	lua_pushinteger(L, hf->has_password_input);
	lua_settable(L, -3);

	/* images */
	lua_pushstring(L, "images_total");
	lua_pushinteger(L, hf->images_total);
	lua_settable(L, -3);
	lua_pushstring(L, "images_external");
	lua_pushinteger(L, hf->images_external);
	lua_settable(L, -3);
	lua_pushstring(L, "images_data");
	lua_pushinteger(L, hf->images_data);
	lua_settable(L, -3);
	lua_pushstring(L, "images_tiny_external");
	lua_pushinteger(L, hf->images_tiny_external);
	lua_settable(L, -3);

	/* dom */
	lua_pushstring(L, "tags_count");
	lua_pushinteger(L, hf->tags_count);
	lua_settable(L, -3);
	lua_pushstring(L, "max_dom_depth");
	lua_pushinteger(L, hf->max_dom_depth);
	lua_settable(L, -3);

	/* visibility/text */
	lua_pushstring(L, "text_visible");
	lua_pushinteger(L, hf->text_visible);
	lua_settable(L, -3);
	lua_pushstring(L, "text_hidden");
	lua_pushinteger(L, hf->text_hidden);
	lua_settable(L, -3);
	lua_pushstring(L, "text_transparent");
	lua_pushinteger(L, hf->text_transparent);
	lua_settable(L, -3);
	lua_pushstring(L, "blocks_hidden");
	lua_pushinteger(L, hf->blocks_hidden);
	lua_settable(L, -3);
	lua_pushstring(L, "blocks_transparent");
	lua_pushinteger(L, hf->blocks_transparent);
	lua_settable(L, -3);
	lua_pushstring(L, "offscreen_blocks");
	lua_pushinteger(L, hf->offscreen_blocks);
	lua_settable(L, -3);

	/* meta/obfuscation */
	lua_pushstring(L, "meta_refresh");
	lua_pushinteger(L, hf->meta_refresh);
	lua_settable(L, -3);
	lua_pushstring(L, "meta_refresh_urls");
	lua_pushinteger(L, hf->meta_refresh_urls);
	lua_settable(L, -3);

	/* flags */
	lua_pushstring(L, "flags");
	lua_pushinteger(L, hf->flags);
	lua_settable(L, -3);

	return 1;
}

static int
lua_html_tag_get_type(lua_State *L)
{
	LUA_TRACE_POINT;
	struct lua_html_tag *ltag = lua_check_html_tag(L, 1);
	const char *tagname;

	if (ltag != NULL) {
		tagname = rspamd_html_tag_by_id(ltag->tag->id);

		if (tagname) {
			lua_pushstring(L, tagname);
		}
		else {
			lua_pushnil(L);
		}
	}
	else {
		return luaL_error(L, "invalid arguments");
	}

	return 1;
}

static int
lua_html_tag_get_parent(lua_State *L)
{
	LUA_TRACE_POINT;
	struct lua_html_tag *ltag = lua_check_html_tag(L, 1), *ptag;

	if (ltag != NULL) {
		auto *parent = ltag->tag->parent;

		if (parent) {
			ptag = static_cast<lua_html_tag *>(lua_newuserdata(L, sizeof(*ptag)));
			ptag->tag = static_cast<rspamd::html::html_tag *>(parent);
			ptag->html = ltag->html;
			rspamd_lua_setclass(L, rspamd_html_tag_classname, -1);
		}
		else {
			lua_pushnil(L);
		}
	}
	else {
		return luaL_error(L, "invalid arguments");
	}

	return 1;
}

static int
lua_html_tag_has_anchor_parent(lua_State *L)
{
	LUA_TRACE_POINT;
	struct lua_html_tag *ltag = lua_check_html_tag(L, 1);

	if (ltag != NULL) {
		lua_pushboolean(L, ltag->tag->has_anchor_parent());
	}
	else {
		return luaL_error(L, "invalid arguments");
	}

	return 1;
}

static int
lua_html_tag_get_flags(lua_State *L)
{
	LUA_TRACE_POINT;
	struct lua_html_tag *ltag = lua_check_html_tag(L, 1);
	int i = 1;

	if (ltag && ltag->tag) {
		/* Push flags */
		lua_createtable(L, 4, 0);
		if (ltag->tag->flags & FL_HREF) {
			lua_pushstring(L, "href");
			lua_rawseti(L, -2, i++);
		}
		if (ltag->tag->flags & FL_CLOSED) {
			lua_pushstring(L, "closed");
			lua_rawseti(L, -2, i++);
		}
		if (ltag->tag->flags & FL_BROKEN) {
			lua_pushstring(L, "broken");
			lua_rawseti(L, -2, i++);
		}
		if (ltag->tag->flags & FL_XML) {
			lua_pushstring(L, "xml");
			lua_rawseti(L, -2, i++);
		}
		if (ltag->tag->flags & RSPAMD_HTML_FLAG_UNBALANCED) {
			lua_pushstring(L, "unbalanced");
			lua_rawseti(L, -2, i++);
		}
	}
	else {
		return luaL_error(L, "invalid arguments");
	}

	return 1;
}

static int
lua_html_tag_get_content(lua_State *L)
{
	LUA_TRACE_POINT;
	struct lua_html_tag *ltag = lua_check_html_tag(L, 1);
	struct rspamd_lua_text *t;

	if (ltag) {

		if (ltag->html) {
			auto ct = ltag->tag->get_content(ltag->html);
			if (ct.size() > 0) {
				t = static_cast<rspamd_lua_text *>(lua_newuserdata(L, sizeof(*t)));
				rspamd_lua_setclass(L, rspamd_text_classname, -1);
				t->start = ct.data();
				t->len = ct.size();
				t->flags = 0;
			}
			else {
				lua_pushnil(L);
			}
		}
		else {
			lua_pushnil(L);
		}
	}
	else {
		return luaL_error(L, "invalid arguments");
	}

	return 1;
}

static int
lua_html_tag_get_content_length(lua_State *L)
{
	LUA_TRACE_POINT;
	struct lua_html_tag *ltag = lua_check_html_tag(L, 1);

	if (ltag) {
		lua_pushinteger(L, ltag->tag->get_content_length());
	}
	else {
		return luaL_error(L, "invalid arguments");
	}

	return 1;
}

static int
lua_html_tag_get_extra(lua_State *L)
{
	LUA_TRACE_POINT;
	struct lua_html_tag *ltag = lua_check_html_tag(L, 1);
	struct html_image *img;

	if (ltag) {
		if (!std::holds_alternative<std::monostate>(ltag->tag->extra)) {
			if (std::holds_alternative<struct html_image *>(ltag->tag->extra)) {
				img = std::get<struct html_image *>(ltag->tag->extra);
				lua_html_push_image(L, img);
			}
			else if (std::holds_alternative<struct rspamd_url *>(ltag->tag->extra)) {
				/* For A that's URL */
				auto *lua_url = static_cast<rspamd_lua_url *>(lua_newuserdata(L, sizeof(rspamd_lua_url)));
				lua_url->url = std::get<struct rspamd_url *>(ltag->tag->extra);
				rspamd_lua_setclass(L, rspamd_url_classname, -1);
			}
			else {
				/* Unknown extra ? */
				lua_pushnil(L);
			}
		}
		else {
			lua_pushnil(L);
		}
	}
	else {
		return luaL_error(L, "invalid arguments");
	}

	return 1;
}

static int
lua_html_tag_get_style(lua_State *L)
{
	LUA_TRACE_POINT;
	struct lua_html_tag *ltag = lua_check_html_tag(L, 1);

	if (ltag) {
		if (ltag->tag->block) {
			lua_html_push_block(L, ltag->tag->block);
		}
		else {
			lua_pushnil(L);
		}
	}
	else {
		return luaL_error(L, "invalid arguments");
	}

	return 1;
}

static int
lua_html_tag_get_all_attributes(lua_State *L)
{
	LUA_TRACE_POINT;
	struct lua_html_tag *ltag = lua_check_html_tag(L, 1);

	if (ltag) {
		auto all_attrs = ltag->tag->get_all_attributes();
		lua_createtable(L, 0, all_attrs.size());

		for (const auto &[name, value]: all_attrs) {
			lua_pushlstring(L, name.data(), name.size());
			lua_pushlstring(L, value.data(), value.size());
			lua_settable(L, -3);
		}
	}
	else {
		return luaL_error(L, "invalid arguments");
	}

	return 1;
}

static int
lua_html_tag_get_attribute(lua_State *L)
{
	LUA_TRACE_POINT;
	struct lua_html_tag *ltag = lua_check_html_tag(L, 1);
	gsize slen;
	const char *attr_name = luaL_checklstring(L, 2, &slen);

	if (ltag && attr_name) {
		auto maybe_attr = ltag->tag->find_component_by_name({attr_name, slen});

		if (maybe_attr) {
			lua_pushlstring(L, maybe_attr->data(), maybe_attr->size());
		}
		else {
			lua_pushnil(L);
		}
	}
	else {
		return luaL_error(L, "invalid arguments");
	}

	return 1;
}

static int
lua_html_tag_get_unknown_attributes(lua_State *L)
{
	LUA_TRACE_POINT;
	struct lua_html_tag *ltag = lua_check_html_tag(L, 1);

	if (ltag) {
		auto unknown_attrs = ltag->tag->get_unknown_components();
		lua_createtable(L, 0, unknown_attrs.size());

		for (const auto &[name, value]: unknown_attrs) {
			lua_pushlstring(L, name.data(), name.size());
			lua_pushlstring(L, value.data(), value.size());
			lua_settable(L, -3);
		}
	}
	else {
		return luaL_error(L, "invalid arguments");
	}

	return 1;
}

static int
lua_html_tag_get_children(lua_State *L)
{
	LUA_TRACE_POINT;
	struct lua_html_tag *ltag = lua_check_html_tag(L, 1);

	if (ltag) {
		lua_createtable(L, ltag->tag->children.size(), 0);

		for (int i = 0; i < ltag->tag->children.size(); i++) {
			auto *child_tag = static_cast<lua_html_tag *>(lua_newuserdata(L, sizeof(lua_html_tag)));
			child_tag->tag = ltag->tag->children[i];
			child_tag->html = ltag->html;
			rspamd_lua_setclass(L, rspamd_html_tag_classname, -1);
			lua_rawseti(L, -2, i + 1);
		}
	}
	else {
		return luaL_error(L, "invalid arguments");
	}

	return 1;
}

static int
lua_html_tag_has_attribute(lua_State *L)
{
	LUA_TRACE_POINT;
	struct lua_html_tag *ltag = lua_check_html_tag(L, 1);
	gsize slen;
	const char *attr_name = luaL_checklstring(L, 2, &slen);

	if (ltag && attr_name) {
		auto maybe_attr = ltag->tag->find_component_by_name({attr_name, slen});
		lua_pushboolean(L, maybe_attr.has_value());
	}
	else {
		return luaL_error(L, "invalid arguments");
	}

	return 1;
}

static int
lua_html_tag_get_numeric_attribute(lua_State *L)
{
	LUA_TRACE_POINT;
	struct lua_html_tag *ltag = lua_check_html_tag(L, 1);
	gsize slen;
	const char *attr_name = luaL_checklstring(L, 2, &slen);

	if (ltag && attr_name) {
		std::string_view name_view{attr_name, slen};

		// Check for numeric components
		if (name_view == "width") {
			if (auto comp = ltag->tag->find_component<rspamd::html::html_component_width>()) {
				if (auto numeric_val = comp.value()->get_numeric_value()) {
					lua_pushinteger(L, numeric_val.value());
					return 1;
				}
			}
		}
		else if (name_view == "height") {
			if (auto comp = ltag->tag->find_component<rspamd::html::html_component_height>()) {
				if (auto numeric_val = comp.value()->get_numeric_value()) {
					lua_pushinteger(L, numeric_val.value());
					return 1;
				}
			}
		}
		else if (name_view == "size") {
			if (auto comp = ltag->tag->find_component<rspamd::html::html_component_size>()) {
				if (auto numeric_val = comp.value()->get_numeric_value()) {
					lua_pushinteger(L, numeric_val.value());
					return 1;
				}
			}
		}
		else if (name_view == "font-size") {
			if (auto comp = ltag->tag->find_component<rspamd::html::html_component_font_size>()) {
				if (auto numeric_val = comp.value()->get_numeric_value()) {
					lua_pushinteger(L, numeric_val.value());
					return 1;
				}
			}
		}
		else if (name_view == "line-height") {
			if (auto comp = ltag->tag->find_component<rspamd::html::html_component_line_height>()) {
				if (auto numeric_val = comp.value()->get_numeric_value()) {
					lua_pushinteger(L, numeric_val.value());
					return 1;
				}
			}
		}
		else if (name_view == "border-width") {
			if (auto comp = ltag->tag->find_component<rspamd::html::html_component_border_width>()) {
				if (auto numeric_val = comp.value()->get_numeric_value()) {
					lua_pushinteger(L, numeric_val.value());
					return 1;
				}
			}
		}
		else if (name_view == "opacity") {
			if (auto comp = ltag->tag->find_component<rspamd::html::html_component_opacity>()) {
				if (auto numeric_val = comp.value()->get_numeric_value()) {
					lua_pushnumber(L, numeric_val.value());
					return 1;
				}
			}
		}
		else if (name_view == "min-width") {
			if (auto comp = ltag->tag->find_component<rspamd::html::html_component_min_width>()) {
				if (auto numeric_val = comp.value()->get_numeric_value()) {
					lua_pushinteger(L, numeric_val.value());
					return 1;
				}
			}
		}
		else if (name_view == "max-width") {
			if (auto comp = ltag->tag->find_component<rspamd::html::html_component_max_width>()) {
				if (auto numeric_val = comp.value()->get_numeric_value()) {
					lua_pushinteger(L, numeric_val.value());
					return 1;
				}
			}
		}
		else if (name_view == "min-height") {
			if (auto comp = ltag->tag->find_component<rspamd::html::html_component_min_height>()) {
				if (auto numeric_val = comp.value()->get_numeric_value()) {
					lua_pushinteger(L, numeric_val.value());
					return 1;
				}
			}
		}
		else if (name_view == "max-height") {
			if (auto comp = ltag->tag->find_component<rspamd::html::html_component_max_height>()) {
				if (auto numeric_val = comp.value()->get_numeric_value()) {
					lua_pushinteger(L, numeric_val.value());
					return 1;
				}
			}
		}
		else if (name_view == "cellpadding") {
			if (auto comp = ltag->tag->find_component<rspamd::html::html_component_cellpadding>()) {
				if (auto numeric_val = comp.value()->get_numeric_value()) {
					lua_pushinteger(L, numeric_val.value());
					return 1;
				}
			}
		}
		else if (name_view == "cellspacing") {
			if (auto comp = ltag->tag->find_component<rspamd::html::html_component_cellspacing>()) {
				if (auto numeric_val = comp.value()->get_numeric_value()) {
					lua_pushinteger(L, numeric_val.value());
					return 1;
				}
			}
		}
		else if (name_view == "tabindex") {
			if (auto comp = ltag->tag->find_component<rspamd::html::html_component_tabindex>()) {
				if (auto numeric_val = comp.value()->get_numeric_value()) {
					lua_pushinteger(L, numeric_val.value());
					return 1;
				}
			}
		}

		lua_pushnil(L);
	}
	else {
		return luaL_error(L, "invalid arguments");
	}

	return 1;
}

void luaopen_html(lua_State *L)
{
	rspamd_lua_new_class(L, rspamd_html_classname, htmllib_m);
	lua_pop(L, 1);
	rspamd_lua_new_class(L, rspamd_html_tag_classname, taglib_m);
	lua_pop(L, 1);
}
