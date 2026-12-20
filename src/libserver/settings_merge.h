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

#ifndef RSPAMD_SETTINGS_MERGE_H
#define RSPAMD_SETTINGS_MERGE_H

#include "config.h"
#include "mem_pool.h"
#include <ucl.h>

#ifdef __cplusplus
extern "C" {
#endif

struct rspamd_config;
struct rspamd_task;

/**
 * Settings layer hierarchy (lower value = lower priority). A layer also has a
 * rank inside its level (0 by default): layers are ordered by the tuple
 * (level, rank), and those that are equal in both by the collection order.
 */
enum rspamd_settings_layer {
	RSPAMD_SETTINGS_LAYER_CONFIG = 0,   /* Global config defaults */
	RSPAMD_SETTINGS_LAYER_PROFILE = 1,  /* Fast settings ID (inbound/outbound/vip) */
	RSPAMD_SETTINGS_LAYER_RULE = 2,     /* Rule-matched settings from Lua plugin */
	RSPAMD_SETTINGS_LAYER_PER_USER = 3, /* Per-user from redis or external source */
	RSPAMD_SETTINGS_LAYER_HTTP = 4,     /* HTTP header per-request override */
};

/**
 * Resolves a level by its name: `config`, `profile`, `rule`, `per_user` or
 * `http`, in any case
 * @param str level name
 * @param level where to store the level (untouched on failure)
 * @return TRUE if `str` names a level
 */
gboolean rspamd_settings_layer_from_string(const char *str,
										   enum rspamd_settings_layer *level);

/**
 * Name of a level
 * @param level layer level
 * @return static string, or NULL if the value is not one of the levels
 */
const char *rspamd_settings_layer_to_string(enum rspamd_settings_layer level);

/**
 * Opaque merge context
 */
struct rspamd_settings_merge_ctx;

/**
 * Create a new merge context allocated in the given memory pool
 * @param pool memory pool for allocations
 * @param cfg rspamd config (needed for group expansion)
 * @return new merge context
 */
struct rspamd_settings_merge_ctx *rspamd_settings_merge_ctx_create(
	rspamd_mempool_t *pool,
	struct rspamd_config *cfg);

/**
 * Add a settings layer of rank 0 to the merge context
 * @param ctx merge context
 * @param level layer priority level
 * @param name human-readable name of this layer source
 * @param settings_id numeric settings ID (0 if not ID-based)
 * @param settings UCL settings object (ref will be taken)
 */
void rspamd_settings_merge_add_layer(
	struct rspamd_settings_merge_ctx *ctx,
	enum rspamd_settings_layer level,
	const char *name,
	uint32_t settings_id,
	const ucl_object_t *settings);

/**
 * Add a settings layer with an explicit rank inside its level. A layer of a
 * higher rank relates to a layer of a lower rank of the same level exactly as
 * a layer of a higher level relates to a layer of a lower level.
 * @param ctx merge context
 * @param level layer priority level
 * @param rank rank inside the level (higher wins)
 * @param name human-readable name of this layer source
 * @param settings_id numeric settings ID (0 if not ID-based)
 * @param settings UCL settings object (ref will be taken)
 */
void rspamd_settings_merge_add_layer_ranked(
	struct rspamd_settings_merge_ctx *ctx,
	enum rspamd_settings_layer level,
	int rank,
	const char *name,
	uint32_t settings_id,
	const ucl_object_t *settings);

/**
 * Perform the merge of all added layers and return the result. The context
 * keeps its layers: more layers can be added and merged again.
 * @param ctx merge context
 * @return merged UCL settings object (caller owns the ref), or NULL if no layers
 */
ucl_object_t *rspamd_settings_merge_finalize(
	struct rspamd_settings_merge_ctx *ctx);

/**
 * Settings id that the merged result stands for: the id of the highest
 * (level, rank) layer that has one; among layers equal in both, the one added
 * later wins. Does not depend on a merge having been done.
 * @param ctx merge context
 * @return numeric settings id, or 0 if no layer has an id
 */
uint32_t rspamd_settings_merge_get_settings_id(
	const struct rspamd_settings_merge_ctx *ctx);

/**
 * Number of layers added to the context
 * @param ctx merge context (can be NULL)
 * @return number of layers
 */
gsize rspamd_settings_merge_layers_count(
	const struct rspamd_settings_merge_ctx *ctx);

/**
 * The settings layers collected for a task. The context lives in the task
 * (not in its Lua cache, which is dropped when the message is parsed) from the
 * first collected layer until the task pool is destroyed; a task that collects
 * nothing never has one.
 * @param task task
 * @param create create the context if the task has none yet
 * @return merge context, or NULL if there is none and `create` is FALSE
 */
struct rspamd_settings_merge_ctx *rspamd_task_get_settings_layers(
	struct rspamd_task *task,
	gboolean create);

#ifdef __cplusplus
}
#endif

#endif /* RSPAMD_SETTINGS_MERGE_H */
