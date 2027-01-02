/*
 * Copyright 2027 Vsevolod Stakhov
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

#ifndef RSPAMD_MEMPOOL_ALLOWANCE_HXX
#define RSPAMD_MEMPOOL_ALLOWANCE_HXX

#pragma once

#include "config.h"
#include "libutil/mem_pool.h"

#include <cstddef>

namespace rspamd {

/*
 * The amount of some work that is left for everything that uses a memory pool,
 * e.g. for all the parts of a message: it is kept in a variable of the pool and
 * starts from `initial`
 */
class mempool_allowance {
public:
	mempool_allowance(rspamd_mempool_t *pool, const char *name, std::size_t initial)
		: left(static_cast<std::size_t *>(rspamd_mempool_get_variable(pool, name)))
	{
		if (left == nullptr) {
			left = rspamd_mempool_alloc_type(pool, std::size_t);
			*left = initial;
			rspamd_mempool_set_variable(pool, name, left, nullptr);
		}
	}

	auto remaining() const -> std::size_t
	{
		return *left;
	}

	/* Takes the amount if there is so much left; once it is not, nothing is left */
	auto take(std::size_t amount) -> bool
	{
		if (amount > *left) {
			*left = 0;

			return false;
		}

		*left -= amount;

		return true;
	}

private:
	std::size_t *left;
};

}// namespace rspamd

#endif//RSPAMD_MEMPOOL_ALLOWANCE_HXX
