/*
 * Copyright 2025 Vsevolod Stakhov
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

#ifdef BACKWARD_ENABLE

#include "contrib/backward-cpp/backward.hpp"
#include "contrib/fmt/include/fmt/base.h"
#include "logger.h"
#include <unwind.h>
#include <cstdint>
#include <cstring>

namespace rspamd {

namespace {
struct unwind_cbd {
	void **buf;
	size_t cap;
	size_t n;
};

_Unwind_Reason_Code unwind_collect(struct _Unwind_Context *ctx, void *p)
{
	auto *d = static_cast<unwind_cbd *>(p);

	if (d->n >= d->cap) {
		return _URC_END_OF_STACK;
	}

	int ip_before_insn = 0;
	auto ip = _Unwind_GetIPInfo(ctx, &ip_before_insn);

	/* A return address points after the call: make it point into the call instruction */
	if (!ip_before_insn && ip != 0) {
		ip -= 1;
	}

	d->buf[d->n++] = reinterpret_cast<void *>(ip);

	return _URC_NO_REASON;
}

void log_trace_line(const backward::ResolvedTrace &trace, size_t i)
{
	auto trace_line = fmt::format("#{}: [{}]: ", i, trace.addr);

	if (!trace.source.filename.empty()) {
		trace_line += fmt::format("{}:{} in {}", trace.source.filename, trace.source.line, trace.source.function);
	}
	else {
		trace_line += fmt::format("{} in {}", trace.object_filename, trace.object_function);
	}

	msg_err("%s", trace_line.c_str());
}
}// namespace

void log_backtrace(void)
{
	using namespace backward;
	StackTrace st;
	st.load_here(128);

	TraceResolver tr;
	tr.load_stacktrace(st);

	for (auto i = 0ul; i < st.size(); ++i) {
		log_trace_line(tr.resolve(st[i]), i);
	}
}

}// namespace rspamd
#endif

extern "C" void rspamd_print_crash(void);
extern "C" size_t rspamd_capture_backtrace(void **addrs, size_t cap, size_t limit, void *pc);
extern "C" void rspamd_print_backtrace_addrs(void *const *addrs, size_t n);

/*
 * Raw return addresses of the calling thread, no allocation (for a signal
 * handler). Frames before the one at pc (the interrupted code, from the
 * ucontext) are dropped when pc is given and found. cap is the capacity of
 * addrs and should exceed limit by a few frames of the handler itself.
 */
size_t rspamd_capture_backtrace(void **addrs, size_t cap, size_t limit, void *pc)
{
#ifdef BACKWARD_ENABLE
	rspamd::unwind_cbd d{addrs, cap, 0};

	_Unwind_Backtrace(rspamd::unwind_collect, &d);

	size_t start = 0;

	if (pc != nullptr) {
		for (size_t i = 0; i < d.n; i++) {
			auto diff = reinterpret_cast<uintptr_t>(addrs[i]) - reinterpret_cast<uintptr_t>(pc);

			if (diff + 1 <= 2) { /* pc - 1, pc, pc + 1 */
				start = i;
				break;
			}
		}
	}

	size_t n = d.n - start;

	if (n > limit) {
		n = limit;
	}

	if (start > 0) {
		memmove(addrs, addrs + start, n * sizeof(void *));
	}

	return n;
#else
	(void) addrs;
	(void) cap;
	(void) limit;
	(void) pc;
	return 0;
#endif
}

/* Symbolises and logs addresses captured by rspamd_capture_backtrace */
void rspamd_print_backtrace_addrs(void *const *addrs, size_t n)
{
#ifdef BACKWARD_ENABLE
	using namespace backward;
	TraceResolver tr;

	tr.load_addresses(addrs, static_cast<int>(n));

	for (size_t i = 0; i < n; i++) {
		rspamd::log_trace_line(tr.resolve(ResolvedTrace(Trace(addrs[i], i))), i);
	}
#else
	(void) addrs;
	(void) n;
#endif
}

void rspamd_print_crash(void)
{
#ifdef BACKWARD_ENABLE
	rspamd::log_backtrace();
#endif
}