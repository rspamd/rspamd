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

/*
 * A reply with no records and no EDNS section is just a header and the
 * question: 12 + 6 + 4 bytes for "a.io". Such replies must be accepted.
 */

#ifndef RSPAMD_CXX_UNIT_RDNS_SHORT_REPLY_HXX
#define RSPAMD_CXX_UNIT_RDNS_SHORT_REPLY_HXX

#include "config.h"

#define DOCTEST_CONFIG_IMPLEMENTATION_IN_DLL
#include "doctest/doctest.h"

#include "contrib/libev/ev.h"
#include "contrib/librdns/rdns.h"
#include "contrib/librdns/rdns_ev.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#include <cstring>

namespace rdns_short_reply_test {

struct dns_server {
	ev_io io;
	int fd = -1;
	uint8_t rcode = 0;
	int queries = 0;

	static void cb(struct ev_loop *, ev_io *w, int)
	{
		auto *self = static_cast<dns_server *>(w->data);
		uint8_t buf[512];
		struct sockaddr_storage from;
		socklen_t fromlen = sizeof(from);
		auto r = recvfrom(self->fd, buf, sizeof(buf), 0,
						  (struct sockaddr *) &from, &fromlen);

		if (r < 12) {
			return;
		}

		self->queries++;

		/* Skip the question name to drop the additional (EDNS) section */
		ssize_t pos = 12;

		while (pos < r && buf[pos] != 0) {
			pos += buf[pos] + 1;
		}

		pos += 1 + 4;

		if (pos > r) {
			return;
		}

		buf[2] = 0x84;               /* QR, AA */
		buf[3] = 0x80 | self->rcode; /* RA */
		buf[6] = buf[7] = 0;         /* ANCOUNT */
		buf[8] = buf[9] = 0;         /* NSCOUNT */
		buf[10] = buf[11] = 0;       /* ARCOUNT */

		sendto(self->fd, buf, pos, 0, (struct sockaddr *) &from, fromlen);
	}
};

struct reply_state {
	struct ev_loop *loop;
	int replies = 0;
	enum dns_rcode code = RDNS_RC_INVALID;
};

static void
reply_cb(struct rdns_reply *reply, void *arg)
{
	auto *st = static_cast<reply_state *>(arg);

	st->replies++;
	st->code = reply->code;
	ev_break(st->loop, EVBREAK_ALL);
}

static enum dns_rcode
resolve_with_short_reply(uint8_t rcode, int *queries)
{
	auto *loop = ev_loop_new(EVFLAG_AUTO);
	REQUIRE(loop != nullptr);

	dns_server srv;
	srv.rcode = rcode;
	srv.fd = socket(AF_INET, SOCK_DGRAM, 0);
	REQUIRE(srv.fd != -1);

	struct sockaddr_in sin;
	memset(&sin, 0, sizeof(sin));
	sin.sin_family = AF_INET;
	sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	REQUIRE(bind(srv.fd, (struct sockaddr *) &sin, sizeof(sin)) == 0);
	socklen_t slen = sizeof(sin);
	REQUIRE(getsockname(srv.fd, (struct sockaddr *) &sin, &slen) == 0);

	ev_io_init(&srv.io, &dns_server::cb, srv.fd, EV_READ);
	srv.io.data = &srv;
	ev_io_start(loop, &srv.io);

	auto *resolver = rdns_resolver_new(RDNS_RESOLVER_DEFAULT);
	rdns_bind_libev(resolver, loop);
	REQUIRE(rdns_resolver_add_server(resolver, "127.0.0.1", ntohs(sin.sin_port),
									 0, 1) != nullptr);
	REQUIRE(rdns_resolver_init(resolver));

	reply_state st;
	st.loop = loop;
	REQUIRE(rdns_make_request_full(resolver, reply_cb, &st, 1.0, 0, 1,
								   "a.io", RDNS_REQUEST_AAAA) != nullptr);
	ev_run(loop, 0);

	CHECK(st.replies == 1);
	*queries = srv.queries;

	ev_io_stop(loop, &srv.io);
	close(srv.fd);
	rdns_resolver_release(resolver);
	ev_loop_destroy(loop);

	return st.code;
}

TEST_SUITE("rdns_short_reply")
{
	TEST_CASE("empty NOERROR reply without EDNS is not a timeout")
	{
		int queries = 0;

		CHECK(resolve_with_short_reply(0, &queries) == RDNS_RC_NOREC);
		CHECK(queries == 1);
	}

	TEST_CASE("NXDOMAIN reply without EDNS is not a timeout")
	{
		int queries = 0;

		CHECK(resolve_with_short_reply(3, &queries) == RDNS_RC_NXDOMAIN);
		CHECK(queries == 1);
	}
}

}// namespace rdns_short_reply_test

#endif
