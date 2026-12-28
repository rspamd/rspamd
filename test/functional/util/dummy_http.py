#!/usr/bin/env python3

import asyncio
import dummy_killer
import email.utils
import tornado.ioloop
import tornado.web
import tornado.httpserver
import ssl
import argparse
import os
import sys
import time
import traceback

class MainHandler(tornado.web.RequestHandler):
    # /map-expiring: a map with validators that expires soon after it is
    # fetched; /map-novalidators: a map that looks changed on every check.
    # See 126_http_map_expiry.robot.
    MAP_EXPIRING_ETAG = '"map-expiring-v1"'
    MAP_EXPIRING_TTL = 3

    def compute_etag(self):
        # Tornado adds an ETag to every reply on its own and answers 304 when
        # it matches; this map must have no validators at all
        if self.request.path == '/map-novalidators':
            return None
        return super().compute_etag()

    def map_expiring_headers(self):
        """Sets the validators and the expiry; returns True for a 304 reply"""
        self.set_header("ETag", self.MAP_EXPIRING_ETAG)
        self.set_header("Last-Modified", "Thu, 01 Jan 2026 00:00:00 GMT")
        self.set_header("Expires", email.utils.formatdate(
            time.time() + self.MAP_EXPIRING_TTL, usegmt=True))
        if self.request.headers.get("If-None-Match") == self.MAP_EXPIRING_ETAG:
            print("dummy_http.py: /map-expiring is revalidated", file=sys.stderr)
            self.set_status(304)
            return True
        return False

    @tornado.gen.coroutine
    def get(self, path):
        if path == '/empty':
            # Return an empty reply
            self.set_header("Content-Type", "text/plain")
            self.write("")
        elif path == '/error_403':
            # Return a 403 HTTP error
            raise tornado.web.HTTPError(403)
        elif path == '/timeout':
            # Wait for 4 seconds before returning an empty reply
            yield tornado.gen.sleep(4)
            self.set_header("Content-Type", "text/plain")
            self.write("")
        elif path == '/request':
            # Return a string 'hello world'
            self.set_header("Content-Type", "text/plain")
            self.write("hello world")
        elif path == '/map-simple':
            # Return a string 'hello map'
            self.set_header("Content-Type", "text/plain")
            self.write("hello map")
        elif path == '/map-chunked':
            # Return a sizeable map body with Transfer-Encoding: chunked:
            # flushing before the reply is finished makes Tornado omit
            # Content-Length and use chunked encoding. Rspamd has to grow its
            # receive buffer for such a reply, and used to hand the whole
            # buffer (body plus the raw tail of the last socket read plus zero
            # padding) to the map consumer, see #6261.
            self.set_header("Content-Type", "text/plain")
            yield self.flush()
            for i in range(16384):
                self.write("chunked map line %d\n" % i)
                if i % 1024 == 0:
                    yield self.flush()
            self.write("CHUNKED_MAP_END\n")
        elif path == '/map-novalidators':
            self.set_header("Content-Type", "text/plain")
            self.write("novalidators.example.com\n")
        elif path == '/map-expiring':
            if not self.map_expiring_headers():
                self.set_header("Content-Type", "text/plain")
                self.write("expiring.example.com\n")
        elif path == '/map-query':
            # Parse the 'key' argument from the HTTP request
            key = self.get_query_argument("key", default=None)
            if key == 'com.au':
                # Return a string 'hit' if 'key' is equal to 'com.au'
                self.set_header("Content-Type", "text/plain")
                self.write("1.0")
            else:
                # Return a 404 HTTP error if 'key' is not equal to 'com.au'
                raise tornado.web.HTTPError(404)
        elif path == '/settings':
            self.set_header("Content-Type", "application/json")
            self.write("{\"actions\": { \"reject\": 1.0}, \"symbols\": { \"EXTERNAL_SETTINGS\": 1.0 }}")
        elif path == '/ping':
            # A backend of rspamd_proxy, see 141_proxy_keepalive.robot
            self.write("pong\r\n")
        else:
            raise tornado.web.HTTPError(404)

    @tornado.gen.coroutine
    def post(self, path):
        if path == '/empty':
            # Return an empty reply
            self.set_header("Content-Type", "text/plain")
            self.write("")
        elif path == '/error_403':
            # Return a 403 HTTP error
            raise tornado.web.HTTPError(403)
        elif path == '/request':
            # Return a string 'hello post'
            self.set_header("Content-Type", "text/plain")
            self.write("hello post")
        elif path == '/timeout':
            # Wait for 4 seconds before returning an empty reply
            yield tornado.gen.sleep(4)
            self.set_header("Content-Type", "text/plain")
            self.write("")
        elif path == '/map-simple':
            # Return a string 'hello map'
            self.set_header("Content-Type", "text/plain")
            self.write("hello map")
        elif path == '/map-query':
            # Parse the 'key' argument from the HTTP request
            key = self.get_query_argument("key", default="")
            if key == 'com.au':
                # Return a string 'hit' if 'key' is equal to 'com.au'
                self.set_header("Content-Type", "text/plain")
                self.write("hit")
            else:
                # Return a 404 HTTP error if 'key' is not equal to 'com.au'
                raise tornado.web.HTTPError(404)
        elif path == '/settings':
            self.set_header("Content-Type", "application/json")
            self.write("{\"actions\": { \"reject\": 1.0}, \"symbols\": { \"EXTERNAL_SETTINGS\": 1.0 }}")
        elif path == '/checkv2':
            # A backend of rspamd_proxy that lets the proxy keep the connection,
            # Rspamd itself never does that. The client port tells connections
            # apart. See 141_proxy_keepalive.robot
            client_port = self.request.connection.context.address[1]
            print(f"dummy_http.py: {self.request.headers.get('Settings-ID')} "
                  f"got a message from port {client_port}", file=sys.stderr, flush=True)
            self.set_header("Connection", "keep-alive")
            self.set_header("Content-Type", "application/json")
            self.write('{"action": "no action", "score": 0.0, "required_score": 15.0, "symbols": {}}')
        else:
            raise tornado.web.HTTPError(404)

    # Requests seen by /flaky
    flaky_hits = 0

    def head(self, path):
        # Log the request headers in the exact order they arrived on the
        # wire so functional tests can assert on header presence and order
        # (used by the url_redirector stealth fingerprint test).
        hdrs = ", ".join(f"{k}={v}" for k, v in self.request.headers.get_all())
        print(f"dummy_http.py: HEAD {path} headers: {hdrs}", file=sys.stderr)
        self.set_header("Content-Type", "text/plain")
        if path == "/map-chunked":
            # Rspamd checks a map with HEAD before fetching it with GET, so
            # this has to be a plain 200 (the catch-all below is not).
            self.set_status(200)
        elif path == "/map-novalidators":
            self.set_status(200)
        elif path == "/map-expiring":
            self.map_expiring_headers()
        elif path == "/backslash_redirect":
            # A browser reads a backslash after the scheme as a slash, so
            # this leads to another host and not to a path on this one
            self.set_status(302)
            self.set_header("Location", "/\\backslash-target.example.net:%s/hello" % self.request.host.split(":")[-1])
        elif path == "/double_location":
            # Two Location headers
            self.set_status(302)
            self.add_header("Location", "http://first-target.example.net:%s/hello" % self.request.host.split(":")[-1])
            self.add_header("Location", "http://second-target.example.net:%s/hello" % self.request.host.split(":")[-1])
        elif path == "/long_non_http":
            # A target of a scheme that is not followed, as long as it gets
            self.set_status(302)
            self.set_header("Location", "javascript:" + "a" * 4000)
        elif path == "/flaky":
            # Fails on the first request and redirects on the next ones
            MainHandler.flaky_hits += 1
            if MainHandler.flaky_hits == 1:
                self.set_status(503)
            else:
                self.set_status(302)
                self.set_header("Location", "http://flaky-target.example.net:%s/hello" % self.request.host.split(":")[-1])
        elif path == "/hard_slow":
            # Takes its time to answer
            time.sleep(1.5)
            self.set_status(302)
            self.set_header("Location", "http://slow-target.example.net:%s/hello" % self.request.host.split(":")[-1])
        elif path == "/asm/unsubscribe":
            # On redirector_skip_urls_map: must never be requested
            self.set_status(302)
            self.set_header("Location", "http://unsubscribed-target.example.net:%s/hello" % self.request.host.split(":")[-1])
        elif path == "/redir_to_unsubscribe":
            # Leads to a url on redirector_skip_urls_map
            self.redirect(f"{self.request.protocol}://{self.request.host}/asm/unsubscribe?upn=chain")
        elif path == "/redirect1":
            # Send an HTTP redirect to the bind address of the server
            self.redirect(f"{self.request.protocol}://{self.request.host}/hello")
        elif path == "/redirect2":
            # Send an HTTP redirect to the bind address of the server
            self.redirect(f"{self.request.protocol}://{self.request.host}/redirect1")
        elif path == "/redirect3":
            # Send an HTTP redirect to the bind address of the server
            self.redirect(f"{self.request.protocol}://{self.request.host}/redirect4")
        elif path == "/redirect4":
            # Send an HTTP redirect to the bind address of the server
            self.redirect(f"{self.request.protocol}://{self.request.host}/redirect3")
        elif path == "/redir_to_unlisted":
            port = self.request.host.rsplit(":", 1)[-1]
            self.redirect(f"{self.request.protocol}://unlisted-redirector-target.example.net:{port}/hello")
        elif path == "/tel_redirect":
            # Send an HTTP redirect to a tel: URL (non-HTTP scheme)
            self.redirect("tel:88006007775")
        elif path == "/mailto_redirect":
            # Send an HTTP redirect to a mailto: URL (non-HTTP scheme)
            self.redirect("mailto:user@example.net")
        elif path == "/redir_to_example":
            # Redirect to a domain matching the displayed text, so the phishing
            # module sees a 1:1 redirect target and must not fire (no FP).
            self.redirect("http://www.example.com/")
        elif path == "/redir_to_query_decoy":
            # The observed destination differs from the displayed cnn.com;
            # a matching query parameter must not lower the phishing score.
            self.redirect("http://www.example.com/?url=http://www.cnn.com/")
        elif path == "/chain_intermediate_1":
            # Intermediate hop to chain_to_tel2
            self.redirect(f"{self.request.protocol}://{self.request.host}/chain_intermediate_2")
        elif path == "/chain_intermediate_2":
            # Final hop to a tel: URL
            self.redirect("tel:88006007776")
        elif path == "/relative_redirect":
            # Relative location: must be resolved against this URL; the query
            # carries a URL that must not be picked as the target instead
            self.redirect("rel/target?u=http://decoy.example.net/")
        elif path == "/rel/target":
            self.redirect("/hello")
        elif path == "/chain1":
            # Intermediate hop to chain2
            self.redirect(f"{self.request.protocol}://{self.request.host}/chain2")
        elif path == "/chain2":
            # Intermediate hop to chain3
            self.redirect(f"{self.request.protocol}://{self.request.host}/chain3")
        elif path == "/chain3":
            # Final hop
            self.redirect(f"{self.request.protocol}://{self.request.host}/hello")
        elif path == "/slow":
            # Slow redirect
            self.redirect(f"{self.request.protocol}://{self.request.host}/hello")
        elif path == "/combo_entry":
            # Redirect to a PATH-LESS wrapper that carries a percent-encoded
            # target (with its own &-separated params) plus an extra distinct
            # URL. Resolving the full target needs: keeping the query on a
            # path-less request (http path-less fix) and sending it
            # percent-encoded (redirector raw-request fix); and the extra URL
            # must NOT surface, because the followed wrapper's query is not
            # re-extracted (REDIRECTED-guard fix).
            target = "http%3A%2F%2Fdest.com%2F%3Fa%3D1%26b%3D2"
            other = "http%3A%2F%2Fother.com%2F"
            self.redirect(f"{self.request.protocol}://{self.request.host}?u={target}&other={other}")
        elif path == "/" and self.get_query_argument("u", default=None):
            # Path-less wrapper: redirect to the URL carried (percent-encoded)
            # in the u query parameter.
            self.redirect(self.get_query_argument("u"))
        else:
            self.send_response(200)
        self.set_header("Content-Type", "text/plain")

def make_app():
    return tornado.web.Application([
        (r"(/.*)", MainHandler),
    ])

async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--bind", "-b", default="127.0.0.1", help="bind address")
    parser.add_argument("--port", "-p", type=int, default=18080, help="bind port")
    parser.add_argument("--keyfile", "-k", help="server private key file")
    parser.add_argument("--certfile", "-c", help="server certificate file")
    parser.add_argument("--pidfile", "-pf", help="path to the PID file")
    args = parser.parse_args()

    print(f"dummy_http.py: Starting server on {args.bind}:{args.port}", file=sys.stderr)

    # Create the Tornado application
    app = make_app()

    # If keyfile and certfile are provided, create an HTTPS server.
    # Otherwise, create an HTTP server.
    if args.keyfile and args.certfile:
        print(f"dummy_http.py: Using SSL with cert={args.certfile}, key={args.keyfile}", file=sys.stderr)
        ssl_ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        ssl_ctx.load_cert_chain(args.certfile, args.keyfile)
        server = tornado.httpserver.HTTPServer(app, ssl_options=ssl_ctx)
    else:
        server = tornado.httpserver.HTTPServer(app)

    # Start the server
    server.bind(args.port, args.bind)
    server.start(1)

    # Write the PID to the specified PID file, if provided
    # Do this AFTER successful bind/start so we know the server is actually running
    if args.pidfile:
        dummy_killer.write_pid(args.pidfile)
        print(f"dummy_http.py: PID file written to {args.pidfile}", file=sys.stderr)

    print(f"dummy_http.py: Server started successfully, listening on {args.bind}:{args.port}", file=sys.stderr)

    await asyncio.Event().wait()

if __name__ == "__main__":
    try:
        if hasattr(asyncio, 'run') and callable(getattr(asyncio, 'run')):
            asyncio.run(main())
        else:
            loop = asyncio.get_event_loop()
            loop.run_until_complete(main())
    except Exception as e:
        print(f"dummy_http.py: FATAL ERROR: {type(e).__name__}: {e}", file=sys.stderr)
        traceback.print_exc(file=sys.stderr)
        sys.exit(1)
