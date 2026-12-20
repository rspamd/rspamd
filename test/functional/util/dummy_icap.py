#!/usr/bin/env python3

"""A one-connection ICAP server that announces itself as F-Secure.

OPTIONS is answered with the F-Secure Server header, so rspamd adds its
F-Secure extra headers to the RESPMOD request. RESPMOD is answered with an
X-Virus-ID that echoes the X-Mail-From and X-Rcpt-To headers it got (or
`none`), so a test can see them in the options of the scanner symbol.

Usage: dummy_icap.py <port> [pidfile]
"""

import re
import socket
import socketserver
import sys

import dummy_killer
import dummy_pidfile


class ICAPHandler(socketserver.BaseRequestHandler):

    def recv_more(self):
        data = self.request.recv(65536)
        if not data:
            raise EOFError("connection closed")
        self.buf += data

    def recv_until(self, marker):
        while marker not in self.buf:
            self.recv_more()
        idx = self.buf.index(marker) + len(marker)
        out, self.buf = self.buf[:idx], self.buf[idx:]
        return out

    def recv_exact(self, n):
        while len(self.buf) < n:
            self.recv_more()
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def read_icap_head(self):
        head = self.recv_until(b"\r\n\r\n").decode("latin-1")
        lines = head.split("\r\n")
        method = lines[0].split(" ", 1)[0]
        headers = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        return method, headers

    def skip_encapsulated(self, headers):
        """Read the encapsulated HTTP headers and the chunked body"""
        enc = headers.get("encapsulated", "")
        m = re.search(r"res-body=(\d+)", enc)
        if not m:
            return
        self.recv_exact(int(m.group(1)))
        while True:
            line = self.recv_until(b"\r\n")
            size = int(line.strip().split(b";")[0], 16)
            if size == 0:
                self.recv_until(b"\r\n")
                return
            self.recv_exact(size + 2)

    def handle(self):
        self.buf = b""
        try:
            while True:
                method, headers = self.read_icap_head()
                print("%s %s" % (method, headers), flush=True)

                if method == "OPTIONS":
                    self.request.sendall(
                        b"ICAP/1.0 200 OK\r\n"
                        b"Methods: RESPMOD\r\n"
                        b"Server: F-Secure ICAP Server\r\n"
                        b"ISTag: \"dummy\"\r\n"
                        b"Encapsulated: null-body=0\r\n\r\n")
                    continue

                if method == "RESPMOD":
                    self.skip_encapsulated(headers)
                    seen = "mail-from=%s, rcpt-to=%s" % (
                        headers.get("x-mail-from", "none"),
                        headers.get("x-rcpt-to", "none"))
                    self.request.sendall(
                        b"ICAP/1.0 200 OK\r\n"
                        b"ISTag: \"dummy\"\r\n" +
                        ("X-Virus-ID: %s\r\n" % seen).encode("latin-1") +
                        b"Encapsulated: null-body=0\r\n\r\n")
                return
        except EOFError:
            return


if __name__ == "__main__":
    HOST = "127.0.0.1"
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 1344

    server = socketserver.TCPServer((HOST, port), ICAPHandler,
                                    bind_and_activate=False)
    server.allow_reuse_address = True
    server.server_bind()
    server.server_activate()

    dummy_killer.setup_killer(server)
    pid_path = sys.argv[2] if len(sys.argv) > 2 else dummy_pidfile.pid_path('icap', port)
    dummy_killer.write_pid(pid_path)

    try:
        server.handle_request()
    except socket.error:
        print("Socket closed")

    server.server_close()
