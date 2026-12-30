#!/usr/bin/env python3
"""A fuzzy storage that sends TCP frames with a wrong length.

usage: dummy_fuzzy_tcp.py port pid_path

It serves one connection for each of LENGTHS and exits. The command that comes
over the connection is answered by a header with this length followed by a
valid frame, then `<length>: closed` or `<length>: alive` is printed depending
on what the client does with the connection. Commands that come over UDP are
answered as misses.
"""

import socket
import struct
import sys
import threading

import dummy_killer

# None is for no wrong header at all
LENGTHS = (None, 0, 0x4000, 0x8090, 0x0200)
ALIVE_TIMEOUT = 2.0


def make_reply(cmd, found):
    tag = struct.unpack_from('<I', cmd, 8)[0]
    # value, flag, tag, probability, digest, timestamp, number of extra flags
    return struct.pack('<iIIf64sI60x', found, 50, tag, found, cmd[12:76], 0)


def serve_udp(sock):
    while True:
        cmd, addr = sock.recvfrom(4096)
        sock.sendto(make_reply(cmd, 0), addr)


def is_alive(conn, length):
    size = struct.unpack('<H', conn.recv(2, socket.MSG_WAITALL))[0]
    reply = make_reply(conn.recv(size, socket.MSG_WAITALL), 1)
    header = b'' if length is None else struct.pack('<H', length)
    conn.sendall(header + struct.pack('<H', len(reply)) + reply)
    conn.settimeout(ALIVE_TIMEOUT)
    try:
        return conn.recv(1) != b''
    except socket.timeout:
        return True
    except ConnectionError:
        return False


if __name__ == '__main__':
    address = ('127.0.0.1', int(sys.argv[1]))
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(address)
    tcp = socket.create_server(address)
    dummy_killer.setup_killer(tcp)
    threading.Thread(target=serve_udp, args=(udp,), daemon=True).start()
    dummy_killer.write_pid(sys.argv[2])

    for cur in LENGTHS:
        with tcp.accept()[0] as client:
            print('{}: {}'.format('none' if cur is None else hex(cur),
                                  'alive' if is_alive(client, cur) else 'closed'),
                  flush=True)
