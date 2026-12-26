#!/usr/bin/env python3
"""UDP stand-ins for fuzzy storages, each answers every command in its own way.

Usage: dummy_fuzzy.py PIDFILE PORT BEHAVIOUR [BEHAVIOUR ...]

The first stand-in listens on PORT, the second one on PORT + 1 and so on.
BEHAVIOUR is one of:

  closed              nothing listens on this port
  silent              never answers
  lossy               accepts a command, but only when it is sent again
  VALUE:PROB[:DELAY]  answers with this value and probability, DELAY seconds
                      later if it is set
"""

import heapq
import select
import signal
import socket
import struct
import sys
import time

import dummy_killer

ADDR = '127.0.0.1'
# struct rspamd_fuzzy_cmd: version, cmd, shingles_count, flag, value, tag, digest
COMMAND = struct.Struct('<BBBBiI64s')
# struct rspamd_fuzzy_reply: value, flag, tag, prob, digest, ts, reserved
REPLY = struct.Struct('<iIIf64sI12x')


class Storage:
    def __init__(self, port, behaviour):
        self.lossy = behaviour == 'lossy'
        self.silent = behaviour == 'silent'
        self.value, self.prob, self.delay = 0, 1.0, 0.0
        self.seen = set()

        if not (self.lossy or self.silent):
            value, prob, *delay = behaviour.split(':')
            self.value, self.prob = int(value), float(prob)
            self.delay = float(delay[0]) if delay else 0.0

        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((ADDR, port))

    def answer(self, data):
        _, _, _, flag, _, tag, digest = COMMAND.unpack(data[:COMMAND.size])

        if self.silent:
            return None
        if self.lossy and tag not in self.seen:
            self.seen.add(tag)
            return None

        return REPLY.pack(self.value, flag, tag, self.prob, digest, 0)


def main():
    pid_path, port = sys.argv[1], int(sys.argv[2])
    storages = {}

    for i, behaviour in enumerate(sys.argv[3:]):
        if behaviour != 'closed':
            storage = Storage(port + i, behaviour)
            storages[storage.sock] = storage

    dummy_killer.setup_killer(None, lambda: None)
    # The whole suite uses one process, two minutes are not enough for a slow host
    signal.alarm(600)
    dummy_killer.write_pid(pid_path)
    delayed = []

    while True:
        timeout = max(0, delayed[0][0] - time.monotonic()) if delayed else None
        ready, _, _ = select.select(list(storages), [], [], timeout)

        for sock in ready:
            data, client = sock.recvfrom(4096)
            reply = storages[sock].answer(data)

            if reply is not None:
                heapq.heappush(delayed, (time.monotonic() + storages[sock].delay,
                                         sock.fileno(), client, reply))

        while delayed and delayed[0][0] <= time.monotonic():
            _, fd, client, reply = heapq.heappop(delayed)
            next(s for s in storages if s.fileno() == fd).sendto(reply, client)


if __name__ == '__main__':
    main()
