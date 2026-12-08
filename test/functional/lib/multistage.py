"""Wire-level DATA continuation regressions, independent of libmilter."""
import hashlib
import http.client
import http.server
import json
import socket
import struct
import threading
import time

KEY = b'test-only-multistage-shared-key-01'


def _seal(kind, payload, key=KEY):
    body = json.dumps(payload, separators=(',', ':')).encode()
    mac = hashlib.blake2b(b'rspamd-multistage-v1\0' + kind.encode() + b'\0' + body,
                         key=key).hexdigest().encode()
    return mac + b'.' + body


class Milter:
    def __init__(self, host, port, ip='192.0.2.1', helo='mail.example.com'):
        self.sock = socket.create_connection((host, int(port)), timeout=5)
        self.send(b'O', struct.pack('!III', 6, 0x1ff, 0x1fffff))
        command, data = self.read()
        assert command == b'O'
        _, _, protocol = struct.unpack('!III', data)
        assert not protocol & 0x10000, 'NR_DATA must be disabled'
        family = b'6' if ':' in ip else b'4'
        self.send(b'C', b'mail.example.com\0' + family + struct.pack('!H', 25) + ip.encode() + b'\0')
        self.send(b'H', helo.encode() + b'\0')

    def send(self, command, data=b''):
        self.sock.sendall(struct.pack('!I', 1 + len(data)) + command + data)

    def exact(self, size):
        result = b''
        while len(result) < size:
            part = self.sock.recv(size - len(result))
            assert part, 'milter closed before replying'
            result += part
        return result

    def read(self):
        size, = struct.unpack('!I', self.exact(4))
        assert 0 < size < 1024 * 1024
        frame = self.exact(size)
        return frame[:1], frame[1:]

    def envelope(self, sender='continue'):
        self.send(b'M', ('<' + sender + '@example.com>\0').encode())
        self.send(b'R', b'<recipient@example.org>\0')

    def data(self):
        self.send(b'T')
        command, data = self.read()
        self.data_reply = data

        if command == b'y':
            assert data.endswith(b'\0') and len(data) <= 511, data
            assert b'\r' not in data and b'\n' not in data, data
            code, enhanced, _ = data[:-1].split(b' ', 2)
            assert (code, enhanced) in ((b'554', b'5.7.1'), (b'451', b'4.7.1')), data
            return b'r' if code == b'554' else b't'

        return command

    def eom(self, expected):
        command, headers = self.finish_message()
        assert command in (b'a', b'c'), command
        assert headers.get('X-Multistage-Test') == expected, headers

    def finish_message(self, headers=None, body=b'A real message body.\r\n'):
        for name, value in (headers or [('From', 'sender@example.com'),
                                       ('To', 'recipient@example.org')]):
            self.send(b'L', name.encode() + b'\0' + value.encode() + b'\0')
        self.send(b'N')
        self.send(b'B', body)
        self.send(b'E')
        added = {}
        for _ in range(32):
            command, data = self.read()
            if command == b'h':
                name, value = data.split(b'\0')[:2]
                added[name.decode()] = value.decode().strip()
            if command in (b'a', b'c', b'r', b't', b'y', b'd'):
                return command, added
        raise AssertionError('no final EOM response')

    def close(self):
        try:
            self.send(b'Q')
        finally:
            self.sock.close()


def multistage_transaction(host, port, scenario):
    client = Milter(host, port)
    try:
        client.envelope(scenario if scenario in ('reject', 'defer', 'async', 'timeout') else 'continue')
        if scenario == 'no_data':
            client.eom('full')
            return
        if scenario == 'abort':
            client.send(b'A')
            client.envelope('async')
            client.send(b'T')
            client.send(b'A')
            client.envelope()
            assert client.data() == b'c'
            client.eom('replayed')
            return
        expected = {'reject': b'r', 'defer': b't'}.get(scenario, b'c')
        assert client.data() == expected

        if expected != b'c':
            reply = {'reject': b'554 5.7.1 test sender policy\0',
                     'defer': b'451 4.7.1 test temporary policy\0'}[scenario]
            assert client.data_reply == reply, client.data_reply

        if expected == b'c':
            client.eom('full' if scenario == 'timeout' else 'replayed')
        else:
            # RSET (ABORT) and a new EHLO. An EHLO without RSET arrives as
            # HELO followed by ABORT: see multistage_data_retry.
            client.send(b'A')
            client.send(b'H', b'new.example.com\0')

        # Reuse the same SMTP connection after both early terminals and EOM.
        client.envelope()
        assert client.data() == b'c'
        client.eom('replayed')
    finally:
        client.close()


def _http(host, port, path, body, headers=None):
    conn = http.client.HTTPConnection(host, int(port), timeout=5)
    try:
        conn.request('POST', path, body, headers or {})
        response = conn.getresponse()
        return response.status, response.read(), response.getheader('Content-Type')
    finally:
        conn.close()


def multistage_fallback(host, proxy_port, stub_port, scanner_port, failure):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            body = self.rfile.read(int(self.headers['Content-Length']))
            if self.path == '/checkdata':
                if failure == 'disconnect':
                    self.close_connection = True
                    return
                # A syntactically valid signed-looking reject from an untrusted scanner.
                request = json.loads(body[129:])
                result = dict(version=1, issued=time.time(), id=request['id'],
                              binding='wrong', decision='reject')
                body = _seal('data-response', result, b'wrong-key-for-multistage-test-0001')
                code, content_type = 200, 'application/json'
            else:
                code, body, content_type = _http(host, scanner_port, self.path, body,
                                                dict(self.headers))
            self.send_response(code)
            self.send_header('Content-Length', str(len(body)))
            if content_type:
                self.send_header('Content-Type', content_type)
            self.end_headers()
            self.wfile.write(body)

    server = http.server.ThreadingHTTPServer((host, int(stub_port)), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    client = None
    try:
        client = Milter(host, proxy_port)
        client.envelope()
        assert client.data() == b'c'
        client.eom('full')
    finally:
        if client:
            client.close()
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def multistage_authentication(host, port):
    request = dict(version=1, issued=time.time(), id='a' * 32,
                   metadata=dict(ip='192.0.2.1', helo='mail.example.com',
                                 **{'from': '<continue@example.com>', 'rcpt': ['<rcpt@example.org>']}))
    wire = _seal('data-request', request)
    code, body, _ = _http(host, port, '/checkdata', wire)
    assert code == 200, (code, body)
    result = json.loads(body[129:])
    mac = hashlib.blake2b(b'rspamd-multistage-v1\0data-response\0' + body[129:], key=KEY).hexdigest().encode()
    assert body[:129] == mac + b'.'
    assert result['decision'] == 'continue'
    assert 'DATA_PRODUCER' in result['record']['checks']
    for invalid in (wire[:-1] + b'!', _seal('data-response', request),
                    _seal('data-request', dict(request, issued=time.time() - 301))):
        code, _, _ = _http(host, port, '/checkdata', invalid)
        assert code == 403, code


def _stats(host, controller_port):
    conn = http.client.HTTPConnection(host, int(controller_port), timeout=5)
    try:
        conn.request('GET', '/stat')
        response = conn.getresponse()
        assert response.status == 200
        return json.loads(response.read())
    finally:
        conn.close()


# MAIL and RCPT arguments an MTA accepts and forwards verbatim, but the SMTP
# address grammar of rspamd does not parse.
UNPARSED_ENVELOPES = {
    'no_domain': (b'<x>\0', b'<recipient@example.org>\0'),
    'empty_atom': (b'<a..b@example.com>\0', b'<recipient@example.org>\0'),
    # Postfix sends the null sender of non-SMTP mail as an empty string
    'empty_sender': (b'\0', b'<recipient@example.org>\0'),
    'postmaster_only': (b'<continue@example.com>\0', b'<postmaster>\0'),
}


def _moved(before, after):
    return {name: value - before['multistage'][name]
            for name, value in after['multistage'].items()
            if isinstance(value, int) and value != before['multistage'][name]}


def multistage_unparsed_envelope(host, port, controller_port, envelope):
    def stats():
        return _stats(host, controller_port)

    mail, rcpt = UNPARSED_ENVELOPES[envelope]
    # Nobody to apply a policy to without a recipient. A sender is the
    # client's choice: the rest of the envelope is checked without it.
    bypassed = envelope == 'postmaster_only'
    client = Milter(host, port)
    try:
        before = stats()
        client.send(b'M', mail)
        client.send(b'R', rcpt)
        # No protocol error for such an envelope
        assert client.data() == b'c'
        after_data = stats()
        expected = ({'data_bypassed': 1} if bypassed else
                    {'data_started': 1, 'data_continued': 1, 'data_duration_count': 1})
        assert _moved(before, after_data) == expected, _moved(before, after_data)
        assert after_data['scanned'] == before['scanned']
        # The checks that take a sender run at EOM as without multistage
        client.eom('full')
        after = stats()
        assert after['scanned'] == before['scanned'] + 1
        assert (after['multistage']['record_imported'] ==
                before['multistage']['record_imported'] + (0 if bypassed else 1))
        assert after['multistage']['record_rejected'] == before['multistage']['record_rejected']

        # The connection serves the next transaction with a checkpoint again
        client.envelope()
        assert client.data() == b'c'
        client.eom('replayed')
        final = stats()
        assert final['multistage']['data_bypassed'] == after['multistage']['data_bypassed']
        assert final['multistage']['data_started'] == after['multistage']['data_started'] + 1
        assert final['scanned'] == after['scanned'] + 1
    finally:
        client.close()


def multistage_unparsed_sender_policy(host, port, controller_port, envelope):
    """A sender the grammar rejects does not switch the DATA policies off."""
    def stats():
        return _stats(host, controller_port)

    mail, rcpt = UNPARSED_ENVELOPES[envelope]
    client = Milter(host, port, helo='blocked.example.com')
    try:
        before = stats()
        client.send(b'M', mail)
        client.send(b'R', rcpt)
        decision = client.data()
        assert decision == b'r', decision
        assert client.data_reply == b'554 5.7.1 test helo policy\0', client.data_reply
        after = stats()
        assert _moved(before, after) == {'data_started': 1, 'data_rejected': 1,
                                         'data_duration_count': 1}, _moved(before, after)
        assert after['actions']['reject'] == before['actions']['reject'] + 1
        assert after['scanned'] == before['scanned'] + 1

        # RSET and a new EHLO: the connection serves the next transaction
        client.send(b'A')
        client.send(b'H', b'mail.example.com\0')
        client.envelope()
        assert client.data() == b'c'
        client.eom('replayed')
    finally:
        client.close()


def multistage_data_retry(host, port, controller_port, scenario):
    """An MTA keeps the SMTP transaction after DATA got its reply."""
    def stats():
        return _stats(host, controller_port)['multistage']

    def checkpoints():
        # Counted by the proxy before it replies to DATA
        return {name: value for name, value in stats().items()
                if name.startswith('data_') and isinstance(value, int)}

    other = (b'R', b'<other@example.org>\0')
    client = Milter(host, port)
    try:
        if scenario in ('reject', 'defer'):
            client.envelope(scenario)
            refused = client.data()
            reply = client.data_reply
            assert refused == {'reject': b'r', 'defer': b't'}[scenario]
            assert reply == {'reject': b'554 5.7.1 test sender policy\0',
                             'defer': b'451 4.7.1 test temporary policy\0'}[scenario], reply
            counted = checkpoints()
            # DATA again, with one more recipient, after an unknown verb: the
            # same refusal, the connection stays and nothing is decided anew
            for before in (None, other, (b'U', b'FOO bar\0')):
                if before:
                    client.send(*before)
                assert client.data() == refused
                assert client.data_reply == reply, client.data_reply
            assert checkpoints() == counted
            # EHLO inside the transaction: Postfix sends HELO, then ABORT
            client.send(b'H', b'new.example.com\0')
            client.send(b'A')
        elif scenario == 'continue':
            # DATA refused by somebody else after our CONTINUE and retried
            # with one more recipient: a checkpoint of the new envelope
            client.envelope()
            assert client.data() == b'c'
            first = stats()
            client.send(*other)
            assert client.data() == b'c'
            second = stats()
            assert second['data_started'] == first['data_started'] + 1
            assert second['data_continued'] == first['data_continued'] + 1
            client.eom('replayed')
            final = stats()
            assert final['record_imported'] == first['record_imported'] + 1
            assert final['record_rejected'] == first['record_rejected']
        else:
            # A recipient added behind the checkpoint: its record is bound to
            # another envelope and must not be replayed
            assert scenario == 'recipient'
            client.envelope()
            assert client.data() == b'c'
            first = stats()
            client.send(*other)
            client.eom('full')
            final = stats()
            assert final['record_imported'] == first['record_imported']
            assert final['record_rejected'] == first['record_rejected'] + 1

        # The same connection serves the next transaction as usual
        client.envelope()
        assert client.data() == b'c'
        client.eom('replayed')
    finally:
        client.close()


def multistage_deadline_policy(host, port, stub_port, controller_port):
    """A policy fired by a finished check survives a check that never answers."""
    def stats():
        return _stats(host, controller_port)

    # The kernel completes the handshake; nobody accepts or answers
    stalled = socket.create_server((host, int(stub_port)))
    client = None
    try:
        client = Milter(host, port)
        before = stats()
        client.envelope('stall')
        assert client.data() == b'r'
        assert client.data_reply == b'554 5.7.1 test sender policy\0', client.data_reply
        after = stats()
        moved = {name: value - before['multistage'][name]
                 for name, value in after['multistage'].items()
                 if isinstance(value, int) and value != before['multistage'][name]}
        # Decided at the deadline, and counted as an ordinary rejection
        assert moved.pop('scanner_timeout') == 1, moved
        assert moved.pop('data_started') == 1 and moved.pop('data_rejected') == 1, moved
        assert not any(name.startswith('data_') and not name.startswith('data_duration')
                       for name in moved), moved
        assert after['actions']['reject'] == before['actions']['reject'] + 1
        assert after['scanned'] == before['scanned'] + 1

        # The connection serves the next transaction as usual
        client.send(b'A')
        client.envelope()
        assert client.data() == b'c'
        client.eom('replayed')
    finally:
        if client:
            client.close()
        stalled.close()


def multistage_accounting(host, port, controller_port, sender):
    def stats():
        return _stats(host, controller_port)

    client = Milter(host, port)
    try:
        before = stats()
        client.envelope(sender)
        decision = client.data()
        after_data = stats()
        assert after_data['multistage']['data_started'] == before['multistage']['data_started'] + 1
        outcome = {'continue': 'data_continued', 'reject': 'data_rejected', 'defer': 'data_tempfailed'}[sender]
        assert after_data['multistage'][outcome] == before['multistage'][outcome] + 1
        if sender == 'continue':
            assert decision == b'c'
            assert after_data['scanned'] == before['scanned']
            client.eom('replayed')
        else:
            assert decision == {'reject': b'r', 'defer': b't'}[sender]
            action = {'reject': 'reject', 'defer': 'soft reject'}[sender]
            assert after_data['actions'][action] == before['actions'][action] + 1
        after = stats()
        assert after['scanned'] == before['scanned'] + 1
        assert stats()['scanned'] == after['scanned']
        if sender == 'continue':
            assert after['multistage']['record_imported'] == before['multistage']['record_imported'] + 1
            assert after['multistage']['producer_replayed'] > before['multistage']['producer_replayed']
    finally:
        client.close()
