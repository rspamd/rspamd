"""Mixed RBL rules over DATA/EOM with real, counted DNS replies."""
import copy
import ipaddress
import json
import socketserver
import struct
import threading
import time
from collections import Counter

from multistage import Milter, _http, _seal
from rspamd import _build_multipart, _parse_multipart_response

_server = None
_thread = None
_requests = Counter()

# What a replay of the rbl checks is validated with and restored from, as
# RBL_TEST_OBSERVER reports it: the facts each producer has, '' for none
_PART = 'plan,answers,complete'
REPLAY_FACTS = {
    'RBL_MIXED_ENVELOPE': _PART,
    'RBL_WHITE_ENVELOPE': _PART,
    'RBL_SELECTED_ENVELOPE': _PART,
    'RBL_BUDGETED_ENVELOPE': _PART + ',budget',
    'RBL_ENVELOPE_WHITE': 'whitelist',
}


def start_rbl_dns(host, port):
    global _server, _thread

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            packet, sock = self.request
            pos, labels = 12, []
            while packet[pos]:
                length = packet[pos]
                labels.append(packet[pos + 1:pos + 1 + length].decode())
                pos += length + 1
            end = pos + 5
            name = '.'.join(labels)
            qtype, qclass = struct.unpack('!HH', packet[pos + 1:end])
            _requests[name] += 1
            hit = name.endswith('.rbl.test')
            if name.endswith('.miss.rbl.test'):
                hit = False
            if name.endswith('.white.rbl.test'):
                ipv6 = ipaddress.ip_address('2001:db8::3').reverse_pointer.removesuffix('ip6.arpa')
                hit = name.startswith(('3.2.0.192.', '9.9.9.9.', ipv6))
            address = b'\x7f\0\0\x02'
            if name in ('shared.example.com', 'mail.example.com'):
                hit = True
                address = b'\xc0\0\x02\x01'
            hit = hit and qtype == 1 and qclass == 1
            header = packet[:2] + struct.pack('!HHHHH', 0x8180 if hit else 0x8183,
                                            1, int(hit), 0, 0)
            answer = b''
            if hit:
                answer = b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 0, 4) + address
            sock.sendto(header + packet[12:end] + answer, self.client_address)

    _server = socketserver.UDPServer((host, int(port)), Handler)
    _thread = threading.Thread(target=_server.serve_forever, daemon=True)
    _thread.start()


def stop_rbl_dns():
    if _server:
        _server.shutdown()
        _server.server_close()
        _thread.join(timeout=5)


def _headers(change=None, required=False, received='8.8.8.8'):
    headers = [('From', 'sender@example.com'), ('To', 'recipient@example.org'),
               ('Subject', 'shared.example.com'),
               ('Received', 'from source.example.org (source.example.org [' + received +
                ']) by mx.example.org; Sun, 13 Sep 2026 10:00:00 +0000')]
    if change:
        headers.append(('X-RBL-Change', change))
    if required:
        headers.append(('X-RBL-Required', 'yes'))
    return headers


BODY = b'Visit http://shared.example.com/path for details.\r\n'


def _normalise(state):
    for symbol in state['symbols'].values():
        symbol['options'] = sorted(symbol.get('options') or [])
    return state


def _assert_parity(full, replayed, restored, context=None):
    """`full` is an ordinary scan and `replayed` one after a DATA scan: the
    results are the same. `restored` names the producers that are replayed
    from the record."""
    assert replayed['symbols'] == full['symbols'], (context, replayed, full)
    # The replay facts are for a replay alone. An ordinary scan exports no
    # record and has no reader for them, so it stores none
    assert full['facts'] == dict.fromkeys(REPLAY_FACTS, ''), (context, full)
    # A replayed check has the facts of its record. A check whose record is
    # rejected, or that has none, runs as in an ordinary scan
    expected = {producer: keys if producer in restored else ''
                for producer, keys in REPLAY_FACTS.items()}
    assert replayed['facts'] == expected, (context, replayed)


def _replayed_parts(options):
    """The producers the scan with a DATA step replays at EOM."""
    change = options.get('change')
    if change in ('ip', 'white'):
        # The client address is not the one of the DATA scan any more. Only
        # RBL_BUDGETED neither looks at it nor depends on a whitelist
        return {'RBL_BUDGETED_ENVELOPE'}
    if change == 'disable':
        # A disabled rule runs none of its parts
        return set(REPLAY_FACTS) - {'RBL_MIXED_ENVELOPE'}
    return set(REPLAY_FACTS)


def _scan(host, port, checkpoint, ip='192.0.2.1', change=None, required=False,
          received='8.8.8.8', user=None, extra_headers=()):
    _requests.clear()
    client = Milter(host, port, ip, 'shared.example.com')
    try:
        if user:
            client.send(b'D', b'M{auth_authen}\0' + user.encode() + b'\0')
        client.envelope()
        early = {}
        if checkpoint:
            assert client.data() == b'c'
            early = dict(_requests)
        command, added = client.finish_message(_headers(change, required, received) + list(extra_headers), BODY)
        assert command in (b'a', b'c'), (command, added)
        state = _normalise(json.loads(added['X-RBL-Test']))
        return state, early, dict(_requests)
    finally:
        client.close()


def multistage_rbl_parity(host, port):
    for options in ({}, {'ip': '192.0.2.3'}, {'ip': '2001:db8::1'}, {'ip': '2001:db8::3'},
                    {'received': '9.9.9.9'}, {'required': True},
                    {'change': 'ip'}, {'change': 'white'}, {'change': 'disable'},
                    {'user': 'authenticated'}):
        full, _, full_queries = _scan(host, port, False, **options)
        replayed, early, queries = _scan(host, port, True, **options)
        _assert_parity(full, replayed, _replayed_parts(options), options)
        assert 'RBL_NEGATIVE' not in replayed['symbols'], replayed
        assert not any('.scripted.' in name or '.required.' in name for name in early), early
        assert 'shared.example.com.selected.rbl.test' not in early, early
        assert '8.8.8.8.mixed.rbl.test' not in early, early
        assert early.get('shared.example.com.mixed.rbl.test') == 1, early
        if 'change' not in options:
            assert queries == full_queries, (options, queries, full_queries)
            assert queries['shared.example.com.mixed.rbl.test'] == 1, queries
        if options == {}:
            assert replayed['symbols']['RBL_MIXED_HIT']['options'] == [
                '192.0.2.1:from', '8.8.8.8:received',
                'shared.example.com:helo', 'shared.example.com:url'], replayed
            assert 'RBL_REQUIRED' not in replayed['symbols'], replayed
        if options.get('required'):
            assert 'RBL_REQUIRED' in replayed['symbols'], replayed
        if options.get('ip') == '192.0.2.3' or options.get('change') == 'white':
            assert '192.0.2.3:from' not in replayed['symbols']['RBL_MIXED_HIT']['options'], replayed
            assert '192.0.2.3:from' in replayed['symbols']['RBL_WHITE_HIT']['options'], replayed
        if options.get('ip') == '2001:db8::3':
            assert '2001:db8::3:from' not in replayed['symbols']['RBL_MIXED_HIT']['options'], replayed
            assert '2001:db8::3:from' in replayed['symbols']['RBL_WHITE_HIT']['options'], replayed
        if options.get('change') == 'disable':
            assert 'RBL_MIXED_HIT' not in replayed['symbols'], replayed


def _checkpoint(host, port, metadata=None):
    metadata = metadata or dict(ip='192.0.2.1', helo='shared.example.com',
                               **{'from': '<sender@example.com>', 'rcpt': ['<rcpt@example.org>']})
    request = dict(version=1, issued=time.time(), id='c' * 32, metadata=metadata)
    code, body, _ = _http(host, port, '/checkdata', _seal('data-request', request))
    assert code == 200, (code, body)
    return metadata, json.loads(body[129:])


def multistage_rbl_record(host, port):
    _, response = _checkpoint(host, port)
    checks = response['record']['checks']
    assert 'RBL_MIXED_ENVELOPE' in checks, checks
    assert 'RBL_WHITE_ENVELOPE' in checks, checks
    assert 'RBL_SELECTED_ENVELOPE' in checks, checks
    assert checks['RBL_MAPPED_ENVELOPE']['facts']['plan']['matchers']['RBL_MAPPED_HIT'], checks
    assert not any(name.endswith('_MESSAGE') for name in checks), checks
    assert 'RBL_SCRIPTED_ENVELOPE' not in checks and 'RBL_REQUIRED_ENVELOPE' not in checks, checks
    mixed = checks['RBL_MIXED_ENVELOPE']
    assert mixed['facts']['complete'] is True, mixed
    assert len([op for op in mixed['ops'] if 'symbol' in op]) == 2, mixed
    assert set(mixed['facts']['answers']) == {
        '1.2.0.192.mixed.rbl.test', 'shared.example.com.mixed.rbl.test'}, mixed


def _resume(host, port, metadata, response):
    meta = dict(metadata)
    if response is not None:
        meta['early_record'] = _seal('data-response', response).decode()
    boundary = 'rspamd-rbl-replay-test'
    message = ''.join(name + ': ' + value + '\r\n' for name, value in _headers()).encode()
    code, body, content_type = _http(host, port, '/checkv3',
        _build_multipart(boundary, json.dumps(meta), message + b'\r\n' + BODY),
        {'Content-Type': 'multipart/form-data; boundary=' + boundary})
    assert code == 200, (code, body)
    result = json.loads(_parse_multipart_response(body, content_type))
    state = result['milter']['add_headers']['X-RBL-Test']
    return json.loads(state['value'] if isinstance(state, dict) else state)


def multistage_rbl_settings(host, port):
    # The settings select the checks of the EOM scan. With rbl_only_virtual the
    # whitelist rules are not among them, so RBL_ENVELOPE_WHITE has nothing to
    # be replayed after, and a check is replayed only after the checks it
    # depends on: the envelope part of RBL_MIXED runs as in an ordinary scan.
    # With rbl_disable_public it is the only one that does not run
    for settings_id, restored in (('rbl_only_virtual', set()),
                                  ('rbl_disable_public', set(REPLAY_FACTS) - {'RBL_MIXED_ENVELOPE'})):
        metadata = dict(ip='192.0.2.1', helo='shared.example.com', settings_id=settings_id,
                        **{'from': '<sender@example.com>', 'rcpt': ['<rcpt@example.org>']})
        _, response = _checkpoint(host, port, metadata)
        full = _normalise(_resume(host, port, metadata, None))
        replayed = _normalise(_resume(host, port, metadata, response))
        _assert_parity(full, replayed, restored, settings_id)
        if settings_id == 'rbl_only_virtual':
            assert set(replayed['symbols']) == {'RBL_MIXED_HIT'}, replayed
            assert len(replayed['symbols']['RBL_MIXED_HIT']['options']) == 4, replayed
        else:
            assert 'RBL_MIXED_HIT' not in replayed['symbols'], replayed


# The client address RBL_WHITE lists, and the RBL_MIXED query for an address
_WHITE_IP = '192.0.2.3'


def _mixed_query(ip):
    return ipaddress.ip_address(ip).reverse_pointer.removesuffix('in-addr.arpa') + 'mixed.rbl.test'


def multistage_rbl_whitelist_settings(host, port):
    """RBL_CALLBACK_WHITE is the switch of the whitelisting for the envelope
    checks of a rule as well, and the only name settings have for it. A DATA
    scan does not have the settings of the EOM scan: it whitelists, and its
    record is made with the hits. An EOM scan with RBL_CALLBACK_WHITE disabled
    has no whitelist, so it does not replay what the record has whitelisted."""
    cases = (
        # Selected with the rules, the envelope whitelist callback is not
        # named: the whitelist and the check it has whitelisted are replayed
        ('rbl_select_whitelist', _WHITE_IP, False,
         {'RBL_WHITE_ENVELOPE', 'RBL_ENVELOPE_WHITE', 'RBL_MIXED_ENVELOPE'}),
        # Disabled: the whitelist of the record is rejected and the check that
        # used it runs again
        ('rbl_disable_whitelist', _WHITE_IP, True,
         set(REPLAY_FACTS) - {'RBL_ENVELOPE_WHITE', 'RBL_MIXED_ENVELOPE'}),
        # Disabled, and the record has whitelisted nothing: all is replayed
        ('rbl_disable_whitelist', '192.0.2.1', True, set(REPLAY_FACTS)),
    )
    for settings_id, ip, listed, restored in cases:
        context = (settings_id, ip)
        metadata = dict(ip=ip, helo='shared.example.com', settings_id=settings_id,
                        **{'from': '<sender@example.com>', 'rcpt': ['<rcpt@example.org>']})
        _, response = _checkpoint(host, port, metadata)
        checks = response['record']['checks']
        # The DATA scan whitelists, whatever the settings of the EOM scan are
        assert (ip in checks['RBL_ENVELOPE_WHITE']['facts']['whitelist']) == (ip == _WHITE_IP), (context, checks)
        assert (_mixed_query(ip) in checks['RBL_MIXED_ENVELOPE']['facts']['answers']) == (ip != _WHITE_IP), (
            context, checks)
        full = _normalise(_resume(host, port, metadata, None))
        _requests.clear()
        replayed = _normalise(_resume(host, port, metadata, response))
        _assert_parity(full, replayed, restored, context)
        assert ((ip + ':from') in replayed['symbols']['RBL_MIXED_HIT']['options']) == listed, (context, replayed)
        if ip == _WHITE_IP:
            assert replayed['symbols']['RBL_WHITE_HIT']['options'] == [ip + ':from'], (context, replayed)
        # Only a check that is not replayed asks
        asked = 0 if 'RBL_MIXED_ENVELOPE' in restored else 1
        assert _requests[_mixed_query(ip)] == asked, (context, _requests)


def multistage_rbl_whitelist_switch(host, port):
    """The same in a milter session: the EOM scan disables RBL_CALLBACK_WHITE
    for the task, as `symbols_disabled` does."""
    for ip, restored in ((_WHITE_IP, set(REPLAY_FACTS) - {'RBL_ENVELOPE_WHITE', 'RBL_MIXED_ENVELOPE'}),
                         ('192.0.2.1', set(REPLAY_FACTS))):
        full, _, _ = _scan(host, port, False, ip=ip, change='nowhite')
        replayed, early, queries = _scan(host, port, True, ip=ip, change='nowhite')
        _assert_parity(full, replayed, restored, ip)
        assert (ip + ':from') in replayed['symbols']['RBL_MIXED_HIT']['options'], (ip, replayed)
        # Whitelisted at DATA and asked at EOM, or asked at DATA and replayed
        assert (_mixed_query(ip) in early) == (ip != _WHITE_IP), (ip, early)
        assert queries[_mixed_query(ip)] == 1, (ip, queries)


def multistage_rbl_profile(host, port):
    """A DATA scan that times a check puts its run into the record, and the
    profile of the EOM scan that replays the check has it. RBL_ENVONLY asks
    for the HELO alone, so at EOM it does nothing but replay; the envelope
    part of RBL_MIXED is replayed and its message part asks."""
    asynchronous, replayed_flag = 1, 8
    metadata, response = _checkpoint(host, port)
    checks = response['record']['checks']
    full = _resume(host, port, metadata, None)
    replayed = _resume(host, port, metadata, response)
    for rule in ('RBL_ENVONLY', 'RBL_MIXED'):
        # An ordinary scan asks itself
        assert full['profile'][rule][2] == asynchronous, (rule, full['profile'])
        time, sync_time, flags = replayed['profile'][rule]
        assert flags == asynchronous | replayed_flag, (rule, replayed['profile'])
        # Microseconds of the run and of its synchronous part, asynchronous
        run = checks[rule + '_ENVELOPE']['timing']
        assert len(run) == 3 and run[0] >= run[1] >= 0 and run[0] > 0 and run[2] is True, (rule, run)
        # Milliseconds: the run at DATA and what the rule has done at EOM
        assert time * 1000 >= run[0] - 0.5 and sync_time * 1000 >= run[1] - 0.5, (rule, run, replayed['profile'])
    assert replayed['facts']['RBL_MIXED_ENVELOPE'] == _PART, replayed
    assert replayed['symbols']['RBL_ENVONLY']['options'] == ['shared.example.com:helo'], replayed


def multistage_rbl_replay_facts(host, port):
    """The replay facts of the rbl checks are stored by a DATA scan, which
    exports them, and come back with its record: not in an ordinary scan."""
    metadata, response = _checkpoint(host, port)
    checks = response['record']['checks']
    for producer, keys in REPLAY_FACTS.items():
        stored = ','.join(key for key in keys.split(',') if key in checks[producer]['facts'])
        assert stored == keys, (producer, checks[producer])
    assert checks['RBL_BUDGETED_ENVELOPE']['facts']['budget'] == {'used': 1, 'origin_used': 0}, checks
    full = _normalise(_resume(host, port, metadata, None))
    replayed = _normalise(_resume(host, port, metadata, response))
    _assert_parity(full, replayed, set(REPLAY_FACTS))
    assert replayed['symbols']['RBL_BUDGETED']['options'] == [
        'shared.example.com:helo', 'shared.example.com:url'], replayed


def multistage_rbl_invalid_facts(host, port):
    metadata, response = _checkpoint(host, port)
    changes = [('complete', False), ('plan', {}), ('answers', []),
               ('answers', {'bad': {'results': ['invalid IP'], 'error': False}})]
    for key, value in changes:
        bad = copy.deepcopy(response)
        bad['record']['checks']['RBL_MIXED_ENVELOPE']['facts'][key] = value
        _requests.clear()
        state = _resume(host, port, metadata, bad)
        assert _requests['1.2.0.192.mixed.rbl.test'] == 1, (key, _requests)
        assert state['symbols']['RBL_MIXED_HIT']['options'].count('192.0.2.1:from') == 1, state

    bad = copy.deepcopy(response)
    bad['record']['checks']['RBL_MAPPED_ENVELOPE']['facts']['plan']['matchers']['RBL_MAPPED_HIT'] = 'changed'
    _requests.clear()
    state = _resume(host, port, metadata, bad)
    assert _requests['shared.example.com.mapped.rbl.test'] == 1, _requests
    assert sorted(state['symbols']['RBL_MAPPED_HIT']['options']) == [
        'shared.example.com:helo', 'shared.example.com:url'], state


def multistage_rbl_early_reject(host, port):
    client = Milter(host, port, '192.0.2.1', 'shared.example.com')
    try:
        client.envelope('reject')
        assert client.data() == b'r'
    finally:
        client.close()


def multistage_rbl_relay(host, port):
    for checkpoint in (False, True):
        state, early, _ = _scan(host, port, checkpoint, ip='192.0.2.10')
        assert not early, early
        assert '8.8.8.8:from' in state['symbols']['RBL_MIXED_HIT']['options'], state
        assert not any('192.0.2.10' in opt for sym in state['symbols'].values()
                       for opt in sym['options']), state


def multistage_rbl_selector_white(host, port):
    for checkpoint in (False, True):
        state, early, _ = _scan(host, port, checkpoint,
                               extra_headers=[('X-RBL-White', '192.0.2.1')])
        assert not any('.mixed.' in name for name in early), early
        assert '192.0.2.1:from' not in state['symbols']['RBL_MIXED_HIT']['options'], state
        assert state['symbols']['RBL_SELECTOR_WHITE_HIT']['options'] == ['192.0.2.1:from'], state


def multistage_rbl_resolved(host, port):
    full, _, full_queries = _scan(host, port, False)
    replayed, early, queries = _scan(host, port, True)
    _assert_parity(full, replayed, set(REPLAY_FACTS))
    name = '1.2.0.192.resolved.rbl.test'
    assert early[name] == 1 and queries[name] == 1 and full_queries[name] == 1, (early, queries, full_queries)
    assert replayed['symbols']['RBL_RESOLVED']['options'] == [
        '192.0.2.1:from', '192.0.2.1:mail.example.com:rdns',
        '192.0.2.1:shared.example.com:helo', '192.0.2.1:shared.example.com:url'], replayed
