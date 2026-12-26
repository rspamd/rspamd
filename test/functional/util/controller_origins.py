#!/usr/bin/env python3
"""Check which web pages can use the controller, and in which way."""
import json
from pathlib import Path
import re
import shutil
import socket
import subprocess
import tempfile

from controller_access import (ENABLE, PUBKEY, READ_ONLY, TRUSTED, Controller, check, find_cases,
                               main, password)

LANGUAGE = 'Accept-Language', 'en-US,en;q=0.5'
BROWSER = [('User-Agent', 'Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/140.0'), LANGUAGE]
RSPAMC = 'User-Agent', 'rspamc-4.3'
# Programs that send some of the headers of a browser, or its name
PROGRAMS = [
    # fetch() of Node.js
    [('Accept', '*/*'), ('Accept-Language', '*'), ('Sec-Fetch-Mode', 'cors'),
     ('User-Agent', 'node')],
    [('User-Agent', 'Mozilla/5.0 (Windows NT; Windows NT 10.0; en-US) '
                    'WindowsPowerShell/5.1.19041.1')],
    [('User-Agent', 'Mozilla/5.0 (compatible; PRTG Network Monitor (www.paessler.com); Windows)')],
    [('User-Agent', 'curl/8.5.0'), ('Accept', '*/*')],
]
PANEL = 'https://panel.example.com'
NEIGHBOURS = '''neighbours {
  one { host = "http://10.0.0.6:11334"; path = "/"; }
  two { host = "https://node2.example.com:443"; path = "/rspamd/"; }
  nowhere { host = ""; }
}'''


def host(value):
    return 'Host', value


def origin(value):
    return 'Origin', value


def fetch_site(value):
    return 'Sec-Fetch-Site', value


def hint_of(body):
    return json.loads(body).get('hint', '')


def refusals(ctl):
    return [x for x in ctl.log.read_text().splitlines() if ' refuse ' in x]


def check_table(ctl, table):
    """Rows: headers, method, path, code, and a part of the hint for the code 401"""
    for headers, method, path, expected, hint in table:
        body = b'' if method == 'POST' else None
        before = len(refusals(ctl))
        code, reply, got = ctl.get(path, headers, body, method)
        check(code == expected, method, path, headers, 'got', code, 'and not', expected, reply)
        if code == 401 and expected == 401:
            check(got.get_content_type() == 'application/json' and
                  json.loads(reply)['error'] == 'Unauthorized', 'reply', reply)
            check(hint in hint_of(reply) and bool(hint) == bool(hint_of(reply)),
                  method, path, headers, 'has hint', hint_of(reply), 'and not', hint)
            check(len(refusals(ctl)) - before == bool(hint), headers, 'lines in the log')


def browser_table(ctl, name='rspamd.example.com'):
    local = f'127.0.0.1:{ctl.port}'
    own = socket.gethostname()
    other_site = 'page of another site'
    return [
        # Programs
        ([], 'GET', '/auth', 200, ''),
        ([], 'POST', '/historyreset', 200, ''),
        ([host('anything.example.com')], 'POST', '/historyreset', 200, ''),
        *[(headers + name, method, path, 200, '') for headers in PROGRAMS
          for name in ([], [host('anything.example.com')])
          for method, path in (('GET', '/stat'), ('POST', '/historyreset'))],
        # The web interface
        (BROWSER, 'GET', '/auth', 200, ''),
        ([*BROWSER, host('localhost:11334')], 'GET', '/auth', 200, ''),
        ([*BROWSER, host('[::1]:11334')], 'GET', '/auth', 200, ''),
        ([*BROWSER, host(own.upper() + ':11334')], 'GET', '/auth', 200, ''),
        ([*BROWSER, origin('http://' + local)], 'POST', '/historyreset', 200, ''),
        ([*BROWSER, host('localhost'), origin('http://localhost'), fetch_site('same-origin')],
         'POST', '/historyreset', 200, ''),
        # TLS is on a proxy: with its name in Host, and with it in a header
        ([*BROWSER, host(name), origin('https://' + name), fetch_site('same-origin')],
         'POST', '/historyreset', 200, ''),
        ([*BROWSER, fetch_site('same-origin'), ('X-Forwarded-Host', name)],
         'GET', '/auth', 200, ''),
        ([*BROWSER, origin('https://' + local)], 'POST', '/historyreset', 200, ''),
        ([*BROWSER, fetch_site('none')], 'GET', '/stat', 200, ''),
        # Pages of other sites
        ([*BROWSER, origin('https://evil.example')], 'POST', '/historyreset', 401,
         other_site + ' has sent this request (Origin: https://evil.example)'),
        ([*BROWSER, origin('https://evil.example')], 'GET', '/auth', 401, 'allowed_origins = '
         '["https://evil.example"]'),
        ([*BROWSER, origin('null')], 'POST', '/historyreset', 401, other_site),
        # Or a proxy that sends its own name
        ([*BROWSER, origin('http://192.0.2.1')], 'POST', '/historyreset', 401,
         'proxy_set_header Host $http_host'),
        ([*BROWSER, origin('http://127.0.0.1:1')], 'POST', '/historyreset', 401, other_site),
        ([*BROWSER, origin('http://' + local), origin('http://' + local)], 'GET', '/auth', 401,
         other_site),
        ([*BROWSER, fetch_site('cross-site')], 'GET', '/auth', 401, 'Sec-Fetch-Site: cross-site'),
        ([*BROWSER, fetch_site('same-site')], 'GET', '/auth', 401, other_site),
        ([*BROWSER, fetch_site('none')], 'POST', '/historyreset', 401, other_site),
        (BROWSER, 'POST', '/historyreset', 401, 'no Origin header'),
        ([LANGUAGE], 'POST', '/historyreset', 401,
         'If a program has sent this request, it must send the Password header too'),
        # A page can change these headers
        ([('User-Agent', 'curl/8.5.0'), ('Accept-Language', ''), host('rebound.example')],
         'GET', '/auth', 401, '(Host: rebound.example)'),
        # A page of an attacker that has got the address of this server for its own name
        ([*BROWSER, host('rebound.example:11334')], 'GET', '/auth', 401,
         '(Host: rebound.example:11334)'),
        ([*BROWSER, host('rebound.example'), origin('http://rebound.example')],
         'POST', '/historyreset', 401, 'allowed_origins = ["rebound.example"]'),
        ([*BROWSER, host('rebound.example'), ('X-Forwarded-Host', '127.0.0.1')],
         'GET', '/auth', 401, 'Host: rebound.example'),
        ([*BROWSER, ('X-Forwarded-Host', '127.0.0.1, rebound.example')], 'GET', '/auth', 401,
         'X-Forwarded-Host: rebound.example'),
        ([*BROWSER, host('10.0.0.1.example')], 'GET', '/auth', 401, 'name of this server'),
    ]


def with_password(table):
    """The same requests, with a header that nothing else matters for"""
    return [(headers + [password(ENABLE)], method, path, 200, '')
            for headers, method, path, _, _ in table]


def case_trusted_browser(args, directory):
    with Controller(args, directory, TRUSTED) as ctl:
        table = browser_table(ctl)
        check_table(ctl, table)
        check_table(ctl, with_password(table))
        # The mere presence of the header is not a password
        for value in ('', 'q1', 'wrong'):
            code, body, _ = ctl.get('/auth', [*BROWSER, origin('https://evil.example'),
                                              password(value)])
            check(code == 401 and ('default password' in hint_of(body)) == (value == 'q1'),
                  value, code, body)
        # A forwarded address that is not trusted has no shortcut to explain
        forwarded = ('X-Forwarded-For', '203.0.113.5')
        check_table(ctl, [([forwarded, *BROWSER, host('rebound.example')], 'GET', '/auth', 401, ''),
                          ([forwarded], 'GET', '/auth', 401, '')])


def case_hint_is_a_fix(args, directory):
    """What the hint tells to add makes the same request work"""
    requests = [
        ('GET', [*BROWSER, host('rspamd.example.com:11334')]),
        ('GET', [*BROWSER, host('mail_1.example.com')]),
        ('POST', [*BROWSER, origin('https://Panel.example.com:8443')]),
    ]
    options = []
    with Controller(args, directory / 'before', TRUSTED) as ctl:
        for method, headers in requests:
            code, body, _ = ctl.get('/auth', headers, method=method)
            found = re.search(r'allowed_origins = \["([^"]+)"\];', hint_of(body))
            check(code == 401 and found, headers, code, body)
            options.append(found.group(1) if found else 'none')
    check(options == ['rspamd.example.com', 'mail_1.example.com',
                      'https://panel.example.com:8443'], options)
    with Controller(args, directory / 'after',
                    f'{TRUSTED} allowed_origins = {json.dumps(options)};') as ctl:
        for method, headers in requests:
            code, body, _ = ctl.get('/auth', headers, method=method)
            check(code == 200, headers, 'got', code, body)
        # A name is not a site: https://rspamd.example.com is not listed
        code, _, _ = ctl.get('/auth', [*BROWSER, origin('https://rspamd.example.com')])
        check(code == 401, 'page of a listed name got', code)
        check('allowed_origins' not in ctl.log.read_text().replace('allowed_origins = [', ''),
              'warnings about good values')


def case_unix_socket(args, directory):
    # The path of a socket is limited to 108 bytes
    sockets = Path(tempfile.mkdtemp(prefix='rspamd-', dir='/tmp'))
    try:
        path = sockets / 'ctl.sock'
        with Controller(args, directory, f'bind_socket = "{path} mode=0600";') as ctl:
            for request, expected in (
                    ('GET /auth HTTP/1.1\r\n', 200),
                    ('POST /historyreset HTTP/1.1\r\nContent-Length: 0\r\n', 200),
                    ('GET /historyreset HTTP/1.1\r\n', 405),
                    ('GET /auth HTTP/1.1\r\nOrigin: https://evil.example\r\n', 401),
                    ('GET /auth HTTP/1.1\r\nHost: rebound.example\r\nAccept-Language: en\r\n',
                     401),
                    (f'GET /auth HTTP/1.1\r\nOrigin: https://evil.example\r\n'
                     f'Password: {ENABLE}\r\n', 200)):
                with socket.socket(socket.AF_UNIX) as conn:
                    conn.settimeout(10)
                    conn.connect(str(path))
                    conn.sendall(request.encode() + b'\r\n')
                    reply = conn.recv(65536)
                check(reply.split()[1] == str(expected).encode(), request, 'got', reply)
            check(ctl.get('/auth')[0] == 401, 'TCP with no password')
    finally:
        shutil.rmtree(sockets)


def read_only(ctl, headers=()):
    code, body, _ = ctl.get('/auth', list(headers))
    return json.loads(body)['read_only'] if code == 200 else code


def case_no_password(args, directory):
    with Controller(args, directory / 'none', passwords='') as ctl:
        table = browser_table(ctl)
        check_table(ctl, table)
        check(read_only(ctl) is False, 'no password at all', read_only(ctl))
        code, body, _ = ctl.get('/auth', [*BROWSER, host('rebound.example')])
        check('No password is configured, set one' in hint_of(body) and
              'allowed_origins = ["rebound.example"]' in hint_of(body), code, body)
    with Controller(args, directory / 'enable', passwords=f'enable_password = "{ENABLE}";') as ctl:
        check(read_only(ctl) is True, 'enable_password only', read_only(ctl))
        check(read_only(ctl, [password(ENABLE)]) is False, 'enable_password only, with it')
        check(read_only(ctl, [*BROWSER, host('rebound.example')]) == 401,
              'enable_password, rebound')
        code, body, _ = ctl.get('/historyreset', body=b'')
        check(code == 401 and not hint_of(body), 'privileged command', code, body)
    with Controller(args, directory / 'normal', passwords=f'password = "{READ_ONLY}";') as ctl:
        check(read_only(ctl) == 401, 'password only', read_only(ctl))
        check(read_only(ctl, [password(READ_ONLY)]) is False, 'password only, with it')
    with Controller(args, directory / 'both') as ctl:
        check(read_only(ctl, [password(READ_ONLY)]) is True, 'the read-only password')
        check(read_only(ctl, [password(ENABLE)]) is False, 'the enable password')


PLUGIN = '''
local function reply(_, conn) conn:send_ucl({ success = true }) end
rspamd_plugins.origins_test = {
  webui = {
    change = { handler = reply, enable = true },
    dump = { handler = reply, enable = true, allow_get = true },
    list = { handler = reply, enable = false },
    unknown = { handler = reply },
    number = { handler = reply, enable = 0 },
  }
}
rspamd_config:register_symbol({ name = 'READ_ONLY_TASK', callback = function(task)
  return task:has_flag('read_only'), 1.0
end })
'''


def with_plugin(directory):
    script = directory / 'plugin.lua'
    script.write_text(PLUGIN)
    return f'lua = "{script}";'


def case_post_only(args, directory):
    plugin = '/plugins/origins_test/'
    commands = ['/historyreset', '/statreset', '/learnspam', '/learnham', '/learnclass',
                '/fuzzydelhash?flag=17&hash=abc', '/saveactions', '/savemap', plugin + 'change',
                '/plugins/origins_test/unknown/../change']
    extra = with_plugin(directory)
    auth = 'password=' + ENABLE

    def check_method(ctl, path, headers, refused):
        code, body, got = ctl.get(path, headers)
        if refused:
            check(code == 405 and got.get_all('Allow') == ['POST'] and
                  'use POST' in json.loads(body)['error'], path, headers, code, got.items(), body)
        else:
            check(code != 405 and code != 401, path, headers, 'got', code, body)

    with Controller(args, directory / 'trusted', TRUSTED, extra) as ctl:
        for path in commands:
            for headers in ([], BROWSER, [*BROWSER, fetch_site('same-origin')],
                            *PROGRAMS, [RSPAMC, LANGUAGE], [('User-Agent', 'my rspamc')]):
                check_method(ctl, path, headers, True)
            check_method(ctl, path, [RSPAMC], False)
            check_method(ctl, path, [*BROWSER, password(ENABLE)], False)
            check(ctl.get(path, body=b'')[0] not in (401, 405), 'POST', path)
        for path in ('/stat', '/auth', '/errors', '/history', plugin + 'dump', plugin + 'list'):
            for headers in ([], BROWSER):
                check(ctl.get(path, headers)[0] == 200, 'GET', path, headers)
        # A picture in a page can start a scan that has no message
        for path in ('/scan', '/check', '/checkv2', '/checkv3'):
            check_method(ctl, path, BROWSER, True)
            check_method(ctl, path, [*BROWSER, password(READ_ONLY)], False)
            for headers in ([], *PROGRAMS):
                check_method(ctl, path, headers, False)
    with Controller(args, directory / 'query', extra=extra) as ctl:
        for path in commands:
            query = path + ('&' if '?' in path else '?') + auth
            check_method(ctl, query, [], True)
            check_method(ctl, query, [*BROWSER, fetch_site('none')], True)
            check_method(ctl, query, [RSPAMC], False)
            check_method(ctl, path, [password(ENABLE)], False)
            check(ctl.get(query, body=b'')[0] not in (401, 405), 'POST', query)
        for path in ('/stat', '/history', plugin + 'dump'):
            check(ctl.get(f'{path}?{auth}')[0] == 200, 'GET with a query password', path)
        check_method(ctl, '/checkv2?' + auth, BROWSER, True)
        check_method(ctl, '/checkv2?' + auth, [], False)


def case_query_password(args, directory):
    evil = [*BROWSER, origin('https://evil.example')]
    with Controller(args, directory) as ctl:
        query = '/auth?password=' + ENABLE
        for headers, expected in (([], 200), (BROWSER, 200), ([*BROWSER, fetch_site('none')], 200),
                                  ([*BROWSER, host('rspamd.example.com')], 200),
                                  ([*BROWSER, fetch_site('same-origin')], 200),
                                  (evil, 401), ([*BROWSER, fetch_site('cross-site')], 401)):
            code, body, _ = ctl.get(query, headers)
            check(code == expected, headers, 'got', code, body)
            check(code == 200 or 'password from the URL is ignored' in hint_of(body), body)
        # Neither these nor requests with no password lock out who sits at the browser
        for i in range(30):
            for path, headers in ((f'/auth?password=wrong{i}', evil), ('/auth', evil),
                                  (f'/historyreset?password=wrong{i}', [])):
                code = ctl.get(path, headers)[0]
                check(code in (401, 405), path, headers, 'got', code)
        code = ctl.get('/auth', [password(ENABLE)])[0]
        check(code == 200, 'locked out by a page:', code)
        # Guesses are still counted
        codes = [ctl.get(f'/auth?password=wrong{i}', BROWSER)[0] for i in range(30)]
        check(codes[-1] == 429, 'guesses got', codes)


def case_read_only_scan(args, directory):
    """Who has no enable password cannot make the server read its own files"""
    secret = directory / 'secret.eml'
    secret.write_text('From: <secret@example.com>\nSubject: secret\n\nNot for the client\n')
    body = b'From: <user@example.com>\n\nHello\n'
    extra = with_plugin(directory)

    def scan(ctl, headers, use_file):
        extra_headers = [('File', str(secret))] if use_file else []
        code, reply, _ = ctl.get('/checkv2', list(headers) + extra_headers, body)
        return code, 'READ_ONLY_TASK' in json.loads(reply).get('symbols', {}), reply

    with Controller(args, directory / 'enable', extra=extra,
                    passwords=f'enable_password = "{ENABLE}";') as ctl:
        for headers, expected in (([], True), ([password(ENABLE)], False)):
            code, flag, reply = scan(ctl, headers, False)
            check(code == 200 and flag is expected, headers, 'read_only is', flag, code, reply)
        code, _, reply = scan(ctl, [], True)
        check(code in (400, 403) and b'not allowed' in reply, 'File with no password got', code,
              reply)
        code, _, reply = scan(ctl, [password(ENABLE)], True)
        check(code == 200, 'File with the password got', code, reply)
    with Controller(args, directory / 'both', extra=extra) as ctl:
        for headers, expected in (([password(READ_ONLY)], True), ([password(ENABLE)], False)):
            code, flag, reply = scan(ctl, headers, False)
            check(code == 200 and flag is expected, headers, 'read_only is', flag, code, reply)
        code, _, reply = scan(ctl, [password(READ_ONLY)], True)
        check(code in (400, 403) and b'not allowed' in reply, 'File with the read-only password',
              'got', code, reply)


def case_encrypted(args, directory):
    """A page has no way to encrypt a request, so none of its signs matter"""
    with Controller(args, directory, TRUSTED) as ctl:
        for key, good in ([], False), (['--key', PUBKEY], True):
            for header in ('Origin=https://evil.example', 'Sec-Fetch-Site=cross-site'):
                result = subprocess.run(
                    [str(args.rspamc), '-h', f'127.0.0.1:{ctl.port}', *key, '--header', header,
                     'stat'], capture_output=True, text=True, timeout=20)
                output = result.stdout + result.stderr
                check(('Messages scanned' in output) is good, key, header, output)
                check(good or 'HTTP error: 401' in output, key, header, output)


def cors_replies(ctl, map_id, headers):
    auth = [password(ENABLE)]
    replies = {
        'static': (200, ctl.get('/', headers)),
        'no file': (404, ctl.get('/nosuch.html', headers)),
        'stat': (200, ctl.get('/stat', headers + auth)),
        'metrics': (200, ctl.get('/metrics', headers + auth)),
        'getmap': (200, ctl.get('/getmap', headers + auth + [('Map', map_id)])),
        'scan': (200, ctl.get('/checkv2', headers + auth, b'From: <a@example.com>\n\nHello\n')),
        'ping': (200, ctl.get('/ping', headers)),
        'send_error': (401, ctl.get('/stat', headers)),
        'unknown method': (405, ctl.get('/stat', headers, method='PUT')),
        'preflight': (200, ctl.get('/stat', headers, method='OPTIONS')),
    }
    for name, (expected, reply) in replies.items():
        check(reply[0] == expected, name, 'got', reply[0], reply[1])
    return {name: reply[2] for name, (_, reply) in replies.items()}


def case_cors(args, directory):
    allow, vary = 'Access-Control-Allow-Origin', 'Vary'
    map_file = directory / 'trusted.map'
    map_file.write_text('192.0.2.1\n')
    trusted = f'secure_ip = "{map_file}";'
    evil, other_port = 'https://evil.example', 'https://panel.example.com:8443'
    listed = f'allowed_origins = ["{PANEL}", "rspamd.example.com"];'
    any_site = 'allowed_origins = ["*"];'
    neighbours = ['http://10.0.0.6:11334', 'https://node2.example.com']
    modes = {
        # options, allowed_origins, sites that can read, whether the reply is for all sites
        'nothing': ('', '', [], False),
        'neighbours': (NEIGHBOURS, '', [PANEL, evil, other_port, *neighbours], True),
        'listed': ('', listed, [PANEL], False),
        'listed-and-neighbours': (NEIGHBOURS, listed, [PANEL, *neighbours], False),
        'any-and-neighbours': (NEIGHBOURS, any_site, [PANEL, evil, other_port, *neighbours], True),
        'any': ('', any_site, [], False),
    }
    for mode, (options, allowed, readers, is_open) in modes.items():
        with Controller(args, directory / mode, trusted + allowed, options=options) as ctl:
            maps = json.loads(ctl.get('/maps', [password(ENABLE)])[1])
            map_id = [str(x['map']) for x in maps if x['uri'].endswith(str(map_file))][0]
            for site in (None, PANEL, evil, other_port, *neighbours):
                before = len(refusals(ctl))
                replies = cors_replies(ctl, map_id, [origin(site)] if site else [])
                for name, headers in replies.items():
                    if is_open:
                        expected = ['*']
                    else:
                        expected = [site] if site in readers else None
                    check(headers.get_all(allow) == expected, mode, name, 'for', site, 'has',
                          headers.get_all(allow), 'and not', expected)
                    has_vary = 'Origin' in ', '.join(headers.get_all(vary, []))
                    check(has_vary is ('listed' in mode), mode, name, 'for', site, vary, has_vary)
                    methods = headers.get_all('Access-Control-Allow-Methods')
                    names = headers.get_all('Access-Control-Allow-Headers')
                    if name == 'preflight' and (is_open or site in readers):
                        # The last ones are the options of a scan
                        used = {'Password', 'Map', 'Classifier', 'Flag', 'Weight', 'Hash', 'IP',
                                'User', 'From', 'Rcpt', 'Helo', 'Hostname', 'Pass'}
                        check(methods == ['POST, GET, OPTIONS'] and used <= set(names[0].split(',')),
                              mode, site, methods, names)
                    else:
                        check(methods is None and names is None, mode, name, site, methods, names)
                logged = [x for x in refusals(ctl)[before:] if 'cross-origin' in x]
                expected = 1 if site and not is_open and site not in readers else 0
                check(len(logged) == expected and all(site in x for x in logged),
                      mode, site, 'in the log', logged)


def case_listed_sites(args, directory):
    """Pages of listed sites and of neighbours use the access of their visitor"""
    good = [PANEL, 'https://PANEL.example.com', 'http://10.0.0.6:11334',
            'https://node2.example.com']
    bad = ['http://panel.example.com', PANEL + ':8443', PANEL + '.evil.example',
           'https://evil.example', 'http://10.0.0.6', 'http://node2.example.com', 'null']
    names = ['panel.example.com', 'rspamd.example.com:11334', 'node2.example.com']
    allowed = f'allowed_origins = ["{PANEL}", "rspamd.example.com"];'
    with Controller(args, directory / 'listed', TRUSTED + allowed, options=NEIGHBOURS) as ctl:
        for site in good:
            for headers in ([], [fetch_site('cross-site')]):
                code, body, _ = ctl.get('/historyreset', [*BROWSER, origin(site), *headers], b'')
                check(code == 200, site, 'got', code, body)
                # Its method is wrong all the same
                code, body, _ = ctl.get('/historyreset', [*BROWSER, origin(site), *headers])
                check(code == 405, site, 'with GET got', code, body)
        for site in bad:
            code, body, _ = ctl.get('/historyreset', [*BROWSER, origin(site)], b'')
            check(code == 401, site, 'got', code, body)
        for name in names:
            code, body, _ = ctl.get('/auth', [*BROWSER, host(name)])
            check(code == 200, name, 'got', code, body)
        check('neighbour' not in ctl.log.read_text(), 'warnings about good neighbours')

    with Controller(args, directory / 'cluster', TRUSTED, options=NEIGHBOURS) as ctl:
        code, body, _ = ctl.get('/auth', [*BROWSER, host('ui.example.com:8080')])
        check(code == 401 and 'like http://ui.example.com:8080), on all nodes' in hint_of(body),
              'hint for a cluster', code, body)

    invalid = ['rspamd.example.com:11334', PANEL + '/rspamd', 'null', 'a|b', 'ftp://a']
    with Controller(args, directory / 'invalid',
                    f'{TRUSTED} allowed_origins = {json.dumps(invalid)};') as ctl:
        log = ctl.log.read_text()
        for value in invalid:
            check(f'ignore "{value}" in allowed_origins: ' in log, value, 'is not in the log')
        code, _, _ = ctl.get('/auth', [*BROWSER, host('rspamd.example.com:11334')])
        check(code == 401, 'an invalid value is used', code)

    with Controller(args, directory / 'any', TRUSTED + 'allowed_origins = "*";') as ctl:
        check('allowed_origins has "*"' in ctl.log.read_text(), 'no warning about *')
        for headers in ([origin('https://evil.example')], [host('rebound.example')],
                        [fetch_site('cross-site')], []):
            code, body, _ = ctl.get('/historyreset', [*BROWSER, *headers], b'')
            check(code == 200, headers, 'got', code, body)
        check(ctl.get('/historyreset', BROWSER)[0] == 405, 'GET with *')


def case_plugin_attributes(args, directory):
    with Controller(args, directory, extra=with_plugin(directory)) as ctl:
        log = ctl.log.read_text()
        for name, warned in (('unknown', True), ('number', True), ('change', False),
                             ('dump', False), ('list', False)):
            line = f'/plugins/origins_test/{name} has no boolean attribute `enable`'
            check((line in log) is warned, name, 'warned:', not warned)
        check(ctl.get('/plugins/origins_test/unknown', [password(READ_ONLY)])[0] == 200, 'unknown')
        others = {x for x in re.findall(r'plugin path (\S+) has no boolean', log)
                  if 'origins_test' not in x}
        check(not others, 'own plugins have no attribute', others)


POLICY = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
          "font-src 'self'; base-uri 'none'; form-action 'none'; object-src 'none'; "
          "child-src 'none'; connect-src 'self'; frame-ancestors 'self'")


def case_page_policy(args, directory):
    csp, frame = 'Content-Security-Policy', 'X-Frame-Options'
    auth = [password(ENABLE)]
    cluster = POLICY.replace("connect-src 'self'", "connect-src 'self' http: https:")
    own = "default-src 'self'; script-src 'self' 'unsafe-inline'"
    modes = {
        # options, options of the worker, policy, X-Frame-Options, warning
        'default': ('', '', POLICY, 'SAMEORIGIN', None),
        'neighbours': (NEIGHBOURS, '', cluster, 'SAMEORIGIN', None),
        'frame': ('', f'frame_ancestors = ["{PANEL}", "https://b.example"];',
                  f'{POLICY} {PANEL} https://b.example', None, None),
        'own': ('', f'content_security_policy = "{own}";', own, None, None),
        'own-and-frame': ('', f'content_security_policy = "{own}"; frame_ancestors = "{PANEL}";',
                          own, None, None),
        'none': ('', 'content_security_policy = "";', None, None, None),
        'bad-frame': ('', f'frame_ancestors = ["{PANEL};script-src"];', POLICY, 'SAMEORIGIN',
                      'ignore an element of frame_ancestors'),
        'bad-own': ('', r'content_security_policy = "a\r\nX-Injected: 1";', POLICY, 'SAMEORIGIN',
                    'ignore content_security_policy'),
    }
    for mode, (options, worker, policy, framing, warning) in modes.items():
        with Controller(args, directory / mode, worker, options=options) as ctl:
            pages = {path: ctl.get(path) for path in ('/', '/index.html')}
            others = {path: ctl.get(path, auth) for path in
                      ('/css/rspamd.css', '/js/main.js', '/img/drop-area.svg', '/stat', '/nosuch',
                       '/metrics', '/ping')}
            for path, (code, _, headers) in pages.items():
                check(code == 200 and headers.get_content_type() == 'text/html', path, code)
                got = headers.get_all(csp), headers.get_all(frame)
                expected = policy and [policy], framing and [framing]
                check(got == expected, mode, path, 'has', got, 'and not', expected)
                check('X-Injected' not in headers, mode, path, headers.items())
            for path, (code, _, headers) in others.items():
                check(code in (200, 404) and headers.get_content_type() != 'text/html', path, code)
                check(csp not in headers and frame not in headers, mode, path, headers.items())
            check(ctl.get('/auth')[2].get(csp) is None, mode, 'policy on an error')
            check(warning is None or warning in ctl.log.read_text(), mode, 'has no warning')


if __name__ == '__main__':
    raise SystemExit(main(find_cases(dict(globals()))))
