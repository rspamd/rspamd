#!/usr/bin/env python3
"""Check who gets an answer from the controller, and what an answer tells."""
import argparse
from contextlib import closing
import http.client
import http.server
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import tempfile
import threading
import time

READ_ONLY = 'read-only-password'
ENABLE = 'enable-password'
PUBKEY = 'm8kneubpcjsb8sbsoj7jy7azj9fdd3xmj63txni86a8ye9ncomny'
PRIVKEY = 'ekd3x36tfa5gd76t6pa8hqif3ott7n1siuux68exbkk7ukscte9y'
PASSWORDS = f'password = "{READ_ONLY}"; enable_password = "{ENABLE}";'
MAP_SECRET = 'map-secret'

# Loopback is the proxy, 192.0.2.0/24 are the other trusted addresses
TRUSTED = 'secure_ip = ["127.0.0.1", "192.0.2.0/24"];'

failures = []


def check(condition, *details):
    if not condition:
        failures.append(' '.join(str(x) for x in details))
        print('FAILED:', failures[-1])


class Controller:
    def __init__(self, args, directory, worker='', extra='', options='', passwords=PASSWORDS):
        directory.mkdir(exist_ok=True)
        with socket.socket() as listener:
            listener.bind(('127.0.0.1', 0))
            self.port = listener.getsockname()[1]
        self.log = directory / 'worker.log'
        self.args = args
        self.directory = directory
        (directory / 'rspamd.conf').write_text(f'''
options {{
  filters = ["fuzzy_check"];
  pidfile = "{directory}/pid";
  tempdir = "{directory}";
  hs_cache_dir = "{directory}";
  maps_cache_dir = "{directory}";
  url_tld = "{args.source}/test/lua/unit/test_tld.dat";
  dns {{ nameserver = "127.0.0.1"; }}
  {options}
}}
logging {{ type = file; filename = "{self.log}";
  level = info; debug_modules = ["map"]; }}
lang_detection {{ languages = "{args.source}/contrib/languages-data"; }}
actions {{ reject = 100; }}
worker "controller" {{
  bind_socket = "127.0.0.1:{self.port}"; count = 1;
  {passwords}
  static_dir = "{args.source}/interface";
  keypair {{ pubkey = "{PUBKEY}"; privkey = "{PRIVKEY}"; }}
  {worker}
}}
fuzzy_check {{
  rule "access-test" {{
    servers = "127.0.0.1:1";
    symbol = "ACCESS_TEST_RULE";
    read_only = false;
    skip_unknown = true;
    fuzzy_map {{ ACCESS_TEST {{ flag = 1; }} }}
  }}
}}
{extra}
''')

    def __enter__(self):
        env = os.environ.copy()
        env['LUA_PATH'] = str(self.args.source / 'contrib/lua-?/?.lua') + ';;'
        # Memory errors must fail the test, leaks are for controller_queries.py
        env['ASAN_OPTIONS'] = env.get('ASAN_OPTIONS', '') + ':detect_leaks=0'
        command = [str(self.args.rspamd), '-f', '-i', '-c', str(self.directory / 'rspamd.conf')]
        for key, value in {'LUALIBDIR': self.args.source / 'lualib',
                           'RULESDIR': self.args.source / 'rules',
                           'DBDIR': self.directory, 'RUNDIR': self.directory}.items():
            command += ['--var', key + '=' + str(value)]
        with (self.directory / 'output').open('w') as output:
            self.process = subprocess.Popen(command, env=env, stdout=output, stderr=output,
                                            cwd=self.directory, start_new_session=True)
        try:
            deadline = time.monotonic() + 20
            while True:
                assert self.process.poll() is None, f'daemon exited: {self.directory}'
                try:
                    if self.get('/ping')[0] == 200:
                        return self
                except (OSError, http.client.HTTPException):
                    pass
                assert time.monotonic() < deadline, f'no answer to ping: {self.directory}'
                time.sleep(0.05)
        except BaseException:
            self.stop()
            raise

    def __exit__(self, *unused):
        assert self.process.poll() is None, f'daemon exited: {self.directory}'
        self.stop()
        assert self.process.returncode == 0, f'exit {self.process.returncode}: {self.directory}'

    def stop(self):
        self.process.terminate()
        try:
            self.process.wait(timeout=20)
        except subprocess.TimeoutExpired:
            os.killpg(self.process.pid, signal.SIGKILL)
            self.process.wait()
            raise AssertionError(f'graceful shutdown timed out: {self.directory}')

    def get(self, path, headers=(), body=None, method=None):
        """headers is a list of pairs, as the same header can be there twice"""
        with closing(http.client.HTTPConnection('127.0.0.1', self.port, timeout=10)) as conn:
            conn.putrequest(method or ('GET' if body is None else 'POST'), path,
                            skip_host=any(name == 'Host' for name, _ in headers))
            for name, value in headers:
                conn.putheader(name, value)
            if body is not None:
                conn.putheader('Content-Length', str(len(body)))
            conn.endheaders(body)
            response = conn.getresponse()
            return response.status, response.read(), response.headers

    def raw(self, data):
        with closing(socket.create_connection(('127.0.0.1', self.port), timeout=10)) as conn:
            conn.sendall(data)
            response = http.client.HTTPResponse(conn)
            response.begin()
            return response.status, response.read(), response.headers


def password(value):
    return 'Password', value


def case_forwarded(args, directory):
    good, bad = '192.0.2.1', '203.0.113.5'
    xff, real = 'X-Forwarded-For', 'X-Real-IP'
    allowed = [
        [],
        [(xff, good)],
        [(xff, good + ', 192.0.2.2,\t192.0.2.3 ')],
        [(xff, good), (xff, '192.0.2.2')],
        [(real, good)],
        [(xff, good), (real, '192.0.2.2')],
    ]
    refused = [
        [(xff, bad)],
        [(real, bad)],
        # Proxies that append, whichever end of the list they use
        [(xff, f'{good}, {bad}')],
        [(xff, f'{bad}, {good}')],
        [(xff, f'{good}, {bad}, 192.0.2.2')],
        [(xff, f'{good}, 2001:db8::1')],
        # Proxies that add a line of their own
        [(xff, bad), (xff, good)],
        [(xff, good), (xff, bad)],
        [(real, good), (real, bad)],
        # Proxies that set one header and pass the other
        [(xff, good), (real, bad)],
        [(xff, bad), (real, good)],
        # Neither of these is an address
        [(xff, '')],
        [(real, '')],
        [(xff, good), (xff, '')],
        [(xff, good + ',')],
        [(xff, ', ' + good)],
        [(xff, f'{good},,{good}')],
        [(xff, 'unknown')],
        [(xff, good + ', unknown')],
        [(xff, '/run/proxy.sock')],
        [('Forwarded', 'for=' + good)],
        [('Forwarded', 'for=' + bad), (xff, good)],
    ]
    with Controller(args, directory, TRUSTED) as ctl:
        for headers in allowed:
            code, body, _ = ctl.get('/auth', headers)
            check(code == 200, 'trusted', headers, 'got', code)
            check(code != 200 or json.loads(body)['read_only'] is False, headers, body)
        for headers in refused:
            code, body, _ = ctl.get('/auth', headers)
            check(code == 401, 'untrusted', headers, 'got', code)
            code, body, _ = ctl.get('/auth', headers + [password(ENABLE)])
            check(code == 200, 'untrusted with a password', headers, 'got', code)
    check(bad in ctl.log.read_text(), 'the refused address is not in the log')


def case_throttle_without_password(args, directory):
    with Controller(args, directory) as ctl:
        for i in range(15):
            code = ctl.get('/auth')[0]
            check(code == 401, 'request', i, 'without a password got', code)
        code = ctl.get('/auth', [password(ENABLE)])[0]
        check(code == 200, 'the right password got', code)

        codes = [ctl.get('/auth', [password(f'wrong{i}')])[0] for i in range(30)]
        check(set(codes[:10]) == {401} and codes[-1] == 429, 'wrong passwords got', codes)
        for value in (READ_ONLY, ENABLE):
            code = ctl.get('/auth', [password(value)])[0]
            check(code == 429, 'a password of a throttled source got', code)


def case_password_log(args, directory):
    """Filters of logs, like the ones of fail2ban, match these lines with the function name"""
    lines = {
        None: 'absent password has been specified',
        'wrong': 'absent or incorrect password has been specified',
        'q1': 'deny default password for remote access',
        'throttled': 'throttling authentication: too many failures',
    }

    def count(ctl, value):
        line = f'rspamd_controller_check_password: {lines[value]}; source ip: 127.0.0.1'
        return ctl.log.read_text().count(line)

    with Controller(args, directory) as ctl:
        for path, body in (('/auth', None), ('/historyreset', b''), ('/checkv2', b'\n')):
            for value in (None, 'wrong', 'q1'):
                before = count(ctl, value)
                code = ctl.get(path, [password(value)] if value else [], body)[0]
                check(code == 401 and count(ctl, value) == before + 1, path, value, 'got', code,
                      'lines in the log:', count(ctl, value) - before)
        codes = [ctl.get('/auth', [password(f'wrong{i}')])[0] for i in range(10)]
        check(codes[-1] == 429 and count(ctl, 'throttled') == codes.count(429),
              'throttled', codes, 'lines in the log:', count(ctl, 'throttled'))


def case_message_sources(args, directory):
    secret = directory / 'secret'
    secret.write_text('From: <secret@example.com>\n\nNot for the client\n')
    auth = [password(ENABLE)]
    # Flag 17 has no matching rule: no storage is contacted
    with Controller(args, directory) as ctl:
        for name in ('file', 'File', 'path', 'shm', '%66ile', 'shm-offset', 'shm-length'):
            for command in ('fuzzyadd', 'fuzzydel', 'fuzzydelhash'):
                code, body, _ = ctl.get(f'/{command}?flag=17&{name}={secret}', auth, b'\n')
                check(code == 400 and b'not allowed as query arguments' in body,
                      command, name, 'got', code, body)
        # A header name ends at the NUL byte
        code, body, _ = ctl.get(f'/fuzzyadd?flag=17&file%00x={secret}', auth, b'\n')
        check(b'flag 17' in body, 'file with a NUL byte got', code, body)
        code, body, _ = ctl.get('/fuzzydelhash?flag%00x=17&hash=abc', auth)
        check(b'flag 17' not in body, 'flag with a NUL byte got', code, body)

        code, body, _ = ctl.get('/fuzzydelhash?flag=17&hash=abc', auth)
        check(code == 404 and b'No fuzzy rules matched for flag 17' in body,
              'other arguments got', code, body)


def message(message_id):
    words = ' '.join(f'word{i}{len(message_id)}' for i in range(200))
    return (f'From: <sender@example.com>\r\nTo: <recipient@example.com>\r\n'
            f'Subject: learn\r\nMessage-ID: <{message_id}>\r\n'
            f'Content-Type: text/plain\r\n\r\n{words}\r\n').encode()


def classifier(directory):
    # A message that is learned twice gets an error with its Message-ID
    return f'''
classifier "bayes" {{
  tokenizer {{ name = "osb"; }}
  backend = "sqlite3";
  cache {{ type = "sqlite3"; path = "{directory}/cache.db"; }}
  statfile {{ symbol = "BAYES_SPAM"; path = "{directory}/spam.db"; spam = true; }}
  statfile {{ symbol = "BAYES_HAM"; path = "{directory}/ham.db"; spam = false; }}
}}
'''


def case_error_body(args, directory):
    auth = [password(ENABLE)]
    with Controller(args, directory, extra=classifier(directory)) as ctl:
        for name in ('plain', 'a"b', 'x","success":true,"injected":"y'):
            code, body, _ = ctl.get('/learnspam', auth, message(name))
            check(code == 200, name, 'is not learned:', code, body)
            for path, headers in (('/learnspam', []), ('/learnclass', [('Class', name + '\\')])):
                code, body, _ = ctl.get(path, auth + headers, message(name))
                check(code in (208, 404), path, name, 'got', code, body)
                try:
                    reply = json.loads(body)
                    text = headers[0][1] if headers else name
                    check(list(reply) == ['error'] and text in reply['error'],
                          path, name, 'got', body)
                except ValueError as error:
                    check(False, path, name, 'got', body, error)
        code, body, _ = ctl.get('/nosuch')
        check(code == 404, 'unknown path got', code, body)


def case_error_code(args, directory):
    # The code of an error in Lua, or of a GError, is not always an HTTP one
    codes = {'0': 500, '99': 500, '204': 204, '404': 404, '599': 599, '600': 500, '1000': 500}
    script = directory / 'errors.lua'
    script.write_text(f'''
local webui = {{
  no_text = {{ handler = function(_, conn) conn:send_error(403, nil) end, enable = false }},
}}
for _, code in ipairs({{ {', '.join(codes)} }}) do
  webui['e' .. tostring(code)] = {{
    handler = function(_, conn) conn:send_error(code, 'some error') end, enable = false,
  }}
end
rspamd_plugins.access_test = {{ webui = webui }}
''')
    with Controller(args, directory, extra=f'lua = "{script}";') as ctl:
        for code, expected in codes.items():
            try:
                got = ctl.get('/plugins/access_test/e' + code, [password(ENABLE)])[0]
            except http.client.HTTPException as error:
                got = repr(error)
            check(got == expected, 'error', code, 'is sent as', got)
        code, body, _ = ctl.get('/plugins/access_test/no_text', [password(ENABLE)])
        check(code == 403 and list(json.loads(body)) == ['error'], 'no text:', code, body)


def case_error_encrypted(args, directory):
    with Controller(args, directory, extra=classifier(directory)) as ctl:
        for length in (20, 330, 800, 4000):
            name = directory / f'{length}.eml'
            name.write_bytes(message('B' * length))
            code, body, _ = ctl.get('/learnspam', [password(ENABLE)], name.read_bytes())
            check(code == 200, length, 'is not learned:', code, body)
            outputs = []
            for key in ([], ['--key', PUBKEY]):
                result = subprocess.run(
                    [str(args.rspamc), '-h', f'127.0.0.1:{ctl.port}', '-P', ENABLE, *key,
                     'learn_spam', str(name)], capture_output=True, text=True, timeout=20)
                outputs.append((result.returncode, [
                    line for line in (result.stdout + result.stderr).splitlines()
                    if not line.startswith('Results for file')]))
            # rspamc shows the reason phrase, which has at most 1024 bytes of the error
            shown = ('<' + 'B' * length)[:1024]
            check(f'HTTP error: 404, {shown}' in str(outputs[0]), length, 'plain:', outputs[0])
            code, body, _ = ctl.get('/learnspam', [password(ENABLE)], name.read_bytes())
            check(code == 404 and 'B' * length in json.loads(body)['error'], length, 'got', code, body)
            check(outputs[0] == outputs[1], length, 'encrypted:', outputs[1])


class ControllerStub(http.server.BaseHTTPRequestHandler):
    """Gives a fixed answer to rspamc"""

    def answer(self):
        self.server.requests.append((self.command, self.path.split('?')[0]))
        self.rfile.read(int(self.headers.get('Content-Length', 0)))
        body = self.server.body
        self.send_response(self.server.code, self.server.reason)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = answer

    def log_message(self, *unused):
        pass


def run_rspamc(args, directory, command, code, reason, body):
    """Returns exit code, output and what the server has received"""
    name = directory / 'message.eml'
    name.write_bytes(message('rspamc'))
    with http.server.HTTPServer(('127.0.0.1', 0), ControllerStub) as server:
        server.requests, server.code, server.reason, server.body = [], code, reason, body
        thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': 0.05})
        thread.start()
        try:
            result = subprocess.run(
                [str(args.rspamc), '-h', f'127.0.0.1:{server.server_port}', *command],
                capture_output=True, text=True, timeout=20, cwd=directory,
                stdin=subprocess.DEVNULL)
        finally:
            server.shutdown()
            thread.join()
        output = re.sub(r'[0-9.]+ seconds', 'N seconds', result.stdout + result.stderr)
        return result.returncode, re.sub(r'"scan_time":[ 0-9.e-]+', '', output), server.requests


def case_rspamc_refused_learn(args, directory):
    # A message that needs no learning is not a failure of the program
    reason, name = 'all learn conditions denied learning spam', 'message.eml'
    body = json.dumps({'error': reason}).encode()
    for options in ([], ['-j'], ['--compact', '-j']):
        for command in (['learn_spam'], ['learn_ham'], ['-c', 'BAYES_SPAM', 'learn_class:spam']):
            code, output, requests = run_rspamc(args, directory, [*options, *command, name],
                                                422, reason, body)
            check(len(requests) == 1 and requests[0][0] == 'POST', command, 'sent', requests)
            check(code == 0 and reason in output and 'HTTP error' not in output,
                  options, command, 'gives', code, output)
        code, output, _ = run_rspamc(args, directory, [*options, 'learn_spam', name],
                                     403, 'Forbidden', b'{"error":"Forbidden"}')
        check('HTTP error: 403' in output, 'a failure gives', code, output)
        # The code means something else for other commands
        code, output, _ = run_rspamc(args, directory, [*options, '-f', '1', 'fuzzy_add', name],
                                     422, reason, body)
        check('HTTP error: 422' in output, 'other command gives', code, output)


def case_rspamc_methods(args, directory):
    for command, method, path in (
            (['stat_reset'], 'POST', '/statreset'),
            (['-f', '1', 'fuzzy_delhash', 'abcdef'], 'POST', '/fuzzydelhash'),
            (['stat'], 'GET', '/stat'), (['counters'], 'GET', '/counters')):
        _, output, requests = run_rspamc(args, directory, command, 200, 'OK', b'{"success":true}')
        check(requests == [(method, path)], command, 'sent', requests, output)


def case_headers(args, directory):
    interface = args.source / 'interface'
    types = {'.css': 'text/css', '.html': 'text/html', '.js': 'application/javascript',
             '.png': 'image/png', '.svg': 'image/svg+xml', '.ico': 'image/x-icon'}
    paths = {}
    for name in sorted(interface.rglob('*')):
        if name.suffix in types:
            paths.setdefault(name.suffix, '/' + str(name.relative_to(interface)))
    check(set(paths) == set(types), 'no files for some of types', paths)
    auth = [password(ENABLE)]

    with Controller(args, directory) as ctl:
        replies = {
            '/': ctl.get('/'),
            '/stat': ctl.get('/stat', auth),
            '/stat without a password': ctl.get('/stat'),
            '/nosuch': ctl.get('/nosuch'),
            'OPTIONS /stat': ctl.get('/stat', method='OPTIONS'),
            'malformed': ctl.raw(b'GET /stat HTTP/1.1\r\nContent-Length: x\r\n\r\n'),
        }
        codes = {name: reply[0] for name, reply in replies.items()}
        check(codes == {'/': 200, '/stat': 200, '/stat without a password': 401,
                        '/nosuch': 404, 'OPTIONS /stat': 200, 'malformed': 400}, 'codes', codes)
        # A browser refuses scripts and styles of any other type now
        for suffix, path in paths.items():
            replies[path] = ctl.get(path)
            got = replies[path][2].get_content_type()
            check(replies[path][0] == 200 and got == types[suffix], path, 'is', got)
        for name, (_, _, headers) in replies.items():
            check(headers.get_all('X-Content-Type-Options') == ['nosniff'], name, headers.items())
            check(headers.get_all('Referrer-Policy') == ['no-referrer'], name, headers.items())


def case_maps(args, directory):
    # Nothing listens on this port
    url = f'http://map-user:{MAP_SECRET}@127.0.0.1:1/list'
    with Controller(args, directory, f'secure_ip = "{url}";') as ctl:
        code, body, _ = ctl.get('/maps', [password(READ_ONLY)])
        uris = [x['uri'] for x in json.loads(body)]
        check('http://***@127.0.0.1:1/list' in uris, 'maps', code, uris)
        check(MAP_SECRET.encode() not in body, 'credentials in', body)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and 'error reading' not in ctl.log.read_text():
            time.sleep(0.1)
    lines = ctl.log.read_text().splitlines()
    check(any('***@127.0.0.1:1/list' in x for x in lines), 'nothing about the map in the log')
    for line in lines:
        check(MAP_SECRET not in line, 'credentials in the log:', line)


def find_cases(namespace):
    return {name[len('case_'):].replace('_', '-'): value
            for name, value in namespace.items() if name.startswith('case_')}


CASES = find_cases(dict(globals()))


def main(cases):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--rspamd', type=Path, required=True)
    parser.add_argument('--rspamc', type=Path, required=True)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--case', choices=cases, required=True)
    parser.add_argument('--output-dir', type=Path, required=True)
    args = parser.parse_args()
    args.rspamd = args.rspamd.resolve()
    args.rspamc = args.rspamc.resolve()
    args.source = args.source.resolve()
    args.output_dir.mkdir(parents=True, exist_ok=True)
    directory = Path(tempfile.mkdtemp(prefix=args.case + '-', dir=args.output_dir)).resolve()
    print('Logs:', directory)
    cases[args.case](args, directory)
    return bool(failures)


if __name__ == '__main__':
    raise SystemExit(main(CASES))
