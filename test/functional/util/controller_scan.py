"""Robot keywords: scans that a client asks the controller for, with all the ways to pass arguments."""
import http.client
import itertools
import json
from pathlib import Path
import sys
from urllib.parse import urlencode

from robot.libraries.BuiltIn import BuiltIn

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'lib'))
from rspamd import _build_multipart  # noqa: E402

BOUNDARY = '----controller-scan'
_message_id = itertools.count(1)


def Unique_Message(words=200, subject='test'):
    """A message of cacophony.za.org that has not been learned yet.

    0 words give a message that is too short for Bayes.
    """
    number = next(_message_id)
    body = ' '.join(f'word{number}x{i}' for i in range(int(words))) or 'Hi'
    return (f'From: <bob@cacophony.za.org>\r\nTo: <recipient@example.net>\r\nSubject: {subject}\r\n'
            f'Message-ID: <{number}@cacophony.za.org>\r\nMIME-Version: 1.0\r\n'
            f'Content-Type: text/plain\r\n\r\n{body}\r\n')


def Controller_Scan(password, message, command='checkv2', password_in='header', args_in='header',
                    metadata=None, **args):
    """Returns the code and the text of the reply.

    Both the password and args are sent in the header or in the query. For checkv3 args_in can be
    metadata: these are the headers in the first part of the body, `metadata` is what is next to them.
    """
    variable = BuiltIn().get_variable_value
    headers = {'User': 'bob@cacophony.za.org', 'From': 'bob@cacophony.za.org'}
    query = {}
    metadata = dict(metadata or {})
    {'header': headers, 'query': query}[password_in]['Password'] = password
    {'header': headers, 'query': query,
     'metadata': metadata.setdefault('headers', {})}[args_in].update(args)

    if command == 'checkv3':
        # The envelope of the HTTP headers is not used for this command
        metadata.update({'user': headers['User'], 'from': headers['From']})
        headers['Content-Type'] = 'multipart/form-data; boundary=' + BOUNDARY
        body = _build_multipart(BOUNDARY, json.dumps(metadata), message)
    else:
        body = message.encode()

    connection = http.client.HTTPConnection(variable('${RSPAMD_LOCAL_ADDR}'),
                                            int(variable('${RSPAMD_PORT_CONTROLLER}')), timeout=20)
    try:
        connection.request('POST', f'/{command}?{urlencode(query)}', body, headers)
        response = connection.getresponse()
        return response.status, response.read().decode()
    finally:
        connection.close()
