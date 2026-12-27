*** Settings ***
Suite Setup     File Shm Proxy Setup
Suite Teardown  File Shm Proxy Teardown
Library         ${RSPAMD_TESTDIR}/lib/rspamd.py
Resource        ${RSPAMD_TESTDIR}/lib/rspamd.robot
Variables       ${RSPAMD_TESTDIR}/lib/vars.py

*** Variables ***
${MESSAGE}         ${RSPAMD_TESTDIR}/messages/spam_message.eml
${RSPAMD_SCOPE}    Suite
${RSPAMD_URL_TLD}  ${RSPAMD_TESTDIR}/../lua/unit/test_tld.dat
${DENIED}          File and shm message sources are not allowed
# A name only: the proxy refuses or strips these controls before resolving
# them, so nothing has to exist behind it.
${SHM_NAME}        /rspamd-proxy-shm-never-opened

*** Test Cases ***
TCP upstream is scanned through an inline body
  [Documentation]  Shared memory forwarding is not permitted for this upstream,
  ...              so the proxy has to send the message inline. The scan must
  ...              still succeed with the upstream's own verdict, and the
  ...              upstream must see no privileged message source header at all.
  Set Test Variable  ${RSPAMD_PORT_NORMAL}  ${RSPAMD_PORT_PROXY}
  Scan File  ${MESSAGE}  From=inline@example.net  Rcpt=inline-rcpt@example.net
  Expect Symbol  SIMPLE_TEST
  Expect Symbol With Exact Options  FILE_SHM_PROBE  none

Proxy refuses the File query argument
  [Documentation]  A query argument becomes a request header at the upstream,
  ...              so the URL has to be sanitised as thoroughly as the headers.
  ${data} =  Get Binary File  ${MESSAGE}
  ${headers} =  Create Dictionary  Queue-Id=${TEST NAME}
  ...  From=qfile@example.net  Rcpt=qfile-rcpt@example.net
  @{result} =  HTTP Status And Reason  POST  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_PROXY}
  ...  /checkv2?File=${BENIGN_FILE}  ${data}  ${headers}
  Should Be Equal As Integers  ${result}[0]  400
  Should Contain  ${result}[1]  ${DENIED}

Proxy refuses the Path query argument
  ${data} =  Get Binary File  ${MESSAGE}
  ${headers} =  Create Dictionary  Queue-Id=${TEST NAME}
  ...  From=qpath@example.net  Rcpt=qpath-rcpt@example.net
  @{result} =  HTTP Status And Reason  POST  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_PROXY}
  ...  /checkv2?Path=${BENIGN_FILE}  ${data}  ${headers}
  Should Be Equal As Integers  ${result}[0]  400
  Should Contain  ${result}[1]  ${DENIED}

Proxy refuses the File header
  ${data} =  Get Binary File  ${MESSAGE}
  ${headers} =  Create Dictionary  Queue-Id=${TEST NAME}  File=${BENIGN_FILE}
  ...  From=hfile@example.net  Rcpt=hfile-rcpt@example.net
  @{result} =  HTTP Status And Reason  POST  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_PROXY}
  ...  /checkv2  ${data}  ${headers}
  Should Be Equal As Integers  ${result}[0]  400
  Should Contain  ${result}[1]  ${DENIED}

Proxy refuses the Path header
  ${data} =  Get Binary File  ${MESSAGE}
  ${headers} =  Create Dictionary  Queue-Id=${TEST NAME}  Path=${BENIGN_FILE}
  ...  From=hpath@example.net  Rcpt=hpath-rcpt@example.net
  @{result} =  HTTP Status And Reason  POST  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_PROXY}
  ...  /checkv2  ${data}  ${headers}
  Should Be Equal As Integers  ${result}[0]  400
  Should Contain  ${result}[1]  ${DENIED}

Proxy refuses a request URL it cannot parse
  [Documentation]  A URL this proxy cannot parse could not be checked for
  ...              privileged query arguments, and a backend of another version
  ...              may parse it differently, so it is never forwarded. The
  ...              reason is the proxy's own: the backend would refuse the URL
  ...              too, but with a different text.
  ${data} =  Get Binary File  ${MESSAGE}
  ${headers} =  Create Dictionary  Queue-Id=${TEST NAME}
  ...  From=longurl@example.net  Rcpt=longurl-rcpt@example.net
  ${pad} =  Evaluate  'x' * 70000
  @{result} =  HTTP Status And Reason  POST  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_PROXY}
  ...  /checkv2?Shm=${SHM_NAME}&p=${pad}  ${data}  ${headers}
  Should Be Equal As Integers  ${result}[0]  400
  Should Contain  ${result}[1]  Request URL cannot be parsed

Padded or NUL-ended query keys cannot smuggle a privileged argument
  [Documentation]  A key may be made of any number of malformed escapes that
  ...              decode to nothing, and an older upstream cuts a decoded key
  ...              at the first NUL byte. Neither form may get past the proxy.
  ...              With an upstream of the same version the Shm NUL check also
  ...              passes on the upstream's own guard alone.
  ${data} =  Get Binary File  ${MESSAGE}
  ${headers} =  Create Dictionary  Queue-Id=${TEST NAME}
  ...  From=padded@example.net  Rcpt=padded-rcpt@example.net
  ${pad} =  Evaluate  '%0g' * 23
  @{result} =  HTTP Status And Reason  POST  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_PROXY}
  ...  /checkv2?${pad}Shm-Offset=0&a=b  ${data}  ${headers}
  Should Be Equal As Integers  ${result}[0]  200
  ${json} =  Evaluate  __import__('json').loads($result[2])
  Set Test Variable  ${SCAN_RESULT}  ${json}
  Expect Symbol With Exact Options  FILE_SHM_PROBE  none
  @{result} =  HTTP Status And Reason  POST  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_PROXY}
  ...  /checkv2?Shm-Offset%00x=0&a=b  ${data}  ${headers}
  Should Be Equal As Integers  ${result}[0]  200
  ${json} =  Evaluate  __import__('json').loads($result[2])
  Set Test Variable  ${SCAN_RESULT}  ${json}
  Expect Symbol With Exact Options  FILE_SHM_PROBE  none
  @{result} =  HTTP Status And Reason  POST  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_PROXY}
  ...  /checkv2?File%00x=${BENIGN_FILE}&a=b  ${data}  ${headers}
  Should Be Equal As Integers  ${result}[0]  400
  Should Contain  ${result}[1]  ${DENIED}
  @{result} =  HTTP Status And Reason  POST  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_PROXY}
  ...  /checkv2?${pad}File=${BENIGN_FILE}&a=b  ${data}  ${headers}
  Should Be Equal As Integers  ${result}[0]  400
  Should Contain  ${result}[1]  ${DENIED}

Client Shm headers never reach the upstream
  [Documentation]  Shm/Shm-Offset/Shm-Length are hop-by-hop and are stripped at
  ...              ingress, so the upstream -- which does honour privileged
  ...              inputs -- must not observe a single one of them. If any had
  ...              survived, the upstream would have tried to open the named
  ...              segment and the scan would have failed instead.
  Set Test Variable  ${RSPAMD_PORT_NORMAL}  ${RSPAMD_PORT_PROXY}
  Scan File  ${MESSAGE}  Shm=${SHM_NAME}  Shm-Offset=0  Shm-Length=16
  ...  From=smuggle@example.net  Rcpt=smuggle-rcpt@example.net
  Expect Symbol  SIMPLE_TEST
  Expect Symbol With Exact Options  FILE_SHM_PROBE  none

Client hop-by-hop headers never reach the upstream
  [Documentation]  Upgrade, HTTP2-Settings, Proxy-Connection, TE and Trailer
  ...              describe the client leg only and are stripped by the proxy.
  Set Test Variable  ${RSPAMD_PORT_NORMAL}  ${RSPAMD_PORT_PROXY}
  Scan File  ${MESSAGE}  Upgrade=h2c  HTTP2-Settings=x  TE=trailers
  ...  Proxy-Connection=keep-alive  Trailer=X-Foo
  ...  From=hop@example.net  Rcpt=hop-rcpt@example.net
  Expect Symbol  SIMPLE_TEST
  Expect Symbol With Exact Options  HOP_BY_HOP_PROBE  none

Client Shm query arguments never reach the upstream
  ${data} =  Get Binary File  ${MESSAGE}
  ${headers} =  Create Dictionary  Queue-Id=${TEST NAME}
  ...  From=qsmuggle@example.net  Rcpt=qsmuggle-rcpt@example.net
  @{result} =  HTTP Status And Reason  POST  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_PROXY}
  ...  /checkv2?Shm=${SHM_NAME}&Shm-Offset=0&Shm-Length=16  ${data}  ${headers}
  Should Be Equal As Integers  ${result}[0]  200
  ${json} =  Evaluate  __import__('json').loads($result[2])
  Set Test Variable  ${SCAN_RESULT}  ${json}
  Expect Symbol  SIMPLE_TEST
  Expect Symbol With Exact Options  FILE_SHM_PROBE  none

Ordinary query arguments survive the stripping of a privileged one
  [Documentation]  Stripping Shm means rebuilding the URL around it, and every
  ...              surviving argument becomes a request header at the upstream.
  ...              An argument that shared the URL with a stripped one must
  ...              therefore arrive under its own name: a rebuild that kept the
  ...              original '?' as well as the appended one renames it to
  ...              '?From', which silently drops the envelope sender instead.
  ${data} =  Get Binary File  ${MESSAGE}
  # From is deliberately *not* sent as a header: the query argument is the only
  # source of it, so a mangled name cannot be masked by a surviving header
  ${headers} =  Create Dictionary  Queue-Id=${TEST NAME}
  ...  Rcpt=qsurvive-rcpt@example.net
  @{result} =  HTTP Status And Reason  POST  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_PROXY}
  ...  /checkv2?From=qsurvive@example.net&Shm=${SHM_NAME}  ${data}  ${headers}
  Should Be Equal As Integers  ${result}[0]  200
  ${json} =  Evaluate  __import__('json').loads($result[2])
  Set Test Variable  ${SCAN_RESULT}  ${json}
  Expect Symbol  SIMPLE_TEST
  Expect Symbol With Exact Options  REQUEST_ARG_PROBE  From=qsurvive@example.net
  # And the privileged one really was stripped, so this is not a case of the
  # whole query having been forwarded untouched
  Expect Symbol With Exact Options  FILE_SHM_PROBE  none

Encoded delimiters in a query value cannot smuggle a privileged argument
  [Documentation]  The proxy rewrites the URL when it strips Shm. A value that
  ...              decodes to '&Shm=...' must stay one opaque value: if the
  ...              rebuild wrote decoded values back, the upstream would see a
  ...              Shm argument of its own and try to open the segment.
  ${data} =  Get Binary File  ${MESSAGE}
  ${headers} =  Create Dictionary  Queue-Id=${TEST NAME}
  ...  From=qencoded@example.net  Rcpt=qencoded-rcpt@example.net
  @{result} =  HTTP Status And Reason  POST  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_PROXY}
  ...  /checkv2?Shm=${SHM_NAME}&a=%26Shm%3D${SHM_NAME}  ${data}  ${headers}
  Should Be Equal As Integers  ${result}[0]  200
  ${json} =  Evaluate  __import__('json').loads($result[2])
  Set Test Variable  ${SCAN_RESULT}  ${json}
  Expect Symbol  SIMPLE_TEST
  Expect Symbol With Exact Options  FILE_SHM_PROBE  none

Permissive proxy refuses the File query argument as well
  [Documentation]  A query string is all that a forged or redirected GET can
  ...              carry, so a privileged message source is only ever taken
  ...              from a real request header, even where they are allowed.
  ${data} =  Get Binary File  ${MESSAGE}
  ${headers} =  Create Dictionary  Queue-Id=${TEST NAME}
  ...  Rcpt=qfilekeep-rcpt@example.net
  @{result} =  HTTP Status And Reason  POST  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_NORMAL_SLAVE}
  ...  /checkv2?File=${BENIGN_FILE}&From=qfilekeep@example.net  ${data}  ${headers}
  Should Be Equal As Integers  ${result}[0]  400
  Should Contain  ${result}[1]  ${DENIED}
  @{result} =  HTTP Status And Reason  POST  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_NORMAL_SLAVE}
  ...  /checkv2?Path=${BENIGN_FILE}  ${data}  ${headers}
  Should Be Equal As Integers  ${result}[0]  400
  Should Contain  ${result}[1]  ${DENIED}

Permissive proxy hands a File header over to the upstream
  [Documentation]  The header form keeps working: the proxy maps the file and
  ...              the upstream scans what is in it.
  Set Test Variable  ${RSPAMD_PORT_NORMAL}  ${RSPAMD_PORT_NORMAL_SLAVE}
  Scan File  /dev/null  File=${BENIGN_FILE}
  ...  From=hfilekeep@example.net  Rcpt=hfilekeep-rcpt@example.net
  Expect Symbol  SIMPLE_TEST
  Expect URL  file-by-reference.example.net

Client Shm headers cannot override a permissive proxy's own triplet
  [Documentation]  The other proxy worker does forward through shared memory,
  ...              so a triplet really is generated on the upstream leg. It
  ...              must be the proxy's own one: the client's values are
  ...              reserved-header noise and are dropped before it is written,
  ...              otherwise the upstream would read an object of the client's
  ...              choosing.
  Set Test Variable  ${RSPAMD_PORT_NORMAL}  ${RSPAMD_PORT_NORMAL_SLAVE}
  Scan File  ${MESSAGE}  Shm=${SHM_NAME}  Shm-Offset=4096  Shm-Length=16
  ...  From=override@example.net  Rcpt=override-rcpt@example.net
  Expect Symbol  SIMPLE_TEST
  ${options} =  Convert To List  ${SCAN_RESULT}[symbols][FILE_SHM_PROBE][options]
  ${seen} =  Catenate  SEPARATOR=;  @{options}
  Should Contain  ${seen}  Shm=  msg=the proxy did not generate a shared body at all
  Should Not Contain  ${seen}  ${SHM_NAME}
  Should Not Contain  ${seen}  Shm-Offset=4096
  Should Not Contain  ${seen}  Shm-Length=16

Checkv3 body is shared by the upstreams with the same log tag type
  [Documentation]  The proxy puts the log tag into the metadata of a v3 request,
  ...              so it has to build a new body. The master and one mirror have
  ...              the same log_tag_type and must get the same shared segment,
  ...              the mirror with no log tag gets the one of the client.
  Set Test Variable  ${RSPAMD_PORT_NORMAL}  ${RSPAMD_PORT_NORMAL_SLAVE}
  Scan File V3  ${MESSAGE}
  Expect Symbol  SIMPLE_TEST
  Wait Until Keyword Succeeds  10x  0.2s  Checkv3 Shared Segments Are  2  1

Body has no name in shared memory if no upstream may open it
  [Documentation]  This proxy sends all bodies inline, so nobody needs a name in
  ...              /dev/shm: the space there is limited, and a name is left
  ...              behind if the worker is killed.
  ${segments} =  Shared Body Mapping  ${PROXY_PROCESS}  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_PROXY}
  Should Be Equal  ${segments}  ${{['/memfd:rhm']}}

Body has a name in shared memory if an upstream may open it
  ${segments} =  Shared Body Mapping  ${PROXY_PROCESS}  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_NORMAL_SLAVE}
  Length Should Be  ${segments}  1
  Should Start With  ${segments}[0]  /dev/shm/rhm.

Body has no name in shared memory if the default upstream is remote
  [Documentation]  A local upstream that is not the default one, as the stock
  ...              `local` after another one is added, and an encrypted mirror
  ...              are no reason to give a name to each body.
  ${segments} =  Shared Body Mapping  ${PROXY_PROCESS}  ${RSPAMD_LOCAL_ADDR}  ${RSPAMD_PORT_CONTROLLER_SLAVE}
  Should Be Equal  ${segments}  ${{['/memfd:rhm']}}

Body without a name is sent inline to a local upstream
  [Documentation]  The Host header selects the local upstream, which may read
  ...              shared memory, but the body has no name there.
  Skip If  sys.platform == 'darwin'  no anonymous shared memory, bodies always have a name
  Set Test Variable  ${RSPAMD_PORT_NORMAL}  ${RSPAMD_PORT_CONTROLLER_SLAVE}
  Scan File  ${MESSAGE}  Host=local  From=host@example.net  Rcpt=host-rcpt@example.net
  Expect Symbol  SIMPLE_TEST
  Expect Symbol With Exact Options  FILE_SHM_PROBE  none

*** Keywords ***
Checkv3 Shared Segments Are
  [Arguments]  @{expected}
  ${log} =  Get File  ${SLAVE_TMPDIR}/rspamd.log
  ${uses} =  Evaluate
  ...  sorted(__import__('collections').Counter(re.findall(r'loaded body from shm (\\S+)', $log)).values(), reverse=True)  modules=re
  ${expected} =  Evaluate  [int(x) for x in $expected]
  Should Be Equal  ${uses}  ${expected}

File Shm Proxy Setup
  # Run the upstream scanner & copy variables. It is deliberately permissive,
  # so a smuggled File/Shm control would really be honoured there.
  Set Suite Variable  ${CONFIG}  ${RSPAMD_TESTDIR}/configs/file_shm_backend.conf
  Rspamd Setup
  Set Suite Variable  ${SLAVE_PROCESS}  ${RSPAMD_PROCESS}
  Set Suite Variable  ${SLAVE_TMPDIR}  ${RSPAMD_TMPDIR}
  ${path} =  Write Readable File  ${RSPAMD_TMPDIR}/by-reference.eml
  ...  From: <byref@example.net>\nTo: <byref-rcpt@example.net>\nSubject: scanned by reference\n\nSee http://file-by-reference.example.net/ for details.\n
  Set Suite Variable  ${BENIGN_FILE}  ${path}

  # Run the proxy & copy variables
  Set Suite Variable  ${CONFIG}  ${RSPAMD_TESTDIR}/configs/file_shm_proxy.conf
  Rspamd Setup  check_port=${RSPAMD_PORT_PROXY}
  Set Suite Variable  ${PROXY_PROCESS}  ${RSPAMD_PROCESS}
  Set Suite Variable  ${PROXY_TMPDIR}  ${RSPAMD_TMPDIR}
  # Rspamd Startup Check only pings the first proxy port
  FOR  ${port}  IN  ${RSPAMD_PORT_NORMAL_SLAVE}  ${RSPAMD_PORT_CONTROLLER_SLAVE}
    Wait Until Keyword Succeeds  30x  0.2s
    ...  TCP Connect  ${RSPAMD_LOCAL_ADDR}  ${port}
  END

File Shm Proxy Teardown
  # Restore variables & run normal teardown
  Set Suite Variable  ${RSPAMD_PROCESS}  ${PROXY_PROCESS}
  Set Suite Variable  ${RSPAMD_TMPDIR}  ${PROXY_TMPDIR}
  Rspamd Teardown
  # The permissive proxies listen on ports that Wait For Rspamd Ports Released
  # does not know about, and the next suite on this pabot worker rebinds them.
  FOR  ${port}  IN  ${RSPAMD_PORT_NORMAL_SLAVE}  ${RSPAMD_PORT_CONTROLLER_SLAVE}
    Run Keyword And Warn On Failure  Wait Until Keyword Succeeds  30x  0.2s
    ...  Port Is Free  ${RSPAMD_LOCAL_ADDR}  ${port}
  END
  # Do it again for the upstream scanner
  Set Suite Variable  ${RSPAMD_PROCESS}  ${SLAVE_PROCESS}
  Set Suite Variable  ${RSPAMD_TMPDIR}  ${SLAVE_TMPDIR}
  Rspamd Teardown
