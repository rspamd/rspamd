*** Settings ***
Suite Setup     Rspamd Setup
Suite Teardown  Rspamd Teardown
Library         ${RSPAMD_TESTDIR}/lib/rspamd.py
Resource        ${RSPAMD_TESTDIR}/lib/rspamd.robot
Variables       ${RSPAMD_TESTDIR}/lib/vars.py

*** Variables ***
${CONFIG}        ${RSPAMD_TESTDIR}/configs/fuzzy-malformed.conf
${RSPAMD_SCOPE}  Suite

*** Test Cases ***
Malformed Packets Are Not Logged At The Default Level
  ${udp} =  Evaluate  socket.socket(type=socket.SOCK_DGRAM)  modules=socket
  ${addr} =  Evaluate  ('${RSPAMD_LOCAL_ADDR}', ${RSPAMD_PORT_FUZZY})
  Evaluate  $udp.sendto(b'rsfe' + bytes(200), $addr)
  ${tcp} =  Evaluate  socket.create_connection($addr, 5)  modules=socket
  Evaluate  $tcp.sendall(bytes(2))
  # The storage closes the connection, so it has seen both packets by then
  ${data} =  Evaluate  $tcp.recv(1)
  Should Be Empty  ${data}
  ${log} =  Get File  ${RSPAMD_TMPDIR}/rspamd.log  encoding_errors=ignore
  Should Not Contain  ${log}  received encrypted request
  Should Not Contain  ${log}  invalid frame length
