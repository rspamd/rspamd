*** Settings ***
Library         ${RSPAMD_TESTDIR}/lib/rspamd.py
Resource        ${RSPAMD_TESTDIR}/lib/rspamd.robot
Variables       ${RSPAMD_TESTDIR}/lib/vars.py

*** Variables ***
${SETTINGS_SPF}    {symbols_enabled = [SPF_CHECK]}

*** Test Cases ***
SPF FAIL UNRESOLVEABLE INCLUDE
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=37.48.67.26  From=x@fail3.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_FAIL

SPF DNSFAIL FAILED INCLUDE UNALIGNED
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=8.8.8.8  From=x@fail2.org.org.za
  ...  Settings={symbols_enabled = [SPF_CHECK,DKIM_CHECK,DMARC_CHECK]}
  Expect Symbol  R_SPF_DNSFAIL
  Expect Symbol  DMARC_POLICY_SOFTFAIL

SPF ALLOW UNRESOLVEABLE INCLUDE
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=8.8.8.8  From=x@fail3.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_ALLOW

SPF ALLOW FAILED INCLUDE
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=8.8.4.4  From=x@fail2.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_ALLOW

SPF A IPV4 PREFIX KEEPS IPV6 EXACT
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=2001:db8:ffff::1  From=x@amask4.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_FAIL
  Do Not Expect Symbol  R_SPF_ALLOW

SPF A IPV4 PREFIX MATCHES THE NETWORK
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=192.0.2.200  From=x@amask4.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_ALLOW

SPF A WITHOUT PREFIX IS EXACT FOR IPV6
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=2001:db8::11  From=x@amask0.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_FAIL
  Do Not Expect Symbol  R_SPF_ALLOW

SPF A WITHOUT PREFIX MATCHES THE ADDRESS
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=2001:db8::10  From=x@amask0.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_ALLOW

SPF MACRO KEEPS RIGHT HAND PARTS
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=8.8.8.8  From=x@a.b.macro.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_ALLOW

SPF MACRO REVERSED IN UPPER CASE
  [Documentation]  RFC 7208 7.1: `r` is a letter of the grammar, so its case does not matter
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=8.8.8.8  From=x@a.b.macrorev.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_ALLOW

SPF NA NA
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=8.8.8.8  From=x@za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_NA

SPF NA NOREC
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=8.8.8.8  From=x@co.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_NA

SPF NA NXDOMAIN
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=8.8.8.8  From=x@zzzzaaaa
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_NA

SPF NA HELO IP LITERAL
  [Documentation]  HELO IP address literals must yield R_SPF_NA, not R_SPF_DNSFAIL (RFC 7208 §2.3)
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=8.8.8.8  From=<>  Helo=[10.88.0.3]
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_NA
  Do Not Expect Symbol  R_SPF_DNSFAIL

SPF NA MALFORMED DOMAIN
  [Documentation]  No DNS request can be made for a domain with a label of
  ...  more than 63 octets. That is `none` (RFC 7208 section 4.3) and not a
  ...  DNS failure: no server has failed, and the sender chooses the domain
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=8.8.8.8  From=x@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.cacophony.za.org
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_NA
  Do Not Expect Symbol  R_SPF_DNSFAIL

SPF PERMFAIL UNRESOLVEABLE REDIRECT
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=8.8.8.8  From=x@fail4.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_PERMFAIL

SPF REDIRECT NO USEABLE ELEMENTS
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=8.8.8.8  From=x@fail10.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_PERMFAIL

SPF DNSFAIL FAILED REDIRECT
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=8.8.8.8  From=x@fail1.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_DNSFAIL

SPF PERMFAIL NO USEABLE ELEMENTS
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=8.8.8.8  From=x@fail5.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_PERMFAIL

SPF FAIL
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=8.8.8.8  From=x@example.net
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_FAIL

SPF FAIL UNRESOLVEABLE MX
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=1.2.3.4  From=x@fail6.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_FAIL

SPF FAIL UNRESOLVEABLE A
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=1.2.3.4  From=x@fail7.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_FAIL

SPF DNSFAIL FAILED A
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=1.2.3.4  From=x@fail8.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_DNSFAIL

SPF DNSFAIL FAILED MX
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=1.2.3.4  From=x@fail9.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_DNSFAIL

SPF DNSFAIL FAILED RECORD
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=1.2.3.4  From=x@www.dnssec-failed.org
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_DNSFAIL

SPF PASS INCLUDE
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=8.8.8.8  From=x@pass1.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_ALLOW

SPF MACRO WITH ADJACENT DELIMITERS
  [Documentation]  A run of delimiters separates two parts and belongs to none of them
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=8.8.8.8  From=one--two@delimrun.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_ALLOW

SPF PTRS
  Scan File  /dev/null
  ...  IP=88.99.142.95  From=foo@crazyspf.cacophony.za.org
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_ALLOW
  Scan File  /dev/null
  ...  IP=128.66.0.1  From=foo@crazyspf.cacophony.za.org
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_FAIL
  Scan File  /dev/null
  ...  IP=209.85.216.182  From=foo@crazyspf.cacophony.za.org
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_FAIL
  #Scan File  /dev/null
  #...  IP=98.138.91.166  From=foo@crazyspf.cacophony.za.org
  #Expect Symbol  R_SPF_ALLOW
  #Scan File  /dev/null
  #...  IP=98.138.91.167  From=foo@crazyspf.cacophony.za.org
  #Expect Symbol  R_SPF_ALLOW
  #Scan File  /dev/null
  #...  IP=98.138.91.168  From=foo@crazyspf.cacophony.za.org
  #Expect Symbol  R_SPF_ALLOW

SPF PERMFAIL REDIRECT WITHOUT SPF
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim4.eml
  ...  IP=192.0.2.1  From=a@fail1.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_DNSFAIL

SPF EXTERNAL RELAY
  Scan File  ${RSPAMD_TESTDIR}/messages/external_relay.eml
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol With Score And Exact Options  R_SPF_ALLOW  -0.2  +ip4:37.48.67.26

SPF UPPERCASE
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=8.8.8.8  From=x@fail11.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_ALLOW

SPF MACRO WITH MANY PARTS
  [Documentation]  RFC 7208 7.3: up to 127 parts must be told apart, also with a delimiter at the end
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=8.8.8.8  From=1-2-3-4-5-6-7-8-9-10-11-12-13-14-15-16-17-18-19-20-21-22-23-24-25-26-27-28-29-30-31-32-33-34-35-36-37-38-39-40-41-42-43-44-45-46-47-48-49-50-51-52-53-54-55-56-57-58-59-60-61-62-63-64-65-66-67-68-69-70-71-72-73-74-75-76-77-78-79-80-81-82-83-84-85-86-87-88-89-90-91-92-93-94-95-96-97-98-99-100-101-102-103-104-105-106-107-108-109-110-111-112-113-114-115-116-117-118-119-120-121-122-123-124-125-126-127-@manyparts.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_ALLOW

SPF PLUSALL
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=8.8.8.8  From=x@plusall.com
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_PLUSALL

SPF UNFINISHED MACRO
  [Documentation]  a:%{d}%{o is not a:%{d}, whose address is the one checked
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=8.8.8.8  From=x@macroend.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_FAIL
  Do Not Expect Symbol  R_SPF_ALLOW

SPF PERMFAIL MULTIPLE RECORDS
  [Documentation]  RFC 7208 4.5: more than one SPF record yields permerror. An
  ...  RRset has no order, so evaluating either of them would tie the verdict to
  ...  the order the resolver answered in, even though 8.8.8.8 is authorised by
  ...  the first one
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=8.8.8.8  From=x@twospf.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_PERMFAIL
  Do Not Expect Symbol  R_SPF_ALLOW
  Do Not Expect Symbol  R_SPF_FAIL

SPF ALLOW ONE RECORD AMONG OTHER TXT
  [Documentation]  Only records starting with the v=spf1 version string count
  ...  towards that limit, an unrelated TXT record alongside one SPF record is
  ...  the common case and must still be evaluated
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=8.8.8.8  From=x@onespf.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_ALLOW
  Do Not Expect Symbol  R_SPF_PERMFAIL

SPF ALLOW MIXED CASE VERSION
  [Documentation]  RFC 7208 4.5 matches the version section without regard to
  ...  case, so a record announcing itself as V=SPF1 is an SPF record like any
  ...  other
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=8.8.8.8  From=x@mixedcasespf.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_ALLOW
  Do Not Expect Symbol  R_SPF_NA

SPF MACRO WITH A HUGE NUMBER OF PARTS
  [Documentation]  More parts than there are means all of them, 2^32 + 1 is not 1
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=8.8.8.8  From=x@hugeparts.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_ALLOW

SPF PERMFAIL MULTIPLE RECORDS MIXED CASE
  [Documentation]  A caseless match is what makes the one-record limit hold: a
  ...  duplicate spelled V=SPF1 must not escape permerror by its case
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=8.8.8.8  From=x@twomixedcasespf.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_PERMFAIL
  Do Not Expect Symbol  R_SPF_ALLOW

SPF ALLOW ONE RECORD BESIDE A LATER VERSION
  [Documentation]  RFC 7208 4.5 terminates the version section with SP or the
  ...  end of the record and says v=spf10 is discarded, so it is not a second
  ...  SPF1 record and must not cause permerror
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=8.8.8.8  From=x@spf10.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_ALLOW
  Do Not Expect Symbol  R_SPF_PERMFAIL

SPF ALLOW MX
  [Documentation]  A normal mx element is expanded to the addresses of its names
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=8.8.8.8  From=x@fewmx.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_ALLOW

SPF PERMFAIL TOO MANY MX NAMES
  [Documentation]  RFC 7208 4.6.4: an mx element must not query more than 10
  ...  address records, exceeding that limit yields permerror
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=8.8.8.8  From=x@manymx.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_PERMFAIL
  Do Not Expect Symbol  R_SPF_FAIL

SPF ALLOW NESTING AT LIMIT
  [Documentation]  An include chain is followed up to max_dns_nesting levels
  ...  (10 by default), 8.8.8.8 is listed by the last allowed one
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=8.8.8.8  From=x@nestok.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_ALLOW

SPF PERMFAIL NESTING BEYOND LIMIT
  [Documentation]  The same chain entered one level deeper cannot be evaluated
  ...  to the end, which is permerror per RFC 7208 4.6.4 rather than a fail
  ...  based on the part of the record that fitted in the limit
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=8.8.8.8  From=x@nestdeep.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_PERMFAIL
  Do Not Expect Symbol  R_SPF_ALLOW
  Do Not Expect Symbol  R_SPF_FAIL

SPF ALLOW EXISTS
  [Documentation]  RFC 7208 5.7: an exists element whose name resolves matches
  ...  any sender, here it follows an include that has appended an element of
  ...  its own to the record
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=8.8.8.8  From=x@exists.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_ALLOW

SPF FAIL UNRESOLVEABLE EXISTS
  [Documentation]  An exists element whose name does not resolve matches
  ...  nothing, so the trailing -all applies
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=8.8.8.8  From=x@noexists.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_FAIL
  Do Not Expect Symbol  R_SPF_ALLOW

SPF MACRO GIVES A NAME THAT IS TOO LONG
  [Documentation]  RFC 7208 7.3: a name of more than 253 characters loses its first labels
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=2001:db8::1  From=x@longname.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_ALLOW

SPF NAME OF THE MAXIMUM LENGTH AND A DOT
  [Documentation]  The dot at the end does not count, so a name of 253 characters stays whole
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=2001:db8::1  From=x@longdot.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_ALLOW

SPF ALLOW DNS REQUESTS AT LIMIT
  [Documentation]  Exactly max_dns_requests DNS elements (30 by default) are
  ...  evaluated, here the last of them authorises 8.8.8.8
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=8.8.8.8  From=x@fewreq.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_ALLOW

SPF PERMFAIL DNS REQUESTS BEYOND LIMIT
  [Documentation]  RFC 7208 4.6.4: a record with one DNS element more than the
  ...  limit allows cannot be evaluated to the end and yields permerror
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=8.8.8.8  From=x@manyreq.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_PERMFAIL
  Do Not Expect Symbol  R_SPF_ALLOW
  Do Not Expect Symbol  R_SPF_FAIL

SPF FIRST MATCH WINS FAIL BEFORE PASS
  [Documentation]  The terms of a record are checked from left to right
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=1.2.3.4  From=x@order1.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_FAIL
  Do Not Expect Symbol  R_SPF_ALLOW

SPF FIRST MATCH WINS PASS BEFORE FAIL
  [Documentation]  The same terms in the other order give the other result
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=1.2.3.4  From=x@order2.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_ALLOW
  Do Not Expect Symbol  R_SPF_FAIL

SPF NOTHING AFTER ALL IS REACHED
  [Documentation]  A term after all never matches
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=1.2.3.4  From=x@order3.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_FAIL
  Do Not Expect Symbol  R_SPF_ALLOW

SPF EQUALS SIGN IN IP4
  [Documentation]  ip4=addr is a mistake of real records, read as ip4:addr
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=198.51.100.1  From=x@equals.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_ALLOW
  Do Not Expect Symbol  R_SPF_FAIL

SPF EQUALS SIGN IN IP6
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=2001:db8:1::1  From=x@equals.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_ALLOW
  Do Not Expect Symbol  R_SPF_FAIL

SPF EQUALS SIGN NO MATCH
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=198.51.100.2  From=x@equals.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_FAIL
  Do Not Expect Symbol  R_SPF_ALLOW

SPF EQUALS SIGN IN INCLUDE
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=198.51.100.1  From=x@equalsinc.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_ALLOW
  Do Not Expect Symbol  R_SPF_FAIL

SPF COLON IN REDIRECT
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=198.51.100.1  From=x@colonredir.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_ALLOW
  Do Not Expect Symbol  R_SPF_FAIL

SPF COLON IN REDIRECT AND EQUALS SIGN IN MACRO VALUE
  [Documentation]  The domain starts after the first separator, not in the local part
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=8.8.8.8  From=x=y@redireq.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_PERMFAIL
  Do Not Expect Symbol  R_SPF_ALLOW

SPF DUAL PREFIX IPV4
  [Documentation]  a/24//64 gives a length to each family
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=192.0.2.77  From=x@maskdual.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_ALLOW
  Do Not Expect Symbol  R_SPF_FAIL

SPF DUAL PREFIX IPV6
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=2001:db8::ffff  From=x@maskdual.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_ALLOW
  Do Not Expect Symbol  R_SPF_FAIL

SPF DUAL PREFIX OUTSIDE
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=192.0.3.77  From=x@maskdual.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_FAIL
  Do Not Expect Symbol  R_SPF_ALLOW

SPF ONE SLASH IS NOT A DUAL PREFIX
  [Documentation]  a/24/64 is not a term: the address of the name does not match by it
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=192.0.2.77  From=x@maskbad.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_FAIL
  Do Not Expect Symbol  R_SPF_ALLOW

SPF IPV6 ONLY PREFIX KEEPS IPV4 EXACT
  [Documentation]  a//64 gives no length to IPv4
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=8.8.8.8  From=x@mask6only.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_FAIL
  Do Not Expect Symbol  R_SPF_ALLOW

SPF IPV6 ONLY PREFIX MATCHES THE ADDRESS
  [Documentation]  The address of the name itself still matches
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=192.0.2.10  From=x@mask6only.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_ALLOW

SPF PREFIX LENGTH DOES NOT WRAP
  [Documentation]  A length of 65536 is not a length of zero
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=8.8.8.8  From=x@maskwrap.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_FAIL
  Do Not Expect Symbol  R_SPF_ALLOW

SPF PREFIX LENGTH AFTER A COLON IS OF IP4
  [Documentation]  a:/24 has no domain, and its length is that of IPv4
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=192.0.2.99  From=x@maskcolon.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_ALLOW

SPF PREFIX LENGTH AFTER A COLON IS NOT OF IP6
  [Documentation]  a:/24 leaves IPv6 exact
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=2001:d00::1  From=x@maskcolon.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_FAIL
  Do Not Expect Symbol  R_SPF_ALLOW

SPF PREFIX LENGTH WITH GARBAGE
  [Documentation]  A term with a malformed length is not used
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=192.0.2.99  From=x@maskjunk.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_FAIL
  Do Not Expect Symbol  R_SPF_ALLOW

SPF PREFIX LENGTH OF IP4 DOES NOT WRAP
  [Documentation]  ip4:8.8.8.0/4294967320 is not a /24
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=8.8.8.8  From=x@ipwrap.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_FAIL
  Do Not Expect Symbol  R_SPF_ALLOW

SPF PREFIX LENGTH OF IP6 IS DIGITS ONLY
  [Documentation]  ip6:2001:db8::/-18446744073709551584 is not a /32
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=2001:db8::1  From=x@ipwrap.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_FAIL
  Do Not Expect Symbol  R_SPF_ALLOW

SPF INCLUDE QUALIFIER IS APPLIED
  [Documentation]  A pass of the included record gives the qualifier of the include
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=5.5.5.5  From=x@incfail.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_FAIL
  Do Not Expect Symbol  R_SPF_ALLOW

SPF INCLUDE WITHOUT A MATCH IS PASSED OVER
  [Documentation]  An address that the included record does not match goes on to the rest
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=9.9.9.9  From=x@incfail.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_NEUTRAL

SPF INCLUDE FAIL IS NOT A FAIL OF THE RECORD
  [Documentation]  A fail of the included record means that the include does not match
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=6.6.6.6  From=x@incskip.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_ALLOW
  Do Not Expect Symbol  R_SPF_FAIL

SPF NESTED INCLUDE PASS
  [Documentation]  A pass two includes deep is a pass
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=7.7.7.1  From=x@incnest.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_ALLOW

SPF NESTED INCLUDE FAIL BEFORE THE INNER INCLUDE
  [Documentation]  A fail in the outer include ends that include, not the record
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=7.7.7.7  From=x@incnest.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_SOFTFAIL
  Do Not Expect Symbol  R_SPF_ALLOW
  Do Not Expect Symbol  R_SPF_FAIL

SPF NESTED INCLUDE GOES ON AFTER THE INNER ONE
  [Documentation]  An inner include without a match goes on in the outer one
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=7.7.7.9  From=x@incnest.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_ALLOW

SPF MACRO VALUE IS NOT A PREFIX LENGTH
  [Documentation]  A slash in the local part does not become the prefix length of the term
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=8.8.8.8  From=slashhost.org.org.za/0@macroslash.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Do Not Expect Symbol  R_SPF_ALLOW

SPF MACRO WITH SEVERAL DELIMITERS
  [Documentation]  RFC 7208 7.3: the value is split at any of the delimiters given
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=8.8.8.8  From=foo-bar+zip+quux@delims.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_ALLOW

SPF VERSION MUST BE EXACT
  [Documentation]  v=spf10 is no SPF record
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=8.8.8.8  From=x@version10.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_NA
  Do Not Expect Symbol  R_SPF_ALLOW

SPF MECHANISM NAME MUST BE EXACT
  [Documentation]  +allfoo is not +all
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=8.8.8.8  From=x@allx.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_NEUTRAL
  Do Not Expect Symbol  R_SPF_PLUSALL
  Do Not Expect Symbol  R_SPF_ALLOW

SPF REDIRECT IS USED AFTER THE MECHANISMS
  [Documentation]  A term after redirect is still checked
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=8.8.8.8  From=x@redirmid.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_ALLOW

SPF REDIRECT WITHOUT A MATCH
  [Documentation]  The redirect decides when nothing matches
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=9.9.9.9  From=x@redirmid.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_FAIL

SPF INCLUDED RECORD IS ABOUT ITS OWN DOMAIN
  [Documentation]  `a` without a domain means the domain of the included record
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=192.0.2.52  From=x@incown.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_ALLOW

SPF INCLUDED RECORD IS NOT ABOUT THE DOMAIN OF THE SENDER
  [Documentation]  The address of the domain that has the include does not match
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=192.0.2.51  From=x@incown.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_FAIL
  Do Not Expect Symbol  R_SPF_ALLOW

SPF MACROS OF DOMAINS IN AN INCLUDED RECORD
  [Documentation]  %{d} is the domain of the included record, %{o} is that of the sender
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=8.8.8.8  From=x@incown.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_ALLOW

SPF MACRO OF THE HELO
  [Documentation]  %{h} is what the client has sent
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=8.8.8.8  From=x@helomacro.org.org.za  Helo=mx.example.net
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_ALLOW

SPF IP4 NETWORK THAT IS TOO WIDE
  [Documentation]  A network of less than 8 bits is not used
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=8.8.8.8  From=x@widenet.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_FAIL
  Do Not Expect Symbol  R_SPF_ALLOW

SPF IP6 NETWORK THAT IS TOO WIDE
  [Documentation]  A network of less than 8 bits is not used
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=2001:db8::1  From=x@widenet.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_FAIL
  Do Not Expect Symbol  R_SPF_ALLOW

SPF WIDEST NETWORK
  [Documentation]  A network of 8 bits is used
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=9.9.9.9  From=x@widenet.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_ALLOW

SPF REDIRECT IS IGNORED BESIDE ALL
  [Documentation]  RFC 7208 6.1: the domain has no record, that would give a permerror
  Scan File  ${RSPAMD_TESTDIR}/messages/dmarc/bad_dkim1.eml
  ...  IP=8.8.8.8  From=x@redirall.org.org.za
  ...  Settings=${SETTINGS_SPF}
  Expect Symbol  R_SPF_FAIL
  Do Not Expect Symbol  R_SPF_PERMFAIL
