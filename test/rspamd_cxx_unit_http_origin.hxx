/*
 * Copyright 2026 Vsevolod Stakhov
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *    http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

/*
 * Which requests can use an access that needs no password. The headers in the
 * tables are those that browsers, proxies and programs really send.
 */

#ifndef RSPAMD_CXX_UNIT_HTTP_ORIGIN_HXX
#define RSPAMD_CXX_UNIT_HTTP_ORIGIN_HXX

#define DOCTEST_CONFIG_IMPLEMENTATION_IN_DLL
#include "doctest/doctest.h"

#include "libserver/http/http_origin.h"
#include "libserver/http/http_message.h"
#include "libserver/http/http_private.h"

#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace http_origin_test {

using headers = std::vector<std::pair<const char *, std::string>>;

struct origins_deleter {
	void operator()(struct rspamd_http_origins *origins) const
	{
		rspamd_http_origins_free(origins);
	}
};

using origins_ptr = std::unique_ptr<struct rspamd_http_origins, origins_deleter>;

static origins_ptr
make_origins(const std::vector<const char *> &allowed = {},
			 const std::vector<const char *> &neighbours = {},
			 const char *hostname = "mail.corp.example")
{
	origins_ptr ret{rspamd_http_origins_new(hostname)};

	for (const auto *entry: allowed) {
		const auto *error = rspamd_http_origins_add(ret.get(), entry);
		CHECK_MESSAGE(error == nullptr, entry);
	}

	for (const auto *url: neighbours) {
		CHECK_MESSAGE(rspamd_http_origins_add_url(ret.get(), url), url);
	}

	return ret;
}

struct result {
	enum rspamd_http_origin_reason reason;
	bool is_browser;
	bool is_own_page;
	std::string header;
	std::string value;
	std::string missing;
	bool is_listed;
};

static result
check(const origins_ptr &origins, enum http_method method, const headers &hdrs)
{
	auto *msg = rspamd_http_new_message(HTTP_REQUEST);
	struct rspamd_http_origin_verdict verdict;

	msg->method = method;

	for (const auto &[name, value]: hdrs) {
		rspamd_http_message_add_header(msg, name, value.c_str());
	}

	rspamd_http_origins_check(origins.get(), msg, &verdict);
	result ret{verdict.reason, !!verdict.is_browser, !!verdict.is_own_page,
			   verdict.header ? verdict.header : "",
			   std::string{verdict.value.len > 0 ? verdict.value.begin : "", verdict.value.len},
			   verdict.missing,
			   rspamd_http_origins_find_listed(origins.get(), msg) != nullptr};
	rspamd_http_message_unref(msg);

	return ret;
}

struct test_case {
	const char *name;
	enum http_method method;
	headers hdrs;
	enum rspamd_http_origin_reason reason;
	/* What the administrator is told to add */
	const char *missing;
};

static void
run_table(const origins_ptr &origins, const std::vector<test_case> &cases)
{
	for (const auto &c: cases) {
		CAPTURE(std::string{c.name});
		const auto res = check(origins, c.method, c.hdrs);
		CHECK(res.reason == c.reason);
		CHECK(res.missing == c.missing);
	}
}

static const std::pair<const char *, std::string> browser{"User-Agent", "Mozilla/5.0 (X11) Gecko Firefox/140.0"};
static const std::pair<const char *, std::string> lang{"Accept-Language", "en-US,en;q=0.5"};

constexpr auto OK = RSPAMD_HTTP_ORIGIN_OK;
constexpr auto OTHER_SITE = RSPAMD_HTTP_ORIGIN_OTHER_SITE;
constexpr auto REMOVED = RSPAMD_HTTP_ORIGIN_REMOVED;
constexpr auto UNKNOWN_HOST = RSPAMD_HTTP_ORIGIN_UNKNOWN_HOST;

}// namespace http_origin_test

TEST_SUITE("http_origin")
{
	TEST_CASE("nothing is configured")
	{
		using namespace http_origin_test;

		run_table(make_origins(), {
									  /* Own pages */
									  {"loopback, GET", HTTP_GET, {browser, lang, {"Host", "127.0.0.1:11334"}, {"Sec-Fetch-Site", "same-origin"}}, OK, ""},
									  {"loopback, POST", HTTP_POST, {browser, lang, {"Host", "127.0.0.1:11334"}, {"Sec-Fetch-Site", "same-origin"}, {"Origin", "http://127.0.0.1:11334"}}, OK, ""},
									  {"address in the LAN, GET", HTTP_GET, {browser, lang, {"Host", "10.0.0.5:11334"}}, OK, ""},
									  {"address in the LAN, POST", HTTP_POST, {browser, lang, {"Host", "10.0.0.5:11334"}, {"Origin", "http://10.0.0.5:11334"}}, OK, ""},
									  {"IPv6 address, GET", HTTP_GET, {browser, lang, {"Host", "[2001:db8::5]:11334"}}, OK, ""},
									  {"IPv6 address, POST", HTTP_POST, {browser, lang, {"Host", "[2001:db8::5]:11334"}, {"Origin", "http://[2001:db8::5]:11334"}}, OK, ""},
									  {"localhost, POST", HTTP_POST, {browser, lang, {"Host", "localhost:11334"}, {"Origin", "http://localhost:11334"}}, OK, ""},
									  {"name under localhost", HTTP_GET, {browser, lang, {"Host", "a.b.localhost:11334"}}, OK, ""},
									  {"name of this machine, GET", HTTP_GET, {browser, lang, {"Host", "mail.corp.example:11334"}}, OK, ""},
									  {"name of this machine, POST", HTTP_POST, {browser, lang, {"Host", "mail.corp.example:11334"}, {"Origin", "http://mail.corp.example:11334"}}, OK, ""},
									  {"name of this machine with a dot and in upper case", HTTP_POST, {browser, lang, {"Host", "Mail.Corp.Example.:11334"}, {"Origin", "http://mail.corp.example.:11334"}}, OK, ""},
									  {"https proxy, Host is changed, POST", HTTP_POST, {browser, lang, {"Host", "127.0.0.1:11334"}, {"Origin", "https://ui.example.net"}, {"Sec-Fetch-Site", "same-origin"}}, OK, ""},
									  {"https proxy, Host is kept, GET", HTTP_GET, {browser, lang, {"Host", "ui.example.net"}, {"Sec-Fetch-Site", "same-origin"}}, OK, ""},
									  {"https proxy, name of a container, POST", HTTP_POST, {browser, lang, {"Host", "antispam:11334"}, {"Origin", "https://mail.example.com"}, {"Sec-Fetch-Site", "same-origin"}}, OK, ""},
									  {"address is typed by the user", HTTP_GET, {browser, lang, {"Host", "127.0.0.1:11334"}, {"Sec-Fetch-Site", "none"}}, OK, ""},

									  /* Own pages that need the configuration: nothing here tells them from the pages of an attacker */
									  {"name of this server is not known, GET", HTTP_GET, {browser, lang, {"Host", "mx1.example.com:11334"}}, UNKNOWN_HOST, "mx1.example.com"},
									  {"name of this server is not known, POST", HTTP_POST, {browser, lang, {"Host", "mx1.example.com:11334"}, {"Origin", "http://mx1.example.com:11334"}}, UNKNOWN_HOST, "mx1.example.com"},
									  {"https proxy, browser with no Sec-Fetch-Site", HTTP_GET, {{"User-Agent", "Mozilla/5.0 Safari"}, {"Accept-Language", "en"}, {"Host", "rspamd.example.com"}}, UNKNOWN_HOST, "rspamd.example.com"},
									  {"http proxy, name of a container, GET", HTTP_GET, {browser, lang, {"Host", "antispam:11334"}}, UNKNOWN_HOST, "antispam"},
									  {"http proxy, name of a container, POST", HTTP_POST, {browser, lang, {"Host", "antispam:11334"}, {"Origin", "http://mail.example.com"}}, OTHER_SITE, "http://mail.example.com"},
									  {"proxy removes Origin", HTTP_POST, {browser, lang, {"Host", "192.168.77.5"}}, REMOVED, ""},

									  /* Programs */
									  {"curl by a name", HTTP_GET, {{"Host", "mx1.example.com:11334"}, {"User-Agent", "curl/8.5.0"}, {"Accept", "*/*"}}, OK, ""},
									  {"curl by a name, POST", HTTP_POST, {{"Host", "mx1.example.com:11334"}, {"User-Agent", "curl/8.5.0"}}, OK, ""},
									  {"netdata", HTTP_GET, {{"Host", "mx1.example.com:11334"}, {"User-Agent", "netdata/2.0"}, {"Accept-Encoding", "gzip"}}, OK, ""},
									  {"prometheus", HTTP_GET, {{"Host", "mx1.example.com:11334"}, {"User-Agent", "Prometheus/3.1"}, {"Accept-Encoding", "gzip"}}, OK, ""},
									  {"rspamc sends no Host", HTTP_GET, {{"User-Agent", "rspamc"}}, OK, ""},
									  {"rspamc by a name", HTTP_POST, {{"Host", "mx1.example.com:11334"}, {"User-Agent", "rspamc"}}, OK, ""},
									  {"php over a unix socket", HTTP_POST, {{"Host", "rspamd"}, {"Accept", "*/*"}}, OK, ""},
									  {"no headers at all", HTTP_POST, {}, OK, ""},
									  {"fetch of Node.js", HTTP_GET, {{"Host", "10.0.0.5:11334"}, {"Accept", "*/*"}, {"Accept-Language", "*"}, {"Sec-Fetch-Mode", "cors"}, {"User-Agent", "node"}}, OK, ""},
									  {"fetch of Node.js, POST", HTTP_POST, {{"Host", "10.0.0.5:11334"}, {"Accept", "*/*"}, {"Accept-Language", "*"}, {"Sec-Fetch-Mode", "cors"}, {"User-Agent", "node"}}, OK, ""},
									  {"fetch of Node.js by a name", HTTP_GET, {{"Host", "mx1.example.com:11334"}, {"Accept", "*/*"}, {"Accept-Language", "*"}, {"Sec-Fetch-Mode", "cors"}, {"User-Agent", "node"}}, OK, ""},
									  {"fetch of Node.js by a name, POST", HTTP_POST, {{"Host", "mx1.example.com:11334"}, {"Accept", "*/*"}, {"Accept-Language", "*"}, {"Sec-Fetch-Mode", "cors"}, {"User-Agent", "undici"}}, OK, ""},
									  {"PowerShell by a name", HTTP_GET, {{"Host", "mx1.example.com:11334"}, {"User-Agent", "Mozilla/5.0 (Windows NT; Windows NT 10.0; en-US) WindowsPowerShell/5.1.19041.1"}}, OK, ""},
									  {"PowerShell by a name, POST", HTTP_POST, {{"Host", "mx1.example.com:11334"}, {"User-Agent", "Mozilla/5.0 (Windows NT; Windows NT 10.0; en-US) WindowsPowerShell/5.1.19041.1"}}, OK, ""},
									  {"PRTG by a name", HTTP_GET, {{"Host", "mx1.example.com:11334"}, {"User-Agent", "Mozilla/5.0 (compatible; PRTG Network Monitor (www.paessler.com); Windows)"}}, OK, ""},
									  {"PRTG by a name, POST", HTTP_POST, {{"Host", "mx1.example.com:11334"}, {"User-Agent", "Mozilla/5.0 (compatible; PRTG Network Monitor (www.paessler.com); Windows)"}}, OK, ""},

									  /* Pages of other sites */
									  {"form, address in the LAN", HTTP_POST, {browser, lang, {"Host", "10.0.0.5:11334"}, {"Origin", "http://evil.test"}}, OTHER_SITE, "http://evil.test"},
									  {"form, loopback", HTTP_POST, {browser, lang, {"Host", "127.0.0.1:11334"}, {"Origin", "http://evil.test"}, {"Sec-Fetch-Site", "cross-site"}}, OTHER_SITE, "http://evil.test"},
									  {"image, loopback", HTTP_GET, {browser, lang, {"Host", "127.0.0.1:11334"}, {"Sec-Fetch-Site", "cross-site"}}, OTHER_SITE, ""},
									  {"image, loopback, all headers of a browser", HTTP_GET, {browser, lang, {"Host", "127.0.0.1:11334"}, {"Sec-Fetch-Site", "cross-site"}, {"Sec-Fetch-Mode", "no-cors"}, {"Sec-Fetch-Dest", "image"}}, OTHER_SITE, ""},
									  {"Origin with Sec-Fetch-Mode only", HTTP_POST, {lang, {"Host", "10.0.0.5:11334"}, {"Origin", "http://evil.test"}, {"Sec-Fetch-Mode", "cors"}}, OTHER_SITE, "http://evil.test"},
									  {"sibling name on https", HTTP_GET, {browser, lang, {"Host", "mail.corp.example"}, {"Sec-Fetch-Site", "same-site"}}, OTHER_SITE, ""},
									  {"other port of the same host", HTTP_POST, {browser, lang, {"Host", "10.0.0.5:11334"}, {"Origin", "http://10.0.0.5:8080"}}, OTHER_SITE, "http://10.0.0.5:8080"},
									  {"other port of the same host, no port in Origin", HTTP_POST, {browser, lang, {"Host", "10.0.0.5:11334"}, {"Origin", "http://10.0.0.5"}}, OTHER_SITE, "http://10.0.0.5"},
									  {"sandboxed frame", HTTP_POST, {browser, lang, {"Host", "10.0.0.5:11334"}, {"Origin", "null"}}, OTHER_SITE, ""},
									  {"null, click in Firefox", HTTP_POST, {browser, lang, {"Host", "127.0.0.1:11334"}, {"Origin", "null"}, {"Sec-Fetch-Site", "none"}}, OTHER_SITE, ""},
									  {"POST is never caused by an address that is typed", HTTP_POST, {browser, lang, {"Host", "127.0.0.1:11334"}, {"Sec-Fetch-Site", "none"}}, OTHER_SITE, ""},
									  {"typed address has no Origin", HTTP_GET, {browser, lang, {"Host", "127.0.0.1:11334"}, {"Origin", "http://127.0.0.1:11334"}, {"Sec-Fetch-Site", "none"}}, OTHER_SITE, "http://127.0.0.1:11334"},
									  {"http page of the same name, https server", HTTP_POST, {browser, lang, {"Host", "mail.corp.example"}, {"Origin", "http://mail.corp.example"}, {"Sec-Fetch-Site", "cross-site"}}, OTHER_SITE, "http://mail.corp.example"},
									  {"Origin with no signs of a browser", HTTP_GET, {{"Host", "10.0.0.5:11334"}, {"Origin", "http://evil.test"}, {"User-Agent", "curl/8"}}, OTHER_SITE, "http://evil.test"},
									  {"scheme that is not http", HTTP_POST, {browser, lang, {"Host", "abcdef"}, {"Origin", "chrome-extension://abcdef"}}, OTHER_SITE, ""},

									  /* DNS rebinding: the page is of the same origin for the browser */
									  {"rebinding, GET", HTTP_GET, {browser, lang, {"Host", "rebind.evil.example:11334"}}, UNKNOWN_HOST, "rebind.evil.example"},
									  {"rebinding, POST", HTTP_POST, {browser, lang, {"Host", "rebind.test:11334"}, {"Origin", "http://rebind.test:11334"}}, UNKNOWN_HOST, "rebind.test"},
									  {"rebinding, the page sets its headers", HTTP_GET, {{"User-Agent", "curl"}, {"Accept-Language", ""}, {"Host", "rebind.evil.example:11334"}}, UNKNOWN_HOST, "rebind.evil.example"},
									  {"rebinding, the page sends a password", HTTP_POST, {browser, lang, {"Host", "rebind.test:11334"}, {"Origin", "http://rebind.test:11334"}, {"Password", "x"}}, UNKNOWN_HOST, "rebind.test"},
									  {"name that anyone in the network can answer", HTTP_POST, {browser, lang, {"Host", "x:11334"}, {"Origin", "http://x:11334"}}, UNKNOWN_HOST, "x"},
									  {"mDNS", HTTP_GET, {browser, lang, {"Host", "printer.local:11334"}}, UNKNOWN_HOST, "printer.local"},
									  {"internal", HTTP_GET, {browser, lang, {"Host", "x.internal"}}, UNKNOWN_HOST, "x.internal"},
									  {"home.arpa", HTTP_GET, {browser, lang, {"Host", "x.home.arpa"}}, UNKNOWN_HOST, "x.home.arpa"},
									  {"address in a name", HTTP_GET, {browser, lang, {"Host", "127.0.0.1.evil.test"}}, UNKNOWN_HOST, "127.0.0.1.evil.test"},
									  {"localhost in a name", HTTP_GET, {browser, lang, {"Host", "localhost.evil.test"}}, UNKNOWN_HOST, "localhost.evil.test"},
									  {"localhost at the end of a name", HTTP_GET, {browser, lang, {"Host", "evillocalhost"}}, UNKNOWN_HOST, "evillocalhost"},
									  {"known name at the end of a name", HTTP_GET, {browser, lang, {"Host", "xmail.corp.example"}}, UNKNOWN_HOST, "xmail.corp.example"},
									  {"name under a known one", HTTP_GET, {browser, lang, {"Host", "x.mail.corp.example"}}, UNKNOWN_HOST, "x.mail.corp.example"},
									  {"first label of a known name", HTTP_GET, {browser, lang, {"Host", "mail.evil.test"}}, UNKNOWN_HOST, "mail.evil.test"},

									  /* Rebinding through a proxy */
									  {"proxy keeps Host", HTTP_GET, {browser, lang, {"Host", "evil.test"}}, UNKNOWN_HOST, "evil.test"},
									  {"proxy tells the name", HTTP_GET, {browser, lang, {"Host", "127.0.0.1:11334"}, {"X-Forwarded-Host", "evil.test"}}, UNKNOWN_HOST, "evil.test"},
									  {"proxy tells the name, POST", HTTP_POST, {browser, lang, {"Host", "127.0.0.1:11334"}, {"X-Forwarded-Host", "evil.test"}, {"Origin", "http://evil.test"}}, UNKNOWN_HOST, "evil.test"},
									  {"proxy appends the name", HTTP_GET, {browser, lang, {"Host", "127.0.0.1:11334"}, {"X-Forwarded-Host", "127.0.0.1, evil.test"}}, UNKNOWN_HOST, "evil.test"},
									  {"proxy adds a line", HTTP_GET, {browser, lang, {"Host", "127.0.0.1:11334"}, {"X-Forwarded-Host", "127.0.0.1"}, {"X-Forwarded-Host", "evil.test"}}, UNKNOWN_HOST, "evil.test"},
									  /* A limit: nothing here tells about the real name */
									  {"proxy hides the name", HTTP_GET, {browser, lang, {"Host", "127.0.0.1:11334"}}, OK, ""},
									  {"proxy to a unix socket hides the name", HTTP_GET, {browser, lang, {"Host", "localhost"}}, OK, ""},
									  /* A limit: an attacker controls a name that the certificate of a https proxy covers */
									  {"rebinding on https", HTTP_POST, {browser, lang, {"Host", "evil.corp.example"}, {"Origin", "https://evil.corp.example"}, {"Sec-Fetch-Site", "same-origin"}}, OK, ""},

									  /* Repeated and malformed headers */
									  {"two lines of Host", HTTP_GET, {browser, lang, {"Host", "127.0.0.1"}, {"Host", "127.0.0.1"}}, UNKNOWN_HOST, ""},
									  {"two lines of Host, a program", HTTP_GET, {{"Host", "a.test"}, {"Host", "b.test"}}, OK, ""},
									  {"two lines of Origin", HTTP_POST, {browser, lang, {"Host", "10.0.0.5"}, {"Origin", "http://10.0.0.5"}, {"Origin", "http://evil.test"}}, OTHER_SITE, ""},
									  {"two lines of Sec-Fetch-Site", HTTP_GET, {browser, lang, {"Host", "127.0.0.1"}, {"Sec-Fetch-Site", "same-origin"}, {"Sec-Fetch-Site", "cross-site"}}, OTHER_SITE, ""},
									  {"empty Host", HTTP_GET, {browser, lang, {"Host", ""}}, UNKNOWN_HOST, ""},
									  {"empty X-Forwarded-Host", HTTP_GET, {browser, lang, {"Host", "127.0.0.1"}, {"X-Forwarded-Host", ""}}, UNKNOWN_HOST, ""},
									  {"empty element of X-Forwarded-Host", HTTP_GET, {browser, lang, {"Host", "127.0.0.1"}, {"X-Forwarded-Host", "127.0.0.1,"}}, UNKNOWN_HOST, ""},
									  {"empty Origin", HTTP_POST, {browser, lang, {"Host", "127.0.0.1"}, {"Origin", ""}}, OTHER_SITE, ""},
									  {"empty Origin, typed address", HTTP_GET, {browser, lang, {"Host", "127.0.0.1"}, {"Origin", ""}, {"Sec-Fetch-Site", "none"}}, OTHER_SITE, ""},
									  {"empty Sec-Fetch-Site", HTTP_GET, {browser, lang, {"Host", "127.0.0.1"}, {"Sec-Fetch-Site", ""}}, OTHER_SITE, ""},
									  {"credentials in Origin", HTTP_POST, {browser, lang, {"Host", "127.0.0.1"}, {"Origin", "http://127.0.0.1@evil.test"}}, OTHER_SITE, ""},
									  {"path in Origin", HTTP_POST, {browser, lang, {"Host", "127.0.0.1"}, {"Origin", "http://127.0.0.1/"}}, OTHER_SITE, ""},
									  {"no Host in a browser", HTTP_GET, {browser, lang}, OK, ""},
								  });
	}

	TEST_CASE("names and sites are configured")
	{
		using namespace http_origin_test;
		const auto named = make_origins({"rspamd.corp.example"});

		run_table(named, {
							 {"known name, GET", HTTP_GET, {browser, lang, {"Host", "rspamd.corp.example:11334"}}, OK, ""},
							 {"known name, POST", HTTP_POST, {browser, lang, {"Host", "rspamd.corp.example:11334"}, {"Origin", "http://rspamd.corp.example:11334"}}, OK, ""},
							 {"http proxy, Host is changed", HTTP_POST, {browser, lang, {"Host", "127.0.0.1:11334"}, {"X-Forwarded-Host", "rspamd.corp.example"}, {"Origin", "http://rspamd.corp.example"}}, OK, ""},
							 {"chain of proxies", HTTP_POST, {browser, lang, {"Host", "127.0.0.1:11334"}, {"X-Forwarded-Host", "rspamd.corp.example, 10.0.0.1:8080"}, {"Origin", "http://rspamd.corp.example"}}, OK, ""},
							 {"proxy drops the default port", HTTP_POST, {browser, lang, {"Host", "rspamd.corp.example"}, {"Origin", "http://rspamd.corp.example"}}, OK, ""},
							 {"proxy adds the default port", HTTP_POST, {browser, lang, {"Host", "rspamd.corp.example:80"}, {"Origin", "http://rspamd.corp.example"}}, OK, ""},
							 {"proxy adds the default port of https", HTTP_POST, {browser, lang, {"Host", "rspamd.corp.example:443"}, {"Origin", "https://rspamd.corp.example"}}, OK, ""},
							 {"https proxy, browser with no Sec-Fetch-Site", HTTP_POST, {browser, lang, {"Host", "rspamd.corp.example"}, {"Origin", "https://rspamd.corp.example"}}, OK, ""},
							 {"port of another scheme", HTTP_POST, {browser, lang, {"Host", "rspamd.corp.example:80"}, {"Origin", "https://rspamd.corp.example"}}, OTHER_SITE, "https://rspamd.corp.example"},
							 {"proxy drops another port", HTTP_POST, {browser, lang, {"Host", "rspamd.corp.example"}, {"Origin", "http://rspamd.corp.example:8080"}}, OTHER_SITE, "http://rspamd.corp.example:8080"},
							 /* Whoever can change http traffic can make such a page */
							 {"http page of the known name, https server", HTTP_POST, {browser, lang, {"Host", "rspamd.corp.example"}, {"Origin", "http://rspamd.corp.example"}, {"Sec-Fetch-Site", "cross-site"}}, OTHER_SITE, "http://rspamd.corp.example"},
							 {"rebinding", HTTP_GET, {browser, lang, {"Host", "evil.test"}}, UNKNOWN_HOST, "evil.test"},
						 });
		/* A name does not let its pages use other servers */
		CHECK_FALSE(check(named, HTTP_GET, {{"Origin", "http://rspamd.corp.example"}}).is_listed);

		const auto sites = make_origins({"https://Panel.Example.COM.:443", "http://node_1.example:8080", "http://[2001:DB8:0:0::1]/"});

		run_table(sites, {
							 {"page of a site", HTTP_POST, {browser, lang, {"Host", "10.0.0.5"}, {"Origin", "https://panel.example.com"}, {"Sec-Fetch-Site", "cross-site"}}, OK, ""},
							 {"page of a site, unknown host", HTTP_POST, {browser, lang, {"Host", "mx1.example.com"}, {"Origin", "https://panel.example.com"}}, OK, ""},
							 {"the same with a dot and a port", HTTP_POST, {browser, lang, {"Host", "10.0.0.5"}, {"Origin", "https://PANEL.example.com.:443"}}, OK, ""},
							 {"underscore", HTTP_POST, {browser, lang, {"Host", "10.0.0.5"}, {"Origin", "http://node_1.example:8080"}}, OK, ""},
							 {"IPv6", HTTP_POST, {browser, lang, {"Host", "10.0.0.5"}, {"Origin", "http://[2001:db8::1]"}}, OK, ""},
							 {"other scheme", HTTP_POST, {browser, lang, {"Host", "10.0.0.5"}, {"Origin", "http://panel.example.com"}}, OTHER_SITE, "http://panel.example.com"},
							 {"other port", HTTP_POST, {browser, lang, {"Host", "10.0.0.5"}, {"Origin", "https://panel.example.com:8443"}}, OTHER_SITE, "https://panel.example.com:8443"},
							 {"name under it", HTTP_POST, {browser, lang, {"Host", "10.0.0.5"}, {"Origin", "https://x.panel.example.com"}}, OTHER_SITE, "https://x.panel.example.com"},
							 {"two lines, one is good", HTTP_POST, {browser, lang, {"Host", "10.0.0.5"}, {"Origin", "https://panel.example.com"}, {"Origin", "https://evil.test"}}, OTHER_SITE, ""},
							 {"host of a site is known", HTTP_GET, {browser, lang, {"Host", "panel.example.com:11334"}}, OK, ""},
							 {"null", HTTP_POST, {browser, lang, {"Host", "10.0.0.5"}, {"Origin", "null"}}, OTHER_SITE, ""},
						 });
		CHECK(check(sites, HTTP_GET, {{"Origin", "https://panel.example.com"}}).is_listed);
		CHECK_FALSE(check(sites, HTTP_GET, {{"Origin", "https://evil.test"}}).is_listed);
		CHECK_FALSE(check(sites, HTTP_GET, {{"Origin", "null"}}).is_listed);
		CHECK_FALSE(check(sites, HTTP_GET, {}).is_listed);
		CHECK_FALSE(check(sites, HTTP_GET, {{"Origin", "https://panel.example.com"}, {"Origin", "https://panel.example.com"}}).is_listed);
	}

	TEST_CASE("neighbours")
	{
		using namespace http_origin_test;
		/* As the configuration parser makes them */
		const auto origins = make_origins({}, {
												  "http://10.0.0.6:11334/",
												  "https://host1.example.com:443/",
												  "https://user:p@ss@Host2.Example.com:8443/rspamd/",
												  "http://proxy/rspamd:11334/",
												  "http://[::1]:11334/",
												  "http://node_1.example:11334",
												  /* The placeholder with no host */
												  "http://:11334/",
											  });

		for (const auto *site: {"http://10.0.0.6:11334", "https://host1.example.com", "https://host2.example.com:8443",
								"http://proxy", "http://[::1]:11334", "http://node_1.example:11334"}) {
			CAPTURE(site);
			const auto res = check(origins, HTTP_POST, {browser, lang, {"Host", "10.0.0.5:11334"}, {"Origin", site}});
			CHECK(res.reason == OK);
			CHECK(res.is_listed);
		}

		run_table(origins, {
							   {"name of a neighbour", HTTP_GET, {browser, lang, {"Host", "host2.example.com:11334"}}, OK, ""},
							   {"other port of a neighbour", HTTP_POST, {browser, lang, {"Host", "10.0.0.5:11334"}, {"Origin", "http://10.0.0.6"}}, OTHER_SITE, "http://10.0.0.6"},
							   {"credentials are not a host", HTTP_GET, {browser, lang, {"Host", "user:11334"}}, UNKNOWN_HOST, "user"},
							   {"no host", HTTP_POST, {browser, lang, {"Host", "10.0.0.5:11334"}, {"Origin", "http://:11334"}}, OTHER_SITE, ""},
						   });

		for (const auto *url: {"", "host", "http://::1:11334/", "http://a b/", "ftp://host/", "http://host:123456/"}) {
			CAPTURE(std::string{url});
			CHECK_FALSE(rspamd_http_origins_add_url(origins.get(), url));
		}
	}

	TEST_CASE("entries that are ignored")
	{
		using namespace http_origin_test;
		const auto origins = make_origins();

		for (const auto *entry: {"", " ", "null", "NULL", "rspamd.example.com:8443", "10.0.0.1:80", "[::1]:80",
								 "rspamd.example.com/path", "user@rspamd.example.com", "a b", "a..b", ".example.com", ".", "*.example.com",
								 "https://", "https://:443", "https://rspamd.example.com/path", "https://rspamd.example.com//",
								 "https://user@rspamd.example.com", "https://rspamd.example.com:", "https://rspamd.example.com:0x1",
								 "https://rspamd.example.com:65536", "https://rspamd.example.com:-1", "https://*.example.com",
								 "ftp://rspamd.example.com", "://rspamd.example.com", "https://rspamd.example.com?x",
								 "https://[::1", "https://::1", "https://[1.2.3.4]", "https://[::1]x", "::1",
								 "\xd0\xbf\xd0\xbe\xd1\x87\xd1\x82\xd0\xb0.example"}) {
			CAPTURE(entry);
			CHECK(rspamd_http_origins_add(origins.get(), entry) != nullptr);
		}

		CHECK(rspamd_http_origins_add(origins.get(), std::string(254, 'a').c_str()) != nullptr);
		CHECK(check(origins, HTTP_GET, {browser, lang, {"Host", "rspamd.example.com"}}).reason == UNKNOWN_HOST);
		CHECK(check(origins, HTTP_POST, {{"Host", "10.0.0.1"}, {"Origin", "https://rspamd.example.com"}}).reason == OTHER_SITE);
	}

	TEST_CASE("everything is allowed")
	{
		using namespace http_origin_test;
		const auto origins = make_origins({"*"});
		const auto res = check(origins, HTTP_POST, {browser, lang, {"Host", "rebind.test"}, {"Origin", "http://evil.test"}, {"Sec-Fetch-Site", "cross-site"}});

		CHECK(res.reason == OK);
		/* It is still a browser, and its Origin is not in the list */
		CHECK(res.is_browser);
		CHECK_FALSE(res.is_listed);
	}

	TEST_CASE("forms of a host")
	{
		using namespace http_origin_test;
		const auto origins = make_origins({"rspamd.test"});
		const std::string long_name = std::string(250, 'a') + ".b";

		for (const auto *host: {"127.0.0.1", "127.0.0.1:11334", "127.0.0.1.", "[::1]", "[::1]:11334", "[::ffff:10.0.0.1]:80", "[FE80::1]",
								"RSPAMD.TEST:11334", "rspamd.test.", "rspamd.test.:11334", "localhost", "localhost.", "LocalHost:1", "x.localhost"}) {
			CAPTURE(host);
			CHECK(check(origins, HTTP_GET, {browser, lang, {"Host", host}}).reason == OK);
		}

		for (const auto &[host, missing]: std::vector<std::pair<std::string, std::string>>{
				 {"evil.localhost.test", "evil.localhost.test"},
				 {"1.2.3", "1.2.3"},
				 {"1.2.3.", "1.2.3"},
				 {"1.2.3.4.5", "1.2.3.4.5"},
				 {"0x7f.1", "0x7f.1"},
				 {"notrspamd.test", "notrspamd.test"},
				 {"x.rspamd.test", "x.rspamd.test"},
				 {"rspamd.test.evil", "rspamd.test.evil"},
				 {"h_1.example.com:11334", "h_1.example.com"},
				 {"null", "null"},
				 {long_name, long_name},
				 /* Not a host at all */
				 {"...", ""},
				 {".localhost", ""},
				 {"rspamd.test..", ""},
				 {"::1", ""},
				 {"user@127.0.0.1", ""},
				 {"127.0.0.1:80:evil", ""},
				 {"127.0.0.1:", ""},
				 {"127.0.0.1:99999", ""},
				 {"127.0.0.1:+80", ""},
				 {"127.0.0.1:80 ,x", ""},
				 {"[::1].evil.test", ""},
				 {"[::1", ""},
				 {"[]", ""},
				 {"[::1%eth0]", ""},
				 {"a b", ""},
				 {"rspamd.test, evil.test", ""},
				 {"rspamd.test/", ""},
				 {"rspamd.test#evil", ""},
				 {std::string(254, 'a'), ""},
			 }) {
			CAPTURE(host);
			const auto res = check(origins, HTTP_GET, {browser, lang, {"Host", host}});
			CHECK(res.reason == UNKNOWN_HOST);
			CHECK(res.missing == missing);
			CHECK(res.header == "Host");
			CHECK(res.value == host);
		}
	}

	TEST_CASE("facts about a request")
	{
		using namespace http_origin_test;
		const auto origins = make_origins();

		auto res = check(origins, HTTP_POST, {browser, lang, {"Host", "10.0.0.5"}, {"Origin", "http://evil.test"}, {"Sec-Fetch-Site", "cross-site"}});
		CHECK(res.header == "Origin");
		CHECK(res.value == "http://evil.test");
		CHECK_FALSE(res.is_own_page);

		res = check(origins, HTTP_GET, {browser, lang, {"Host", "10.0.0.5"}, {"Sec-Fetch-Site", "cross-site"}});
		CHECK(res.header == "Sec-Fetch-Site");
		CHECK(res.value == "cross-site");
		CHECK_FALSE(res.is_own_page);

		res = check(origins, HTTP_GET, {browser, lang, {"Host", "10.0.0.5"}, {"X-Forwarded-Host", "10.0.0.6, evil.test:80"}});
		CHECK(res.header == "X-Forwarded-Host");
		CHECK(res.value == "evil.test:80");
		CHECK(res.is_own_page);

		/* Origin cannot be compared with a name that is not known */
		res = check(origins, HTTP_POST, {browser, lang, {"Host", "evil.test"}, {"Origin", "http://evil.test"}});
		CHECK(res.header == "Host");
		CHECK_FALSE(res.is_own_page);

		res = check(origins, HTTP_GET, {browser, lang, {"Host", "10.0.0.5"}});
		CHECK(res.header == "");
		CHECK(res.is_own_page);

		const std::pair<const char *, std::string> mode{"Sec-Fetch-Mode", "cors"};

		for (const auto &hdr: headers{lang, {"Accept-Language", "*"}, {"Accept-Language", ""}, {"Origin", "null"}, {"Sec-Fetch-Site", "same-origin"}}) {
			CAPTURE(std::string{hdr.first});
			CAPTURE(hdr.second);
			CHECK(check(origins, HTTP_GET, {hdr}).is_browser);
			/* No browser sends Sec-Fetch-Mode without Sec-Fetch-Site */
			CHECK(check(origins, HTTP_GET, {hdr, mode}).is_browser == (std::string{hdr.first} != "Accept-Language"));
		}

		for (const auto &hdr: headers{browser, mode, {"User-Agent", ""}, {"Accept", "*/*"}, {"Accept-Encoding", "gzip"}, {"Referer", "http://x/"}}) {
			CAPTURE(std::string{hdr.first});
			CAPTURE(hdr.second);
			CHECK_FALSE(check(origins, HTTP_GET, {hdr}).is_browser);
		}
	}

	TEST_CASE("name of this machine")
	{
		using namespace http_origin_test;

		for (const auto *name: {"MX1.", "mx1"}) {
			CHECK(check(make_origins({}, {}, name), HTTP_POST, {browser, lang, {"Host", "mx1:11334"}, {"Origin", "http://mx1:11334"}}).reason == OK);
		}

		for (const auto *name: {static_cast<const char *>(nullptr), "", "bad name", "mx1.example.com"}) {
			CHECK(check(make_origins({}, {}, name), HTTP_GET, {browser, lang, {"Host", "mx1:11334"}}).reason == UNKNOWN_HOST);
		}
	}
}

#endif
