import http from "node:http";

// Answer matching requests with a constant JSON reply.
export async function fulfillJSON(page, url, reply) {
    await page.route(url, (route) => route.fulfill({
        body: JSON.stringify(reply),
        contentType: "application/json",
        status: 200,
    }));
}

// A well-formed row of /history, version 2
export function historyRow(fields) {
    return {
        "action": "add header",
        "ip": "192.0.2.1",
        "message-id": "row@example.com",
        "rcpt_mime": ["rcpt@example.com"],
        "rcpt_smtp": ["rcpt@example.com"],
        "required_score": 15,
        "score": 6.5,
        "sender_mime": "from@example.com",
        "sender_smtp": "from@example.com",
        "size": 6100,
        "subject": "A subject",
        "symbols": {TEST_SYMBOL: {name: "TEST_SYMBOL", options: ["an option"], score: 6.5}},
        "time_real": 0.227244,
        "unix_time": 1700000000,
        "user": "unknown",
        ...fields,
    };
}

// A URL of the controller API, and not of a file of the WebUI
export function isAPI(url) {
    return !(/\.\w+$|\/$/).test(url.pathname);
}

/**
 * Answer matching requests from a local server, because route.fulfill() cannot
 * set the reason phrase. By default there is none, as in HTTP/2.
 *
 * @param {Object} page - Playwright page
 * @param {string|RegExp|Function} url - Requests to answer, as in page.route()
 * @param {Function} reply - Receives {body, method, name, password} and returns
 *   {status, reason, json}; `name` is the path without the leading slash
 * @returns {Array} the requests received so far, with the status of the reply
 */
export async function mockReplies(page, url, reply) {
    const requests = [];
    const server = http.createServer(async (req, res) => {
        const chunks = [];
        for await (const chunk of req) chunks.push(chunk);
        const request = {
            body: chunks.join(""),
            method: req.method,
            name: new URL(req.url, "http://localhost").pathname.substring(1),
            password: req.headers.password,
        };
        const {status = 200, reason = "", json} = reply(request);
        requests.push({...request, status});
        res.writeHead(status, reason, {"Content-Type": "application/json"});
        res.end(typeof json === "undefined" ? "" : JSON.stringify(json));
    });
    await new Promise((resolve) => { server.listen(0, "127.0.0.1", resolve); });
    page.once("close", () => server.close());

    await page.route(url, (route) => {
        const {pathname, search} = new URL(route.request().url());
        return route.continue({url: `http://127.0.0.1:${server.address().port}${pathname}${search}`});
    });
    return requests;
}
