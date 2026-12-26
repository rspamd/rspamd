import http from "node:http";
import {test} from "@playwright/test";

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

// A server between the browser and the server under test. route.fulfill() cannot
// set the reason phrase, and WebKit applies the policy of the page to a request
// that route.continue() sends to another address, so the page has to be opened
// from the server that makes the replies.
async function startMockServer(upstream) {
    const {hostname, port} = new URL(upstream);
    const mocks = [];
    const server = http.createServer(async (req, res) => {
        const url = new URL(req.url, upstream);
        // The last one wins, as with page.route()
        const mock = mocks.findLast(({matches}) => matches(url));
        if (!mock) {
            const {headers, method} = req;
            const options = {headers, hostname, method, path: req.url, port};
            const proxied = http.request(options, (reply) => {
                res.writeHead(reply.statusCode, reply.statusMessage, reply.headers);
                reply.pipe(res);
            });
            proxied.on("error", () => res.destroy());
            req.pipe(proxied);
            return;
        }

        const chunks = [];
        for await (const chunk of req) chunks.push(chunk);
        const request = {
            body: chunks.join(""),
            method: req.method,
            name: url.pathname.substring(1),
            password: req.headers.password,
        };
        const {status = 200, reason = "", json} = await mock.reply(request);
        mock.requests.push({...request, status});
        res.writeHead(status, reason, {"Content-Type": "application/json"});
        res.end(typeof json === "undefined" ? "" : JSON.stringify(json));
    });
    await new Promise((resolve) => { server.listen(0, "127.0.0.1", resolve); });
    return {mocks, server};
}

/**
 * A test with the fixture `mockReplies`, a function that answers matching
 * requests of the page. All other requests go to the server under test.
 *
 * @param {RegExp|Function} url - Path to answer, or a predicate that takes a URL
 * @param {Function} reply - Receives {body, method, name, password} and returns
 *   {status, reason, json} or a promise of it; `name` is the path without the leading slash. By
 *   default there is no reason phrase, as in HTTP/2
 * @returns {Array} the requests received so far, with the status of the reply
 */
export const mockTest = test.extend({
    baseURL: async ({mockServer}, use) => {
        await use(`http://127.0.0.1:${mockServer.server.address().port}`);
    },
    mockReplies: async ({mockServer}, use) => {
        await use((url, reply) => {
            const requests = [];
            const matches = typeof url === "function" ? url : ({pathname}) => url.test(pathname);
            mockServer.mocks.push({matches, reply, requests});
            return requests;
        });
    },
    // eslint-disable-next-line no-empty-pattern
    mockServer: async ({}, use, testInfo) => {
        const mockServer = await startMockServer(testInfo.project.use.baseURL);
        await use(mockServer);
        mockServer.server.close();
        mockServer.server.closeAllConnections();
    },
});
