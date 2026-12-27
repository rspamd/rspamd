# ChatGPT plan for the GPT spam filter

The optional `chatgpt_plan` provider sends eligible classifications directly to
the Responses API using a Sign in with ChatGPT access token. Authorize the app
and background filtering from an eligible ChatGPT account. Configure only
the envelope mailboxes authorized for that account. The OAuth sign-in and
refresh helper is in [the companion setup guide](README.md).

Add the following to `local.d/gpt.conf`. Select a model available to the
connected account and replace the example recipient and access token path.

```ucl
enabled = true;
type = "chatgpt_plan";
model = "gpt-6-luna";
chatgpt_token_file = "/run/rspamd-chatgpt/access.json";
chatgpt_recipients = ["user@example.org"];
timeout = 5s;
consensus_spam_threshold = 0.90;
consensus_ham_threshold = 0.25;
```

The token file is a JSON object with `access_token` and `expires_at` (Unix
seconds). Allow the worker group to read that file and keep its directory and
the file writable only by the refresh process. Use a protected, separate
location for the OAuth profile containing the refresh token. Use the
[setup guide](README.md) to schedule exports and gracefully reload Rspamd when
a token changes. To stop plan use, remove the export and reload Rspamd, or
disable the provider and reload. Reauthorize in the browser if the renewable
session expires or is revoked.

The provider checks all SMTP envelope recipients against the exact allowlist
before extracting text. It selects only external, unauthenticated messages
with initial scores of at least 0 and below 6. It accepts plain-text and HTML
bodies without attachments. It limits the body to 1,536 bytes and 256 words,
the subject to 512 bytes, the sender name and address to 768 bytes, and the
URL data to five domains. It removes text that matches URL patterns from the
copied fields. Configured `prompt` text becomes additional classification
guidance. The connection uses
`store: false` and accepts a completed streamed response containing a single
probability. GPT results use the configured consensus thresholds. Redis may
cache valid probabilities within the active OAuth session.

A missing or expired token, quota error, timeout, or invalid reply contributes
no GPT score. The other spam checks still run. The provider has its own fixed
HTTPS endpoint and ignores the API key, per-model parameters and context
settings. It has no fallback to OpenAI API billing.
