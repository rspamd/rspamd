# Connect a ChatGPT plan to the Rspamd GPT classifier

The helper implements the OpenAI OAuth flow for open-source clients. An eligible
ChatGPT account must grant plan usage and authorize background classification
before the worker can use an access token.

The helper needs Python 3.10 or later. Set it up on the machine that runs the
browser:

```sh
python3 -m venv ~/.local/share/rspamd-chatgpt-venv
~/.local/share/rspamd-chatgpt-venv/bin/python -m pip install -r contrib/chatgpt-plan/requirements.txt
~/.local/share/rspamd-chatgpt-venv/bin/python contrib/chatgpt-plan/siwc_auth.py \
  --profile ~/.config/rspamd-chatgpt/session.json login --open-browser
```

Read and approve the permissions in the browser. The callback listens on
127.0.0.1 and the helper saves the verified registration and renewable session
in the private profile directory. Use `status` with the same profile to check
the connection without exposing credentials. On a personally controlled VM,
follow the [OpenAI guidance for self-hosted VMs][vm] for transferring the
protected profile over a secure channel. Keep the VM's separate host identifier
file rather than copying the browser machine's `.host` file.

The worker needs a separate directory owned by the account that manages the
authorization. Only that account may write to the directory. Grant the Rspamd
worker group permission to traverse the directory and read the export. For
example, after setting up the protected profile and worker directory on a host
where the worker group is `_rspamd`, the credential owner runs:

```sh
python3 contrib/chatgpt-plan/siwc_auth.py \
  --profile /root/.config/rspamd-chatgpt/session.json export \
  --output /run/rspamd-chatgpt/access.json --group _rspamd
```

Each export writes only the access token and its expiry, with mode 0640.
Access tokens last one hour. Repeating the export reuses the existing
authorization and refreshes the token when less than two minutes remain,
so no browser is needed while the renewable session is valid. For continuous
operation, run the export periodically, for example once a minute. A lock
serializes OAuth operations for the profile. Use
`logout` with the profile to remove the worker export and revoke the renewable
session. If revocation cannot be confirmed, disconnect the app in ChatGPT
settings.

[vm]: https://developers.openai.com/siwc/token-sharing-open-source/self-hosted-vms
