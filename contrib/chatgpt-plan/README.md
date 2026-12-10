# Connect a ChatGPT plan to the Rspamd GPT classifier

The helper implements the OpenAI OAuth flow for open-source clients. An eligible
ChatGPT account must grant plan usage and authorize background classification
before the worker can use an access token.

The helper needs Python 3.10 or later. Install its dependencies on the machine
that runs the browser and on the Rspamd host if they are separate. Run these
commands from the root of the source checkout.

```sh
python3 -m venv ~/.local/share/rspamd-chatgpt-venv
~/.local/share/rspamd-chatgpt-venv/bin/python -m pip install -r contrib/chatgpt-plan/requirements.txt
~/.local/share/rspamd-chatgpt-venv/bin/python contrib/chatgpt-plan/siwc_auth.py \
  --profile ~/.config/rspamd-chatgpt/session.json login --open-browser
```

Read and approve the permissions in the browser. The callback listens on
127.0.0.1 and the helper saves the verified registration and renewable session
in the private profile directory. Use `status` with the same profile to check
whether the helper has a saved authorization. On a personally controlled VM,
follow the [OpenAI guidance for self-hosted VMs][vm] for transferring the
protected profile over a secure channel. Keep the VM's separate host identifier
file rather than copying the browser machine's `.host` file.

The worker needs a separate directory owned by the account that manages the
authorization. Only that account may write to the directory. Grant the Rspamd
worker group permission to traverse the directory and read the export. For
example, after setting up the protected profile and worker directory on a host
where the worker group is `_rspamd`, the credential owner runs:

```sh
~/.local/share/rspamd-chatgpt-venv/bin/python contrib/chatgpt-plan/siwc_auth.py \
  --profile /root/.config/rspamd-chatgpt/session.json export \
  --output /run/rspamd-chatgpt/access.json --group _rspamd
```

The export contains the access token and its expiration time and has mode 0640.
Access tokens last up to one hour. Repeating the export reuses the existing
authorization and refreshes the token when two minutes or less remain. For
continuous operation, schedule an export once a minute. Run a graceful Rspamd
reload after the first export, every token change, and token removal. Rspamd
reads the file when it loads the configuration and checks the expiration time
before each request.

On a host with systemd, the credential owner can use the following wrapper.
Update the paths and worker group for your installation. Run one instance
at a time. Schedule it with `export` and run it with `logout` to disconnect.
The wrapper reloads Rspamd only when the export changes. A failed reload
leaves the previous fingerprint in place so the next run retries it.

```sh
#!/bin/sh
set -eu
umask 077
python=/root/.local/share/rspamd-chatgpt-venv/bin/python
helper=/path/to/rspamd/contrib/chatgpt-plan/siwc_auth.py
profile=/root/.config/rspamd-chatgpt/session.json
token=/run/rspamd-chatgpt/access.json
loaded=/run/rspamd-chatgpt/loaded-fingerprint
install -d -m 0750 -g _rspamd /run/rspamd-chatgpt

status=0
case "${1:-export}" in
  export)
    "$python" "$helper" --profile "$profile" export --output "$token" \
      --group _rspamd || status=$?
    ;;
  logout)
    "$python" "$helper" --profile "$profile" logout || status=$?
    ;;
  *)
    exit 2
    ;;
esac

fingerprint=$("$python" -c '
import hashlib
import sys
try:
    with open(sys.argv[1], "rb") as token_file:
        print(hashlib.sha256(token_file.read()).hexdigest())
except FileNotFoundError:
    print("missing")
' "$token")
if [ "$fingerprint" != "$(cat "$loaded" 2>/dev/null || true)" ]; then
  systemctl reload rspamd
  printf '%s\n' "$fingerprint" > "$loaded"
fi
exit "$status"
```

On other service managers, replace `systemctl reload rspamd` with the local
graceful reload command. If logout reports that revocation could not be
confirmed, disconnect the app in ChatGPT settings.

[vm]: https://developers.openai.com/siwc/token-sharing-open-source/self-hosted-vms
