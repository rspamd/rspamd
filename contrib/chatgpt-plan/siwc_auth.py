#!/usr/bin/env python3
"""OAuth credentials for the Rspamd ChatGPT plan classifier."""

import argparse
import base64
from contextlib import contextmanager
import fcntl
import grp
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import stat
import tempfile
import time
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener
import uuid
import webbrowser

ISSUER = "https://auth.openai.com"
TOKEN_URL = ISSUER + "/api/accounts/oauth/token"
RESOURCE = "https://api.openai.com/v1"
DISCOVERY_URL = ISSUER + "/.well-known/openid-configuration"
APP_NAME = "Rspamd ChatGPT Plan Classifier"
SCOPE = "openid profile email offline_access resource.invoke chatgpt.tokens.use.direct"
PLAN_SCOPES = {"offline_access", "resource.invoke", "chatgpt.tokens.use.direct"}
MAX_JSON = 1024 * 1024
REFRESH_MARGIN = 120
CALLBACK = "/auth/callback"


class AuthError(Exception):
    """An error safe to print or log."""


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def openai_request(url, fields=None):
    if not url.startswith(ISSUER + "/"):
        raise AuthError("Unexpected OAuth endpoint.")
    data = urlencode(fields).encode() if fields is not None else None
    headers = {"Content-Type": "application/x-www-form-urlencoded"} if data else {}
    request = Request(url, data=data, headers=headers)
    try:
        # Keep credentials away from inherited proxies and redirect targets.
        with build_opener(ProxyHandler({}), NoRedirect()).open(request, timeout=5) as response:
            payload = response.read(MAX_JSON + 1)
    except HTTPError as exc:
        raise AuthError(f"OpenAI rejected the authentication operation (HTTP {exc.code}).") from None
    except (URLError, OSError):
        raise AuthError("OpenAI authentication endpoint could not be reached.") from None
    if not payload:
        return {}
    try:
        result = json.loads(payload)
    except (ValueError, UnicodeError):
        raise AuthError("Invalid OpenAI authentication response.") from None
    if len(payload) > MAX_JSON or not isinstance(result, dict):
        raise AuthError("Invalid OpenAI authentication response.")
    return result


def read_private(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as file:
        metadata = os.fstat(file.fileno())
        if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.geteuid()
                or stat.S_IMODE(metadata.st_mode) != 0o600):
            raise AuthError("Credential files must belong to this user and have mode 0600.")
        raw = file.read(MAX_JSON + 1)
    try:
        value = json.loads(raw)
    except (ValueError, UnicodeError):
        raise AuthError("The credential file contains invalid JSON.") from None
    if len(raw) > MAX_JSON or not isinstance(value, dict):
        raise AuthError("Invalid credential file.")
    return value


def atomic_write(path, data, group=None):
    descriptor, temporary = tempfile.mkstemp(prefix=".siwc-", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as file:
            json.dump(data, file)
            file.write("\n")
            file.flush()
            if group is not None:
                os.fchown(file.fileno(), -1, group)
                os.fchmod(file.fileno(), 0o640)
            os.fsync(file.fileno())
        os.replace(temporary, path)
        parent_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(parent_fd)
        finally:
            os.close(parent_fd)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


@contextmanager
def locked_profile(path, create=False):
    if create:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    metadata = path.parent.lstat()
    if (not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != os.geteuid()
            or stat.S_IMODE(metadata.st_mode) != 0o700):
        raise AuthError("Use a profile directory owned by this user with mode 0700.")
    lock_path = path.with_name(path.name + ".lock")
    fd = os.open(lock_path, os.O_CREAT | os.O_NOFOLLOW | os.O_RDWR | os.O_NONBLOCK, 0o600)
    try:
        metadata = os.fstat(fd)
        if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.geteuid()
                or stat.S_IMODE(metadata.st_mode) != 0o600):
            raise AuthError("The profile lock must belong to this user and have mode 0600.")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise AuthError("An authorization operation is already in progress.") from None
        yield
    finally:
        os.close(fd)


def issued_client_id(value):
    return isinstance(value, str) and re.fullmatch(r"oaiapp_[A-Za-z0-9_-]+", value) is not None


def verify_identity(id_token, client_id, nonce, previous):
    try:
        import jwt
    except ImportError:
        raise AuthError("Install PyJWT[crypto] before signing in.") from None
    try:
        key_id = jwt.get_unverified_header(id_token)["kid"]
        keys = openai_request(ISSUER + "/.well-known/jwks.json")["keys"]
        candidates = [key for key in keys if key.get("kid") == key_id]
        if len(candidates) != 1:
            raise AuthError("The OpenAI ID token signing key could not be selected.")
        key = jwt.PyJWK.from_dict(candidates[0], algorithm="RS256")
        identity = jwt.decode(id_token, key.key, algorithms=["RS256"], issuer=ISSUER,
                              audience=client_id, leeway=5, options={
                                  "require": ["iss", "aud", "sub", "exp", "iat", "nonce"]
                              })
    except (jwt.PyJWTError, KeyError, TypeError, ValueError):
        raise AuthError("The OpenAI ID token could not be verified.") from None
    returned_nonce = identity["nonce"]
    subject = identity["sub"]
    if not isinstance(returned_nonce, str) or not secrets.compare_digest(
        returned_nonce.encode(), nonce.encode()
    ):
        raise AuthError("OpenAI identity did not match the authorization attempt.")
    if not isinstance(subject, str) or not subject.strip() or (
        previous and previous.get("subject") != subject
    ):
        raise AuthError("OpenAI identity did not match the selected profile.")
    return {
        "subject": subject,
        "email": identity.get("email") if isinstance(identity.get("email"), str) else None,
        "issuer": ISSUER,
    }


def credential_fields(tokens, previous_scopes=None):
    scope = tokens.get("scope")
    scopes = scope.split() if isinstance(scope, str) else previous_scopes
    if not isinstance(scopes, list) or not all(isinstance(s, str) for s in scopes) or (
        not PLAN_SCOPES.issubset(scopes)
    ):
        raise AuthError("ChatGPT plan usage was not granted.")
    if str(tokens.get("token_type", "")).lower() != "bearer":
        raise AuthError("Invalid OpenAI token type.")
    expires_in = tokens.get("expires_in")
    if type(expires_in) is not int or expires_in <= 0 or expires_in > 3600:
        raise AuthError("Invalid OpenAI access-token lifetime.")
    for name in ("access_token", "refresh_token"):
        if not isinstance(tokens.get(name), str) or not tokens[name]:
            raise AuthError("OpenAI did not return the full renewable session.")
    return {
        "scopes": scopes,
        "access_token": tokens["access_token"],
        "refresh_token": tokens["refresh_token"],
        "expires_at": int(time.time()) + expires_in,
    }


def authorize(host_id, saved_client_id, open_browser=False):
    nonce = secrets.token_urlsafe(32)
    state = secrets.token_urlsafe(32)
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode()
    result = {}

    class CallbackHandler(BaseHTTPRequestHandler):
        def setup(self):
            self.request.settimeout(3)
            super().setup()

        def log_message(self, *args):
            pass

        def do_GET(self):
            parts = urlsplit(self.path)
            fields = parse_qs(parts.query, keep_blank_values=True, max_num_fields=16)
            returned_state = fields.get("state", [])
            valid = parts.path == CALLBACK and len(returned_state) == 1 and secrets.compare_digest(
                state.encode(), returned_state[0].encode()
            )
            if valid:
                result.update(fields)
            body = (b"OpenAI returned to the local tool. Check your terminal."
                    if valid else b"Invalid authorization callback.")
            self.send_response(200 if valid else 400)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    class CallbackServer(HTTPServer):
        # BaseServer otherwise logs tracebacks and user-controlled request details.
        def handle_error(self, request, client_address):
            pass

    with CallbackServer(("127.0.0.1", 0), CallbackHandler) as listener:
        redirect = f"http://127.0.0.1:{listener.server_port}{CALLBACK}"
        parameters = {
            "client_id": saved_client_id or "dynamic_agent_client",
            "ext_agent_host_id": host_id, "response_type": "code",
            "redirect_uri": redirect, "scope": SCOPE, "resource": RESOURCE,
            "state": state, "nonce": nonce, "code_challenge_method": "S256",
            "code_challenge": challenge.rstrip("="),
        }
        if not saved_client_id:
            parameters["agent_name_hint"] = APP_NAME
        print("Open this link to authorize background spam classification with your ChatGPT plan.")
        url = ISSUER + "/api/accounts/authorize?" + urlencode(parameters)
        if open_browser:
            if not webbrowser.open(url, new=1):
                raise AuthError("Could not open the default browser. Run login without --open-browser.")
            print("Waiting for authorization in the browser.", flush=True)
        else:
            print(url, flush=True)
        deadline = time.monotonic() + 600
        while not result and time.monotonic() < deadline:
            listener.timeout = min(1.0, deadline - time.monotonic())
            listener.handle_request()
    if not result:
        raise AuthError("The authorization attempt timed out.")
    if "error" in result or len(result.get("code", [])) != 1 or not result["code"][0]:
        raise AuthError("OpenAI authorization was declined or incomplete.")
    client_ids = result.get("client_id", [saved_client_id])
    if len(client_ids) != 1 or not issued_client_id(client_ids[0]) or (
        saved_client_id and client_ids[0] != saved_client_id
    ):
        raise AuthError("OpenAI returned an unexpected registration.")
    client_id = client_ids[0]
    tokens = openai_request(TOKEN_URL, {
        "grant_type": "authorization_code", "client_id": client_id,
        "code": result["code"][0], "code_verifier": verifier,
        "redirect_uri": redirect, "resource": RESOURCE,
    })
    return client_id, nonce, tokens


def login(profile, open_browser=False):
    try:
        import jwt
        import cryptography
    except ImportError:
        raise AuthError("Install PyJWT[crypto] before signing in.") from None
    with locked_profile(profile, create=True):
        previous = read_private(profile)
        client_id = previous.get("client_id") if previous else None
        if previous is not None and not issued_client_id(client_id):
            raise AuthError("Invalid registered profile.")
        host_file = profile.with_name(profile.name + ".host")
        host = read_private(host_file)
        if host is None:
            host = {"ext_agent_host_id": uuid.uuid4().urn}
            atomic_write(host_file, host)
        host_id = host.get("ext_agent_host_id")
        if not isinstance(host_id, str) or not host_id.startswith("urn:uuid:"):
            raise AuthError("Invalid host identifier.")
        client_id, nonce, tokens = authorize(host_id, client_id, open_browser)
        identity = verify_identity(tokens.get("id_token"), client_id, nonce, previous)
        renewable = credential_fields(tokens)
        worker_export = {"worker_export": previous["worker_export"]} if (
            previous and "worker_export" in previous
        ) else {}
        atomic_write(profile, {**identity, **renewable, "client_id": client_id, **worker_export})


def live_record(profile):
    record = read_private(profile)
    if record is None or not issued_client_id(record.get("client_id")) or (
        not isinstance(record.get("scopes"), list) or
        not all(isinstance(scope, str) for scope in record["scopes"]) or
        not PLAN_SCOPES.issubset(record["scopes"]) or
        not isinstance(record.get("access_token"), str) or not record["access_token"] or
        not isinstance(record.get("refresh_token"), str) or not record["refresh_token"] or
        type(record.get("expires_at")) is not int
    ):
        raise AuthError("A valid ChatGPT plan authorization is required.")
    if record["expires_at"] > time.time() + REFRESH_MARGIN:
        return record
    tokens = openai_request(TOKEN_URL, {
        "grant_type": "refresh_token", "client_id": record["client_id"],
        "refresh_token": record["refresh_token"], "resource": RESOURCE,
    })
    replacement = {**record, **credential_fields(tokens, record["scopes"])}
    atomic_write(profile, replacement)
    return replacement


def check_output(profile, output):
    if output.parent.resolve() == profile.parent.resolve():
        raise AuthError("Choose a separate protected directory for the worker token.")
    parent = output.parent.lstat()
    if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.geteuid()
            or parent.st_mode & 0o022):
        raise AuthError("The worker token directory must be owned and writable only by this user.")


def export(profile, output, group):
    check_output(profile, output)
    gid = grp.getgrnam(group).gr_gid
    with locked_profile(profile):
        record = live_record(profile)
        if record.get("worker_export") not in (None, str(output)):
            raise AuthError("Sign out before changing the worker token path.")
        if "worker_export" not in record:
            atomic_write(profile, {**record, "worker_export": str(output)})
        atomic_write(output, {
            "access_token": record["access_token"],
            "expires_at": record["expires_at"],
        }, group=gid)


def logout(profile):
    with locked_profile(profile):
        record = read_private(profile)
        if not record or not record.get("refresh_token"):
            return
        if record.get("worker_export"):
            output = Path(record["worker_export"])
            try:
                check_output(profile, output)
                output.unlink(missing_ok=True)
            except FileNotFoundError:
                pass
        try:
            revoke = openai_request(DISCOVERY_URL).get("revocation_endpoint")
            if not isinstance(revoke, str):
                raise AuthError("OpenAI did not publish a revocation endpoint.")
            openai_request(revoke, {
                "token": record["refresh_token"], "token_type_hint": "refresh_token",
                "client_id": record["client_id"],
            })
        except AuthError:
            revoked = False
        else:
            revoked = True
        atomic_write(profile, {key: record[key] for key in (
            "client_id", "issuer", "subject", "email"
        )})
        if not revoked:
            raise AuthError("Local session removed. Disconnect the app in ChatGPT settings to revoke access.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", required=True, type=Path)
    subcommands = parser.add_subparsers(dest="command", required=True)
    login_parser = subcommands.add_parser("login")
    login_parser.add_argument("--open-browser", action="store_true")
    subcommands.add_parser("status")
    subcommands.add_parser("logout")
    export_parser = subcommands.add_parser("export")
    export_parser.add_argument("--output", required=True, type=Path)
    export_parser.add_argument("--group", required=True)
    args = parser.parse_args()
    try:
        profile = args.profile.expanduser().absolute()
        if args.command == "login":
            login(profile, args.open_browser)
            print("ChatGPT plan authorization saved.")
        elif args.command == "status":
            with locked_profile(profile):
                record = read_private(profile)
            print("ChatGPT plan authorized." if record and record.get("refresh_token")
                  else "ChatGPT plan authorization required.")
        elif args.command == "export":
            export(profile, args.output.expanduser().absolute(), args.group)
        elif args.command == "logout":
            logout(profile)
            print("ChatGPT renewable session removed.")
    except AuthError as exc:
        parser.exit(1, f"{exc}\n")
    except (OSError, KeyError):
        parser.exit(1, "Could not access the authentication files or worker group.\n")
    except KeyboardInterrupt:
        parser.exit(130, "Authorization cancelled.\n")


if __name__ == "__main__":
    main()
