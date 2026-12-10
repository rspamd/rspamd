import os
from pathlib import Path
import stat
import tempfile
import time
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric import rsa
import jwt

import siwc_auth


class SessionTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        self.profile = root / "private" / "session.json"
        self.profile.parent.mkdir(mode=0o700)
        self.output = root / "worker" / "access.json"
        self.output.parent.mkdir(mode=0o750)
        self.record = {
            "client_id": "oaiapp_fixture", "scopes": sorted(siwc_auth.PLAN_SCOPES),
            "issuer": siwc_auth.ISSUER, "subject": "fixture-user", "email": None,
            "access_token": "fixture-stale", "refresh_token": "fixture-refresh",
            "expires_at": int(time.time()) - 10,
        }
        siwc_auth.atomic_write(self.profile, self.record)
        self.replacement = {
            "token_type": "Bearer", "expires_in": 3600,
            "access_token": "fixture-new", "refresh_token": "fixture-rotated",
        }

    def test_expired_session_rotates_once_and_exports_only_access(self):
        with patch.object(siwc_auth, "openai_request", return_value=self.replacement) as request:
            with patch.object(siwc_auth.grp, "getgrnam") as group:
                group.return_value.gr_gid = os.getegid()
                siwc_auth.export(self.profile, self.output, "_rspamd")
                siwc_auth.export(self.profile, self.output, "_rspamd")

        request.assert_called_once_with(siwc_auth.TOKEN_URL, {
            "grant_type": "refresh_token", "client_id": self.record["client_id"],
            "refresh_token": self.record["refresh_token"], "resource": siwc_auth.RESOURCE,
        })
        profile = siwc_auth.read_private(self.profile)
        self.assertEqual(profile["refresh_token"], self.replacement["refresh_token"])
        self.assertEqual(stat.S_IMODE(self.output.stat().st_mode), 0o640)
        self.assertEqual(siwc_auth.json.loads(self.output.read_text()), {
            "access_token": self.replacement["access_token"],
            "expires_at": profile["expires_at"],
        })

    def test_missing_plan_permission_prevents_export(self):
        self.replacement["scope"] = "openid offline_access"
        with patch.object(siwc_auth, "openai_request", return_value=self.replacement):
            with patch.object(siwc_auth.grp, "getgrnam") as group:
                group.return_value.gr_gid = os.getegid()
                with self.assertRaisesRegex(siwc_auth.AuthError, "plan usage"):
                    siwc_auth.export(self.profile, self.output, "_rspamd")
        self.assertFalse(self.output.exists())
        self.assertEqual(siwc_auth.read_private(self.profile), self.record)

    def test_logout_removes_worker_access_before_remote_revocation(self):
        def fake_request(endpoint, fields=None):
            if endpoint == siwc_auth.TOKEN_URL:
                return self.replacement
            self.assertFalse(self.output.exists())
            raise siwc_auth.AuthError("Fixture network failure.")

        with patch.object(siwc_auth, "openai_request", side_effect=fake_request):
            with patch.object(siwc_auth.grp, "getgrnam") as group:
                group.return_value.gr_gid = os.getegid()
                siwc_auth.export(self.profile, self.output, "_rspamd")
            with self.assertRaisesRegex(siwc_auth.AuthError, "Disconnect the app"):
                siwc_auth.logout(self.profile)
            siwc_auth.logout(self.profile)
        self.assertNotIn("access_token", siwc_auth.read_private(self.profile))

    def test_concurrent_operations_cannot_rotate_twice(self):
        with siwc_auth.locked_profile(self.profile):
            with self.assertRaisesRegex(siwc_auth.AuthError, "already in progress"):
                with siwc_auth.locked_profile(self.profile):
                    self.fail("second lock acquired")

    def test_profile_requires_private_permissions(self):
        self.profile.chmod(0o640)
        with self.assertRaisesRegex(siwc_auth.AuthError, "0600"):
            siwc_auth.read_private(self.profile)

    def test_reauthorization_preserves_registration_and_identity(self):
        host = {"ext_agent_host_id": "urn:uuid:fake"}
        siwc_auth.atomic_write(self.profile.with_name(self.profile.name + ".host"), host)
        result = {**self.replacement, "scope": siwc_auth.SCOPE, "id_token": "fixture-id"}
        with patch.dict("sys.modules", {"jwt": object(), "cryptography": object()}):
            with patch.object(siwc_auth, "authorize", return_value=(
                self.record["client_id"], "fixture-nonce", result
            )) as authorize:
                with patch.object(siwc_auth, "verify_identity", side_effect=siwc_auth.AuthError(
                    "OpenAI identity did not match the selected profile."
                )) as verify:
                    with self.assertRaisesRegex(siwc_auth.AuthError, "selected profile"):
                        siwc_auth.login(self.profile)
        authorize.assert_called_once_with(host["ext_agent_host_id"], self.record["client_id"], False)
        verify.assert_called_once_with(
            "fixture-id", self.record["client_id"], "fixture-nonce", self.record
        )
        self.assertEqual(siwc_auth.read_private(self.profile), self.record)


class IdentityTest(unittest.TestCase):
    def test_signature_nonce_and_account_binding(self):
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public_jwk = jwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key(), as_dict=True)
        public_jwk["kid"] = "fixture-key"
        now = int(time.time())
        claims = {
            "iss": siwc_auth.ISSUER, "aud": "oaiapp_fixture", "sub": "fixture-user",
            "exp": now + 60, "iat": now, "nonce": "fixture-nonce",
        }
        id_token = jwt.encode(claims, private_key, algorithm="RS256",
                              headers={"kid": "fixture-key"})
        with patch.object(siwc_auth, "openai_request", return_value={"keys": [public_jwk]}):
            self.assertEqual(siwc_auth.verify_identity(
                id_token, "oaiapp_fixture", "fixture-nonce", None
            )["subject"], "fixture-user")
            for client, nonce, previous in (
                ("oaiapp_another", "fixture-nonce", None),
                ("oaiapp_fixture", "unexpected-nonce", None),
                ("oaiapp_fixture", "fixture-nonce", {"subject": "another-account"}),
            ):
                with self.subTest(client=client, nonce=nonce, previous=previous):
                    with self.assertRaises(siwc_auth.AuthError):
                        siwc_auth.verify_identity(id_token, client, nonce, previous)


if __name__ == "__main__":
    unittest.main()
