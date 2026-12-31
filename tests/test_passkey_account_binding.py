"""A password change must not lock the owner out of their own passkey (30.12.2026).

Before the fix every key was bound to the htpasswd hash, so sso-passwd at 04:03 MSK
made Touch ID answer 400 without a word. Keys now belong to the account incarnation:
a password change keeps them, a disabled or recreated account loses them.
"""

from __future__ import annotations

import base64
import contextlib
import io
import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
SECRET = b"test-signing-secret"


def b64url(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode().rstrip("=")


def unb64url(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


class FakeModule:
    """The real passkey store with the WebAuthn library replaced by a fixture."""

    def __init__(self, store) -> None:
        self._store = store
        self.transaction_id = ""
        self.state: dict[str, object] = {}
        self.api = SimpleNamespace(
            base64url_to_bytes=unb64url,
            generate_registration_options=lambda **kwargs: SimpleNamespace(**kwargs),
            generate_authentication_options=lambda **kwargs: SimpleNamespace(**kwargs),
            options_to_json=lambda options: json.dumps({"challenge": b64url(options.challenge)}),
            verify_authentication_response=lambda **kwargs: SimpleNamespace(
                credential_id=unb64url(kwargs["credential"]["rawId"]),
                new_sign_count=kwargs["credential_current_sign_count"] + 1,
            ),
            verify_registration_response=lambda **kwargs: SimpleNamespace(
                credential_id=unb64url(kwargs["credential"]["rawId"]),
                credential_public_key=b"public-key",
                sign_count=0,
                user_verified=True,
                credential_backed_up=False,
            ),
        )

    def __getattr__(self, name):
        return getattr(self._store, name)

    def webauthn_api(self):
        return (
            self.api,
            SimpleNamespace(NONE="none"),
            SimpleNamespace(PLATFORM="platform"),
            lambda **kwargs: kwargs,
            lambda **kwargs: kwargs,
            SimpleNamespace(REQUIRED="required"),
            SimpleNamespace(REQUIRED="required"),
        )

    def create_challenge(self, operation, state):
        self.transaction_id, challenge = self._store.create_challenge(operation, state)
        self.state = state
        return self.transaction_id, challenge


class PasskeyBindingCase(unittest.TestCase):
    username = "owner"

    def setUp(self) -> None:
        sys.path.insert(0, str(ROOT))
        import cookie_auth
        import passkeys

        self.cookie_auth, self.store = cookie_auth, passkeys
        self.tempdir = tempfile.TemporaryDirectory()
        self.old_paths = (passkeys.DB_PATH, passkeys.READY_PATH)
        passkeys.DB_PATH = Path(self.tempdir.name) / "passkeys.sqlite3"
        passkeys.READY_PATH = Path(str(passkeys.DB_PATH) + ".initialized")
        self.account = {"username": self.username, "status": "active", "created_at": 1000, "legacy": 0}
        self.password_hash = "$apr1$first$hash"
        self.credential_id = b"credential-one"
        self.user_handle = b""

    def tearDown(self) -> None:
        self.store.DB_PATH, self.store.READY_PATH = self.old_paths
        self.tempdir.cleanup()
        if str(ROOT) in sys.path:
            sys.path.remove(str(ROOT))

    @contextlib.contextmanager
    def service(self):
        with patch.object(self.cookie_auth, "read_users", lambda: {self.username: self.password_hash}), \
             patch.object(self.cookie_auth, "read_secret", lambda: SECRET), \
             patch.object(self.cookie_auth, "verify_password", lambda user, password: True), \
             patch.object(self.cookie_auth, "LOGIN_ATTEMPTS", self.cookie_auth.login_limit.AttemptStore()), \
             patch.object(self.cookie_auth.access_control, "get_user", lambda db, user: self.account):
            yield

    def handler(self):
        handler = object.__new__(self.cookie_auth.Handler)
        handler.headers = {"User-Agent": "fixture"}
        handler.client_address = ("192.0.2.1", 4321)
        handler._send_json = Mock()
        handler.current_user = lambda: None
        return handler

    def enroll(self, module, handler, credential_id: bytes | None = None) -> None:
        """Register a key the way the service does, from the options up to the saved credential."""
        credential_id = self.credential_id if credential_id is None else credential_id
        with self.service():
            handler._start_passkey_registration(
                module, {"username": self.username, "password": "old", "label": "Mac"}
            )
            handler.current_user = lambda: self.username
            handler._ceremony_id = lambda: module.transaction_id
            handler._finish_passkey_registration(module, {"credential": {"rawId": b64url(credential_id)}})
        self.user_handle = module.state["user_handle"]

    def account_generation(self) -> bytes:
        return self.store.account_generation(SECRET, self.username, "legacy" if self.account["legacy"] else "1000")

    def sign_in(self, module, handler, credential_id: bytes | None = None, user_handle: bytes | None = None,
                fail_account: Exception | None = None):
        module.create_challenge("authenticate", {})
        handler._ceremony_id = lambda: module.transaction_id
        handler._send_json.reset_mock()
        data = {"credential": {
            "rawId": b64url(credential_id or self.credential_id),
            "response": {"userHandle": b64url(self.user_handle if user_handle is None else user_handle)},
        }}
        broken = patch.object(self.cookie_auth.access_control, "get_user", side_effect=fail_account) if fail_account else None
        with self.service(), (broken if broken else contextlib.nullcontext()):
            handler._finish_passkey_authentication(module, data)
        self.assertIsNotNone(handler._send_json.call_args, "no answer was sent to the page")
        return handler._send_json.call_args

    def bind_to_password(self, password_hash: str) -> None:
        """The store as it was before the fix: principal and key bound to the password hash."""
        bound = self.store.password_generation(SECRET, self.username, password_hash)
        with sqlite3.connect(self.store.DB_PATH) as conn:
            conn.execute("UPDATE credentials SET generation=?", (bound,))
            conn.execute("UPDATE principals SET generation=?", (bound,))

    def stored_generation(self) -> bytes:
        return self.store.get_credential(self.credential_id)["generation"]


class PasswordChangeKeepsPasskeyTests(PasskeyBindingCase):
    def test_key_still_signs_in_after_the_password_changed(self) -> None:
        module, handler = FakeModule(self.store), self.handler()
        self.enroll(module, handler)
        self.password_hash = "$apr1$second$hash"  # sso-passwd, 30.12 04:03 MSK
        call = self.sign_in(module, handler)
        self.assertEqual(200, call.args[0])
        self.assertEqual({"ok": True}, call.args[1])

    def test_owner_password_changed_in_the_web_form_keeps_the_key(self):
        import sso_settings

        module, handler = FakeModule(self.store), self.handler()
        self.account["legacy"] = 1  # the owner: one seeded account, the password lives in the file
        self.enroll(module, handler)
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        htpasswd, db = Path(folder.name) / "htpasswd", Path(folder.name) / "access.sqlite3"
        htpasswd.write_text(f"{self.username}:" + sso_settings.apr1_hash("old-password-fixture") + "\n")
        self.cookie_auth.access_control.initialize(db, ["one.bezrabotnyi.com"], {self.username: "fixture"})
        web = self.handler()
        web.current_user = lambda: self.username
        web.wfile = io.BytesIO()
        for name in ("send_response", "send_header", "end_headers", "_security_headers"):
            setattr(web, name, Mock())
        form = {"old_password": ["old-password-fixture"], "new_password": ["new-password-fixture"],
                "new_password_confirm": ["new-password-fixture"]}
        with patch.object(self.cookie_auth, "HTPASSWD", str(htpasswd)), \
                patch.object(self.cookie_auth, "ACCESS_DB", str(db)), \
                patch.object(self.cookie_auth, "PASSKEYS_ENABLED", True), \
                patch.object(self.cookie_auth, "passkeys_module", lambda: module), \
                patch.object(self.cookie_auth, "read_secret", lambda: SECRET):
            web._change_own_password(self.username, form)
        self.assertEqual(200, web.send_response.call_args.args[0], web.wfile.getvalue().decode()[:400])
        self.password_hash = htpasswd.read_text().strip().split(":", 1)[1]  # what the live file now holds
        self.assertNotIn("old-password-fixture", self.password_hash)
        self.assertEqual(200, self.sign_in(module, handler).args[0])

    def test_registration_refuses_while_a_key_of_the_account_could_not_be_checked(self) -> None:
        module, handler = FakeModule(self.store), self.handler()
        self.enroll(module, handler)  # the account owns a key: it must not be touched blind
        handler._passkey_failure = Mock()
        broken = patch.object(self.store, "rebind_password_bound_keys", Mock(side_effect=RuntimeError("locked")))
        with patch.object(self.cookie_auth, "PASSKEYS_ENABLED", True), broken, self.service():
            handler._start_passkey_registration(
                module, {"username": self.username, "password": "old", "label": "Mac"}
            )
        handler._passkey_failure.assert_called_once_with(503)

    def test_key_bound_to_the_password_moves_to_the_account_on_first_sign_in(self) -> None:
        """The live store on rollout day: the owner's key still carries the old binding."""
        module, handler = FakeModule(self.store), self.handler()
        self.enroll(module, handler)
        self.bind_to_password(self.password_hash)
        self.assertEqual(200, self.sign_in(module, handler).args[0])
        self.assertEqual(self.account_generation(), self.stored_generation())
        self.password_hash = "$apr1$third$hash"
        self.assertEqual(200, self.sign_in(module, handler).args[0])

    def test_start_of_service_moves_every_password_bound_key(self) -> None:
        module, handler = FakeModule(self.store), self.handler()
        self.enroll(module, handler)
        self.bind_to_password(self.password_hash)
        with self.service(), patch.object(self.cookie_auth, "passkeys_module", lambda: module):
            self.assertEqual(1, self.cookie_auth.rebind_passkeys({self.username: self.password_hash}))
        self.password_hash = "$apr1$later$hash"
        self.assertEqual(200, self.sign_in(module, handler).args[0])

    def test_key_of_an_old_password_is_never_revived(self) -> None:
        module, handler = FakeModule(self.store), self.handler()
        self.enroll(module, handler)
        self.bind_to_password("$apr1$long-ago$hash")
        with self.service(), patch.object(self.cookie_auth, "passkeys_module", lambda: module):
            self.assertEqual(0, self.cookie_auth.rebind_passkeys({self.username: self.password_hash}))
        call = self.sign_in(module, handler)
        self.assertEqual("stale", call.args[1]["reason"])
        self.assertNotEqual(self.account_generation(), self.stored_generation())

    def test_recreated_account_loses_its_keys(self) -> None:
        module, handler = FakeModule(self.store), self.handler()
        self.enroll(module, handler)
        self.account["created_at"] = 2000  # the row was deleted and created again
        call = self.sign_in(module, handler)
        self.assertEqual(400, call.args[0])
        self.assertEqual(b64url(self.credential_id), call.args[1]["credential_id"])
        self.enroll(module, handler, credential_id=b"credential-two")  # a new key of the new account
        self.assertIsNone(self.store.get_credential(self.credential_id))
        self.assertEqual(200, self.sign_in(module, handler, credential_id=b"credential-two").args[0])


class RefusedKeyAnswerTests(PasskeyBindingCase):
    """The page makes the device forget a key only when the answer carries its id."""

    def test_unknown_key_is_answered_with_its_id(self) -> None:
        module, handler = FakeModule(self.store), self.handler()
        self.enroll(module, handler)
        call = self.sign_in(module, handler, credential_id=b"old-second-mac-key")
        self.assertEqual(400, call.args[0])
        self.assertEqual("unknown", call.args[1]["reason"])
        self.assertEqual(b64url(b"old-second-mac-key"), call.args[1]["credential_id"])
        self.assertTrue(call.args[1]["message"])

    def test_disabled_account_is_refused_without_the_id(self) -> None:
        module, handler = FakeModule(self.store), self.handler()
        self.enroll(module, handler)
        self.account["status"] = "disabled"
        call = self.sign_in(module, handler)
        self.assertEqual(400, call.args[0])
        self.assertEqual("disabled", call.args[1]["reason"])
        self.assertNotIn("credential_id", call.args[1])

    def test_unreadable_account_store_is_refused_without_the_id(self) -> None:
        """A store hiccup must not make the owner's Mac delete a perfectly good key."""
        module, handler = FakeModule(self.store), self.handler()
        self.enroll(module, handler)
        call = self.sign_in(module, handler, fail_account=sqlite3.OperationalError("locked"))
        self.assertEqual(503, call.args[0])
        self.assertEqual("unavailable", call.args[1]["reason"])
        self.assertNotIn("credential_id", call.args[1])

    def test_movable_key_whose_move_failed_is_refused_without_the_id(self) -> None:
        module, handler = FakeModule(self.store), self.handler()
        self.enroll(module, handler)
        self.bind_to_password(self.password_hash)
        with patch.object(module, "rebind_password_bound_keys", side_effect=OSError("busy")):
            call = self.sign_in(module, handler)
        self.assertEqual(503, call.args[0])
        self.assertEqual("unavailable", call.args[1]["reason"])
        self.assertNotIn("credential_id", call.args[1])
        self.assertEqual(200, self.sign_in(module, handler).args[0])  # next time the key still works

    def test_key_of_another_handle_is_refused_without_the_id(self) -> None:
        module, handler = FakeModule(self.store), self.handler()
        self.enroll(module, handler)
        call = self.sign_in(module, handler, user_handle=b"someone-else")
        self.assertEqual("handle", call.args[1]["reason"])
        self.assertNotIn("credential_id", call.args[1])

    def test_answer_for_a_live_key_never_carries_an_id(self) -> None:
        import sso_settings

        for reason in ("disabled", "unavailable", "handle", "signature"):
            self.assertNotIn("credential_id", sso_settings.refusal_body(reason, "abc"), reason)
            self.assertTrue(sso_settings.refusal_body(reason)["message"], reason)
        self.assertEqual("abc", sso_settings.refusal_body("stale", "abc")["credential_id"])


class LazyStoreTests(PasskeyBindingCase):
    def test_no_store_yet_means_nothing_to_move(self) -> None:
        self.assertFalse(self.store.DB_PATH.exists())
        self.assertEqual(0, self.store.rebind_password_bound_keys(SECRET, {"a": "x"}, {"a": "1"}))


if __name__ == "__main__":
    unittest.main()
