"""Synthetic tests for the root-operated managed-account password change CLI."""
import contextlib
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import access_control


class ManagedPasswordTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db = Path(self.temp.name) / "access.sqlite3"
        self.site = "one.bezrabotnyi.com"
        self.old = "synthetic-old-password"
        self.new = "synthetic-new-password"
        access_control.initialize(self.db, [self.site], {"legacy": "fixture"})
        token, _ = access_control.create_invite(self.db, "managed", "Managed", [self.site])
        self.assertEqual(access_control.consume_invite(self.db, token, self.old), "managed")

    def verify(self, password):
        row = access_control.get_user(self.db, "managed")
        return access_control.verify_password(password, row["password_salt"], row["password_hash"])

    def test_change_keeps_account_status_scope_and_role_and_rotates_salt(self):
        before = access_control.get_user(self.db, "managed")
        access_control.change_managed_password(self.db, "managed", self.new, "a memory cue")
        after = access_control.get_user(self.db, "managed")
        self.assertTrue(self.verify(self.new))
        self.assertFalse(self.verify(self.old))
        self.assertNotEqual(before["password_salt"], after["password_salt"])
        for field in ("username", "status", "legacy", "is_admin", "created_at"):
            self.assertEqual(before[field], after[field])
        self.assertTrue(access_control.can_access(self.db, "managed", self.site))
        self.assertEqual(access_control.list_password_hints(self.db), {"managed": "a memory cue"})
        self.assertTrue(all("password_hint" not in row for row in access_control.list_users(self.db)))
        access_control.change_managed_password(self.db, "managed", self.old)
        self.assertEqual(access_control.list_password_hints(self.db), {})

    def test_hint_containing_actual_password_rejected_atomically(self):
        self.assertEqual(access_control.list_password_hints(self.db), {})
        with self.assertRaises(ValueError) as error:
            access_control.change_managed_password(self.db, "managed", self.new, "remember " + self.new.upper())
        self.assertNotIn(self.new, str(error.exception))
        self.assertTrue(self.verify(self.old))
        self.assertEqual(access_control.list_password_hints(self.db), {})

    def test_legacy_pending_disabled_and_unknown_accounts_not_changed(self):
        access_control.create_invite(self.db, "pending", "Pending", [])
        for username in ("legacy", "pending", "unknown"):
            with self.assertRaises(ValueError):
                access_control.change_managed_password(self.db, username, self.new)
        access_control.update_user(self.db, "managed", [self.site], "disabled")
        with self.assertRaises(ValueError):
            access_control.change_managed_password(self.db, "managed", self.new)
        self.assertTrue(self.verify(self.old))
        self.assertEqual(access_control.get_user(self.db, "managed")["status"], "disabled")

    def test_cli_requires_root_and_tty_before_prompt(self):
        arguments = ["change-password", "--database", str(self.db), "managed"]
        for uid, tty in ((1000, True), (0, False)):
            with patch.object(access_control.os, "geteuid", return_value=uid), \
                    patch.object(access_control.sys.stdin, "isatty", return_value=tty), \
                    patch.object(access_control.getpass, "getpass") as prompt, \
                    contextlib.redirect_stderr(io.StringIO()):
                self.assertNotEqual(access_control.main(arguments), 0)
                prompt.assert_not_called()
        self.assertTrue(self.verify(self.old))

    def test_echo_fallback_is_refused_and_missing_database_not_created(self):
        arguments = ["change-password", "--database", str(self.db), "managed"]
        with patch.object(access_control.os, "geteuid", return_value=0), \
                patch.object(access_control.sys.stdin, "isatty", return_value=True), \
                patch.object(access_control.getpass, "getpass", side_effect=access_control.getpass.GetPassWarning), \
                contextlib.redirect_stderr(io.StringIO()):
            self.assertNotEqual(access_control.main(arguments), 0)
        self.assertTrue(self.verify(self.old))
        missing = self.db.with_name("missing.sqlite3")
        with self.assertRaises(ValueError):
            access_control.change_managed_password(missing, "managed", self.new)
        self.assertFalse(missing.exists())

    def test_malformed_cli_arguments_do_not_echo_mistaken_secret(self):
        mistaken = "synthetic-argument-mistaken-for-password"
        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            with self.assertRaises(SystemExit) as failure:
                access_control.main(["change-password", "--database", str(self.db), "managed", mistaken])
        self.assertNotEqual(failure.exception.code, 0)
        self.assertNotIn(mistaken, output.getvalue())

    def test_cli_interactive_confirmation_and_no_secret_output(self):
        arguments = ["change-password", "--database", str(self.db), "managed"]
        for prompts, expected in (((self.new, self.old), False),
                                  ((self.new, self.new, "my cue"), True)):
            output = io.StringIO()
            with patch.object(access_control.os, "geteuid", return_value=0), \
                    patch.object(access_control.sys.stdin, "isatty", return_value=True), \
                    patch.object(access_control.getpass, "getpass", side_effect=prompts), \
                    contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
                self.assertEqual(access_control.main(arguments) == 0, expected)
            self.assertNotIn(self.old, output.getvalue())
            self.assertNotIn(self.new, output.getvalue())
        self.assertTrue(self.verify(self.new))

    def test_hint_visible_only_on_admin_page_and_html_escaped(self):
        import cookie_auth

        access_control.change_managed_password(self.db, "managed", self.new, "<not markup>")
        def handler(user):
            result = object.__new__(cookie_auth.Handler)
            result.current_user = lambda: user
            result._csrf_value = lambda: "fixture-csrf"
            result._send_html = Mock()
            result.send_response = Mock()
            result.send_header = Mock()
            result._security_headers = Mock()
            result.end_headers = Mock()
            return result

        with patch.object(cookie_auth, "ACCESS_DB", str(self.db)), \
                patch.object(cookie_auth, "ADMIN_ENABLED", True):
            admin = handler("legacy")
            admin._admin_page()
            page = admin._send_html.call_args.args[0]
            self.assertIn("&lt;not markup&gt;", page)
            self.assertNotIn("<not markup>", page)
            self.assertNotIn(self.new, page)
            for user in (None, "managed"):
                visitor = handler(user)
                with patch.object(access_control, "list_password_hints", wraps=access_control.list_password_hints) as read:
                    visitor._admin_page()
                    read.assert_not_called()
                visitor._send_html.assert_not_called()

    def test_cli_shows_only_named_hint_to_local_administrator(self):
        access_control.change_managed_password(self.db, "managed", self.new, "my authored cue")
        arguments = ["show-password-hint", "--database", str(self.db), "managed"]
        for uid, tty in ((1000, True), (0, False)):
            output = io.StringIO()
            with patch.object(access_control.os, "geteuid", return_value=uid), \
                    patch.object(access_control.sys.stdin, "isatty", return_value=tty), \
                    patch.object(access_control, "read_password_hint") as read, \
                    contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
                self.assertNotEqual(access_control.main(arguments), 0)
                read.assert_not_called()
            self.assertNotIn("my authored cue", output.getvalue())

        output = io.StringIO()
        with patch.object(access_control.os, "geteuid", return_value=0), \
                patch.object(access_control.sys.stdin, "isatty", return_value=True), \
                contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            self.assertEqual(access_control.main(arguments), 0)
        self.assertEqual(output.getvalue(), "my authored cue\n")
        self.assertNotIn(self.new, output.getvalue())
        access_control.update_user(self.db, "managed", [self.site], "disabled")
        with self.assertRaises(ValueError):
            access_control.read_password_hint(self.db, "managed")

    def test_vanished_database_is_not_recreated_at_sqlite_open(self):
        import sqlite3

        original_digest = access_control.password_digest

        def remove_database_after_validation(password):
            self.db.unlink()
            return original_digest(password)

        with patch.object(access_control, "password_digest", side_effect=remove_database_after_validation):
            with self.assertRaises(sqlite3.OperationalError):
                access_control.change_managed_password(self.db, "managed", self.new)
        self.assertFalse(self.db.exists())

    def test_password_change_keeps_the_passkey_generation_and_the_existing_cookie(self):
        """Until 30.12.2026 the generation followed the password hash, so a password change
        locked every key out (the owner's Touch ID after sso-passwd). It now follows the account."""
        import cookie_auth
        import passkeys

        signing_secret = b"synthetic-only-signing-secret"
        with patch.object(cookie_auth, "read_secret", return_value=signing_secret):
            cookie = cookie_auth.make_token("managed")
            generation = passkeys.account_generation(signing_secret, "managed", "1700000000")
            access_control.change_managed_password(self.db, "managed", self.new)
            self.assertEqual(generation, passkeys.account_generation(signing_secret, "managed", "1700000000"))
            self.assertNotEqual(  # a password change moves nothing; only another account does
                generation, passkeys.password_generation(signing_secret, "managed", "any-hash"))
            self.assertEqual(cookie_auth.check_token(cookie), "managed")
