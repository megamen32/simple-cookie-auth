"""Signed-in settings of the shared sign-in: own password change, one menu, the admin reset link.

Pure decisions of sso_settings are checked without I/O. The Handler is driven the way the
other tests drive it: object.__new__, a real form body, mocked socket writes.
"""
import hashlib
import http
import io
import os
import sys
import tempfile
import time
import unittest
import urllib.parse
from pathlib import Path
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import access_control
import cookie_auth
import login_limit
import passkeys
import sso_settings

ORIGIN = "https://auth.bezrabotnyi.com"
SITE = "one.bezrabotnyi.com"
OLD, NEW = "synthetic-old-password", "synthetic new password"
CSRF = "fixture-csrf-0123456789abcdef0123456789"


class RefusalBodyTests(unittest.TestCase):
    def test_every_reason_has_a_plain_message_and_only_a_dead_key_carries_its_id(self):
        for reason in sso_settings.REFUSALS:
            body = sso_settings.refusal_body(reason, "an-id")
            self.assertTrue(body["message"], reason)
            self.assertEqual(reason, body["reason"])
            self.assertEqual(reason in sso_settings.FORGET, "credential_id" in body, reason)
        self.assertNotIn("credential_id", sso_settings.refusal_body("unknown"))
        self.assertEqual(503, sso_settings.REFUSAL_STATUS["unavailable"])
        self.assertTrue(sso_settings.refusal_body("nonsense")["message"])


class PasswordFormTests(unittest.TestCase):
    def test_refusals(self):
        cases = [
            ("", NEW, NEW, "Введите текущий пароль."),
            (OLD, NEW, NEW + "x", "Новые пароли не совпадают."),
            (OLD, "short", "short", "от 12 до 1024"),
            (OLD, "x" * 1025, "x" * 1025, "от 12 до 1024"),
            (OLD, OLD, OLD, "должен отличаться"),
        ]
        for old, new, confirm, expected in cases:
            self.assertIn(expected, sso_settings.validate_password_change(old, new, confirm), expected)
        self.assertIsNone(sso_settings.validate_password_change(OLD, NEW, NEW))

    def test_spaces_are_part_of_the_password(self):
        padded = "  twelve ch  "  # 13 characters; stripped it would fall under the minimum
        self.assertIsNone(sso_settings.validate_password_change(OLD, padded, padded))
        with tempfile.TemporaryDirectory() as temp:
            db, pw = Path(temp) / "access.sqlite3", Path(temp) / "htpasswd"
            access_control.initialize(db, [], {"owner": "fixture"})
            pw.write_text("owner:" + sso_settings.apr1_hash(padded) + "\n")
            with patch.object(cookie_auth, "ACCESS_DB", str(db)), patch.object(cookie_auth, "HTPASSWD", str(pw)):
                self.assertTrue(cookie_auth.verify_password("owner", padded))
                self.assertFalse(cookie_auth.verify_password("owner", padded.strip()))
        self.assertNotIn(padded, sso_settings.apr1_hash(padded))


class PasswordFileTests(unittest.TestCase):
    def test_own_line_is_replaced_where_it_stands_and_other_lines_stay(self):
        content = "# comment\nfirst:$apr1$a$1\nowner:$apr1$b$2\nlast:$apr1$c$3\n"
        self.assertEqual(
            "# comment\nfirst:$apr1$a$1\nowner:$apr1$new$9\nlast:$apr1$c$3\n",
            sso_settings.htpasswd_with_new_password(content, "owner", "$apr1$new$9"),
        )

    def test_absent_user_is_appended(self):
        self.assertEqual(
            "first:$apr1$a$1\nowner:$apr1$new$9\n",
            sso_settings.htpasswd_with_new_password("first:$apr1$a$1\n", "owner", "$apr1$new$9"),
        )

    def test_hash_is_the_one_the_service_verifies(self):
        stored = sso_settings.apr1_hash(NEW)
        self.assertTrue(stored.startswith("$apr1$"))
        self.assertTrue(cookie_auth.verify_apr1(NEW, stored))
        self.assertFalse(cookie_auth.verify_apr1(OLD, stored))

    def test_write_in_place_rewrites_the_same_file_even_when_shorter(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "htpasswd")
            with open(path, "w") as handle:
                handle.write("x" * 500)
            inode = os.stat(path).st_ino  # the pod mounts this very file, a new file would stay unseen
            sso_settings.write_in_place(path, "owner:$apr1$1$2\n")
            with open(path) as handle:
                self.assertEqual("owner:$apr1$1$2\n", handle.read())
            self.assertEqual(inode, os.stat(path).st_ino)


class SyncNoteTests(unittest.TestCase):
    live = "roomhacker:$apr1$x$y\n"
    digest = hashlib.sha256(live.encode()).hexdigest()

    def test_receipt_of_this_file_means_synced_with_the_time(self):
        note = sso_settings.sync_note(self.live, f"{self.digest} 1800000000\n", 90000)
        self.assertIn("синхронизирована в ", note)
        self.assertNotIn("НЕ", note)

    def test_the_time_is_the_owners_clock_though_the_pod_runs_in_utc(self):
        # 1798662141 is 23:22:21 in Moscow and 20:22:21 on the pod's UTC clock.
        self.addCleanup(time.tzset)
        self.addCleanup(os.environ.pop, "TZ", None)
        os.environ["TZ"] = "UTC"
        time.tzset()
        note = sso_settings.sync_note(self.live, f"{self.digest} 1798662141\n", 90000)
        self.assertIn("синхронизирована в 23:22", note)

    def test_no_receipt_yet_means_updating_and_a_stopped_copy_is_named(self):
        self.assertIn("обновляется (около минуты)", sso_settings.sync_note(self.live, "", 30, password_changed=True))
        self.assertEqual("", sso_settings.sync_note(self.live, "", 90000))  # no spare copy here at all
        failed = sso_settings.sync_note(self.live, "old 1800000000", 90000)
        self.assertIn("НЕ обновлена", failed)
        self.assertIn("server-44", failed)
        self.assertIn("обновляется (около минуты)", sso_settings.sync_note(self.live, "old 1800000000", 30, password_changed=True))
        self.assertEqual("", sso_settings.sync_note(self.live, "", 30))
        self.assertEqual("", sso_settings.sync_note(self.live, "old 1800000000", 30))

    def test_receipt_of_another_file_version_means_failed(self):
        self.assertIn("НЕ обновлена", sso_settings.sync_note(self.live, "stale 1800000000", 90000))


class PasswordPolicyTests(unittest.TestCase):
    def test_newline_and_overlong_passwords_are_refused_before_any_hash(self):
        self.assertIn("перевод строки", sso_settings.validate_password_change("old" * 4, "good" * 4 + "\n", "good" * 4 + "\n"))
        self.assertIn("256", sso_settings.validate_password_change("old" * 4, "x" * 300, "x" * 300))
        self.assertIn("перевод строки", sso_settings.validate_password_change("old" * 4, "good" * 4 + "\r", "good" * 4 + "\r"))
        self.assertIsNone(sso_settings.validate_password_change("old" * 4, "x" * 250, "x" * 250))


class MenuAndPageTests(unittest.TestCase):
    def test_one_menu_with_the_admin_link_only_for_the_admin(self):
        user_menu = sso_settings.menu_html("/settings", False)
        self.assertIn('href="/settings" aria-current="page"', user_menu)
        self.assertIn('href="/passkeys"', user_menu)
        self.assertNotIn('href="/admin"', user_menu)
        self.assertIn('href="/admin"', sso_settings.menu_html("", True))

    def test_settings_page_escapes_and_links_to_keys_only_in_the_menu(self):
        page = sso_settings.settings_page(
            username="ro<ot>", is_admin=False, csrf="c", csrf_cookie_name="n",
            message="<b>no</b>", legacy=True, sync="<i>no</i>",
        )
        self.assertIn("ro&lt;ot&gt;", page)
        self.assertNotIn("<b>no</b>", page)
        self.assertNotIn("<i>no</i>", page)
        self.assertIn('<p class="sync">', page)
        for needle in ('action="/settings"', 'name="action" value="password"', 'name="old_password"',
                       'name="new_password"', 'name="new_password_confirm"', 'autocomplete="current-password"',
                       'href="/passkeys"'):
            self.assertIn(needle, page)
        self.assertEqual(1, page.count('href="/passkeys"'))
        self.assertNotIn("<h2>Ключи входа</h2>", page)
        self.assertNotIn("Добавить ключ", page)
        self.assertNotIn("Мои ключи", page)
        for managed in (dict(username="u", is_admin=False, csrf="c", csrf_cookie_name="n", sync="spare copy"),
                        dict(username="u", is_admin=False, csrf="c", csrf_cookie_name="n", legacy=True, sync="")):
            self.assertNotIn('<p class="sync">', sso_settings.settings_page(**managed))


class ServiceCase(unittest.TestCase):
    """A real account store and password file, reached through the real Handler methods."""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db = Path(self.temp.name) / "access.sqlite3"
        self.htpasswd = Path(self.temp.name) / "htpasswd"
        self.htpasswd.write_text("owner:" + sso_settings.apr1_hash(OLD) + "\n")
        access_control.initialize(self.db, [SITE], {"owner": "fixture"})
        token, _ = access_control.create_invite(self.db, "managed", "Managed", [SITE])
        self.assertEqual("managed", access_control.consume_invite(self.db, token, OLD))
        for name, value in (
            ("ACCESS_DB", str(self.db)), ("HTPASSWD", str(self.htpasswd)),
            ("SYNC_RECEIPT", str(Path(self.temp.name) / "receipt")), ("read_secret", lambda: b"fixture-secret"),
            ("LOGIN_ATTEMPTS", login_limit.AttemptStore()),
        ):
            replacement = patch.object(cookie_auth, name, value)
            replacement.start()
            self.addCleanup(replacement.stop)
        # no key of these fixture accounts was ever registered: a checked move sees none
        store = patch.object(passkeys, "has_credentials", lambda username: False)
        store.start()
        self.addCleanup(store.stop)
        module = patch.object(cookie_auth, "passkeys_module", lambda: passkeys)
        module.start()
        self.addCleanup(module.stop)

    def works(self, user, password):
        return cookie_auth.authenticate_password(user, password) == user

    def form(self, path, fields, *, user):
        body = urllib.parse.urlencode({"csrf": CSRF, "csrf_cookie_name": cookie_auth.CSRF_COOKIE, **fields}).encode()
        result = object.__new__(cookie_auth.Handler)
        result.path, result.rfile, result.wfile = path, io.BytesIO(body), io.BytesIO()
        result.headers = http.client.HTTPMessage()
        for name, value in (("Origin", ORIGIN), ("Content-Type", "application/x-www-form-urlencoded"),
                            ("Content-Length", str(len(body))), ("Cookie", f"{cookie_auth.CSRF_COOKIE}={CSRF}")):
            result.headers[name] = value
        result.client_address = ("192.0.2.1", 4321)
        result.current_user = lambda: user
        result._csrf_value = lambda: "next-csrf"
        for name in ("send_response", "send_header", "end_headers", "_security_headers"):
            setattr(result, name, Mock())
        return result

    def post(self, path, fields, *, user):
        result = self.form(path, fields, user=user)
        result.do_POST()
        return result.send_response.call_args.args[0], result.wfile.getvalue().decode()

    def password_form(self, old, new, confirm=None):
        return {"action": "password", "old_password": old, "new_password": new,
                "new_password_confirm": new if confirm is None else confirm}


class OwnPasswordChangeTests(ServiceCase):
    def test_a_password_does_not_change_while_a_key_of_the_account_could_not_be_checked(self):
        # a key bound to the old password would be stranded by the change: refuse until checked
        with patch.object(cookie_auth, "PASSKEYS_ENABLED", True), \
                patch.object(cookie_auth, "passkeys_module", lambda: None):
            status, page = self.post("/settings", self.password_form(OLD, NEW), user="managed")
        self.assertEqual(503, status)
        self.assertIn("Ничего не изменено", page)
        self.assertTrue(self.works("managed", OLD))

    def test_with_passkey_support_off_the_password_changes_without_a_key_check(self):
        with patch.object(cookie_auth, "PASSKEYS_ENABLED", False), \
                patch.object(cookie_auth, "passkeys_module", lambda: None):
            status, page = self.post("/settings", self.password_form(OLD, NEW), user="managed")
        self.assertEqual(200, status)
        self.assertTrue(self.works("managed", NEW))

    def test_a_key_still_bound_to_the_password_blocks_the_change_until_the_store_answers(self):
        with patch.object(cookie_auth, "PASSKEYS_ENABLED", True), \
                patch.object(passkeys, "has_credentials", lambda username: True), \
                patch.object(passkeys, "rebind_password_bound_keys", Mock(side_effect=RuntimeError("locked"))) as move:
            status, page = self.post("/settings", self.password_form(OLD, NEW), user="managed")
        self.assertEqual(503, status)
        self.assertIn("Ничего не изменено", page)
        self.assertTrue(self.works("managed", OLD))
        move.assert_called_once()

    def test_the_key_move_runs_before_the_password_is_replaced(self):
        with patch.object(cookie_auth, "PASSKEYS_ENABLED", True), \
                patch.object(passkeys, "has_credentials", lambda username: True), \
                patch.object(passkeys, "rebind_password_bound_keys", Mock(return_value=1)) as move:
            status, _ = self.post("/settings", self.password_form(OLD, NEW), user="managed")
        self.assertEqual(200, status)
        move.assert_called_once()
        self.assertTrue(self.works("managed", NEW))

    def test_managed_user_changes_own_password_and_the_old_one_stops_working(self):
        status, page = self.post("/settings", self.password_form(OLD, NEW), user="managed")
        self.assertEqual(200, status)
        self.assertIn("Пароль изменён. Ключи входа продолжают работать.", page)
        self.assertTrue(self.works("managed", NEW))
        self.assertFalse(self.works("managed", OLD))
        self.assertTrue(self.works("owner", OLD))  # the owner's password file is not touched

    def test_spare_copy_is_pending_only_in_the_successful_legacy_password_change_response(self):
        pending = "Копия пароля на запасном узле обновляется"
        settings = self.form("/settings", {}, user="owner")
        settings.do_GET()
        self.assertEqual(200, settings.send_response.call_args.args[0])
        self.assertNotIn(pending, settings.wfile.getvalue().decode())
        status, page = self.post("/settings", self.password_form("not-the-password", NEW), user="owner")
        self.assertEqual(400, status)
        self.assertNotIn(pending, page)
        status, page = self.post("/settings", self.password_form(OLD, NEW), user="owner")
        self.assertEqual(200, status)
        self.assertIn(pending, page)

    def test_wrong_current_password_changes_nothing(self):
        status, page = self.post("/settings", self.password_form("not-the-password", NEW), user="managed")
        self.assertEqual(400, status)
        self.assertIn("Текущий пароль неверен.", page)
        self.assertTrue(self.works("managed", OLD))
        self.assertFalse(self.works("managed", NEW))

    def test_weak_new_password_is_refused_before_the_store_is_read(self):
        status, page = self.post("/settings", self.password_form(OLD, "short"), user="managed")
        self.assertEqual(400, status)
        self.assertIn("от 12 до 1024 символов", page)
        self.assertTrue(self.works("managed", OLD))

    def test_a_reset_link_does_not_consume_while_a_key_of_the_account_is_unchecked(self):
        token, _ = access_control.issue_reset_invite(self.db, "managed")
        store = patch.object(passkeys, "has_credentials", lambda username: True)
        move = patch.object(passkeys, "rebind_password_bound_keys", Mock(side_effect=RuntimeError("locked")))
        with patch.object(cookie_auth, "PASSKEYS_ENABLED", True), store, move:
            status, page = self.post("/invite", {"token": token, "password": NEW, "password_confirm": NEW}, user=None)
        self.assertEqual(503, status)
        self.assertTrue(self.works("managed", OLD))
        status, page = self.post("/invite", {"token": token, "password": NEW, "password_confirm": NEW}, user=None)
        self.assertEqual(200, status)
        self.assertTrue(self.works("managed", NEW))

    def test_owner_changes_password_in_the_mounted_file_itself(self):
        inode = os.stat(self.htpasswd).st_ino
        status, page = self.post("/settings", self.password_form(OLD, NEW), user="owner")
        self.assertEqual(200, status)
        self.assertIn("Пароль изменён.", page)
        self.assertIn("обновляется (около минуты)", page)
        self.assertEqual(inode, os.stat(self.htpasswd).st_ino)
        self.assertTrue(self.works("owner", NEW))
        self.assertFalse(self.works("owner", OLD))

    def test_unwritable_password_file_changes_nothing(self):
        with patch.object(sso_settings, "write_in_place", side_effect=OSError("read-only")):
            status, page = self.post("/settings", self.password_form(OLD, NEW), user="owner")
        self.assertEqual(400, status)
        self.assertIn("Ничего не изменено.", page)
        self.assertTrue(self.works("owner", OLD))

    def test_without_a_sign_in_or_a_forged_form_nothing_changes(self):
        status, _ = self.post("/settings", self.password_form(OLD, NEW), user=None)
        self.assertEqual(403, status)
        forged = self.form("/settings", {"csrf": "forged", **self.password_form(OLD, NEW)}, user="managed")
        forged.do_POST()
        self.assertEqual(403, forged.send_response.call_args.args[0])
        self.assertTrue(self.works("managed", OLD))
        self.assertFalse(self.works("managed", NEW))


class SignedInPagesTests(ServiceCase):
    def page(self, method, user, *args):
        result = self.form("/passkeys", {}, user=user)
        result._send_html = Mock()
        with patch.object(cookie_auth, "passkeys_module", return_value=None):
            getattr(result, method)(*args)
        return result

    def test_every_signed_in_page_carries_the_menu(self):
        for method, args in (("_passkeys_page", ()), ("_login_page", ("https://fixture.bezrabotnyi.com/",)),
                             ("_settings_page", ())):
            page = self.page(method, "owner", *args)._send_html.call_args.args[0]
            self.assertIn('class="sso-menu"', page, method)

    def test_signed_in_login_page_says_who_and_links_settings_and_keys(self):
        page = self.page("_login_page", "managed", "https://fixture.bezrabotnyi.com/")._send_html.call_args.args[0]
        self.assertIn("Вы вошли как <strong>managed</strong>", page)
        self.assertIn('href="/settings"', page)
        self.assertNotIn('href="/admin"', page)

    def test_settings_without_a_sign_in_sends_to_the_login_page(self):
        result = self.page("_settings_page", None)
        self.assertEqual(302, result.send_response.call_args.args[0])
        result.send_header.assert_any_call("Location", "/login?rd=%2Fsettings")

    def test_admin_page_links_to_keys_and_password_and_offers_reset_only_for_active_managed_accounts(self):
        page = self.page("_admin_page", "owner")._send_html.call_args.args[0]
        for needle in ('href="/settings"', 'href="/passkeys"', 'name="action" value="reset"',
                       'name="username" value="managed"'):
            self.assertIn(needle, page)
        self.assertNotIn('name="username" value="owner"', page)
        self.assertNotIn("__CSRF__", page)  # the cards are inserted before the tokens are filled in
        self.assertNotIn("__CSRF_NAME__", page)
        access_control.update_user(self.db, "managed", [SITE], "disabled")
        page = self.page("_admin_page", "owner")._send_html.call_args.args[0]
        self.assertNotIn('value="reset"', page)

    def test_admin_creates_a_one_time_reset_link_by_the_button(self):
        status, page = self.post("/admin", {"action": "reset", "username": "managed"}, user="owner")
        self.assertEqual(200, status)
        self.assertIn("Ссылка для нового пароля создана.", page)
        token = urllib.parse.unquote(page.split("invite#token=")[1].split('"')[0])
        self.assertTrue(access_control.invite_info(self.db, token))
        self.assertEqual("managed", access_control.consume_invite(self.db, token, NEW))
        self.assertTrue(self.works("managed", NEW))
        status, _ = self.post("/admin", {"action": "reset", "username": "managed"}, user="managed")
        self.assertEqual(403, status)
        status, page = self.post("/admin", {"action": "reset", "username": "owner"}, user="owner")
        self.assertEqual(400, status)
        self.assertIn("только обычной учётной записи", page)


class KeySafetyTests(ServiceCase):
    """Only a confirmed dead key is named for forgetting; an unreadable store answers 'unavailable'."""

    def setUp(self) -> None:
        super().setUp()
        enabled = patch.object(cookie_auth, "PASSKEYS_ENABLED", True)
        enabled.start()
        self.addCleanup(enabled.stop)

    def test_a_write_is_safe_when_the_account_has_no_keys_or_is_absent(self):
        module = Mock()
        module.has_credentials = Mock(return_value=False)
        self.assertTrue(cookie_auth.movable_keys_moved(module, "managed"))
        module.has_credentials.assert_called_once_with("managed")
        self.assertTrue(cookie_auth.movable_keys_moved(Mock(), "nobody"))

    def test_keys_must_be_moved_before_a_write_and_a_failed_move_refuses_it(self):
        module = Mock()
        module.has_credentials = Mock(return_value=True)
        module.rebind_password_bound_keys = Mock(return_value=1)
        self.assertTrue(cookie_auth.movable_keys_moved(module, "managed"))
        self.assertEqual("managed", list(module.rebind_password_bound_keys.call_args.args[1])[0])
        module.rebind_password_bound_keys = Mock(side_effect=RuntimeError("busy"))
        self.assertFalse(cookie_auth.movable_keys_moved(module, "managed"))

    def test_an_unreadable_password_file_never_lets_a_write_through(self):
        module = Mock()
        module.has_credentials = Mock(return_value=True)
        with patch.object(cookie_auth, "read_users", Mock(return_value={})):
            self.assertFalse(cookie_auth.movable_keys_moved(module, "managed"))

    def test_only_a_confirmed_dead_key_is_named_for_forgetting(self):
        module = Mock()
        module.password_generation = Mock(return_value=b"generation-of-the-current-password")
        self.assertEqual("stale", cookie_auth.passkey_refusal_reason(module, "managed", b"another-generation", confirmed=True))
        self.assertEqual("unavailable", cookie_auth.passkey_refusal_reason(module, "managed", b"another-generation", confirmed=False))
        self.assertEqual(
            "unavailable",
            cookie_auth.passkey_refusal_reason(module, "managed", b"generation-of-the-current-password", confirmed=True),
        )

    def test_an_unreadable_store_or_account_is_never_a_dead_key(self):
        module = Mock()
        with patch.object(cookie_auth, "read_users", Mock(return_value={})):
            self.assertEqual("unavailable", cookie_auth.passkey_refusal_reason(module, "managed", b"any", confirmed=True))
        access_control.update_user(self.db, "managed", [SITE], "disabled")
        self.assertEqual("disabled", cookie_auth.passkey_refusal_reason(module, "managed", b"any", confirmed=True))


class ResetLinkTests(ServiceCase):
    def test_old_unused_links_of_the_user_stop_working_and_other_users_keep_theirs(self):
        newcomer, _ = access_control.create_invite(self.db, "newcomer", "New", [SITE])
        first, _ = access_control.issue_reset_invite(self.db, "managed")
        second, _ = access_control.issue_reset_invite(self.db, "managed")
        self.assertIsNone(access_control.invite_info(self.db, first))
        self.assertIsNotNone(access_control.invite_info(self.db, newcomer))
        self.assertEqual("managed", access_control.consume_invite(self.db, second, NEW))
        self.assertIsNone(access_control.invite_info(self.db, second))  # one time

    def test_owner_disabled_and_unknown_accounts_get_no_link(self):
        access_control.update_user(self.db, "managed", [SITE], "disabled")
        for username in ("owner", "managed", "nobody", "newcomer"):
            with self.assertRaises(ValueError, msg=username):
                access_control.issue_reset_invite(self.db, username)


if __name__ == "__main__":
    unittest.main()
