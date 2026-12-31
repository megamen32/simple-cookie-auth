import unittest

import sso_ui


class SharedFrameTests(unittest.TestCase):
    def test_frame_escapes_text_and_uses_one_role_appropriate_menu(self):
        for active, user, admin, current in (
            ("/admin", "qa<admin>", True, "/admin"),
            ("/settings", "qa<user>", False, "/settings"),
            ("/passkeys", "qa<user>", False, "/passkeys"),
            ("/login", "", False, "/login"),
            ("/invite", "", False, None),
        ):
            with self.subTest(active=active):
                page = sso_ui.frame(active, "<Title>", "<p>Body</p>", username=user, is_admin=admin)
                self.assertEqual(1, page.count("<style>"))
                self.assertIn(sso_ui.STYLESHEET, page)
                self.assertIn("<h1>&lt;Title&gt;</h1>", page)
                self.assertIn("<p>Body</p>", page)
                self.assertEqual(bool(user), 'href="/settings"' in page)
                self.assertEqual(admin, 'href="/admin"' in page)
                self.assertNotIn(user or "<Title>", page)
                if current:
                    self.assertIn(f'href="{current}" aria-current="page"', page)
                else:
                    self.assertNotIn(' aria-current="page"', page)

    def test_notices_distinguish_error_and_escape_text(self):
        self.assertEqual("", sso_ui.notice(""))
        self.assertIn("success-notice", sso_ui.notice("OK"))
        error = sso_ui.notice("<error>", error=True)
        self.assertIn("error-notice", error)
        self.assertIn("&lt;error&gt;", error)

    def test_keys_keep_names_dates_and_escape_technical_details(self):
        for label, last_used, name, last in (
            ("Mac · 10 ядер", 172800, "Mac", "03.01.1970"),
            ("Windows <Laptop>", 0, "Windows &lt;Laptop&gt;", "ещё не использован"),
            ("", 0, "Устройство", "ещё не использован"),
        ):
            with self.subTest(label=label):
                row = sso_ui.key_row({
                    "credential_id": b"synthetic", "label": label, "created_at": 86400,
                    "last_used_at": last_used, "logical_cores": 10, "user_agent": "<UA>",
                })
                visible, details = row.split('<details class="access-details key-details">')
                self.assertIn(f"<h3>{name}</h3>", visible)
                self.assertIn("Добавлен: 02.01.1970", visible)
                self.assertIn(f"Последний вход: {last}", visible)
                self.assertNotIn("10 ядер", visible)
                self.assertNotIn("UA", visible)
                self.assertIn("Логических ядер по данным браузера: 10", details)
                self.assertIn("&lt;UA&gt;", details)
