"""Login UI feature availability, with no network or authentication effects."""

import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import cookie_auth


class PasskeyLoginAvailabilityTests(unittest.TestCase):
    def render(self, *, enabled, api):
        handler = object.__new__(cookie_auth.Handler)
        handler.current_user = lambda: None
        handler._csrf_value = lambda: "synthetic-csrf"
        handler._send_html = Mock()
        fake_module = SimpleNamespace(webauthn_api=api)
        with patch.object(cookie_auth, "PASSKEYS_ENABLED", enabled), patch.dict(
            sys.modules, {"passkeys": fake_module}
        ):
            handler._login_page("https://example.test/")
        page = handler._send_html.call_args.args[0]
        self.assertIn('autocomplete="current-password"', page)
        return page

    def test_feature_enabled_and_api_available(self):
        api = Mock(return_value=object())
        page = self.render(enabled=True, api=api)
        self.assertIn('id="passkey-login"', page)
        self.assertIn('href="/passkeys"', page)
        api.assert_called_once_with()

    def test_feature_disabled(self):
        api = Mock(return_value=object())
        page = self.render(enabled=False, api=api)
        self.assertNotIn('id="passkey-login"', page)
        self.assertNotIn('href="/passkeys"', page)
        api.assert_not_called()

    def test_feature_enabled_but_api_unavailable(self):
        api = Mock(side_effect=ImportError("synthetic API unavailable"))
        page = self.render(enabled=True, api=api)
        self.assertNotIn('id="passkey-login"', page)
        self.assertNotIn('href="/passkeys"', page)
        api.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
