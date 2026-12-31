"""The sign-in page tells the device to forget a key only when the server names it as dead.

Runs the page's own script in Node with a fake authenticator; no network, no real key.
"""
import json
import shutil
import subprocess
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import cookie_auth

RP_ID = "auth.bezrabotnyi.com"


@unittest.skipUnless(shutil.which("node"), "Node required for rendered sign-in script")
class PasskeyRefusalPageTests(unittest.TestCase):
    def setUp(self):
        handler = object.__new__(cookie_auth.Handler)
        handler._csrf_value = lambda: "fixture-csrf"
        handler.current_user = lambda: None
        handler._send_html = Mock()
        module = SimpleNamespace(webauthn_api=Mock(return_value=object()))
        with patch.object(cookie_auth, "PASSKEYS_ENABLED", True), patch.dict(sys.modules, {"passkeys": module}):
            handler._login_page("https://fixture.bezrabotnyi.com/")
        page = handler._send_html.call_args.args[0]
        self.script = page[
            page.index("async function loginWithPasskey(){"):
            page.index("const pb=document.getElementById('passkey-login');")
        ]

    def sign_in(self, body=None, *, ok=False, broken_json=False, supports_forgetting=True):
        fixture = json.dumps({"ok": ok, "body": body, "broken": broken_json, "supports": supports_forgetting})
        setup = """
const fixture = """ + fixture + """;
const signalled=[], href=[], status={textContent:''}, button={disabled:false};
if(fixture.supports){globalThis.PublicKeyCredential={
  async signalUnknownCredential(arg){signalled.push(arg);}};}
else{globalThis.PublicKeyCredential={};}
globalThis.window={PublicKeyCredential:globalThis.PublicKeyCredential};
globalThis.document={getElementById(id){return id==='passkey-login'?button:status;}};
Object.defineProperty(globalThis,'navigator',{configurable:true,
  value:{credentials:{async get(){return {rawId:'key'};}}}});
globalThis.CSRF='fixture-csrf';globalThis.CSRF_COOKIE_NAME='fixture-name';globalThis.REDIRECT='/fixture';
globalThis.redirectWithLoginFragment=value=>value;
globalThis.location={set href(value){href.push(value);}};
globalThis.fromB64url=value=>value;globalThis.credentialToJSON=()=>'{}';
let call=0;
globalThis.fetch=async path=>{call++;
  if(call===1)return {ok:true,async json(){return {challenge:'c',rpId:'""" + RP_ID + """'};}};
  return {ok:fixture.ok,async json(){if(fixture.broken)throw new Error('fixture HTML');return fixture.body;}};};
"""
        finish = """
(async()=>{await loginWithPasskey();
 console.log(JSON.stringify({signalled,status:status.textContent,href,disabled:button.disabled}));
})().catch(error=>{console.error(error);process.exit(1);});
"""
        outcome = subprocess.run(
            ["node", "-e", setup + self.script + finish],
            check=True, capture_output=True, text=True, timeout=5,
        )
        return json.loads(outcome.stdout)

    def test_dead_key_is_forgotten_with_its_own_id_and_the_reason_is_shown(self):
        for reason in ("unknown", "stale"):
            body = {"reason": reason, "credential_id": "a-dead-key", "message": "Причина " + reason}
            result = self.sign_in(body)
            self.assertEqual([{"rpId": RP_ID, "credentialId": "a-dead-key"}], result["signalled"], reason)
            self.assertEqual("Причина " + reason, result["status"], reason)
            self.assertEqual([], result["href"], reason)
            self.assertFalse(result["disabled"], reason)

    def test_live_key_is_never_forgotten(self):
        for reason in ("disabled", "unavailable", "handle", "signature"):
            body = {"reason": reason, "message": "Причина " + reason}
            result = self.sign_in(body)
            self.assertEqual([], result["signalled"], reason)
            self.assertEqual("Причина " + reason, result["status"], reason)
            self.assertEqual([], result["href"], reason)
            self.assertFalse(result["disabled"], reason)

    def test_unreadable_answer_never_forgets_a_key(self):
        result = self.sign_in(broken_json=True)
        self.assertEqual([], result["signalled"])
        self.assertEqual("Не удалось войти по ключу", result["status"])

    def test_browser_without_the_signal_shows_the_reason_and_goes_on(self):
        result = self.sign_in(
            {"reason": "unknown", "credential_id": "a-dead-key", "message": "Ключ не зарегистрирован."},
            supports_forgetting=False,
        )
        self.assertEqual([], result["signalled"])
        self.assertEqual("Ключ не зарегистрирован.", result["status"])
        self.assertFalse(result["disabled"])

    def test_successful_sign_in_redirects(self):
        result = self.sign_in(ok=True)
        self.assertEqual([], result["signalled"])
        self.assertEqual(["/fixture"], result["href"])
        self.assertNotIn("Не удалось", result["status"])


if __name__ == "__main__":
    unittest.main()
