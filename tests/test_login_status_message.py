"""Offline login presentation tests; no authenticator or network calls."""
import json
import shutil
import subprocess
import unittest
from unittest.mock import Mock, patch

import cookie_auth


@unittest.skipUnless(shutil.which("node"), "Node required for rendered login script")
class LoginStatusMessageTests(unittest.TestCase):
    def setUp(self):
        handler = object.__new__(cookie_auth.Handler)
        handler._csrf_value = lambda: "fixture-csrf"
        handler.current_user = lambda: None
        handler._send_html = Mock()
        with patch.object(cookie_auth, "passkeys_module", return_value=None):
            handler._login_page("https://fixture.bezrabotnyi.com/")
        page = handler._send_html.call_args.args[0]
        self.submit_script = page[
            page.index("const loginForm=document.querySelector('.login-form');"):
            page.index("function fromB64url(v)")
        ]

    def run_submit(self, code, body=None, broken_json=False):
        fixture = json.dumps({"code": code, "body": body, "broken": broken_json})
        setup = """
const fixture = """ + fixture + """;
let submitted, jsonCalls=0, redirects=[];
const submit={disabled:false}, password={value:'synthetic-fixture',focus(){}};
const status={textContent:''};
const form={action:'/fixture',querySelector(){return submit;},
            addEventListener(_event,handler){submitted=handler;}};
globalThis.document={querySelector(){return form;},
  getElementById(id){return id==='password'?password:status;}};
globalThis.FormData=class {constructor(){}};
globalThis.URLSearchParams=class {constructor(){}};
globalThis.fetch=async()=>({
 status:fixture.code,ok:fixture.code>=200&&fixture.code<300,
 async json(){jsonCalls++; if(fixture.broken)throw new Error('fixture HTML'); return fixture.body;}
});
globalThis.location={assign(value){redirects.push(value);}};
globalThis.redirectWithLoginFragment=value=>value;
"""
        finish = """
(async()=>{
 await submitted({preventDefault(){}});
 console.log(JSON.stringify({message:status.textContent,jsonCalls,redirects,disabled:submit.disabled}));
})().catch(error=>{console.error(error);process.exit(1);});
"""
        outcome = subprocess.run(
            ["node", "-e", setup + self.submit_script + finish],
            check=True, capture_output=True, text=True, timeout=5,
        )
        return json.loads(outcome.stdout)

    def test_rate_limited_html_and_json_have_the_same_safe_message(self):
        for result in (self.run_submit(429, broken_json=True),
                       self.run_submit(429, {"error": "fixture"})):
            self.assertEqual(result["message"], "Слишком много попыток. Повторите через 15 мин. или войдите с ключом.")
            self.assertEqual(result["redirects"], [])
            self.assertFalse(result["disabled"])

    def test_server_pause_names_its_own_wait(self):
        result = self.run_submit(429, {"error": "too many attempts", "retry_after": 300})
        self.assertEqual(result["message"], "Слишком много попыток. Повторите через 5 мин. или войдите с ключом.")
        self.assertEqual(result["redirects"], [])

    def test_invalid_credentials_stay_generic(self):
        result = self.run_submit(401, {"ok": False})
        self.assertEqual(result["message"], "Неверный логин или пароль.")
        self.assertEqual(result["redirects"], [])
        self.assertFalse(result["disabled"])

    def test_other_error_is_not_mislabeled_as_rate_limited(self):
        result = self.run_submit(503, broken_json=True)
        self.assertEqual(result["message"], "Не удалось выполнить вход. Обновите страницу.")
        self.assertEqual(result["redirects"], [])
        self.assertFalse(result["disabled"])

    def test_successful_response_keeps_redirect(self):
        result = self.run_submit(200, {"ok": True, "redirect": "https://fixture.bezrabotnyi.com/"})
        self.assertEqual(result["redirects"], ["https://fixture.bezrabotnyi.com/"])
        self.assertFalse(result["disabled"])
