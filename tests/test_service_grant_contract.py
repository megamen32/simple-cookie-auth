"""Black-box contract for the proposed SSO service-grant verification boundary."""
import http.client
import hashlib
import hmac
import json
import os
import re
import socket
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from urllib.parse import urlencode


ROOT = Path(__file__).resolve().parents[1]


class ServiceGrantContract(unittest.TestCase):
    def test_unknown_service_credential_is_rejected(self):
        with tempfile.TemporaryDirectory(dir="/tmp/opencode") as directory:
            root = Path(directory)
            subprocess.run(["go", "build", "-o", str(root / "service-grants"), str(ROOT / "service-grants/main.go")], check=True)
            password_hash = subprocess.check_output(["openssl", "passwd", "-apr1", "-salt", "fixtures", "synthetic-password"], text=True).strip()
            (root / "users").write_text("owner:" + password_hash + "\n")
            (root / "secret").write_text("isolated-fixture-secret-only")
            (root / "receipt-key").write_bytes(b"synthetic-receipt-key-for-test-only-32bytes")
            (root / "sites.json").write_text("[]")
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                port = sock.getsockname()[1]
            env = dict(os.environ, GPTADMIN_COOKIE_AUTH_HOST="127.0.0.1",
                       GPTADMIN_COOKIE_AUTH_PORT=str(port),
                       GPTADMIN_COOKIE_AUTH_HTPASSWD=str(root / "users"),
                       GPTADMIN_COOKIE_AUTH_SECRET_FILE=str(root / "secret"),
                       GPTADMIN_COOKIE_AUTH_ACCESS_DB=str(root / "access.sqlite3"),
                       GPTADMIN_COOKIE_AUTH_SITE_CATALOG=str(root / "sites.json"),
                       SSO_SERVICE_GRANTS_CORE=str(root / "service-grants"),
                       SSO_SERVICE_GRANTS_FILE=str(root / "grants.json"),
                       SSO_SERVICE_GRANTS_AUDIT_MAX_BYTES="1048576",
                       SSO_SERVICE_GRANTS_STATE_MAX_BYTES="1048576",
                       SSO_SERVICE_GRANTS_TRUSTED_PEERS="127.0.0.1",
                       SSO_SERVICE_GRANTS_OWNER="owner")
            env["SSO_SERVICE_GRANTS_RECEIPT_KEY_FILE"] = str(root / "receipt-key")
            output = open(root / "server.log", "ab")   # no credential may reach the captured server output
            process = subprocess.Popen(["python3", str(ROOT / "cookie_auth.py")],
                                       cwd=ROOT, env=env, stdout=output,
                                       stderr=output)
            try:
                for _ in range(100):
                    try:
                        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=1)
                        conn.request("POST", "/service-grants/verify", body='{"audience":"https://agent.bezrabotnyi.com","method":"GET","path":"/api/rag/qdrant-ready"}',
                                     headers={"Authorization": "Bearer synthetic-invalid",
                                              "Content-Type": "application/json"})
                        response = conn.getresponse()
                        response.read()
                        self.assertEqual(401, response.status)
                        break
                    except (ConnectionRefusedError, ConnectionResetError):
                        if process.poll() is not None:
                            self.fail("isolated SSO failed to start")
                        time.sleep(0.05)
                else:
                    self.fail("isolated SSO did not start")
                def call(method, path, body=None, headers=None):
                    c = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
                    c.request(method, path, body=body, headers=headers or {})
                    r = c.getresponse(); result = (r.status, r.getheaders(), r.read()); c.close()
                    return result
                status, headers, body = call("GET", "/login")
                self.assertEqual(200, status)
                csrf = re.search(rb'name="csrf" value="([^"]+)"', body)
                csrf_name = re.search(rb'name="csrf_cookie_name" value="([^"]+)"', body)
                self.assertIsNotNone(csrf); self.assertIsNotNone(csrf_name)
                cookie = next(v.split(";", 1)[0] for k, v in headers if k.lower() == "set-cookie" and v.startswith(csrf_name.group(1).decode()+"="))
                form = urlencode({"username":"owner", "password":"synthetic-password", "rd":"/", "csrf":csrf.group(1).decode(), "csrf_cookie_name":csrf_name.group(1).decode()})
                status, headers, _ = call("POST", "/login", form, {"Origin":"https://auth.bezrabotnyi.com", "Content-Type":"application/x-www-form-urlencoded", "Cookie":cookie})
                self.assertEqual(302, status)
                owner = next(v.split(";", 1)[0] for k, v in headers if k.lower() == "set-cookie" and v.startswith("gptadmin_auth="))
                status, headers, body = call("GET", "/admin", headers={"Cookie":owner})
                self.assertEqual(200, status)
                csrf = re.search(rb'name="csrf" value="([^"]+)"', body).group(1).decode()
                csrf_name = re.search(rb'name="csrf_cookie_name" value="([^"]+)"', body).group(1).decode()
                csrf_cookie = next(v.split(";", 1)[0] for k,v in headers if k.lower()=="set-cookie" and v.startswith(csrf_name+"="))
                owner_headers = {"Cookie":owner+"; "+csrf_cookie, "Origin":"https://auth.bezrabotnyi.com", "Content-Type":"application/json", "X-CSRF-Cookie-Name":csrf_name, "X-CSRF-Token":csrf}
                self.assertEqual(400, call("POST", "/service-grants/issue", json.dumps({"subject":"service:untracked", "approve":True}), owner_headers)[0])
                lost_request = {"subject":"service:lost", "approve":True, "operation_id":"synthetic-operation-lost"}
                status, _, body = call("POST", "/service-grants/issue", json.dumps(lost_request), owner_headers)
                self.assertEqual(201, status)
                lost_grant = json.loads(body)
                lost_id = lost_grant["grant_id"]
                self.assertEqual(401, call("POST", "/service-grants/verify", json.dumps({"audience":"https://agent.bezrabotnyi.com","method":"GET","path":"/api/rag/qdrant-ready"}), {"Authorization":"Bearer "+lost_grant["token"],"Content-Type":"application/json"})[0], 'grant must remain inactive until vault save is confirmed')
                status, _, _ = call("POST", "/service-grants/issue", json.dumps(lost_request), owner_headers)
                self.assertEqual(409, status)
                self.assertEqual(409, call("POST", "/service-grants/issue", json.dumps({**lost_request, "subject":"service:other"}), owner_headers)[0])
                process.terminate(); process.wait(timeout=5)
                process = subprocess.Popen(["python3", str(ROOT / "cookie_auth.py")], cwd=ROOT, env=env, stdout=output, stderr=output)
                for _ in range(100):
                    try:
                        status, _, body = call("POST", "/service-grants/reconcile", json.dumps({"operation_id":"synthetic-operation-lost", "approve":True}), owner_headers)
                        break
                    except (ConnectionRefusedError, ConnectionResetError):
                        time.sleep(0.05)
                else:
                    self.fail("isolated SSO did not restart after lost issuance response")
                self.assertEqual(200, status); self.assertEqual(lost_id, json.loads(body)["grant_id"])
                self.assertEqual(200, call("POST", "/service-grants/revoke", json.dumps({"grant_id":lost_id, "approve":True}), owner_headers)[0])
                self.assertEqual(200, call("POST", "/service-grants/revoke", json.dumps({"grant_id":lost_id, "approve":True}), owner_headers)[0])
                self.assertEqual(409, call("POST", "/service-grants/issue", json.dumps(lost_request), owner_headers)[0])
                status, _, body = call("POST", "/service-grants/reconcile", json.dumps({"operation_id":"synthetic-operation-lost", "approve":True}), owner_headers)
                self.assertEqual(200, status); self.assertTrue(json.loads(body)["revoked"])
                self.assertEqual(400, call("POST", "/service-grants/activate", json.dumps({"operation_id":"synthetic-operation-lost", "approve":True}), owner_headers)[0])
                status, _, body = call("POST", "/service-grants/issue", json.dumps({"subject":"service:staged","approve":True,"operation_id":"synthetic-activation"}), owner_headers)
                self.assertEqual(201,status); staged=json.loads(body)
                staged_scope={"audience":"https://agent.bezrabotnyi.com","method":"GET","path":"/api/rag/qdrant-ready"}
                staged_auth={"Authorization":"Bearer "+staged['token'],"Content-Type":"application/json"}
                self.assertEqual(401,call("POST","/service-grants/verify",json.dumps(staged_scope),staged_auth)[0])
                self.assertEqual(400,call("POST","/service-grants/activate",json.dumps({"operation_id":"synthetic-activation","approve":True}),owner_headers)[0], 'owner approval alone is not proof of durable vault save')
                self.assertEqual(401,call("POST","/service-grants/verify",json.dumps(staged_scope),staged_auth)[0])
                commitment=hashlib.sha256(staged['token'].encode()).hexdigest()
                payload=f"synthetic-activation|{staged['grant_id']}|herder-readiness.fixture|{commitment}".encode()
                receipt=payload.hex()+'.'+hmac.new((root/'receipt-key').read_bytes(),payload,hashlib.sha256).hexdigest()
                activation={"operation_id":"synthetic-activation","vault_name":"herder-readiness.fixture","receipt":receipt,"approve":True}
                self.assertEqual(403,call("POST","/service-grants/activate",json.dumps({**activation,"vault_name":"herder-readiness.wrong"}),owner_headers)[0])
                self.assertEqual(403,call("POST","/service-grants/activate",json.dumps({**activation,"receipt":receipt[:-1]+'0'}),owner_headers)[0])
                self.assertEqual(200,call("POST","/service-grants/activate",json.dumps(activation),owner_headers)[0])
                self.assertEqual(409,call("POST","/service-grants/activate",json.dumps(activation),owner_headers)[0])
                self.assertEqual(200,call("POST","/service-grants/verify",json.dumps(staged_scope),staged_auth)[0])
                self.assertEqual(200,call("POST","/service-grants/revoke",json.dumps({"grant_id":staged['grant_id'],"approve":True}),owner_headers)[0])
                self.assertEqual(403, call("POST", "/service-grants/issue", json.dumps({"subject":"service:test", "approve":True}), {"Content-Type":"application/json"})[0])
                no_csrf = {k:v for k,v in owner_headers.items() if k != "X-CSRF-Token"}
                self.assertEqual(403, call("POST", "/service-grants/issue", json.dumps({"subject":"service:test", "approve":True}), no_csrf)[0])
                status, _, _ = call("POST", "/service-grants/issue", json.dumps({"subject":"service:test", "approve":False}), owner_headers)
                self.assertEqual(400, status)
                status, _, body = call("POST", "/service-grants/issue", json.dumps({"subject":"service:test", "approve":True,"operation_id":"op-test"}), owner_headers)
                self.assertEqual(201, status); issued = json.loads(body)
                status, _, body = call("POST", "/service-grants/issue", json.dumps({"subject":"service:second", "approve":True,"operation_id":"op-second"}), owner_headers)
                self.assertEqual(201, status); second = json.loads(body)
                for grant, operation in ((issued, 'op-test'), (second, 'op-second')):
                    payload=f"{operation}|{grant['grant_id']}|herder-readiness.fixture|{hashlib.sha256(grant['token'].encode()).hexdigest()}".encode()
                    proof=payload.hex()+'.'+hmac.new((root/'receipt-key').read_bytes(),payload,hashlib.sha256).hexdigest()
                    self.assertEqual(200,call("POST","/service-grants/activate",json.dumps({"operation_id":operation,"vault_name":"herder-readiness.fixture","receipt":proof,"approve":True}),owner_headers)[0])
                scope = {"audience":"https://agent.bezrabotnyi.com", "method":"GET", "path":"/api/rag/qdrant-ready"}
                auth = {"Authorization":"Bearer "+issued["token"], "Content-Type":"application/json"}
                status, _, body = call("POST", "/service-grants/verify", json.dumps(scope), auth)
                self.assertEqual(200, status); self.assertEqual("service:test", json.loads(body)["subject"])
                audit = [json.loads(line) for line in (root / "grants.json.audit").read_text().splitlines()]
                self.assertEqual({"decision":"allow", "subject":"service:test", "grant_id":issued["grant_id"], **scope},
                                 {k:audit[-1][k] for k in ("decision", "subject", "grant_id", "audience", "method", "path")})
                self.assertGreater(audit[-1]["at"], 0)
                self.assertNotIn(issued["token"], json.dumps(audit))
                self.assertEqual(403, call("POST", "/service-grants/verify", json.dumps({**scope, "method":"HEAD"}), auth)[0])
                self.assertEqual(403, call("POST", "/service-grants/verify", json.dumps({**scope, "path":"/api/sessions"}), auth)[0])
                self.assertEqual(403, call("POST", "/service-grants/verify", json.dumps({**scope, "audience":"https://wrong.example"}), auth)[0])
                self.assertEqual(400, call("POST", "/service-grants/verify", json.dumps(scope), {**auth, "Cookie":owner})[0])
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
                c.putrequest("POST", "/service-grants/verify"); c.putheader("Content-Type", "application/json")
                c.putheader("Authorization", "Bearer "+issued["token"]); c.putheader("Authorization", "Bearer other")
                payload = json.dumps(scope).encode(); c.putheader("Content-Length", str(len(payload))); c.endheaders(payload)
                r = c.getresponse(); self.assertEqual(400, r.status); r.read(); c.close()
                process.terminate(); process.wait(timeout=5)
                process = subprocess.Popen(["python3", str(ROOT / "cookie_auth.py")], cwd=ROOT, env=env, stdout=output, stderr=output)
                for _ in range(100):
                    try:
                        self.assertEqual(200, call("POST", "/service-grants/verify", json.dumps(scope), auth)[0]); break
                    except (ConnectionRefusedError, ConnectionResetError):
                        time.sleep(0.05)
                else:
                    self.fail("isolated SSO did not restart")
                self.assertEqual(200, call("POST", "/service-grants/revoke", json.dumps({"grant_id":issued["grant_id"], "approve":True}), owner_headers)[0])
                self.assertEqual(401, call("POST", "/service-grants/verify", json.dumps(scope), auth)[0])
                self.assertEqual(200, call("POST", "/service-grants/verify", json.dumps(scope), {**auth, "Authorization":"Bearer "+second["token"]})[0])
                self.assertEqual(200, call("POST", "/service-grants/rotate-audit", json.dumps({"approve":True}), owner_headers)[0])
                self.assertTrue((root / "grants.json.audit.1").exists())
                self.assertEqual(200, call("POST", "/service-grants/verify", json.dumps(scope), {**auth, "Authorization":"Bearer "+second["token"]})[0])
                process.terminate(); process.wait(timeout=5)
                process = subprocess.Popen(["python3", str(ROOT / "cookie_auth.py")], cwd=ROOT, env=env, stdout=output, stderr=output)
                for _ in range(100):
                    try:
                        self.assertEqual(401, call("POST", "/service-grants/verify", json.dumps(scope), auth)[0]); break
                    except (ConnectionRefusedError, ConnectionResetError):
                        time.sleep(0.05)
                else:
                    self.fail("isolated SSO did not restart after revocation")
                self.assertEqual(204, call("GET", "/check", headers={"Cookie":owner})[0])
                state = json.loads((root / "grants.json").read_text())
                self.assertEqual(["issue", "reconcile", "revoke", "reconcile", "issue", "activate", "revoke", "issue", "issue", "activate", "activate", "revoke"], [e["action"] for e in state["audit"]])
                self.assertEqual("synthetic-operation-lost", state["audit"][0]["operation_id"])
                self.assertEqual("synthetic-operation-lost", state["audit"][1]["operation_id"])
                self.assertNotIn(issued["token"], json.dumps(state))
                process.terminate(); process.wait(timeout=5)
                env["SSO_SERVICE_GRANTS_STATE_MAX_BYTES"] = str((root / "grants.json").stat().st_size + 300)
                process = subprocess.Popen(["python3", str(ROOT / "cookie_auth.py")], cwd=ROOT, env=env, stdout=output, stderr=output)
                for _ in range(100):
                    try:
                        self.assertEqual(503, call("POST", "/service-grants/issue", json.dumps({"subject":"service:third", "approve":True,"operation_id":"op-third"}), owner_headers)[0]); break
                    except (ConnectionRefusedError, ConnectionResetError):
                        time.sleep(0.05)
                else:
                    self.fail("isolated SSO did not restart for state reserve")
                self.assertEqual(200, call("POST", "/service-grants/revoke", json.dumps({"grant_id":second["grant_id"], "approve":True}), owner_headers)[0])
                self.assertEqual(401, call("POST", "/service-grants/verify", json.dumps(scope), {**auth, "Authorization":"Bearer "+second["token"]})[0])
                process.terminate(); process.wait(timeout=5)
                env["SSO_SERVICE_GRANTS_STATE_MAX_BYTES"] = "1"
                process = subprocess.Popen(["python3", str(ROOT / "cookie_auth.py")], cwd=ROOT, env=env, stdout=output, stderr=output)
                for _ in range(100):
                    try:
                        self.assertEqual(503, call("POST", "/service-grants/verify", json.dumps(scope), auth)[0]); break
                    except (ConnectionRefusedError, ConnectionResetError):
                        time.sleep(0.05)
                else:
                    self.fail("isolated SSO did not restart with bounded state")
                process.terminate(); process.wait(timeout=5)
                env["SSO_SERVICE_GRANTS_STATE_MAX_BYTES"] = "1048576"
                process = subprocess.Popen(["python3", str(ROOT / "cookie_auth.py")], cwd=ROOT, env=env, stdout=output, stderr=output)
                for _ in range(100):
                    try:
                        c = http.client.HTTPConnection("127.0.0.1", port, timeout=1); c.request("GET", "/healthz"); c.getresponse().read(); c.close(); break
                    except ConnectionRefusedError:
                        time.sleep(0.05)
                with (root / "grants.json.audit").open("ab") as f:
                    f.truncate(1048576)
                process.terminate(); process.wait(timeout=5)
                env.pop("SSO_SERVICE_GRANTS_TRUSTED_PEERS", None)
                process = subprocess.Popen(["python3", str(ROOT / "cookie_auth.py")], cwd=ROOT, env=env, stdout=output, stderr=output)
                for _ in range(100):
                    try:
                        self.assertEqual(403, call("POST", "/service-grants/verify", json.dumps(scope), auth)[0]); break
                    except (ConnectionRefusedError, ConnectionResetError):
                        time.sleep(0.05)
                else:
                    self.fail("isolated SSO did not restart without trusted peers")
                captured = (root / "server.log").read_text()
                self.assertIn("/service-grants/verify", captured, "the server output was not captured")
                for secret in (issued["token"], staged["token"], second["token"], receipt, "synthetic-receipt-key-for-test-only-32bytes"):
                    self.assertNotIn(secret, captured, "a credential reached the server output")
            finally:
                process.terminate()
                process.wait(timeout=5)
                output.close()


if __name__ == "__main__":
    unittest.main()
