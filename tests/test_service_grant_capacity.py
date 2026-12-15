"""The SSO verifier must refuse excess work instead of spawning without limit."""
import concurrent.futures
import http.client
import os
import socket
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BODY = '{"audience":"https://agent.bezrabotnyi.com","method":"GET","path":"/api/rag/qdrant-ready"}'

class CapacityContract(unittest.TestCase):
    def test_burst_is_bounded(self):
        with tempfile.TemporaryDirectory(dir="/tmp/opencode") as d:
            root = Path(d)
            (root / "users").write_text("owner:$apr1$synthetic$synthetic\n")
            (root / "secret").write_text("fixture-only")
            (root / "sites").write_text("[]")
            core = root / "core"
            core.write_text('#!/bin/sh\nsleep 1\nprintf \'{"status":401}\\n\'\n')
            core.chmod(0o700)
            with socket.socket() as s:
                s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]
            env = dict(os.environ, GPTADMIN_COOKIE_AUTH_HOST="127.0.0.1", GPTADMIN_COOKIE_AUTH_PORT=str(port),
                       GPTADMIN_COOKIE_AUTH_HTPASSWD=str(root / "users"), GPTADMIN_COOKIE_AUTH_SECRET_FILE=str(root / "secret"),
                       GPTADMIN_COOKIE_AUTH_ACCESS_DB=str(root / "db"), GPTADMIN_COOKIE_AUTH_SITE_CATALOG=str(root / "sites"),
                       SSO_SERVICE_GRANTS_CORE=str(core), SSO_SERVICE_GRANTS_FILE=str(root / "grants"),
                       SSO_SERVICE_GRANTS_TRUSTED_PEERS="127.0.0.1")
            proc = subprocess.Popen(["python3", str(ROOT / "cookie_auth.py")], cwd=ROOT, env=env,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            def call():
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                c.request("POST", "/service-grants/verify", BODY, {"Authorization":"Bearer invalid", "Content-Type":"application/json"})
                r = c.getresponse(); status = r.status; r.read(); c.close(); return status
            try:
                for _ in range(100):
                    try:
                        c = http.client.HTTPConnection("127.0.0.1", port, timeout=1)
                        c.request("GET", "/healthz"); c.getresponse().read(); c.close(); break
                    except ConnectionRefusedError:
                        time.sleep(.05)
                with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
                    statuses = list(pool.map(lambda _: call(), range(16)))
                self.assertIn(503, statuses)
                self.assertIn(401, statuses)
            finally:
                proc.terminate(); proc.wait(timeout=5)
