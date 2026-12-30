"""sso-passwd keeps the password exactly as typed, a pasted space at either end included.

Before the fix `read -rsp` cut those spaces off: the owner typed one password
and the sign-in stored another (30.12.2026).
"""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

import cookie_auth

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "sso-passwd"
OLD_LINE = "roomhacker:$apr1$8kZ9Q2x1$guCoTHbIFKPzNdgarvrd31"  # apr1 of "old-secret"

# Stands in for server-88 and server-44: cat answers with the old line, tee returns what it was given.
FAKE_SSH = """#!/usr/bin/env bash
case "$*" in
  *"sudo -n cat "*) echo "$OLD_LINE" ;;
  *"sudo -n tee "*) cat ;;
esac
"""

# Stands in for kubectl on server-100: names a pod and lets the sign-in check pass.
FAKE_SUDO = """#!/usr/bin/env bash
if [[ "$6" == get ]]; then echo pod/simple-cookie-auth-test; fi
exit 0
"""


class SsoPasswdTests(unittest.TestCase):
    def test_spaces_at_both_ends_are_part_of_the_password(self):
        typed = "  pass word  "
        with tempfile.TemporaryDirectory() as tmp:
            for name, body in (("ssh", FAKE_SSH), ("sudo", FAKE_SUDO)):
                fake = Path(tmp) / name
                fake.write_text(body)
                fake.chmod(0o755)
            env = {**os.environ, "PATH": tmp + os.pathsep + os.environ["PATH"], "OLD_LINE": OLD_LINE}
            run = subprocess.run(
                ["bash", str(SCRIPT)], input=f"{typed}\n{typed}\n", capture_output=True, text=True, env=env
            )
        self.assertEqual(0, run.returncode, run.stderr)
        written = [line for line in run.stdout.splitlines() if line.startswith("roomhacker:$apr1$")]
        self.assertEqual(2, len(written), run.stdout)  # the live copy on 88 and the source on 44
        for line in written:
            stored = line.split(":", 1)[1]
            self.assertTrue(cookie_auth.verify_apr1(typed, stored))
            self.assertFalse(cookie_auth.verify_apr1(typed.strip(), stored))


if __name__ == "__main__":
    unittest.main()
