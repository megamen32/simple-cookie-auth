"""sso-passwd keeps the password exactly as typed and never leaves the two password
files in a state it does not tell the owner about.

Before the fix `read -rsp` cut a pasted space at either end off: the owner typed
one password and the sign-in stored another (30.12.2026).
"""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

import cookie_auth

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "sso-passwd"
OLD_LINE = "roomhacker:$apr1$8kZ9Q2x1$guCoTHbIFKPzNdgarvrd31"  # apr1 of "old-secret"
PASSWORD = "  pass word  "

# Stands in for server-88 and server-44: cat answers with the old file, tee returns what it was given.
FAKE_SSH = """#!/usr/bin/env bash
case "$*" in
  *"sudo -n cat "*) printf '%s\\n' "$OLD_LINE" ;;
  *"sudo -n tee "*) cat ;;
esac
"""


def fake_sudo(check: str = "exit 0") -> str:
    """Stands in for kubectl on server-100: names a pod, then does `check` for the sign-in test."""
    return (
        "#!/usr/bin/env bash\n"
        'if [[ "$6" == get ]]; then echo pod/simple-cookie-auth-test; exit 0; fi\n' + check + "\n"
    )


class SsoPasswdTests(unittest.TestCase):
    def run_script(self, sudo: str, *, old_line: str = OLD_LINE, pidfile: str = ""):
        """Runs the real script with the fakes on PATH: exit code, written lines, stdout, stderr."""
        with tempfile.TemporaryDirectory() as tmp:
            for name, body in (("ssh", FAKE_SSH), ("sudo", sudo)):
                fake = Path(tmp) / name
                fake.write_text(body)
                fake.chmod(0o755)
            env = {
                **os.environ,
                "PATH": tmp + os.pathsep + os.environ["PATH"],
                "OLD_LINE": old_line,
                "FAKE_PIDFILE": pidfile,
            }
            command = ["bash", str(SCRIPT)]
            if pidfile:  # the test must know the script's own pid to send it a signal
                command = ["bash", "-c", 'echo $$ > "$1"; shift; exec "$@"', "x", pidfile, *command]
            run = subprocess.run(
                command, input=f"{PASSWORD}\n{PASSWORD}\n", capture_output=True, text=True, env=env, timeout=30
            )
        written = [line for line in run.stdout.splitlines() if line.startswith("roomhacker:")]
        return run.returncode, written, run.stdout, run.stderr

    def test_spaces_at_both_ends_are_part_of_the_password(self):
        code, written, _, err = self.run_script(fake_sudo())
        self.assertEqual(0, code, err)
        self.assertEqual(2, len(written), written)  # the live copy on 88 and the source on 44
        for line in written:
            stored = line.split(":", 1)[1]
            self.assertTrue(cookie_auth.verify_apr1(PASSWORD, stored))
            self.assertFalse(cookie_auth.verify_apr1(PASSWORD.strip(), stored))

    def test_a_password_file_with_more_than_one_line_is_left_alone(self):
        code, written, _, err = self.run_script(fake_sudo(), old_line=OLD_LINE + "\nliza:$apr1$salt$hash")
        self.assertEqual(1, code, err)
        self.assertEqual([], written)
        self.assertIn("Ничего не менял", err)

    def test_a_failed_sign_in_check_puts_the_old_password_back_on_both_servers(self):
        code, written, _, err = self.run_script(fake_sudo("exit 1"))
        self.assertNotEqual(0, code)
        self.assertEqual([OLD_LINE, OLD_LINE], written[1:], written)
        self.assertIn("вернул старый пароль", err)

    def test_a_kill_after_the_live_write_puts_the_old_password_back_and_stops(self):
        kill = 'kill -TERM "$(cat "$FAKE_PIDFILE")"\nexit 0'
        with tempfile.TemporaryDirectory() as tmp:
            code, written, out, err = self.run_script(fake_sudo(kill), pidfile=str(Path(tmp) / "pid"))
        self.assertNotEqual(0, code, out)
        self.assertNotIn("Готово", out)
        self.assertEqual([OLD_LINE, OLD_LINE], written[1:], written)


    def test_a_password_longer_than_256_characters_is_refused(self):
        long_password = "x" * 257  # openssl apr1 reads at most 256 bytes: the tail would be lost silently
        with tempfile.TemporaryDirectory() as tmp:
            for name, body in (("ssh", FAKE_SSH), ("sudo", fake_sudo())):
                fake = Path(tmp) / name
                fake.write_text(body)
                fake.chmod(0o755)
            run = subprocess.run(
                ["bash", str(SCRIPT)],
                input=f"{long_password}\n{long_password}\n",
                capture_output=True,
                text=True,
                env={
                    **os.environ,
                    "PATH": tmp + os.pathsep + os.environ["PATH"],
                    "OLD_LINE": OLD_LINE,
                },
                timeout=30,
            )
        self.assertNotEqual(0, run.returncode)
        self.assertIn("256", run.stderr)
        self.assertIn("Ничего не менял", run.stderr)


if __name__ == "__main__":
    unittest.main()
