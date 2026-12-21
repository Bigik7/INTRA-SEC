#!/usr/bin/env python3
"""Session cookies issued by one instance must validate on another instance."""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PASSWORD = "instance-shared-dashboard-password"


def _run(data_dir: str, code: str) -> str:
    env = os.environ.copy()
    env["INTEGRASEC_DATA_DIR"] = data_dir
    env["INTEGRASEC_DASHBOARD_PASSWORD"] = PASSWORD
    env["CURSOR_APP_ID"] = "test-published-app"
    env.pop("SESSION_SECRET", None)
    proc = subprocess.run(
        [sys.executable, "-c", code],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise AssertionError(proc.stderr or proc.stdout or f"exit {proc.returncode}")
    return proc.stdout.strip()


def main() -> None:
    with tempfile.TemporaryDirectory() as dir_a, tempfile.TemporaryDirectory() as dir_b:
        token = _run(
            dir_a,
            "from server.dashboard_auth import issue_session_token, session_secret\n"
            "print(issue_session_token())\n"
            "print(session_secret())\n",
        )
        cookie, secret_a = token.splitlines()
        checked = _run(
            dir_b,
            "from server.dashboard_auth import session_secret, session_valid\n"
            f"print(session_valid({cookie!r}))\n"
            "print(session_secret())\n",
        )
        valid, secret_b = checked.splitlines()
        assert valid == "True", f"Second instance rejected cookie: {checked}"
        assert secret_a == secret_b, "Instances derived different session secrets"
        assert not (Path(dir_a) / ".session_secret").exists()
        assert not (Path(dir_b) / ".session_secret").exists()

        padded = _run(
            dir_a,
            "from server.dashboard_auth import verify_password\n"
            f"print(verify_password({PASSWORD + chr(10)!r}))\n"
            f"print(verify_password('  {PASSWORD}  '))\n",
        )
        assert padded.splitlines() == ["True", "True"], padded
        print("[PASS] Session cookie issued by instance A validates on instance B")
        print("[PASS] Password verification trims copied whitespace/newlines")


if __name__ == "__main__":
    main()
