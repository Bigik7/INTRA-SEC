#!/usr/bin/env python3
"""Session cookies issued by one instance must validate on another instance."""
from __future__ import annotations

import hashlib
import hmac
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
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
        _assert_unconfigured_published_host_rejects_cookies()


def _free_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = int(sock.getsockname()[1])
    sock.close()
    return port


def _forge_fallback_cookie() -> str:
    expires = int(time.time()) + 3600
    nonce = "forgednonce"
    payload = f"{expires}.{nonce}"
    secret = hmac.new(
        b"integrasec-unconfigured-dashboard",
        b"integrasec-dashboard-session-v1",
        hashlib.sha256,
    ).hexdigest()
    signature = hmac.new(secret.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{payload}.{signature}"


def _assert_unconfigured_published_host_rejects_cookies() -> None:
    with tempfile.TemporaryDirectory() as data_dir:
        env = os.environ.copy()
        env["INTEGRASEC_DATA_DIR"] = data_dir
        env["VERCEL"] = "1"
        env.pop("INTEGRASEC_DASHBOARD_PASSWORD", None)
        env.pop("SESSION_SECRET", None)
        env.pop("CURSOR_APP_ID", None)
        port = _free_port()
        proc = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "server.app:app", "--host", "127.0.0.1", "--port", str(port)],
            cwd=str(ROOT),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            base = f"http://127.0.0.1:{port}"
            deadline = time.time() + 10
            while time.time() < deadline:
                try:
                    urllib.request.urlopen(f"{base}/api/health", timeout=1)
                    break
                except Exception:
                    time.sleep(0.2)
            else:
                raise AssertionError("Published test server failed to start")

            forged = _forge_fallback_cookie()
            unit = subprocess.run(
                [
                    sys.executable,
                    "-c",
                    "from server.dashboard_auth import issue_session_token, session_valid\n"
                    f"print(session_valid({forged!r}))\n"
                    "try:\n"
                    "    issue_session_token()\n"
                    "    print('minted')\n"
                    "except RuntimeError:\n"
                    "    print('refused')\n",
                ],
                cwd=str(ROOT),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            assert unit.returncode == 0, unit.stderr
            assert unit.stdout.splitlines() == ["False", "refused"], unit.stdout

            api_req = urllib.request.Request(
                f"{base}/api/summary",
                headers={"Cookie": f"integrasec_session={forged}"},
            )
            try:
                urllib.request.urlopen(api_req, timeout=5)
                raise AssertionError("Forged cookie should not unlock dashboard APIs")
            except urllib.error.HTTPError as exc:
                assert exc.code == 401, f"Expected 401, got {exc.code}"

            root_req = urllib.request.Request(
                f"{base}/",
                headers={"Cookie": f"integrasec_session={forged}", "Accept": "text/html"},
            )
            opener = urllib.request.build_opener(urllib.request.HTTPRedirectHandler)
            try:
                resp = opener.open(root_req, timeout=5)
                final_url = resp.geturl()
                body = resp.read().decode("utf-8", errors="replace")
            except urllib.error.HTTPError as exc:
                raise AssertionError(f"GET / failed: {exc.code}") from exc
            assert "/login" in final_url or "Connexion au tableau de bord" in body
            print("[PASS] Unconfigured published host rejects forged fallback cookies")
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()


if __name__ == "__main__":
    main()
