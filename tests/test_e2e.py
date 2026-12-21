#!/usr/bin/env python3
"""Comprehensive Real End-to-End Test Suite for IntegraSec Mini-SIEM, FIM & SOAR.

Tests against a live running IntegraSec server (default http://127.0.0.1:9092):
1. Real HMAC enrollment token creation via POST /api/enrollment-tokens.
2. Real Python agent process (agent/integrasec_agent.py) monitoring a real temp directory + auth log.
3. Verification of online enrollment in GET /api/machines.
4. Verification of real SHA-256 baseline in GET /api/files.
5. Real file modification -> real-time FIM SHA-256 mismatch alert + SOAR Webhook delivery!
6. Real Syslog UDP brute-force (6 failed SSH lines) -> Brute-Force alert + Playbook 1 IP blocklist!
7. Real remote quarantine_file command -> agent actually moves the tampered file into quarantine!
"""
from __future__ import annotations

import http.cookiejar
import http.server
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

BASE_URL = os.environ.get("INTEGRASEC_TEST_URL", "http://127.0.0.1:9092")
SYSLOG_PORT = int(os.environ.get("INTEGRASEC_SYSLOG_PORT", "5140"))
AGENT_SCRIPT = Path(__file__).resolve().parent.parent / "agent" / "integrasec_agent.py"
ROOT_DIR = Path(__file__).resolve().parent.parent
COOKIE_JAR = http.cookiejar.CookieJar()
OPENER = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(COOKIE_JAR))


def dashboard_password() -> str:
    env = (os.environ.get("INTEGRASEC_DASHBOARD_PASSWORD") or "").strip()
    if env:
        return env
    secret_file = ROOT_DIR / "data" / ".dashboard_password"
    if secret_file.exists():
        return secret_file.read_text(encoding="utf-8").strip()
    raise RuntimeError("Mot de passe tableau de bord introuvable pour les tests locaux")


def login_dashboard() -> None:
    payload = urllib.parse.urlencode({"password": dashboard_password()}).encode("utf-8")
    req = urllib.request.Request(
        f"{BASE_URL}/login",
        data=payload,
        headers={"Content-Type": "application/x-www-form-urlencoded", "Origin": BASE_URL},
        method="POST",
    )
    with OPENER.open(req, timeout=10) as resp:
        assert resp.status == 200
        body = resp.read().decode("utf-8")
        assert "Vue d’ensemble" in body or "IntegraSec" in body


def api_req(method: str, path: str, body: dict | None = None) -> dict | list:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(
        f"{BASE_URL}{path}",
        data=data,
        headers={"Content-Type": "application/json", "Origin": BASE_URL},
        method=method,
    )
    with OPENER.open(req, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))


class WebhookCaptureServer:
    """Real local HTTP server simulating a Shuffle SOAR Webhook receiver."""

    def __init__(self) -> None:
        self.received: list[dict] = []
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length)
                parent.received.append(json.loads(raw.decode("utf-8")))
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"received": true}')

            def log_message(self, _fmt, *_args):
                pass

        self.httpd = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.httpd.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}/api/v1/hooks/test"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def start(self) -> None:
        self.thread.start()

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


def wait_until(predicate, timeout: float = 15.0, interval: float = 0.4):
    deadline = time.time() + timeout
    while time.time() < deadline:
        val = predicate()
        if val:
            return val
        time.sleep(interval)
    return None


def main() -> None:
    print("=== IntegraSec End-to-End Real Test Suite ===")

    # 0. Health check stays public; dashboard APIs require a session
    health = json.loads(urllib.request.urlopen(f"{BASE_URL}/api/health", timeout=10).read().decode("utf-8"))
    assert health["status"] == "ok", f"Health failed: {health}"
    try:
        urllib.request.urlopen(f"{BASE_URL}/api/summary", timeout=5)
        raise AssertionError("Dashboard API should reject unauthenticated requests")
    except urllib.error.HTTPError as exc:
        assert exc.code == 401, f"Expected 401 for unauthenticated dashboard API, got {exc.code}"
    login_dashboard()
    print(f"[PASS] 0. Server healthy and dashboard session opened: {health}")

    # Start real local webhook receiver to test Shuffle SOAR delivery
    webhook = WebhookCaptureServer()
    webhook.start()

    # Configure Shuffle webhook URL (keep Playbook 2 auto-quarantine OFF initially so we test tamper diff first, then trigger quarantine explicitly)
    api_req("PUT", "/api/settings", {
        "shuffle_webhook_url": webhook.url,
        "playbook_block_ip_enabled": "true",
        "playbook_block_ip_mode": "dry_run",
        "playbook_quarantine_enabled": "false",
        "playbook_ticket_enabled": "true",
        "bruteforce_threshold": "5",
        "bruteforce_window_sec": "60",
    })

    # Prepare real monitored temp directory & test auth log
    watch_dir = Path("/tmp/integrasec_test_watch")
    quarantine_dir = Path("/tmp/integrasec_test_quarantine")
    auth_log = Path("/tmp/integrasec_test_auth.log")
    shutil.rmtree(watch_dir, ignore_errors=True)
    shutil.rmtree(quarantine_dir, ignore_errors=True)
    watch_dir.mkdir(parents=True, exist_ok=True)
    auth_log.write_text("", encoding="utf-8")

    f1 = watch_dir / "nginx.conf"
    f2 = watch_dir / "passwd_copy"
    f3 = watch_dir / "app_config.yaml"
    f1.write_text("server { listen 80; server_name ipnet.lan; }\n", encoding="utf-8")
    f2.write_text("root:x:0:0:root:/root:/bin/bash\n", encoding="utf-8")
    f3.write_text("mode: production\ndebug: false\n", encoding="utf-8")

    agent_proc = None
    try:
        # 1. Create real enrollment token
        tok = api_req("POST", "/api/enrollment-tokens", {
            "machine_name": "vm3-cible-e2e",
            "os_type": "linux",
            "env": "Lab PPE 301",
            "tags": ["vlan10", "e2e"],
            "watched_paths": [str(watch_dir)],
            "exclusions": ["*.tmp"],
            "realtime": True,
            "log_file": str(auth_log),
        })
        assert tok["token"].startswith("isec_live_"), "Invalid token format"
        print(f"[PASS] 1. Enrollment token created: {tok['token'][:22]}...")

        # 2. Launch real agent process
        agent_proc = subprocess.Popen(
            [
                sys.executable,
                str(AGENT_SCRIPT),
                "--server", BASE_URL,
                "--key", tok["token"],
                "--name", "vm3-cible-e2e",
                "--paths", str(watch_dir),
                "--log-file", str(auth_log),
                "--realtime",
                "--heartbeat-interval", "2",
                "--scan-interval", "15",
                "--quarantine-dir", str(quarantine_dir),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

        # 3. Verify agent enrolled & online
        machine = wait_until(
            lambda: next((m for m in api_req("GET", "/api/machines") if m["name"] == "vm3-cible-e2e" and m["status"] == "online"), None),
            timeout=12,
        )
        assert machine is not None, "Agent failed to enroll or go online!"
        machine_id = machine["id"]
        try:
            urllib.request.urlopen(
                urllib.request.Request(
                    f"{BASE_URL}/api/agents/enroll",
                    data=json.dumps({
                        "token": tok["token"],
                        "hostname": "reuse-attempt",
                        "name": "vm3-cible-e2e",
                    }).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                ),
                timeout=5,
            )
            raise AssertionError("Used enrollment token should be rejected")
        except urllib.error.HTTPError as exc:
            assert exc.code == 403, f"Expected 403 for reused enrollment token, got {exc.code}"
            reused = json.loads(exc.read().decode("utf-8"))
            assert "api_key" not in reused
        print(f"[PASS] 2-3. Agent enrolled & online: id={machine_id}, ip={machine['ip_address']}")

        # 4. Verify initial baseline files & SHA-256 hashes
        files = wait_until(
            lambda: (lambda fl: fl if len(fl) >= 3 else None)(api_req("GET", f"/api/files?machine_id={machine_id}")),
            timeout=10,
        )
        assert files is not None and len(files) == 3, f"Expected 3 baseline files, got {files}"
        assert all(f["status"] == "healthy" and len(f["baseline_sha256"]) == 64 for f in files)
        print(f"[PASS] 4. Initial SHA-256 baseline verified ({len(files)} files healthy)")

        # 5. Modify a real file -> verify real-time FIM tamper alert & SHA-256 diff & Webhook delivery
        time.sleep(0.5)
        f1.write_text("server { listen 80; server_name hacked.evil; # TAMPERED }\n", encoding="utf-8")

        tampered = wait_until(
            lambda: next((f for f in api_req("GET", f"/api/files?machine_id={machine_id}&status=tamper") if f["path"].endswith("nginx.conf")), None),
            timeout=12,
        )
        assert tampered is not None, "FIM failed to detect real-time file modification!"
        assert tampered["baseline_sha256"] != tampered["current_sha256"], "Hashes should differ!"

        fim_alert = wait_until(
            lambda: next((a for a in api_req("GET", "/api/alerts") if a["category"] == "fim" and "nginx.conf" in a["file_path"]), None),
            timeout=8,
        )
        assert fim_alert is not None, "FIM alert not created!"
        assert len(webhook.received) >= 1, "Shuffle SOAR Webhook was not delivered!"
        print(
            f"[PASS] 5. Real-time FIM tamper detected! Alert #{fim_alert['id']} | "
            f"SHA-256 {tampered['baseline_sha256'][:12]} -> {tampered['current_sha256'][:12]} | "
            f"Webhook received={len(webhook.received)}"
        )

        # 6. Send 6 real failed SSH login lines via Syslog UDP -> verify Brute-Force alert + Playbook 1 IP blocklist
        attacker_ip = "203.0.113.77"
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        for i in range(6):
            msg = f"<38>Dec 19 20:05:{i:02d} vm3-cible sshd[9912]: Failed password for invalid user admin from {attacker_ip} port {41000 + i} ssh2"
            sock.sendto(msg.encode("utf-8"), ("127.0.0.1", SYSLOG_PORT))
            time.sleep(0.05)
        sock.close()

        bf_alert = wait_until(
            lambda: next((a for a in api_req("GET", "/api/alerts") if a["rule_id"] == "SIEM-BF-001" and a["source_ip"] == attacker_ip), None),
            timeout=8,
        )
        assert bf_alert is not None, "Syslog UDP Brute-Force alert not triggered!"

        blocked = api_req("GET", "/api/soar/blocked-ips")
        assert any(b["ip_address"] == attacker_ip for b in blocked), f"IP {attacker_ip} not found in blocklist: {blocked}"
        incidents = api_req("GET", "/api/soar/incidents")
        assert len(incidents) >= 1, "Playbook 3 incident ticket not created!"
        print(
            f"[PASS] 6. Syslog UDP Brute-Force detected! Alert #{bf_alert['id']} | "
            f"IP {attacker_ip} auto-blocked | Ticket {incidents[0]['ticket_ref']} created"
        )

        # 7. Trigger remote quarantine_file command -> verify agent actually moves tampered file into quarantine!
        api_req("POST", f"/api/files/{tampered['id']}/quarantine")
        q_ok = wait_until(
            lambda: (not f1.exists()) and len(list(quarantine_dir.glob("*nginx.conf*.quarantined"))) == 1,
            timeout=12,
        )
        assert q_ok, f"Agent did not quarantine {f1}! Exists={f1.exists()}, qdir={list(quarantine_dir.glob('*')) if quarantine_dir.exists() else []}"

        q_file_db = wait_until(
            lambda: (lambda f: f if f["status"] == "quarantined" else None)(api_req("GET", f"/api/files/{tampered['id']}")),
            timeout=8,
        )
        assert q_file_db is not None, "DB status did not update to quarantined!"
        print(f"[PASS] 7. Remote quarantine verified! File moved to {list(quarantine_dir.glob('*'))[0]} and DB status='quarantined'")

        # Verify public installers without dashboard cookie, then authenticated YAML/CSV
        for endpoint in ("/install.sh", "/install.ps1", "/download/agent.py"):
            with urllib.request.urlopen(f"{BASE_URL}{endpoint}", timeout=5) as r:
                assert r.status == 200 and len(r.read()) > 50, f"Endpoint {endpoint} failed"
        req = urllib.request.Request(
            f"{BASE_URL}/install.ps1",
            headers={"X-Forwarded-Proto": "https", "X-Forwarded-Host": "intra-sec.apps.grok.bot", "Host": "intra-sec.vercel.app"},
        )
        with urllib.request.urlopen(req, timeout=5) as r:
            script = r.read().decode("utf-8")
            assert "https://intra-sec.apps.grok.bot" in script, script[:200]
        for endpoint in (f"/download/config/{tok['token']}", "/api/machines/export.csv"):
            with OPENER.open(f"{BASE_URL}{endpoint}", timeout=5) as r:
                assert r.status == 200 and len(r.read()) > 50, f"Endpoint {endpoint} failed"
        print("[PASS] 8. Dynamic installers (/install.sh, /install.ps1, /download/agent.py, YAML, CSV) verified!")
        print("=== ALL END-TO-END TESTS PASSED (8/8) ===")
    finally:
        if agent_proc is not None:
            agent_proc.terminate()
            try:
                agent_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                agent_proc.kill()
        webhook.stop()
        # Clean up permissions on quarantined files before rmtree
        if quarantine_dir.exists():
            for p in quarantine_dir.iterdir():
                try:
                    os.chmod(p, 0o600)
                except OSError:
                    pass
        shutil.rmtree(watch_dir, ignore_errors=True)
        shutil.rmtree(quarantine_dir, ignore_errors=True)
        if auth_log.exists():
            auth_log.unlink()
        creds = Path.home() / ".integrasec" / "vm3-cible-e2e.json"
        if creds.exists():
            creds.unlink()


if __name__ == "__main__":
    main()
