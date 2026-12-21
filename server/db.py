"""SQLite database layer for IntegraSec Mini-SIEM & FIM."""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator

from .config import DB_PATH, SECRET_KEY

_DB_LOCK = threading.RLock()

DEFAULT_SETTINGS: dict[str, str] = {
    "bruteforce_threshold": "5",
    "bruteforce_window_sec": "60",
    "portscan_threshold": "10",
    "portscan_window_sec": "60",
    "critical_fim_paths": "/etc/passwd,/etc/shadow,/etc/sudoers,/etc/ssh/sshd_config,.bashrc,.ssh/authorized_keys,drivers/etc/hosts",
    "shuffle_webhook_url": "",
    "thehive_url": "",
    "thehive_api_key": "",
    "playbook_block_ip_enabled": "true",
    "playbook_block_ip_mode": "dry_run",
    "pfsense_host": "192.168.20.1",
    "pfsense_ssh_user": "soar",
    "playbook_quarantine_enabled": "true",
    "playbook_ticket_enabled": "true",
    "heartbeat_timeout_sec": "45",
}


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(ts: str | None) -> datetime | None:
    if not ts:
        return None
    try:
        return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        try:
            return datetime.fromisoformat(ts.replace("Z", "+00:00"))
        except ValueError:
            return None


def compute_hmac(value: str) -> str:
    return hmac.new(SECRET_KEY.encode("utf-8"), value.encode("utf-8"), hashlib.sha256).hexdigest()


class Database:
    def __init__(self, path: Path | str | None = None) -> None:
        self.path = Path(path or DB_PATH)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.init_schema()

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        with _DB_LOCK:
            conn = sqlite3.connect(str(self.path), timeout=15.0, check_same_thread=False)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON;")
            conn.execute("PRAGMA journal_mode = WAL;")
            try:
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

    def init_schema(self) -> None:
        with self.connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS enrollment_tokens (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    token TEXT UNIQUE NOT NULL,
                    hmac_sig TEXT NOT NULL,
                    machine_name TEXT NOT NULL,
                    os_type TEXT NOT NULL DEFAULT 'linux',
                    env TEXT NOT NULL DEFAULT 'Production',
                    tags TEXT NOT NULL DEFAULT '[]',
                    watched_paths TEXT NOT NULL DEFAULT '[]',
                    exclusions TEXT NOT NULL DEFAULT '["/var/log/*", "*.tmp"]',
                    realtime INTEGER NOT NULL DEFAULT 1,
                    log_file TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    used_at TEXT,
                    revoked INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS machines (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT UNIQUE NOT NULL,
                    hostname TEXT NOT NULL,
                    ip_address TEXT NOT NULL,
                    os_type TEXT NOT NULL,
                    os_version TEXT NOT NULL DEFAULT '',
                    agent_version TEXT NOT NULL DEFAULT '2.4.1',
                    env TEXT NOT NULL DEFAULT 'Production',
                    tags TEXT NOT NULL DEFAULT '[]',
                    watched_paths TEXT NOT NULL DEFAULT '[]',
                    exclusions TEXT NOT NULL DEFAULT '[]',
                    realtime INTEGER NOT NULL DEFAULT 1,
                    log_file TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'online',
                    risk_level TEXT NOT NULL DEFAULT 'low',
                    cpu_pct REAL NOT NULL DEFAULT 0.0,
                    ram_pct REAL NOT NULL DEFAULT 0.0,
                    disk_pct REAL NOT NULL DEFAULT 0.0,
                    files_count INTEGER NOT NULL DEFAULT 0,
                    drift_count INTEGER NOT NULL DEFAULT 0,
                    last_heartbeat TEXT NOT NULL,
                    enrolled_at TEXT NOT NULL,
                    api_key TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS monitored_files (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    machine_id INTEGER NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
                    path TEXT NOT NULL,
                    baseline_sha256 TEXT NOT NULL,
                    current_sha256 TEXT NOT NULL,
                    file_size INTEGER NOT NULL DEFAULT 0,
                    permissions TEXT NOT NULL DEFAULT '',
                    mtime REAL NOT NULL DEFAULT 0,
                    status TEXT NOT NULL DEFAULT 'healthy',
                    last_checked TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    UNIQUE(machine_id, path)
                );

                CREATE INDEX IF NOT EXISTS idx_files_machine ON monitored_files(machine_id);
                CREATE INDEX IF NOT EXISTS idx_files_status ON monitored_files(status);

                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    machine_id INTEGER REFERENCES machines(id) ON DELETE SET NULL,
                    machine_name TEXT NOT NULL DEFAULT '',
                    category TEXT NOT NULL,
                    severity TEXT NOT NULL DEFAULT 'info',
                    source_ip TEXT NOT NULL DEFAULT '',
                    title TEXT NOT NULL,
                    details_json TEXT NOT NULL DEFAULT '{}',
                    raw_message TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_events_created ON events(created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_events_category ON events(category);

                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    machine_id INTEGER REFERENCES machines(id) ON DELETE SET NULL,
                    machine_name TEXT NOT NULL DEFAULT '',
                    rule_id TEXT NOT NULL,
                    rule_name TEXT NOT NULL,
                    category TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'open',
                    source_ip TEXT NOT NULL DEFAULT '',
                    file_path TEXT NOT NULL DEFAULT '',
                    title TEXT NOT NULL,
                    description TEXT NOT NULL DEFAULT '',
                    details_json TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    resolved_at TEXT
                );

                CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);
                CREATE INDEX IF NOT EXISTS idx_alerts_created ON alerts(created_at DESC);

                CREATE TABLE IF NOT EXISTS agent_commands (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    machine_id INTEGER NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
                    command TEXT NOT NULL,
                    payload_json TEXT NOT NULL DEFAULT '{}',
                    status TEXT NOT NULL DEFAULT 'pending',
                    result_message TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    completed_at TEXT
                );

                CREATE INDEX IF NOT EXISTS idx_commands_machine_status ON agent_commands(machine_id, status);

                CREATE TABLE IF NOT EXISTS blocked_ips (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ip_address TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    alert_id INTEGER REFERENCES alerts(id) ON DELETE SET NULL,
                    source TEXT NOT NULL DEFAULT 'playbook',
                    active INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    unblocked_at TEXT
                );

                CREATE INDEX IF NOT EXISTS idx_blocked_ip ON blocked_ips(ip_address, active);

                CREATE TABLE IF NOT EXISTS soar_executions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    alert_id INTEGER REFERENCES alerts(id) ON DELETE SET NULL,
                    playbook_name TEXT NOT NULL,
                    action_type TEXT NOT NULL,
                    target TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL,
                    response_detail TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_soar_created ON soar_executions(created_at DESC);

                CREATE TABLE IF NOT EXISTS incidents (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ticket_ref TEXT UNIQUE NOT NULL,
                    alert_id INTEGER REFERENCES alerts(id) ON DELETE SET NULL,
                    title TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'open',
                    assignee TEXT NOT NULL DEFAULT 'Analyste SOC',
                    summary TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                """
            )
            for k, v in DEFAULT_SETTINGS.items():
                conn.execute(
                    "INSERT OR IGNORE INTO settings(key, value) VALUES (?, ?)",
                    (k, v),
                )

    # ---------- Settings ----------
    def get_settings(self) -> dict[str, str]:
        with self.connect() as conn:
            rows = conn.execute("SELECT key, value FROM settings").fetchall()
            out = dict(DEFAULT_SETTINGS)
            for r in rows:
                out[r["key"]] = r["value"]
            return out

    def update_settings(self, updates: dict[str, Any]) -> dict[str, str]:
        with self.connect() as conn:
            for k, v in updates.items():
                if k in DEFAULT_SETTINGS:
                    conn.execute(
                        "INSERT INTO settings(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                        (k, str(v)),
                    )
        return self.get_settings()

    # ---------- Enrollment Tokens ----------
    def create_enrollment_token(
        self,
        machine_name: str,
        os_type: str = "linux",
        env: str = "Production",
        tags: list[str] | None = None,
        watched_paths: list[str] | None = None,
        exclusions: list[str] | None = None,
        realtime: bool = True,
        log_file: str = "",
        ttl_hours: int = 24,
    ) -> dict[str, Any]:
        raw_tok = f"isec_live_{secrets.token_hex(20)}"
        sig = compute_hmac(raw_tok)
        now = datetime.now(timezone.utc)
        created_at = now.strftime("%Y-%m-%dT%H:%M:%SZ")
        expires_at = (now + timedelta(hours=ttl_hours)).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self.connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO enrollment_tokens
                (token, hmac_sig, machine_name, os_type, env, tags, watched_paths, exclusions, realtime, log_file, created_at, expires_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    raw_tok,
                    sig,
                    machine_name,
                    os_type,
                    env,
                    json.dumps(tags or []),
                    json.dumps(watched_paths or []),
                    json.dumps(exclusions or ["/var/log/*", "*.tmp"]),
                    1 if realtime else 0,
                    log_file,
                    created_at,
                    expires_at,
                ),
            )
            row = conn.execute("SELECT * FROM enrollment_tokens WHERE id = ?", (cur.lastrowid,)).fetchone()
            return self._row_to_token(row)

    def get_enrollment_token(self, token: str) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM enrollment_tokens WHERE token = ?", (token,)).fetchone()
            return self._row_to_token(row) if row else None

    def list_enrollment_tokens(self) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute("SELECT * FROM enrollment_tokens ORDER BY id DESC LIMIT 50").fetchall()
            return [self._row_to_token(r) for r in rows]

    def mark_token_used(self, token: str) -> None:
        with self.connect() as conn:
            conn.execute("UPDATE enrollment_tokens SET used_at = ? WHERE token = ?", (utc_now_iso(), token))

    def consume_enrollment_token(self, token: str) -> dict[str, Any] | None:
        """Mark an unused token as used and return it. Returns None if missing or already used."""
        now = utc_now_iso()
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM enrollment_tokens WHERE token = ?", (token,)).fetchone()
            if not row:
                return None
            if row["used_at"]:
                return None
            cur = conn.execute(
                "UPDATE enrollment_tokens SET used_at = ? WHERE token = ? AND used_at IS NULL",
                (now, token),
            )
            if cur.rowcount != 1:
                return None
            updated = conn.execute("SELECT * FROM enrollment_tokens WHERE token = ?", (token,)).fetchone()
            return self._row_to_token(updated) if updated else None

    def revoke_token(self, token_id: int) -> bool:
        with self.connect() as conn:
            cur = conn.execute("UPDATE enrollment_tokens SET revoked = 1 WHERE id = ?", (token_id,))
            return cur.rowcount > 0

    @staticmethod
    def _row_to_token(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "token": row["token"],
            "hmac_sig": row["hmac_sig"],
            "machine_name": row["machine_name"],
            "os_type": row["os_type"],
            "env": row["env"],
            "tags": json.loads(row["tags"] or "[]"),
            "watched_paths": json.loads(row["watched_paths"] or "[]"),
            "exclusions": json.loads(row["exclusions"] or "[]"),
            "realtime": bool(row["realtime"]),
            "log_file": row["log_file"],
            "created_at": row["created_at"],
            "expires_at": row["expires_at"],
            "used_at": row["used_at"],
            "revoked": bool(row["revoked"]),
        }

    # ---------- Machines ----------
    def upsert_machine(
        self,
        *,
        name: str,
        hostname: str,
        ip_address: str,
        os_type: str,
        os_version: str,
        agent_version: str,
        env: str,
        tags: list[str],
        watched_paths: list[str],
        exclusions: list[str],
        realtime: bool,
        log_file: str,
    ) -> dict[str, Any]:
        now = utc_now_iso()
        api_key = f"isec_agent_{secrets.token_hex(24)}"
        with self.connect() as conn:
            existing = conn.execute("SELECT * FROM machines WHERE name = ?", (name,)).fetchone()
            if existing:
                conn.execute(
                    """
                    UPDATE machines
                    SET hostname = ?, ip_address = ?, os_type = ?, os_version = ?, agent_version = ?,
                        env = ?, tags = ?, watched_paths = ?, exclusions = ?, realtime = ?, log_file = ?,
                        status = 'online', last_heartbeat = ?
                    WHERE id = ?
                    """,
                    (
                        hostname,
                        ip_address,
                        os_type,
                        os_version,
                        agent_version,
                        env,
                        json.dumps(tags),
                        json.dumps(watched_paths),
                        json.dumps(exclusions),
                        1 if realtime else 0,
                        log_file,
                        now,
                        existing["id"],
                    ),
                )
                row = conn.execute("SELECT * FROM machines WHERE id = ?", (existing["id"],)).fetchone()
            else:
                cur = conn.execute(
                    """
                    INSERT INTO machines
                    (name, hostname, ip_address, os_type, os_version, agent_version, env, tags,
                     watched_paths, exclusions, realtime, log_file, status, risk_level, last_heartbeat, enrolled_at, api_key)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'online', 'low', ?, ?, ?)
                    """,
                    (
                        name,
                        hostname,
                        ip_address,
                        os_type,
                        os_version,
                        agent_version,
                        env,
                        json.dumps(tags),
                        json.dumps(watched_paths),
                        json.dumps(exclusions),
                        1 if realtime else 0,
                        log_file,
                        now,
                        now,
                        api_key,
                    ),
                )
                row = conn.execute("SELECT * FROM machines WHERE id = ?", (cur.lastrowid,)).fetchone()
            return self._row_to_machine(row, include_key=True)

    def get_machine(self, machine_id: int) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM machines WHERE id = ?", (machine_id,)).fetchone()
            if not row:
                return None
            return self._row_to_machine(row, timeout_sec=self._heartbeat_timeout(conn))

    def get_machine_by_key(self, api_key: str) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM machines WHERE api_key = ?", (api_key,)).fetchone()
            return self._row_to_machine(row, include_key=True) if row else None

    def get_machine_by_name(self, name: str) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM machines WHERE name = ?", (name,)).fetchone()
            return self._row_to_machine(row) if row else None

    def list_machines(self) -> list[dict[str, Any]]:
        with self.connect() as conn:
            timeout = self._heartbeat_timeout(conn)
            rows = conn.execute("SELECT * FROM machines ORDER BY id DESC").fetchall()
            return [self._row_to_machine(r, timeout_sec=timeout) for r in rows]

    def update_heartbeat(
        self,
        machine_id: int,
        *,
        ip_address: str | None = None,
        os_version: str | None = None,
        agent_version: str | None = None,
        cpu_pct: float = 0.0,
        ram_pct: float = 0.0,
        disk_pct: float = 0.0,
        files_count: int | None = None,
    ) -> dict[str, Any] | None:
        now = utc_now_iso()
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM machines WHERE id = ?", (machine_id,)).fetchone()
            if not row:
                return None
            conn.execute(
                """
                UPDATE machines
                SET status = 'online',
                    last_heartbeat = ?,
                    ip_address = COALESCE(?, ip_address),
                    os_version = COALESCE(?, os_version),
                    agent_version = COALESCE(?, agent_version),
                    cpu_pct = ?,
                    ram_pct = ?,
                    disk_pct = ?,
                    files_count = COALESCE(?, files_count)
                WHERE id = ?
                """,
                (now, ip_address, os_version, agent_version, cpu_pct, ram_pct, disk_pct, files_count, machine_id),
            )
            updated = conn.execute("SELECT * FROM machines WHERE id = ?", (machine_id,)).fetchone()
            return self._row_to_machine(updated)

    def refresh_machine_counters(self, machine_id: int) -> None:
        with self.connect() as conn:
            total = conn.execute(
                "SELECT COUNT(*) AS c FROM monitored_files WHERE machine_id = ? AND status != 'deleted'",
                (machine_id,),
            ).fetchone()["c"]
            drifts = conn.execute(
                "SELECT COUNT(*) AS c FROM monitored_files WHERE machine_id = ? AND status IN ('drift','tamper','deleted')",
                (machine_id,),
            ).fetchone()["c"]
            open_crit = conn.execute(
                "SELECT COUNT(*) AS c FROM alerts WHERE machine_id = ? AND status != 'resolved' AND severity = 'critical'",
                (machine_id,),
            ).fetchone()["c"]
            open_high = conn.execute(
                "SELECT COUNT(*) AS c FROM alerts WHERE machine_id = ? AND status != 'resolved' AND severity = 'high'",
                (machine_id,),
            ).fetchone()["c"]
            if open_crit > 0:
                risk = "critical"
            elif open_high > 0 or drifts >= 3:
                risk = "high"
            elif drifts > 0:
                risk = "medium"
            else:
                risk = "low"
            conn.execute(
                "UPDATE machines SET files_count = ?, drift_count = ?, risk_level = ? WHERE id = ?",
                (total, drifts, risk, machine_id),
            )

    def delete_machine(self, machine_id: int) -> bool:
        with self.connect() as conn:
            cur = conn.execute("DELETE FROM machines WHERE id = ?", (machine_id,))
            return cur.rowcount > 0

    @staticmethod
    def _heartbeat_timeout(conn: sqlite3.Connection) -> int:
        r = conn.execute("SELECT value FROM settings WHERE key = 'heartbeat_timeout_sec'").fetchone()
        try:
            return int(r["value"]) if r else 45
        except (TypeError, ValueError):
            return 45

    @staticmethod
    def _row_to_machine(row: sqlite3.Row, *, include_key: bool = False, timeout_sec: int = 45) -> dict[str, Any]:
        last_hb = parse_iso(row["last_heartbeat"])
        is_online = False
        seconds_ago = None
        if last_hb:
            delta = (datetime.now(timezone.utc) - last_hb).total_seconds()
            seconds_ago = max(0, int(delta))
            is_online = delta <= timeout_sec
        data: dict[str, Any] = {
            "id": row["id"],
            "name": row["name"],
            "hostname": row["hostname"],
            "ip_address": row["ip_address"],
            "os_type": row["os_type"],
            "os_version": row["os_version"],
            "agent_version": row["agent_version"],
            "env": row["env"],
            "tags": json.loads(row["tags"] or "[]"),
            "watched_paths": json.loads(row["watched_paths"] or "[]"),
            "exclusions": json.loads(row["exclusions"] or "[]"),
            "realtime": bool(row["realtime"]),
            "log_file": row["log_file"],
            "status": "online" if is_online else "offline",
            "risk_level": row["risk_level"],
            "cpu_pct": row["cpu_pct"],
            "ram_pct": row["ram_pct"],
            "disk_pct": row["disk_pct"],
            "files_count": row["files_count"],
            "drift_count": row["drift_count"],
            "last_heartbeat": row["last_heartbeat"],
            "seconds_since_heartbeat": seconds_ago,
            "enrolled_at": row["enrolled_at"],
        }
        if include_key:
            data["api_key"] = row["api_key"]
        return data

    # ---------- Monitored Files (FIM) ----------
    def get_machine_files_map(self, machine_id: int) -> dict[str, dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute("SELECT * FROM monitored_files WHERE machine_id = ?", (machine_id,)).fetchall()
            return {r["path"]: dict(r) for r in rows}

    def upsert_file_record(
        self,
        *,
        machine_id: int,
        path: str,
        baseline_sha256: str,
        current_sha256: str,
        file_size: int,
        permissions: str,
        mtime: float,
        status: str,
    ) -> dict[str, Any]:
        now = utc_now_iso()
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO monitored_files
                (machine_id, path, baseline_sha256, current_sha256, file_size, permissions, mtime, status, last_checked, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(machine_id, path) DO UPDATE SET
                    baseline_sha256 = excluded.baseline_sha256,
                    current_sha256 = excluded.current_sha256,
                    file_size = excluded.file_size,
                    permissions = excluded.permissions,
                    mtime = excluded.mtime,
                    status = excluded.status,
                    last_checked = excluded.last_checked,
                    updated_at = excluded.updated_at
                """,
                (machine_id, path, baseline_sha256, current_sha256, file_size, permissions, mtime, status, now, now),
            )
            row = conn.execute(
                "SELECT * FROM monitored_files WHERE machine_id = ? AND path = ?",
                (machine_id, path),
            ).fetchone()
            return dict(row)

    def accept_file_baseline(self, file_id: int) -> dict[str, Any] | None:
        now = utc_now_iso()
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM monitored_files WHERE id = ?", (file_id,)).fetchone()
            if not row:
                return None
            if row["status"] == "deleted":
                conn.execute("DELETE FROM monitored_files WHERE id = ?", (file_id,))
                machine_id = row["machine_id"]
                result = dict(row)
                result["status"] = "removed_from_baseline"
            else:
                conn.execute(
                    "UPDATE monitored_files SET baseline_sha256 = current_sha256, status = 'healthy', updated_at = ? WHERE id = ?",
                    (now, file_id),
                )
                machine_id = row["machine_id"]
                result = dict(conn.execute("SELECT * FROM monitored_files WHERE id = ?", (file_id,)).fetchone())
        self.refresh_machine_counters(machine_id)
        return result

    def mark_file_quarantined(self, machine_id: int, path: str) -> None:
        now = utc_now_iso()
        with self.connect() as conn:
            conn.execute(
                "UPDATE monitored_files SET status = 'quarantined', updated_at = ? WHERE machine_id = ? AND path = ?",
                (now, machine_id, path),
            )
        self.refresh_machine_counters(machine_id)

    def list_files(
        self,
        *,
        machine_id: int | None = None,
        status: str | None = None,
        search: str | None = None,
        limit: int = 300,
    ) -> list[dict[str, Any]]:
        query = """
            SELECT f.*, m.name AS machine_name, m.ip_address AS machine_ip
            FROM monitored_files f
            JOIN machines m ON m.id = f.machine_id
            WHERE 1=1
        """
        params: list[Any] = []
        if machine_id is not None:
            query += " AND f.machine_id = ?"
            params.append(machine_id)
        if status and status != "all":
            query += " AND f.status = ?"
            params.append(status)
        if search:
            query += " AND (f.path LIKE ? OR f.current_sha256 LIKE ? OR f.baseline_sha256 LIKE ? OR m.name LIKE ?)"
            like = f"%{search}%"
            params.extend([like, like, like, like])
        query += """
            ORDER BY
                CASE f.status
                    WHEN 'tamper' THEN 0
                    WHEN 'drift' THEN 1
                    WHEN 'deleted' THEN 2
                    WHEN 'quarantined' THEN 3
                    WHEN 'new' THEN 4
                    ELSE 5
                END,
                f.updated_at DESC
            LIMIT ?
        """
        params.append(limit)
        with self.connect() as conn:
            return [dict(r) for r in conn.execute(query, params).fetchall()]

    def get_file(self, file_id: int) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute(
                """
                SELECT f.*, m.name AS machine_name, m.ip_address AS machine_ip
                FROM monitored_files f
                JOIN machines m ON m.id = f.machine_id
                WHERE f.id = ?
                """,
                (file_id,),
            ).fetchone()
            return dict(row) if row else None

    # ---------- Events ----------
    def add_event(
        self,
        *,
        category: str,
        severity: str,
        title: str,
        machine_id: int | None = None,
        machine_name: str = "",
        source_ip: str = "",
        details: dict[str, Any] | None = None,
        raw_message: str = "",
    ) -> dict[str, Any]:
        now = utc_now_iso()
        with self.connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO events (machine_id, machine_name, category, severity, source_ip, title, details_json, raw_message, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    machine_id,
                    machine_name,
                    category,
                    severity,
                    source_ip,
                    title,
                    json.dumps(details or {}),
                    raw_message,
                    now,
                ),
            )
            row = conn.execute("SELECT * FROM events WHERE id = ?", (cur.lastrowid,)).fetchone()
            return self._row_to_event(row)

    def list_events(
        self,
        *,
        category: str | None = None,
        severity: str | None = None,
        search: str | None = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        query = "SELECT * FROM events WHERE 1=1"
        params: list[Any] = []
        if category and category != "all":
            query += " AND category = ?"
            params.append(category)
        if severity and severity != "all":
            query += " AND severity = ?"
            params.append(severity)
        if search:
            query += " AND (title LIKE ? OR raw_message LIKE ? OR source_ip LIKE ? OR machine_name LIKE ?)"
            like = f"%{search}%"
            params.extend([like, like, like, like])
        query += " ORDER BY id DESC LIMIT ?"
        params.append(limit)
        with self.connect() as conn:
            return [self._row_to_event(r) for r in conn.execute(query, params).fetchall()]

    @staticmethod
    def _row_to_event(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "machine_id": row["machine_id"],
            "machine_name": row["machine_name"],
            "category": row["category"],
            "severity": row["severity"],
            "source_ip": row["source_ip"],
            "title": row["title"],
            "details": json.loads(row["details_json"] or "{}"),
            "raw_message": row["raw_message"],
            "created_at": row["created_at"],
        }

    # ---------- Alerts ----------
    def create_alert(
        self,
        *,
        rule_id: str,
        rule_name: str,
        category: str,
        severity: str,
        title: str,
        description: str,
        machine_id: int | None = None,
        machine_name: str = "",
        source_ip: str = "",
        file_path: str = "",
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        now = utc_now_iso()
        with self.connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO alerts
                (machine_id, machine_name, rule_id, rule_name, category, severity, status, source_ip, file_path, title, description, details_json, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, 'open', ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    machine_id,
                    machine_name,
                    rule_id,
                    rule_name,
                    category,
                    severity,
                    source_ip,
                    file_path,
                    title,
                    description,
                    json.dumps(details or {}),
                    now,
                    now,
                ),
            )
            row = conn.execute("SELECT * FROM alerts WHERE id = ?", (cur.lastrowid,)).fetchone()
        if machine_id is not None:
            self.refresh_machine_counters(machine_id)
        return self._row_to_alert(row)

    def get_alert(self, alert_id: int) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
            return self._row_to_alert(row) if row else None

    def list_alerts(
        self,
        *,
        status: str | None = None,
        severity: str | None = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        query = "SELECT * FROM alerts WHERE 1=1"
        params: list[Any] = []
        if status and status != "all":
            query += " AND status = ?"
            params.append(status)
        if severity and severity != "all":
            query += " AND severity = ?"
            params.append(severity)
        query += " ORDER BY id DESC LIMIT ?"
        params.append(limit)
        with self.connect() as conn:
            return [self._row_to_alert(r) for r in conn.execute(query, params).fetchall()]

    def update_alert_status(self, alert_id: int, status: str) -> dict[str, Any] | None:
        now = utc_now_iso()
        resolved_at = now if status == "resolved" else None
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
            if not row:
                return None
            conn.execute(
                "UPDATE alerts SET status = ?, updated_at = ?, resolved_at = COALESCE(?, resolved_at) WHERE id = ?",
                (status, now, resolved_at, alert_id),
            )
            updated = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
            machine_id = updated["machine_id"]
        if machine_id is not None:
            self.refresh_machine_counters(machine_id)
        return self._row_to_alert(updated)

    @staticmethod
    def _row_to_alert(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "machine_id": row["machine_id"],
            "machine_name": row["machine_name"],
            "rule_id": row["rule_id"],
            "rule_name": row["rule_name"],
            "category": row["category"],
            "severity": row["severity"],
            "status": row["status"],
            "source_ip": row["source_ip"],
            "file_path": row["file_path"],
            "title": row["title"],
            "description": row["description"],
            "details": json.loads(row["details_json"] or "{}"),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "resolved_at": row["resolved_at"],
        }

    # ---------- Agent Remote Commands ----------
    def queue_command(self, machine_id: int, command: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        now = utc_now_iso()
        with self.connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO agent_commands (machine_id, command, payload_json, status, created_at)
                VALUES (?, ?, ?, 'pending', ?)
                """,
                (machine_id, command, json.dumps(payload or {}), now),
            )
            row = conn.execute("SELECT * FROM agent_commands WHERE id = ?", (cur.lastrowid,)).fetchone()
            return self._row_to_command(row)

    def fetch_pending_commands(self, machine_id: int) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM agent_commands WHERE machine_id = ? AND status = 'pending' ORDER BY id ASC",
                (machine_id,),
            ).fetchall()
            ids = [r["id"] for r in rows]
            if ids:
                placeholders = ",".join("?" for _ in ids)
                conn.execute(f"UPDATE agent_commands SET status = 'sent' WHERE id IN ({placeholders})", ids)
            return [self._row_to_command(r) for r in rows]

    def get_command(self, command_id: int) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM agent_commands WHERE id = ?", (command_id,)).fetchone()
            return self._row_to_command(row) if row else None

    def complete_command(
        self,
        command_id: int,
        status: str,
        result_message: str,
        machine_id: int | None = None,
    ) -> dict[str, Any] | None:
        now = utc_now_iso()
        with self.connect() as conn:
            if machine_id is None:
                conn.execute(
                    "UPDATE agent_commands SET status = ?, result_message = ?, completed_at = ? WHERE id = ?",
                    (status, result_message, now, command_id),
                )
            else:
                conn.execute(
                    """
                    UPDATE agent_commands
                    SET status = ?, result_message = ?, completed_at = ?
                    WHERE id = ? AND machine_id = ?
                    """,
                    (status, result_message, now, command_id, machine_id),
                )
            row = conn.execute("SELECT * FROM agent_commands WHERE id = ?", (command_id,)).fetchone()
            if not row:
                return None
            command = self._row_to_command(row)
            if machine_id is not None and command.get("machine_id") != machine_id:
                return None
            return command

    def list_commands(self, machine_id: int | None = None, limit: int = 100) -> list[dict[str, Any]]:
        query = "SELECT * FROM agent_commands WHERE 1=1"
        params: list[Any] = []
        if machine_id is not None:
            query += " AND machine_id = ?"
            params.append(machine_id)
        query += " ORDER BY id DESC LIMIT ?"
        params.append(limit)
        with self.connect() as conn:
            return [self._row_to_command(r) for r in conn.execute(query, params).fetchall()]

    @staticmethod
    def _row_to_command(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "machine_id": row["machine_id"],
            "command": row["command"],
            "payload": json.loads(row["payload_json"] or "{}"),
            "status": row["status"],
            "result_message": row["result_message"],
            "created_at": row["created_at"],
            "completed_at": row["completed_at"],
        }

    # ---------- Blocked IPs, SOAR Executions, Incidents ----------
    def block_ip(self, ip_address: str, reason: str, alert_id: int | None = None, source: str = "playbook") -> dict[str, Any]:
        now = utc_now_iso()
        with self.connect() as conn:
            existing = conn.execute(
                "SELECT * FROM blocked_ips WHERE ip_address = ? AND active = 1",
                (ip_address,),
            ).fetchone()
            if existing:
                return dict(existing)
            cur = conn.execute(
                """
                INSERT INTO blocked_ips (ip_address, reason, alert_id, source, active, created_at)
                VALUES (?, ?, ?, ?, 1, ?)
                """,
                (ip_address, reason, alert_id, source, now),
            )
            return dict(conn.execute("SELECT * FROM blocked_ips WHERE id = ?", (cur.lastrowid,)).fetchone())

    def unblock_ip(self, block_id: int) -> bool:
        with self.connect() as conn:
            cur = conn.execute(
                "UPDATE blocked_ips SET active = 0, unblocked_at = ? WHERE id = ?",
                (utc_now_iso(), block_id),
            )
            return cur.rowcount > 0

    def list_blocked_ips(self, active_only: bool = True) -> list[dict[str, Any]]:
        query = "SELECT * FROM blocked_ips"
        if active_only:
            query += " WHERE active = 1"
        query += " ORDER BY id DESC"
        with self.connect() as conn:
            return [dict(r) for r in conn.execute(query).fetchall()]

    def log_soar_execution(
        self,
        *,
        alert_id: int | None,
        playbook_name: str,
        action_type: str,
        target: str,
        status: str,
        response_detail: str,
    ) -> dict[str, Any]:
        now = utc_now_iso()
        with self.connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO soar_executions (alert_id, playbook_name, action_type, target, status, response_detail, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (alert_id, playbook_name, action_type, target, status, response_detail, now),
            )
            return dict(conn.execute("SELECT * FROM soar_executions WHERE id = ?", (cur.lastrowid,)).fetchone())

    def list_soar_executions(self, limit: int = 150) -> list[dict[str, Any]]:
        with self.connect() as conn:
            return [
                dict(r)
                for r in conn.execute("SELECT * FROM soar_executions ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
            ]

    def create_incident(self, *, alert_id: int | None, title: str, severity: str, summary: str) -> dict[str, Any]:
        now = utc_now_iso()
        with self.connect() as conn:
            count = conn.execute("SELECT COUNT(*) AS c FROM incidents").fetchone()["c"]
            ticket_ref = f"INC-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{count + 1:04d}"
            cur = conn.execute(
                """
                INSERT INTO incidents (ticket_ref, alert_id, title, severity, status, summary, created_at, updated_at)
                VALUES (?, ?, ?, ?, 'open', ?, ?, ?)
                """,
                (ticket_ref, alert_id, title, severity, summary, now, now),
            )
            return dict(conn.execute("SELECT * FROM incidents WHERE id = ?", (cur.lastrowid,)).fetchone())

    def list_incidents(self, limit: int = 100) -> list[dict[str, Any]]:
        with self.connect() as conn:
            return [dict(r) for r in conn.execute("SELECT * FROM incidents ORDER BY id DESC LIMIT ?", (limit,)).fetchall()]

    # ---------- Dashboard KPI Summary ----------
    def get_summary(self) -> dict[str, Any]:
        machines = self.list_machines()
        online_machines = sum(1 for m in machines if m["status"] == "online")
        offline_machines = len(machines) - online_machines
        with self.connect() as conn:
            total_files = conn.execute(
                "SELECT COUNT(*) AS c FROM monitored_files WHERE status != 'deleted'"
            ).fetchone()["c"]
            drift_files = conn.execute(
                "SELECT COUNT(*) AS c FROM monitored_files WHERE status IN ('drift', 'tamper', 'deleted')"
            ).fetchone()["c"]
            quarantined_files = conn.execute(
                "SELECT COUNT(*) AS c FROM monitored_files WHERE status = 'quarantined'"
            ).fetchone()["c"]
            open_alerts = conn.execute(
                "SELECT COUNT(*) AS c FROM alerts WHERE status != 'resolved'"
            ).fetchone()["c"]
            critical_alerts = conn.execute(
                "SELECT COUNT(*) AS c FROM alerts WHERE status != 'resolved' AND severity = 'critical'"
            ).fetchone()["c"]
            soar_count = conn.execute("SELECT COUNT(*) AS c FROM soar_executions").fetchone()["c"]
            blocked_count = conn.execute("SELECT COUNT(*) AS c FROM blocked_ips WHERE active = 1").fetchone()["c"]
            incidents_open = conn.execute("SELECT COUNT(*) AS c FROM incidents WHERE status != 'closed'").fetchone()["c"]
            events_total = conn.execute("SELECT COUNT(*) AS c FROM events").fetchone()["c"]
        integrity_pct = 100.0 if total_files == 0 else round(max(0.0, (total_files - drift_files) / total_files * 100.0), 1)
        return {
            "machines_total": len(machines),
            "machines_online": online_machines,
            "machines_offline": offline_machines,
            "files_audited": total_files,
            "files_drift": drift_files,
            "files_quarantined": quarantined_files,
            "integrity_pct": integrity_pct,
            "alerts_open": open_alerts,
            "alerts_critical": critical_alerts,
            "soar_executions": soar_count,
            "blocked_ips": blocked_count,
            "incidents_open": incidents_open,
            "events_total": events_total,
        }
