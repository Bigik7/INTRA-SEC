"""Real-time FIM & Sliding-Window SIEM Correlation Engine for IntegraSec."""
from __future__ import annotations

import re
import threading
import time
from collections import defaultdict, deque
from typing import Any

from .db import Database
from .soar import SoarEngine

# Regex patterns for real SSH, RDP, PAM, Windows Security, and pfSense/Firewall logs
AUTH_FAIL_PATTERNS = [
    re.compile(
        r"(?:Failed password|Invalid user|authentication failure|Failed publickey|Connection closed by authenticating user)"
        r".*?(?:from|rhost=)\s*([0-9]{1,3}(?:\.[0-9]{1,3}){3})",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:RDP|EventID\s*4625|Logon Failure|sshd\[\d+\]:\s*Failed).*?([0-9]{1,3}(?:\.[0-9]{1,3}){3})",
        re.IGNORECASE,
    ),
]
USER_PATTERN = re.compile(r"(?:for invalid user|for|user=)\s+([a-zA-Z0-9._-]+)", re.IGNORECASE)

# pfSense filterlog or generic firewall block/port-scan patterns
PORTSCAN_PATTERNS = [
    re.compile(r"filterlog:.*?,block,.*?,([0-9]{1,3}(?:\.[0-9]{1,3}){3}),[0-9.]+,\d+,(\d+)", re.IGNORECASE),
    re.compile(
        r"(?:port\s*scan|SYN\s*scan|BLOCKED|DROP).*?(?:SRC=|from\s+)([0-9]{1,3}(?:\.[0-9]{1,3}){3}).*?(?:DPT=|port\s+)(\d+)",
        re.IGNORECASE,
    ),
]


class DetectionEngine:
    def __init__(self, db: Database, soar: SoarEngine) -> None:
        self.db = db
        self.soar = soar
        self._lock = threading.Lock()
        self._auth_failures: dict[str, deque[float]] = defaultdict(deque)
        self._auth_cooldown: dict[str, float] = {}
        self._port_hits: dict[str, deque[tuple[float, str]]] = defaultdict(deque)
        self._scan_cooldown: dict[str, float] = {}

    # ---------- 1. FIM Integrity Processing ----------
    def process_fim_report(
        self,
        machine: dict[str, Any],
        files: list[dict[str, Any]],
        *,
        mode: str = "scan",
    ) -> dict[str, Any]:
        """Process a full scan, baseline reset, or incremental real-time FIM event batch."""
        machine_id = machine["id"]
        machine_name = machine["name"]
        existing = self.db.get_machine_files_map(machine_id)
        settings = self.db.get_settings()
        critical_tokens = [
            p.strip().lower() for p in settings.get("critical_fim_paths", "").split(",") if p.strip()
        ]

        is_initial_baseline = mode == "baseline" or (mode == "scan" and len(existing) == 0)
        stats = {"processed": 0, "healthy": 0, "drift": 0, "tamper": 0, "deleted": 0, "new": 0, "alerts": 0}
        seen_paths: set[str] = set()

        for item in files:
            path = str(item.get("path", "")).strip()
            if not path:
                continue
            seen_paths.add(path)
            stats["processed"] += 1
            sha = str(item.get("sha256", "")).strip()
            size = int(item.get("size", 0) or 0)
            perms = str(item.get("permissions", "") or "")
            mtime = float(item.get("mtime", 0) or 0)
            event_type = str(item.get("event_type", "scan")).lower()

            if event_type == "deleted":
                prev = existing.get(path)
                if prev and prev["status"] != "quarantined":
                    self.db.upsert_file_record(
                        machine_id=machine_id,
                        path=path,
                        baseline_sha256=prev["baseline_sha256"],
                        current_sha256="DELETED",
                        file_size=0,
                        permissions="",
                        mtime=mtime,
                        status="deleted",
                    )
                    stats["deleted"] += 1
                    self._raise_fim_alert(
                        machine=machine,
                        path=path,
                        status="deleted",
                        baseline_sha=prev["baseline_sha256"],
                        current_sha="DELETED",
                        critical=self._is_critical_path(path, critical_tokens),
                        reason="Fichier surveillé supprimé",
                    )
                    stats["alerts"] += 1
                continue

            if is_initial_baseline:
                self.db.upsert_file_record(
                    machine_id=machine_id,
                    path=path,
                    baseline_sha256=sha,
                    current_sha256=sha,
                    file_size=size,
                    permissions=perms,
                    mtime=mtime,
                    status="healthy",
                )
                stats["healthy"] += 1
                continue

            prev = existing.get(path)
            is_crit = self._is_critical_path(path, critical_tokens)

            if prev is None:
                # Newly created file in a watched directory
                status = "tamper" if is_crit else "drift"
                self.db.upsert_file_record(
                    machine_id=machine_id,
                    path=path,
                    baseline_sha256="(nouveau fichier — absent de la baseline)",
                    current_sha256=sha,
                    file_size=size,
                    permissions=perms,
                    mtime=mtime,
                    status=status,
                )
                stats["new"] += 1
                self._raise_fim_alert(
                    machine=machine,
                    path=path,
                    status=status,
                    baseline_sha="(absent de la baseline)",
                    current_sha=sha,
                    critical=is_crit,
                    reason="Nouveau fichier non autorisé créé dans un répertoire surveillé",
                )
                stats["alerts"] += 1
            elif prev["baseline_sha256"] != sha:
                # Real SHA-256 hash mismatch!
                already_same = prev["current_sha256"] == sha and prev["status"] in ("tamper", "drift")
                status = "tamper"
                self.db.upsert_file_record(
                    machine_id=machine_id,
                    path=path,
                    baseline_sha256=prev["baseline_sha256"],
                    current_sha256=sha,
                    file_size=size,
                    permissions=perms,
                    mtime=mtime,
                    status=status,
                )
                stats["tamper"] += 1
                if not already_same:
                    self._raise_fim_alert(
                        machine=machine,
                        path=path,
                        status=status,
                        baseline_sha=prev["baseline_sha256"],
                        current_sha=sha,
                        critical=True if is_crit else False,
                        reason="Altération d'intégrité SHA-256 détectée (Hash Mismatch)",
                    )
                    stats["alerts"] += 1
            elif prev["permissions"] and perms and prev["permissions"] != perms:
                # Permission drift without hash change
                already_same = prev["permissions"] == perms and prev["status"] == "drift"
                self.db.upsert_file_record(
                    machine_id=machine_id,
                    path=path,
                    baseline_sha256=prev["baseline_sha256"],
                    current_sha256=sha,
                    file_size=size,
                    permissions=perms,
                    mtime=mtime,
                    status="drift",
                )
                stats["drift"] += 1
                if not already_same:
                    self._raise_fim_alert(
                        machine=machine,
                        path=path,
                        status="drift",
                        baseline_sha=prev["baseline_sha256"],
                        current_sha=sha,
                        critical=is_crit,
                        reason=f"Changement de permissions ({prev['permissions']} -> {perms})",
                    )
                    stats["alerts"] += 1
            else:
                self.db.upsert_file_record(
                    machine_id=machine_id,
                    path=path,
                    baseline_sha256=prev["baseline_sha256"],
                    current_sha256=sha,
                    file_size=size,
                    permissions=perms,
                    mtime=mtime,
                    status="healthy",
                )
                stats["healthy"] += 1

        # On a full scan, detect files that disappeared since baseline
        if mode == "scan" and not is_initial_baseline:
            for path, prev in existing.items():
                if path not in seen_paths and prev["status"] not in ("deleted", "quarantined"):
                    self.db.upsert_file_record(
                        machine_id=machine_id,
                        path=path,
                        baseline_sha256=prev["baseline_sha256"],
                        current_sha256="DELETED",
                        file_size=0,
                        permissions="",
                        mtime=0,
                        status="deleted",
                    )
                    stats["deleted"] += 1
                    self._raise_fim_alert(
                        machine=machine,
                        path=path,
                        status="deleted",
                        baseline_sha=prev["baseline_sha256"],
                        current_sha="DELETED",
                        critical=self._is_critical_path(path, critical_tokens),
                        reason="Fichier disparu lors du scan complet",
                    )
                    stats["alerts"] += 1

        if is_initial_baseline:
            self.db.add_event(
                machine_id=machine_id,
                machine_name=machine_name,
                category="fim",
                severity="info",
                source_ip=machine.get("ip_address", ""),
                title=f"Baseline FIM créée ({stats['processed']} fichiers SHA-256)",
                details={"mode": mode, "files_count": stats["processed"]},
                raw_message=f"Baseline SHA-256 initialisée pour {machine_name} ({stats['processed']} fichiers).",
            )

        self.db.refresh_machine_counters(machine_id)
        return stats

    def _raise_fim_alert(
        self,
        *,
        machine: dict[str, Any],
        path: str,
        status: str,
        baseline_sha: str,
        current_sha: str,
        critical: bool,
        reason: str,
    ) -> dict[str, Any]:
        severity = "critical" if (critical or status == "tamper") else "high" if status == "deleted" else "medium"
        rule_id = "FIM-001" if status == "tamper" else "FIM-002" if status == "deleted" else "FIM-003"
        rule_name = (
            "Altération d'intégrité SHA-256 (Tamper)"
            if status == "tamper"
            else "Suppression de fichier surveillé"
            if status == "deleted"
            else "Dérive d'intégrité FIM"
        )
        details = {
            "path": path,
            "baseline_sha256": baseline_sha,
            "current_sha256": current_sha,
            "fim_status": status,
            "critical_path": critical,
        }
        self.db.add_event(
            machine_id=machine["id"],
            machine_name=machine["name"],
            category="fim",
            severity=severity,
            source_ip=machine.get("ip_address", ""),
            title=f"FIM [{status.upper()}] {path}",
            details=details,
            raw_message=f"{reason} sur {machine['name']} : {path} (baseline={baseline_sha[:16]}... -> actuel={current_sha[:16]}...)",
        )
        alert = self.db.create_alert(
            rule_id=rule_id,
            rule_name=rule_name,
            category="fim",
            severity=severity,
            machine_id=machine["id"],
            machine_name=machine["name"],
            source_ip=machine.get("ip_address", ""),
            file_path=path,
            title=f"{rule_name} : {path}",
            description=f"{reason} sur la machine {machine['name']} ({machine.get('ip_address')}).",
            details=details,
        )
        self.soar.handle_alert(alert)
        return alert

    @staticmethod
    def _is_critical_path(path: str, critical_tokens: list[str]) -> bool:
        norm = path.replace("\\", "/").lower()
        return any(tok in norm for tok in critical_tokens)

    # ---------- 2. Log & Syslog Correlation (Brute-Force / Port Scan) ----------
    def process_log_line(
        self,
        raw_line: str,
        *,
        source_ip: str = "",
        machine: dict[str, Any] | None = None,
        category: str = "syslog",
    ) -> dict[str, Any]:
        line = raw_line.strip()
        if not line:
            return {"alert_triggered": False}

        machine_id = machine["id"] if machine else None
        machine_name = machine["name"] if machine else (source_ip or "syslog-udp")
        settings = self.db.get_settings()
        bf_threshold = max(2, int(settings.get("bruteforce_threshold", "5")))
        bf_window = max(10, int(settings.get("bruteforce_window_sec", "60")))
        ps_threshold = max(3, int(settings.get("portscan_threshold", "10")))
        ps_window = max(10, int(settings.get("portscan_window_sec", "60")))

        # Check Auth Failure / Brute-Force
        attacker_ip = None
        for pat in AUTH_FAIL_PATTERNS:
            m = pat.search(line)
            if m:
                attacker_ip = m.group(1)
                break

        if attacker_ip:
            user_match = USER_PATTERN.search(line)
            username = user_match.group(1) if user_match else "unknown"
            self.db.add_event(
                machine_id=machine_id,
                machine_name=machine_name,
                category="auth",
                severity="medium",
                source_ip=attacker_ip,
                title=f"Échec d'authentification ({username}) depuis {attacker_ip}",
                details={"attacker_ip": attacker_ip, "username": username},
                raw_message=line,
            )
            now = time.time()
            trigger_count = 0
            with self._lock:
                dq = self._auth_failures[attacker_ip]
                dq.append(now)
                while dq and now - dq[0] > bf_window:
                    dq.popleft()
                last_alert = self._auth_cooldown.get(attacker_ip, 0.0)
                if len(dq) >= bf_threshold and (now - last_alert) >= bf_window:
                    trigger_count = len(dq)
                    self._auth_cooldown[attacker_ip] = now

            if trigger_count > 0:
                alert = self.db.create_alert(
                    rule_id="SIEM-BF-001",
                    rule_name="Attaque Brute-Force SSH / RDP détectée",
                    category="auth",
                    severity="critical",
                    machine_id=machine_id,
                    machine_name=machine_name,
                    source_ip=attacker_ip,
                    title=f"Brute-Force détecté depuis {attacker_ip} ({trigger_count} échecs / {bf_window}s)",
                    description=(
                        f"{trigger_count} tentatives d'authentification échouées en moins de {bf_window} secondes "
                        f"depuis l'adresse IP {attacker_ip} (dernier utilisateur ciblé : {username})."
                    ),
                    details={
                        "attacker_ip": attacker_ip,
                        "attempts": trigger_count,
                        "window_sec": bf_window,
                        "last_username": username,
                        "sample_log": line,
                    },
                )
                soar_execs = self.soar.handle_alert(alert)
                return {"alert_triggered": True, "alert": alert, "soar": soar_execs}
            return {"alert_triggered": False, "matched": "auth_failure", "attacker_ip": attacker_ip}

        # Check Port Scan / Firewall Drops
        scan_ip = None
        dst_port = None
        for pat in PORTSCAN_PATTERNS:
            m = pat.search(line)
            if m:
                scan_ip, dst_port = m.group(1), m.group(2)
                break

        if scan_ip and dst_port:
            self.db.add_event(
                machine_id=machine_id,
                machine_name=machine_name,
                category="syslog",
                severity="low",
                source_ip=scan_ip,
                title=f"Paquet bloqué depuis {scan_ip} vers port {dst_port}",
                details={"source_ip": scan_ip, "dst_port": dst_port},
                raw_message=line,
            )
            now = time.time()
            distinct_ports = 0
            with self._lock:
                dq = self._port_hits[scan_ip]
                dq.append((now, dst_port))
                while dq and now - dq[0][0] > ps_window:
                    dq.popleft()
                ports = {p for _, p in dq}
                last_alert = self._scan_cooldown.get(scan_ip, 0.0)
                if len(ports) >= ps_threshold and (now - last_alert) >= ps_window:
                    distinct_ports = len(ports)
                    self._scan_cooldown[scan_ip] = now

            if distinct_ports > 0:
                alert = self.db.create_alert(
                    rule_id="SIEM-PS-002",
                    rule_name="Scan de ports détecté (Firewall / Syslog)",
                    category="network",
                    severity="high",
                    machine_id=machine_id,
                    machine_name=machine_name,
                    source_ip=scan_ip,
                    title=f"Scan de ports depuis {scan_ip} ({distinct_ports} ports en {ps_window}s)",
                    description=f"L'adresse {scan_ip} a sondé {distinct_ports} ports distincts en moins de {ps_window}s.",
                    details={"source_ip": scan_ip, "distinct_ports": distinct_ports, "window_sec": ps_window},
                )
                soar_execs = self.soar.handle_alert(alert)
                return {"alert_triggered": True, "alert": alert, "soar": soar_execs}
            return {"alert_triggered": False, "matched": "firewall_drop"}

        # Generic Syslog / Log event
        self.db.add_event(
            machine_id=machine_id,
            machine_name=machine_name,
            category=category,
            severity="info",
            source_ip=source_ip,
            title=line[:110],
            details={},
            raw_message=line,
        )
        return {"alert_triggered": False, "matched": "generic_log"}
