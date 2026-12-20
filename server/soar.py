"""SOAR Webhook Dispatcher & Built-in Automated Playbook Engine for IntegraSec."""
from __future__ import annotations

import json
import platform
import subprocess
import urllib.error
import urllib.request
from typing import Any

from .db import Database
from .security import validated_host, validated_http_url, validated_ip, validated_ssh_user


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        return None


class SoarEngine:
    def __init__(self, db: Database) -> None:
        self.db = db

    def handle_alert(self, alert: dict[str, Any]) -> list[dict[str, Any]]:
        """Execute enabled playbooks and external webhooks for a newly created alert."""
        settings = self.db.get_settings()
        executions: list[dict[str, Any]] = []

        # 1. External Shuffle SOAR Webhook
        shuffle_url = (settings.get("shuffle_webhook_url") or "").strip()
        if shuffle_url:
            try:
                shuffle_url = validated_http_url(shuffle_url)
                executions.append(self.send_shuffle_webhook(shuffle_url, alert))
            except ValueError as exc:
                executions.append(
                    self.db.log_soar_execution(
                        alert_id=alert.get("id"),
                        playbook_name="Webhook Shuffle SOAR",
                        action_type="webhook_shuffle",
                        target=shuffle_url,
                        status="failed",
                        response_detail=str(exc),
                    )
                )

        # 2. Playbook 1: Auto-Blocage IP (Brute-Force / Port Scan)
        if (
            settings.get("playbook_block_ip_enabled", "true").lower() == "true"
            and alert.get("category") in ("auth", "network", "syslog")
            and alert.get("source_ip")
        ):
            executions.append(self.execute_block_ip(alert, settings=settings))

        # 3. Playbook 2: Quarantaine Fichier Compromis (FIM Critical Tamper)
        if (
            settings.get("playbook_quarantine_enabled", "true").lower() == "true"
            and alert.get("category") == "fim"
            and alert.get("severity") == "critical"
            and alert.get("machine_id")
            and alert.get("file_path")
        ):
            executions.append(
                self.execute_quarantine_file(
                    machine_id=alert["machine_id"],
                    file_path=alert["file_path"],
                    alert_id=alert["id"],
                    playbook_name="Playbook 2 — Quarantaine Fichier Compromis",
                )
            )

        # 4. Playbook 3: Création d'Incident / Ticket (+ TheHive forwarding)
        if settings.get("playbook_ticket_enabled", "true").lower() == "true" and alert.get("severity") in (
            "high",
            "critical",
        ):
            executions.append(self.execute_create_ticket(alert, settings=settings))

        return executions

    def send_shuffle_webhook(self, url: str, alert: dict[str, Any]) -> dict[str, Any]:
        payload = {
            "source": "IntegraSec-MiniSIEM",
            "event_type": "security_alert",
            "alert": {
                "id": alert.get("id"),
                "rule_id": alert.get("rule_id"),
                "rule_name": alert.get("rule_name"),
                "category": alert.get("category"),
                "severity": alert.get("severity"),
                "machine_name": alert.get("machine_name"),
                "source_ip": alert.get("source_ip"),
                "file_path": alert.get("file_path"),
                "title": alert.get("title"),
                "description": alert.get("description"),
                "details": alert.get("details", {}),
                "created_at": alert.get("created_at"),
            },
        }
        status, detail = self._post_json(url, payload)
        return self.db.log_soar_execution(
            alert_id=alert.get("id"),
            playbook_name="Webhook Shuffle SOAR",
            action_type="webhook_shuffle",
            target=url,
            status=status,
            response_detail=detail,
        )

    def test_shuffle_webhook(self, url: str) -> dict[str, Any]:
        sample_alert = {
            "id": None,
            "rule_id": "TEST-WEBHOOK",
            "rule_name": "Test de connectivité Shuffle SOAR",
            "category": "soar",
            "severity": "low",
            "machine_name": "integrasec-server",
            "source_ip": "127.0.0.1",
            "file_path": "",
            "title": "Test Webhook IntegraSec -> Shuffle SOAR",
            "description": "Vérification manuelle de l'intégration SOAR depuis l'interface IntegraSec.",
            "details": {"test": True},
            "created_at": None,
        }
        return self.send_shuffle_webhook(url, sample_alert)

    def execute_block_ip(
        self,
        alert: dict[str, Any] | None = None,
        *,
        ip_address: str | None = None,
        reason: str | None = None,
        settings: dict[str, str] | None = None,
        source: str = "playbook",
    ) -> dict[str, Any]:
        cfg = settings or self.db.get_settings()
        target_ip = ip_address or (alert.get("source_ip") if alert else "")
        alert_id = alert.get("id") if alert else None
        block_reason = reason or (alert.get("title") if alert else "Blocage IP")
        if not target_ip:
            return self.db.log_soar_execution(
                alert_id=alert_id,
                playbook_name="Playbook 1 — Auto-Blocage IP",
                action_type="block_ip",
                target="",
                status="failed",
                response_detail="Aucune adresse IP source à bloquer.",
            )
        try:
            target_ip = validated_ip(str(target_ip))
        except ValueError:
            return self.db.log_soar_execution(
                alert_id=alert_id,
                playbook_name="Playbook 1 — Auto-Blocage IP",
                action_type="block_ip",
                target=str(target_ip),
                status="failed",
                response_detail="Adresse IP source invalide.",
            )

        self.db.block_ip(target_ip, block_reason, alert_id=alert_id, source=source)
        mode = cfg.get("playbook_block_ip_mode", "dry_run")

        if mode == "active_pfsense":
            try:
                pf_host = validated_host(cfg.get("pfsense_host", "192.168.20.1"))
                pf_user = validated_ssh_user(cfg.get("pfsense_ssh_user", "soar"))
            except ValueError as exc:
                return self.db.log_soar_execution(
                    alert_id=alert_id,
                    playbook_name="Playbook 1 — Auto-Blocage IP",
                    action_type="block_ip",
                    target=target_ip,
                    status="failed",
                    response_detail=str(exc),
                )
            cmd = [
                "ssh",
                "-o",
                "BatchMode=yes",
                "-o",
                "ConnectTimeout=5",
                f"{pf_user}@{pf_host}",
                f"easyrule block wan {target_ip}",
            ]
            try:
                res = subprocess.run(cmd, capture_output=True, text=True, timeout=8, check=False)
                if res.returncode == 0:
                    exec_status = "success"
                    detail = f"IP {target_ip} ajoutée à la blocklist + pfSense easyrule OK: {res.stdout.strip()}"
                else:
                    exec_status = "failed"
                    detail = f"IP {target_ip} en blocklist locale; pfSense SSH erreur ({res.returncode}): {res.stderr.strip()}"
            except Exception as exc:
                exec_status = "failed"
                detail = f"IP {target_ip} en blocklist locale; pfSense SSH inaccessible: {exc}"
        elif mode == "active_local":
            sys_name = platform.system().lower()
            if sys_name == "windows":
                cmd = [
                    "netsh",
                    "advfirewall",
                    "firewall",
                    "add",
                    "rule",
                    f"name=IntegraSec_Block_{target_ip}",
                    "dir=in",
                    "action=block",
                    f"remoteip={target_ip}",
                ]
            else:
                cmd = ["iptables", "-I", "INPUT", "-s", target_ip, "-j", "DROP"]
            try:
                res = subprocess.run(cmd, capture_output=True, text=True, timeout=5, check=False)
                exec_status = "success" if res.returncode == 0 else "failed"
                detail = (
                    f"IP {target_ip} bloquée au pare-feu local ({' '.join(cmd)})"
                    if res.returncode == 0
                    else f"IP {target_ip} en blocklist DB; pare-feu local erreur: {res.stderr.strip()}"
                )
            except Exception as exc:
                exec_status = "failed"
                detail = f"IP {target_ip} en blocklist DB; pare-feu local indisponible: {exc}"
        else:
            exec_status = "dry_run"
            detail = (
                f"IP {target_ip} ajoutée à la blocklist active IntegraSec (mode simulation / dry-run — "
                f"commande pfSense prête : easyrule block wan {target_ip})."
            )

        self.db.add_event(
            category="soar",
            severity="high",
            source_ip=target_ip,
            title=f"SOAR Playbook 1 — IP bloquée : {target_ip}",
            details={"mode": mode, "alert_id": alert_id},
            raw_message=detail,
        )
        return self.db.log_soar_execution(
            alert_id=alert_id,
            playbook_name="Playbook 1 — Auto-Blocage IP",
            action_type="block_ip",
            target=target_ip,
            status=exec_status,
            response_detail=detail,
        )

    def execute_quarantine_file(
        self,
        *,
        machine_id: int,
        file_path: str,
        alert_id: int | None = None,
        playbook_name: str = "Playbook 2 — Quarantaine Fichier Compromis",
    ) -> dict[str, Any]:
        cmd = self.db.queue_command(
            machine_id=machine_id,
            command="quarantine_file",
            payload={"path": file_path, "alert_id": alert_id},
        )
        detail = f"Commande distante #{cmd['id']} (quarantine_file) mise en file pour la machine #{machine_id} : {file_path}"
        self.db.add_event(
            machine_id=machine_id,
            category="soar",
            severity="high",
            title=f"SOAR Playbook 2 — Quarantaine programmée : {file_path}",
            details={"command_id": cmd["id"], "file_path": file_path, "alert_id": alert_id},
            raw_message=detail,
        )
        return self.db.log_soar_execution(
            alert_id=alert_id,
            playbook_name=playbook_name,
            action_type="quarantine_file",
            target=f"machine#{machine_id}:{file_path}",
            status="queued",
            response_detail=detail,
        )

    def execute_create_ticket(
        self,
        alert: dict[str, Any],
        *,
        settings: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        cfg = settings or self.db.get_settings()
        inc = self.db.create_incident(
            alert_id=alert.get("id"),
            title=alert.get("title", "Incident de sécurité"),
            severity=alert.get("severity", "high"),
            summary=alert.get("description", ""),
        )
        detail = f"Ticket interne créé : {inc['ticket_ref']}"
        status = "success"

        thehive_url = (cfg.get("thehive_url") or "").strip().rstrip("/")
        thehive_key = (cfg.get("thehive_api_key") or "").strip()
        if thehive_url:
            try:
                thehive_url = validated_http_url(thehive_url).rstrip("/")
            except ValueError:
                thehive_url = ""
        if thehive_url and thehive_key:
            sev_map = {"low": 1, "medium": 2, "high": 3, "critical": 4}
            th_payload = {
                "title": f"[{inc['ticket_ref']}] {alert.get('title')}",
                "description": alert.get("description", ""),
                "type": alert.get("category", "siem"),
                "source": "IntegraSec",
                "sourceRef": inc["ticket_ref"],
                "severity": sev_map.get(alert.get("severity", "high"), 3),
            }
            th_status, th_detail = self._post_json(
                f"{thehive_url}/api/v1/alert",
                th_payload,
                headers={"Authorization": f"Bearer {thehive_key}"},
            )
            detail += f" | TheHive ({th_status}): {th_detail}"

        return self.db.log_soar_execution(
            alert_id=alert.get("id"),
            playbook_name="Playbook 3 — Création d'Incident / Ticket",
            action_type="create_ticket",
            target=inc["ticket_ref"],
            status=status,
            response_detail=detail,
        )

    @staticmethod
    def _post_json(
        url: str,
        payload: dict[str, Any],
        headers: dict[str, str] | None = None,
        timeout: float = 5.0,
    ) -> tuple[str, str]:
        data = json.dumps(payload).encode("utf-8")
        req_headers = {"Content-Type": "application/json", "User-Agent": "IntegraSec-SOAR/2.4.1"}
        if headers:
            req_headers.update(headers)
        try:
            url = validated_http_url(url)
        except ValueError as exc:
            return "failed", str(exc)
        last_err = ""
        opener = urllib.request.build_opener(_NoRedirect)
        for attempt in range(2):
            req = urllib.request.Request(url, data=data, headers=req_headers, method="POST")
            try:
                with opener.open(req, timeout=timeout) as resp:
                    body = resp.read(300).decode("utf-8", errors="replace").strip()
                    return "success", f"HTTP {resp.status} — {body or 'OK'}"
            except urllib.error.HTTPError as exc:
                body = exc.read(200).decode("utf-8", errors="replace").strip()
                last_err = f"HTTP {exc.code} — {body}"
                if exc.code < 500:
                    break
            except Exception as exc:
                last_err = f"Erreur réseau (essai {attempt + 1}/2) : {exc}"
        return "failed", last_err
