#!/usr/bin/env python3
"""IntegraSec Cross-Platform FIM & Mini-SIEM Agent (Linux & Windows).

Zero mandatory external dependencies (pure Python 3 standard library).
Uses watchdog automatically if installed for instant kernel inotify/FSEvents,
with a seamless fast-polling fallback so it works anywhere out of the box.
"""
from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import os
import platform
import shutil
import signal
import socket
import stat
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

AGENT_VERSION = "2.4.1"

try:
    from watchdog.events import FileSystemEventHandler
    from watchdog.observers import Observer

    HAS_WATCHDOG = True
except ImportError:
    HAS_WATCHDOG = False


def get_local_ip(server_url: str) -> str:
    try:
        host = server_url.split("://", 1)[-1].split("/", 1)[0].split(":")[0]
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect((host, 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


def get_system_metrics() -> tuple[float, float, float]:
    """Return (cpu_pct, ram_pct, disk_pct) using only standard library."""
    disk_pct = 0.0
    try:
        usage = shutil.disk_usage(os.path.abspath(os.sep))
        disk_pct = round(usage.used / usage.total * 100.0, 1) if usage.total else 0.0
    except Exception:
        pass

    ram_pct = 0.0
    cpu_pct = 0.0
    if platform.system().lower() == "linux":
        try:
            mem: dict[str, int] = {}
            with open("/proc/meminfo", "r", encoding="utf-8") as fh:
                for line in fh:
                    parts = line.split()
                    if len(parts) >= 2:
                        mem[parts[0].rstrip(":")] = int(parts[1])
            total = mem.get("MemTotal", 0)
            avail = mem.get("MemAvailable", mem.get("MemFree", 0))
            if total > 0:
                ram_pct = round((total - avail) / total * 100.0, 1)
        except Exception:
            pass
        try:
            load1 = os.getloadavg()[0]
            cpus = os.cpu_count() or 1
            cpu_pct = round(min(100.0, (load1 / cpus) * 100.0), 1)
        except Exception:
            pass
    return cpu_pct, ram_pct, disk_pct


def sha256_file(path: Path) -> str | None:
    h = hashlib.sha256()
    try:
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def file_metadata(path: Path) -> dict[str, Any] | None:
    try:
        st = path.stat()
        if not stat.S_ISREG(st.st_mode):
            return None
        digest = sha256_file(path)
        if digest is None:
            return None
        perms = oct(stat.S_IMODE(st.st_mode))
        return {
            "path": str(path.resolve()),
            "sha256": digest,
            "size": st.st_size,
            "permissions": perms,
            "mtime": st.st_mtime,
            "event_type": "scan",
        }
    except OSError:
        return None


def is_excluded(path_str: str, exclusions: list[str]) -> bool:
    norm = path_str.replace("\\", "/")
    base = os.path.basename(norm)
    for pat in exclusions:
        p = pat.strip()
        if not p:
            continue
        if fnmatch.fnmatch(norm, p) or fnmatch.fnmatch(base, p) or p.rstrip("/*") in norm:
            return True
    return False


class IntegraSecAgent:
    def __init__(
        self,
        *,
        server: str,
        key: str,
        name: str,
        paths: list[str],
        exclusions: list[str],
        realtime: bool,
        log_file: str,
        heartbeat_interval: int,
        scan_interval: int,
        quarantine_dir: str,
    ) -> None:
        self.server = server.rstrip("/")
        self.enrollment_key = key
        self.name = name
        self.watched_paths = paths
        self.exclusions = exclusions
        self.realtime = realtime
        self.log_file = log_file
        self.heartbeat_interval = heartbeat_interval
        self.scan_interval = scan_interval
        self.quarantine_dir = Path(quarantine_dir).expanduser()
        self.machine_id: int | None = None
        self.api_key: str = ""
        self.creds_path = Path.home() / ".integrasec" / f"{self.name}.json"
        self.stop_event = threading.Event()
        self._last_snapshot: dict[str, tuple[str, str]] = {}
        self._scan_lock = threading.Lock()
        self._observer = None

    def _http_post(self, endpoint: str, payload: dict[str, Any], auth: bool = True) -> dict[str, Any]:
        url = f"{self.server}{endpoint}"
        headers = {"Content-Type": "application/json", "User-Agent": f"IntegraSec-Agent/{AGENT_VERSION}"}
        if auth and self.api_key:
            headers["X-Agent-Key"] = self.api_key
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def _load_saved_credentials(self) -> bool:
        if not self.creds_path.exists():
            return False
        try:
            data = json.loads(self.creds_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return False
        if data.get("server") != self.server or not data.get("api_key") or not data.get("machine_id"):
            return False
        self.machine_id = int(data["machine_id"])
        self.api_key = str(data["api_key"])
        return True

    def _save_credentials(self) -> None:
        self.creds_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "server": self.server,
            "machine_id": self.machine_id,
            "api_key": self.api_key,
            "name": self.name,
        }
        self.creds_path.write_text(json.dumps(payload), encoding="utf-8")
        try:
            os.chmod(self.creds_path, 0o600)
        except OSError:
            pass

    def enroll(self) -> None:
        if self._load_saved_credentials():
            try:
                self._http_post(
                    "/api/agents/heartbeat",
                    {
                        "machine_id": self.machine_id,
                        "ip_address": get_local_ip(self.server),
                        "os_version": f"{platform.system()} {platform.release()}",
                        "agent_version": AGENT_VERSION,
                    },
                )
                print(f"[IntegraSec] Identifiants agent rechargés : machine_id={self.machine_id}", flush=True)
                return
            except Exception:
                self.machine_id = None
                self.api_key = ""
        os_type = platform.system().lower()
        os_version = f"{platform.system()} {platform.release()}"
        payload = {
            "token": self.enrollment_key,
            "name": self.name,
            "hostname": socket.gethostname(),
            "ip_address": get_local_ip(self.server),
            "os_type": os_type,
            "os_version": os_version,
            "agent_version": AGENT_VERSION,
            "watched_paths": self.watched_paths,
            "exclusions": self.exclusions,
            "realtime": self.realtime,
            "log_file": self.log_file,
        }
        res = self._http_post("/api/agents/enroll", payload, auth=False)
        self.machine_id = int(res["machine_id"])
        self.api_key = str(res["api_key"])
        self._save_credentials()
        if res.get("watched_paths") and not self.watched_paths:
            self.watched_paths = res["watched_paths"]
        if res.get("exclusions") and not self.exclusions:
            self.exclusions = res["exclusions"]
        if res.get("log_file") and not self.log_file:
            self.log_file = res["log_file"]
        print(f"[IntegraSec] Enrôlé avec succès : machine_id={self.machine_id}, nom='{self.name}'", flush=True)

    def collect_files(self) -> list[dict[str, Any]]:
        records: list[dict[str, Any]] = []
        for raw_p in self.watched_paths:
            p = Path(raw_p).expanduser()
            if not p.exists():
                continue
            if p.is_file():
                if not is_excluded(str(p), self.exclusions):
                    meta = file_metadata(p)
                    if meta:
                        records.append(meta)
            elif p.is_dir():
                for root, _dirs, files in os.walk(p):
                    if is_excluded(root, self.exclusions):
                        continue
                    for fn in files:
                        fp = Path(root) / fn
                        if is_excluded(str(fp), self.exclusions):
                            continue
                        meta = file_metadata(fp)
                        if meta:
                            records.append(meta)
        return records

    def run_fim_scan(self, mode: str = "scan") -> int:
        with self._scan_lock:
            records = self.collect_files()
            self._last_snapshot = {r["path"]: (r["sha256"], r["permissions"]) for r in records}
            if self.machine_id is None:
                return 0
            try:
                res = self._http_post(
                    "/api/agents/fim-report",
                    {"machine_id": self.machine_id, "mode": mode, "files": records},
                )
                stats = res.get("stats", {})
                print(
                    f"[IntegraSec] Scan FIM ({mode}) envoyé : {len(records)} fichiers "
                    f"(altérations={stats.get('tamper', 0)}, dérives={stats.get('drift', 0)}, alertes={stats.get('alerts', 0)})",
                    flush=True,
                )
            except Exception as exc:
                print(f"[IntegraSec] Erreur envoi FIM ({mode}): {exc}", file=sys.stderr, flush=True)
            return len(records)

    def send_single_fim_event(self, file_path: str, event_type: str) -> None:
        if self.machine_id is None or is_excluded(file_path, self.exclusions):
            return
        p = Path(file_path)
        if event_type == "deleted" or not p.exists():
            item = {"path": str(p.resolve()), "sha256": "", "size": 0, "permissions": "", "mtime": time.time(), "event_type": "deleted"}
            self._last_snapshot.pop(item["path"], None)
        else:
            meta = file_metadata(p)
            if not meta:
                return
            prev = self._last_snapshot.get(meta["path"])
            if prev == (meta["sha256"], meta["permissions"]):
                return
            self._last_snapshot[meta["path"]] = (meta["sha256"], meta["permissions"])
            meta["event_type"] = event_type
            item = meta
        try:
            self._http_post(
                "/api/agents/fim-report",
                {"machine_id": self.machine_id, "mode": "realtime", "files": [item]},
            )
            print(f"[IntegraSec] Événement FIM temps réel ({event_type}) : {item['path']}", flush=True)
        except Exception as exc:
            print(f"[IntegraSec] Erreur FIM temps réel: {exc}", file=sys.stderr, flush=True)

    def handle_command(self, cmd: dict[str, Any]) -> None:
        cmd_id = cmd["id"]
        action = cmd["command"]
        payload = cmd.get("payload", {})
        print(f"[IntegraSec] Exécution commande distante #{cmd_id} : {action}", flush=True)
        status = "completed"
        msg = ""
        q_dest = None
        try:
            if action == "scan_now":
                n = self.run_fim_scan(mode="scan")
                msg = f"Scan complet exécuté ({n} fichiers vérifiés)."
            elif action == "create_baseline":
                n = self.run_fim_scan(mode="baseline")
                msg = f"Nouvelle baseline SHA-256 créée ({n} fichiers)."
            elif action == "quarantine_file":
                target = Path(str(payload.get("path", "")))
                if not target.exists():
                    status = "failed"
                    msg = f"Fichier introuvable sur l'hôte : {target}"
                else:
                    self.quarantine_dir.mkdir(parents=True, exist_ok=True)
                    ts = int(time.time())
                    dest = self.quarantine_dir / f"{ts}_{target.name}.quarantined"
                    shutil.move(str(target), str(dest))
                    if platform.system().lower() != "windows":
                        try:
                            os.chmod(dest, 0o000)
                        except OSError:
                            pass
                    self._last_snapshot.pop(str(target.resolve()), None)
                    q_dest = str(dest)
                    msg = f"Fichier mis en quarantaine avec succès : {target} -> {dest}"
            elif action == "update_paths":
                new_paths = payload.get("watched_paths")
                if isinstance(new_paths, list):
                    self.watched_paths = [str(x) for x in new_paths]
                    n = self.run_fim_scan(mode="baseline")
                    msg = f"Chemins mis à jour ({len(self.watched_paths)} chemins, {n} fichiers)."
            else:
                status = "failed"
                msg = f"Commande inconnue : {action}"
        except Exception as exc:
            status = "failed"
            msg = f"Erreur d'exécution : {exc}"

        try:
            self._http_post(
                f"/api/agents/commands/{cmd_id}/complete",
                {"status": status, "result_message": msg, "quarantined_path": q_dest},
            )
        except Exception as exc:
            print(f"[IntegraSec] Erreur rapport commande #{cmd_id}: {exc}", file=sys.stderr, flush=True)

    def _heartbeat_loop(self) -> None:
        while not self.stop_event.is_set():
            if self.machine_id is not None:
                cpu, ram, disk = get_system_metrics()
                try:
                    res = self._http_post(
                        "/api/agents/heartbeat",
                        {
                            "machine_id": self.machine_id,
                            "ip_address": get_local_ip(self.server),
                            "agent_version": AGENT_VERSION,
                            "cpu_pct": cpu,
                            "ram_pct": ram,
                            "disk_pct": disk,
                            "files_count": len(self._last_snapshot),
                        },
                    )
                    for cmd in res.get("commands", []):
                        self.handle_command(cmd)
                except Exception as exc:
                    print(f"[IntegraSec] Heartbeat échoué : {exc}", file=sys.stderr, flush=True)
            self.stop_event.wait(self.heartbeat_interval)

    def _polling_loop(self) -> None:
        interval = 2.0 if (self.realtime and not HAS_WATCHDOG) else float(self.scan_interval)
        while not self.stop_event.wait(interval):
            self.run_fim_scan(mode="scan")

    def _log_tail_loop(self) -> None:
        if not self.log_file:
            return
        p = Path(self.log_file)
        offset = p.stat().st_size if p.exists() else 0
        while not self.stop_event.is_set():
            try:
                if p.exists():
                    size = p.stat().st_size
                    if size < offset:
                        offset = 0
                    if size > offset:
                        with open(p, "r", encoding="utf-8", errors="replace") as fh:
                            fh.seek(offset)
                            new_lines = [ln.strip() for ln in fh.readlines() if ln.strip()]
                            offset = fh.tell()
                        if new_lines and self.machine_id is not None:
                            self._http_post(
                                "/api/logs/ingest",
                                {"machine_id": self.machine_id, "category": "auth", "lines": new_lines},
                            )
            except Exception as exc:
                print(f"[IntegraSec] Erreur lecture log {self.log_file}: {exc}", file=sys.stderr, flush=True)
            self.stop_event.wait(1.0)

    def _start_watchdog(self) -> None:
        if not (self.realtime and HAS_WATCHDOG):
            return

        agent = self

        class Handler(FileSystemEventHandler):
            def on_modified(self, event):
                if not event.is_directory:
                    agent.send_single_fim_event(event.src_path, "modified")

            def on_created(self, event):
                if not event.is_directory:
                    agent.send_single_fim_event(event.src_path, "created")

            def on_deleted(self, event):
                if not event.is_directory:
                    agent.send_single_fim_event(event.src_path, "deleted")

        obs = Observer()
        handler = Handler()
        watched_any = False
        for raw_p in self.watched_paths:
            p = Path(raw_p).expanduser()
            if p.is_dir():
                obs.schedule(handler, str(p), recursive=True)
                watched_any = True
        if watched_any:
            obs.start()
            self._observer = obs
            print("[IntegraSec] Surveillance temps réel Watchdog/Inotify active.", flush=True)

    def run(self) -> None:
        self.enroll()
        self.run_fim_scan(mode="scan")
        self._start_watchdog()

        threads = [
            threading.Thread(target=self._heartbeat_loop, daemon=True),
            threading.Thread(target=self._polling_loop, daemon=True),
        ]
        if self.log_file:
            threads.append(threading.Thread(target=self._log_tail_loop, daemon=True))
        for t in threads:
            t.start()

        try:
            while not self.stop_event.is_set():
                time.sleep(0.5)
        except KeyboardInterrupt:
            pass
        finally:
            self.stop_event.set()
            if self._observer is not None:
                self._observer.stop()
                self._observer.join(timeout=3)
            print("[IntegraSec] Agent arrêté proprement.", flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description="IntegraSec FIM & Mini-SIEM Agent")
    parser.add_argument("--server", required=True, help="URL du serveur IntegraSec (ex: http://127.0.0.1:9092)")
    parser.add_argument("--key", required=True, help="Clé d'enrôlement HMAC générée dans l'interface")
    parser.add_argument("--name", default=socket.gethostname(), help="Nom de la machine dans IntegraSec")
    parser.add_argument("--paths", default="", help="Chemins à surveiller séparés par des virgules")
    parser.add_argument("--exclusions", default="/var/log/*,*.tmp,*.swp", help="Motifs d'exclusion séparés par des virgules")
    parser.add_argument("--log-file", default="", help="Fichier log d'authentification à surveiller (ex: /var/log/auth.log)")
    parser.add_argument("--realtime", action="store_true", help="Activer la détection FIM temps réel")
    parser.add_argument("--heartbeat-interval", type=int, default=5, help="Intervalle heartbeat en secondes")
    parser.add_argument("--scan-interval", type=int, default=30, help="Intervalle scan complet en secondes")
    parser.add_argument("--quarantine-dir", default="~/.integrasec_quarantine", help="Dossier de quarantaine local")
    args = parser.parse_args()

    paths = [p.strip() for p in args.paths.split(",") if p.strip()]
    exclusions = [e.strip() for e in args.exclusions.split(",") if e.strip()]

    agent = IntegraSecAgent(
        server=args.server,
        key=args.key,
        name=args.name,
        paths=paths,
        exclusions=exclusions,
        realtime=args.realtime,
        log_file=args.log_file,
        heartbeat_interval=args.heartbeat_interval,
        scan_interval=args.scan_interval,
        quarantine_dir=args.quarantine_dir,
    )

    def _sig_handler(_signum, _frame):
        agent.stop_event.set()

    signal.signal(signal.SIGTERM, _sig_handler)
    signal.signal(signal.SIGINT, _sig_handler)
    agent.run()


if __name__ == "__main__":
    main()
