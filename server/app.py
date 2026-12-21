"""FastAPI application for IntegraSec Mini-SIEM, FIM & SOAR."""
from __future__ import annotations

import csv
import hmac
import io
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any

from fastapi import FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from urllib.parse import parse_qs

from .config import APP_VERSION, BASE_DIR, DB_PATH, NODE_NAME, SYSLOG_HOST, SYSLOG_PORT
from .dashboard_auth import (
    clear_session_cookie,
    dashboard_authenticated,
    dashboard_viewer,
    login_page,
    password_configured,
    path_needs_dashboard_auth,
    same_origin_write,
    set_session_cookie,
    unauthenticated_response,
    verify_password,
)
from .db import Database, compute_hmac, parse_iso
from .detector import DetectionEngine
from .http_utils import public_base_url
from .security import validated_host, validated_http_url, validated_ip, validated_ssh_user
from .soar import SoarEngine
from .syslog_server import start_syslog_server

WEB_DIR = BASE_DIR / "web"
AGENT_FILE = BASE_DIR / "agent" / "integrasec_agent.py"

db = Database(DB_PATH)
soar = SoarEngine(db)
detector = DetectionEngine(db, soar)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    transport = None
    try:
        transport = await start_syslog_server(SYSLOG_HOST, SYSLOG_PORT, detector)
    except Exception:
        transport = None
    try:
        yield
    finally:
        if transport is not None:
            transport.close()


app = FastAPI(
    title="IntegraSec Mini-SIEM & FIM",
    version=APP_VERSION,
    lifespan=lifespan,
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)

if (WEB_DIR / "static").exists():
    app.mount("/static", StaticFiles(directory=str(WEB_DIR / "static")), name="static")


@app.middleware("http")
async def dashboard_auth_middleware(request: Request, call_next):
    has_agent_key = bool(request.headers.get("x-agent-key"))
    path = request.url.path
    authed = dashboard_authenticated(request)
    request.state.dashboard_authenticated = authed
    if path_needs_dashboard_auth(path, has_agent_key) and not authed:
        return unauthenticated_response(request)
    if (
        authed
        and request.method in ("POST", "PUT", "PATCH", "DELETE")
        and path_needs_dashboard_auth(path, has_agent_key)
        and not same_origin_write(request)
    ):
        return JSONResponse(
            {"detail": "Origine de la requête refusée"},
            status_code=403,
            headers={"Cache-Control": "private, no-store"},
        )
    response = await call_next(request)
    if path.startswith("/api/") or path in ("/", "/login"):
        response.headers["Cache-Control"] = "private, no-store"
    return response


# ---------- Pydantic Models ----------
class EnrollmentTokenCreate(BaseModel):
    machine_name: str = Field(..., min_length=1, max_length=120)
    os_type: str = "linux"
    env: str = "Production"
    tags: list[str] = Field(default_factory=list)
    watched_paths: list[str] = Field(default_factory=lambda: ["/etc", "/var/www"])
    exclusions: list[str] = Field(default_factory=lambda: ["/var/log/*", "*.tmp"])
    realtime: bool = True
    log_file: str = ""
    ttl_hours: int = 24


class AgentEnrollRequest(BaseModel):
    token: str
    name: str | None = None
    hostname: str
    ip_address: str = "127.0.0.1"
    os_type: str = "linux"
    os_version: str = ""
    agent_version: str = APP_VERSION
    watched_paths: list[str] | None = Field(default=None, max_length=64)
    exclusions: list[str] | None = Field(default=None, max_length=64)
    realtime: bool | None = None
    log_file: str | None = None


class AgentHeartbeatRequest(BaseModel):
    machine_id: int
    ip_address: str | None = None
    os_version: str | None = None
    agent_version: str | None = None
    cpu_pct: float = 0.0
    ram_pct: float = 0.0
    disk_pct: float = 0.0
    files_count: int | None = None


class FimFileItem(BaseModel):
    path: str
    sha256: str = ""
    size: int = 0
    permissions: str = ""
    mtime: float = 0.0
    event_type: str = "scan"


class FimReportRequest(BaseModel):
    machine_id: int
    mode: str = "scan"  # baseline | scan | realtime
    files: list[FimFileItem] = Field(default_factory=list, max_length=5000)


class CommandCompleteRequest(BaseModel):
    status: str = "completed"  # completed | failed
    result_message: str = ""
    quarantined_path: str | None = None


class LogIngestRequest(BaseModel):
    machine_id: int | None = None
    source_ip: str = ""
    category: str = "auth"
    lines: list[str] = Field(default_factory=list, max_length=500)


class QueueCommandRequest(BaseModel):
    command: str
    payload: dict[str, Any] = Field(default_factory=dict)


class AlertStatusUpdate(BaseModel):
    status: str  # open | investigating | resolved


class ManualBlockIPRequest(BaseModel):
    ip_address: str
    reason: str = "Blocage manuel depuis l'interface SOC"


class WebhookTestRequest(BaseModel):
    url: str


class SimulateBruteforceRequest(BaseModel):
    attacker_ip: str = "185.220.101.42"
    username: str = "root"
    attempts: int = 6


# ---------- Helper ----------
def _require_agent_auth(machine_id: int, x_agent_key: str | None) -> dict[str, Any]:
    if not x_agent_key:
        raise HTTPException(status_code=401, detail="En-tête X-Agent-Key manquant")
    machine = db.get_machine_by_key(x_agent_key)
    if not machine or machine["id"] != machine_id:
        raise HTTPException(status_code=403, detail="Clé agent invalide pour cette machine")
    return machine


# ---------- Web UI ----------
@app.get("/login", response_class=HTMLResponse)
def login_form(request: Request) -> HTMLResponse:
    if dashboard_authenticated(request):
        return RedirectResponse("/", status_code=303)
    return login_page(configured=password_configured())


@app.post("/login")
async def login_submit(request: Request):
    if not same_origin_write(request) and (request.headers.get("sec-fetch-site") or request.headers.get("origin")):
        return login_page("Origine de la requête refusée.", configured=password_configured())
    if not password_configured():
        return login_page(configured=False)
    raw = (await request.body()).decode("utf-8", errors="replace")
    password = (parse_qs(raw).get("password") or [""])[0].strip()
    if not verify_password(password):
        return login_page("Mot de passe incorrect.")
    response = RedirectResponse("/", status_code=303)
    set_session_cookie(response, request)
    return response


@app.post("/logout")
def logout(request: Request):
    response = RedirectResponse("/login", status_code=303)
    clear_session_cookie(response, request)
    return response


@app.get("/", response_class=HTMLResponse)
def index() -> HTMLResponse:
    idx = WEB_DIR / "index.html"
    if not idx.exists():
        return HTMLResponse("<h1>IntegraSec API running</h1><p>UI file missing.</p>")
    return HTMLResponse(idx.read_text(encoding="utf-8"), headers={"Cache-Control": "private, no-store"})


# ---------- Health & Summary ----------
@app.get("/api/health")
def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "version": APP_VERSION,
        "node_name": NODE_NAME,
        "syslog_udp_port": SYSLOG_PORT,
    }


@app.get("/api/me")
def current_viewer(request: Request) -> dict[str, Any]:
    if not dashboard_authenticated(request):
        raise HTTPException(status_code=401, detail="Authentification du tableau de bord requise")
    return dashboard_viewer()


@app.get("/api/summary")
def summary() -> dict[str, Any]:
    data = db.get_summary()
    data["version"] = APP_VERSION
    data["node_name"] = NODE_NAME
    data["syslog_udp_port"] = SYSLOG_PORT
    return data


# ---------- Enrollment Tokens ----------
@app.post("/api/enrollment-tokens")
def create_token(req: EnrollmentTokenCreate, request: Request) -> dict[str, Any]:
    tok = db.create_enrollment_token(
        machine_name=req.machine_name.strip(),
        os_type=req.os_type.strip().lower(),
        env=req.env.strip(),
        tags=req.tags,
        watched_paths=[p.strip() for p in req.watched_paths if p.strip()],
        exclusions=[e.strip() for e in req.exclusions if e.strip()],
        realtime=req.realtime,
        log_file=req.log_file.strip(),
        ttl_hours=req.ttl_hours,
    )
    base_url = public_base_url(request)
    paths_arg = ",".join(tok["watched_paths"])
    rt_flag = " --realtime" if tok["realtime"] else ""
    log_flag = f" --log-file '{tok['log_file']}'" if tok["log_file"] else ""
    tok["linux_command"] = (
        f"curl -sSL {base_url}/install.sh | sudo bash -s -- "
        f"--server {base_url} --key {tok['token']} --name {tok['machine_name']} "
        f"--paths '{paths_arg}'{log_flag}{rt_flag}"
    )
    tok["windows_command"] = (
        f"irm {base_url}/install.ps1 | iex; "
        f"Install-IntegraSecAgent -Server '{base_url}' -Key '{tok['token']}' "
        f"-Name '{tok['machine_name']}' -Paths '{paths_arg}'"
    )
    tok["python_direct_command"] = (
        f"python3 integrasec_agent.py --server {base_url} --key {tok['token']} "
        f"--name {tok['machine_name']} --paths '{paths_arg}'{' --realtime' if tok['realtime'] else ''}"
    )
    return tok


@app.get("/api/enrollment-tokens")
def list_tokens() -> list[dict[str, Any]]:
    return db.list_enrollment_tokens()


@app.delete("/api/enrollment-tokens/{token_id}")
def revoke_token(token_id: int) -> dict[str, Any]:
    ok = db.revoke_token(token_id)
    if not ok:
        raise HTTPException(status_code=404, detail="Clé d'enrôlement introuvable")
    return {"revoked": True, "id": token_id}


# ---------- Agent API ----------
@app.post("/api/agents/enroll")
def enroll_agent(req: AgentEnrollRequest, request: Request) -> dict[str, Any]:
    token_value = req.token.strip()
    tok = db.get_enrollment_token(token_value)
    if not tok:
        raise HTTPException(status_code=401, detail="Clé d'enrôlement invalide")
    expected_sig = compute_hmac(token_value)
    if not hmac.compare_digest(str(tok.get("hmac_sig") or ""), expected_sig):
        raise HTTPException(status_code=401, detail="Clé d'enrôlement invalide")
    if tok["revoked"]:
        raise HTTPException(status_code=403, detail="Clé d'enrôlement révoquée")
    if tok.get("used_at"):
        raise HTTPException(status_code=403, detail="Clé d'enrôlement déjà utilisée")
    exp = parse_iso(tok["expires_at"])
    if exp and datetime.now(timezone.utc) > exp:
        raise HTTPException(status_code=403, detail="Clé d'enrôlement expirée")
    consumed = db.consume_enrollment_token(token_value)
    if not consumed:
        raise HTTPException(status_code=403, detail="Clé d'enrôlement déjà utilisée")
    tok = consumed

    client_ip = req.ip_address or (request.client.host if request.client else "127.0.0.1")
    name = (req.name or tok["machine_name"] or req.hostname).strip()
    watched_paths = req.watched_paths if req.watched_paths is not None and len(req.watched_paths) > 0 else tok["watched_paths"]
    exclusions = req.exclusions if req.exclusions is not None else tok["exclusions"]
    realtime = req.realtime if req.realtime is not None else tok["realtime"]
    log_file = req.log_file if req.log_file is not None else tok["log_file"]

    machine = db.upsert_machine(
        name=name,
        hostname=req.hostname,
        ip_address=client_ip,
        os_type=req.os_type.lower(),
        os_version=req.os_version,
        agent_version=req.agent_version,
        env=tok["env"],
        tags=tok["tags"],
        watched_paths=watched_paths,
        exclusions=exclusions,
        realtime=realtime,
        log_file=log_file,
    )
    db.add_event(
        machine_id=machine["id"],
        machine_name=machine["name"],
        category="heartbeat",
        severity="info",
        source_ip=client_ip,
        title=f"Agent enrôlé : {machine['name']} ({req.os_version or req.os_type})",
        details={"watched_paths": watched_paths, "realtime": realtime},
        raw_message=f"Enrôlement HMAC validé pour {machine['name']} ({client_ip}).",
    )
    return {
        "machine_id": machine["id"],
        "api_key": machine["api_key"],
        "name": machine["name"],
        "watched_paths": machine["watched_paths"],
        "exclusions": machine["exclusions"],
        "realtime": machine["realtime"],
        "log_file": machine["log_file"],
    }


@app.post("/api/agents/heartbeat")
def agent_heartbeat(
    req: AgentHeartbeatRequest,
    x_agent_key: str | None = Header(default=None),
) -> dict[str, Any]:
    machine = _require_agent_auth(req.machine_id, x_agent_key)
    updated = db.update_heartbeat(
        req.machine_id,
        ip_address=req.ip_address,
        os_version=req.os_version,
        agent_version=req.agent_version,
        cpu_pct=req.cpu_pct,
        ram_pct=req.ram_pct,
        disk_pct=req.disk_pct,
        files_count=req.files_count,
    )
    commands = db.fetch_pending_commands(req.machine_id)
    db.add_event(
        machine_id=machine["id"],
        machine_name=machine["name"],
        category="heartbeat",
        severity="info",
        source_ip=(updated or machine)["ip_address"],
        title=f"Heartbeat FIM validé • CPU {req.cpu_pct:.0f}% • RAM {req.ram_pct:.0f}%",
        details={"cpu_pct": req.cpu_pct, "ram_pct": req.ram_pct, "disk_pct": req.disk_pct, "commands_sent": len(commands)},
        raw_message=f"SYN-ACK ok • {machine['name']} ({(updated or machine)['ip_address']})",
    )
    return {"ok": True, "commands": commands}


@app.post("/api/agents/fim-report")
def agent_fim_report(
    req: FimReportRequest,
    x_agent_key: str | None = Header(default=None),
) -> dict[str, Any]:
    machine = _require_agent_auth(req.machine_id, x_agent_key)
    stats = detector.process_fim_report(
        machine,
        [f.model_dump() for f in req.files],
        mode=req.mode,
    )
    return {"ok": True, "stats": stats}


@app.post("/api/agents/fim")
def agent_fim_report_alias(
    req: FimReportRequest,
    x_agent_key: str | None = Header(default=None),
) -> dict[str, Any]:
    return agent_fim_report(req, x_agent_key)


@app.post("/api/agents/commands/{command_id}/complete")
def agent_command_complete(
    command_id: int,
    req: CommandCompleteRequest,
    x_agent_key: str | None = Header(default=None),
) -> dict[str, Any]:
    if not x_agent_key:
        raise HTTPException(status_code=401, detail="En-tête X-Agent-Key manquant")
    machine = db.get_machine_by_key(x_agent_key)
    if not machine:
        raise HTTPException(status_code=403, detail="Clé agent invalide")
    existing = db.get_command(command_id)
    if not existing or existing.get("machine_id") != machine["id"]:
        raise HTTPException(status_code=404, detail="Commande introuvable")
    if req.status not in ("completed", "failed"):
        raise HTTPException(status_code=400, detail="Statut de commande invalide")
    cmd = db.complete_command(command_id, req.status, req.result_message, machine_id=machine["id"])
    if not cmd:
        raise HTTPException(status_code=404, detail="Commande introuvable")
    if cmd["command"] == "quarantine_file" and req.status == "completed":
        orig_path = cmd["payload"].get("path", "")
        if orig_path:
            db.mark_file_quarantined(machine["id"], orig_path)
        db.log_soar_execution(
            alert_id=cmd["payload"].get("alert_id"),
            playbook_name="Playbook 2 — Quarantaine Fichier Compromis",
            action_type="quarantine_file",
            target=f"{machine['name']}:{orig_path}",
            status="success",
            response_detail=req.result_message or f"Fichier déplacé en quarantaine ({req.quarantined_path or ''})",
        )
    db.add_event(
        machine_id=machine["id"],
        machine_name=machine["name"],
        category="soar",
        severity="info" if req.status == "completed" else "high",
        source_ip=machine["ip_address"],
        title=f"Commande agent '{cmd['command']}' : {req.status}",
        details={"command_id": command_id, "result": req.result_message},
        raw_message=req.result_message,
    )
    return {"ok": True, "command": cmd}


# ---------- Log Ingestion ----------
@app.post("/api/logs/ingest")
def ingest_logs(
    req: LogIngestRequest,
    request: Request,
    x_agent_key: str | None = Header(default=None),
) -> dict[str, Any]:
    machine = None
    if req.machine_id is not None and x_agent_key:
        machine = _require_agent_auth(req.machine_id, x_agent_key)
    elif x_agent_key:
        machine = db.get_machine_by_key(x_agent_key)
        if not machine:
            raise HTTPException(status_code=403, detail="Clé agent invalide")
    elif req.machine_id is not None:
        if not dashboard_authenticated(request):
            raise HTTPException(status_code=401, detail="Authentification du tableau de bord requise")
        machine = db.get_machine(req.machine_id)
    else:
        if not dashboard_authenticated(request):
            raise HTTPException(status_code=401, detail="Authentification du tableau de bord requise")
    src_ip = req.source_ip or (machine["ip_address"] if machine else (request.client.host if request.client else ""))
    alerts_triggered = 0
    for line in req.lines:
        res = detector.process_log_line(line, source_ip=src_ip, machine=machine, category=req.category)
        if res.get("alert_triggered"):
            alerts_triggered += 1
    return {"ok": True, "ingested": len(req.lines), "alerts_triggered": alerts_triggered}


@app.post("/api/agents/events")
def agent_events_alias(
    req: LogIngestRequest,
    request: Request,
    x_agent_key: str | None = Header(default=None),
) -> dict[str, Any]:
    return ingest_logs(req, request, x_agent_key)


# ---------- Machines ----------
@app.get("/api/machines")
def list_machines() -> list[dict[str, Any]]:
    return db.list_machines()


@app.get("/api/machines/export.csv")
def export_machines_csv() -> StreamingResponse:
    machines = db.list_machines()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["ID", "Nom", "Hostname", "IP", "OS", "Version Agent", "Statut", "Risque", "Fichiers", "Dérives", "Dernier Heartbeat"])
    for m in machines:
        writer.writerow([
            m["id"], m["name"], m["hostname"], m["ip_address"],
            m["os_version"] or m["os_type"], m["agent_version"],
            m["status"], m["risk_level"], m["files_count"], m["drift_count"], m["last_heartbeat"],
        ])
    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=integrasec_machines.csv"},
    )


@app.get("/api/machines/{machine_id}")
def get_machine(machine_id: int) -> dict[str, Any]:
    m = db.get_machine(machine_id)
    if not m:
        raise HTTPException(status_code=404, detail="Machine introuvable")
    m["recent_commands"] = db.list_commands(machine_id=machine_id, limit=20)
    return m


@app.delete("/api/machines/{machine_id}")
def delete_machine(machine_id: int) -> dict[str, Any]:
    if not db.delete_machine(machine_id):
        raise HTTPException(status_code=404, detail="Machine introuvable")
    return {"deleted": True, "id": machine_id}


@app.post("/api/machines/{machine_id}/commands")
def queue_machine_command(machine_id: int, req: QueueCommandRequest) -> dict[str, Any]:
    m = db.get_machine(machine_id)
    if not m:
        raise HTTPException(status_code=404, detail="Machine introuvable")
    if req.command not in ("scan_now", "create_baseline", "quarantine_file", "update_paths"):
        raise HTTPException(status_code=400, detail="Commande non supportée")
    if req.command == "quarantine_file":
        path = str(req.payload.get("path", "")).strip()
        if not path:
            raise HTTPException(status_code=400, detail="Chemin du fichier requis")
        exec_log = soar.execute_quarantine_file(
            machine_id=machine_id,
            file_path=path,
            alert_id=req.payload.get("alert_id"),
            playbook_name="Action manuelle — Quarantaine fichier",
        )
        return {"ok": True, "soar_execution": exec_log}
    cmd = db.queue_command(machine_id, req.command, req.payload)
    db.add_event(
        machine_id=machine_id,
        machine_name=m["name"],
        category="fim",
        severity="info",
        source_ip=m["ip_address"],
        title=f"Commande '{req.command}' envoyée à {m['name']}",
        details=req.payload,
        raw_message=f"Commande #{cmd['id']} ({req.command}) mise en file d'attente.",
    )
    return {"ok": True, "command": cmd}


# ---------- Files (FIM) ----------
@app.get("/api/files")
def list_files(
    machine_id: int | None = Query(default=None),
    status: str | None = Query(default=None),
    search: str | None = Query(default=None),
    limit: int = Query(default=300, le=1000),
) -> list[dict[str, Any]]:
    return db.list_files(machine_id=machine_id, status=status, search=search, limit=limit)


@app.get("/api/files/{file_id}")
def get_file(file_id: int) -> dict[str, Any]:
    f = db.get_file(file_id)
    if not f:
        raise HTTPException(status_code=404, detail="Fichier introuvable")
    return f


@app.post("/api/files/{file_id}/accept-baseline")
def accept_file_baseline(file_id: int) -> dict[str, Any]:
    res = db.accept_file_baseline(file_id)
    if not res:
        raise HTTPException(status_code=404, detail="Fichier introuvable")
    db.add_event(
        machine_id=res["machine_id"],
        category="fim",
        severity="info",
        title=f"Nouvelle baseline acceptée : {res['path']}",
        details={"file_id": file_id, "sha256": res["current_sha256"]},
        raw_message=f"Hash SHA-256 validé comme nouvelle référence pour {res['path']}.",
    )
    return {"ok": True, "file": res}


@app.post("/api/files/{file_id}/quarantine")
def quarantine_file_by_id(file_id: int) -> dict[str, Any]:
    f = db.get_file(file_id)
    if not f:
        raise HTTPException(status_code=404, detail="Fichier introuvable")
    exec_log = soar.execute_quarantine_file(
        machine_id=f["machine_id"],
        file_path=f["path"],
        playbook_name="Action manuelle — Quarantaine fichier FIM",
    )
    return {"ok": True, "soar_execution": exec_log}


# ---------- Events ----------
@app.get("/api/events")
def list_events(
    category: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    search: str | None = Query(default=None),
    limit: int = Query(default=200, le=1000),
) -> list[dict[str, Any]]:
    return db.list_events(category=category, severity=severity, search=search, limit=limit)


# ---------- Alerts ----------
@app.get("/api/alerts")
def list_alerts(
    status: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    limit: int = Query(default=200, le=1000),
) -> list[dict[str, Any]]:
    return db.list_alerts(status=status, severity=severity, limit=limit)


@app.patch("/api/alerts/{alert_id}")
def update_alert(alert_id: int, req: AlertStatusUpdate) -> dict[str, Any]:
    if req.status not in ("open", "investigating", "resolved"):
        raise HTTPException(status_code=400, detail="Statut invalide")
    updated = db.update_alert_status(alert_id, req.status)
    if not updated:
        raise HTTPException(status_code=404, detail="Alerte introuvable")
    return updated


@app.post("/api/alerts/{alert_id}/block-ip")
def alert_block_ip(alert_id: int) -> dict[str, Any]:
    alert = db.get_alert(alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alerte introuvable")
    if not alert.get("source_ip"):
        raise HTTPException(status_code=400, detail="Cette alerte ne contient pas d'adresse IP source")
    exec_log = soar.execute_block_ip(alert, source="manual")
    return {"ok": True, "soar_execution": exec_log}


@app.post("/api/alerts/{alert_id}/quarantine")
def alert_quarantine(alert_id: int) -> dict[str, Any]:
    alert = db.get_alert(alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alerte introuvable")
    if not alert.get("machine_id") or not alert.get("file_path"):
        raise HTTPException(status_code=400, detail="Cette alerte ne cible pas un fichier surveillé")
    exec_log = soar.execute_quarantine_file(
        machine_id=alert["machine_id"],
        file_path=alert["file_path"],
        alert_id=alert["id"],
        playbook_name="Action manuelle — Quarantaine depuis alerte",
    )
    return {"ok": True, "soar_execution": exec_log}


# ---------- SOAR ----------
@app.get("/api/soar/executions")
def list_soar_executions(limit: int = Query(default=150, le=500)) -> list[dict[str, Any]]:
    return db.list_soar_executions(limit=limit)


@app.get("/api/soar/blocked-ips")
def list_blocked_ips(active_only: bool = True) -> list[dict[str, Any]]:
    return db.list_blocked_ips(active_only=active_only)


@app.post("/api/soar/blocked-ips")
def manual_block_ip(req: ManualBlockIPRequest) -> dict[str, Any]:
    try:
        ip_address = validated_ip(req.ip_address)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    exec_log = soar.execute_block_ip(ip_address=ip_address, reason=req.reason, source="manual")
    return {"ok": True, "soar_execution": exec_log}


@app.delete("/api/soar/blocked-ips/{block_id}")
def unblock_ip(block_id: int) -> dict[str, Any]:
    if not db.unblock_ip(block_id):
        raise HTTPException(status_code=404, detail="Entrée introuvable")
    return {"unblocked": True, "id": block_id}


@app.get("/api/soar/incidents")
def list_incidents() -> list[dict[str, Any]]:
    return db.list_incidents()


@app.post("/api/soar/test-webhook")
def test_webhook(req: WebhookTestRequest) -> dict[str, Any]:
    url = req.url.strip()
    if not url:
        raise HTTPException(status_code=400, detail="URL Webhook requise")
    try:
        url = validated_http_url(url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return soar.test_shuffle_webhook(url)


# ---------- Settings ----------
@app.get("/api/settings")
def get_settings() -> dict[str, str]:
    return db.get_settings()


@app.put("/api/settings")
def update_settings(payload: dict[str, Any]) -> dict[str, str]:
    cleaned = dict(payload)
    try:
        if str(cleaned.get("shuffle_webhook_url") or "").strip():
            cleaned["shuffle_webhook_url"] = validated_http_url(str(cleaned["shuffle_webhook_url"]))
        if str(cleaned.get("thehive_url") or "").strip():
            cleaned["thehive_url"] = validated_http_url(str(cleaned["thehive_url"]))
        if str(cleaned.get("pfsense_host") or "").strip():
            cleaned["pfsense_host"] = validated_host(str(cleaned["pfsense_host"]))
        if str(cleaned.get("pfsense_ssh_user") or "").strip():
            cleaned["pfsense_ssh_user"] = validated_ssh_user(str(cleaned["pfsense_ssh_user"]))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return db.update_settings(cleaned)


# ---------- Optional Live Detection Test Tool ----------
@app.post("/api/test/simulate-bruteforce")
def simulate_bruteforce(req: SimulateBruteforceRequest) -> dict[str, Any]:
    """Explicitly labeled SOC test tool: feeds real SSH failed login lines into the correlation engine."""
    triggered = 0
    for i in range(max(1, min(req.attempts, 20))):
        line = (
            f"Dec 19 20:00:{i:02d} target-srv sshd[4421]: "
            f"Failed password for invalid user {req.username} from {req.attacker_ip} port {50210 + i} ssh2"
        )
        res = detector.process_log_line(line, source_ip=req.attacker_ip, category="auth")
        if res.get("alert_triggered"):
            triggered += 1
    return {"ok": True, "lines_sent": req.attempts, "alerts_triggered": triggered}


# ---------- Dynamic Agent Download & Installers ----------
@app.get("/download/agent.py")
def download_agent_py() -> FileResponse:
    if not AGENT_FILE.exists():
        raise HTTPException(status_code=404, detail="Fichier agent introuvable")
    return FileResponse(str(AGENT_FILE), media_type="text/x-python", filename="integrasec_agent.py")


@app.get("/download/config/{token}", response_class=PlainTextResponse)
def download_agent_config(token: str, request: Request) -> PlainTextResponse:
    tok = db.get_enrollment_token(token)
    if not tok:
        raise HTTPException(status_code=404, detail="Clé d'enrôlement introuvable")
    base_url = public_base_url(request)
    paths_yaml = "\n".join(f"  - {p}" for p in tok["watched_paths"])
    excl_yaml = "\n".join(f"  - {e}" for e in tok["exclusions"])
    content = (
        f"# Configuration Agent IntegraSec v{APP_VERSION}\n"
        f"server: {base_url}\n"
        f"enrollment_key: {tok['token']}\n"
        f"machine_name: {tok['machine_name']}\n"
        f"environment: {tok['env']}\n"
        f"realtime: {'true' if tok['realtime'] else 'false'}\n"
        f"log_file: \"{tok['log_file']}\"\n"
        f"watched_paths:\n{paths_yaml}\n"
        f"exclusions:\n{excl_yaml}\n"
    )
    return PlainTextResponse(
        content,
        headers={"Content-Disposition": f"attachment; filename=integrasec-{tok['machine_name']}.yaml"},
    )


@app.get("/install.sh", response_class=PlainTextResponse)
def serve_install_sh(request: Request) -> PlainTextResponse:
    base_url = public_base_url(request)
    script = f"""#!/usr/bin/env bash
set -euo pipefail
SERVER="{base_url}"
KEY=""
NAME="$(hostname)"
PATHS="/etc,/var/www"
LOG_FILE="/var/log/auth.log"
REALTIME=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --server) SERVER="$2"; shift 2 ;;
    --key) KEY="$2"; shift 2 ;;
    --name) NAME="$2"; shift 2 ;;
    --paths) PATHS="$2"; shift 2 ;;
    --log-file) LOG_FILE="$2"; shift 2 ;;
    --realtime) REALTIME="--realtime"; shift ;;
    *) shift ;;
  esac
done

if [[ -z "$KEY" ]]; then
  echo "[ERREUR] --key <enrollment_token> est requis." >&2
  exit 1
fi

INSTALL_DIR="/opt/integrasec-agent"
mkdir -p "$INSTALL_DIR"
echo "[IntegraSec] Téléchargement de l'agent depuis $SERVER/download/agent.py ..."
curl -sSL "$SERVER/download/agent.py" -o "$INSTALL_DIR/integrasec_agent.py"
chmod +x "$INSTALL_DIR/integrasec_agent.py"

cat >/etc/systemd/system/integrasec-agent.service <<EOF
[Unit]
Description=IntegraSec FIM & Mini-SIEM Agent
After=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 $INSTALL_DIR/integrasec_agent.py --server "$SERVER" --key "$KEY" --name "$NAME" --paths "$PATHS" --log-file "$LOG_FILE" $REALTIME
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now integrasec-agent
echo "[IntegraSec] Agent '$NAME' installé et démarré ! Vérifiez : systemctl status integrasec-agent"
"""
    return PlainTextResponse(script)


@app.get("/install.ps1", response_class=PlainTextResponse)
def serve_install_ps1(request: Request) -> PlainTextResponse:
    base_url = public_base_url(request)
    script = f"""# IntegraSec Agent Installer for Windows (PowerShell)
function Install-IntegraSecAgent {{
    param(
        [string]$Server = "{base_url}",
        [Parameter(Mandatory=$true)][string]$Key,
        [string]$Name = $env:COMPUTERNAME,
        [string]$Paths = "C:\\Windows\\System32\\drivers\\etc"
    )
    $InstallDir = "$env:ProgramData\\IntegraSec"
    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    $AgentPath = Join-Path $InstallDir "integrasec_agent.py"
    Write-Host "[IntegraSec] Telechargement de l'agent depuis $Server/download/agent.py ..."
    Invoke-WebRequest -Uri "$Server/download/agent.py" -OutFile $AgentPath
    $ArgsList = @($AgentPath, "--server", $Server, "--key", $Key, "--name", $Name, "--paths", $Paths, "--realtime")
    Write-Host "[IntegraSec] Demarrage de l'agent '$Name'..."
    Start-Process -FilePath "python" -ArgumentList $ArgsList -WindowStyle Hidden
    Write-Host "[IntegraSec] Agent demarre ! Verifiez la console web sur $Server"
}}
"""
    return PlainTextResponse(script)
