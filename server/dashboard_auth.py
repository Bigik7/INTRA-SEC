"""Dashboard password session for the public IntegraSec console."""
from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from fastapi import Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from .config import DATA_DIR

COOKIE_NAME = "integrasec_session"
SESSION_TTL_SEC = 12 * 3600
PASSWORD_ENV = "INTEGRASEC_DASHBOARD_PASSWORD"


def _published() -> bool:
    return bool((os.environ.get("CURSOR_APP_ID") or "").strip() or (os.environ.get("VERCEL") or "").strip())


def _persist_secret(path: Path) -> str:
    if path.exists():
        stored = path.read_text(encoding="utf-8").strip()
        if stored:
            return stored
    value = secrets.token_urlsafe(32)
    try:
        path.write_text(value + "\n", encoding="utf-8")
        os.chmod(path, 0o600)
    except OSError:
        pass
    return value


def dashboard_password() -> str:
    explicit = (os.environ.get(PASSWORD_ENV) or "").strip()
    if explicit:
        return explicit
    if _published():
        return ""
    return _persist_secret(DATA_DIR / ".dashboard_password")


def session_secret() -> str:
    """Return a signing key shared by every serverless instance.

    Prefer SESSION_SECRET when set. Otherwise derive the key from the dashboard
    password so instances do not depend on a local .session_secret file.
    """
    explicit = (os.environ.get("SESSION_SECRET") or "").strip()
    if explicit:
        return explicit
    password = dashboard_password()
    if not password:
        raise RuntimeError("Dashboard password is not configured")
    return hmac.new(
        password.encode("utf-8"),
        b"integrasec-dashboard-session-v1",
        hashlib.sha256,
    ).hexdigest()


def password_configured() -> bool:
    return bool(dashboard_password())


def _digest(value: str) -> bytes:
    return hashlib.sha256(value.encode("utf-8")).digest()


def verify_password(candidate: str) -> bool:
    expected = dashboard_password()
    if not expected:
        return False
    submitted = (candidate or "").strip()
    return hmac.compare_digest(_digest(submitted), _digest(expected))


def issue_session_token() -> str:
    if not password_configured():
        raise RuntimeError("Dashboard password is not configured")
    expires = int(time.time()) + SESSION_TTL_SEC
    nonce = secrets.token_hex(16)
    payload = f"{expires}.{nonce}"
    signature = hmac.new(session_secret().encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{payload}.{signature}"


def session_valid(token: str | None) -> bool:
    if not password_configured():
        return False
    if not token or token.count(".") != 2:
        return False
    expires_s, nonce, signature = token.split(".", 2)
    if not expires_s.isdigit() or not nonce or not signature:
        return False
    if int(expires_s) < int(time.time()):
        return False
    payload = f"{expires_s}.{nonce}"
    expected = hmac.new(session_secret().encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return hmac.compare_digest(signature, expected)


def request_is_https(request: Request) -> bool:
    proto = (request.headers.get("x-forwarded-proto") or request.url.scheme or "http").split(",")[0].strip().lower()
    return proto == "https"


def set_session_cookie(response: Response, request: Request) -> None:
    response.set_cookie(
        COOKIE_NAME,
        issue_session_token(),
        max_age=SESSION_TTL_SEC,
        httponly=True,
        secure=request_is_https(request),
        samesite="lax",
        path="/",
    )


def clear_session_cookie(response: Response, request: Request) -> None:
    response.delete_cookie(
        COOKIE_NAME,
        path="/",
        httponly=True,
        secure=request_is_https(request),
        samesite="lax",
    )


def dashboard_authenticated(request: Request) -> bool:
    if not password_configured():
        return False
    return session_valid(request.cookies.get(COOKIE_NAME))


def same_origin_write(request: Request) -> bool:
    site = (request.headers.get("sec-fetch-site") or "").strip().lower()
    if site in ("same-origin", "none"):
        return True
    if site:
        return False
    origin = (request.headers.get("origin") or "").strip()
    if not origin:
        return True
    if origin == "null":
        return False
    parsed = urlparse(origin)
    candidates = {
        (request.headers.get("x-forwarded-host") or "").split(",")[0].strip(),
        (request.headers.get("host") or "").split(",")[0].strip(),
        (request.url.hostname or "").strip(),
    }
    public = (os.environ.get("PUBLIC_BASE_URL") or "").strip()
    if public:
        candidates.add(urlparse(public).netloc)
    candidates.discard("")
    if parsed.netloc in candidates:
        return True
    # Published proxies expose the provider Host, while the browser Origin is the public app host.
    if _published() and parsed.scheme == "https" and parsed.netloc.endswith(".apps.grok.bot"):
        return True
    return False


def path_is_public(path: str, has_agent_key: bool) -> bool:
    if path.startswith("/static/"):
        return True
    if path in (
        "/login",
        "/logout",
        "/api/health",
        "/download/agent.py",
        "/install.sh",
        "/install.ps1",
        "/favicon.ico",
    ):
        return True
    if path.startswith("/api/agents/"):
        return True
    if path == "/api/logs/ingest" and has_agent_key:
        return True
    return False


def path_needs_dashboard_auth(path: str, has_agent_key: bool) -> bool:
    if path_is_public(path, has_agent_key):
        return False
    if path in ("/", "/api/me") or path.startswith("/api/") or path.startswith("/download/config/"):
        return True
    if path in ("/docs", "/redoc", "/openapi.json"):
        return True
    return False


def login_page(error: str = "", configured: bool = True) -> HTMLResponse:
    message = error
    if not configured:
        message = "Le mot de passe du tableau de bord n’est pas encore configuré. Copiez-le depuis la carte Secrets, puis réessayez."
    error_html = f'<div class="login-error">{message}</div>' if message else ""
    disabled = "" if configured else "disabled"
    html = f"""<!DOCTYPE html>
<html lang="fr">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Connexion — IntegraSec</title>
  <link rel="icon" href="/static/favicon.svg" type="image/svg+xml" />
  <link rel="preconnect" href="https://fonts.googleapis.com" />
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
  <link href="https://fonts.googleapis.com/css2?family=IBM+Plex+Sans:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600&display=swap" rel="stylesheet" />
  <link rel="stylesheet" href="/static/style.css" />
</head>
<body class="login-body">
  <main class="login-card">
    <div class="brand-header" style="border:0;padding:0 0 18px;">
      <div class="brand-logo" aria-hidden="true">
        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2">
          <path d="M12 2L4 5v6c0 5.55 3.84 10.74 8 12 4.16-1.26 8-6.45 8-12V5l-8-3z"/>
          <path d="M9 12l2 2 4-4"/>
        </svg>
      </div>
      <div>
        <div class="brand-title">IntegraSec</div>
        <span class="brand-sub">Console SOC</span>
      </div>
    </div>
    <h1 class="login-title">Connexion au tableau de bord</h1>
    <p class="login-subtitle">Saisissez le mot de passe d’administration pour ouvrir la console Mini-SIEM, FIM et SOAR.</p>
    {error_html}
    <form method="post" action="/login" class="login-form">
      <label for="password">Mot de passe</label>
      <input id="password" name="password" type="password" class="input" autocomplete="current-password" required {disabled} />
      <button class="btn btn-primary" type="submit" {disabled}>Ouvrir la console</button>
    </form>
  </main>
</body>
</html>
"""
    return HTMLResponse(html, headers={"Cache-Control": "private, no-store"})


def unauthenticated_response(request: Request) -> Response:
    accept = (request.headers.get("accept") or "").lower()
    if request.url.path == "/" or "text/html" in accept:
        return RedirectResponse("/login", status_code=303)
    from fastapi.responses import JSONResponse

    return JSONResponse(
        {"detail": "Authentification du tableau de bord requise"},
        status_code=401,
        headers={"Cache-Control": "private, no-store"},
    )


def dashboard_viewer() -> dict[str, Any]:
    return {
        "verified": True,
        "name": "Administrateur SOC",
        "email": "",
        "kind": "person",
        "initials": "AS",
        "role": "Session tableau de bord",
        "simulated": False,
        "app_visibility": "public",
    }
