"""Resolve the signed-in Grok Bot viewer for dashboard routes."""
from __future__ import annotations

import json
import logging
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

from fastapi import HTTPException, Request

from .config import BASE_DIR

logger = logging.getLogger("integrasec.identity")

IDENTITY_BRIDGE = BASE_DIR / "cursor" / "identity_query.mjs"
DEV_VIEWER_FILE = BASE_DIR / "cursor" / "identity.dev.js"


def _is_local_runtime() -> bool:
    return not (os.environ.get("CURSOR_APP_ID") or "").strip() and not (os.environ.get("VERCEL") or "").strip()


def _parse_dev_viewer() -> dict[str, Any] | None:
    if not DEV_VIEWER_FILE.exists():
        return {
            "sub": "user:dev",
            "email": "dev@example.com",
            "name": "Dev Viewer",
            "teamId": 1,
            "teamRole": "admin",
        }
    text = DEV_VIEWER_FILE.read_text(encoding="utf-8")
    if re.search(r"export const DEV_VIEWER\s*=\s*null", text):
        return None

    def _field(name: str) -> str:
        match = re.search(rf'{name}:\s*"([^"]*)"', text)
        return match.group(1) if match else ""

    team_id_match = re.search(r"teamId:\s*(\d+)", text)
    viewer: dict[str, Any] = {
        "sub": _field("sub") or "user:dev",
        "email": _field("email"),
        "name": _field("name") or "Dev Viewer",
        "teamRole": _field("teamRole") or "admin",
    }
    if team_id_match:
        viewer["teamId"] = int(team_id_match.group(1))
    return viewer


def _simulated_identity() -> dict[str, Any]:
    viewer = _parse_dev_viewer()
    if viewer is None:
        return {"verified": False, "reason": "missing_header"}
    return {
        "verified": True,
        "name": viewer.get("name") or "Dev Viewer",
        "email": viewer.get("email") or "",
        "kind": "person",
        "simulated": True,
        "appVisibility": "team" if viewer.get("teamId") else "private",
        "teamRole": viewer.get("teamRole") or "",
    }


def _headers_for_bridge(request: Request) -> dict[str, str]:
    return {str(k).lower(): str(v) for k, v in request.headers.items()}


def _identity_from_node(request: Request) -> dict[str, Any] | None:
    node = shutil.which("node")
    if not node or not IDENTITY_BRIDGE.exists():
        return None
    try:
        proc = subprocess.run(
            [node, str(IDENTITY_BRIDGE)],
            input=json.dumps({"headers": _headers_for_bridge(request)}),
            capture_output=True,
            text=True,
            timeout=8,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            data = json.loads(proc.stdout)
            if isinstance(data, dict) and "verified" in data:
                data.pop("token", None)
                data.pop("claims", None)
                return data
        logger.warning("Identity bridge failed (exit %s)", proc.returncode)
    except Exception as exc:
        logger.warning("Identity bridge unavailable: %s", exc)
    return None


def _identity_from_jwt(request: Request) -> dict[str, Any]:
    """Verify the gate JWT with the published issuer keys when Node is unavailable."""
    token = (request.headers.get("x-cursor-identity-v2") or request.headers.get("x-cursor-identity") or "").strip()
    if not token:
        return {"verified": False, "reason": "missing_header"}
    app_id = (os.environ.get("CURSOR_APP_ID") or "").strip()
    issuer = (os.environ.get("CURSOR_APP_IDENTITY_ISSUER") or "").strip()
    if not app_id or not issuer:
        return {"verified": False, "reason": "app_id_unset"}
    try:
        import jwt
        from jwt import PyJWKClient
    except ImportError:
        return {"verified": False, "reason": "issuer_unreachable"}
    try:
        jwks = PyJWKClient(issuer.rstrip("/") + "/keys", cache_keys=True)
        signing_key = jwks.get_signing_key_from_jwt(token)
        claims = jwt.decode(
            token,
            signing_key.key,
            algorithms=["RS256"],
            audience=app_id,
            issuer=issuer,
        )
    except Exception:
        return {"verified": False, "reason": "bad_signature"}

    kind = claims.get("kind") or "person"
    if request.headers.get("x-cursor-identity-v2"):
        if claims.get("ver") != 2 or kind not in ("person", "key"):
            return {"verified": False, "reason": "invalid_claims"}
    else:
        kind = "person"
    return {
        "verified": True,
        "name": str(claims.get("name") or ""),
        "email": str(claims.get("email") or ""),
        "kind": kind,
        "simulated": False,
        "appVisibility": str(claims.get("app_visibility") or ""),
        "teamRole": str(claims.get("team_role") or ""),
    }


def resolve_identity(request: Request) -> dict[str, Any]:
    """Return a public identity dict. Never includes the raw token or claims."""
    has_header = bool(request.headers.get("x-cursor-identity-v2") or request.headers.get("x-cursor-identity"))
    if _is_local_runtime() and not has_header:
        return _simulated_identity()

    bridged = _identity_from_node(request)
    if bridged is not None:
        return bridged

    if has_header:
        return _identity_from_jwt(request)
    if _is_local_runtime():
        return _simulated_identity()
    return {"verified": False, "reason": "missing_header"}


def public_viewer(identity: dict[str, Any]) -> dict[str, Any]:
    name = (identity.get("name") or "").strip()
    email = (identity.get("email") or "").strip()
    kind = identity.get("kind") or "person"
    label = name or email or ("Clé API" if kind == "key" else "Utilisateur")
    parts = [p for p in re.split(r"\s+", label) if p]
    initials = "".join(p[0] for p in parts[:2]).upper() or "GB"
    role = "Clé API / bot" if kind == "key" else "Session Grok Bot"
    if identity.get("simulated"):
        role = "Aperçu local (identité simulée)"
    return {
        "verified": True,
        "name": label,
        "email": email,
        "kind": kind,
        "initials": initials[:2],
        "role": role,
        "simulated": bool(identity.get("simulated")),
        "app_visibility": identity.get("appVisibility") or "",
    }


def require_dashboard_identity(request: Request) -> dict[str, Any]:
    identity = getattr(request.state, "identity", None) or resolve_identity(request)
    if not identity.get("verified"):
        raise HTTPException(status_code=401, detail="Authentification Grok Bot requise")
    return identity


def path_requires_dashboard_identity(path: str, method: str, has_agent_key: bool) -> bool:
    del method
    if path.startswith("/static/"):
        return False
    if path in ("/api/health", "/download/agent.py", "/install.sh", "/install.ps1"):
        return False
    if path.startswith("/api/agents/"):
        return False
    if path == "/api/logs/ingest" and has_agent_key:
        return False
    if path.startswith("/api/") or path == "/" or path.startswith("/download/config/"):
        return True
    return False
