"""Configuration for IntegraSec Mini-SIEM & FIM Server."""
from __future__ import annotations

import os
import secrets
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


def _default_data_dir() -> Path:
    explicit = (os.environ.get("INTEGRASEC_DATA_DIR") or "").strip()
    if explicit:
        return Path(explicit)
    # Published hosts wipe local disk on restart; keep SQLite on a writable path.
    if (os.environ.get("CURSOR_APP_ID") or "").strip() or (os.environ.get("VERCEL") or "").strip():
        return Path("/tmp/integrasec-data")
    return BASE_DIR / "data"


def _listen_port() -> int:
    raw = (os.environ.get("PORT") or os.environ.get("INTEGRASEC_PORT") or "9092").strip()
    try:
        port = int(raw)
    except ValueError:
        port = 9092
    return port if 1 <= port <= 65535 else 9092


def _load_secret_key(data_dir: Path) -> str:
    explicit = (os.environ.get("INTEGRASEC_SECRET_KEY") or "").strip()
    if explicit:
        return explicit
    secret_path = data_dir / ".hmac_secret"
    if secret_path.exists():
        stored = secret_path.read_text(encoding="utf-8").strip()
        if stored:
            return stored
    generated = secrets.token_hex(32)
    try:
        secret_path.write_text(generated + "\n", encoding="utf-8")
        os.chmod(secret_path, 0o600)
    except OSError:
        pass
    return generated


DATA_DIR = _default_data_dir()
try:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
except OSError:
    DATA_DIR = Path("/tmp/integrasec-data")
    DATA_DIR.mkdir(parents=True, exist_ok=True)

DB_PATH = Path(os.environ.get("INTEGRASEC_DB_PATH", str(DATA_DIR / "integrasec.db")))
HOST = os.environ.get("INTEGRASEC_HOST", "0.0.0.0")
PORT = _listen_port()
SYSLOG_HOST = os.environ.get("INTEGRASEC_SYSLOG_HOST", "0.0.0.0")
SYSLOG_PORT = int(os.environ.get("INTEGRASEC_SYSLOG_PORT", "5140"))
SECRET_KEY = _load_secret_key(DATA_DIR)
NODE_NAME = os.environ.get("INTEGRASEC_NODE_NAME", "node-01.integrasec.lan")
APP_VERSION = "2.4.1"
