"""Configuration for IntegraSec Mini-SIEM & FIM Server."""
from __future__ import annotations

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.environ.get("INTEGRASEC_DATA_DIR", str(BASE_DIR / "data")))
DATA_DIR.mkdir(parents=True, exist_ok=True)

DB_PATH = Path(os.environ.get("INTEGRASEC_DB_PATH", str(DATA_DIR / "integrasec.db")))
HOST = os.environ.get("INTEGRASEC_HOST", "0.0.0.0")
PORT = int(os.environ.get("INTEGRASEC_PORT", "9092"))
SYSLOG_HOST = os.environ.get("INTEGRASEC_SYSLOG_HOST", "0.0.0.0")
SYSLOG_PORT = int(os.environ.get("INTEGRASEC_SYSLOG_PORT", "5140"))
SECRET_KEY = os.environ.get("INTEGRASEC_SECRET_KEY", "integrasec-ppe301-hmac-local-key-2026")
NODE_NAME = os.environ.get("INTEGRASEC_NODE_NAME", "node-01.integrasec.lan")
APP_VERSION = "2.4.1"
