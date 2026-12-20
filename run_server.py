#!/usr/bin/env python3
"""One-command launcher for IntegraSec Mini-SIEM, FIM & SOAR Server."""
from __future__ import annotations

import uvicorn
from server.config import HOST, PORT, SYSLOG_PORT


def main() -> None:
    print("============================================================")
    print("  IntegraSec Mini-SIEM & FIM v2.4.1")
    print(f"  Interface Web & API : http://{HOST}:{PORT}")
    print(f"  Récepteur Syslog UDP: udp://{HOST}:{SYSLOG_PORT}")
    print("============================================================")
    uvicorn.run("server.app:app", host=HOST, port=PORT, reload=False, log_level="info")


if __name__ == "__main__":
    main()
