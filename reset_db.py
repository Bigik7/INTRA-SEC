#!/usr/bin/env python3
"""Reset IntegraSec SQLite database cleanly for a fresh start."""
from __future__ import annotations

from server.config import DB_PATH
from server.db import Database


def main() -> None:
    for suffix in ("", "-wal", "-shm"):
        p = DB_PATH.with_name(DB_PATH.name + suffix)
        if p.exists():
            p.unlink()
    Database(DB_PATH)
    print(f"[IntegraSec] Base SQLite réinitialisée proprement : {DB_PATH}")


if __name__ == "__main__":
    main()
