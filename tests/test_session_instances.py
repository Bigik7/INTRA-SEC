#!/usr/bin/env python3
"""Dashboard identity is available locally without a password gate."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from server.identity import _simulated_identity, public_viewer


def main() -> None:
    identity = _simulated_identity()
    assert identity.get("verified") is True
    viewer = public_viewer(identity)
    assert viewer["name"]
    print("[PASS] Local dashboard identity works without a password")


if __name__ == "__main__":
    main()
