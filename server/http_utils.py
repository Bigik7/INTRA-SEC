"""HTTP helpers for public URLs behind reverse proxies."""
from __future__ import annotations

import os
import re
from urllib.parse import urlparse

from fastapi import Request

_SAFE_HOST = re.compile(r"^[A-Za-z0-9._:-]+$")


def public_base_url(request: Request) -> str:
    """Derive the visitor-facing base URL from proxy headers.

    Prefer PUBLIC_BASE_URL, then X-Forwarded-Host, then Host, so generated
    installer commands show the real online HTTPS origin.
    """
    explicit = (os.environ.get("PUBLIC_BASE_URL") or "").strip().rstrip("/")
    if explicit:
        parsed = urlparse(explicit)
        if parsed.scheme in ("http", "https") and parsed.netloc and _SAFE_HOST.fullmatch(parsed.netloc):
            return f"{parsed.scheme}://{parsed.netloc}"

    proto = (request.headers.get("x-forwarded-proto") or request.url.scheme or "http").split(",")[0].strip().lower()
    if proto not in ("http", "https"):
        proto = "https" if request.url.scheme == "https" else "http"

    host = (
        request.headers.get("x-forwarded-host")
        or request.headers.get("host")
        or request.url.netloc
        or ""
    ).split(",")[0].strip()
    if not host or not _SAFE_HOST.fullmatch(host):
        fallback = request.url.netloc or "127.0.0.1"
        host = fallback if _SAFE_HOST.fullmatch(fallback) else "127.0.0.1"

    return f"{proto}://{host}".rstrip("/")
