"""Built-in Asyncio UDP Syslog Receiver (RFC 3164 / 5424) for IntegraSec."""
from __future__ import annotations

import asyncio
import logging
import re
from typing import Any

from .detector import DetectionEngine

logger = logging.getLogger("integrasec.syslog")
PRI_RE = re.compile(r"^<\d+>")


class SyslogUDPProtocol(asyncio.DatagramProtocol):
    def __init__(self, detector: DetectionEngine) -> None:
        self.detector = detector

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        try:
            raw = data.decode("utf-8", errors="replace").strip()
            cleaned = PRI_RE.sub("", raw).strip()
            if cleaned:
                self.detector.process_log_line(cleaned, source_ip=addr[0], category="syslog")
        except Exception as exc:
            logger.warning("Syslog parse error from %s: %s", addr, exc)


async def start_syslog_server(
    host: str,
    port: int,
    detector: DetectionEngine,
) -> asyncio.DatagramTransport | None:
    loop = asyncio.get_running_loop()
    try:
        transport, _ = await loop.create_datagram_endpoint(
            lambda: SyslogUDPProtocol(detector),
            local_addr=(host, port),
        )
        logger.info("IntegraSec Syslog UDP listener started on %s:%s", host, port)
        return transport
    except OSError as exc:
        logger.warning("Unable to bind Syslog UDP on %s:%s (%s) — HTTP ingestion still active.", host, port, exc)
        return None
    except Exception as exc:
        logger.warning(
            "Syslog UDP listener failed on %s:%s (%s) — HTTP server continues without UDP.",
            host,
            port,
            exc,
        )
        return None
