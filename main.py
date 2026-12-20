"""ASGI entry point so hosts that look for main.py can start IntegraSec."""
from server.app import app

__all__ = ["app"]
