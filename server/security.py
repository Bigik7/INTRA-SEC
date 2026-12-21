"""Input checks for SOAR targets, webhook URLs, and remote command arguments."""
from __future__ import annotations

import ipaddress
import re
import shlex
import socket
from urllib.parse import urlparse

_SAFE_HOST = re.compile(r"^[A-Za-z0-9._:-]+$")
_SAFE_SSH_USER = re.compile(r"^[A-Za-z0-9._-]+$")
_SAFE_MACHINE_NAME = re.compile(r"^[A-Za-z0-9._-]+$")
_UNSAFE_SHELL_CHARS = re.compile(r"[\x00-\x1f\x7f`$;&|<>]")
_BLOCKED_NETWORKS = (
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("fe80::/10"),
)


def validated_ip(value: str) -> str:
    text = (value or "").strip()
    try:
        return str(ipaddress.ip_address(text))
    except ValueError as exc:
        raise ValueError("Adresse IP invalide") from exc


def validated_ssh_user(value: str) -> str:
    user = (value or "").strip()
    if not _SAFE_SSH_USER.fullmatch(user):
        raise ValueError("Utilisateur SSH pfSense invalide")
    return user


def validated_machine_name(value: str) -> str:
    name = (value or "").strip()
    if not _SAFE_MACHINE_NAME.fullmatch(name):
        raise ValueError("Le nom de machine ne peut contenir que des lettres, chiffres, points, tirets et underscores")
    return name


def validated_fs_arg(value: str, label: str) -> str:
    text = (value or "").strip()
    if not text or _UNSAFE_SHELL_CHARS.search(text) or "'" in text or '"' in text:
        raise ValueError(f"{label} contient des caractères non autorisés")
    return text


def bash_quote(value: str) -> str:
    return shlex.quote(value)


def powershell_quote(value: str) -> str:
    return "'" + (value or "").replace("'", "''") + "'"


def validated_host(value: str) -> str:
    host = (value or "").strip()
    if not host or not _SAFE_HOST.fullmatch(host):
        raise ValueError("Hôte pfSense invalide")
    return host


def _blocked_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return any(ip in network for network in _BLOCKED_NETWORKS)


def validated_http_url(url: str) -> str:
    raw = (url or "").strip()
    parsed = urlparse(raw)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("L'URL doit commencer par http:// ou https://")
    if parsed.username or parsed.password:
        raise ValueError("L'URL ne doit pas contenir d'identifiants")
    host = parsed.hostname
    if not host:
        raise ValueError("Hôte URL manquant")
    try:
        ip = ipaddress.ip_address(host)
        if _blocked_ip(ip):
            raise ValueError("Hôte URL non autorisé")
        return raw
    except ValueError as exc:
        if "non autorisé" in str(exc):
            raise
    try:
        infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError("Hôte URL introuvable") from exc
    for info in infos:
        addr = info[4][0]
        try:
            if _blocked_ip(ipaddress.ip_address(addr)):
                raise ValueError("Hôte URL non autorisé")
        except ValueError as exc:
            if "non autorisé" in str(exc):
                raise
    return raw
