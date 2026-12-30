"""Short-lived, host-local authentication for Hysteria update checks."""

from __future__ import annotations

import hmac
from ipaddress import ip_address
import json
import re
import secrets
import subprocess
import time


def local_route(address: str) -> bool:
    """A public listener bound to our own address still routes through lo."""
    try:
        ip = ip_address(address)
        if ip.is_loopback:
            return True
        if ip.is_unspecified or ip.is_multicast or "%" in address:
            return False
        result = subprocess.run(
            ["ip", "-j", "route", "get", str(ip)], capture_output=True, timeout=2, check=True,
        )
        routes = json.loads(result.stdout)
        return len(routes) == 1 and routes[0].get("type") == "local" and routes[0].get("dev") == "lo"
    except (ValueError, KeyError, TypeError, AttributeError, OSError, subprocess.SubprocessError):
        return False


def _signature(key: str, message: str) -> str:
    return hmac.digest(key.encode(), message.encode("ascii"), "sha256").hex()


def issue_probe(key: str) -> str:
    if len(key) < 32:
        raise ValueError("agent key unavailable for local probes")
    message = f"tg-hy-probe-v1.{int(time.time())}.{secrets.token_hex(16)}"
    return f"{message}.{_signature(key, message)}"


def valid_probe(key: str, token: str, peer: str) -> bool:
    match = re.fullmatch(r"tg-hy-probe-v1\.([0-9]{10})\.[0-9a-f]{32}\.[0-9a-f]{64}", token)
    if not match or len(key) < 32 or not 0 <= time.time() - int(match[1]) < 120:
        return False
    message, signature = token.rsplit(".", 1)
    if not hmac.compare_digest(signature, _signature(key, message)):
        return False
    host, _, port = peer.rpartition(":")
    return port.isdigit() and local_route(host.removeprefix("[").removesuffix("]"))
