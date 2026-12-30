"""Validate both Telemt runtimes and authenticate their routes with the service identity."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import socket
import time
import tomllib

_MAX_RESPONSE = 65_536


def _hostname(value: str) -> str:
    if not isinstance(value, str) or not 1 <= len(value) <= 253 or not all(
        re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", label)
        for label in value.split(".")
    ):
        raise ValueError
    return value.lower()


def _targets(root: Path) -> tuple[str, bytes, list[tuple[str, int]]]:
    base = root / "private" / "mtproto"
    try:
        profile = json.loads((base / "public-profile.json").read_bytes())
        if profile["transport"] != "tls" or profile.get("secretPolicy", "per-user") != "per-user":
            raise ValueError
        domain = _hostname(profile["domain"])
        routes = profile["routes"]
        if not isinstance(routes, list) or len(routes) != 2:
            raise ValueError
        endpoints = {}
        for route in routes:
            primary, port = route["primary"], route["port"]
            if type(primary) is not bool or type(port) is not int or not 1 <= port <= 65535:
                raise ValueError
            endpoints[primary] = (_hostname(route["server"]), port)
        if len(set(endpoints.values())) != 2:
            raise ValueError

        def users(directory: str) -> dict[str, str]:
            config = (base / directory / "config.toml").read_text(encoding="utf-8")
            return tomllib.loads(config)["access"]["users"]

        active = users("runtime")
        service = active["bootstrap"]
        if not re.fullmatch(r"[a-fA-F0-9]{32}", service):
            raise ValueError
        public = profile.get("clientSecretHex", service).lower()
        if public not in (service.lower(), "ee" + service.lower() + domain.encode().hex()):
            raise ValueError

        entries = json.loads((base / "issued.json").read_bytes())["entries"]
        if not isinstance(entries, list):
            raise ValueError
        expected = {"bootstrap": service}
        for entry in entries:
            uid, secret = entry["telegramId"], entry["secretHex"]
            if type(uid) is not int or uid <= 0 or f"tg_{uid}" in expected:
                raise ValueError
            if not re.fullmatch(r"[a-fA-F0-9]{32}", secret) or secret.lower() == service.lower():
                raise ValueError
            expected[f"tg_{uid}"] = secret
        if active != expected or users("home-transit") != expected:
            raise ValueError
        return domain, bytes.fromhex(service), [endpoints[True], endpoints[False]]
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        raise ValueError("Telemt route or service identity unavailable, or issued grants differ") from None


def validate_telemt(root: Path) -> None:
    _targets(root)


def _build_client_hello(secret: bytes, sni: str) -> tuple[bytes, bytes]:
    session_id = os.urandom(32)
    host = sni.encode("ascii")

    sni_payload = len(host + b"\x00\x00\x00").to_bytes(2, "big")
    sni_payload += b"\x00" + len(host).to_bytes(2, "big") + host
    extensions = b"\x00\x00" + len(sni_payload).to_bytes(2, "big") + sni_payload

    key = os.urandom(32)
    key_share = b"\x00\x1d" + len(key).to_bytes(2, "big") + key
    key_share_payload = len(key_share).to_bytes(2, "big") + key_share
    extensions += b"\x00\x33" + len(key_share_payload).to_bytes(2, "big") + key_share_payload

    alpn_list = b"\x02h2\x08http/1.1"
    alpn_payload = len(alpn_list).to_bytes(2, "big") + alpn_list
    extensions += b"\x00\x10" + len(alpn_payload).to_bytes(2, "big") + alpn_payload

    body = b"\x03\x03" + os.urandom(32)
    body += bytes([len(session_id)]) + session_id
    body += b"\x00\x02\x13\x01\x01\x00"
    body += len(extensions).to_bytes(2, "big") + extensions
    handshake = b"\x01" + len(body).to_bytes(4, "big")[1:] + body
    record = bytearray(b"\x16\x03\x01" + len(handshake).to_bytes(2, "big") + handshake)

    record[11:43] = b"\x00" * 32
    digest = bytearray(hmac.new(secret, bytes(record), hashlib.sha256).digest())
    timestamp = int(time.time()).to_bytes(4, "little")
    for index in range(4):
        digest[28 + index] ^= timestamp[index]
    record[11:43] = digest
    return bytes(record), bytes(digest)


def _authenticate(endpoint: tuple[str, int], sni: str, secret: bytes, deadline: float) -> bool:
    def remaining() -> float:
        seconds = deadline - time.monotonic()
        if seconds <= 0:
            raise TimeoutError
        return seconds

    hello, client_digest = _build_client_hello(secret, sni)
    response = bytearray()
    with socket.create_connection(endpoint, timeout=remaining()) as connection:
        connection.settimeout(remaining())
        connection.sendall(hello)
        # Telemt authenticates the whole initial response, including records
        # following the ServerHello. Read to a short quiet period with a hard cap.
        while True:
            left = remaining()
            connection.settimeout(min(left, 0.25) if response else left)
            try:
                chunk = connection.recv(_MAX_RESPONSE + 1 - len(response))
            except TimeoutError:
                if not response or left <= 0.25:
                    return False
                break
            if not chunk:
                break
            response.extend(chunk)
            if len(response) > _MAX_RESPONSE:
                return False
    if len(response) < 43 or response[0] != 0x16 or response[5] != 0x02:
        return False
    received = bytes(response[11:43])
    response[11:43] = bytes(32)
    return hmac.compare_digest(received, hmac.digest(secret, client_digest + response, "sha256"))


def probe_telemt_once(root: Path, timeout: float) -> tuple[bool, str]:
    try:
        domain, service, endpoints = _targets(root)
        deadline = time.monotonic() + timeout
        for endpoint in endpoints:
            if not _authenticate(endpoint, domain, service, deadline):
                return False, "Telemt response authentication failed"
    except Exception:  # Fail closed without logging socket, route or configuration details.
        return False, "Telemt configuration or route unavailable"
    return True, "both Telemt routes authenticated"
