"""Public-safe, network-free checks for the two-route Telemt release gate."""

import hmac
import json
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from tracegate.services import telemt_probe as probe

_SERVICE = bytes(range(16))
_USER = bytes(reversed(range(16)))
_DOMAIN = "cover.example.org"
_FIRST = ("primary.example.org", 1234)
_SECOND = ("secondary.example.org", 2345)


@pytest.fixture()
def runtime(tmp_path, monkeypatch):
    base = tmp_path / "private" / "mtproto"
    profile = {
        "domain": _DOMAIN,
        "transport": "tls",
        "clientSecretHex": "ee" + _SERVICE.hex() + _DOMAIN.encode().hex(),
        "routes": [
            {"server": name, "port": port, "primary": name == _FIRST[0]}
            for name, port in [_SECOND, _FIRST]
        ],
    }
    config = f'[access.users]\nbootstrap="{_SERVICE.hex()}"\ntg_1="{_USER.hex()}"'
    files = {
        "public-profile.json": profile,
        "issued.json": {"entries": [{"telegramId": 1, "secretHex": _USER.hex()}]},
        "runtime/config.toml": config,
        "home-transit/config.toml": config,
    }

    def read(path):
        value = files.get(str(path.relative_to(base)))
        if value is None:
            raise FileNotFoundError(_DOMAIN)
        if isinstance(value, bytes):
            return value
        return (value if isinstance(value, str) else json.dumps(value)).encode()

    monkeypatch.setattr(Path, "read_bytes", read)
    monkeypatch.setattr(Path, "read_text", lambda path, encoding: read(path).decode(encoding))
    monkeypatch.setattr(probe.socket, "create_connection", lambda *a, **k: pytest.fail("unexpected route probe"))
    return files


@pytest.mark.parametrize("invalid", [
    "missing", "domain", "bad-port", "same-server", "no-primary", "bad-profile",
    "service", "unissued", "unknown", "bad-grant", "malformed", "bad-encoding",
])
def test_bad_identity_or_routes_fail_closed(runtime, tmp_path, invalid):
    home = "home-transit/config.toml"
    profile = runtime["public-profile.json"]
    routes = profile["routes"]
    if invalid == "missing":
        del runtime[home]
    elif invalid == "domain":
        profile["domain"] = "bad host"
    elif invalid == "bad-port":
        routes[0]["port"] = True
    elif invalid == "same-server":
        routes[0].update(server=_FIRST[0], port=_FIRST[1])
    elif invalid == "no-primary":
        routes[1]["primary"] = False
    elif invalid == "bad-profile":
        profile["clientSecretHex"] = _USER.hex()
    elif invalid == "service":
        runtime[home] = runtime[home].replace(_SERVICE.hex(), _USER.hex())
    elif invalid == "unissued":
        runtime["issued.json"]["entries"] = []
    elif invalid == "unknown":
        runtime[home] = runtime[home].split("tg_")[0]
    elif invalid == "bad-grant":
        runtime["issued.json"]["entries"][0]["secretHex"] = _SERVICE.hex()
    elif invalid == "malformed":
        runtime[home] = f"[{_SERVICE.hex()}"
    elif invalid == "bad-encoding":
        runtime["issued.json"] = b"\xff"
    with pytest.raises(ValueError) as err:
        probe.validate_telemt(tmp_path)
    ok, detail = probe.probe_telemt_once(tmp_path, 3)
    assert not ok
    for private in (_DOMAIN, _USER.hex(), _SERVICE.hex(), str(tmp_path)):
        assert private not in str(err.value) + detail


@pytest.mark.parametrize("outcome", ["valid", "forged", "truncated", "oversize", "timeout", "error"])
def test_authenticates_both_routes_with_service_identity(runtime, tmp_path, monkeypatch, outcome):
    calls = []

    def connect(endpoint, timeout):
        assert 0 < timeout <= 3
        calls.append(endpoint)
        sock = MagicMock()
        sock.__enter__.return_value = sock

        def respond(hello):
            assert _DOMAIN.encode() in hello
            unsigned = hello[:11] + bytes(32) + hello[43:]
            assert hello[11:39] == hmac.digest(_SERVICE, unsigned, "sha256")[:28]
            reply = bytearray(b"\x16\x03\x03\x00\x40\x02" + bytes(63))
            reply[11:43] = hmac.digest(_SERVICE, hello[11:43] + reply, "sha256")
            if endpoint == _SECOND:
                if outcome == "forged":
                    reply[-1] ^= 1
                if outcome == "truncated":
                    reply = reply[:23]
                if outcome == "oversize":
                    reply = bytes(probe._MAX_RESPONSE + 1)
                if outcome == "timeout":
                    sock.recv.side_effect = TimeoutError
                    return
                if outcome == "error":
                    raise OSError(_DOMAIN)
            sock.recv.side_effect = [reply[:12], reply[12:], TimeoutError]

        sock.sendall.side_effect = respond
        return sock

    monkeypatch.setattr(probe.socket, "create_connection", connect)
    probe.validate_telemt(tmp_path)
    ok, detail = probe.probe_telemt_once(tmp_path, 3)
    assert calls == [_FIRST, _SECOND]
    assert ok == (outcome == "valid")
    assert _DOMAIN not in detail and _SERVICE.hex() not in detail


def test_expired_deadline_never_connects(runtime, tmp_path):
    assert not probe.probe_telemt_once(tmp_path, 0)[0]
