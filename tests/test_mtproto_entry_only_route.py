"""Telegram Proxy: delivered only through Entry on TCP/443; no Endpoint backup route."""

from __future__ import annotations

import json
import tomllib
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

from tracegate.bot import main as bot_main
from tracegate.services.mtproto_access import issue_mtproto_access_profile, revoke_mtproto_access
from tracegate.services.decoy_auth import DecoyAuthConfigError
from tracegate.services.private_handoffs import _write_mtproto_state
from tracegate.services.runtime_preflight import validate_runtime_contract_single
from tracegate.settings import Settings

_SECRET = "00112233445566778899aabbccddeeff"


def _settings(tmp_path: Path, **overrides) -> Settings:
    secret_file = tmp_path / "secrets" / "mtproto.txt"
    secret_file.parent.mkdir(parents=True, exist_ok=True)
    secret_file.write_text(_SECRET, encoding="utf-8")
    values = {
        "agent_data_root": str(tmp_path / "agent"),
        "agent_role": "TRANSIT",
        "private_runtime_root": str(tmp_path / "private"),
        "mtproto_domain": "proxied.tracegate.test",
        "private_mtproto_secret_file": str(secret_file),
    }
    values.update(overrides)
    return Settings(**values)


def _tunnel_settings(tmp_path: Path, **overrides) -> Settings:
    values = {
        "mtproto_route_mode": "entry-endpoint-tunnel",
        "private_mtproto_runtime": "telemt",
        "mtproto_direct_backup_host": "backup.tracegate.test",
        "mtproto_link_trusted_cidrs": "192.0.2.10/32",
    }
    values.update(overrides)
    return _settings(tmp_path, **values)


def _public_profile(settings: Settings) -> dict:
    _write_mtproto_state(settings, runtime_contract_payload={"role": "TRANSIT"})
    path = Path(settings.private_runtime_root) / "mtproto" / "public-profile.json"
    return json.loads(path.read_text(encoding="utf-8"))


def test_tunnel_profile_delivers_only_the_entry_route_on_443(tmp_path: Path) -> None:
    payload = _public_profile(_tunnel_settings(tmp_path))

    assert payload["publicPorts"] == [443]
    assert "altPublicPorts" not in payload
    assert payload["routes"] == [
        {
            "id": "entry",
            "label": "Через Entry (основной)",
            "server": "proxied.tracegate.test",
            "port": 443,
            "primary": True,
        }
    ]
    assert "backup.tracegate.test" not in json.dumps(payload)


def test_issued_links_contain_only_entry_443(tmp_path: Path) -> None:
    settings = _tunnel_settings(tmp_path)
    _public_profile(settings)

    profile, *_ = issue_mtproto_access_profile(settings, telegram_id=42)

    assert "links" not in profile
    assert (profile["server"], profile["port"]) == ("proxied.tracegate.test", 443)
    assert "port=443" in profile["tgUri"]
    assert "backup.tracegate.test" not in json.dumps(profile)
    ports = {profile.get("port")} | {row.get("port") for row in profile.get("links", [])}
    assert 8443 not in ports
    assert "port=8443" not in json.dumps(profile)


def test_tunnel_without_backup_host_is_unchanged(tmp_path: Path) -> None:
    payload = _public_profile(_tunnel_settings(tmp_path, mtproto_direct_backup_host=""))
    assert payload["publicPorts"] == [443]
    assert "routes" not in payload


def test_non_tunnel_profile_is_unchanged(tmp_path: Path) -> None:
    payload = _public_profile(_settings(tmp_path))
    assert payload["publicPorts"] == [443]
    assert "routes" not in payload


def test_mtproto_fallback_mode_profile_is_unchanged(tmp_path: Path) -> None:
    payload = _public_profile(_settings(tmp_path, mtproto_public_port=8443))
    assert payload["publicPorts"] == [8443, 443]
    assert "altPublicPorts" not in payload


def test_new_grants_use_faketls_ee_secrets_by_default(tmp_path: Path) -> None:
    # With default settings (mtproto_transport="tls") the public profile and
    # every per-user grant are FakeTLS (ee + 16-byte secret + hex SNI domain).
    settings = _tunnel_settings(tmp_path)
    assert settings.mtproto_transport == "tls"
    payload = _public_profile(settings)
    assert payload["transport"] == "tls"
    assert payload["clientSecretHex"].startswith("ee")

    profile, *_ = issue_mtproto_access_profile(settings, telegram_id=99)

    domain_hex = "proxied.tracegate.test".encode("ascii").hex()
    assert profile["clientSecretHex"].startswith("ee")
    assert profile["clientSecretHex"].endswith(domain_hex)
    assert len(profile["clientSecretHex"]) == 2 + 32 + len(domain_hex)
    assert "secret=ee" in profile["httpsUrl"]


def test_home_route_uses_the_same_credential_and_sni_as_entry(tmp_path: Path) -> None:
    settings = _tunnel_settings(
        tmp_path,
        mtproto_home_host="endpoint.tracegate.test",
        mtproto_home_listen_ip="192.0.2.20",
        mtproto_home_port=10445,
    )
    _public_profile(settings)
    mobile, *_ = issue_mtproto_access_profile(settings, telegram_id=42)
    home, *_ = issue_mtproto_access_profile(settings, telegram_id=42, route="home")

    mobile_query = parse_qs(urlsplit(mobile["tgUri"]).query)
    home_query = parse_qs(urlsplit(home["tgUri"]).query)
    assert mobile_query["server"] == ["proxied.tracegate.test"]
    assert mobile_query["port"] == ["443"]
    assert home_query["server"] == ["endpoint.tracegate.test"]
    assert home_query["port"] == ["10445"]
    assert home_query["secret"] == mobile_query["secret"]
    assert home["reused"] and home["routeId"] == "home"
    assert "links" not in home
    assert "links" not in mobile

    state = Path(settings.private_runtime_root) / "mtproto"
    _public_profile(settings)
    home_config = state / "home-transit" / "config.toml"
    entry_config = state / "runtime" / "config.toml"
    entry_users = tomllib.loads(entry_config.read_text())["access"]["users"]
    assert "tg_42" in entry_users
    assert tomllib.loads(home_config.read_text())["access"]["users"] == entry_users

    revoke_mtproto_access(settings, telegram_id=42)
    _public_profile(settings)
    assert "tg_42" not in tomllib.loads(home_config.read_text())["access"]["users"]


def test_requesting_unconfigured_home_route_does_not_issue_access(tmp_path: Path) -> None:
    settings = _tunnel_settings(tmp_path)
    _public_profile(settings)

    with pytest.raises(DecoyAuthConfigError, match="home route is unavailable"):
        issue_mtproto_access_profile(settings, telegram_id=42, route="home")

    state = Path(settings.private_runtime_root) / "mtproto" / "issued.json"
    assert json.loads(state.read_text())["entries"] == []


def test_enabling_home_route_preserves_mobile_ingress_selection(tmp_path: Path) -> None:
    settings = _tunnel_settings(
        tmp_path,
        mtproto_direct_backup_host="",
        mtproto_ingress_hosts=["entry-alias.tracegate.test"],
    )
    _public_profile(settings)
    original, *_ = issue_mtproto_access_profile(settings, telegram_id=42)
    settings.mtproto_home_host = "endpoint.tracegate.test"
    settings.mtproto_home_listen_ip = "192.0.2.20"
    settings.mtproto_home_port = 10445
    _public_profile(settings)
    mobile, *_ = issue_mtproto_access_profile(settings, telegram_id=42)

    assert original["server"] == "entry-alias.tracegate.test"
    assert mobile["tgUri"] == original["tgUri"]
    assert mobile["reused"]


def test_entry_tunnel_contract_keeps_tcp_8443_forbidden(tmp_path: Path) -> None:
    from tracegate.agent.reconcile import reconcile_all

    settings = Settings(
        agent_data_root=str(tmp_path),
        agent_runtime_mode="systemd",
        agent_role="ENTRY",
        agent_runtime_profile="tracegate-3",
        default_entry_host="entry.tracegate.test",
        default_transit_host="endpoint.tracegate.test",
        mtproto_domain="proxied.tracegate.test",
        mtproto_route_mode="entry-endpoint-tunnel",
    )
    reconcile_all(settings)
    contract = json.loads((tmp_path / "runtime" / "runtime-contract.json").read_text(encoding="utf-8"))

    assert "mtprotoAltPublicPort" not in contract["fronting"]
    findings = [
        row
        for row in validate_runtime_contract_single(contract, expected_role="ENTRY")
        if "8443" in row.code or "tcp8443" in row.code
    ]
    assert findings == []


def test_bot_link_message_adds_update_hint_after_links() -> None:
    text = bot_main._format_mtproto_link_message(
        {
            "httpsUrl": "https://t.me/proxy?server=proxied.tracegate.test&port=443&secret=ee0011",
            "tgUri": "tg://proxy?server=proxied.tracegate.test&port=443&secret=ee0011",
            "server": "proxied.tracegate.test",
            "port": 443,
        }
    )

    assert text.splitlines()[-1] == bot_main.MTPROTO_UPDATE_TELEGRAM_HINT
    assert "Обнови Telegram до последней версии" in text
    assert text.index("port=443") < text.index(bot_main.MTPROTO_UPDATE_TELEGRAM_HINT)
