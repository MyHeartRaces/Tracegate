import json

import pytest
import yaml

from tracegate.client_export.config import ClientConfigExportError, export_client_config


def _extra_content(out, title: str) -> str:
    by_title = dict(out.extra_messages)
    assert title in by_title
    return by_title[title]


def test_export_vless_reality_uri() -> None:
    effective = {
        "protocol": "vless",
        "server": "t.example.com",
        "port": 443,
        "uuid": "11111111-2222-3333-4444-555555555555",
        "sni": "yandex.ru",
        "reality": {"public_key": "PUBKEY", "short_id": "abcd"},
        "transport": "reality_raw",
        "flow": "xtls-rprx-vision",
        "profile": "V1-VLESS-Reality-Direct",
    }
    out = export_client_config(effective)
    assert out.kind == "uri"
    assert out.content.startswith(
        "vless://11111111-2222-3333-4444-555555555555@t.example.com:443?"
    )
    assert "security=reality" in out.content
    assert "type=tcp" in out.content
    assert "flow=xtls-rprx-vision" in out.content
    assert "sni=yandex.ru" in out.content
    assert "pbk=PUBKEY" in out.content
    assert "sid=abcd" in out.content
    assert "#Tracegate-Reality" in out.content
    assert out.attachment_filename == "direct-vless.xray.json"
    assert out.attachment_mime == "application/json"
    local_socks = _extra_content(out, "Local SOCKS5 credentials")
    assert "Host: 127.0.0.1" in local_socks
    assert "Username: tg_" in local_socks
    attachment = json.loads((out.attachment_content or b"").decode("utf-8"))
    assert attachment["inbounds"][0]["settings"]["auth"] == "password"
    assert attachment["inbounds"][0]["settings"]["accounts"][0]["user"].startswith(
        "tg_"
    )
    assert attachment["inbounds"][0]["settings"]["accounts"][0]["pass"]
    assert attachment["outbounds"][0]["streamSettings"]["network"] == "raw"
    assert (
        attachment["outbounds"][0]["settings"]["vnext"][0]["users"][0]["flow"]
        == "xtls-rprx-vision"
    )
    assert (
        attachment["outbounds"][0]["streamSettings"]["realitySettings"]["serverName"]
        == "yandex.ru"
    )
    assert (
        attachment["outbounds"][0]["streamSettings"]["realitySettings"]["password"]
        == "PUBKEY"
    )
    assert (
        "publicKey"
        not in attachment["outbounds"][0]["streamSettings"]["realitySettings"]
    )


def test_direct_slicing_changes_only_the_opt_in_xray_attachment() -> None:
    effective = {
        "protocol": "vless",
        "transport": "reality",
        "server": "gateway.example.com",
        "port": 443,
        "uuid": "11111111-2222-4333-8444-555555555555",
        "sni": "front.example.com",
        "reality": {"public_key": "PUBKEY", "short_id": "abcd"},
    }
    original = export_client_config(effective)
    sliced = export_client_config(effective, xray_stream_slicing=True)
    assert sliced.content == original.content
    assert sliced.extra_messages == original.extra_messages
    assert sliced.attachment_filename == "direct-vless-sliced.xray.json"
    base = json.loads(original.attachment_content)
    config = json.loads(sliced.attachment_content)
    assert config["inbounds"] == base["inbounds"]
    (proxy,) = config["outbounds"]
    assert proxy["protocol"] == "vless"
    peer = base["outbounds"][0]["settings"]["vnext"][0]
    assert proxy["settings"] == {"address": peer["address"], "port": peer["port"], **peer["users"][0]}
    assert proxy["streamSettings"].pop("finalmask") == {
        "tcp": [{
            "type": "fragment",
            "settings": {"packets": "1-1", "lengths": ["1-4"], "delays": ["1-2"]},
        }]
    }
    assert proxy["streamSettings"] == base["outbounds"][0]["streamSettings"]
    assert original == export_client_config(effective)
    marked = {**effective, "client_options": {"xray_stream_slicing": True}}
    assert export_client_config(marked) == sliced
    assert export_client_config(marked, xray_stream_slicing=False) == original
    assert export_client_config({**marked, "chain": {}}).attachment_filename == "chain.xray.json"
    assert export_client_config({**effective, "client_options": {"tcp_fast_open": True}}) == original
    with pytest.raises(ClientConfigExportError):
        export_client_config({**effective, "chain": {}}, xray_stream_slicing=True)


def test_export_vless_reality_rejects_removed_vless_encryption() -> None:
    encryption = "mlkem768x25519plus.native.0rtt.CLIENT"
    effective = {
        "protocol": "vless",
        "transport": "reality",
        "server": "t.example.com",
        "port": 443,
        "uuid": "11111111-2222-3333-4444-555555555555",
        "sni": "passport.old-forbidden.tracegate-sni.ru",
        "reality": {"public_key": "PUBKEY", "short_id": "abcd"},
        "xhttp": {"mode": "auto", "path": "/api/v1/update"},
        "profile": "V1-VLESS-Reality-Direct",
        "vless_encryption": {"enabled": True, "encryption": encryption},
    }

    with pytest.raises(ClientConfigExportError, match="Encrypted VLESS was removed"):
        export_client_config(effective)


def test_export_hysteria2_uri() -> None:
    effective = {
        "protocol": "hysteria2",
        "server": "t.example.com",
        "port": 4443,
        "auth": {"type": "userpass", "username": "u", "password": "p"},
        "obfs": {"type": "gecko", "password": "obfs-secret"},
        "profile": "V3-Hysteria2-QUIC-Direct",
    }
    out = export_client_config(effective)
    assert out.kind == "uri"
    assert out.content.startswith("hysteria2://u%3Ap@t.example.com:4443/")
    assert "insecure=0" not in out.content
    assert "obfs=gecko" in out.content
    assert "obfs-password=obfs-secret" in out.content
    assert "alpn=" not in out.content
    assert "sni=t.example.com" in out.content
    assert "peer=t.example.com" not in out.content
    assert "#Tracegate-Hysteria" in out.content
    assert out.alternate_title is None
    assert out.alternate_content is None
    assert "Local SOCKS5 credentials" in dict(out.extra_messages)
    assert "sing-box does not support Gecko" in dict(out.extra_messages)["Client compatibility"]
    attachment = yaml.safe_load((out.attachment_content or b"").decode("utf-8"))
    assert out.attachment_filename == "direct-hysteria.hysteria.yaml"
    assert out.attachment_mime == "application/yaml"
    assert attachment["server"] == "t.example.com:4443"
    assert attachment["auth"] == "u:p"
    assert attachment["socks5"]["username"].startswith("tg_")
    assert attachment["socks5"]["password"]
    assert attachment["bandwidth"] == {"up": "100 mbps", "down": "100 mbps"}
    assert attachment["obfs"] == {
        "type": "gecko",
        "gecko": {
            "password": "obfs-secret",
            "minPacketSize": 512,
            "maxPacketSize": 1200,
        },
    }


def test_export_hysteria2_salamander_uri_and_singbox_attachment() -> None:
    effective = {
        "protocol": "hysteria2",
        "server": "t.example.com",
        "port": 8444,
        "auth": {"type": "userpass", "username": "u", "password": "p"},
        "obfs": {"type": "salamander", "password": "obfs-secret"},
        "profile": "V2-Hysteria2-QUIC-Direct",
    }

    out = export_client_config(effective)

    assert "@t.example.com:8444/" in out.content
    assert "obfs=salamander" in out.content
    assert "broadly compatible" in dict(out.extra_messages)["Client compatibility"]
    attachment = json.loads((out.attachment_content or b"").decode("utf-8"))
    assert attachment["outbounds"][0]["obfs"] == {
        "type": "salamander",
        "password": "obfs-secret",
    }


def test_export_hysteria2_chain_is_refused_as_retired() -> None:
    # Chain Hysteria was retired in 4.1.2: a stored Chain revision is never
    # turned into a client config again.
    effective = {
        "protocol": "hysteria2",
        "server": "entry.example.com",
        "port": 4443,
        "auth": {"type": "userpass", "username": "u", "password": "p"},
        "obfs": {"type": "gecko", "password": "obfs-secret"},
        "profile": "V2-Chain-QUIC-Hysteria",
        "up_mbps": 100,
        "down_mbps": 100,
        "rate_limit": {"enabled": True, "max_mbit": 10},
        "design_constraints": {"chain_client_rate_limit_mbit": 10},
        "chain": {"type": "entry-transit"},
    }

    with pytest.raises(ClientConfigExportError, match="retired in Tracegate 4.1.2"):
        export_client_config(effective)


def test_export_hysteria2_direct_keeps_explicit_bandwidth_override() -> None:
    effective = {
        "protocol": "hysteria2",
        "server": "endpoint.example.com",
        "port": 4443,
        "auth": {"type": "userpass", "username": "u", "password": "p"},
        "obfs": {"type": "gecko", "password": "obfs-secret"},
        "profile": "V2-Direct-QUIC-Hysteria",
        "up_mbps": 200,
        "down_mbps": 200,
        "rate_limit": {"enabled": False},
    }

    out = export_client_config(effective)
    attachment = yaml.safe_load((out.attachment_content or b"").decode("utf-8"))

    assert attachment["bandwidth"] == {"up": "200 mbps", "down": "200 mbps"}


def test_export_hysteria2_rejects_missing_obfs() -> None:
    effective = {
        "protocol": "hysteria2",
        "server": "t.example.com",
        "port": 4443,
        "auth": {"type": "userpass", "username": "u", "password": "p"},
        "profile": "V3-Hysteria2-QUIC-Direct",
    }

    with pytest.raises(ClientConfigExportError, match="Gecko or Salamander"):
        export_client_config(effective)


def test_export_hysteria2_token_uri() -> None:
    effective = {
        "protocol": "hysteria2",
        "server": "t.example.com",
        "port": 4443,
        "auth": {
            "type": "token",
            "token": "client-token:device-token",
            "client_id": "client-token",
        },
        "obfs": {"type": "gecko", "password": "obfs-secret"},
        "profile": "V3-Hysteria2-QUIC-Direct",
    }
    out = export_client_config(effective)
    assert out.kind == "uri"
    assert out.content.startswith(
        "hysteria2://client-token%3Adevice-token@t.example.com:4443/"
    )
    assert "insecure=0" not in out.content
    assert "alpn=" not in out.content
    assert "sni=t.example.com" in out.content
    assert "peer=t.example.com" not in out.content
    assert "#Tracegate-Hysteria" in out.content
    assert out.alternate_title is None
    assert out.alternate_content is None
    assert "Local SOCKS5 credentials" in dict(out.extra_messages)
    attachment = yaml.safe_load((out.attachment_content or b"").decode("utf-8"))
    assert attachment["socks5"]["username"].startswith("tg_")
    assert attachment["auth"] == "client-token:device-token"
    assert attachment["obfs"]["type"] == "gecko"


def test_export_hysteria2_token_uri_falls_back_to_raw_token_when_it_is_not_splitable() -> (
    None
):
    effective = {
        "protocol": "hysteria2",
        "server": "t.example.com",
        "port": 4443,
        "auth": {"type": "token", "token": "opaque-token", "client_id": "client-token"},
        "obfs": {"type": "gecko", "password": "obfs-secret"},
        "profile": "V3-Hysteria2-QUIC-Direct",
    }
    out = export_client_config(effective)
    assert out.content.startswith("hysteria2://opaque-token@t.example.com:4443/")


def test_export_hysteria2_ip_sni_forces_insecure_tls() -> None:
    effective = {
        "protocol": "hysteria2",
        "server": "198.51.100.105",
        "port": 4443,
        "sni": "198.51.100.105",
        "tls": {"server_name": "198.51.100.105", "insecure": False},
        "auth": {"type": "token", "token": "opaque-token", "client_id": "client-token"},
        "obfs": {"type": "gecko", "password": "obfs-secret"},
        "profile": "V3-Hysteria2-QUIC-Direct",
    }

    out = export_client_config(effective)
    attachment = yaml.safe_load((out.attachment_content or b"").decode("utf-8"))

    assert "insecure=1" in out.content
    assert attachment["tls"]["insecure"] is True


def test_export_mtproto_tls_link() -> None:
    effective = {
        "protocol": "mtproto",
        "server": "proxied.tracegate.test",
        "port": 443,
        "secret": "95f0d81f7539ecbe1bd880f48b6a739a",
        "transport": "tls",
        "domain": "proxied.tracegate.test",
        "profile": "MTProto-FakeTLS-Direct",
    }
    out = export_client_config(effective)
    assert out.kind == "uri"
    assert out.title == "Telegram Proxy link · MTProto-FakeTLS-Direct"
    assert out.content.startswith(
        "https://t.me/proxy?server=proxied.tracegate.test&port=443&secret=ee95f0"
    )


_STORED_WS_REVISION = {
    "protocol": "vless",
    "transport": "ws_tls",
    "server": "t.example.com",
    "connect_host": "edge-connect.example.com",
    "port": 443,
    "uuid": "11111111-2222-3333-4444-555555555555",
    "sni": "t.example.com",
    "ws": {"path": "/ws", "host": "t.example.com"},
    "tls": {"server_name": "t.example.com", "insecure": False},
    "profile": "v0-ws-vless",
}
_STORED_GRPC_REVISION = {
    "protocol": "vless",
    "transport": "grpc_tls",
    "server": "t.example.com",
    "port": 443,
    "uuid": "11111111-2222-3333-4444-555555555555",
    "sni": "t.example.com",
    "grpc": {"service_name": "tracegate.v1.Edge", "authority": "t.example.com"},
    "tls": {"server_name": "t.example.com", "insecure": False},
    "profile": "v0-grpc-vless",
}
_STORED_ENTRY_WS_CHAIN_REVISION = {**_STORED_WS_REVISION, "profile": "v5-entry-ws", "chain": {"type": "pool"}}
_STORED_UNIVERSAL_ENTRY_REVISION = {**_STORED_GRPC_REVISION, "profile": "v5-universal-entry", "chain": {"type": "pool"}}


@pytest.mark.parametrize(
    "effective",
    [
        _STORED_WS_REVISION,
        _STORED_GRPC_REVISION,
        _STORED_ENTRY_WS_CHAIN_REVISION,
        _STORED_UNIVERSAL_ENTRY_REVISION,
        {**_STORED_WS_REVISION, "transport": "ws+tls"},
        {**_STORED_GRPC_REVISION, "transport": "grpc-tls"},
        # Older payloads without an explicit transport are detected by their blocks.
        {key: value for key, value in _STORED_WS_REVISION.items() if key != "transport"},
        {key: value for key, value in _STORED_GRPC_REVISION.items() if key != "transport"},
    ],
)
def test_export_of_stored_vless_ws_grpc_revisions_fails_as_retired(effective: dict) -> None:
    with pytest.raises(ClientConfigExportError, match="retired in Tracegate 4.1.1"):
        export_client_config(effective)


def test_export_uses_explicit_local_socks_credentials() -> None:
    effective = {
        "protocol": "vless",
        "server": "t.example.com",
        "port": 443,
        "uuid": "11111111-2222-3333-4444-555555555555",
        "sni": "yandex.ru",
        "reality": {"public_key": "PUBKEY", "short_id": "abcd"},
        "profile": "V1-VLESS-Reality-Direct",
        "local_socks": {
            "listen": "127.0.0.1:18080",
            "auth": {"username": "tracegate-local", "password": "local-secret"},
        },
    }

    out = export_client_config(effective)
    attachment = json.loads((out.attachment_content or b"").decode("utf-8"))

    assert attachment["inbounds"][0]["port"] == 18080
    assert attachment["inbounds"][0]["settings"]["accounts"] == [
        {"user": "tracegate-local", "pass": "local-secret"}
    ]
    local_socks = _extra_content(out, "Local SOCKS5 credentials")
    assert "Port: 18080" in local_socks
    assert "Username: tracegate-local" in local_socks
    assert "Password: local-secret" in local_socks


def test_export_rejects_non_loopback_local_socks_listener() -> None:
    effective = {
        "protocol": "vless",
        "server": "t.example.com",
        "port": 443,
        "uuid": "11111111-2222-3333-4444-555555555555",
        "sni": "yandex.ru",
        "reality": {"public_key": "PUBKEY", "short_id": "abcd"},
        "profile": "V1-VLESS-Reality-Direct",
        "local_socks": {
            "listen": "0.0.0.0:1080",
            "auth": {
                "required": True,
                "mode": "username_password",
                "username": "u",
                "password": "p",
            },
        },
    }

    with pytest.raises(ClientConfigExportError, match="loopback"):
        export_client_config(effective)


def test_export_rejects_disabled_local_socks_auth() -> None:
    effective = {
        "protocol": "hysteria2",
        "server": "t.example.com",
        "port": 4443,
        "auth": {"type": "userpass", "username": "u", "password": "p"},
        "obfs": {"type": "gecko", "password": "obfs-secret"},
        "profile": "V3-Hysteria2-QUIC-Direct",
        "local_socks": {
            "listen": "127.0.0.1:1080",
            "auth": {
                "required": False,
                "mode": "username_password",
                "username": "u",
                "password": "p",
            },
        },
    }

    with pytest.raises(ClientConfigExportError, match="explicitly disabled"):
        export_client_config(effective)


def test_export_rejects_client_side_xray_handler_service() -> None:
    effective = {
        "protocol": "vless",
        "server": "t.example.com",
        "port": 443,
        "uuid": "11111111-2222-3333-4444-555555555555",
        "sni": "yandex.ru",
        "reality": {"public_key": "PUBKEY", "short_id": "abcd"},
        "profile": "V1-VLESS-Reality-Direct",
        "xray_api": {"enabled": True, "services": ["HandlerService"]},
    }

    with pytest.raises(ClientConfigExportError, match="HandlerService"):
        export_client_config(effective)


@pytest.mark.parametrize(
    "effective",
    [
        {
            "protocol": "vless",
            "transport": "reality",
            "server": "t.example.com",
            "port": 443,
            "uuid": "11111111-2222-3333-4444-555555555555",
            "sni": "yandex.ru",
            "reality": {"public_key": "PUBKEY", "short_id": "abcd"},
            "profile": "V1-VLESS-Reality-Direct",
        },
        {
            "protocol": "hysteria2",
            "server": "t.example.com",
            "port": 4443,
            "auth": {"type": "userpass", "username": "u", "password": "p"},
            "obfs": {"type": "salamander", "password": "obfs-secret"},
            "profile": "V3-Hysteria2-QUIC-Direct",
        },
        {
            "protocol": "hysteria2",
            "server": "t.example.com",
            "port": 4443,
            "auth": {"type": "userpass", "username": "u", "password": "p"},
            "obfs": {"type": "gecko", "password": "obfs-secret"},
            "profile": "V3-Hysteria2-QUIC-Direct",
        },
    ],
)
def test_exported_local_proxy_attachments_always_require_auth(effective: dict) -> None:
    out = export_client_config(effective)
    if str(out.attachment_filename or "").endswith(".hysteria.yaml"):
        attachment = yaml.safe_load((out.attachment_content or b"").decode("utf-8"))
        assert 20000 <= int(attachment["socks5"]["listen"].rsplit(":", 1)[1]) < 60000
        assert attachment["socks5"]["username"].startswith("tg_")
        assert attachment["socks5"]["password"]
        return
    attachment = json.loads((out.attachment_content or b"").decode("utf-8"))
    inbound = (attachment.get("singbox") or attachment)["inbounds"][0]

    if inbound.get("protocol") == "socks":
        assert inbound["settings"]["auth"] == "password"
        assert 20000 <= int(inbound["port"]) < 60000
        account = inbound["settings"]["accounts"][0]
        assert account["user"].startswith("tg_")
        assert account["pass"]
        return

    assert inbound["type"] in {"mixed", "socks"}
    assert 20000 <= int(inbound["listen_port"]) < 60000
    user = inbound["users"][0]
    assert user["username"].startswith("tg_")
    assert user["password"]


def test_export_rejects_unsupported_protocol() -> None:
    effective = {"protocol": "unknown"}
    with pytest.raises(ClientConfigExportError, match="Unsupported protocol"):
        export_client_config(effective)


def test_export_vless_reality_uri_defaults_to_raw_vision() -> None:
    effective = {
        "protocol": "vless",
        "server": "t.example.com",
        "port": 443,
        "uuid": "11111111-2222-3333-4444-555555555555",
        "sni": "yandex.ru",
        "reality": {"public_key": "PUBKEY", "short_id": "abcd"},
        "profile": "legacy-vless",
    }
    out = export_client_config(effective)
    assert out.kind == "uri"
    assert "security=reality" in out.content
    assert "type=tcp" in out.content
    assert "flow=xtls-rprx-vision" in out.content
