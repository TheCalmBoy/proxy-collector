from __future__ import annotations

import base64
import json
import re
import urllib.parse
from typing import Any


class UnsupportedConfig(ValueError):
    pass


SUPPORTED_VLESS_FLOWS = frozenset({"xtls-rprx-vision"})
SUPPORTED_SS_METHODS = frozenset({
    "aes-128-gcm", "aes-192-gcm", "aes-256-gcm",
    "aes-128-cfb", "aes-192-cfb", "aes-256-cfb",
    "aes-128-ctr", "aes-192-ctr", "aes-256-ctr",
    "rc4-md5", "chacha20-ietf", "xchacha20",
    "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
    "none",
})
SS_METHOD_KEY_BYTES = {
    "2022-blake3-aes-128-gcm": 16,
    "2022-blake3-aes-256-gcm": 32,
    "2022-blake3-chacha20-poly1305": 32,
}

SUPPORTED_UTLS_FINGERPRINTS = frozenset({
    "chrome", "firefox", "edge", "safari", "360", "qq", "ios", "android",
    "random", "randomized",
})
UTLS_ABSENT_ALIASES = frozenset({"", "none", "unsafe"})
REALITY_FALLBACK_FINGERPRINT = "chrome"

INSECURE_PARAM_KEYS = (
    "insecure", "allowinsecure", "allowInsecure",
    "skip-cert-verify", "skipCertVerify", "skip_cert_verify",
)


URI_SCHEMES = {
    "vless",
    "vmess",
    "trojan",
    "ss",
    "ssr",
    "socks",
    "socks5",
    "http",
    "https",
    "hysteria",
    "hysteria2",
    "hy2",
    "tuic",
    "anytls",
    "wg",
    "wireguard",
}


def safe_b64decode(value: str) -> bytes:
    value = value.strip().replace("-", "+").replace("_", "/")
    value += "=" * ((4 - len(value) % 4) % 4)
    return base64.b64decode(value, validate=False)


_decode_base64 = safe_b64decode


def _first(params: dict[str, list[str]], *keys: str, default: str = "") -> str:
    for key in keys:
        values = params.get(key)
        if values:
            return values[0]
    return default


def _host_port(parsed: urllib.parse.SplitResult) -> tuple[str, int]:
    try:
        host = parsed.hostname
    except ValueError as exc:
        raise UnsupportedConfig("unparseable_uri") from exc
    try:
        port = parsed.port
    except ValueError as exc:
        raise UnsupportedConfig("invalid_port") from exc
    if not host or not port:
        raise UnsupportedConfig("missing_host_or_port")
    return host, port


def _truthy(raw: Any) -> bool:
    return str(raw or "").strip().lower() in ("1", "true", "yes", "on")


def _alpn_values(params: dict[str, list[str]]) -> list[str]:
    raw = _first(params, "alpn")
    if not raw:
        return []
    return [p for p in str(raw).replace(",", " ").split() if p]


def _tls_requested(params: dict[str, list[str]], *, implied: bool = False) -> bool:
    if implied:
        return True
    security = (_first(params, "security", "tls") or "").strip().lower()
    if security in ("tls", "reality", "xtls"):
        return True
    return _truthy(security)


def _is_reality_public_key(value: str) -> bool:
    text = value.strip()
    if not text or len(text) > 64:
        return False
    if re.fullmatch(r"[0-9a-fA-F]{64}", text):
        return True
    if not re.fullmatch(r"[A-Za-z0-9+/_=-]+", text):
        return False
    try:
        raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except Exception:
        return False
    return len(raw) == 32


def _tls_block(params: dict[str, list[str]], host: str) -> dict[str, Any]:
    tls: dict[str, Any] = {
        "enabled": True,
        "server_name": _first(params, "sni", "host") or host,
    }
    alpn = _alpn_values(params)
    if alpn:
        tls["alpn"] = alpn
    if any(_truthy(_first(params, key)) for key in INSECURE_PARAM_KEYS):
        tls["insecure"] = True

    fingerprint = (_first(params, "fp", "fingerprint") or "").strip().lower()
    if fingerprint in UTLS_ABSENT_ALIASES or fingerprint not in SUPPORTED_UTLS_FINGERPRINTS:
        fingerprint = ""

    reality = (_first(params, "security", "tls") or "").strip().lower() == "reality"
    if reality:
        public_key = (_first(params, "pbk", "public_key") or "").strip()
        if not public_key:
            raise UnsupportedConfig("reality_without_public_key")
        if not _is_reality_public_key(public_key):
            raise UnsupportedConfig("invalid_reality_public_key")
        block: dict[str, Any] = {"enabled": True, "public_key": public_key}
        short_id = _first(params, "sid", "short_id")
        if short_id:
            block["short_id"] = short_id
        tls["reality"] = block
        tls["utls"] = {
            "enabled": True,
            "fingerprint": fingerprint or REALITY_FALLBACK_FINGERPRINT,
        }
    elif fingerprint:
        tls["utls"] = {"enabled": True, "fingerprint": fingerprint}
    return tls


def parse_proxy_uri(uri: str) -> dict[str, Any]:
    clean = uri.strip()
    if not clean:
        raise UnsupportedConfig("empty")
    scheme = clean.split(":", 1)[0].lower()

    if scheme == "vmess":
        payload = clean[len("vmess://"):].split("#", 1)[0]
        try:
            vmess = json.loads(_decode_base64(payload))
        except Exception as exc:
            raise UnsupportedConfig("invalid_vmess_payload") from exc
        if not isinstance(vmess, dict):
            raise UnsupportedConfig("invalid_vmess_payload")
        host = str(vmess.get("add") or vmess.get("server") or "")
        try:
            port = int(vmess.get("port"))
        except (TypeError, ValueError) as exc:
            raise UnsupportedConfig("missing_host_or_port") from exc
        try:
            alter_id = int(vmess.get("aid") or vmess.get("alterId") or 0)
        except (TypeError, ValueError) as exc:
            raise UnsupportedConfig("invalid_vmess_payload") from exc
        if not host:
            raise UnsupportedConfig("missing_host_or_port")
        outbound = {
            "type": "vmess",
            "server": host,
            "server_port": port,
            "uuid": str(vmess.get("id") or vmess.get("uuid") or ""),
            "alter_id": alter_id,
            "security": str(vmess.get("scy") or vmess.get("security") or "auto"),
        }
        transport = _vmess_transport(vmess) if vmess.get("net") else None
        if transport:
            outbound["transport"] = transport
        if str(vmess.get("tls") or "").strip().lower() in ("tls", "reality", "xtls"):
            outbound["tls"] = _tls_block(_vmess_params(vmess), host)
        return outbound

    try:
        parsed = urllib.parse.urlsplit(clean)
    except ValueError as exc:
        raise UnsupportedConfig("unparseable_uri") from exc
    if parsed.scheme not in (
        "vless", "trojan", "ss", "socks", "socks5", "http", "https",
        "hysteria2", "hy2", "tuic", "anytls",
    ):
        raise UnsupportedConfig(f"unsupported_scheme_{parsed.scheme}")

    host, port = _host_port(parsed)
    params = urllib.parse.parse_qs(parsed.query)

    if parsed.scheme in ("hysteria2", "hy2", "anytls"):
        password = urllib.parse.unquote(parsed.username or "") or _first(
            params, "password", "auth"
        )
        if not password:
            raise UnsupportedConfig("missing_password")
        kind = "hysteria2" if parsed.scheme in ("hysteria2", "hy2") else "anytls"
        outbound = {
            "type": kind,
            "server": host,
            "server_port": port,
            "password": password,
        }
        if kind == "hysteria2":
            obfs = _first(params, "obfs")
            if obfs:
                outbound["obfs"] = {"type": obfs}
                obfs_password = _first(params, "obfs-password", "obfs_password")
                if obfs_password:
                    outbound["obfs"]["password"] = obfs_password
        outbound["tls"] = _tls_block(params, host)
        return outbound

    if parsed.scheme == "tuic":
        uuid = urllib.parse.unquote(parsed.username or "") or _first(params, "uuid", "id")
        if not uuid:
            raise UnsupportedConfig("missing_uuid")
        outbound = {
            "type": "tuic",
            "server": host,
            "server_port": port,
            "uuid": uuid,
        }
        password = urllib.parse.unquote(parsed.password or "") or _first(params, "password")
        if password:
            outbound["password"] = password
        congestion = _first(params, "congestion_control", "congestion")
        if congestion:
            outbound["congestion_control"] = congestion
        outbound["tls"] = _tls_block(params, host)
        return outbound

    if parsed.scheme in ("vless", "trojan"):
        uuid = parsed.username or _first(params, "uuid", "id")
        if not uuid:
            raise UnsupportedConfig("missing_uuid")
        outbound = {
            "type": parsed.scheme,
            "server": host,
            "server_port": port,
        }
        if parsed.scheme == "vless":
            outbound["uuid"] = uuid
            flow = _first(params, "flow") or ""
            if flow and flow not in SUPPORTED_VLESS_FLOWS:
                raise UnsupportedConfig(f"unsupported_flow:{flow}")
            outbound["flow"] = flow
        else:
            outbound["password"] = uuid
        if _tls_requested(params, implied=parsed.scheme == "trojan"):
            outbound["tls"] = _tls_block(params, host)
        transport = _common_transport(params)
        if transport:
            outbound["transport"] = transport
        return outbound

    if parsed.scheme == "ss":
        auth = parsed.username
        if not auth:
            raise UnsupportedConfig("missing_ss_auth")
        try:
            method, password = _decode_base64(auth).decode().split(":", 1)
        except Exception as exc:
            raise UnsupportedConfig("invalid_ss_auth") from exc
        if method not in SUPPORTED_SS_METHODS:
            raise UnsupportedConfig(f"unsupported_ss_method:{method}")
        required_key = SS_METHOD_KEY_BYTES.get(method)
        if required_key is not None:
            try:
                key_len = len(_decode_base64(password))
            except Exception as exc:
                raise UnsupportedConfig("invalid_ss_key") from exc
            if key_len != required_key:
                raise UnsupportedConfig("invalid_ss_key_length")
        outbound = {
            "type": "shadowsocks",
            "server": host,
            "server_port": port,
            "method": method,
            "password": password,
        }
        transport = _common_transport(params)
        if transport:
            outbound["transport"] = transport
        return outbound

    if parsed.scheme in ("socks", "socks5"):
        user = urllib.parse.unquote(parsed.username or "")
        pwd = urllib.parse.unquote(parsed.password or "")
        outbound = {"type": "socks", "server": host, "server_port": port, "version": "5"}
        if user:
            outbound["username"] = user
            outbound["password"] = pwd
        return outbound

    if parsed.scheme in ("http", "https"):
        user = urllib.parse.unquote(parsed.username or "")
        pwd = urllib.parse.unquote(parsed.password or "")
        outbound = {"type": "http", "server": host, "server_port": port}
        if user:
            outbound["username"] = user
            outbound["password"] = pwd
        if parsed.scheme == "https":
            outbound["tls"] = _tls_block({}, host)
        return outbound

    raise UnsupportedConfig(f"unsupported_scheme_{parsed.scheme}")


def _vmess_transport(vmess: dict) -> dict[str, Any] | None:
    net = str(vmess.get("net") or "").lower()
    if net in ("raw", "none"):
        net = "tcp"
    host = str(vmess.get("host") or "")
    if net == "tcp":
        if str(vmess.get("type") or "none").lower() != "http":
            return None
        transport: dict[str, Any] = {
            "type": "http",
            "path": _safe_ws_path(vmess.get("path")),
        }
        if host:
            transport["host"] = [host]
        return transport
    if net in ("ws", "websocket"):
        path, early = _ws_path_parts(vmess.get("path"))
        transport = {"type": "ws", "path": path}
        if early:
            transport["max_early_data"] = early
            transport["early_data_header_name"] = "Sec-WebSocket-Protocol"
        if host:
            transport["headers"] = {"Host": host}
        return transport
    if net == "grpc":
        transport = {"type": "grpc"}
        service = vmess.get("serviceName", "")
        if service:
            transport["service_name"] = str(service)
        return transport
    if net == "httpupgrade":
        transport = {"type": "httpupgrade", "path": _safe_ws_path(vmess.get("path"))}
        if host:
            transport["headers"] = {"Host": host}
        return transport
    if net in ("h2", "http"):
        transport = {"type": "http", "path": _safe_ws_path(vmess.get("path"))}
        if host:
            transport["host"] = [host]
        return transport
    raise UnsupportedConfig(f"unsupported_vmess_net:{net}")


def _safe_ws_path(raw: Any) -> str:
    path = str(raw or "/")
    if not path.startswith("/"):
        path = "/" + path
    try:
        urllib.parse.unquote(path, errors="strict")
    except (UnicodeDecodeError, ValueError) as exc:
        raise UnsupportedConfig("invalid_ws_path") from exc
    if "%" in path and not re.search(r"%[0-9A-Fa-f]{2}", path):
        raise UnsupportedConfig("invalid_ws_path")
    return path


def _vmess_params(vmess: dict[str, Any]) -> dict[str, list[str]]:
    params: dict[str, list[str]] = {}
    for key in ("sni", "host", "alpn", "fp"):
        value = vmess.get(key)
        if value not in (None, ""):
            params[key] = [str(value)]
    if _truthy(vmess.get("allowInsecure")) or _truthy(vmess.get("insecure")):
        params["insecure"] = ["1"]
    return params


def _ws_path_parts(raw: Any) -> tuple[str, int | None]:
    path, _, query = str(raw or "").partition("?")
    early: int | None = None
    for key, value in urllib.parse.parse_qsl(query):
        if key.lower() == "ed":
            try:
                early = int(value)
            except (TypeError, ValueError):
                early = None
    return _safe_ws_path(path), early


def _common_transport(params: dict[str, list[str]]) -> dict[str, Any] | None:
    net = (_first(params, "type", "network", "net") or "").strip().lower()
    if net in ("", "tcp", "raw", "none"):
        return None

    host = _first(params, "host") or _first(params, "sni")
    if net == "ws":
        path, early = _ws_path_parts(_first(params, "path"))
        transport: dict[str, Any] = {"type": "ws", "path": path}
        if early:
            transport["max_early_data"] = early
            transport["early_data_header_name"] = "Sec-WebSocket-Protocol"
        if host:
            transport["headers"] = {"Host": str(host)}
        return transport
    if net == "grpc":
        transport = {"type": "grpc"}
        service = _first(params, "serviceName", "service_name")
        if service:
            transport["service_name"] = service
        return transport
    if net == "httpupgrade":
        transport = {
            "type": "httpupgrade",
            "path": _safe_ws_path(_first(params, "path")),
        }
        if host:
            transport["headers"] = {"Host": str(host)}
        return transport
    if net in ("http", "h2", "h2mux"):
        transport = {
            "type": "http",
            "path": _safe_ws_path(_first(params, "path")),
        }
        if host:
            transport["host"] = [str(host)]
        return transport
    raise UnsupportedConfig(f"unsupported_transport:{net}")


def parse_vmess(uri: str) -> tuple[str | None, dict[str, Any] | None]:
    try:
        encoded = uri[len("vmess://") :].split("#", 1)[0]
        data = json.loads(safe_b64decode(encoded).decode("utf-8", errors="strict"))
        if not isinstance(data, dict):
            return None, None

        host = data.get("add") or data.get("server")
        if not host:
            return None, data
        return str(host).strip(), data
    except Exception:
        return None, None


def parse_endpoint(uri: str) -> tuple[str | None, str | None]:
    uri = uri.strip()
    if not uri:
        return None, None

    if uri.lower().startswith("vmess://"):
        host, _ = parse_vmess(uri)
        return "vmess", host

    try:
        clean = uri.split("#", 1)[0]
        parsed = urllib.parse.urlsplit(clean)
        scheme = parsed.scheme.lower()
        if scheme not in URI_SCHEMES:
            return None, None

        host = parsed.hostname
        if host:
            return scheme, host

        if parsed.path and "@" in parsed.path:
            candidate = parsed.path.rsplit("@", 1)[-1].split("/", 1)[0]
            try:
                return scheme, urllib.parse.urlsplit(f"//{candidate}").hostname
            except ValueError:
                return scheme, None
    except ValueError:
        return None, None

    return scheme, None


def endpoint_host_port(
    uri: str, schemes: set[str] | frozenset[str] | None = None
) -> tuple[str, int] | None:
    try:
        parsed = urllib.parse.urlsplit(uri.strip().split("#", 1)[0])
        if schemes is not None and parsed.scheme.lower() not in schemes:
            return None
        if "@" not in parsed.netloc:
            return None
        host = parsed.hostname
        port = parsed.port
    except ValueError:
        return None
    if not host or not port:
        return None
    return host.lower(), port


def uri_scheme(uri: str) -> str:
    try:
        return urllib.parse.urlsplit(uri.strip()).scheme.lower()
    except ValueError:
        return ""


def uri_query_params(uri: str) -> dict[str, str]:
    try:
        query = urllib.parse.urlsplit(uri.strip()).query
    except ValueError:
        return {}
    return {key.lower(): value for key, value in urllib.parse.parse_qsl(query)}
