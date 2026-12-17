"""The one proxy share-link parser shared by every pipeline stage.

main.py (collection), tools/verify.py (Phase 1), tools/probe_egress.py
(Phase 2), and the maintainer tools all read the same URIs. They used to each
carry a copy of this parsing, and the copies drifted: the probe's copy never
learned hysteria2/tuic/anytls or the newer TLS and transport fields, so
configs Phase 1 verified were dropped as unsupported in Phase 2. Everything
URI-shaped lives here now; callers import it instead of reimplementing it.

Error contract: parse_proxy_uri raises UnsupportedConfig with a short reason
code. Reasons never echo the raw URI, its query string, or its credentials,
so they are safe to tally in logs and published stats.
"""

from __future__ import annotations

import base64
import json
import re
import urllib.parse
from typing import Any


class UnsupportedConfig(ValueError):
    pass


# sing-box 1.14 rejects any other value, and the whole process refuses to
# start, so unknown flows must be filtered out during parsing.
SUPPORTED_VLESS_FLOWS = frozenset({"xtls-rprx-vision"})
# Shadowsocks ciphers sing-box 1.14 accepts, verified one at a time with
# `sing-box check`. The legacy stream ciphers (aes-*-cfb, aes-*-ctr, rc4-md5)
# are built into the release and show up throughout the upstream feeds, so
# rejecting them discarded configs the core runs fine. Bare "chacha20" is the
# one name that is genuinely absent; "chacha20-ietf" is accepted.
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
# The 2022 ciphers derive their key from a base64 PSK and reject wrong lengths.
SS_METHOD_KEY_BYTES = {
    "2022-blake3-aes-128-gcm": 16,
    "2022-blake3-aes-256-gcm": 32,
    "2022-blake3-chacha20-poly1305": 32,
}

# uTLS fingerprints sing-box 1.14 accepts, verified with `sing-box check`.
# Xray and V2RayNG also accept "unsafe", which means "do not use uTLS at all",
# so that value and anything unrecognised mean "omit the block": an unknown
# name does not just fail one config, it aborts the whole shared process.
SUPPORTED_UTLS_FINGERPRINTS = frozenset({
    "chrome", "firefox", "edge", "safari", "360", "qq", "ios", "android",
    "random", "randomized",
})
# Where a value is syntactically absent rather than unknown.
UTLS_ABSENT_ALIASES = frozenset({"", "none", "unsafe"})
# Reality refuses to initialise without uTLS, so a reality link that asks for
# no fingerprint, or for one sing-box does not know, still has to get one.
REALITY_FALLBACK_FINGERPRINT = "chrome"

# Query keys that mean "skip certificate verification". Clients spell this
# differently and sing-box only understands the tls.insecure field.
INSECURE_PARAM_KEYS = (
    "insecure", "allowinsecure", "allowInsecure",
    "skip-cert-verify", "skipCertVerify", "skip_cert_verify",
)


# Protocols whose endpoint can normally be extracted from a URI using urlsplit().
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
    """Read a query value the way a client does: "1"/"true" are on."""
    return str(raw or "").strip().lower() in ("1", "true", "yes", "on")


def _alpn_values(params: dict[str, list[str]]) -> list[str]:
    """Links write ALPN as "h2,http/1.1", sometimes with spaces."""
    raw = _first(params, "alpn")
    if not raw:
        return []
    return [p for p in str(raw).replace(",", " ").split() if p]


def _tls_requested(params: dict[str, list[str]], *, implied: bool = False) -> bool:
    """Does this link ask for TLS at all? `security=none` must stay plain.

    QUIC-based links (hysteria2, tuic, anytls) are TLS by definition and carry
    no `security` parameter, hence `implied`.
    """
    if implied:
        return True
    security = (_first(params, "security", "tls") or "").strip().lower()
    if security in ("tls", "reality", "xtls"):
        return True
    return _truthy(security)


def _is_reality_public_key(value: str) -> bool:
    """True when `value` is a plausible 32-byte reality public key.

    Keys normally travel as unpadded base64url (43 chars); feeds also carry
    padded standard base64 and occasionally 64-char hex. sing-box rejects the
    entire config on one bad key, so anything else has to be filtered here.
    """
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
    """Build the sing-box `tls` block for one link.

    Reality needs all three of `enabled`, `public_key` and a uTLS fingerprint.
    Without `enabled` sing-box silently treats the outbound as plain TLS, so a
    reality config was previously dialled unencrypted against a reality server
    and always died; without uTLS it refuses to start at all.
    """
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
            # Probing this as plain TLS would guarantee a false negative.
            raise UnsupportedConfig("reality_without_public_key")
        if not _is_reality_public_key(public_key):
            # A malformed key is not one candidate's problem: sing-box refuses
            # the ENTIRE batch ("initialize outbound[9534]: invalid public_key"),
            # which cost a whole 22k-candidate run. Reject it here, where it
            # costs one candidate and gets a reason counter.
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
        # A vmess payload carries its own TLS fields. The `tls` key was never
        # read, so vmess-over-TLS was dialled in plaintext against a TLS port
        # and could only ever fail.
        if str(vmess.get("tls") or "").strip().lower() in ("tls", "reality", "xtls"):
            outbound["tls"] = _tls_block(_vmess_params(vmess), host)
        return outbound

    try:
        parsed = urllib.parse.urlsplit(clean)
    except ValueError as exc:
        # urlsplit raises a bare ValueError on e.g. invalid IPv6 literals.
        # Normalise it so one malformed URI is a counted skip everywhere,
        # never an aborted run (the probe's copy used to let it escape).
        raise UnsupportedConfig("unparseable_uri") from exc
    if parsed.scheme not in (
        "vless", "trojan", "ss", "socks", "socks5", "http", "https",
        "hysteria2", "hy2", "tuic", "anytls",
    ):
        raise UnsupportedConfig(f"unsupported_scheme_{parsed.scheme}")

    host, port = _host_port(parsed)
    params = urllib.parse.parse_qs(parsed.query)

    # hysteria2 and anytls are TLS by definition and carry no `security`
    # parameter. Both run over QUIC, so they take no TCP transport block.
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
            # Every config shares one sing-box process: an outbound with an
            # unrecognised flow makes sing-box abort at startup, zeroing the
            # entire run. Only pass through flows sing-box 1.14 accepts.
            if flow and flow not in SUPPORTED_VLESS_FLOWS:
                raise UnsupportedConfig(f"unsupported_flow:{flow}")
            outbound["flow"] = flow
        else:
            outbound["password"] = uuid
        # Trojan is TLS by definition: a link that carries sni (or any TLS
        # material) but no explicit `security=tls` must still get a tls block.
        # Emitting none dialled plaintext at a TLS server and always died.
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
            # Unrecognised ciphers abort the shared sing-box process, which
            # zeroes the entire run rather than skipping one bad config.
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
            # sing-box wants a TLS *object* here. A bare `true` makes it reject
            # the entire batch at startup ("cannot unmarshal bool into
            # HTTPOutboundOptions...tls"), so one https proxy anywhere in any
            # feed killed a whole 22k-candidate run before a single probe ran.
            outbound["tls"] = _tls_block({}, host)
        return outbound

    raise UnsupportedConfig(f"unsupported_scheme_{parsed.scheme}")


def _vmess_transport(vmess: dict) -> dict[str, Any] | None:
    """Transport block for a vmess payload, or None for plain TCP.

    A vmess payload spells its transport in JSON keys (`net` for the transport,
    `type` for the TCP header) instead of query parameters, and it is subject to
    the same rule as _common_transport: a transport sing-box cannot build is
    rejected rather than dialled as raw TCP.
    """
    net = str(vmess.get("net") or "").lower()
    # `raw` and `none` mean "no transport", exactly as the vless path already
    # treats them. Rejecting them here dropped links sing-box can dial.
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
    """Normalise a websocket path, or raise if it is not usable.

    sing-box fails to parse paths containing a bare or invalid percent escape
    (e.g. "/100%"), and a single bad transport aborts the whole process.
    """
    path = str(raw or "/")
    if not path.startswith("/"):
        path = "/" + path
    try:
        # A lone "%" is not a valid escape sequence.
        urllib.parse.unquote(path, errors="strict")
    except (UnicodeDecodeError, ValueError) as exc:
        raise UnsupportedConfig("invalid_ws_path") from exc
    if "%" in path and not re.search(r"%[0-9A-Fa-f]{2}", path):
        raise UnsupportedConfig("invalid_ws_path")
    return path


def _vmess_params(vmess: dict[str, Any]) -> dict[str, list[str]]:
    """Expose a vmess payload's TLS fields the way _tls_block reads them.

    A vmess link keeps its TLS settings in the base64 JSON rather than in a
    query string, so they need the same names the query parser produces.
    """
    params: dict[str, list[str]] = {}
    for key in ("sni", "host", "alpn", "fp"):
        value = vmess.get(key)
        if value not in (None, ""):
            params[key] = [str(value)]
    if _truthy(vmess.get("allowInsecure")) or _truthy(vmess.get("insecure")):
        params["insecure"] = ["1"]
    return params


def _ws_path_parts(raw: Any) -> tuple[str, int | None]:
    """Split a websocket path from its early-data query.

    Links in the wild write `path=/x?ed=2560`. sing-box wants early data as
    `max_early_data`, not as part of the request path: sending the query inside
    the path makes the front answer a different route. Measured over
    upstream's pool, configs of exactly that shape died 13/13 while other ws
    configs survived at 13.4%.
    """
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
    """Build the sing-box transport block for one link.

    Only transports sing-box 1.14 implements are handled. xhttp/splithttp are
    Xray-only, and quic/kcp are gone from sing-box, so those links are rejected
    outright: probing one as a plain TCP connection can only produce a false
    negative, and a transport silently dropped is indistinguishable from a dead
    server in the survival numbers.
    """
    net = (_first(params, "type", "network", "net") or "").strip().lower()
    if net in ("", "tcp", "raw", "none"):
        return None

    # A ws link that names only `sni` still needs a Host header, because the
    # front routes on it. Measured: ws configs with no host param survived at
    # 6.2% against 14.0% with one, and a trojan+ws link carrying sni alone
    # opened under mihomo while our transport sent no Host at all.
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
        # sing-box wants the h2 host as a list; a bare string fails validation.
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

        # `add` is the VMess server address. `host` may instead be a transport host.
        host = data.get("add") or data.get("server")
        if not host:
            return None, data
        return str(host).strip(), data
    except Exception:
        return None, None


def parse_endpoint(uri: str) -> tuple[str | None, str | None]:
    """Return (scheme, endpoint host) for a supported proxy URI."""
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

        # urlsplit().hostname correctly handles userinfo, IPv6 brackets, etc.
        host = parsed.hostname
        if host:
            return scheme, host

        # A few unusual URI forms can put the endpoint in the path.
        # Keep this conservative rather than guessing arbitrary text is a hostname.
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
    """Return (host, port) for a userinfo-form URI, or None.

    The join key for tools that match published feed lines against health
    rows. Only the ``scheme://userinfo@host:port`` shape qualifies: a vmess
    base64 payload or a legacy whole-URI ss blob has no ``@`` in its netloc
    and returns None, exactly as the regex this replaced behaved. Host is
    lowercased; the port must be present and in range.
    """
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
    """The URI's scheme, lowercased, or "" when it cannot be read."""
    try:
        return urllib.parse.urlsplit(uri.strip()).scheme.lower()
    except ValueError:
        return ""


def uri_query_params(uri: str) -> dict[str, str]:
    """Query parameters as a flat dict with lowercased keys, last value wins.

    For maintainer tooling that only needs to peek at a link's parameters;
    parse_proxy_uri remains the authority on what a link means.
    """
    try:
        query = urllib.parse.urlsplit(uri.strip()).query
    except ValueError:
        return {}
    return {key.lower(): value for key, value in urllib.parse.parse_qsl(query)}
