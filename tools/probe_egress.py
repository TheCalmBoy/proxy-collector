#!/usr/bin/env python3

from __future__ import annotations

import asyncio
import hashlib
import json
import math
import os
import random
import re
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.endpoint_safety import prewarm_public_endpoints, resolve_public_endpoint
from tools.proxy_uri import UnsupportedConfig, parse_proxy_uri

ENRICHED_PATH = Path(os.getenv("ENRICHED_PATH", "verify-output/enriched-configs.json"))
OUTPUT = Path(os.getenv("PROBE_OUTPUT", "probe-output"))
SING_BOX = os.getenv("SING_BOX", "sing-box")
PORT_BASE = 30000
MIN_DOWNLOAD_MB_S = 0.0005
STABILITY_INTERVALS = 19
STABILITY_INTERVAL_SECONDS = 6
CLOUDFLARE_TRACE_URL = "https://cloudflare.com/cdn-cgi/trace"

DYNAMIC_MIN_SPEED_MB_S = 1.0
DYNAMIC_MAX_PING_MS = 100
DYNAMIC_MAX_FRAUD_SCORE = 30


def _tag(uri: str) -> str:
    return hashlib.sha256(uri.encode()).hexdigest()[:12].upper()


_TRAILING_ID_RE = re.compile(r"^(?:[A-F0-9]{6,12})$")


def _feed_id(uri: str) -> str | None:
    if "#" not in uri:
        return None
    tail = uri.split("#", 1)[1].split("|")[-1].strip()
    return tail.upper() if _TRAILING_ID_RE.match(tail) else None


def _record_id(uri: str) -> str:
    return _feed_id(uri) or _tag(uri)


def _previous_last_ips(previous: Any) -> dict[str, str]:
    out: dict[str, str] = {}
    if not isinstance(previous, dict):
        return out
    configs = previous.get("configs")
    if not isinstance(configs, dict):
        return out
    for rid, row in configs.items():
        if not isinstance(row, dict):
            continue
        ip = row.get("last_ip")
        if not isinstance(ip, str) or not ip:
            ips = row.get("unique_ips")
            ip = ips[-1] if isinstance(ips, list) and ips else None
        if isinstance(ip, str) and ip:
            out[rid] = ip
    return out


def apply_ip_change_flags(
    health: dict[str, dict[str, Any]],
    previous_last_ips: dict[str, str],
) -> int:
    changed = 0
    for rid, row in health.items():
        if not isinstance(row, dict):
            continue
        last = row.get("last_ip")
        prev = previous_last_ips.get(rid)
        if isinstance(last, str) and last and isinstance(prev, str) and prev:
            if prev != last:
                row["ip_changed"] = True
                row["previous_ip"] = prev
                changed += 1
            else:
                row["ip_changed"] = False
        else:
            row["ip_changed"] = None
    return changed


_IPV6_RE = re.compile(r"^[0-9A-Fa-f:]*:[0-9A-Fa-f:.]+$")


def ip_family(value: Any) -> str:
    if not isinstance(value, str):
        return "unknown"
    text = value.strip()
    if not text:
        return "unknown"
    if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", text):
        return "ipv4"
    mapped = re.match(r"^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$", text, flags=re.IGNORECASE)
    if mapped:
        return "ipv4"
    if _IPV6_RE.match(text):
        return "ipv6"
    return "unknown"


async def _listener_alive(port: int, timeout: float = 5.0) -> bool:
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection("127.0.0.1", port), timeout=timeout
        )
    except (OSError, asyncio.TimeoutError):
        return False
    writer.close()
    try:
        await writer.wait_closed()
    except (OSError, asyncio.TimeoutError):
        pass
    return True


def families_of(ips: list[Any]) -> str:
    seen = {ip_family(ip) for ip in ips if ip_family(ip) != "unknown"}
    if not seen:
        return "unknown"
    if seen == {"ipv4"}:
        return "ipv4"
    if seen == {"ipv6"}:
        return "ipv6"
    return "dual"


def _ephemeral_bounds() -> tuple[int, int]:
    try:
        lo, hi = Path("/proc/sys/net/ipv4/ip_local_port_range").read_text().split()
        return int(lo), int(hi)
    except (OSError, ValueError):
        return 32768, 60999


def _probe_range_free(base: int, count: int) -> bool:
    held: list[socket.socket] = []
    try:
        for port in range(base, base + count):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            held.append(s)
            s.bind(("127.0.0.1", port))
        return True
    except OSError:
        return False
    finally:
        for s in held:
            s.close()


def _pick_inbound_base(count: int) -> int:
    lo, hi = _ephemeral_bounds()
    candidates = [
        int(os.getenv("PROBE_INBOUND_PORT_BASE", "15000")),
        20000, 25000, 12000, 8000, 6000, 5000, 4000,
    ]
    for base in candidates:
        if base + count > lo and base < hi:
            continue
        if _probe_range_free(base, count):
            return base
    return int(os.getenv("PROBE_INBOUND_PORT_BASE", "15000"))


def build_sing_box_config(uris: list[str]) -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, int]]:
    inbounds: list[dict[str, Any]] = []
    outbounds: list[dict[str, Any]] = []
    rules: list[dict[str, Any]] = []
    records: list[dict[str, Any]] = []
    stats = {"input": len(uris), "supported": 0, "unsupported": 0}
    reasons: dict[str, int] = {}

    base_port = _pick_inbound_base(len(uris))

    prepared: list[tuple[str, dict[str, Any]]] = []
    for uri in uris:
        try:
            outbound = parse_proxy_uri(uri)
        except UnsupportedConfig as exc:
            stats["unsupported"] += 1
            reasons[str(exc)] = reasons.get(str(exc), 0) + 1
            continue
        except Exception as exc:
            stats["unsupported"] += 1
            key = f"unparseable:{type(exc).__name__}"
            reasons[key] = reasons.get(key, 0) + 1
            continue
        prepared.append((uri, outbound))

    prewarm_public_endpoints([outbound.get("server", "") for _, outbound in prepared])
    for uri, outbound in prepared:
        original_server = outbound.get("server")
        resolved_server = resolve_public_endpoint(original_server)
        if not resolved_server:
            stats["unsupported"] += 1
            reason = "non_global_or_unresolved_endpoint"
            reasons[reason] = reasons.get(reason, 0) + 1
            continue
        outbound["server"] = resolved_server

        identifier = _record_id(uri)
        inbound_tag = f"in-{identifier}"
        outbound_tag = f"proxy-{identifier}"
        port = base_port + len(records)
        inbound = {"type": "socks", "tag": inbound_tag, "listen": "127.0.0.1", "listen_port": port}
        outbound["tag"] = outbound_tag
        inbounds.append(inbound)
        outbounds.append(outbound)
        rules.append({"inbound": [inbound_tag], "action": "route", "outbound": outbound_tag})
        records.append({
            "id": identifier,
            "port": port,
            "scheme": outbound["type"],
            "server": original_server,
            "server_port": outbound.get("server_port"),
        })
        stats["supported"] += 1

    config = {
        "log": {"level": "error", "timestamp": True},
        "inbounds": inbounds,
        "outbounds": outbounds + [{"type": "direct", "tag": "direct"}],
        "route": {"rules": rules, "final": "direct"},
    }
    return config, records, {**stats, **{f"skip_{key}": value for key, value in sorted(reasons.items())}}


async def _run_curl(config_lines: list[str]) -> tuple[int, str]:
    process = await asyncio.create_subprocess_exec(
        "curl", "--config", "-",
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, _ = await process.communicate(("\n".join(config_lines) + "\n").encode())
    return process.returncode, stdout.decode("utf-8", "replace")


async def _cloudflare_trace(proxy_port: int) -> dict[str, Any]:
    config_lines = [
        f'proxy = "socks5h://127.0.0.1:{proxy_port}"',
        f'url = "{CLOUDFLARE_TRACE_URL}"',
        "silent",
        "show-error",
        "fail",
        "connect-timeout = 5",
        "max-time = 10",
    ]
    returncode, stdout = await _run_curl(config_lines)
    if returncode != 0:
        if returncode == 7:
            await asyncio.sleep(0.5 + (proxy_port % 7) * 0.3)
            returncode, stdout = await _run_curl(config_lines)
        if returncode != 0:
            return {"ok": False, "error": f"curl_exit_{returncode}"}

    try:
        text = stdout.strip()
        lines = text.split("\n")
        data = {}
        for line in lines:
            if "=" in line:
                k, v = line.split("=", 1)
                data[k] = v
        return {
            "ok": True,
            "ip": data.get("ip"),
            "country": data.get("loc"),
            "colo": data.get("colo"),
        }
    except Exception:
        return {"ok": False, "error": "parse_failed"}


MUSE_PROBE_URL = os.getenv("MUSE_PROBE_URL", "https://muse.ai/")
MUSE_AUTH_PROBE_URL = os.getenv("MUSE_AUTH_PROBE_URL", "https://muse.ai/login")
MUSE_MAX_BODY_BYTES = 64 * 1024
PAGE_PROBE_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
YTMUSIC_PROBE_URL = os.getenv("YTMUSIC_PROBE_URL", "https://music.youtube.com/")
YTMUSIC_MAX_BODY_BYTES = 64 * 1024
YTMUSIC_USER_AGENT = PAGE_PROBE_USER_AGENT

MUSE_APP_SIGNATURES = (
    re.compile(r"<title[^>]*>\s*Muse\b", re.IGNORECASE),
    re.compile(
        r"property=[\"']og:site_name[\"'][^>]*content=[\"']Muse[\"']",
        re.IGNORECASE,
    ),
    re.compile(
        r"rel=[\"']canonical[\"'][^>]*href=[\"']https://(?:www\.)?muse\.ai(?:/[^\"']*)?[\"']",
        re.IGNORECASE,
    ),
    re.compile(r"\bMuse\b[^<]{0,80}\bpersonal (?:AI )?agent\b", re.IGNORECASE),
)
MUSE_BLOCKED_SIGNATURES = (
    ("waitlist", re.compile(r"\bjoin the waitlist\b", re.IGNORECASE)),
    (
        "waitlist",
        re.compile(r"\byou(?:['\u2019]re| are) on the waitlist\b", re.IGNORECASE),
    ),
    (
        "waitlist",
        re.compile(
            r"\bwaiting list\b[^<]{0,80}\b(?:muse|country|region)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "waitlist",
        re.compile(
            r"\b(?:muse|country|region)\b[^<]{0,80}\bwaiting list\b",
            re.IGNORECASE,
        ),
    ),
    (
        "region_unsupported",
        re.compile(
            r"(?:isn['\u2019]t|is not|not)\s+(?:yet\s+)?available\s+in\s+your\s+"
            r"(?:country|region)",
            re.IGNORECASE,
        ),
    ),
    (
        "region_unsupported",
        re.compile(r"\bunavailable in your (?:country|region)\b", re.IGNORECASE),
    ),
    (
        "region_unsupported",
        re.compile(
            r"(?:country|region) is not (?:supported|available)", re.IGNORECASE
        ),
    ),
    ("challenge", re.compile(r"\bcaptcha\b", re.IGNORECASE)),
    (
        "challenge",
        re.compile(r"verify (?:that )?you are (?:a )?human", re.IGNORECASE),
    ),
    ("challenge", re.compile(r"are you a robot", re.IGNORECASE)),
    ("challenge", re.compile(r"challenge-platform|cf-chl|_cf_chl", re.IGNORECASE)),
    ("challenge", re.compile(r"<title[^>]*>\s*just a moment", re.IGNORECASE)),
    ("access_denied", re.compile(r"\baccess denied\b", re.IGNORECASE)),
    (
        "service_unavailable",
        re.compile(r"service is not available", re.IGNORECASE),
    ),
)
MUSE_SUPPORTED_COUNTRIES_DEFAULT = frozenset({
    "US", "CA", "MX", "BR", "GB",
    "AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI", "FR", "DE",
    "GR", "HU", "IE", "IT", "LV", "LT", "LU", "MT", "NL", "PL", "PT",
    "RO", "SK", "SI", "ES", "SE",
    "CH", "NO", "IS", "LI", "JP", "KR", "TW", "HK", "SG", "AU", "NZ",
    "AE", "SA", "QA", "KW", "OM", "BH",
})
MUSE_COUNTRY_PLACEHOLDERS = frozenset({"XX", "ZZ"})


def _normalise_country(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    code = value.strip().upper()
    if re.fullmatch(r"[A-Z]{2}", code) and code not in MUSE_COUNTRY_PLACEHOLDERS:
        return code
    return None


def _muse_supported_countries() -> frozenset[str]:
    raw = os.getenv("MUSE_SUPPORTED_COUNTRIES")
    if raw is None:
        return MUSE_SUPPORTED_COUNTRIES_DEFAULT
    tokens = [token for token in re.split(r"[,\s]+", raw.strip()) if token]
    codes = [_normalise_country(token) for token in tokens]
    if not codes or any(code is None for code in codes):
        return MUSE_SUPPORTED_COUNTRIES_DEFAULT
    return frozenset(code for code in codes if code is not None)


def _muse_country_evidence(row: dict[str, Any] | None) -> list[str]:
    values: list[Any] = []
    if isinstance(row, dict):
        values.append(row.get("primary_country"))
        classification = row.get("classification")
        if isinstance(classification, dict):
            values.append(classification.get("country"))
            countries = classification.get("countries")
            if isinstance(countries, (list, tuple, set)):
                values.extend(countries)
            elif countries is not None:
                values.append(countries)
    evidence: list[str] = []
    for value in values:
        code = _normalise_country(value)
        if code is not None and code not in evidence:
            evidence.append(code)
    return evidence


def _muse_gate(
    verdict: dict[str, Any], countries: list[Any] | tuple[Any, ...] | None
) -> dict[str, Any]:
    gated = dict(verdict)
    status = gated.get("status")
    if status == "accessible":
        evidence = [
            code
            for code in (_normalise_country(value) for value in countries or [])
            if code is not None
        ]
        if not evidence:
            gated["status"] = "unknown"
            gated["reason"] = "country_unknown"
        elif any(code not in _muse_supported_countries() for code in evidence):
            gated["status"] = "blocked"
            gated["reason"] = "region_unsupported"
        else:
            gated["reason"] = "reachable_supported"
    elif status == "blocked":
        if not gated.get("reason"):
            http_status = gated.get("http_status")
            gated["reason"] = (
                f"http_{http_status}" if http_status in (401, 403) else "blocked"
            )
    else:
        gated["status"] = "unknown"
        if not gated.get("reason"):
            gated["reason"] = gated.get("error") or (
                "not_probed" if not gated.get("rounds") else "unknown"
            )
    return gated
MUSE_BLOCKED_PATH_SIGNATURE = re.compile(
    r"/(?:challenge|captcha|blocked|unavailable|not-available|region-unavailable)"
    r"(?:/|$|[-_])",
    re.IGNORECASE,
)


_EMBEDDED_COUNTRY_PATTERNS = (
    re.compile(
        r"[\"'](?:countryCode|country_code|country)[\"']\s*[:=]\s*[\"']([A-Za-z]{2})[\"']"
    ),
    re.compile(r"\bcountryCode=([A-Za-z]{2})\b"),
)
_EMBEDDED_LOCALE_PATTERNS = (
    re.compile(
        r"[\"'](?:locale|languageCode|language_code)[\"']\s*[:=]\s*"
        r"[\"']([A-Za-z]{2}(?:[-_][A-Za-z]{2})?)[\"']"
    ),
    re.compile(r"<html[^>]*\blang=[\"']([A-Za-z]{2}(?:[-_][A-Za-z]{2})?)[\"']", re.IGNORECASE),
)


def _embedded_locale_tokens(body: str) -> dict[str, Any]:
    country = None
    for pattern in _EMBEDDED_COUNTRY_PATTERNS:
        match = pattern.search(body)
        if match:
            country = _normalise_country(match.group(1))
            if country:
                break
    locale = None
    for pattern in _EMBEDDED_LOCALE_PATTERNS:
        match = pattern.search(body)
        if match:
            locale = match.group(1).replace("_", "-")
            break
    if country is None and locale and "-" in locale:
        country = _normalise_country(locale.rsplit("-", 1)[-1])
    return {"embedded_country": country, "embedded_locale": locale}


def _positive_timing(value: Any) -> float | None:
    if (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(float(value))
        and float(value) > 0
    ):
        return float(value)
    return None


def _page_meta(body_bytes: bytes, timing: dict[str, Any] | None) -> dict[str, Any]:
    timing = timing or {}
    return {
        "body_bytes": len(body_bytes),
        "fingerprint": hashlib.sha256(body_bytes).hexdigest()[:16],
        "ttfb_ms": _positive_timing(timing.get("ttfb_ms")),
        "total_ms": _positive_timing(timing.get("total_ms")),
        "timing_ms": {
            key: _positive_timing(timing.get(key))
            for key in (
                "namelookup_ms", "connect_ms", "appconnect_ms",
                "ttfb_ms", "total_ms",
            )
        },
        "size_download": timing.get("size_download"),
        **_embedded_locale_tokens(body_bytes.decode("utf-8", "replace")),
    }


def _muse_classify(
    *,
    returncode: int,
    http_status: int,
    final_host: str,
    final_path: str,
    body: str,
    body_limit_reached: bool,
    page_meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "http_status": http_status or None,
        "final_host": final_host or None,
        "final_path": final_path or None,
        **(page_meta or {}),
    }

    if http_status == 429 or 500 <= http_status <= 599:
        return {
            **result,
            "status": "unknown",
            "error": "transient_http_status",
            "reason": "transient_http_status",
        }

    expected_body_cap = returncode == 63 and body_limit_reached
    if returncode != 0 and not expected_body_cap:
        return {
            **result,
            "status": "unknown",
            "error": f"curl_exit_{returncode}",
            "reason": f"curl_exit_{returncode}",
        }
    if http_status == 0:
        return {
            **result,
            "status": "unknown",
            "error": "no_status",
            "reason": "no_status",
        }

    if MUSE_BLOCKED_PATH_SIGNATURE.search(final_path):
        lowered_path = final_path.lower()
        if "challenge" in lowered_path or "captcha" in lowered_path:
            reason = "challenge"
        elif "blocked" in lowered_path:
            reason = "access_denied"
        else:
            reason = "region_unsupported"
        return {**result, "status": "blocked", "reason": reason}
    if http_status in (401, 403):
        return {**result, "status": "blocked", "reason": f"http_{http_status}"}
    for reason, signature in MUSE_BLOCKED_SIGNATURES:
        if signature.search(body):
            return {**result, "status": "blocked", "reason": reason}

    is_muse_host = final_host == "muse.ai" or final_host.endswith(".muse.ai")
    if (
        is_muse_host
        and 200 <= http_status <= 299
        and any(signature.search(body) for signature in MUSE_APP_SIGNATURES)
    ):
        return {
            **result,
            "status": "accessible",
            "reason": "reachable",
            "body_truncated": body_limit_reached,
        }
    return {
        **result,
        "status": "unknown",
        "error": "unrecognised_page",
        "reason": "unrecognised_page",
    }


AUTH_REACHABLE_HOSTS = ("auth.muse.ai", "muse.ai", "auth.meta.com")
AUTH_SIGN_IN_SIGNATURE = re.compile(
    r"\b(?:log in|sign in|mobile number|email address|meta account|"
    r"create an account)\b",
    re.IGNORECASE,
)
AUTH_EDGE_ERROR_SIGNATURE = re.compile(
    r"<title[^>]*>\s*error\s*</title>", re.IGNORECASE
)


def _auth_classify(
    *,
    returncode: int,
    http_status: int,
    final_host: str,
    final_path: str,
    body: str,
    body_limit_reached: bool,
    page_meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "http_status": http_status or None,
        "final_host": final_host or None,
        "final_path": final_path or None,
        "ttfb_ms": (page_meta or {}).get("ttfb_ms"),
        "total_ms": (page_meta or {}).get("total_ms"),
    }
    if http_status == 429 or 500 <= http_status <= 599:
        return {**result, "status": "unknown", "reason": "transient_http_status"}
    expected_body_cap = returncode == 63 and body_limit_reached
    if returncode != 0 and not expected_body_cap:
        return {**result, "status": "unknown", "reason": f"curl_exit_{returncode}"}
    if http_status == 0:
        return {**result, "status": "unknown", "reason": "no_status"}
    if MUSE_BLOCKED_PATH_SIGNATURE.search(final_path):
        lowered_path = final_path.lower()
        if "challenge" in lowered_path or "captcha" in lowered_path:
            return {**result, "status": "challenged", "reason": "challenge"}
        return {**result, "status": "blocked", "reason": "access_denied"}
    for reason, signature in MUSE_BLOCKED_SIGNATURES:
        if signature.search(body):
            status = "challenged" if reason == "challenge" else "blocked"
            return {**result, "status": status, "reason": reason}
    host = final_host.lower()
    reachable_host = host in AUTH_REACHABLE_HOSTS or host.endswith(".muse.ai")
    if (
        reachable_host
        and http_status == 401
        and "authentication required" in body.lower()
    ):
        return {**result, "status": "reachable", "reason": "auth_required"}
    if http_status in (401, 403):
        return {**result, "status": "blocked", "reason": f"http_{http_status}"}
    if (
        reachable_host
        and 200 <= http_status <= 399
        and AUTH_SIGN_IN_SIGNATURE.search(body)
    ):
        return {**result, "status": "reachable", "reason": "sign_in_page"}
    if (
        host == "auth.meta.com"
        and http_status == 400
        and AUTH_EDGE_ERROR_SIGNATURE.search(body)
        and "facebook.com" in body.lower()
    ):
        return {
            **result,
            "status": "reachable",
            "reason": "auth_edge_error_page",
        }
    if reachable_host and http_status == 404:
        return {**result, "status": "reachable", "reason": "auth_edge_not_found"}
    return {**result, "status": "unknown", "reason": "unrecognised_page"}


YTMUSIC_APP_SHELL_SIGNATURE = re.compile(
    r"[\"']contentRegion[\"']\s*:\s*[\"'][A-Z]{2}[\"']"
)
YTMUSIC_REGION_UNAVAILABLE_SIGNATURES: tuple[re.Pattern[str], ...] = ()
YTMUSIC_SORRY_PATH_SIGNATURE = re.compile(r"^/sorry(?:/|$)", re.IGNORECASE)


def _curl_config_quote(value: str) -> str:
    safe = value.replace("\\", "\\\\").replace('"', '\\"')
    safe = safe.replace("\r", "").replace("\n", "")
    return f'"{safe}"'


def _ytmusic_classify(
    *,
    returncode: int,
    http_status: int,
    final_host: str,
    final_path: str,
    body: str,
    body_limit_reached: bool,
    page_meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "http_status": http_status or None,
        "final_host": final_host or None,
        "final_path": final_path or None,
    }

    if http_status == 429 or 500 <= http_status <= 599:
        return {**result, "status": "unknown", "error": "transient_http_status"}

    expected_body_cap = returncode == 63 and body_limit_reached
    if returncode != 0 and not expected_body_cap:
        return {**result, "status": "unknown", "error": f"curl_exit_{returncode}"}
    if http_status == 0:
        return {**result, "status": "unknown", "error": "no_status"}

    is_google_host = final_host == "google.com" or final_host.endswith(".google.com")
    if is_google_host and YTMUSIC_SORRY_PATH_SIGNATURE.search(final_path):
        return {**result, "status": "flagged", "flagged": True}
    if http_status in (401, 403):
        return {**result, "status": "flagged", "flagged": True}

    for signature in YTMUSIC_REGION_UNAVAILABLE_SIGNATURES:
        if signature.search(body):
            return {**result, "status": "blocked_region", "region_verified": True}

    if (
        final_host == "music.youtube.com"
        and 200 <= http_status <= 299
        and YTMUSIC_APP_SHELL_SIGNATURE.search(body)
    ):
        return {
            **result,
            "status": "ok",
            "region_verified": False,
            "body_truncated": body_limit_reached,
        }
    return {**result, "status": "unknown", "error": "unrecognised_page"}


async def _bounded_page_probe(
    proxy_port: int,
    probe_url: str,
    marker_name: str,
    classify: Any,
    max_body_bytes: int,
) -> dict[str, Any]:
    try:
        requested = urllib.parse.urlsplit(probe_url)
    except ValueError:
        return {"status": "unknown", "error": "invalid_probe_url"}
    if (
        requested.scheme.lower() != "https"
        or not requested.hostname
        or any(ord(ch) < 32 for ch in probe_url)
    ):
        return {"status": "unknown", "error": "invalid_probe_url"}

    config_lines = [
        f'proxy = {_curl_config_quote(f"socks5h://127.0.0.1:{proxy_port}")}',
        f'url = {_curl_config_quote(probe_url)}',
        f'user-agent = {_curl_config_quote(PAGE_PROBE_USER_AGENT)}',
    ]
    command = [
        "curl", "--config", "-",
        "--location", "--max-redirs", "5",
        "--range", f"0-{max_body_bytes - 1}",
        "--max-filesize", str(max_body_bytes),
        "--connect-timeout", "5", "--max-time", "20",
        "--silent", "--show-error",
        "--write-out",
        f"%{{stderr}}\\n__{marker_name}_META__%{{url_effective}}\\t%{{http_code}}"
        "\\t%{time_namelookup}\\t%{time_connect}\\t%{time_appconnect}"
        "\\t%{time_starttransfer}\\t%{time_total}\\t%{size_download}",
    ]
    try:
        process = await asyncio.create_subprocess_exec(
            *command,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            limit=max_body_bytes,
        )
        body, limit_reached, stderr = await asyncio.wait_for(
            _read_curl_body_bounded(
                process,
                ("\n".join(config_lines) + "\n").encode(),
                max_body_bytes,
            ),
            timeout=25,
        )
    except asyncio.TimeoutError:
        if "process" in locals() and process.returncode is None:
            process.kill()
            await process.wait()
        return {"status": "unknown", "error": "curl_timeout"}
    except OSError as exc:
        if "process" in locals() and process.returncode is None:
            process.kill()
            await process.wait()
        return {"status": "unknown", "error": f"curl_start_{type(exc).__name__}"}

    marker = f"__{marker_name}_META__".encode()
    marker_at = stderr.rfind(marker)
    if marker_at < 0:
        return {"status": "unknown", "error": f"curl_exit_{process.returncode}"}
    metadata = stderr[marker_at + len(marker):].decode("utf-8", "replace").strip()
    fields = metadata.split("\t")
    if len(fields) < 2:
        return {"status": "unknown", "error": "invalid_curl_metadata"}
    raw_url, raw_status = fields[0], fields[1]
    timing: dict[str, Any] = {}
    timing_keys = (
        "namelookup_ms", "connect_ms", "appconnect_ms", "ttfb_ms", "total_ms",
    )
    for key, raw in zip(timing_keys, fields[2:7]):
        try:
            seconds = float(raw)
        except ValueError:
            continue
        if seconds > 0:
            timing[key] = round(seconds * 1000, 1)
    if len(fields) > 7:
        try:
            timing["size_download"] = int(float(fields[7]))
        except ValueError:
            pass
    try:
        final = urllib.parse.urlsplit(raw_url.strip())
        final_host = (final.hostname or "").lower()
        final_path = final.path or "/"
        http_status = int(raw_status) if raw_status.isdigit() else 0
    except ValueError:
        return {"status": "unknown", "error": "invalid_curl_metadata"}

    return classify(
        returncode=process.returncode,
        http_status=http_status,
        final_host=final_host,
        final_path=final_path[:512],
        body=body.decode("utf-8", "replace"),
        body_limit_reached=limit_reached,
        page_meta=_page_meta(body, timing),
    )


async def _ytmusic_probe(proxy_port: int) -> dict[str, Any]:
    return await _bounded_page_probe(
        proxy_port, YTMUSIC_PROBE_URL, "YTMUSIC", _ytmusic_classify,
        YTMUSIC_MAX_BODY_BYTES,
    )


async def _auth_probe(proxy_port: int) -> dict[str, Any]:
    return await _bounded_page_probe(
        proxy_port, MUSE_AUTH_PROBE_URL, "AUTH", _auth_classify,
        MUSE_MAX_BODY_BYTES,
    )


async def _cached_auth_probe(
    proxy_port: int,
    egress_ip: str | None,
    auth_cache: dict[str, asyncio.Task] | None,
) -> dict[str, Any]:
    if not egress_ip or auth_cache is None:
        return await _auth_probe(proxy_port)
    task = auth_cache.get(egress_ip)
    if task is None:
        task = asyncio.create_task(_auth_probe(proxy_port))
        auth_cache[egress_ip] = task
    return dict(await task)


async def _muse_probe(
    proxy_port: int,
    egress_ip: str | None = None,
    auth_cache: dict[str, asyncio.Task] | None = None,
) -> dict[str, Any]:
    sample = await _bounded_page_probe(
        proxy_port, MUSE_PROBE_URL, "MUSE", _muse_classify,
        MUSE_MAX_BODY_BYTES,
    )
    if sample.get("status") != "accessible":
        sample["auth"] = {
            "status": "unknown",
            "reason": "not_probed_muse_not_accessible",
            "http_status": None,
            "final_host": None,
            "final_path": None,
        }
        return sample
    try:
        auth = await _cached_auth_probe(proxy_port, egress_ip, auth_cache)
    except Exception as exc:
        auth = {
            "status": "unknown",
            "reason": f"probe_exception_{type(exc).__name__}",
            "http_status": None,
            "final_host": None,
            "final_path": None,
        }
    sample["auth"] = auth
    return sample


async def _read_curl_body_bounded(
    process: asyncio.subprocess.Process,
    stdin_data: bytes,
    max_body_bytes: int = YTMUSIC_MAX_BODY_BYTES,
) -> tuple[bytes, bool, bytes]:
    stderr_task = asyncio.create_task(process.stderr.read())
    body = bytearray()
    limit_reached = False
    try:
        process.stdin.write(stdin_data)
        await process.stdin.drain()
        process.stdin.close()

        while len(body) < max_body_bytes:
            chunk = await process.stdout.read(max_body_bytes - len(body))
            if not chunk:
                break
            body.extend(chunk)

        if len(body) == max_body_bytes:
            limit_reached = True
            try:
                await asyncio.wait_for(process.wait(), timeout=2)
            except asyncio.TimeoutError:
                process.kill()
                await process.wait()
        else:
            await process.wait()

        return bytes(body), limit_reached, await stderr_task
    finally:
        if not stderr_task.done():
            stderr_task.cancel()
            await asyncio.gather(stderr_task, return_exceptions=True)


async def _speed_test(
    record: dict[str, Any],
    worker_url: str,
    token: str,
    semaphore: asyncio.Semaphore,
    *,
    probe_muse: bool = True,
    probe_ytmusic: bool = True,
    auth_cache: dict[str, asyncio.Task] | None = None,
) -> dict[str, Any]:
    config_lines = [
        f'proxy = "socks5h://127.0.0.1:{record["port"]}"',
        f'url = "{worker_url}/ip"',
        f'header = "Authorization: Bearer {token}"',
        "silent",
        "show-error",
        "fail",
        "connect-timeout = 10",
        "max-time = 20",
        'write-out = "\\n__SPEED_METRICS__%{size_download} %{time_starttransfer} %{time_total}"',
    ]
    async with semaphore:
        process = await asyncio.create_subprocess_exec(
            "curl", "--config", "-",
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, _ = await process.communicate(("\n".join(config_lines) + "\n").encode())

    if process.returncode != 0:
        return {"ok": False, "error": f"curl_exit_{process.returncode}"}

    body_bytes, _, metric = stdout.partition(b"\n__SPEED_METRICS__")
    if not body_bytes.strip():
        return {"ok": False, "error": "empty_worker_response"}
    try:
        result = json.loads(body_bytes.decode().strip())
    except Exception:
        return {"ok": False, "error": "invalid_worker_response"}
    latency_ms = None
    download_mb_s = None
    if metric:
        try:
            downloaded_size, starttransfer, total = map(float, metric.decode().strip().split())
            latency_ms = (
                round(starttransfer * 1000, 1) if starttransfer > 0 else None
            )
            if total > starttransfer:
                download_mb_s = downloaded_size / 1_000_000 / (total - starttransfer)
        except (UnicodeDecodeError, ValueError):
            pass

    ok = bool(result.get("ip"))

    muse: dict[str, Any] = {
        "status": "unknown",
        "error": "not_probed",
        "reason": "not_probed",
    }
    if ok and probe_muse:
        try:
            muse = await _muse_probe(
                record["port"], result.get("ip"), auth_cache)
        except Exception as exc:
            muse = {
                "status": "unknown",
                "error": f"probe_exception_{type(exc).__name__}",
                "reason": f"probe_exception_{type(exc).__name__}",
            }

    ytmusic: dict[str, Any] = {"status": "unknown", "error": "not_probed"}
    if ok and probe_ytmusic:
        try:
            ytmusic = await _ytmusic_probe(record["port"])
        except Exception as exc:
            ytmusic = {"status": "unknown", "error": f"probe_exception_{type(exc).__name__}"}

    cloudflare = result.get("cloudflare") or {}
    ffraud = result.get("ffraud") or {}
    ffraud_country = None
    for key in ("country_code", "countryCode", "country"):
        ffraud_country = _normalise_country(ffraud.get(key))
        if ffraud_country:
            break
    return {
        "ok": ok,
        "id": record["id"],
        "ip": result.get("ip"),
        "country": cloudflare.get("country"),
        "colo": cloudflare.get("colo"),
        "asn": cloudflare.get("asn"),
        "as_organization": cloudflare.get("asOrganization"),
        "timezone": cloudflare.get("timezone"),
        "continent": cloudflare.get("continent"),
        "fraud_score": ffraud.get("fraud_score"),
        "risk": ffraud.get("risk"),
        "proxy": ffraud.get("proxy"),
        "vpn": ffraud.get("vpn"),
        "tor": ffraud.get("tor"),
        "hosting": ffraud.get("hosting"),
        "connection_type": ffraud.get("connection_type"),
        "ffraud_country": ffraud_country,
        "latency_ms": latency_ms,
        "download_mb_s": download_mb_s,
        "speed_ok": (
            download_mb_s is not None
            and download_mb_s >= MIN_DOWNLOAD_MB_S
        ),
        "muse": muse,
        "ytmusic": ytmusic,
    }


async def _run_stability_check(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    semaphore = asyncio.Semaphore(max(1, int(os.getenv("PROBE_CONCURRENCY", "25"))))

    async def check_one(record):
        async with semaphore:
            return await _cloudflare_trace(record["port"])

    return await asyncio.gather(*[check_one(r) for r in records])


def _clamp(value: float, low: float, high: float) -> float:
    return max(low, min(high, value))


def _log_scale_points(
    value: Any, best: float, worst: float, points: float, missing: float
) -> float:
    if not isinstance(value, (int, float)) or isinstance(value, bool) or value <= 0:
        return missing
    ratio = (math.log10(worst) - math.log10(max(float(value), 1.0))) / (
        math.log10(worst) - math.log10(best)
    )
    return points * _clamp(ratio, 0.0, 1.0)


HISTORY_DECAY_PER_CYCLE = 0.97
HISTORY_CYCLE_SECONDS = 1800.0
HISTORY_MAX_AGE_DAYS = 30.0
HISTORY_MAX_EXITS = 10000
HISTORY_MAX_ASNS = 2000
HISTORY_ADJUSTMENT_MIN = -10.0
HISTORY_ADJUSTMENT_MAX = 5.0
HISTORY_VERDICTS = ("accessible", "blocked", "unknown")
HISTORY_AUTH_STATES = ("reachable", "challenged", "blocked", "unknown")


def _empty_history() -> dict[str, Any]:
    return {"version": 1, "exits": {}, "asns": {}}


def _history_number(value: Any) -> float:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        number = float(value)
        if math.isfinite(number) and number > 0:
            return number
    return 0.0


def _sanitize_history_entry(entry: Any) -> dict[str, Any] | None:
    if not isinstance(entry, dict):
        return None
    verdicts = entry.get("verdicts") if isinstance(entry.get("verdicts"), dict) else {}
    auth = entry.get("auth") if isinstance(entry.get("auth"), dict) else {}
    ema = entry.get("confidence_ema")
    return {
        "cycles": int(_history_number(entry.get("cycles"))),
        "verdicts": {k: round(_history_number(verdicts.get(k)), 4)
                     for k in HISTORY_VERDICTS},
        "auth": {k: round(_history_number(auth.get(k)), 4)
                 for k in HISTORY_AUTH_STATES},
        "confidence_ema": (
            round(_clamp(float(ema), 0.0, 100.0), 2)
            if isinstance(ema, (int, float)) and not isinstance(ema, bool)
            and math.isfinite(float(ema)) else None
        ),
        "first_seen": entry.get("first_seen") if isinstance(
            entry.get("first_seen"), str) else None,
        "last_seen": entry.get("last_seen") if isinstance(
            entry.get("last_seen"), str) else None,
        "country_churn": int(_history_number(entry.get("country_churn"))),
        "ip_churn": int(_history_number(entry.get("ip_churn"))),
        "last_country": _normalise_country(entry.get("last_country")),
        "last_ip_hash": entry.get("last_ip_hash") if isinstance(
            entry.get("last_ip_hash"), str) else None,
    }


def _load_egress_history(path: str | None) -> dict[str, Any]:
    history = _empty_history()
    if not path:
        return history
    try:
        doc = json.loads(Path(path).read_text())
    except (OSError, json.JSONDecodeError):
        return history
    if not isinstance(doc, dict):
        return history
    for section in ("exits", "asns"):
        entries = doc.get(section)
        if not isinstance(entries, dict):
            continue
        for key, entry in entries.items():
            cleaned = _sanitize_history_entry(entry)
            if cleaned is not None and isinstance(key, str) and key:
                history[section][key] = cleaned
    return history


def _history_parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _history_rate(entry: dict[str, Any] | None) -> tuple[float | None, float]:
    if not entry:
        return None, 0.0
    verdicts = entry.get("verdicts") or {}
    total = sum(_history_number(verdicts.get(k)) for k in HISTORY_VERDICTS)
    if total <= 0:
        return None, 0.0
    return _history_number(verdicts.get("accessible")) / total, total


def _history_summary(
    history: dict[str, Any] | None, rid: str, asn: Any
) -> dict[str, Any]:
    exits = (history or {}).get("exits") or {}
    asns = (history or {}).get("asns") or {}
    exit_entry = exits.get(rid) if isinstance(exits, dict) else None
    asn_key = str(asn) if isinstance(asn, int) and not isinstance(asn, bool) else None
    asn_entry = asns.get(asn_key) if asn_key and isinstance(asns, dict) else None
    exit_rate, exit_total = _history_rate(exit_entry)
    asn_rate, asn_total = _history_rate(asn_entry)
    summary: dict[str, Any] = {
        "adjustment": 0.0,
        "exit_cycles": int((exit_entry or {}).get("cycles") or 0),
        "asn_cycles": int((asn_entry or {}).get("cycles") or 0),
        "exit_accessible_rate": (
            round(exit_rate, 3) if exit_rate is not None else None),
        "asn_accessible_rate": (
            round(asn_rate, 3) if asn_rate is not None else None),
        "confidence_ema": (exit_entry or {}).get("confidence_ema"),
        "auth_bad_fraction": None,
        "country_churn": int((exit_entry or {}).get("country_churn") or 0),
        "ip_churn": int((exit_entry or {}).get("ip_churn") or 0),
        "last_seen": (exit_entry or {}).get("last_seen"),
    }
    if not exit_entry or exit_rate is None:
        return summary
    adjustment = min(1.0, exit_total / 8.0) * (10.0 * exit_rate - 6.0)
    auth = exit_entry.get("auth") or {}
    auth_total = sum(_history_number(auth.get(k)) for k in HISTORY_AUTH_STATES)
    if auth_total > 0:
        bad = (_history_number(auth.get("challenged"))
               + _history_number(auth.get("blocked")))
        bad_fraction = bad / auth_total
        summary["auth_bad_fraction"] = round(bad_fraction, 3)
        adjustment -= 3.0 * bad_fraction * min(1.0, auth_total / 4.0)
    ema = exit_entry.get("confidence_ema")
    if isinstance(ema, (int, float)) and summary["exit_cycles"] >= 3:
        adjustment += _clamp((float(ema) - 60.0) / 40.0, -1.0, 1.0)
    if asn_rate is not None:
        adjustment += 0.5 * min(1.0, asn_total / 16.0) * (
            6.0 * asn_rate - 3.6)
    summary["adjustment"] = round(_clamp(
        adjustment, HISTORY_ADJUSTMENT_MIN, HISTORY_ADJUSTMENT_MAX), 1)
    return summary


def _decay_history_entry(
    entry: dict[str, Any], now: datetime
) -> dict[str, Any]:
    last_seen = _history_parse_time(entry.get("last_seen"))
    if last_seen is None:
        return entry
    elapsed = max(0.0, (now - last_seen).total_seconds())
    cycles = min(elapsed / HISTORY_CYCLE_SECONDS, 400.0)
    factor = HISTORY_DECAY_PER_CYCLE ** cycles
    for section in ("verdicts", "auth"):
        counts = entry.get(section) or {}
        entry[section] = {
            key: round(_history_number(counts.get(key)) * factor, 4)
            for key in counts
        }
    return entry


def _prune_history(
    history: dict[str, Any], now: datetime
) -> dict[str, Any]:
    cutoff = now - timedelta(days=HISTORY_MAX_AGE_DAYS)
    for section, cap in (("exits", HISTORY_MAX_EXITS),
                         ("asns", HISTORY_MAX_ASNS)):
        entries = history.get(section) or {}
        kept = {}
        for key, entry in entries.items():
            last_seen = _history_parse_time(entry.get("last_seen"))
            if last_seen is not None and last_seen < cutoff:
                continue
            kept[key] = entry
        if len(kept) > cap:
            ordered = sorted(
                kept.items(),
                key=lambda item: item[1].get("last_seen") or "",
                reverse=True,
            )
            kept = dict(ordered[:cap])
        history[section] = kept
    return history


def _update_history_entry(
    entry: dict[str, Any] | None,
    status: str,
    auth_status: str | None,
    base_confidence: float | None,
    country: str | None,
    ip_hash: str | None,
    now: datetime,
) -> dict[str, Any]:
    stamp = now.isoformat()
    if entry is None:
        entry = _sanitize_history_entry({"first_seen": stamp}) or {}
    entry = _decay_history_entry(entry, now)
    entry["cycles"] = int(entry.get("cycles") or 0) + 1
    verdicts = entry.setdefault(
        "verdicts", {k: 0.0 for k in HISTORY_VERDICTS})
    if status in HISTORY_VERDICTS:
        verdicts[status] = round(_history_number(verdicts.get(status)) + 1.0, 4)
    auth = entry.setdefault("auth", {k: 0.0 for k in HISTORY_AUTH_STATES})
    if auth_status in HISTORY_AUTH_STATES:
        auth[auth_status] = round(
            _history_number(auth.get(auth_status)) + 1.0, 4)
    if base_confidence is not None:
        ema = entry.get("confidence_ema")
        entry["confidence_ema"] = round(
            base_confidence if ema is None
            else 0.8 * float(ema) + 0.2 * base_confidence, 2)
    if country and entry.get("last_country") and country != entry["last_country"]:
        entry["country_churn"] = int(entry.get("country_churn") or 0) + 1
    if country:
        entry["last_country"] = country
    if ip_hash and entry.get("last_ip_hash") and ip_hash != entry["last_ip_hash"]:
        entry["ip_churn"] = int(entry.get("ip_churn") or 0) + 1
    if ip_hash:
        entry["last_ip_hash"] = ip_hash
    entry["first_seen"] = entry.get("first_seen") or stamp
    entry["last_seen"] = stamp
    return entry


def _update_egress_history(
    history: dict[str, Any] | None,
    fresh_rows: dict[str, dict[str, Any]],
    now: datetime | None = None,
) -> dict[str, Any]:
    now = now or datetime.now(timezone.utc)
    updated = {
        "version": 1,
        "exits": dict((history or {}).get("exits") or {}),
        "asns": dict((history or {}).get("asns") or {}),
    }
    for rid, row in fresh_rows.items():
        muse = row.get("muse") if isinstance(row.get("muse"), dict) else {}
        status = muse.get("status")
        if status not in HISTORY_VERDICTS:
            continue
        auth = muse.get("auth") if isinstance(muse.get("auth"), dict) else {}
        signals = muse.get("signals") if isinstance(
            muse.get("signals"), dict) else {}
        history_signal = signals.get("history") if isinstance(
            signals.get("history"), dict) else {}
        adjustment = history_signal.get("adjustment")
        confidence = muse.get("confidence")
        base_confidence = None
        if isinstance(confidence, (int, float)) and not isinstance(
                confidence, bool):
            base_confidence = _clamp(
                float(confidence)
                - (float(adjustment) if isinstance(
                    adjustment, (int, float)) else 0.0),
                0.0, 100.0)
        auth_status = (
            None if auth.get("reason") == "not_probed_muse_not_accessible"
            else auth.get("status"))
        country = _normalise_country(row.get("primary_country"))
        last_ip = row.get("last_ip")
        ip_hash = (
            hashlib.sha256(str(last_ip).encode()).hexdigest()[:16]
            if last_ip else None)
        updated["exits"][rid] = _update_history_entry(
            updated["exits"].get(rid), status, auth_status,
            base_confidence, country, ip_hash, now)
        classification = row.get("classification") if isinstance(
            row.get("classification"), dict) else {}
        asns = classification.get("asns") or []
        asn = asns[0] if asns else None
        if isinstance(asn, int) and not isinstance(asn, bool):
            updated["asns"][str(asn)] = _update_history_entry(
                updated["asns"].get(str(asn)), status, auth_status,
                base_confidence, country, None, now)
    updated = _prune_history(updated, now)
    return {"generated_at": now.isoformat(), **updated}


def _muse_confidence(row: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    muse = row.get("muse") if isinstance(row.get("muse"), dict) else {}
    classification = (
        row.get("classification")
        if isinstance(row.get("classification"), dict) else {}
    )
    status = muse.get("status")
    reason = muse.get("reason")
    prior_signals = muse.get("signals") if isinstance(muse.get("signals"), dict) else {}
    geo = prior_signals.get("geo") if isinstance(prior_signals.get("geo"), dict) else {}
    if not geo:
        geo = _geo_consensus(
            _muse_country_evidence(row),
            [],
            classification.get("ffraud_countries") or [],
        )
    evidence = _muse_country_evidence(row)
    supported = _muse_supported_countries()
    all_supported = bool(evidence) and all(
        code in supported for code in evidence
    )
    any_unsupported = any(code not in supported for code in evidence)
    consensus = geo.get("consensus")

    if status == "accessible":
        eligibility = 25.0
        eligibility += {"agree": 10.0, "single_source": 4.0}.get(consensus, 0.0)
    elif status == "blocked" and reason in {"region_unsupported", "waitlist"}:
        eligibility = 0.0
    elif status == "blocked":
        eligibility = 8.0 if all_supported else 0.0 if any_unsupported else 4.0
    else:
        eligibility = 12.0 if all_supported else 0.0 if any_unsupported else 4.0
        eligibility += {"agree": 6.0, "single_source": 2.0}.get(consensus, 0.0)
    eligibility = _clamp(eligibility, 0.0, 35.0)

    fraud = classification.get("median_fraud_score")
    if fraud is None:
        fraud = classification.get("min_fraud_score")
    if isinstance(fraud, (int, float)) and not isinstance(fraud, bool):
        reputation = 12.0 * (1.0 - _clamp(float(fraud), 0.0, 100.0) / 100.0)
    else:
        reputation = 4.0
    connection = str(classification.get("connection_type") or "").lower()
    ffraud_types = [
        str(v).lower()
        for v in classification.get("ffraud_connection_types") or []
    ]
    if "resi" in connection or any("resi" in v for v in ffraud_types):
        reputation += 8.0
    elif connection or ffraud_types:
        reputation += 0.0
    else:
        reputation += 3.0
    flag_samples = sum(
        int(classification.get(key) or 0)
        for key in ("proxy_samples", "vpn_samples", "tor_samples")
    )
    if flag_samples:
        flag_points = 7.0
        for key, weight in (
            ("proxy_fraction", 3.0), ("vpn_fraction", 3.0),
            ("tor_fraction", 4.0),
        ):
            fraction = classification.get(key)
            if isinstance(fraction, (int, float)):
                flag_points -= weight * _clamp(float(fraction), 0.0, 1.0)
        reputation += max(0.0, flag_points)
    else:
        reputation += 3.0
    risk_median = classification.get("risk_median")
    risk_values = [
        str(v).lower() for v in classification.get("risk_values") or []
    ]
    if isinstance(risk_median, (int, float)) and not isinstance(risk_median, bool):
        reputation += 3.0 * (
            1.0 - _clamp(float(risk_median), 0.0, 100.0) / 100.0
        )
    elif any(v in {"high", "critical"} for v in risk_values):
        reputation += 0.0
    elif any(v in {"medium", "moderate"} for v in risk_values):
        reputation += 1.5
    elif risk_values:
        reputation += 3.0
    else:
        reputation += 1.0
    reputation = _clamp(reputation, 0.0, 30.0)

    auth = muse.get("auth") if isinstance(muse.get("auth"), dict) else {}
    auth_status = auth.get("status")
    reachability = {"accessible": 12.0, "unknown": 4.0}.get(status, 0.0)
    if auth.get("reason") == "not_probed_muse_not_accessible":
        reachability += 0.0
    elif auth.get("reason") == "auth_edge_not_found":
        reachability += 6.0
    else:
        reachability += {
            "reachable": 8.0,
            "unknown": 3.0,
            "challenged": 0.0,
            "blocked": 0.0,
        }.get(auth_status, 2.0)
    reachability = _clamp(reachability, 0.0, 20.0)

    performance = _log_scale_points(
        muse.get("ttfb_ms_median"), 300.0, 3000.0, 6.0, 2.0
    )
    performance += _log_scale_points(
        classification.get("latency_ms_median"), 100.0, 1000.0, 3.0, 1.0
    )
    type_name = str(classification.get("type") or "")
    if type_name == "stable" and classification.get("same_country"):
        stability = 4.0
    elif classification.get("same_country"):
        stability = 2.0
    elif classification.get("same_country") is False:
        stability = 0.0
    else:
        stability = 1.0
    if row.get("ip_changed") is True:
        stability = max(0.0, stability - 2.0)
    performance += stability
    asn_stable = classification.get("asn_stable")
    performance += 2.0 if asn_stable is True else 0.0 if asn_stable is False else 1.0
    performance = _clamp(performance, 0.0, 15.0)

    components = {
        "eligibility_geo": round(eligibility, 1),
        "reputation": round(reputation, 1),
        "reachability": round(reachability, 1),
        "performance_stability": round(performance, 1),
    }
    history_signal = prior_signals.get("history") if isinstance(
        prior_signals.get("history"), dict) else {}
    raw_adjustment = history_signal.get("adjustment")
    history_adjustment = (
        _clamp(float(raw_adjustment), HISTORY_ADJUSTMENT_MIN,
               HISTORY_ADJUSTMENT_MAX)
        if isinstance(raw_adjustment, (int, float))
        and not isinstance(raw_adjustment, bool)
        and math.isfinite(float(raw_adjustment)) else 0.0
    )
    if not history_signal:
        history_signal = _history_summary(None, "", None)
    history_signal = {**history_signal,
                      "adjustment": round(history_adjustment, 1)}
    score = sum(components.values()) + history_adjustment
    caps: list[str] = []

    def apply_cap(name: str, cap: float) -> None:
        nonlocal score
        if score > cap:
            score = cap
            caps.append(name)

    if status == "blocked" and reason in {"region_unsupported", "waitlist"}:
        apply_cap(reason, 5.0)
    elif status == "blocked":
        apply_cap("blocked", 20.0)
    elif status != "accessible":
        apply_cap("unknown", 40.0)
    if auth_status in {"challenged", "blocked"}:
        apply_cap(f"auth_{auth_status}", 45.0)
    elif status == "accessible" and auth_status != "reachable":
        apply_cap("auth_unverified", 75.0)
    if consensus == "disagree":
        apply_cap("geo_disagree", 60.0)
    if geo.get("eligibility_conflict"):
        apply_cap("geo_eligibility_conflict", 50.0)
    embedded = _normalise_country(muse.get("embedded_country"))

    signals = {
        "components": components,
        "caps": caps,
        "history": history_signal,
        "geo": geo,
        "reputation": {
            "median_fraud_score": classification.get("median_fraud_score"),
            "connection_type": classification.get("connection_type"),
            "proxy_fraction": classification.get("proxy_fraction"),
            "vpn_fraction": classification.get("vpn_fraction"),
            "tor_fraction": classification.get("tor_fraction"),
            "risk_median": classification.get("risk_median"),
            "risk_values": classification.get("risk_values") or [],
            "asns": classification.get("asns") or [],
            "asn_stable": classification.get("asn_stable"),
            "as_organizations": classification.get("as_organizations") or [],
            "timezones": classification.get("timezones") or [],
        },
        "reachability": {
            "muse_status": status,
            "auth": {
                "status": auth_status,
                "http_status": auth.get("http_status"),
                "final_host": auth.get("final_host"),
                "reason": auth.get("reason"),
            },
            "page_fingerprint": muse.get("fingerprint"),
            "body_bytes": muse.get("body_bytes"),
            "embedded_country": embedded,
            "embedded_locale": muse.get("embedded_locale"),
        },
        "performance": {
            "muse_ttfb_ms_median": muse.get("ttfb_ms_median"),
            "muse_total_ms_median": muse.get("total_ms_median"),
            "latency_ms_median": classification.get("latency_ms_median"),
            "jitter_ms": classification.get("jitter_ms"),
            "median_speed_mb_s": classification.get("median_speed_mb_s"),
            "type": classification.get("type"),
            "same_country": classification.get("same_country"),
            "ip_changed": row.get("ip_changed"),
        },
    }
    return int(round(_clamp(score, 0.0, 100.0))), signals


def _apply_muse_confidence(row: dict[str, Any]) -> dict[str, Any]:
    muse = row.get("muse") if isinstance(row.get("muse"), dict) else None
    if muse is None or muse.get("status") not in {
        "accessible", "blocked", "unknown"
    }:
        row["muse"] = {**_muse_verdict([]), "confidence": None, "signals": {}}
        return row
    if isinstance(muse.get("signals"), dict) and muse["signals"]:
        confidence, signals = _muse_confidence(row)
        muse["confidence"] = confidence
        muse["signals"] = signals
    elif isinstance(muse.get("confidence"), (int, float)):
        cap = (
            5 if muse.get("status") == "blocked"
            and muse.get("reason") in {"region_unsupported", "waitlist"}
            else 20 if muse.get("status") == "blocked"
            else 40 if muse.get("status") != "accessible"
            else 100
        )
        muse["confidence"] = int(min(float(muse["confidence"]), cap))
        muse.setdefault("signals", {})
    else:
        muse["confidence"] = None
        muse.setdefault("signals", {})
    row["muse"] = muse
    return row


def _muse_verdict(
    history: list[dict[str, Any] | None],
    countries: list[Any] | tuple[Any, ...] | None = None,
) -> dict[str, Any]:
    samples = [
        sample for sample in history
        if isinstance(sample, dict) and sample.get("error") != "not_probed"
    ]
    answered = [
        sample for sample in samples
        if sample.get("status") in {"accessible", "blocked"}
    ]
    blocked = [sample for sample in answered if sample.get("status") == "blocked"]
    accessible = [
        sample for sample in answered if sample.get("status") == "accessible"
    ]
    if blocked:
        status = "blocked"
        decisive = blocked[-1]
    elif accessible:
        status = "accessible"
        decisive = accessible[-1]
    else:
        status = "unknown"
        decisive = samples[-1] if samples else {}
    reason = decisive.get("reason") or decisive.get("error")
    if status == "blocked" and not reason:
        http_status = decisive.get("http_status")
        reason = f"http_{http_status}" if http_status in (401, 403) else "blocked"
    elif status == "unknown" and not reason:
        reason = "not_probed" if not samples else "unknown"
    auth_samples = [
        sample["auth"] for sample in samples
        if isinstance(sample.get("auth"), dict)
    ]
    auth = {}
    for wanted in ("blocked", "challenged", "reachable", "unknown"):
        match = [a for a in auth_samples if a.get("status") == wanted]
        if match:
            auth = match[-1]
            break
    if not auth and auth_samples:
        auth = auth_samples[-1]
    ttfb_values = [
        value for sample in samples
        if (value := _positive_timing(sample.get("ttfb_ms"))) is not None
    ]
    total_values = [
        value for sample in samples
        if (value := _positive_timing(sample.get("total_ms"))) is not None
    ]
    ttfb_median = _median(ttfb_values)
    total_median = _median(total_values)
    verdict = {
        "status": status,
        "rounds": len(answered),
        "http_status": decisive.get("http_status"),
        "final_host": decisive.get("final_host"),
        "final_path": decisive.get("final_path"),
        "reason": reason,
        "auth": {
            "status": auth.get("status"),
            "http_status": auth.get("http_status"),
            "final_host": auth.get("final_host"),
            "final_path": auth.get("final_path"),
            "reason": auth.get("reason"),
            "ttfb_ms": auth.get("ttfb_ms"),
            "total_ms": auth.get("total_ms"),
        } if auth else {},
        "ttfb_ms_median": round(ttfb_median, 1) if ttfb_median is not None else None,
        "total_ms_median": round(total_median, 1) if total_median is not None else None,
        "fingerprint": decisive.get("fingerprint"),
        "body_bytes": decisive.get("body_bytes"),
        "embedded_country": decisive.get("embedded_country"),
        "embedded_locale": decisive.get("embedded_locale"),
        "confidence": None,
        "signals": {},
    }
    return _muse_gate(verdict, countries)


def _muse_summary(row: dict[str, Any] | None) -> dict[str, Any]:
    muse = row.get("muse") if isinstance(row, dict) else None
    if not isinstance(muse, dict) or muse.get("status") not in {
        "accessible", "blocked", "unknown"
    }:
        return {**_muse_verdict([]), "confidence": None, "signals": {}}
    verdict = {
        "status": muse["status"],
        "rounds": muse.get("rounds") if isinstance(muse.get("rounds"), int) else 0,
        "http_status": muse.get("http_status"),
        "final_host": muse.get("final_host"),
        "final_path": muse.get("final_path"),
        "reason": muse.get("reason") or muse.get("error"),
        "auth": muse.get("auth") if isinstance(muse.get("auth"), dict) else {},
        "ttfb_ms_median": _positive_timing(muse.get("ttfb_ms_median")),
        "total_ms_median": _positive_timing(muse.get("total_ms_median")),
        "fingerprint": muse.get("fingerprint"),
        "body_bytes": muse.get("body_bytes"),
        "embedded_country": muse.get("embedded_country"),
        "embedded_locale": muse.get("embedded_locale"),
        "confidence": muse.get("confidence"),
        "signals": muse.get("signals") if isinstance(muse.get("signals"), dict) else {},
    }
    gated = _muse_gate(verdict, _muse_country_evidence(row))
    summary_row = {**(row or {}), "muse": gated}
    return _apply_muse_confidence(summary_row)["muse"]


def _ytmusic_verdict(history: list[dict[str, Any] | None]) -> dict[str, Any]:
    samples = [
        sample for sample in history
        if isinstance(sample, dict) and sample.get("error") != "not_probed"
    ]
    statuses = [
        sample.get("status")
        for sample in samples
        if sample.get("status") in {"ok", "blocked_region", "flagged"}
    ]
    if "blocked_region" in statuses:
        status = "blocked_region"
    elif "flagged" in statuses:
        status = "flagged"
    elif "ok" in statuses:
        status = "ok"
    else:
        status = "unknown"

    latest = samples[-1] if samples else {}
    return {
        "status": status,
        "rounds": len(statuses),
        "http_status": latest.get("http_status"),
        "final_host": latest.get("final_host"),
        "final_path": latest.get("final_path"),
        "region_verified": (
            True if status == "blocked_region"
            else False if status == "ok"
            else None
        ),
    }


def _endpoint_identity(row: dict[str, Any]) -> tuple[str, str, int] | None:
    scheme = str(row.get("scheme") or "").strip().lower()
    server = str(row.get("server") or "").strip().lower().rstrip(".")
    try:
        port = int(row.get("server_port") or row.get("port"))
    except (TypeError, ValueError):
        return None
    if not scheme or not server or not (1 <= port <= 65535):
        return None
    return scheme, server, port


def _attach_probe_signals(
    enriched: list[dict[str, Any]], health: dict[str, dict[str, Any]]
) -> None:
    by_endpoint: dict[tuple[str, str, int], dict[str, Any]] = {}
    for row in health.values():
        endpoint = _endpoint_identity(row)
        if endpoint:
            by_endpoint[endpoint] = row

    for row in enriched:
        endpoint = _endpoint_identity(row)
        measured = by_endpoint.get(endpoint) if endpoint else None
        row.pop("gemini", None)
        row["muse"] = _muse_summary(measured)
        row["ytmusic"] = (
            dict(measured.get("ytmusic") or _ytmusic_verdict([]))
            if measured else _ytmusic_verdict([])
        )


def _median(values: list[float]) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    middle = len(ordered) // 2
    if len(ordered) % 2:
        return ordered[middle]
    return (ordered[middle - 1] + ordered[middle]) / 2


def _percentile(values: list[float], fraction: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    rank = max(1, -(-int(fraction * 100) * len(ordered) // 100))
    return ordered[min(rank, len(ordered)) - 1]


IP_API_BATCH_SIZE = 100
IP_API_FIELDS = "query,status,countryCode,hosting,proxy,as,asname,isp,org"


def _geo_lookup_enabled() -> bool:
    return os.getenv("MUSE_GEO_LOOKUP", "").strip().lower() not in {
        "off", "0", "false", "no",
    }


def _parse_asn(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int) and value > 0:
        return value
    if isinstance(value, float) and value > 0 and value.is_integer():
        return int(value)
    if isinstance(value, str):
        match = re.search(r"\bAS(\d+)\b", value, flags=re.IGNORECASE)
        if match:
            return int(match.group(1))
        if value.strip().isdigit():
            return int(value.strip())
    return None


def _ip_api_geo_lookup(
    ips: list[str],
    opener: Any = None,
    sleep: Any = None,
) -> dict[str, dict[str, Any]]:
    if not ips or not _geo_lookup_enabled():
        return {}
    url = os.getenv("IP_API_URL", "http://ip-api.com/batch")
    open_url = opener or urllib.request.urlopen
    sleep_fn = sleep or time.sleep
    results: dict[str, dict[str, Any]] = {}
    unique_ips = list(dict.fromkeys(ip for ip in ips if isinstance(ip, str) and ip))
    for start in range(0, len(unique_ips), IP_API_BATCH_SIZE):
        chunk = unique_ips[start:start + IP_API_BATCH_SIZE]
        payload = json.dumps(
            [{"query": ip, "fields": IP_API_FIELDS} for ip in chunk]
        ).encode()
        response = None
        for attempt in range(2):
            request = urllib.request.Request(
                url,
                data=payload,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            try:
                with open_url(request, timeout=15) as opened:
                    status = getattr(opened, "status", 200)
                    headers = getattr(opened, "headers", {}) or {}
                    body = opened.read()
            except urllib.error.HTTPError as exc:
                status = exc.code
                headers = exc.headers or {}
                body = b""
            except (OSError, ValueError):
                status = 0
                headers = {}
                body = b""
            if status == 429 and attempt == 0:
                try:
                    wait = int(headers.get("X-Ttl") or 60)
                except (TypeError, ValueError):
                    wait = 60
                sleep_fn(max(1, min(wait + 1, 65)))
                continue
            response = (status, headers, body)
            break
        if response is None:
            continue
        status, headers, body = response
        if status == 200:
            try:
                entries = json.loads(body.decode("utf-8", "replace"))
            except (ValueError, UnicodeDecodeError):
                entries = []
            if isinstance(entries, list):
                for entry in entries:
                    if not isinstance(entry, dict):
                        continue
                    query = entry.get("query")
                    if not isinstance(query, str) or entry.get("status") != "success":
                        continue
                    results[query] = {
                        "country": _normalise_country(entry.get("countryCode")),
                        "hosting": entry.get("hosting"),
                        "proxy": entry.get("proxy"),
                        "asn": _parse_asn(entry.get("as")),
                        "asname": entry.get("asname"),
                        "isp": entry.get("isp"),
                        "org": entry.get("org"),
                    }
        try:
            remaining = int(headers.get("X-Rl"))
        except (TypeError, ValueError):
            remaining = None
        if remaining == 0 and start + IP_API_BATCH_SIZE < len(unique_ips):
            try:
                wait = int(headers.get("X-Ttl") or 60)
            except (TypeError, ValueError):
                wait = 60
            sleep_fn(max(1, min(wait + 1, 65)))
    return results


def _geo_consensus(
    cloudflare_countries: list[Any],
    ipapi_countries: list[Any],
    ffraud_countries: list[Any],
) -> dict[str, Any]:
    def clean(values: list[Any]) -> list[str]:
        out: list[str] = []
        for value in values:
            code = _normalise_country(value)
            if code is not None and code not in out:
                out.append(code)
        return out

    sources = {
        "cloudflare": clean(cloudflare_countries),
        "ipapi": clean(ipapi_countries),
        "ffraud": clean(ffraud_countries),
    }
    present = [set(values) for values in sources.values() if values]
    if not present:
        level = "none"
    elif len(present) == 1:
        level = "single_source"
    elif set.intersection(*present) and all(
        values == present[0] for values in present
    ):
        level = "agree"
    else:
        level = "disagree"
    supported = _muse_supported_countries()
    all_codes = [code for values in sources.values() for code in values]
    conflict = (
        any(code in supported for code in all_codes)
        and any(code not in supported for code in all_codes)
    )
    return {
        "consensus": level,
        "sources": sources,
        "eligibility_conflict": conflict,
    }


def _flag_fraction(values: list[Any]) -> tuple[float | None, bool | None, int]:
    flags: list[bool] = []
    for value in values:
        if isinstance(value, bool):
            flags.append(value)
        elif isinstance(value, (int, float)) and value in (0, 1):
            flags.append(bool(value))
        elif isinstance(value, str) and value.strip().lower() in {
            "true", "false", "yes", "no",
        }:
            flags.append(value.strip().lower() in {"true", "yes"})
    if not flags:
        return None, None, 0
    return round(sum(flags) / len(flags), 3), any(flags), len(flags)


def _unique_texts(values: list[Any], limit: int = 8) -> list[str]:
    out: list[str] = []
    for value in values:
        if isinstance(value, str) and value.strip() and value.strip() not in out:
            out.append(value.strip())
            if len(out) >= limit:
                break
    return out


def _classify_dynamic(ip_history: list[str], speed_history: list[float | None], fraud_scores: list[int | None], countries: list[str | None], hosting_history: list[bool | None] | None = None, latency_history: list[float | None] | None = None, signal_history: dict[str, list[Any]] | None = None) -> dict[str, Any]:
    unique_ips = list(dict.fromkeys(ip_history))
    unique_countries = list(dict.fromkeys([c for c in countries if c]))

    same_country = len(unique_countries) == 1 and unique_countries[0] is not None
    country = unique_countries[0] if same_country else None

    valid_speeds = [s for s in speed_history if s is not None]
    avg_speed = sum(valid_speeds) / len(valid_speeds) if valid_speeds else 0
    max_speed = max(valid_speeds) if valid_speeds else 0
    median_speed = _median(valid_speeds)
    valid_fraud = [f for f in fraud_scores if f is not None]
    min_fraud = min(valid_fraud) if valid_fraud else 100
    median_fraud = _median(valid_fraud)
    valid_latencies = [
        value for value in (latency_history or [])
        if isinstance(value, (int, float)) and value > 0
    ]
    latency_median = _median(valid_latencies)
    latency_p95 = _percentile(valid_latencies, 0.95)
    jitter = (
        latency_p95 - latency_median
        if latency_p95 is not None and latency_median is not None
        else None
    )

    hosting_flags = [h for h in (hosting_history or []) if h is not None]
    connection_type = None
    if hosting_flags:
        connection_type = "datacenter" if any(hosting_flags) else "residential"

    signals = signal_history or {}
    asns = sorted({
        asn for asn in (_parse_asn(v) for v in signals.get("asn", []))
        if asn is not None
    })
    risk_numbers = [
        float(v) for v in signals.get("risk", [])
        if isinstance(v, (int, float)) and not isinstance(v, bool)
    ]
    risk_median = _median(risk_numbers)
    proxy_fraction, proxy_flag, proxy_samples = _flag_fraction(
        signals.get("proxy", [])
    )
    vpn_fraction, vpn_flag, vpn_samples = _flag_fraction(signals.get("vpn", []))
    tor_fraction, tor_flag, tor_samples = _flag_fraction(signals.get("tor", []))

    classification = {
        "unique_ips": unique_ips,
        "ip_count": len(unique_ips),
        "countries": unique_countries,
        "country": country,
        "same_country": same_country,
        "avg_speed_mb_s": round(avg_speed, 3),
        "max_speed_mb_s": round(max_speed, 3),
        "median_speed_mb_s": round(median_speed, 3) if median_speed is not None else 0,
        "min_fraud_score": min_fraud,
        "median_fraud_score": median_fraud,
        "latency_ms_median": round(latency_median, 1) if latency_median is not None else None,
        "latency_ms_p95": round(latency_p95, 1) if latency_p95 is not None else None,
        "jitter_ms": round(jitter, 1) if jitter is not None else None,
        "latency_samples": len(valid_latencies),
        "connection_type": connection_type,
        "asns": asns,
        "asn_stable": len(asns) == 1 if asns else None,
        "as_organizations": _unique_texts(signals.get("as_organization", [])),
        "timezones": _unique_texts(signals.get("timezone", [])),
        "continents": _unique_texts(signals.get("continent", [])),
        "risk_median": round(risk_median, 1) if risk_median is not None else None,
        "risk_values": _unique_texts(signals.get("risk", [])),
        "proxy_fraction": proxy_fraction,
        "proxy_flag": proxy_flag,
        "proxy_samples": proxy_samples,
        "vpn_fraction": vpn_fraction,
        "vpn_flag": vpn_flag,
        "vpn_samples": vpn_samples,
        "tor_fraction": tor_fraction,
        "tor_flag": tor_flag,
        "tor_samples": tor_samples,
        "ffraud_connection_types": _unique_texts(
            signals.get("connection_type", [])
        ),
        "ffraud_countries": list(dict.fromkeys(
            code for code in (
                _normalise_country(v)
                for v in signals.get("ffraud_country", [])
            ) if code is not None
        )),
    }

    gate_speed = median_speed if median_speed is not None else 0
    gate_fraud = median_fraud if median_fraud is not None else min_fraud
    if len(unique_ips) == 1:
        classification["type"] = "stable"
        classification["subgroup"] = "stable"
    elif same_country:
        if gate_speed >= DYNAMIC_MIN_SPEED_MB_S and gate_fraud <= DYNAMIC_MAX_FRAUD_SCORE:
            classification["type"] = "dynamic-country"
            classification["subgroup"] = f"dynamic-country-{country}"
        else:
            classification["type"] = "dynamic-country"
            classification["subgroup"] = "rejected"
    else:
        if gate_speed >= DYNAMIC_MIN_SPEED_MB_S and gate_fraud <= DYNAMIC_MAX_FRAUD_SCORE:
            classification["type"] = "dynamic-elite"
            classification["subgroup"] = "dynamic-elite"
        else:
            classification["type"] = "dynamic-mixed"
            classification["subgroup"] = "rejected"

    return classification


REJECTED_TTL_HOURS = float(os.getenv("PROBE_REJECTED_TTL_HOURS", "48"))


def _load_previous_rejected(path: str | None) -> dict[str, dict[str, Any]]:
    if not path:
        return {}
    try:
        doc = json.loads(Path(path).read_text())
    except (OSError, json.JSONDecodeError):
        return {}
    entries = doc.get("endpoints") if isinstance(doc, dict) else doc
    if not isinstance(entries, list):
        return {}
    out: dict[str, dict[str, Any]] = {}
    for e in entries:
        if not isinstance(e, dict):
            continue
        server = e.get("server")
        port = e.get("server_port")
        if not isinstance(server, str):
            continue
        try:
            port = int(port)
        except (TypeError, ValueError):
            continue
        out[f"{server}:{port}"] = e
    return out


def merge_rejected(
    previous: dict[str, dict[str, Any]],
    current: dict[str, dict[str, Any]],
    ttl_hours: float = REJECTED_TTL_HOURS,
) -> dict[str, dict[str, Any]]:
    merged = dict(previous)
    merged.update(current)
    now = datetime.now(timezone.utc)
    cutoff = timedelta(hours=ttl_hours)
    out: dict[str, dict[str, Any]] = {}
    for key, entry in merged.items():
        stamp = entry.get("rejected_at")
        kept = True
        if isinstance(stamp, str):
            try:
                ts = datetime.fromisoformat(stamp)
                if ts.tzinfo is None:
                    ts = ts.replace(tzinfo=timezone.utc)
                kept = (now - ts) <= cutoff
            except ValueError:
                kept = True
        if kept:
            out[key] = entry
    return out


def merge_previous_health(
    previous: dict[str, Any] | None,
    measured: dict[str, Any],
    pool_ids: set[str],
    max_age_hours: int = 24,
) -> tuple[dict[str, Any], int]:
    merged = dict(measured)
    if not isinstance(previous, dict):
        return merged, 0
    configs = previous.get("configs")
    if not isinstance(configs, dict):
        return merged, 0
    cutoff = datetime.now(timezone.utc) - timedelta(hours=max_age_hours)
    carried = 0
    for rid, row in configs.items():
        if rid in merged or rid not in pool_ids:
            continue
        if not isinstance(row, dict):
            continue
        updated_raw = row.get("updated_at")
        if not isinstance(updated_raw, str):
            continue
        try:
            updated = datetime.fromisoformat(updated_raw)
        except ValueError:
            continue
        if updated.tzinfo is None:
            updated = updated.replace(tzinfo=timezone.utc)
        if updated < cutoff:
            continue
        carried_row = dict(row)
        carried_row.pop("gemini", None)
        carried_row["muse"] = _muse_summary(carried_row)
        carried_row["stale"] = True
        merged[rid] = carried_row
        carried += 1
    return merged, carried


def _record_reject(
    rejected: dict[str, dict[str, Any]],
    records_by_id: dict[str, dict[str, Any]],
    rid: str,
    reason: str,
) -> None:
    record = records_by_id.get(rid)
    if not record:
        return
    server = record.get("server")
    port = record.get("server_port")
    if not isinstance(server, str) or not server:
        return
    try:
        port = int(port)
    except (TypeError, ValueError):
        return
    key = f"{server}:{port}"
    entry = rejected.get(key)
    if entry is None:
        rejected[key] = {
            "server": server,
            "server_port": port,
            "scheme": record.get("scheme"),
            "reason": reason,
            "rejected_at": datetime.now(timezone.utc).isoformat(),
        }
    else:
        entry["rejected_at"] = datetime.now(timezone.utc).isoformat()


def _print_error_breakdown(results: list[dict[str, Any]], label: str) -> None:
    counts: dict[str, int] = {}
    for r in results:
        if r.get("ok"):
            continue
        counts[str(r.get("error", "unknown"))] = counts.get(str(r.get("error", "unknown")), 0) + 1
    if not counts:
        return
    top = ", ".join(f"{k}={v}" for k, v in sorted(counts.items(), key=lambda kv: -kv[1]))
    print(f"{label} failures: {top}")


async def main() -> int:
    worker_url = os.environ.get("WORKER_URL", "").rstrip("/")
    worker_token = os.environ.get("WORKER_TOKEN", "")
    if not worker_url or not worker_token:
        print("Set WORKER_URL and WORKER_TOKEN", file=sys.stderr)
        return 2
    if not worker_url.startswith("https://"):
        print("WORKER_URL must be an HTTPS URL.", file=sys.stderr)
        return 2

    ENRICHED_PATH = Path(os.getenv("ENRICHED_PATH", "verify-output/enriched-configs.json"))
    if not ENRICHED_PATH.exists():
        print(f"Enriched configs not found at {ENRICHED_PATH}", file=sys.stderr)
        return 2

    print(f"Loading enriched configs from {ENRICHED_PATH}...")
    with ENRICHED_PATH.open() as f:
        enriched_data = json.load(f)

    enriched = enriched_data.get("configs", [])
    if not enriched:
        print("No enriched configs found", file=sys.stderr)
        return 1

    print(f"Loaded {len(enriched)} enriched configs")

    uris = [c["uri"] for c in enriched]
    config, records, config_stats = build_sing_box_config(uris)

    enriched_by_id = {c["id"]: c for c in enriched}
    for r in records:
        if r["id"] in enriched_by_id:
            r.update(enriched_by_id[r["id"]])

    print(f"Starting sing-box with {len(records)} configs...")
    config_path = Path("/tmp/probe-egress-sing-box.json")
    config_path.write_text(json.dumps(config, separators=(",", ":")))

    check = subprocess.run([SING_BOX, "check", "-c", str(config_path)], capture_output=True, text=True)
    if check.returncode:
        print("sing-box rejected the generated proxy config:", file=sys.stderr)
        print(check.stderr[-4000:], file=sys.stderr)
        return 1

    with Path("/tmp/probe-egress-sing-box.log").open("wb") as log:
        core = subprocess.Popen([SING_BOX, "run", "-c", str(config_path)], stdout=log, stderr=subprocess.STDOUT)

    semaphore = asyncio.Semaphore(max(1, int(os.getenv("PROBE_CONCURRENCY", "25"))))

    try:
        await asyncio.sleep(5)
        if core.poll() is not None:
            print("sing-box exited during startup; see artifact log.", file=sys.stderr)
            return 1

        async def _ensure_core():
            nonlocal core
            if core.poll() is None:
                return
            print(f"sing-box exited ({core.returncode}); restarting it.", file=sys.stderr)
            core = subprocess.Popen(
                [SING_BOX, "run", "-c", str(config_path)],
                stdout=open("/tmp/probe-egress-sing-box.log", "ab"),
                stderr=subprocess.STDOUT,
            )
            await asyncio.sleep(5)
            if core.poll() is not None:
                print("sing-box failed to restart; aborting.", file=sys.stderr)
                raise RuntimeError("sing-box will not stay up")
            probe_port = records[0]["port"] if records else PORT_BASE
            if not await _listener_alive(probe_port):
                print(f"restarted sing-box is not answering on {probe_port}; aborting.", file=sys.stderr)
                raise RuntimeError("sing-box restarted without live listeners")

        phase_started = time.monotonic()
        print(f"[t0] probe step started ({len(records)} configs)", flush=True)
        print("Running initial speed test via Worker...", flush=True)
        auth_cache: dict[str, asyncio.Task] = {}
        first = await asyncio.gather(*(_speed_test(r, worker_url, worker_token, semaphore, auth_cache=auth_cache) for r in records))
        ok = sum(1 for r in first if r.get("ok"))
        print(f"Initial: {ok}/{len(records)} returned an IP", flush=True)
        print(f"[t1] initial round done in {time.monotonic() - phase_started:.0f}s", flush=True)
        _print_error_breakdown(first, "Initial")

        ip_history = {r["id"]: [] for r in records}
        speed_history = {r["id"]: [] for r in records}
        fraud_history = {r["id"]: [] for r in records}
        country_history = {r["id"]: [] for r in records}
        hosting_history = {r["id"]: [] for r in records}
        latency_history = {r["id"]: [] for r in records}
        muse_history = {r["id"]: [] for r in records}
        ytmusic_history = {r["id"]: [] for r in records}
        signal_keys = (
            "asn", "as_organization", "timezone", "continent", "risk",
            "proxy", "vpn", "tor", "connection_type", "ffraud_country",
        )
        signal_history = {
            r["id"]: {key: [] for key in signal_keys} for r in records
        }

        for r in first:
            if r.get("ok"):
                rid = r["id"]
                ip_history[rid].append(r.get("ip"))
                speed_history[rid].append(r.get("download_mb_s"))
                fraud_history[rid].append(r.get("fraud_score"))
                country_history[rid].append(r.get("country"))
                hosting_history[rid].append(r.get("hosting"))
                latency_history[rid].append(r.get("latency_ms"))
                muse_history[rid].append(r.get("muse"))
                ytmusic_history[rid].append(r.get("ytmusic"))
                for key in signal_keys:
                    signal_history[rid][key].append(r.get(key))

        print(f"Running {STABILITY_INTERVALS} stability checks at {STABILITY_INTERVAL_SECONDS}s intervals...")
        live = [(r, res) for r, res in zip(records, first) if res.get("ok")]
        print(f"Stability checks on {len(live)}/{len(records)} configs that returned an IP")
        if not live:
            print("No config returned an IP in the initial round; skipping stability checks.")
            return 1
        round_times = []
        for i in range(STABILITY_INTERVALS):
            round_started = time.monotonic()
            await asyncio.sleep(STABILITY_INTERVAL_SECONDS)
            print(f"Stability check {i+1}/{STABILITY_INTERVALS}...")
            await _ensure_core()
            results = await _run_stability_check([r for r, _ in live])
            round_elapsed = time.monotonic() - round_started
            round_times.append(round_elapsed)
            print(f"[round {i+1}] {round_elapsed:.1f}s "
                  f"({len(live)} proxies, {STABILITY_INTERVAL_SECONDS}s wait)",
                  flush=True)
            for j, r in enumerate(results):
                rid = live[j][0]["id"]
                if r.get("ok"):
                    ip_history[rid].append(r.get("ip"))
                    country_history[rid].append(r.get("country"))
                    if speed_history[rid]:
                        speed_history[rid].append(speed_history[rid][-1])
                    if fraud_history[rid]:
                        fraud_history[rid].append(fraud_history[rid][-1])
                    if hosting_history[rid]:
                        hosting_history[rid].append(hosting_history[rid][-1])
        if round_times:
            avg = sum(round_times) / len(round_times)
            print(f"[rounds] {len(round_times)} rounds, avg {avg:.1f}s, "
                  f"min {min(round_times):.1f}s, max {max(round_times):.1f}s, "
                  f"total {sum(round_times):.0f}s", flush=True)

        print(f"[t2] stability loop done in {time.monotonic() - phase_started:.0f}s total", flush=True)

        print("Running final speed test via Worker...", flush=True)
        await _ensure_core()
        first_by_id = {record["id"]: result for record, result in zip(records, first)}
        final = await asyncio.gather(*(
            _speed_test(
                record,
                worker_url,
                worker_token,
                semaphore,
                probe_muse=not first_by_id.get(record["id"], {}).get("ok", False),
                probe_ytmusic=not first_by_id.get(record["id"], {}).get("ok", False),
                auth_cache=auth_cache,
            )
            for record, _ in live
        ))
        ok = sum(1 for r in final if r.get("ok"))
        print(f"Final: {ok}/{len(live)} returned an IP", flush=True)
        print(f"[t3] final round done in {time.monotonic() - phase_started:.0f}s total", flush=True)
        _print_error_breakdown(final, "Final")

        for r in final:
            if r.get("ok"):
                rid = r["id"]
                ip_history[rid].append(r.get("ip"))
                speed_history[rid].append(r.get("download_mb_s"))
                fraud_history[rid].append(r.get("fraud_score"))
                country_history[rid].append(r.get("country"))
                hosting_history[rid].append(r.get("hosting"))
                latency_history[rid].append(r.get("latency_ms"))
                muse_history[rid].append(r.get("muse"))
                ytmusic_history[rid].append(r.get("ytmusic"))
                for key in signal_keys:
                    signal_history[rid][key].append(r.get(key))

    finally:
        core.terminate()
        try:
            core.wait(timeout=5)
        except subprocess.TimeoutExpired:
            core.kill()
            core.wait()

    print("Classifying configs...")
    history = _load_egress_history(os.getenv("PREVIOUS_HISTORY"))
    print(f"Egress history: {len(history['exits'])} exits, "
          f"{len(history['asns'])} ASNs carried in")
    geo_by_ip: dict[str, dict[str, Any]] = {}
    try:
        geo_by_ip = _ip_api_geo_lookup([
            ip for ips in ip_history.values() for ip in ips if ip
        ])
    except Exception:
        geo_by_ip = {}
    print(f"Geo consensus source: ip-api rows {len(geo_by_ip)}")
    health = {}
    records_by_id = {r["id"]: r for r in records}
    rejected: dict[str, dict[str, Any]] = {}
    for rid in sorted(ip_history.keys()):
        ips = ip_history[rid]
        if not ips:
            continue

        classification = _classify_dynamic(
            ip_history[rid],
            speed_history[rid],
            fraud_history[rid],
            country_history[rid],
            hosting_history[rid],
            latency_history[rid],
            signal_history.get(rid),
        )

        if classification["subgroup"] == "rejected":
            _record_reject(rejected, records_by_id, rid,
                           f"egress-{classification['type']}")
            continue

        valid_speeds = [s for s in speed_history[rid] if s is not None]
        avg_speed = sum(valid_speeds) / len(valid_speeds) if valid_speeds else 0

        record = next((r for r in records if r["id"] == rid), None)
        if not record:
            continue

        measured_at = datetime.now(timezone.utc).isoformat()
        muse_verdict = _muse_verdict(
            muse_history.get(rid, []), country_history.get(rid, [])
        )
        classification_asns = classification.get("asns") or []
        muse_verdict["signals"] = {
            "geo": _geo_consensus(
                country_history.get(rid, []),
                [
                    (geo_by_ip.get(ip) or {}).get("country")
                    for ip in dict.fromkeys(ip_history[rid])
                ],
                signal_history.get(rid, {}).get("ffraud_country", []),
            ),
            "history": _history_summary(
                history, rid,
                classification_asns[0] if classification_asns else None),
        }
        health[rid] = {
            "scheme": record["scheme"],
            "server": record["server"],
            "server_port": record.get("server_port"),
            "classification": classification,
            "download_mb_s": round(avg_speed, 3),
            "muse": muse_verdict,
            "ytmusic": _ytmusic_verdict(ytmusic_history.get(rid, [])),
            "ip_count": len(ips),
            "ip_history": list(ips),
            "last_ip": ips[-1],
            "unique_ips": ips,
            "ip_family": families_of(ips),
            "primary_country": classification.get("country"),
            "updated_at": measured_at,
            "measured_at": measured_at,
            "stale": False,
        }

    fresh_rows = dict(health)
    pool_ids = {r["id"] for r in records}
    previous = None
    prev_path = os.getenv("PREVIOUS_HEALTH")
    if prev_path:
        try:
            previous = json.loads(Path(prev_path).read_text())
        except (OSError, json.JSONDecodeError):
            previous = None
    if previous:
        health, carried = merge_previous_health(previous, health, pool_ids)
        print(f"Carried {carried} previously-measured rows still in the pool")

    changed = apply_ip_change_flags(health, _previous_last_ips(previous))
    if changed:
        print(f"IP changed since last run: {changed} configs")

    for row in health.values():
        _apply_muse_confidence(row)

    _attach_probe_signals(enriched, health)
    ENRICHED_PATH.write_text(json.dumps(enriched_data, indent=2) + "\n")

    OUTPUT.mkdir(parents=True, exist_ok=True)
    output_path = OUTPUT / "egress-health.json"
    output_path.write_text(json.dumps({
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "configs": health,
    }, indent=2))

    history_doc = _update_egress_history(history, fresh_rows)
    history_path = OUTPUT / "egress-history.json"
    history_path.write_text(json.dumps(history_doc, indent=2))
    print(f"Egress history: {len(history_doc['exits'])} exits, "
          f"{len(history_doc['asns'])} ASNs published")

    prev_rejected_path = os.getenv("PREVIOUS_REJECTED")
    prev_rejected = _load_previous_rejected(prev_rejected_path)
    merged_rejected = merge_rejected(prev_rejected, rejected)
    rejected_path = OUTPUT / "rejected-endpoints.json"
    rejected_path.write_text(json.dumps({
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "endpoints": [merged_rejected[k] for k in sorted(merged_rejected)],
    }, indent=2))

    carried = sum(1 for k in merged_rejected if k not in rejected)
    print(f"Done. Published {len(health)} configs to {output_path}")
    print(f"  Denied: {len(merged_rejected)} endpoints on the denylist "
          f"({len(rejected)} confirmed this run, {carried} carried forward)")

    stable = sum(1 for c in health.values() if c["classification"]["type"] == "stable")
    dyn_country = sum(1 for c in health.values() if c["classification"]["type"] == "dynamic-country")
    dyn_elite = sum(1 for c in health.values() if c["classification"]["type"] == "dynamic-elite")
    print(f"  Stable: {stable}")
    print(f"  Dynamic-country: {dyn_country}")
    print(f"  Dynamic-elite: {dyn_elite}")
    print(f"  Rejected: {len(records) - len(health)}")

    return 0 if health else 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
