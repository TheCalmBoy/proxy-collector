#!/usr/bin/env python3

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import random
import re
import socket
import subprocess
import sys
import time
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


def _muse_classify(
    *,
    returncode: int,
    http_status: int,
    final_host: str,
    final_path: str,
    body: str,
    body_limit_reached: bool,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "http_status": http_status or None,
        "final_host": final_host or None,
        "final_path": final_path or None,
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
        f"%{{stderr}}\\n__{marker_name}_META__%{{url_effective}}\\t%{{http_code}}",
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
    raw_url, separator, raw_status = metadata.partition("\t")
    if not separator:
        return {"status": "unknown", "error": "invalid_curl_metadata"}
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
    )


async def _ytmusic_probe(proxy_port: int) -> dict[str, Any]:
    return await _bounded_page_probe(
        proxy_port, YTMUSIC_PROBE_URL, "YTMUSIC", _ytmusic_classify,
        YTMUSIC_MAX_BODY_BYTES,
    )


async def _muse_probe(proxy_port: int) -> dict[str, Any]:
    return await _bounded_page_probe(
        proxy_port, MUSE_PROBE_URL, "MUSE", _muse_classify, MUSE_MAX_BODY_BYTES
    )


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
            latency_ms = round(starttransfer * 1000, 1)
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
            muse = await _muse_probe(record["port"])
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

    return {
        "ok": ok,
        "id": record["id"],
        "ip": result.get("ip"),
        "country": (result.get("cloudflare") or {}).get("country"),
        "colo": (result.get("cloudflare") or {}).get("colo"),
        "fraud_score": (result.get("ffraud") or {}).get("fraud_score"),
        "risk": (result.get("ffraud") or {}).get("risk"),
        "proxy": (result.get("ffraud") or {}).get("proxy"),
        "vpn": (result.get("ffraud") or {}).get("vpn"),
        "tor": (result.get("ffraud") or {}).get("tor"),
        "hosting": (result.get("ffraud") or {}).get("hosting"),
        "connection_type": (result.get("ffraud") or {}).get("connection_type"),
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
    verdict = {
        "status": status,
        "rounds": len(answered),
        "http_status": decisive.get("http_status"),
        "final_host": decisive.get("final_host"),
        "final_path": decisive.get("final_path"),
        "reason": reason,
    }
    return _muse_gate(verdict, countries)


def _muse_summary(row: dict[str, Any] | None) -> dict[str, Any]:
    muse = row.get("muse") if isinstance(row, dict) else None
    if not isinstance(muse, dict) or muse.get("status") not in {
        "accessible", "blocked", "unknown"
    }:
        return _muse_verdict([])
    verdict = {
        "status": muse["status"],
        "rounds": muse.get("rounds") if isinstance(muse.get("rounds"), int) else 0,
        "http_status": muse.get("http_status"),
        "final_host": muse.get("final_host"),
        "final_path": muse.get("final_path"),
        "reason": muse.get("reason") or muse.get("error"),
    }
    return _muse_gate(verdict, _muse_country_evidence(row))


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


def _classify_dynamic(ip_history: list[str], speed_history: list[float | None], fraud_scores: list[int | None], countries: list[str | None], hosting_history: list[bool | None] | None = None, latency_history: list[float | None] | None = None) -> dict[str, Any]:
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
        first = await asyncio.gather(*(_speed_test(r, worker_url, worker_token, semaphore) for r in records))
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

    finally:
        core.terminate()
        try:
            core.wait(timeout=5)
        except subprocess.TimeoutExpired:
            core.kill()
            core.wait()

    print("Classifying configs...")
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
        health[rid] = {
            "scheme": record["scheme"],
            "server": record["server"],
            "server_port": record.get("server_port"),
            "classification": classification,
            "download_mb_s": round(avg_speed, 3),
            "muse": _muse_verdict(
                muse_history.get(rid, []), country_history.get(rid, [])
            ),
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

    _attach_probe_signals(enriched, health)
    ENRICHED_PATH.write_text(json.dumps(enriched_data, indent=2) + "\n")

    OUTPUT.mkdir(parents=True, exist_ok=True)
    output_path = OUTPUT / "egress-health.json"
    output_path.write_text(json.dumps({
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "configs": health,
    }, indent=2))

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
