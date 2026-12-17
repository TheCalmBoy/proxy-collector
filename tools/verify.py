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
import ssl
import struct
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Awaitable

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.endpoint_safety import prewarm_public_endpoints, resolve_public_endpoint
from tools.proxy_uri import UnsupportedConfig, parse_proxy_uri

SOURCE_URL = os.getenv(
    "SOURCE_URL",
    "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/verified/configs.txt",
)
WORKER_URL = os.environ.get("WORKER_URL", "").rstrip("/")
WORKER_TOKEN = os.environ.get("WORKER_TOKEN", "")
SING_BOX = os.getenv("SING_BOX", "sing-box")
OUTPUT = Path(os.getenv("VERIFY_OUTPUT", "verify-output"))

REJECTED_ENDPOINTS_PATH = OUTPUT / "rejected-endpoints.json"
REJECTED_ENDPOINTS_TTL_HOURS = float(
    os.getenv("VERIFY_REJECTED_TTL_HOURS", "48")
)


def load_rejected_endpoints(
    path: Path | None = None,
    now: datetime | None = None,
    ttl_hours: float = REJECTED_ENDPOINTS_TTL_HOURS,
) -> set[tuple[str, int]]:
    path = path or REJECTED_ENDPOINTS_PATH
    now = now or datetime.now(timezone.utc)
    if not path.exists():
        return set()
    try:
        doc = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        return set()
    entries = doc.get("endpoints") if isinstance(doc, dict) else doc
    if not isinstance(entries, list):
        return set()
    out: set[tuple[str, int]] = set()
    for e in entries:
        if not isinstance(e, dict):
            continue
        server = e.get("server")
        port = e.get("server_port")
        if not isinstance(server, str) or not server:
            continue
        try:
            port = int(port)
        except (TypeError, ValueError):
            continue
        stamp = e.get("rejected_at")
        if isinstance(stamp, str):
            try:
                ts = datetime.fromisoformat(stamp)
            except ValueError:
                ts = None
            if ts is not None:
                if ts.tzinfo is None:
                    ts = ts.replace(tzinfo=timezone.utc)
                if (now - ts).total_seconds() > ttl_hours * 3600:
                    continue
        out.add((server, port))
    return out


def filter_rejected_endpoints(
    config: dict,
    records: list[dict[str, Any]],
    rejected: set[tuple[str, int]],
) -> tuple[dict, list[dict[str, Any]]]:
    if not rejected:
        return config, records

    def endpoint_key(record: dict[str, Any]) -> tuple[str, int] | None:
        server = record.get("server")
        port = record.get("server_port")
        if not isinstance(server, str) or not server:
            return None
        try:
            port = int(port)
        except (TypeError, ValueError):
            return None
        return (server, port)

    kept: list[dict[str, Any]] = []
    dropped = 0
    for record in records:
        if endpoint_key(record) in rejected:
            dropped += 1
            continue
        kept.append(record)

    if dropped:
        print(f"Reject-filter: {dropped}/{len(records)} configs skipped (denylist)")
        kept_ids = {record["id"] for record in kept}
        config = dict(config)
        config["inbounds"] = [
            ib for ib in config["inbounds"]
            if ib["tag"].removeprefix("in-") in kept_ids
        ]
        config["outbounds"] = [
            ob for ob in config["outbounds"]
            if ob["tag"] == config.get("route", {}).get("final")
            or ob["tag"].removeprefix("proxy-") in kept_ids
        ]
        config["route"] = dict(config["route"])
        config["route"]["rules"] = [
            rule for rule in config["route"]["rules"]
            if rule["inbound"][0].removeprefix("in-") in kept_ids
        ]
    return config, kept


def _sibling_source_map() -> Path | None:
    if SOURCE_URL.startswith("file://"):
        return Path(SOURCE_URL[len("file://"):]).parent / "source_map.json"
    return None
TCP_CONCURRENCY = max(1, int(os.getenv("VERIFY_TCP_CONCURRENCY", "750")))
HTTPS_CONCURRENCY = max(1, int(os.getenv("VERIFY_HTTPS_CONCURRENCY", "100")))
VERIFY_LIMIT = max(0, int(os.getenv("VERIFY_LIMIT", "0")))
SPEED_TEST_BYTES = 5_000_000
MIN_SPEED_MB_S = float(os.getenv("VERIFY_MIN_SPEED_MB_S", "1.0"))
SPEED_MAX_TIME = int(os.getenv("VERIFY_MAX_TIME", "30"))
TCP_TIMEOUT = 1.5
HTTPS_TIMEOUT = float(os.getenv("VERIFY_HTTPS_TIMEOUT", "8.0"))
PACKET_TEST_COUNT = 20
UDP_TEST_TIMEOUT = float(os.getenv("VERIFY_UDP_TIMEOUT", "6.0"))
PACKET_TEST_ROUND_DELAY = float(os.getenv("VERIFY_ROUND_DELAY", "0.5"))
DEAD_WEIGHT_MIN_CANDIDATES = int(os.getenv("VERIFY_DEAD_WEIGHT_MIN_CANDIDATES", "1000"))


def _source_yield_rows(per_source: dict[str, dict[str, int]]) -> list[str]:
    dead_weight: list[tuple[str, dict[str, int]]] = []
    for label, counts in per_source.items():
        cands = counts["candidates"]
        counts["survival_rate"] = round(100.0 * counts["survived"] / cands, 2) if cands else 0.0
        if counts["survived"] == 0 and cands >= DEAD_WEIGHT_MIN_CANDIDATES:
            dead_weight.append((label, counts))

    rows = [
        f"  source yield: {counts['survival_rate']:6.2f}%  "
        f"{counts['survived']:5d}/{counts['candidates']:<6d} {label.rsplit('/', 1)[-1][:60]}"
        for label, counts in sorted(per_source.items(), key=lambda kv: kv[1]["survival_rate"])
    ]
    for label, counts in dead_weight:
        rows.append(
            f"WARNING: source contributed 0 survivors from {counts['candidates']} candidates "
            f"({counts['candidates']} of them): {label}"
        )
    return rows

PACKET_TEST_MIN_SUCCESS_RATE = 0.90
TCP_MIN_SUCCESS_RATE = 0.95
HTTPS_MIN_SUCCESS_RATE = 0.90
UDP_MIN_SUCCESS_RATE = 0.50
SPEED_CONCURRENCY = max(1, int(os.getenv("VERIFY_SPEED_CONCURRENCY", "40")))
HTTPS_TEST_URL = os.getenv(
    "VERIFY_HTTPS_URL", "https://www.gstatic.com/generate_204"
)


async def _under(semaphore: asyncio.Semaphore | None, probe: Any) -> Any:
    if semaphore is None:
        return await probe()
    async with semaphore:
        return await probe()


async def _tcp_reliability(record: dict[str, Any], semaphore: asyncio.Semaphore | None) -> float:
    successes = 0
    required = int(math.ceil(TCP_MIN_SUCCESS_RATE * PACKET_TEST_COUNT))
    for index in range(PACKET_TEST_COUNT):
        if index:
            await asyncio.sleep(PACKET_TEST_ROUND_DELAY)
        try:
            ok, _ = await _under(
                semaphore,
                lambda: _socks5_connect(record["port"], "1.1.1.1", 443, TCP_TIMEOUT),
            )
        except Exception:
            ok = False
        successes += 1 if ok else 0
        if successes + (PACKET_TEST_COUNT - index - 1) < required:
            break
    return successes / PACKET_TEST_COUNT


async def _https_reliability(
    record: dict[str, Any], semaphore: asyncio.Semaphore | None
) -> float:
    rate = await _https_rounds(record, semaphore)
    if rate < HTTPS_MIN_SUCCESS_RATE and rate > 0:
        retried = await _https_rounds(record, semaphore)
        if retried > rate:
            return retried
    return rate


async def _https_rounds(
    record: dict[str, Any], semaphore: asyncio.Semaphore | None
) -> float:
    successes = 0
    required = int(math.ceil(HTTPS_MIN_SUCCESS_RATE * PACKET_TEST_COUNT))
    for index in range(PACKET_TEST_COUNT):
        if index:
            await asyncio.sleep(PACKET_TEST_ROUND_DELAY)
        try:
            ok, _ = await _under(
                semaphore,
                lambda: _https_request(record["port"], HTTPS_TEST_URL, HTTPS_TIMEOUT),
            )
        except Exception:
            ok = False
        successes += 1 if ok else 0
        if successes + (PACKET_TEST_COUNT - index - 1) < required:
            break
    return successes / PACKET_TEST_COUNT


def https_failure_summary(results: list[float], threshold: float) -> str:
    if not results:
        return "no results"
    if any(rate >= threshold for rate in results):
        return "some passed"
    return (
        f"all {len(results)} below {threshold:.0%}; "
        f"best={max(results):.2f} mean={sum(results) / len(results):.2f} "
        f"zeros={sum(1 for r in results if r == 0)}"
    )


UDP_TEST_HOST = os.getenv("VERIFY_UDP_TEST_HOST", "1.1.1.1")
UDP_TEST_PORT = int(os.getenv("VERIFY_UDP_TEST_PORT", "53"))

EPHEMERAL_PORT_FLOOR = int(os.getenv("VERIFY_EPHEMERAL_PORT_FLOOR", "32768"))
INBOUND_PORT_BASE = int(os.getenv("VERIFY_INBOUND_PORT_BASE", "15000"))

INBOUND_PORT_CANDIDATES = (
    int(os.getenv("VERIFY_INBOUND_PORT_BASE", "15000")),
    20000, 25000, 12000, 8000, 6000,
)


def _ephemeral_bounds() -> tuple[int, int]:
    try:
        lo, hi = Path("/proc/sys/net/ipv4/ip_local_port_range").read_text().split()
        return int(lo), int(hi)
    except (OSError, ValueError):
        return 32768, 60999


def _probe_range_free(base: int, count: int) -> tuple[bool, int]:
    held: list[socket.socket] = []
    try:
        for port in range(base, base + count):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            held.append(s)
            s.bind(("127.0.0.1", port))
        return True, -1
    except OSError:
        blocked = held[-1].getsockname()[1] if held else base
        return False, blocked
    finally:
        for s in held:
            s.close()


def _pick_inbound_base(count: int) -> int:
    lo, _ = _ephemeral_bounds()
    fallback: int | None = None
    tried: list[str] = []
    for base in INBOUND_PORT_CANDIDATES:
        if base + count - 1 >= lo:
            tried.append(f"{base}+{count} overlaps ephemeral floor {lo}")
            continue
        if fallback is None:
            fallback = base
        free, blocked = _probe_range_free(base, count)
        if free:
            if tried:
                print(f"inbound port base {base} chosen; skipped {tried}",
                      file=sys.stderr)
            return base
        tried.append(f"{base}+{count} blocked at port {blocked}")
    chosen = fallback if fallback is not None else INBOUND_PORT_CANDIDATES[0]
    print(
        f"WARNING: no fully-free inbound port range for {count} configs; "
        f"using {chosen} anyway. Probes: {tried}. If sing-box reports "
        f"'address already in use', a local service holds a port in that "
        f"range.",
        file=sys.stderr,
    )
    return chosen

class _ProbeTimeout(Exception):

    def __init__(self, label: str) -> None:
        super().__init__(label)
        self.label = label


UDP_FAILURE_REASONS: dict[str, int] = {}


async def _udp_associate_probe(
    proxy_port: int, timeout: float
) -> tuple[bool, float | str | None]:
    async def step(label: str, awaitable: Awaitable[Any]) -> Any:
        try:
            return await asyncio.wait_for(awaitable, timeout=timeout)
        except asyncio.TimeoutError:
            raise _ProbeTimeout(label) from None

    start = time.perf_counter()
    try:
        reader, writer = await step(
            "connect", asyncio.open_connection("127.0.0.1", proxy_port)
        )
    except (OSError, _ProbeTimeout) as exc:
        return False, f"no SOCKS inbound on 127.0.0.1:{proxy_port} ({type(exc).__name__})"

    sock: socket.socket | None = None
    try:
        writer.write(b"\x05\x01\x00")
        await writer.drain()
        version, method = await step("greeting", reader.readexactly(2))
        if version != 5 or method != 0:
            return False, f"not SOCKS5 (VER={version} METHOD={method})"

        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setblocking(False)
        client_port = sock.getsockname()[1]

        writer.write(
            b"\x05\x03\x00\x01"
            + socket.inet_aton("0.0.0.0")
            + struct.pack("!H", client_port)
            + b"\x00\x00"
        )
        await writer.drain()
        header = await step("associate reply", reader.readexactly(4))
        if header[0] != 5 or header[1] != 0:
            return False, f"UDP ASSOCIATE refused (REP={header[1]})"
        atyp = header[3]
        if atyp == 1:
            relay_host = socket.inet_ntoa(
                await step("relay address", reader.readexactly(4))
            )
        elif atyp == 4:
            raw = await step("relay address", reader.readexactly(16))
            relay_host = socket.inet_ntop(socket.AF_INET6, raw)
        else:
            length = (await step("relay length", reader.readexactly(1)))[0]
            relay_host = (
                await step("relay address", reader.readexactly(length))
            ).decode(errors="replace")
        relay_port = struct.unpack(
            "!H", await step("relay port", reader.readexactly(2))
        )[0]

        if not relay_host or relay_host == "0.0.0.0":
            relay_host = "127.0.0.1"
        if relay_port == 0:
            return False, "associate returned no relay port"

        request = (
            b"\x00\x00"
            + b"\x00"
            + b"\x01"
            + socket.inet_aton(UDP_TEST_HOST)
            + struct.pack("!H", UDP_TEST_PORT)
            + _dns_query()
        )
        ok, reason = await _datagram_round_trip(
            request, (relay_host, relay_port), timeout, sock
        )
        if not ok:
            return False, f"datagram: {reason}"
        return True, (time.perf_counter() - start) * 1000
    except _ProbeTimeout as exc:
        return False, f"timed out during {exc.label}"
    except (OSError, asyncio.TimeoutError, struct.error, IndexError) as exc:
        return False, f"probe aborted: {exc.__class__.__name__}"
    finally:
        writer.close()
        if sock is not None:
            sock.close()


def _dns_query() -> bytes:
    header = struct.pack("!HHHHHH", 0xABCD, 0x0100, 1, 0, 0, 0)
    question = b"".join(
        bytes([len(label)]) + label for label in b"example.com".split(b".")
    ) + b"\x00"
    return header + question + struct.pack("!HH", 1, 1)


async def _datagram_round_trip(
    request: bytes,
    addr: tuple[str, int],
    timeout: float,
    sock: socket.socket | None = None,
) -> tuple[bool, str]:
    loop = asyncio.get_running_loop()
    owned = sock is None
    if sock is None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setblocking(False)
    try:
        try:
            await asyncio.wait_for(
                loop.sock_sendto(sock, request, addr), timeout=timeout
            )
        except asyncio.TimeoutError:
            return False, "send to relay timed out"
        except OSError as exc:
            return False, f"relay send failed: {exc.__class__.__name__}"
        try:
            await asyncio.wait_for(loop.sock_recvfrom(sock, 2048), timeout=timeout)
        except asyncio.TimeoutError:
            return False, f"relay accepted the datagram, no reply in {timeout}s"
        except OSError as exc:
            return False, f"relay receive failed: {exc.__class__.__name__}"
        return True, "reply received"
    finally:
        if owned:
            sock.close()


async def _udp_reliability(
    record: dict[str, Any], semaphore: asyncio.Semaphore | None
) -> float:
    successes = 0
    for index in range(PACKET_TEST_COUNT):
        if index:
            await asyncio.sleep(PACKET_TEST_ROUND_DELAY)
        try:
            ok, detail = await _under(
                semaphore,
                lambda: _udp_associate_probe(record["port"], UDP_TEST_TIMEOUT),
            )
        except Exception as exc:
            ok, detail = False, f"probe raised {exc.__class__.__name__}"
        if ok:
            successes += 1
        else:
            reason = detail if isinstance(detail, str) else "unknown"
            tally = UDP_FAILURE_REASONS.get(reason, 0) + 1
            UDP_FAILURE_REASONS[reason] = tally
    return successes / PACKET_TEST_COUNT


async def _read_socks5_greeting(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
) -> bytes:
    writer.write(b"\x05\x01\x00")
    await writer.drain()
    version, method = await asyncio.wait_for(reader.readexactly(2), timeout=1.5)
    if version != 5:
        raise OSError("invalid_socks5_greeting")
    if method != 0:
        raise OSError("socks5_no_auth_not_selected")
    return b"\x05\x00"


async def _socks5_connect(
    proxy_port: int,
    destination_host: str,
    destination_port: int,
    timeout: float,
) -> tuple[bool, bytes | None]:
    writer: asyncio.StreamWriter | None = None
    try:
        async def exchange() -> bytes:
            nonlocal writer
            reader, writer = await asyncio.open_connection("127.0.0.1", proxy_port)
            await _read_socks5_greeting(reader, writer)
            host = destination_host.encode("idna")
            request = b"\x05\x01\x00\x03" + bytes([len(host)]) + host + struct.pack("!H", destination_port)
            writer.write(request)
            await writer.drain()
            version, reply, _reserved, address_type = await asyncio.wait_for(reader.readexactly(4), timeout=1.5)
            if version != 5 or reply != 0:
                raise OSError(f"socks5_reply_{reply}")
            if address_type == 1:
                await reader.readexactly(4)
            elif address_type == 4:
                await reader.readexactly(16)
            elif address_type == 3:
                length = (await reader.readexactly(1))[0]
                await reader.readexactly(length)
            else:
                raise OSError("socks5_invalid_bound_address")
            await reader.readexactly(2)
            return b"\x05\x00"

        return True, await asyncio.wait_for(exchange(), timeout=timeout)
    except Exception:
        return False, None
    finally:
        if writer is not None:
            writer.close()


async def _tcp_connect(host: str, port: int, timeout: float) -> tuple[bool, float | None]:
    start = time.perf_counter()
    try:
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port),
            timeout=timeout
        )
        latency_ms = (time.perf_counter() - start) * 1000
        writer.close()
        return True, latency_ms
    except Exception:
        return False, None


async def _udp_ping(host: str, port: int, timeout: float) -> tuple[bool, float | None]:
    start = time.perf_counter()
    loop = asyncio.get_running_loop()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setblocking(False)
    try:
        await asyncio.wait_for(loop.sock_sendto(sock, b"\x00", (host, port)), timeout)
        await asyncio.wait_for(loop.sock_recvfrom(sock, 1024), timeout)
    except (OSError, asyncio.TimeoutError):
        return False, None
    finally:
        sock.close()
    return True, (time.perf_counter() - start) * 1000


async def _https_request(proxy_port: int, url: str, timeout: float) -> tuple[bool, float | None]:
    start = time.perf_counter()
    if os.getenv("VERIFY_DEBUG_HTTPS"):
        try:
            return await _https_request_inner(proxy_port, url, timeout, start)
        except Exception as exc:
            print(f"HTTPS_DEBUG {url} -> {type(exc).__name__}: {exc}", file=sys.stderr)
            return False, None
    return await _https_request_inner(proxy_port, url, timeout, start)


async def _https_request_inner(
    proxy_port: int,
    url: str,
    timeout: float,
    start: float,
) -> tuple[bool, float | None]:
    reader: asyncio.StreamReader | None = None
    writer: asyncio.StreamWriter | None = None
    try:
        parsed = urllib.parse.urlsplit(url)
        port = parsed.port or 443
        host = parsed.hostname
        if not host or parsed.scheme != "https":
            return False, None

        async def exchange() -> None:
            nonlocal reader, writer
            reader, writer = await asyncio.open_connection("127.0.0.1", proxy_port)
            await _read_socks5_greeting(reader, writer)
            encoded_host = host.encode("idna")
            writer.write(
                b"\x05\x01\x00\x03"
                + bytes([len(encoded_host)])
                + encoded_host
                + struct.pack("!H", port)
            )
            await writer.drain()
            version, reply, _reserved, address_type = await reader.readexactly(4)
            if version != 5 or reply != 0:
                raise OSError(f"socks5_reply_{reply}")
            if address_type == 1:
                await reader.readexactly(4)
            elif address_type == 4:
                await reader.readexactly(16)
            elif address_type == 3:
                length = (await reader.readexactly(1))[0]
                await reader.readexactly(length)
            else:
                raise OSError("socks5_invalid_bound_address")
            await reader.readexactly(2)

            ssl_context = ssl.create_default_context()
            await writer.start_tls(
                ssl_context,
                server_hostname=host,
                ssl_handshake_timeout=timeout,
            )
            path = parsed.path or "/"
            if parsed.query:
                path += "?" + parsed.query
            writer.write(
                f"GET {path} HTTP/1.1\r\nHost: {host}\r\n"
                "User-Agent: proxy-collector/1.0\r\nConnection: close\r\n\r\n".encode()
            )
            await writer.drain()
            status_line = await reader.readline()
            if not status_line.startswith(b"HTTP/1.1 2") and not status_line.startswith(b"HTTP/1.0 2"):
                raise OSError(f"https_non_2xx:{status_line.decode(errors='replace').strip()}")

        await asyncio.wait_for(exchange(), timeout=timeout)
        return True, (time.perf_counter() - start) * 1000
    except Exception as exc:
        if os.getenv("VERIFY_DEBUG_HTTPS"):
            print(f"HTTPS_DEBUG {url} -> {type(exc).__name__}: {exc}", file=sys.stderr)
        return False, None
    finally:
        if writer is not None:
            writer.close()


async def _speed_test(record: dict[str, Any], worker_url: str, token: str, semaphore: asyncio.Semaphore) -> dict[str, Any]:
    result: dict[str, Any] = {
        "ip": None,
        "country": None,
        "latency_ms": None,
        "download_mb_s": None,
        "speed_ok": False,
        "ok": False,
    }

    ip_task = asyncio.create_task(_egress_ip(record, worker_url, token))
    config_lines = [
        f'proxy = "socks5h://127.0.0.1:{record["port"]}"',
        f'url = "https://speed.cloudflare.com/__down?bytes={SPEED_TEST_BYTES}"',
        "silent",
        "show-error",
        "fail",
        "connect-timeout = 10",
        f"max-time = {SPEED_MAX_TIME}",
        'output = "/dev/null"',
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

    _, marker, metric = stdout.partition(b"\n__SPEED_METRICS__")
    if marker and process.returncode == 0:
        try:
            downloaded_size, starttransfer, total = map(float, metric.decode().strip().split())
            result["latency_ms"] = round(starttransfer * 1000, 1)
            if total > starttransfer:
                result["download_mb_s"] = downloaded_size / 1_000_000 / (total - starttransfer)
        except (UnicodeDecodeError, ValueError):
            pass

    egress = await ip_task
    if egress.get("error"):
        result["error"] = egress["error"]
    elif result["download_mb_s"] is None:
        result["error"] = "no_speed_data"
    elif result["download_mb_s"] < MIN_SPEED_MB_S:
        result["error"] = "speed_below_threshold"
    else:
        result["ok"] = True
        result["error"] = None
    result["speed_ok"] = result["ok"]
    result["ip"] = egress.get("ip")
    result["country"] = egress.get("country")
    return result


async def _egress_ip(record: dict[str, Any], worker_url: str, token: str) -> dict[str, Any]:
    config_lines = [
        f'proxy = "socks5h://127.0.0.1:{record["port"]}"',
        f'url = "{worker_url}/ip"',
        f'header = "Authorization: Bearer {token}"',
        "silent",
        "show-error",
        "fail",
        "connect-timeout = 10",
        "max-time = 15",
    ]
    process = await asyncio.create_subprocess_exec(
        "curl", "--config", "-",
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, _ = await process.communicate(("\n".join(config_lines) + "\n").encode())
    if process.returncode != 0:
        return {"ip": None, "country": None, "error": f"curl_exit_{process.returncode}"}
    try:
        payload = json.loads(stdout.decode())
    except (UnicodeDecodeError, ValueError):
        return {"ip": None, "country": None, "error": "invalid_worker_response"}
    return {
        "ip": payload.get("ip"),
        "country": (payload.get("cloudflare") or {}).get("country"),
        "error": None,
    }


def _tag(uri: str) -> str:
    return hashlib.sha256(uri.encode()).hexdigest()[:24].upper()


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

        identifier = _tag(uri)
        inbound_tag = f"in-{identifier}"
        outbound_tag = f"proxy-{identifier}"
        port = base_port + len(records)
        inbound = {"type": "socks", "tag": inbound_tag, "listen": "127.0.0.1", "listen_port": port}
        outbound["tag"] = outbound_tag

        rule = {"outbound": outbound_tag, "inbound": [inbound_tag]}
        inbounds.append(inbound)
        outbounds.append(outbound)
        rules.append(rule)
        records.append({
            "id": identifier,
            "scheme": outbound["type"],
            "server": original_server,
            "server_port": outbound["server_port"],
            "port": port,
            "uri": uri,
        })
        stats["supported"] += 1

    if inbounds:
        ports = [i["listen_port"] for i in inbounds]
        if len(set(ports)) != len(ports):
            raise RuntimeError("duplicate inbound listen_port in generated config")
        lo, hi = _ephemeral_bounds()
        if max(ports) >= lo:
            raise RuntimeError(
                f"inbound ports {min(ports)}-{max(ports)} overlap the kernel "
                f"ephemeral range {lo}-{hi}"
            )

    config = {
        "log": {"level": "warn"},
        "inbounds": inbounds,
        "outbounds": outbounds + [{"type": "direct", "tag": "direct"}],
        "route": {"rules": rules, "final": "direct"},
    }
    return config, records, {**stats, **{f"skip_{k}": v for k, v in sorted(reasons.items())}}


def dedupe_endpoints(
    config: dict[str, Any], records: list[dict[str, Any]]
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    seen: set[tuple[str, int]] = set()
    kept: list[dict[str, Any]] = []
    for record in records:
        key = (record["server"], record["server_port"])
        if key in seen:
            continue
        seen.add(key)
        kept.append(record)

    if len(kept) < len(records):
        print(f"Dedup: {len(records)} configs -> {len(kept)} unique endpoints")
        kept_ids = {record["id"] for record in kept}
        config = dict(config)
        config["inbounds"] = [
            ib for ib in config["inbounds"]
            if ib["tag"].removeprefix("in-") in kept_ids
        ]
        config["outbounds"] = [
            ob for ob in config["outbounds"]
            if ob["tag"] == config["route"]["final"]
            or ob["tag"].removeprefix("proxy-") in kept_ids
        ]
        config["route"] = dict(config["route"])
        config["route"]["rules"] = [
            rule for rule in config["route"]["rules"]
            if rule["inbound"][0].removeprefix("in-") in kept_ids
        ]
    return config, kept


def _drop_offending_outbounds(config: dict, stderr_text: str) -> list[str]:
    indices = sorted(
        {int(m) for m in re.findall(r"outbounds?\[(\d+)\]", stderr_text)}, reverse=True
    )
    outbounds = list(config.get("outbounds") or [])
    final_tag = (config.get("route") or {}).get("final")
    dropped: list[str] = []
    for index in indices:
        if not 0 <= index < len(outbounds):
            continue
        tag = str(outbounds[index].get("tag") or "")
        if not tag.startswith("proxy-") or tag == final_tag:
            continue
        dropped.append(tag.removeprefix("proxy-"))
        outbounds.pop(index)
    if not dropped:
        return []

    gone_out = {f"proxy-{cid}" for cid in dropped}
    gone_in = {f"in-{cid}" for cid in dropped}
    config["outbounds"] = outbounds
    config["inbounds"] = [
        ib for ib in config.get("inbounds") or [] if ib.get("tag") not in gone_in
    ]
    route = dict(config.get("route") or {})
    route["rules"] = [
        rule for rule in route.get("rules") or []
        if not (set(rule.get("inbound") or []) & gone_in)
    ]
    config["route"] = route
    return dropped


async def _run_sing_box(config: dict) -> asyncio.subprocess.Process:
    config_path = Path("/tmp/verify-sing-box.json")

    for _ in range(25):
        config_path.write_text(json.dumps(config, separators=(",", ":")))
        checked = await asyncio.create_subprocess_exec(
            SING_BOX, "check", "-c", str(config_path),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        _, check_err = await checked.communicate()
        if checked.returncode == 0:
            break
        text = check_err.decode(errors="replace")
        dropped = _drop_offending_outbounds(config, text)
        if not dropped:
            print("sing-box rejected the config:", file=sys.stderr)
            print(text[-2000:], file=sys.stderr)
            raise RuntimeError("sing-box check failed")
        shown = ", ".join(sorted(dropped)[:5])
        more = f" (+{len(dropped) - 5} more)" if len(dropped) > 5 else ""
        print(f"sing-box check: dropped {len(dropped)} unbuildable config(s): {shown}{more}", file=sys.stderr)
    else:
        raise RuntimeError("sing-box check failed: offenders still present after 25 drops")

    proc = await asyncio.create_subprocess_exec(
        SING_BOX, "run", "-c", str(config_path),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    await asyncio.sleep(3)
    if proc.returncode is not None:
        stdout, stderr = await proc.communicate()
        print(f"sing-box failed to start (exit {proc.returncode}):", file=sys.stderr)
        if stdout.strip():
            print("--- stdout ---", file=sys.stderr)
            print(stdout.decode()[-2000:], file=sys.stderr)
        if stderr.strip():
            print("--- stderr ---", file=sys.stderr)
            print(stderr.decode()[-2000:], file=sys.stderr)
        if not stdout.strip() and not stderr.strip():
            print(
                "both streams empty: sing-box died before its logger opened. "
                "Usually a process/socket resource limit at this config count, "
                "not a malformed config (that would fail the check above).",
                file=sys.stderr,
            )
        raise RuntimeError(f"sing-box exited with code {proc.returncode}")
    return proc


def limit_verification(
    config: dict[str, Any],
    records: list[dict[str, Any]],
    stats: dict[str, int],
    limit: int,
) -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, int]]:
    if limit <= 0 or len(records) <= limit:
        return config, records, stats

    kept_tags = {record["id"] for record in records[:limit]}
    limited = records[:limit]
    return {
        "log": config["log"],
        "inbounds": [
            inbound
            for inbound in config["inbounds"]
            if inbound["tag"].removeprefix("in-") in kept_tags
        ],
        "outbounds": [
            outbound
            for outbound in config["outbounds"]
            if outbound["tag"] == "direct" or outbound["tag"].removeprefix("proxy-") in kept_tags
        ],
        "route": {
            "rules": [
                rule
                for rule in config["route"]["rules"]
                if rule["inbound"][0].removeprefix("in-") in kept_tags
            ],
            "final": config["route"]["final"],
        },
    }, limited, {**stats, "input": len(limited)}


async def main() -> int:
    worker_url = os.environ.get("WORKER_URL", "").rstrip("/")
    worker_token = os.environ.get("WORKER_TOKEN", "")
    if not worker_url or not worker_token:
        print("Set WORKER_URL and WORKER_TOKEN", file=sys.stderr)
        return 2
    if not worker_url.startswith("https://"):
        print("WORKER_URL must be an HTTPS URL.", file=sys.stderr)
        return 2

    print("Fetching candidate configs...")
    try:
        req = urllib.request.Request(SOURCE_URL, headers={"accept": "text/plain"})
        body = urllib.request.urlopen(req, timeout=30).read().decode()
    except Exception as exc:
        print(f"Failed to fetch source: {exc}", file=sys.stderr)
        return 1

    uris: list[str] = []
    seen: set[str] = set()
    for line in body.splitlines():
        uri = line.strip()
        if uri and uri not in seen:
            seen.add(uri)
            uris.append(uri)
    if not uris:
        print("No configs from source", file=sys.stderr)
        return 1
    print(f"Fetched {len(uris)} unique configs")

    config, records, stats = build_sing_box_config(uris)
    config, records, stats = limit_verification(config, records, stats, VERIFY_LIMIT)
    if not records:
        print("No supported configs", file=sys.stderr)
        return 1

    config, records = dedupe_endpoints(config, records)

    rejected = load_rejected_endpoints()
    config, records = filter_rejected_endpoints(config, records, rejected)
    if not records:
        print("All supported configs are on the rejected-endpoints denylist; "
              "nothing to verify this run. The denylist has a 48h TTL, so "
              "endpoints will age out and be re-tested on a later run.",
              file=sys.stderr)
        return 0

    print(f"Starting sing-box with {len(records)} configs...")
    sing_box_proc = await _run_sing_box(config)

    try:
        stage_started = time.monotonic()

        def _mark(label: str) -> None:
            nonlocal stage_started
            now = time.monotonic()
            print(f"[{now - stage_started:7.1f}s] {label}")
            stage_started = now

        tcp_semaphore = asyncio.Semaphore(TCP_CONCURRENCY)
        https_semaphore = asyncio.Semaphore(HTTPS_CONCURRENCY)
        speed_semaphore = asyncio.Semaphore(SPEED_CONCURRENCY)

        _mark(f"Stage 1: TCP x{PACKET_TEST_COUNT} ({len(records)} configs)...")

        tcp_results = await asyncio.gather(*[
            _tcp_reliability(r, tcp_semaphore) for r in records
        ])
        tcp_survivors = [
            r for r, rate in zip(records, tcp_results)
            if rate >= TCP_MIN_SUCCESS_RATE
        ]
        print(
            f"Stage 1 passed: {len(tcp_survivors)}/{len(records)} "
            f"(>={TCP_MIN_SUCCESS_RATE:.0%})"
        )
        if not tcp_survivors:
            print("No configs passed TCP", file=sys.stderr)
            return 1

        _mark(f"Stage 2: UDP x{PACKET_TEST_COUNT} ({len(tcp_survivors)} configs)...")
        _mark(f"Stage 3: {SPEED_TEST_BYTES // 1_000_000}MB download ({len(tcp_survivors)} configs)...")
        udp_task = asyncio.ensure_future(asyncio.gather(*[
            _udp_reliability(r, tcp_semaphore) for r in tcp_survivors
        ]))
        speed_task = asyncio.ensure_future(asyncio.gather(*[
            _speed_test(r, worker_url, worker_token, speed_semaphore) for r in tcp_survivors
        ]))
        udp_results, speed_results = await asyncio.gather(udp_task, speed_task)

        udp_flags = dict(zip((r["id"] for r in tcp_survivors), udp_results))
        udp_yes = sum(1 for v in udp_flags.values() if v >= UDP_MIN_SUCCESS_RATE)
        print(f"Stage 2: UDP capable: {udp_yes}/{len(tcp_survivors)} (not a filter)")
        if UDP_FAILURE_REASONS:
            ranked = sorted(
                UDP_FAILURE_REASONS.items(), key=lambda kv: -kv[1]
            )
            print("Stage 2: why UDP failed:")
            for reason, count in ranked:
                print(f"  {count:>6}  {reason}")

        speed_by_id = {r["id"]: res for r, res in zip(tcp_survivors, speed_results)}
        speed_survivors = [r for r in tcp_survivors if speed_by_id[r["id"]].get("speed_ok")]
        print(
            f"Stage 3 passed: {len(speed_survivors)}/{len(tcp_survivors)} "
            f"(>={MIN_SPEED_MB_S * 1000:.0f} KB/s)"
        )
        speed_reasons: dict[str, int] = {}
        for r in tcp_survivors:
            if speed_by_id[r["id"]].get("speed_ok"):
                continue
            rec = speed_by_id[r["id"]]
            reason = rec.get("error") or "no_speed_data"
            speed_reasons[reason] = speed_reasons.get(reason, 0) + 1
        if sum(speed_reasons.values()):
            print(f"Stage 3: why {sum(speed_reasons.values())} download(s) failed:")
            for reason, count in sorted(speed_reasons.items(), key=lambda kv: -kv[1]):
                print(f"  {count:>6}  {reason}")
        if not speed_survivors:
            print("No configs passed the download test", file=sys.stderr)
            return 1

        _mark(f"Stage 4: HTTPS x{PACKET_TEST_COUNT} ({len(speed_survivors)} configs)...")
        https_results = await asyncio.gather(*[
            _https_reliability(r, https_semaphore) for r in speed_survivors
        ])
        tcp_rate_by_id = dict(zip((r["id"] for r in tcp_survivors), tcp_results))
        udp_by_id = udp_flags
        enriched = []
        for r, https_rate in zip(speed_survivors, https_results):
            speed = speed_by_id[r["id"]]
            enriched.append({
                "id": r["id"],
                "scheme": r["scheme"],
                "server": r["server"],
                "server_port": r["server_port"],
                "uri": r["uri"],
                "country": speed.get("country"),
                "stages": {
                    "tcp": {
                        "attempts": PACKET_TEST_COUNT,
                        "success_rate": round(tcp_rate_by_id[r["id"]], 3),
                        "passed": tcp_rate_by_id[r["id"]] >= TCP_MIN_SUCCESS_RATE,
                    },
                    "udp": {
                        "attempts": PACKET_TEST_COUNT,
                        "success_rate": round(udp_by_id[r["id"]], 3),
                        "supports_udp": udp_by_id[r["id"]] >= UDP_MIN_SUCCESS_RATE,
                    },
                    "download": {
                        "speed_mb_s": speed.get("download_mb_s"),
                        "latency_ms": speed.get("latency_ms"),
                        "passed": speed.get("speed_ok"),
                    },
                    "https": {
                        "attempts": PACKET_TEST_COUNT,
                        "success_rate": round(https_rate, 3),
                        "passed": https_rate >= HTTPS_MIN_SUCCESS_RATE,
                    },
                },
                "updated_at": datetime.now(timezone.utc).isoformat(),
            })

        survivors = [c for c in enriched if c["stages"]["https"]["passed"]]
        print(
            f"Stage 4 passed: {len(survivors)}/{len(speed_survivors)} "
            f"(>={HTTPS_MIN_SUCCESS_RATE:.0%})"
        )
        if not survivors:
            print(
                f"HTTPS stage produced no survivors: "
                f"{https_failure_summary(https_results, HTTPS_MIN_SUCCESS_RATE)}",
                file=sys.stderr,
            )

        OUTPUT.mkdir(parents=True, exist_ok=True)
        output_path = OUTPUT / "enriched-configs.json"
        source_map: dict[str, str] = {}
        source_map_path = _sibling_source_map()
        if source_map_path is not None and source_map_path.exists():
            try:
                source_map = json.loads(source_map_path.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, OSError):
                source_map = {}
        per_source: dict[str, dict[str, int]] = {}
        for survivor in survivors:
            label = source_map.get(survivor["uri"].split("#", 1)[0], "unattributed")
            entry = per_source.setdefault(label, {"candidates": 0, "survived": 0})
            entry["survived"] += 1
        for base, label in source_map.items():
            per_source.setdefault(label, {"candidates": 0, "survived": 0})["candidates"] += 1

        for row in _source_yield_rows(per_source):
            print(row, file=sys.stderr)

        output_path.write_text(json.dumps({
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "configs": survivors,
            "stats": {
                "input": stats["input"],
                "supported": stats["supported"],
                "stage1_tcp_passed": len(tcp_survivors),
                "udp_capable": udp_yes,
                "stage3_download_passed": len(speed_survivors),
                "stage4_https_passed": len(survivors),
                "per_source": per_source,
            }
        }, indent=2))
        _mark(f"Done. Enriched configs: {len(survivors)}")
        print(f"Saved to {output_path}")

    finally:
        if sing_box_proc.returncode is None:
            sing_box_proc.terminate()
            try:
                await asyncio.wait_for(sing_box_proc.wait(), timeout=5)
            except asyncio.TimeoutError:
                sing_box_proc.kill()
                await sing_box_proc.wait()

    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
