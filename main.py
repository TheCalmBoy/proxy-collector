from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import os
import re
import time
import urllib.parse
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import geoip2.database
import requests
from requests.adapters import HTTPAdapter
from tools.endpoint_safety import resolve_public_endpoint
from tools.proxy_uri import parse_endpoint, safe_b64decode
from tools.source_retries import source_retry_policy


DEFAULT_SOURCE_URLS = (
    "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/verified/configs.txt",
    "https://raw.githubusercontent.com/hamedcode/port-based-v2ray-configs/main/sub/ss.txt",
    "https://raw.githubusercontent.com/iampedii/whitedns-sub/main/base64.txt",
)
SOURCE_URLS = tuple(
    url.strip()
    for url in os.getenv("SOURCE_URLS", ",".join(DEFAULT_SOURCE_URLS)).split(",")
    if url.strip()
) or DEFAULT_SOURCE_URLS
SOURCE_URL = os.getenv("SOURCE_URL", DEFAULT_SOURCE_URLS[0])


def source_label(url: str) -> str:
    try:
        parsed = urllib.parse.urlsplit(url)
        if not parsed.scheme or not parsed.hostname:
            return "<invalid source URL>"
        host = parsed.hostname
        if parsed.port:
            host = f"{host}:{parsed.port}"
        path = parsed.path or "/"
        return f"{parsed.scheme}://{host}{path}"
    except ValueError:
        return "<invalid source URL>"
IP_API_URL = os.getenv("IP_API_URL", "http://ip-api.com/batch")
IP_API_PROXY_URL = os.getenv("IP_API_PROXY_URL", "").strip()
IP_API_PROXY_POOL = os.getenv("IP_API_PROXY_POOL", "").strip()
MMDB_PATH = os.getenv("MMDB_PATH", "GeoLite2-Country.mmdb")
OUTPUT_DIR = Path(os.getenv("OUTPUT_DIR", "output"))
IP_API_BATCH_SIZE = 100
DEFAULT_IP_API_FIELDS = "status,countryCode,isp,org,as,asname"
HTTP_TIMEOUT = 30
DNS_WARMUP_WORKERS = 32
USER_AGENT = "proxy-collector/1.0 (+https://github.com/TheCalmBoy/proxy-collector)"


def decode_base64_feed(text: str) -> str:
    looks_like_plain = sum(1 for line in text.splitlines() if "://" in line)
    looks_like_b64 = text.strip() and not re.search(r"[^A-Za-z0-9+/_=\-\s]", text)
    if looks_like_b64 and looks_like_plain == 0:
        try:
            return safe_b64decode(text).decode("utf-8", "replace")
        except Exception:
            return text
    return text


def is_public_ip(value: str) -> bool:
    try:
        return ipaddress.ip_address(value).is_global
    except ValueError:
        return False


_DNS_CACHE: dict[str, str | None] = {}


def resolve_host(host: str) -> str | None:
    if host in _DNS_CACHE:
        return _DNS_CACHE[host]

    resolved = _resolve_host_uncached(host)
    _DNS_CACHE[host] = resolved
    return resolved


def prewarm_dns(hosts: list[str], workers: int = DNS_WARMUP_WORKERS) -> int:
    pending = []
    seen: set[str] = set()
    for host in hosts:
        if host in _DNS_CACHE or host in seen:
            continue
        seen.add(host)
        pending.append(host)

    if not pending:
        return 0

    started = time.monotonic()
    workers = max(1, min(workers, len(pending)))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        list(pool.map(resolve_host, pending))

    elapsed = time.monotonic() - started
    print(
        f"DNS pre-warm resolved {len(pending)} distinct hosts "
        f"across {workers} threads in {elapsed:.1f}s."
    )
    return len(pending)


def _resolve_host_uncached(host: str) -> str | None:
    if not host or len(host) > 253 or not host.isascii():
        return None
    if any(len(label) > 63 for label in host.split(".")):
        return None

    return resolve_public_endpoint(host)


def fetch_source_configs(
    session: requests.Session,
) -> tuple[list[str], dict[str, str]]:
    lines: list[str] = []
    seen: set[str] = set()
    provenance: dict[str, str] = {}
    for url in SOURCE_URLS:
        try:
            response = session.get(url, timeout=HTTP_TIMEOUT)
            response.raise_for_status()
        except requests.RequestException as error:
            print(f"Source unavailable, skipping: {source_label(url)} ({type(error).__name__})")
            continue

        added = 0
        for raw_line in decode_base64_feed(response.text).splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or line in seen:
                continue
            seen.add(line)
            lines.append(line)
            provenance[line] = source_label(url)
            added += 1
        print(f"  {added:>6} new  {source_label(url)}")

    if not lines:
        raise RuntimeError("No upstream source returned any configs")
    return lines, provenance


def fetch_previous_verified(session: requests.Session) -> list[str]:
    url = os.getenv("PREVIOUS_VERIFIED_URL", "").strip()
    if not url:
        return []

    print(f"Re-seeding from previous verified output: {source_label(url)}")
    try:
        response = session.get(url, timeout=HTTP_TIMEOUT)
        response.raise_for_status()
    except requests.RequestException as error:
        print(f"Previous verified output unavailable ({type(error).__name__}); continuing without it.")
        return []

    text = decode_base64_feed(response.text)

    lines: list[str] = []
    seen: set[str] = set()
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "://" not in line:
            continue
        if line in seen:
            continue
        seen.add(line)
        lines.append(line)

    print(f"Loaded {len(lines)} configs from the previous verified output.")
    return lines


def geoip_country(reader: geoip2.database.Reader, ip: str) -> str | None:
    try:
        result = reader.country(ip)
        return result.country.iso_code
    except Exception:
        return None


def build_ip_api_session(base: requests.Session) -> requests.Session:
    if not IP_API_PROXY_URL:
        return base

    parsed = urllib.parse.urlsplit(IP_API_PROXY_URL)
    if not parsed.scheme or not parsed.hostname:
        print(f"  IP_API_PROXY_URL is not a usable proxy URL; using direct route")
        return base

    session = requests.Session()
    session.headers.update(dict(base.headers))
    session.proxies.update(
        {
            "http": IP_API_PROXY_URL,
            "https": IP_API_PROXY_URL,
        }
    )
    print(f"  ip-api lookups routed via proxy {parsed.scheme}://{parsed.hostname}:{parsed.port or ''}")

    if IP_API_PROXY_POOL:
        _attach_pool_rotation(session, IP_API_PROXY_POOL)
    return session


def _attach_pool_rotation(
    session: requests.Session,
    api_url: str,
) -> None:
    base = api_url.rstrip("/")
    control = requests.Session()
    try:
        listing = control.get(f"{base}/proxies/pool", timeout=HTTP_TIMEOUT)
        members = listing.json().get("all", [])
    except Exception as exc:
        print(f"  pool rotation disabled: {exc}")
        return
    if len(members) < 2:
        print("  pool rotation needs at least 2 members; disabled")
        return

    state = {"i": 0}
    original_post = session.post

    def rotating_post(*args: object, **kwargs: object):
        member = members[state["i"] % len(members)]
        state["i"] += 1
        try:
            control.put(
                f"{base}/proxies/pool",
                json={"name": member},
                timeout=HTTP_TIMEOUT,
            )
        except Exception:
            pass
        return original_post(*args, **kwargs)

    session.post = rotating_post  # type: ignore[method-assign]
    print(f"  round-robin across {len(members)} pool members via {base}")


def query_ip_api(
    session: requests.Session,
    ips: list[str],
) -> dict[str, dict[str, Any]]:
    results: dict[str, dict[str, Any]] = {}

    fields = default_ip_api_fields()

    for start in range(0, len(ips), IP_API_BATCH_SIZE):
        chunk = ips[start : start + IP_API_BATCH_SIZE]
        payload = [{"query": ip, "fields": fields} for ip in chunk]

        print(
            f"ip-api batch {start // IP_API_BATCH_SIZE + 1} "
            f"({len(chunk)} IPs)..."
        )

        try:
            response = session.post(
                IP_API_URL,
                json=payload,
                timeout=HTTP_TIMEOUT,
            )
        except requests.RequestException as exc:
            print(f"  request failed: {exc}")
            for ip in chunk:
                results[ip] = {"status": "error", "message": str(exc)}
            continue

        remaining_raw = response.headers.get("X-Rl")
        reset_raw = response.headers.get("X-Ttl")

        try:
            remaining = int(remaining_raw) if remaining_raw is not None else None
        except ValueError:
            remaining = None
        try:
            reset_seconds = int(reset_raw) if reset_raw is not None else 60
        except ValueError:
            reset_seconds = 60

        if response.status_code == 429:
            sleep_for = max(reset_seconds, 1) + 1
            print(f"  rate limited; sleeping {sleep_for}s")
            time.sleep(sleep_for)
            try:
                response = session.post(
                    IP_API_URL,
                    json=payload,
                    timeout=HTTP_TIMEOUT,
                )
            except requests.RequestException as exc:
                print(f"  retry failed: {exc}")
                for ip in chunk:
                    results[ip] = {"status": "error", "message": str(exc)}
                continue

        if response.status_code != 200:
            print(f"  HTTP {response.status_code}; preserving UNKNOWN classification")
            for ip in chunk:
                results[ip] = {
                    "status": "error",
                    "message": f"HTTP {response.status_code}",
                }
        else:
            try:
                batch_results = response.json()
            except ValueError:
                batch_results = []

            if isinstance(batch_results, list):
                for item in batch_results:
                    if isinstance(item, dict) and item.get("query"):
                        results[str(item["query"])] = item

            failed = [
                item
                for item in batch_results
                if isinstance(item, dict) and item.get("status") != "success"
            ]
            if failed:
                sample = failed[0]
                print(
                    f"  {len(failed)}/{len(chunk)} lookups failed: "
                    f"status={sample.get('status')!r} "
                    f"message={str(sample.get('message'))[:120]!r} "
                    f"query={sample.get('query')!r}"
                )
            else:
                print(f"  {len(chunk)}/{len(chunk)} lookups succeeded")
            for ip in chunk:
                results.setdefault(ip, {"status": "error", "message": "missing result"})

        if remaining == 0 and start + IP_API_BATCH_SIZE < len(ips):
            sleep_for = max(reset_seconds, 1) + 1
            print(f"  rate window exhausted; sleeping {sleep_for}s")
            time.sleep(sleep_for)

    return results


def sanitize_label(value: str, fallback: str = "UNKNOWN", max_len: int = 20) -> str:
    value = value.upper().strip()
    value = re.sub(r"[^A-Z0-9]+", "-", value).strip("-")
    return (value[:max_len] or fallback)


def as_label(result: dict[str, Any]) -> str:
    as_field = str(result.get("as") or "")
    match = re.search(r"\bAS\d+\b", as_field, flags=re.IGNORECASE)
    if match:
        return match.group(0).upper()

    asname = str(result.get("asname") or "")
    if asname:
        return sanitize_label(asname, max_len=16)

    isp = str(result.get("isp") or "")
    return sanitize_label(isp, max_len=16)


HOSTING_HINTS = (
    "amazon", "aws", "google", "microsoft", "azure", "digitalocean", "linode",
    "vultr", "ovh", "hetzner", "cloudflare", "contabo", "leaseweb", "hosting",
    "datacenter", "data center", "server", "cloud", "colocation", "hetzner",
    "scaleway", "oracle", "alibaba", "tencent", "equinix", "leaseweb",
)


def default_ip_api_fields() -> str:
    return os.getenv("IP_API_FIELDS", f"query,{DEFAULT_IP_API_FIELDS}")


def classify(result: dict[str, Any]) -> str:
    if result.get("status") != "success":
        return "UNKNOWN"
    hosting = result.get("hosting")
    if hosting is True:
        return "DC"
    if hosting is False:
        return "RES"
    blob = " ".join(
        str(result.get(k) or "")
        for k in ("isp", "org", "asname", "as")
    ).lower()
    if any(hint in blob for hint in HOSTING_HINTS):
        return "DC"
    if blob.strip():
        return "RES"
    return "UNKNOWN"


def stable_id(uri: str) -> str:
    return hashlib.sha256(uri.encode("utf-8")).hexdigest()[:12].upper()


def annotate_uri(uri: str, country: str | None, api_result: dict[str, Any] | None) -> str:
    base = uri.split("#", 1)[0]
    country_tag = sanitize_label(country or "ZZ", fallback="ZZ", max_len=2)
    result = api_result or {}
    kind = classify(result)
    network = as_label(result)
    return f"{base}#{country_tag}-{kind}-{network}-{stable_id(base)}"


def write_text_and_b64(path: Path, lines: list[str]) -> None:
    text = "\n".join(lines)
    if lines:
        text += "\n"

    path.write_text(text, encoding="utf-8")
    encoded = base64.b64encode(text.encode("utf-8")).decode("ascii")
    b64_path = path.with_name(f"{path.stem}.base64{path.suffix}")
    b64_path.write_text(encoded + ("\n" if encoded else ""), encoding="utf-8")


def build_outputs(records: list[dict[str, Any]], stats: dict[str, Any]) -> None:
    output_started = time.monotonic()
    countries_dir = OUTPUT_DIR / "countries"
    countries_dir.mkdir(parents=True, exist_ok=True)

    grouped: defaultdict[str, list[str]] = defaultdict(list)
    all_lines: list[str] = []

    seen_base: set[str] = set()
    per_source_published: Counter[str] = Counter()
    per_source_candidates: Counter[str] = Counter()
    for record in records:
        uri = record["uri"]
        base = uri.split("#", 1)[0]
        per_source_candidates[record.get("source", "unknown")] += 1
        if base in seen_base:
            continue
        seen_base.add(base)
        per_source_published[record.get("source", "unknown")] += 1

        annotated = record["annotated_uri"]
        country = record["country"] or "ZZ"
        bucket = country if country != "ZZ" else "unknown"
        grouped[bucket].append(annotated)
        all_lines.append(annotated)

    all_lines.sort()
    for lines in grouped.values():
        lines.sort()

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    write_text_and_b64(OUTPUT_DIR / "all.txt", all_lines)

    for country, lines in sorted(grouped.items()):
        write_text_and_b64(countries_dir / f"{country}.txt", lines)

    country_counts = {country: len(lines) for country, lines in sorted(grouped.items())}
    stats["country_counts"] = country_counts
    stats["output_entries"] = len(all_lines)

    stats["per_source"] = {
        source: {
            "candidates": per_source_candidates[source],
            "after_dedup": per_source_published[source],
            "overlap": per_source_candidates[source] - per_source_published[source],
        }
        for source in sorted(per_source_published | per_source_candidates)
    }

    stats.setdefault("durations_seconds", {})["build_outputs_before_manifest"] = round(
        time.monotonic() - output_started, 3
    )
    manifest = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "source": source_label(SOURCE_URL),
        "sources": [source_label(url) for url in SOURCE_URLS],
        "geoip_database": "DB-IP Lite IP to Country MMDB",
        "geoip_license": "CC BY 4.0 (attribution: https://db-ip.com)",
        "ip_classification": "ip-api.com batch (hosting -> DC/RES)",
        "stats": stats,
        "files": {
            "all": "all.txt",
            "all_base64": "all.base64.txt",
            "countries": "countries/",
        },
    }

    (OUTPUT_DIR / "source_map.json").write_text(
        json.dumps(
            {record["uri"].split("#", 1)[0]: record.get("source", "unknown") for record in records},
            indent=0,
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
    )

    (OUTPUT_DIR / "manifest.json").write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    (OUTPUT_DIR / "ATTRIBUTION.txt").write_text(
        "This dataset uses DB-IP Lite IP geolocation data.\n"
        "Licensed under CC BY 4.0.\n"
        "Attribution: https://db-ip.com\n",
        encoding="utf-8",
    )

    print(f"Wrote {len(all_lines)} unique annotated entries to {OUTPUT_DIR}/")
    print("Countries:")
    for country, count in country_counts.items():
        print(f"  {country}: {count}")


def main() -> None:
    run_started = time.monotonic()
    session = requests.Session()
    session.headers.update({"User-Agent": USER_AGENT})
    source_retries = source_retry_policy()
    adapter = HTTPAdapter(max_retries=source_retries, pool_connections=16, pool_maxsize=16)
    session.mount("https://", adapter)
    session.mount("http://", adapter)

    if not Path(MMDB_PATH).exists():
        raise FileNotFoundError(
            f"GeoIP database not found: {MMDB_PATH}. "
            "The GitHub Actions workflow should download DB-IP Lite before running main.py."
        )

    stage_started = time.monotonic()
    upstream_lines, line_sources = fetch_source_configs(session)
    carryover_lines = fetch_previous_verified(session)
    fetch_seconds = time.monotonic() - stage_started
    print(f"Loaded {len(upstream_lines)} unique config lines from the source.")

    def base_of(line: str) -> str:
        return line.split("#", 1)[0]

    source_lines: list[str] = []
    seen_bases: set[str] = set()
    CARRYOVER_LABEL = "carry-over"
    base_sources: dict[str, str] = {}
    for line in upstream_lines + carryover_lines:
        key = base_of(line)
        if key in seen_bases:
            continue
        seen_bases.add(key)
        source_lines.append(line)
        base_sources.setdefault(key, line_sources.get(line, CARRYOVER_LABEL))

    carryover_only = sum(1 for label in base_sources.values() if label == CARRYOVER_LABEL)
    print(
        f"Union: {len(source_lines)} configs "
        f"({len(upstream_lines)} upstream, {carryover_only} contributed only by carry-over); "
        f"all {len(source_lines)} will be re-verified from scratch."
    )

    stage_started = time.monotonic()
    endpoints = [parse_endpoint(line) for line in source_lines]
    distinct_hosts = {host for _, host in endpoints if host}
    print(f"Collected {len(distinct_hosts)} distinct hosts from {len(source_lines)} lines.")
    prewarm_dns(sorted(distinct_hosts))
    dns_seconds = time.monotonic() - stage_started

    stats: dict[str, Any] = {
        "source_entries": len(source_lines),
        "upstream_entries": len(upstream_lines),
        "carryover_entries": len(carryover_lines),
        "parsed_entries": 0,
        "unresolved_entries": 0,
        "unsupported_entries": 0,
        "unique_ips": 0,
        "ip_api_success": 0,
        "ip_api_failed": 0,
        "protocols": {},
        "classifications": {},
    }

    stage_started = time.monotonic()
    records: list[dict[str, Any]] = []
    protocol_counter: Counter[str] = Counter()
    ip_to_records: defaultdict[str, list[int]] = defaultdict(list)

    with geoip2.database.Reader(MMDB_PATH) as reader:
        for uri, (scheme, host) in zip(source_lines, endpoints):
            if not scheme or not host:
                stats["unsupported_entries"] += 1
                continue

            protocol_counter[scheme] += 1
            ip = resolve_host(host)
            country = geoip_country(reader, ip) if ip else None

            record = {
                "uri": uri,
                "scheme": scheme,
                "host": host,
                "ip": ip,
                "country": country,
                "source": base_sources.get(base_of(uri), CARRYOVER_LABEL),
            }
            records.append(record)
            stats["parsed_entries"] += 1

            if not ip or not country:
                stats["unresolved_entries"] += 1
            if ip:
                ip_to_records[ip].append(len(records) - 1)

    unique_ips = sorted(ip_to_records)
    stats["unique_ips"] = len(unique_ips)
    parse_geoip_seconds = time.monotonic() - stage_started

    print(f"Parsed {stats['parsed_entries']} entries; {len(unique_ips)} unique public IPs.")
    print("Querying hosting/ISP metadata...")
    stage_started = time.monotonic()
    api_results = query_ip_api(build_ip_api_session(session), unique_ips)

    classifications: Counter[str] = Counter()
    for record in records:
        result = api_results.get(record["ip"], {}) if record["ip"] else {}
        record["api"] = result
        record["annotated_uri"] = annotate_uri(
            record["uri"],
            record["country"],
            result,
        )

        status = result.get("status")
        if status == "success":
            stats["ip_api_success"] += 1
        else:
            stats["ip_api_failed"] += 1

        classifications[classify(result)] += 1

    stats["protocols"] = dict(sorted(protocol_counter.items()))
    stats["classifications"] = dict(sorted(classifications.items()))
    stats["durations_seconds"] = {
        "fetch_sources": round(fetch_seconds, 3),
        "parse_and_dns": round(dns_seconds, 3),
        "parse_and_geoip": round(parse_geoip_seconds, 3),
        "ip_api_and_annotation": round(time.monotonic() - stage_started, 3),
        "before_output": round(time.monotonic() - run_started, 3),
    }

    build_outputs(records, stats)


if __name__ == "__main__":
    main()
