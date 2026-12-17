#!/usr/bin/env python3

from __future__ import annotations

import argparse
import json
import sys
import urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import verify  # noqa: E402

PROBE_URL = "http://www.gstatic.com/generate_204"


def build(pool: list[dict], listen_port: int) -> dict:
    for rec in pool:
        rec["outbound"]["tag"] = rec["tag"]

    outbounds = [rec["outbound"] for rec in pool]
    outbounds.append(
        {
            "type": "selector",
            "tag": "pool",
            "outbounds": [rec["tag"] for rec in pool],
            "default": pool[0]["tag"],
            "interrupt_exist_connections": False,
        }
    )

    return {
        "log": {"level": "warn", "timestamp": True},
        "inbounds": [
            {
                "type": "socks",
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "listen_port": listen_port,
            },
            {
                "type": "mixed",
                "tag": "api-in",
                "listen": "127.0.0.1",
                "listen_port": listen_port + 1,
            },
        ],
        "outbounds": outbounds,
        "experimental": {
            "clash_api": {
                "external_controller": f"127.0.0.1:{listen_port + 2}",
            }
        },
        "route": {"final": "pool", "auto_detect_interface": True},
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("verified", help="file of Phase 2 survivor URIs")
    ap.add_argument("out", help="sing-box config to write")
    ap.add_argument(
        "--count",
        type=int,
        default=8,
        help="pool size; 0 disables the pool and writes no config",
    )
    ap.add_argument("--port", type=int, default=11080)
    args = ap.parse_args()

    if args.count <= 0:
        print("pool disabled (--count 0); no config written")
        return 0

    pool: list[dict] = []
    seen: set[str] = set()
    for line in Path(args.verified).read_text().splitlines():
        uri = line.split("#", 1)[0].strip()
        if not uri or uri in seen:
            continue
        seen.add(uri)
        try:
            outbound = verify.parse_proxy_uri(uri)
        except Exception as exc:
            print(f"skip: {exc}", file=sys.stderr)
            continue
        if not outbound:
            continue
        pool.append({"tag": f"p{len(pool)}", "outbound": outbound})
        if len(pool) >= args.count:
            break

    if not pool:
        print("no usable configs", file=sys.stderr)
        return 1

    Path(args.out).write_text(json.dumps(build(pool, args.port), indent=2))
    schemes: dict[str, int] = {}
    for rec in pool:
        name = str(rec["outbound"].get("type", "?"))
        schemes[name] = schemes.get(name, 0) + 1
    print(f"pool={len(pool)} schemes={schemes}")
    print(f"socks5://127.0.0.1:{args.port}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
