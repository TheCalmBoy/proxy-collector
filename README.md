# proxy-collector

Collects public proxy configs, verifies which ones actually work, and publishes them as
ready-to-use subscriptions.

It runs in two places:

- **GitHub Actions** — the pipeline: fetch → probe → geolocate → publish to `gh-pages`.
- **Cloudflare Workers** — serve the subscriptions, wake the pipeline, verify egress.

## Layout

| Path | What it is |
|---|---|
| `main.py`, `tools/` | the pipeline: fetch, probe, classify, publish |
| `tests/`, `run_tests.py` | pipeline tests |
| `.github/workflows/` | the jobs — see [Scheduling](#scheduling) |
| `workers/proxy-chain-subscription/` | the subscription endpoint clients point at |
| `workers/proxy-egress-ip-check/` | measures an exit's public IP and download speed |
| `workers/proxy-pipeline-heartbeat/` | the Worker that wakes the pipeline hourly |
| `CODE_MAP.json` | machine-readable map of the above |
| `docs/INVARIANTS.md` | measured rationale behind the pipeline's rules; code carries no comments |
| `docs/errors.md` | subscription Worker error codes |

Every Worker lives under `workers/<name>/`, with its source in `src/index.js`
and `wrangler.json` pointing `main` at that file. Wrangler bundles each `main`
at deploy time, so generated bundles and source maps are not committed.

## Scheduling

GitHub's free-tier `schedule:` crons stopped firing for this repo on 2026-10-01 and froze
the pipeline. Nothing here relies on `schedule:` any more.

Every hour a Cloudflare cron on `workers/proxy-pipeline-heartbeat/` POSTs a
`repository_dispatch` (`update-now`). It runs on a different platform, so GitHub's
best-effort scheduler cannot skip it. `update.yml` receives that event directly: fetch →
verify → publish to `gh-pages`, then chain `probe-egress.yml` with `gh workflow run`, so
the probe measures the pool that was just published. One beat, one pool, measured once.

The heartbeat's manual HTTP trigger requires a separate `MANUAL_TRIGGER_TOKEN` secret
and an `Authorization: Bearer <token>` header. The scheduled cron dispatch does not use
this manual token.

The cron still ticks every 30 minutes but only the on-the-hour tick dispatches. The
Workers free plan allows 100k requests/day across all Workers, and each pipeline cycle
spends thousands of egress-Worker requests (one per verified config in verify, one per
probed config in the probe's initial round). At a 30-minute beat that reached 75% of
the daily budget by 11:00 UTC on 2026-12-18. Hourly dispatch, egress lookups only for
speed-test survivors, and a trace-based final probe round keep the cycle cost inside
the free plan. Subscription responses without personal entries are publicly cacheable
for 5 minutes and carry a 6-hour profile update interval.

Every workflow is also runnable by hand via `workflow_dispatch`.

## Worker deployments

Merging Worker changes to `main` deploys all three Workers through
`.github/workflows/deploy-workers.yml`. The workflow tests the subscription and heartbeat
Workers first; `workflow_dispatch` can rerun deployment from `main`.

The `cloudflare-production` GitHub Environment must contain the
`CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID` secrets. The deployment workflow pins
`cloudflare/wrangler-action` v3.14.1 to its verified commit SHA. Each deploy sets
`GIT_SHA`, and `GET /version` on the subscription Worker returns it as JSON. The dashboard
footer reads that endpoint when the optional repository variable `WORKER_URL` is set to
the subscription Worker's HTTPS origin (without credentials, path, or query string).
That same variable enables the post-deploy version check.

## Published data (`gh-pages`)

| File | Contents |
|---|---|
| `index.html` | static dashboard with pool size, protocol mix, country labels, and health freshness |
| `all.txt` | every verified proxy URI, annotated |
| `countries/<CC>.txt` | the same, split by endpoint country |
| `all.base64.txt`, `countries/<CC>.base64.txt` | whole-file base64 mirrors of the corresponding plain-text feeds |
| `manifest.json`, `ATTRIBUTION.txt`, `source_map.json` | index, credits, URI → source |
| `enriched-configs.json` | configs with their probe and country metadata |
| `egress-health.json` | measured egress health per exit, refreshed by `probe-egress` |
| `rejected-endpoints.json` | what the probes rejected, and why |

The optional `YT Music reachable` subscription label means the runner reached
the unauthenticated `music.youtube.com` app shell through that exit. It does
not test sign-in, an account, Premium, or playback. Region availability is not
verified: the first 64 KiB from sampled US and Russia exits had the same app
shell marker; `contentRegion` and `hl` differed, but neither sample showed an
unavailable-country message. Any regional message reported by a future probe
would be what the runner's exit received, not a guarantee about the user's location.
The signal is informational and does not affect ranking. Set
`YTMUSIC_PROBE_URL` to override the probe URL; the default is
`https://music.youtube.com/`.

## Subscription endpoint

`GET /sub` on `workers/proxy-chain-subscription`. The format is detected from the
client's User-Agent; override it when detection gets it wrong.

| Query | Default | Meaning |
|---|---|---|
| `format` | from User-Agent | `mihomo`, `sing-box`, `xray`, `links` (`clash` → `mihomo`) |
| `country` | `ALL` | two-letter ISO code, or `ALL` |
| `entry64` | none | base64 proxy URI for an entrypoint; repeatable. A node link, or a `masque://` URI for the mihomo formats |
| `secure=1` | off | keep only exits whose hop is TLS |
| `ech=embed` | off | pin the ECH key into the config instead of leaving it to the client's DNS |
| `protocol` | all supported | comma-separated exit protocols, such as `vless,vmess,hysteria2,tuic,anytls` |
| `exclude` | none | comma-separated country codes to omit, such as `CN,RU`; dynamic exits observed in an excluded country are omitted too |

Successful responses include an `ETag` and honor `If-None-Match`, so clients that
support conditional requests can avoid downloading an unchanged config. The
response is marked private because entrypoint links can contain credentials.
Other headers report pipeline state: `x-health-index` (`fresh` / `aged`),
`x-health-join`, `x-health-age`, and `x-ech-mode`.

**Automatic groups.** Mihomo and sing-box profiles carry three
url-test groups (xray gets equivalent extra balancers), listed in
the root `Proxy` selector before the country groups; `Best` is the
default route target and a group with fewer than two members is
omitted. `Best` and `Fast` hold ten exits each. `Fast` ranks mostly
by log-scaled measured speed (0.80 speed / 0.12 IP cleanliness /
0.08 latency), so top-tier speeds win and cleanliness only rewards.
`Best` is the balanced mix (0.45 cleanliness / 0.40 speed / 0.15
latency) with a 5 MB/s floor, so it is not speed-led and a pristine
but slow exit cannot win it. `Clean` is unlimited: it holds every
exit with a residential connection type, a known median fraud score
of at most 30, and at least 2 MB/s measured speed so it stays
usable, ranked mostly by IP cleanliness (0.80 cleanliness / 0.12
speed / 0.08 latency; cleanliness is inverted median fraud with
residential, proxy/VPN/Tor-flag, and stability adjustments).
Datacenter, unknown-kind, unrated, and higher-fraud exits never
enter `Clean`, however fast. `Best` and `Fast` prefer diversity: at
most 3 of their 10 exits share one ASN and at most 5 share one
measured country, so one provider's bad hour cannot empty the
group. The caps are a preference, not a gate; when too few
candidates survive them, remaining slots fill with the best
remaining exits regardless of caps. Exits with no measured ASN are
uncapped on that axis, and `Clean` has no diversity caps at all.
Exits measured in sanctioned or censored countries (49 codes:
every Freedom on the Net 2025 Not Free country, Partly Free
countries with documented state blocking or shutdowns such as ID,
IN, MY, and SG, and unassessed filtering regimes such as DZ, KW,
and OM; full list and basis in `docs/INVARIANTS.md`, including
cross-border exits observed there) never enter these groups; they
stay in their own country groups. Country groups themselves order exits by the
quality score below, capped at 60 per country.

Ranking reads typical rounds, not best ones. The probe publishes
`median_fraud_score` and `median_speed_mb_s` beside the legacy minimum and
maximum, plus `latency_ms_median`, `latency_ms_p95`, and `jitter_ms`
(p95 minus median) from the rounds that measured latency; the subscription
Worker's speed index likewise carries the median of duplicate endpoint
rows. The quality score combines capped Stage 3 speed, a residential
bonus, median fraud, a log-scale latency term (50 ms scores highest,
1000 ms is neutral, missing latency is exactly neutral so old health rows
are neither rewarded nor punished), and stability penalties for dynamic
exits, multi-country rotation, and an egress IP that changed since the
previous probe. A rotating exit also earns its dynamic subgroup on its
median speed and fraud, so one lucky round cannot promote it.

Health rows carried from an earlier probe remain available for manual selection
for at most 24 hours. They are labeled `Stale health` and are excluded from the
automatic groups; health documents older than 48 hours are ignored.

**Entrypoints and exits.** `entry64` is the hop that gets out of a filtered network; the
Worker chains the feed's exits behind it with `dialer-proxy`. Every exit is rendered once
per entrypoint — `ET1 - <exit>`, `ET2 - <exit>`, and so on — and each variant dials through
its own entrypoint, so one entrypoint can go down without taking the config with it.

A `masque://` entrypoint (Cloudflare WARP over HTTP/2) carries no share-link form, because
mihomo has no masque node scheme; it is a worker-internal shape that renders for
`format=mihomo` only. The other formats return 406 `masque_entry_requires_mihomo_format`.

**Size.** The Mihomo response is streamed, and entrypoint/exit variants are generated on
demand. The Worker does not truncate a valid profile to a fixed output count or byte
budget. Per-country exits are still capped at `COUNTRY_CAP`. Cloudflare still limits
request URLs to 16 KB and each Worker to 128 MB of memory, and the Worker parses the
upstream feed before it starts streaming ([Cloudflare limits](https://developers.cloudflare.com/workers/platform/limits/),
[Workers Streams API](https://developers.cloudflare.com/workers/runtime-apis/streams/)).
Streaming avoids buffering the final YAML body, but it cannot remove the CPU and memory
cost of parsing the feed or guarantee that arbitrarily large source data will finish
within the Worker's runtime limits.

### ECH

An entrypoint whose edge requires ECH leaks the destination name in its ClientHello
unless the client holds Cloudflare's ECH public key. The default leaves that key to the
client's own DNS (`query-server-name`), because mihomo has no `ECHRejectionError`
recovery: a pinned key that later rotates hard-fails with no fallback. `?ech=embed` pins
it anyway, for clients that cannot resolve it themselves — refresh the subscription
every 30–60 minutes if you use it.

## Tests

```bash
python3 run_tests.py                  # all pipeline tests
python3 run_tests.py classify         # only files whose name matches "classify"
node --test workers/proxy-chain-subscription/test/*.test.mjs workers/proxy-pipeline-heartbeat/test/*.test.mjs
bash scripts/check.sh                 # full Python, Worker, and Mihomo baseline
```

The fixed Mihomo renderer fixture is regenerated with:

```bash
node workers/proxy-chain-subscription/scripts/render-mihomo-golden.mjs > workers/proxy-chain-subscription/test/fixtures/mihomo-golden.yaml
```

CI runs `scripts/check.sh` in the `test` job on every push and pull request
(`.github/workflows/test.yml`). Run the Worker tests locally with `node --test` as above.

`CODE_MAP.json` mechanical fields (test lists, source sizes, Worker paths and
limits, workflow set) are regenerated with
`python3 scripts/update_code_map.py`; `--check` exits non-zero on drift and
runs as part of the Python test suite, so update the map in the same change
that adds, removes, or resizes a tracked source or test file.

`workers/proxy-chain-subscription/scripts/verify-chain.sh` is the end-to-end check
against a live Worker: it parses the rendered YAML, starts mihomo on it, fetches through
the chain, and reports the egress country.

```bash
SUB_URL='https://<worker>/sub?format=mihomo&entry64=<base64-uri>' ./scripts/verify-chain.sh
```

## Running the pipeline locally

Needs a DB-IP Lite MMDB named `GeoLite2-Country.mmdb` in the repository root:

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install --require-hashes -r requirements.txt
python main.py
```

`requirements.in` holds the allowed dependency ranges; `requirements.txt` is
the Python 3.13 hash-locked resolution used by CI. Regenerate it after an
intentional dependency update with:

```bash
uv pip compile requirements.in --generate-hashes --python-version 3.13 \
  --output-file requirements.txt
```

Output lands in `output/`. `MMDB_PATH`, `OUTPUT_DIR`, and `IP_API_URL` are overridable by
environment variable.

The DNS prewarm uses an overall deadline of 60 seconds; set
`ENDPOINT_PREWARM_TIMEOUT_SECONDS` to tune it. Before publishing, the workflow compares
the verified pool with the previous published pool and refuses a result below 50% by
default. Set the repository variable `PUBLISH_MIN_POOL_FRACTION` to change that floor,
or use the `workflow_dispatch` input `force` for an intentional smaller pool.

## How a proxy is classified

The country is the country of the resolved endpoint IP according to DB-IP Lite. It is
not a guarantee about the egress IP a website will see after connecting through the
proxy.

`DC` means ip-api reported `hosting=true`, `RES` means `hosting=false`; a failed lookup
stays `UNKNOWN` rather than being forced into either class. There is deliberately no
country allow-list — every country present in the data gets its own file.

## Upstream sources

Feeds are kept only on measured yield — `main.py` records the numbers behind each
addition and removal, including the ones that were dropped again.

- `0xRadikal/Free-v2ray-Configs` — `verified/configs.txt`; the only feed that has consistently earned its bandwidth
- `hamedcode/port-based-v2ray-configs` — `sub/ss.txt` only; its vless/vmess/trojan files were dropped
- ~~`patterniha/Free-Configs`~~ — dropped 2026-10-16: 0/278 twice, the second time on the repaired tester; its pinned edge is TCP-dead from Iran and its SNI names are dropped at the TLS handshake
- `iampedii/whitedns-sub` — `base64.txt`, added 2026-10-16; 145 candidates → 22 survived (15.17%) on the repaired tester, up from 5.96% before the TLS/transport fixes
