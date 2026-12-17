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
| `workers/proxy-pipeline-heartbeat/` | the Worker that wakes the pipeline every 30 min |
| `CODE_MAP.json` | machine-readable map of the above |
| `docs/INVARIANTS.md` | measured rationale behind the pipeline's rules; code carries no comments |
| `docs/errors.md` | subscription Worker error codes |

Every Worker lives under `workers/<name>/`, with its source in `src/index.js`
and `wrangler.json` pointing `main` at that file. Wrangler bundles each `main`
at deploy time, so generated bundles and source maps are not committed.

## Scheduling

GitHub's free-tier `schedule:` crons stopped firing for this repo on 2026-10-01 and froze
the pipeline. Nothing here relies on `schedule:` any more.

Every 30 minutes a Cloudflare cron on `workers/proxy-pipeline-heartbeat/` POSTs a
`repository_dispatch` (`update-now`). It runs on a different platform, so GitHub's
best-effort scheduler cannot skip it. `update.yml` receives that event directly: fetch →
verify → publish to `gh-pages`, then chain `probe-egress.yml` with `gh workflow run`, so
the probe measures the pool that was just published. One beat, one pool, measured once.

The heartbeat's manual HTTP trigger requires a separate `MANUAL_TRIGGER_TOKEN` secret
and an `Authorization: Bearer <token>` header. The scheduled cron dispatch does not use
this manual token.

The beat is 30 minutes rather than 15 because a full chain is update (~6.5 min median,
12.5 max) plus probe (~5.2 min). At a 15-minute beat the next tick landed mid-chain, the
update queued on its concurrency group instead of running, and its chained probe landed
~6 min after the previous probe with no new pool in between.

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
| `index.html` | static dashboard with pool size, protocol mix, country labels, health freshness, and per-exit Muse verdict, confidence, auth, geo consensus, and reason with status filter and confidence sort |
| `all.txt` | every verified proxy URI, annotated |
| `countries/<CC>.txt` | the same, split by endpoint country |
| `all.base64.txt`, `countries/<CC>.base64.txt` | whole-file base64 mirrors of the corresponding plain-text feeds |
| `manifest.json`, `ATTRIBUTION.txt`, `source_map.json` | index, credits, URI → source |
| `enriched-configs.json` | configs with their probe and country metadata |
| `egress-health.json` | measured egress health per exit, refreshed by `probe-egress` |
| `rejected-endpoints.json` | what the probes rejected, and why |
| `egress-history.json` | decayed per-exit and per-ASN probe history across cycles |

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

The `Muse ✓` label means two things together: an unauthenticated request
to muse.ai from the pipeline runner, through that exit, landed on a
muse.ai page carrying the Muse app/landing signature, and every country
the exit was measured in is on the Muse supported-country list. Landing
reachability alone is not enough, because the muse.ai homepage and sign-in
form load from almost anywhere; the region block appears only after
sign-in, as a waitlist screen saying Muse isn't available in your country
or region yet. An exit that reaches muse.ai from an unsupported country is
therefore `Muse ✗` with reason `region_unsupported` in the health data, as
is an exit Muse explicitly refused: a 401/403, a challenge page, a
waitlist page, or an unavailable-region page. No label means the probe was
inconclusive, including a reachable exit with no measured country
evidence. Even `Muse ✓` does not prove Muse will work with a subscriber's
account, client session, or network; account-region and IP-reputation
checks after sign-in cannot be probed unauthenticated. HTTP 429 is treated
as rate-limited and unknown because probe volume or shared exits can cause
it; transport failures, server errors, and unrecognised pages are also
unknown rather than evidence of an IP block. Set `MUSE_PROBE_URL` to
override the probe URL; the default is `https://muse.ai/`.

The supported-country list is the launch list as of 2026-12-17: US, CA,
MX, BR, GB, the 27 EU member states, CH, NO, IS, LI, JP, KR, TW, HK, SG,
AU, NZ, AE, SA, QA, KW, OM, and BH. India is excluded by default because
its launch was iPhone/WhatsApp-first and web eligibility is unconfirmed.
Set `MUSE_SUPPORTED_COUNTRIES` to a comma-separated list of ISO country
codes to replace the default set; an empty or invalid value falls back to
the default. In production the probe workflow reads it from the
`MUSE_SUPPORTED_COUNTRIES` GitHub Actions variable, so when Muse expands
to new regions the list updates without a code change: set the repository
variable (Settings → Secrets and variables → Actions → Variables) to the
full comma-separated supported set, including the new codes, and the next
probe cycle applies it; clearing the variable restores the built-in
default. The built-in list was last verified against the launch list on
2026-12-17, with India excluded until muse.ai web eligibility there is
confirmed; adding `IN` to the variable is the switch if that changes.
The Muse verdict is information only: it no longer gates or ranks the
automatic groups, because an unauthenticated probe cannot observe the
post-sign-in region check and the verdict was near-constant across
exits.

Beside the verdict, health and enriched rows carry `muse.confidence`, an
integer 0-100 layered confidence score with a component breakdown in
`muse.signals`. It is an explainable inference score, not a probability and
not signed-in proof: account-region and reputation checks after sign-in
remain unobservable unauthenticated. Components sum to 100 before caps:
eligibility/geo 35 (reachable plus supported-country evidence, with full
marks only when Cloudflare, ip-api, and ffraud country evidence agree),
reputation 30 (median fraud, residential versus datacenter, proxy/VPN/Tor
flag fractions, risk), reachability 20 (muse.ai page plus an
unauthenticated `muse.ai/login` fetch, whose 401
`Authentication required` JSON proves the auth service answers that
exit unchallenged, run only when the muse.ai verdict is accessible and
cached per egress IP within a cycle, so configs sharing an exit fetch
it once; set `MUSE_AUTH_PROBE_URL` to override — a served sign-in page,
the generic 400 error page the `auth.meta.com` root serves, and the 404
the `auth.muse.ai` root serves are also recognised, each with its own
reason, the 404 earning slightly less), and performance/stability 15
(muse.ai time-to-first-byte, median latency, stable
single-country/IP/ASN evidence; zero or negative timing samples read as
missing, never as instant). Caps then apply:
region-unsupported and waitlist verdicts score at most 5, other blocked
verdicts at most 20, unknown verdicts at most 40, a challenged or blocked
auth path at most 45, and geo-source disagreement at most 60 (50 when
sources disagree about eligibility itself). Embedded page country/locale
tokens are published for variant detection only and never cap the score:
production showed them constant `US`/`en-US` on every exit, a page
default rather than exit geography. Missing signals earn only partial component credit,
so absent data can never produce a top score; old health rows without
confidence read `null` and rank neutrally. The second geo source is a
batched ip-api lookup of measured egress IPs (`IP_API_URL` overrides the
endpoint, `MUSE_GEO_LOOKUP=off` disables it); lookup failure degrades to
single-source geo and never fails the probe. Signals also record the auth
result, a sha256 fingerprint prefix and byte count of the bounded muse.ai
body (never the body itself), any embedded country/locale tokens, ASN and
timezone evidence, and median muse.ai timings, so page variants and
signal drift are detectable across cycles.

**Automatic groups.** Mihomo and sing-box profiles carry three
url-test groups of ten exits each (xray gets equivalent extra
balancers), listed in the root `Proxy` selector before the country
groups; `Best` is the default route target and a group with fewer
than two members is omitted. `Fast` ranks mostly by log-scaled
measured speed (0.80 speed / 0.12 IP cleanliness / 0.08 latency), so
top-tier speeds win and cleanliness only rewards. `Clean` ranks
mostly by IP cleanliness (0.80 cleanliness / 0.12 speed / 0.08
latency; cleanliness is inverted median fraud with residential,
proxy/VPN/Tor-flag, and stability adjustments) and requires a known
fraud score plus at least 2 MB/s so it stays usable. `Best` is the
balanced mix (0.45 cleanliness / 0.40 speed / 0.15 latency) with a
5 MB/s floor, so it is not speed-led and a pristine but slow exit
cannot win it. Each group prefers diversity: at most 3 of its 10
exits share one ASN and at most 5 share one measured country, so one
provider's bad hour cannot empty the group. The caps are a
preference, not a gate; when too few candidates survive them,
remaining slots fill with the best remaining exits regardless of
caps. Exits with no measured ASN are uncapped on that axis. Exits
measured in sanctioned or heavily censored countries (BY, CN, CU,
IR, KP, MM, RU, SY, TM, VE, including cross-border exits observed
there) never enter these groups; they stay in their own country
groups. Country groups themselves order exits by the quality score
below, capped at 60 per country.

Confidence also carries a bounded longitudinal adjustment from
`egress-history.json`, the decayed per-exit and per-ASN record the probe
publishes each cycle and reads back on the next. Verdict and auth counts
decay by 0.97 per 30-minute cycle, entries unseen for 30 days are pruned,
and only aggregates are stored (the last egress IP is a sha256 prefix,
never the address). The adjustment is clamped to -10..+5 and applied
before the caps above, so history can never lift a blocked or unknown
verdict past its cap: a long accessible streak with a clean auth path
earns up to +5, a long blocked streak with challenged auth loses up to
10, ASN history counts for less than the exit's own record, and a
brand-new exit is exactly neutral. The summary behind the number is
published in `muse.signals.history`. A missing or corrupt history file
degrades to no history and never fails the probe.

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
