# Invariants and measured rationale

Code in this repository carries no comments. The rationale that used to live
in comments and docstrings lives here instead. If a change would break one of
these statements, the change is wrong until the measurement behind it is
redone. Scheduling, subscription behaviour, and classification basics are in
the README; the hard rules are in AGENTS.md. This file holds the rest.

## Scheduling and workflows

- The Cloudflare heartbeat is the only clock. GitHub `schedule:` crons froze
  on 2026-10-01, and running two clocks produced double-runs and stacked
  queued probes. No workflow may regain a `schedule:` trigger, and
  `probe-egress.yml` must have no trigger of its own: the only path into it
  is the chain step in `update.yml`, so the probe always measures the pool
  that was just published.
- The beat is 30 minutes, not 15. A full chain is update (~6.5 min median,
  12.5 max) plus probe (~5.2 min); at 15 minutes the next tick landed
  mid-chain, queued on the concurrency group, and its probe ran minutes
  after the previous one with no new pool in between.
- The chain uses `gh workflow run`, which needs `actions:write` on the job
  token. `workflow_run` cannot substitute: its jobs cannot read the
  triggering workflow's secrets. The probe's own concurrency group
  serializes any overlap.
- Workflow env values and `workflow_dispatch` input defaults must not
  restate a code default with a different literal. This already bit once:
  the verify speed floor was raised to 1.0 MB/s in code while `update.yml`
  kept pinning `VERIFY_MIN_SPEED_MB_S=0.100`, so scheduled runs verified at
  the old floor. A bare `gh workflow run` passes no inputs, so the input's
  own default is the effective value and the `||` fallback in the env line
  is dead code; both layers must agree with the code.
- A stale pool is a note, not a kill. The probe used to hard-refuse when the
  pool was over 120 minutes old; that guard is what froze the health index
  in the 2026-10-01 incident. The probe notes the age and keeps probing.
- The publish floor refuses a verified pool below 50% of the previous
  published pool unless forced. Zero survivors is a broken pipeline, not a
  degraded one, and fails hard.
- `ab-translate.yml` is analysis only. It must never gain a publish, deploy,
  or dispatch step, whatever ref it runs from.
- The `test` job is deliberately separate from the update build job and must
  stay fast enough to run on every push and pull request. It is the required
  status check protecting `main`; do not rename it.
- Workflow steps that download the previous published pool or health index
  are best-effort: a missing or corrupt previous artifact must degrade to
  "no carry-over", never fail the run. Steps that clean up leaked sing-box
  processes run even when the collector failed.
- The pinned Mihomo binary in `scripts/install-mihomo.sh` is bumped by hand:
  version, asset, and SHA together. Dependabot does not track it.

## Collection

- Sources are kept on final-survival evidence only. TCP liveness has
  mispredicted repeatedly: ebrasha (0/4502), Epodonios (30/5153, and adding
  it produced fewer final configs than 0xRadikal alone), barry-far (4/4169),
  and cbusifabcap (40/758) all looked alive at Stage 1 and yielded almost
  nothing end to end. Do not re-add a source without a full-run
  `survival_rate`. Per-source counts must report final survivors joined back
  through `source_map.json`, never candidate counts; the two counters once
  incremented over the same dedup pass, so "published" equalled "candidates"
  and the table was evidence of nothing. `output/all.txt` stays plain URIs
  because the Worker reads the `#` fragment as display metadata, which is
  why attribution lives in the sidecar.
- Only the hamedcode Shadowsocks file earns its cost; its vless/vmess/trojan
  files measured 5757 candidates for 10 survivors. patterniha was dropped
  after 0 survivors in two full runs on the repaired tester; re-entry needs
  a full-run survival rate and a TLS handshake that survives from inside
  Iran, where its pinned edge is TCP-dead and its SNI names are dropped
  mid-handshake.
- A base64-only feed is sniffed over the whole body, never just line 1, and
  decoded only when the body is pure base64 with zero `://` lines. An HTML
  or JSON error page must fall through undecoded and yield nothing, not be
  decoded into noise that looks like an empty source.
- One malformed line, host, or URI must never abort a run. Upstream feeds
  carry over-long DNS labels, non-ASCII hosts, and invalid IPv6 URLs;
  resolver and parser errors drop that candidate and return a verdict.
  This applies inside thread pools, where an escaping exception takes the
  whole run with it.
- DNS resolution is memoized per distinct host and pre-warmed concurrently
  before the parse loop. Feeds republish the same few thousand hostnames;
  resolving per config serially once cost over 600s of a run. The cache
  holds misses as well as hits, or a dead name is retried once per config.
  The cache is a plain dict, not `lru_cache`: keys are untrusted upstream
  strings, and the dict dies with the process.
- Carry-over configs from the previous published pool are re-seeded as an
  extra source, read from the published artifact rather than local output,
  and every one is probed again this run. A failed probe is not proof a
  proxy died, and a stale good result must not republish itself. Carry-over
  lines are already annotated, so dedup keys on the base URI before `#`, or
  the same proxy enters twice under two names.
- The published pool is rebuilt from the verified subset by
  `publish_step.py`, in the same layout `main.py` produces. Publishing the
  collector's raw output would make verification decorative. Stale
  per-country files from the collector must be removed, or dead configs
  ship as if live. The previous good output survives a failed verification.
- ip-api classification uses free-tier fields only, and `query` must be in
  the field list or batch responses cannot be matched back to IPs. Asking
  for Pro-only fields once made every entry classify UNKNOWN. A failed
  lookup stays `UNKNOWN`; it is never forced into `DC` or `RES`.
- The ip-api sidecar pool rotates its selector member before each request,
  or every lookup leaves via one egress address and spends one caller's
  free-tier quota. The control plane stays direct: sing-box's own Clash API
  must not be routed through the pool it controls. Source downloads are
  always fetched directly; the proxy session must not leak into them.
- PySocks is a real dependency: requests only speaks SOCKS through it, and
  without it a `socks5://` pool URL fails at adapter setup in CI.

## Parsing and translation

- `tools/proxy_uri.py` is the one share-link parser for every stage. The
  copies it replaced drifted: the probe's copy never learned
  hysteria2/tuic/anytls or the newer TLS and transport fields, so configs
  Phase 1 verified were dropped in Phase 2. Stages delegate; they do not
  carry parsers.
- One bad outbound must cost one candidate, never the run. All configs
  share one sing-box process, so anything sing-box rejects at startup
  (unknown flow, unknown shadowsocks cipher, wrong-length 2022-blake3 key,
  malformed reality public key, invalid websocket percent-escape, duplicate
  inbound tag) is filtered at parse or build time. Inbound tags must stay
  unique at scale; 8-hex tags collided.
- A transport sing-box cannot build (xhttp, splithttp, quic, kcp) is
  rejected outright, never dialled as plain TCP. A silently dropped
  transport reads as a dead proxy and poisons the survival numbers.
- TLS fields must reach sing-box exactly. Reality needs `enabled`, a valid
  public key, and a uTLS fingerprint; without `enabled` sing-box silently
  dials plain TLS at a reality server. A trojan link carrying `sni` without
  explicit `security=tls` still gets a TLS block, and a ws link naming only
  `sni` still gets a Host header. `security=none` stays plain, and Xray's
  `fp=unsafe` means no uTLS, which sing-box spells differently. An
  `https://` proxy emits a TLS object, never `"tls": true`. Null values
  never reach the config; sing-box decodes them as errors.
- Websocket early data (`path=/x?ed=2560`) becomes `max_early_data`, not
  part of the request path. Links of that shape died 13/13 when the query
  was sent inside the path.
- Vmess payloads carry TLS and transport in JSON keys (`tls`, `net`,
  `type`), not query parameters. `net=raw` means no transport.
- Parser error reasons never echo raw URIs, query strings, or credentials.
  Small enum values in reason codes are kept for stats compatibility.

## Verification stages

- Stage gates measure proxy quality, not timing luck. The HTTPS stage has
  its own timeout because a TLS handshake plus round trip does not fit the
  TCP stage's 1.5s budget; a config just under the 90% gate gets one retry,
  and the better result is kept. Early exit is allowed only when the gate
  is mathematically unreachable, and the reported rate must stay identical
  to the rate a full pass would report.
- UDP is a flag, never a filter. It runs every round, cannot exit early,
  and never rejects a config. The probe asks the proxy to relay a datagram
  via SOCKS5 UDP ASSOCIATE with a real DNS query payload; pinging the
  proxy's TCP port, or sending a filler byte that 1.1.1.1 silently drops,
  scores 0 on every config. Stage 2 has its own timeout and semaphore;
  borrowing Stage 1's budget once read 0/576 on configs that answered fine
  at smaller scale. The probe must not block the event loop.
- Stage 2 and Stage 3 run concurrently over the same survivor set; neither
  result feeds the other. Concurrency caps are measured values, not
  defaults: raising simultaneous probes past the proven ceiling collapses
  pass rates through local exhaustion, and the failures look like dead
  proxies. Curl exit 7 on a saturated runner is usually local exhaustion,
  so a refused connection is retried before it is believed.
- Listen ports are allocated clear of the kernel ephemeral range
  (32768-60999) and of anything already listening. `30000 + len(records)`
  walked into the ephemeral range on large batches and sing-box died at
  startup with "address already in use". A range that binds in a pre-check
  is only likely free; the kernel can hand a port out before the real bind.
- Duplicate endpoints are deduped by (server, port) before testing, and
  when records are pruned their inbounds, outbounds, and route rules are
  pruned together, or sing-box refuses the config. The final outbound is
  never dropped.
- The Stage 3 speed floor and transfer size are measured values from runner
  distributions, env-tunable so a bad night is a re-run, not a code change.
  Bulk bytes come from the Cloudflare speed CDN, not the egress Worker;
  pushing gigabytes through one Worker made it the bottleneck and burned
  its quota. Every result dict carries every key the caller reads, on all
  paths; a missing key once passed the suite and killed the first real run.
- A feed that supplies many candidates and zero survivors trips a warning;
  a tiny feed with zero survivors is noise and does not.

## Egress probe and health

- The health index is a rolling union. The probe measures whatever pool
  exists at its moment, and the pool churns; rewriting the index from one
  run's survivors alone lets it drift out of sync with the feed until the
  Worker's join drops configs and the subscription visibly shrinks. Previous
  rows still in the pool carry forward, this run's measurements always win,
  and the workflow must fetch the previous index or the union has no input.
- Joins between feed and health are on (server, port). The feed's fragment
  id and the health key are not the same function; on live data their
  intersection is empty. Tests must key fixtures the same way production
  does, with disjoint ids, or they pass against a join that never happens.
  The published country tag describes the proxy server's IP; the health
  country describes measured egress. Those are different facts, and a
  config whose health row does not join is a publication skew, not a
  country mismatch.
- The rejected-endpoint denylist records only confirmed rejects (rotating
  egress), never "no IP at all", which conflates a dead proxy with a
  saturated runner. Entries carry a 48h TTL so a reject ages out and gets
  re-tested. A missing or corrupt denylist is a no-op; it must never block
  a run. Matching is on (server, port), deduped across credentials.
- Service-access verdicts (Muse, YT Music) are three-valued:
  accessible, blocked, unknown. Unknown is never credited as accessible and
  never rendered as blocked. Rate limits, server errors, transport
  failures, and unrecognised pages are unknown. Blocked samples beat
  accessible ones. The probe reads a bounded 64 KiB body prefix that stays
  in memory and is never logged or published; only final host, path, and
  status leave the function. A failed access check never drops a working
  config. Old health rows without a muse field read as unknown.
- Muse reachable is not Muse usable. The homepage and sign-in form load
  from almost anywhere; the region block appears after sign-in as a
  waitlist screen, so the first production cycle labelled exits in
  unsupported countries accessible and reported zero blocked. The Muse
  verdict therefore gates probe reachability on measured egress country:
  accessible requires every observed country on the supported list
  (launch list last verified 2026-12-17, India excluded until web
  eligibility is confirmed; production reads the
  `MUSE_SUPPORTED_COUNTRIES` Actions variable through the probe
  workflow env, empty or invalid falls back to the built-in set, so
  region expansion is a variable edit, not a code change), any unsupported
  observed country is blocked with reason `region_unsupported`, and no
  country evidence is unknown, never accessible. The gate re-applies to
  carried rows and enriched configs so stale accessible verdicts cannot
  persist, and it is idempotent. Waitlist wording in the body is a blocked
  signature in its own right. Account-region and reputation checks after
  sign-in remain unprobeable unauthenticated; the label claims reachable
  plus region-eligible, nothing more.
- Muse confidence is layered inference, never a probability. The binary
  verdict stays reachable-plus-region-eligible; confidence adds geo-source
  consensus (Cloudflare history against a batched ip-api lookup and ffraud
  country evidence), reputation flags the egress Worker already returned
  (ASN, timezone, risk, proxy/VPN/Tor, connection type), an
  unauthenticated auth-path fetch, page fingerprint and embedded
  country/locale tokens, and muse.ai timing. Geo disagreement lowers
  confidence without flipping the region gate, which stays on measured
  country evidence; an eligibility conflict between sources caps harder
  than a same-eligibility disagreement. Missing signals earn partial
  credit only, caps keep blocked and unknown verdicts low no matter how
  clean the other signals look, and carried rows recompute or cap their
  stored confidence when re-gating flips the verdict, so a stale high
  score cannot outlive its evidence. The ip-api lookup is best-effort with
  bounded batches and rate-limit backoff; its failure degrades to
  single-source geo and must never fail the probe run. Best ordering
  applies confidence only inside the existing Muse tiers, centred so
  missing confidence is neutral. The auth fetch runs only after an
  accessible muse.ai verdict, because for blocked and unknown verdicts
  the verdict cap already binds below the auth cap, and it is cached per
  egress IP within a cycle so configs sharing an exit fetch it once.
  Skipped auth records reason `not_probed_muse_not_accessible`, earns
  zero reachability points, and does not enter history auth counts, so
  skipping it can never raise a non-accessible score.
- The auth probe targets where web sign-in actually lives,
  `auth.muse.ai`, recognised by sign-in markers on an auth host, not by
  host alone. Production evidence 2026-12-17: the `auth.meta.com` root
  answers unauthenticated GETs with a generic Meta 400 error page, so
  718 of 718 accessible exits read auth unknown and every confidence
  capped at 75; that error page is now recognised with reason
  `auth_edge_error_page` so an override back to `auth.meta.com` still
  discriminates a challenged exit from an answering auth edge. The
  `auth.muse.ai` root itself answers 404 (production cycle
  2026-12-17T15:46Z: 694 of 701 accessible exits, median confidence 73
  with 284 exits pinned at the 75 ceiling) because the sign-in page
  lives behind a JS handoff from muse.ai, not at the auth root. A 404
  from an auth host is still the auth edge answering unchallenged, so
  it reads reachable with reason `auth_edge_not_found`, earns 6 of the
  8 auth reachability points a served sign-in page earns, and lifts
  the 75 cap; challenge and block markers keep precedence over it. A
  one-off GitHub Actions check from a clean runner exit the same day
  confirmed the 404 is the auth root's normal answer, not exit
  blocking, and found the discriminating endpoint: `muse.ai/login`
  answers unauthenticated GETs with 401 JSON
  `{"error":"Authentication required"}`, so the probe defaults there
  and that response reads reachable with reason `auth_required` at
  full credit. Embedded
  country/locale tokens are variant-detection evidence only and never
  cap confidence: the same cycle showed them constant `US`/`en-US` on
  all rows, a page default that penalised every non-US exit through
  meaningless disagreement caps. Zero or negative timing samples are
  missing data, never 0ms, in medians and the performance component.
- Longitudinal history is aggregates with decay, never a second health
  index. `egress-history.json` carries per-exit and per-ASN verdict and
  auth counts decayed 0.97 per 30-minute cycle, a confidence EMA fed by
  the pre-adjustment score so history cannot reinforce itself, and
  country/IP churn counts with the last IP stored only as a sha256
  prefix. Entries unseen for 30 days are pruned and the document is
  size-capped by recency. Only freshly measured rows update it; carried
  stale rows recompute confidence from their stored history summary, so
  re-gating stays idempotent. The adjustment is clamped to -10..+5,
  applied before the verdict caps, and a brand-new exit is neutral even
  on a known ASN, because absence of evidence must not read as quality.
  A missing or corrupt history file is a no-op, like the previous health
  index and the denylist.
- Ranking reads typical rounds, not best ones: median fraud, median speed,
  median and p95 latency. Nearest-rank p95 keeps the value an actually
  observed sample. No samples means no claim, never a fabricated zero.
  `speed_ok` tracks the measuring stage's own floor; it is never a copy of
  the egress verdict, or the Worker prints an unmeasured crawl rate as a
  verified speed. The Phase 2 speed check is a tiny `/ip` round trip by
  design; Phase 1 already measured throughput.
- An exit that rotates slower than the probe window is caught run-to-run by
  comparing against the previous index's last IP. `ip_changed` is null when
  there is nothing to compare.
- Curl error text is never copied to logs or output; it can carry the
  proxy URL. Diagnostics artifacts carry per-config status only, never
  credentials; the A/B tool prints sha256 prefixes, never secrets, and its
  control group is mandatory. A/B arm B drives mihomo through a selector
  group because a listener cannot resolve a proxy that arrived through a
  provider.

## Subscription Worker

- The Worker has no size caps: no per-entry byte limit, no entry count
  limit, no response byte budget. Re-adding a cap must be a deliberate act.
  Per-country capping (`COUNTRY_CAP`) is a separate knob and stays.
- Local traffic never goes through an exit. The bypass rules for loopback,
  private ranges, and mDNS names exist because otherwise the only rule is
  `MATCH`, and the router, NAS, and printers get tunnelled to a foreign
  exit where they fail. `no-resolve` keeps rule checks from triggering DNS
  lookups.
- `socks` is the sing-box spelling; mihomo only knows `socks5` and refuses
  the entire profile when one proxy names a type it cannot build. Translate
  at the dialect boundary; the sing-box emitter keeps its own spelling.
- `?ech=embed` covers exits as well as entrypoints, or an exit carrying its
  own `ech=` still needs a lookup. It is off by default because mihomo has
  no ECH rejection fallback and a rotated pinned key hard-fails. Xray takes
  a base64 ECHConfigList only, never the name-plus-resolver form, and does
  not validate the field, so it is emitted only when a real config is held.
- `?secure=1` keeps only TLS-wrapped hops. Plain shadowsocks and bare
  vmess/vless are encrypted but not TLS, so they go.
- Format aliases are deliberate: `clash` means mihomo, v2rayN takes the
  flat link list, and `xray` is not aliased away because it is the escape
  hatch that returns the bundled xray config. An explicit override is never
  silently remapped.
- Rendered sing-box profiles carry explicit DNS and route rules: sing-box
  removed the implicit resolver fallback, tunnel DNS is answered internally
  rather than forwarded to the system resolver, STUN goes over the proxy so
  WebRTC sees the exit IP, and the final rule sends everything else through
  the proxy so no path leaves via the real interface.
- Health index ageing is two-tier: past the soft threshold the index is
  served aged instead of hard-failing the subscription; past the hard limit
  it is ignored and the feed serves unfiltered. Equal scores keep feed
  order. Missing ASN evidence is uncapped rather than bucketed together,
  or old health rows would crowd each other out for lacking a field.
- Automatic groups are `Best`, `Fast`, and `Clean`, ten exits each,
  url-test in Mihomo and sing-box, extra leastPing balancers in xray;
  `Best` stays the default route target and a group with fewer than two
  members is omitted. Muse verdicts no longer gate or rank any group:
  the unauthenticated probe cannot observe the post-sign-in region
  check, so its verdict was near-constant across exits and carried no
  selection signal. The verdict and confidence stay in health data,
  config names, and the dashboard as information only.
- Group scores blend three 0..1 components. Speed is log-scaled
  (`log10(speed/0.5) / log10(200/0.5)`, clamped) so top-tier speeds
  keep differentiating past the 50 MB/s cap `qualityScore` uses.
  Cleanliness is inverted median fraud (unknown fraud reads neutral
  0.5, never clean), plus 0.15 residential, minus 0.10
  datacenter/hosting, minus proxy/VPN/Tor flag fractions weighted
  0.25/0.20/0.35, minus half the stability penalty. Latency reuses
  the log-scale latency term shifted to 0..1, missing latency neutral.
  Weights: `Fast` 0.80 speed / 0.12 cleanliness / 0.08 latency, so
  speed dominates and cleanliness only rewards; `Clean` 0.80
  cleanliness / 0.12 speed / 0.08 latency; `Best` 0.45 cleanliness /
  0.40 speed / 0.15 latency, deliberately not speed-led. Floors are
  hard: `Best` requires at least 5 MB/s so a pristine but slow exit
  cannot win it, `Clean` requires a known fraud score and at least
  2 MB/s so it stays usable, `Fast` requires only a measured speed.
  All three require fresh health (the `qualityScore >= 0` gate).
- Exits measured in sanctioned or heavily censored countries never
  enter `Best`, `Fast`, or `Clean`, however fast or clean: the
  restricted set is BY, CN, CU, IR, KP, MM, RU, SY, TM, VE, judged
  on measured egress country evidence (primary country,
  classification country, and every observed rotation country, so a
  cross-border exit touching a restricted country is excluded). They
  remain in their own country groups for anyone who wants them;
  there is no separate restricted group. The list is a judgement
  call about where an exit is unlikely to be freely usable, not a
  legal determination; edit `RESTRICTED_COUNTRIES` in the Worker to
  change it.
- Diversity caps (3 per ASN, 5 per measured country) apply to each
  automatic group as a preference, never a gate: selection keeps a
  wider candidate pool than the 10 slots, picks in rank order under
  the caps, then fills any shortfall with the best remaining
  candidates regardless of caps.
- Country groups order exits by `qualityScore` descending (capped
  Stage 3 speed, residential bonus, median fraud, latency, stability
  penalties) and cap at 60; the rainbow cross-border group is
  uncapped. Group rework must not change that ordering.
- The feed is cached between requests; it changes on the pipeline's
  schedule, not per request.

## Heartbeat Worker

- The heartbeat needs a `GITHUB_TOKEN` secret (classic PAT, `workflow`
  scope) for the dispatch, and a separate `MANUAL_TRIGGER_TOKEN` for its
  HTTP trigger. Manual dispatch stays available to maintainers but is never
  exposed to arbitrary callers who discover the Worker URL. GitHub's API
  rejects requests without a User-Agent, and Cloudflare's fetch sends none,
  so the header is set explicitly. There is no alternation and no KV
  counter; every beat dispatches `update-now`.

## Tests and tooling

- `run_tests.py` loads test files by path because `tests/` has no
  `__init__.py` and a bare `tools` package name collides on the path. Local
  and CI runs execute the identical loader.
- Test stubs for missing optional imports must check the import result, not
  just the exception, or the stub never installs and the tests silently
  never run. Several suites exist precisely to catch that failure mode.
- Concurrency tests assert overlap, not wall-clock; a busy machine must not
  fail the suite. The two UDP environment failures on hosts where loopback
  is firewalled are known and pre-existing; CI is the arbiter.
- The golden Mihomo fixture is generated output. Its header line is part of
  the rendered profile, not a comment, and the fixture is regenerated with
  the golden script, never edited by hand.
- `CODE_MAP.json` mechanical fields are regenerated by
  `scripts/update_code_map.py` in the same change that adds, removes, or
  resizes a tracked source or test file; narrative fields are
  human-maintained.
