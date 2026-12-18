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
- The cron ticks every 30 minutes but only the on-the-hour tick dispatches
  (hourly pipeline). Workers free plan is 100k requests/day across all
  Workers; each cycle spends thousands of egress-Worker requests, and a
  30-minute beat reached 75% of the daily budget by 11:00 UTC on
  2026-12-18. Do not raise dispatch frequency, add per-config Worker calls
  in verify/probe, or remove the subscription cache headers without
  recounting requests per cycle against that budget. Egress lookups happen
  only for speed-test survivors, and the probe's final round uses
  Cloudflare trace, not the Worker.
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
- The YT Music service-access verdict is informational only and never
  gates or ranks selection. Unknown is never credited as reachable and
  never rendered as blocked. Rate limits, server errors, transport
  failures, and unrecognised pages are unknown. The probe reads a bounded
  64 KiB body prefix that stays in memory and is never logged or
  published; only final host, path, and status leave the function. A
  failed access check never drops a working config.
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
- Automatic groups are `Best`, `Fast`, and `Clean`, url-test in
  Mihomo and sing-box, extra leastPing balancers in xray; `Best`
  stays the default route target and a group with fewer than two
  members is omitted. `Best` and `Fast` hold ten exits each;
  `Clean` is unlimited, holding every exit that meets its
  eligibility bar, so a large Clean group in a rendered profile is
  expected behaviour, not a cap regression. Mihomo and sing-box
  url-test groups and the xray leastPing balancer all accept the
  full member list; the render smoke validates a several-hundred-
  member Clean group with `mihomo -t`.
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
  cannot win it, `Fast` requires only a measured speed, and
  `Clean` eligibility is a hard bar, not a ranking: residential
  connection type, a known median fraud score of at most 30, and
  at least 2 MB/s so it stays usable. Datacenter, unknown-kind,
  unrated, and higher-fraud exits are out however fast, and every
  exit over the bar is in, ranked by the Clean score. The fraud
  cap matches the probe's dynamic-exit fraud ceiling; measured
  residential fraud in the published pool is bimodal (at most ~10
  or over 40), so the exact cap inside that gap rarely binds. All
  three groups require fresh health (the `qualityScore >= 0`
  gate).
- Exits measured in sanctioned or censored countries never enter
  `Best`, `Fast`, or `Clean`, however fast or clean: an exit inside
  a filtering regime inherits that filtering, so it is not a freely
  usable exit. The restricted set is AE, AO, AZ, BD, BH, BY, CN,
  CU, DZ, EG, ET, ID, IN, IQ, IR, JO, KG, KH, KP, KW, KZ, LB, LK,
  LY, MA, MM, MY, NG, NI, OM, PH, PK, QA, RU, RW, SA, SD, SG, SY,
  TH, TJ, TM, TN, TR, UG, UZ, VE, VN, ZW (49 codes), judged on
  measured egress country evidence (primary country, classification
  country, and every observed rotation country, so a cross-border
  exit touching a restricted country is excluded). The basis,
  checked 2026-12-18: (1) every country Freedom House's Freedom on
  the Net 2025 (the last full 72-country edition) rated Not Free,
  score under 40 (TH 39 down to CN and MM 9, including VN 22);
  (2) Partly Free countries from that edition with documented
  state blocking of political, news, social, or VoIP traffic, or
  recurring shutdowns, as a standing practice rather than a single
  court order: AO, BD, ID, IN, IQ, JO, KG, KH, LB, LK, LY, MA, MY,
  NG, PH, SG, TN, UG, ZW (scores 41-61; for example Indonesia's
  ISP-level blocking regime, India's shutdowns and platform
  blocking, Malaysia's and Singapore's state-directed site
  blocking, Bangladesh's and Uganda's shutdowns). The owner
  extended the bar to this tier on 2026-12-18 after the Not Free
  expansion. Partly Free countries without a standing blocking
  regime (for example HU, BR, KR, MX, KE, UA) stay eligible; the
  bar is documented state filtering, not a low score alone.
  (3) Heavily censored countries that edition does not assess: KP,
  SY, TM (closed or near-closed networks), QA, KW, and OM
  (state-directed ISP filtering of political, morality,
  circumvention, and VoIP traffic, comparable to assessed AE, BH,
  and SA), TJ (routine news/social blocking and shutdowns), and DZ
  (Not Free in the 2024 edition, unassessed in 2025, with exam
  messaging blocks and political site blocking). They remain in
  their own country groups for anyone who wants them; there is no
  separate restricted group. The list is a judgement call about
  where an exit is unlikely to be freely usable, not a legal
  determination; edit `RESTRICTED_COUNTRIES` in the Worker to
  change it, and revisit it when a new full Freedom on the Net
  edition lands.
- Diversity caps (3 per ASN, 5 per measured country) apply to
  `Best` and `Fast` as a preference, never a gate: selection keeps
  a wider candidate pool than the 10 slots, picks in rank order
  under the caps, then fills any shortfall with the best remaining
  candidates regardless of caps. `Clean` has no diversity caps and
  no candidate-pool slice; capping it would contradict holding
  every eligible exit.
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
