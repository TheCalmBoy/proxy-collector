import test from "node:test";
import assert from "node:assert/strict";
import { buildSpeedIndex, friendlyExitName, museConfidenceBonus, qualityScore, rankScore } from "../src/index.js";

const health = (classification, extra = {}) => ({
  classification: { connection_type: "residential", ...classification },
  ...extra,
});

test("speed index carries the median of duplicate endpoint rows, not the maximum", () => {
  const index = buildSpeedIndex({
    configs: [1, 2, 30].map((speed) => ({
      server: "1.1.1.1",
      server_port: 443,
      stages: { download: { speed_mb_s: speed } },
    })),
  });
  assert.equal(index["1.1.1.1:443"], 2);
});

test("speed index median averages the two middle rows on even counts", () => {
  const index = buildSpeedIndex({
    configs: [10, 20, 30, 100].map((speed) => ({
      server: "1.1.1.1",
      server_port: 443,
      stages: { download: { speed_mb_s: speed } },
    })),
  });
  assert.equal(index["1.1.1.1:443"], 25);
});

test("quality score reads median fraud over the best-case minimum", () => {
  const typicallyDirty = qualityScore(
    health({ min_fraud_score: 5, median_fraud_score: 80 }),
    20,
  );
  const typicallyClean = qualityScore(
    health({ min_fraud_score: 5, median_fraud_score: 10 }),
    20,
  );
  assert.ok(typicallyClean > typicallyDirty);
  assert.equal(
    qualityScore(health({ min_fraud_score: 80 }), 20),
    typicallyDirty,
  );
});

test("old health rows without median fields still score from the minimum", () => {
  const oldRow = qualityScore(health({ min_fraud_score: 10 }), 20);
  const newRow = qualityScore(
    health({ min_fraud_score: 10, median_fraud_score: 10 }),
    20,
  );
  assert.equal(oldRow, newRow);
});

test("missing fraud data is neutral, never clean", () => {
  const unrated = qualityScore(health({}), 20);
  const neutral = qualityScore(health({ median_fraud_score: 50 }), 20);
  assert.equal(unrated, neutral);
});

test("lower median latency ranks higher at equal speed and fraud", () => {
  const fast = qualityScore(
    health({ median_fraud_score: 10, latency_ms_median: 60 }),
    20,
  );
  const slow = qualityScore(
    health({ median_fraud_score: 10, latency_ms_median: 900 }),
    20,
  );
  assert.ok(fast > slow);
});

test("missing latency is neutral between fast and slow measured exits", () => {
  const base = { median_fraud_score: 10 };
  const unmeasured = qualityScore(health(base), 20);
  const fast = qualityScore(health({ ...base, latency_ms_median: 50 }), 20);
  const slow = qualityScore(health({ ...base, latency_ms_median: 5000 }), 20);
  assert.ok(fast > unmeasured);
  assert.ok(unmeasured > slow);
  assert.equal(
    unmeasured,
    qualityScore(health({ ...base, latency_ms_median: null }), 20),
  );
});

test("dynamic exits are penalized against stable exits", () => {
  const stable = qualityScore(
    health({ median_fraud_score: 10, type: "stable", same_country: true }),
    20,
  );
  const dynamic = qualityScore(
    health({
      median_fraud_score: 10,
      type: "dynamic-country",
      subgroup: "dynamic-country-DE",
      same_country: true,
    }),
    20,
  );
  assert.ok(stable > dynamic);
});

test("multi-country rotation and a changed egress IP stack penalties", () => {
  const base = { median_fraud_score: 10, type: "stable", same_country: true };
  const stable = qualityScore(health(base), 20);
  const multiCountry = qualityScore(
    health({ ...base, same_country: false }),
    20,
  );
  const changed = qualityScore(health(base, { ip_changed: true }), 20);
  const both = qualityScore(
    health({ ...base, same_country: false }, { ip_changed: true }),
    20,
  );
  assert.ok(stable > multiCountry);
  assert.ok(stable > changed);
  assert.ok(multiCountry > both);
  assert.ok(changed > both);
});

test("risk label derives from median fraud when present", () => {
  const proxy = { type: "vless", name: "US-RES-X-ABCDEF12", server: "1.1.1.1", port: 443 };
  const name = friendlyExitName("US", 0, proxy, {
    node: {
      server: proxy.server,
      server_port: proxy.port,
      classification: {
        min_fraud_score: 5,
        median_fraud_score: 85,
        connection_type: "residential",
      },
    },
  });
  assert.match(name, /Crit Resi/);
});

test("confidence bonus is centred so missing confidence is neutral", () => {
  const base = health({ median_fraud_score: 10 });
  assert.equal(museConfidenceBonus(base), 0);
  assert.equal(museConfidenceBonus({ ...base, muse: { confidence: null } }), 0);
  assert.equal(museConfidenceBonus({ ...base, muse: { confidence: 50 } }), 0);
  assert.ok(museConfidenceBonus({ ...base, muse: { confidence: 100 } }) > 0);
  assert.ok(museConfidenceBonus({ ...base, muse: { confidence: 0 } }) < 0);
  assert.equal(rankScore(base, 20), qualityScore(base, 20));
});

test("rank score reorders close exits by confidence but cannot rescue a terrible one", () => {
  const base = { median_fraud_score: 10 };
  const confident = rankScore(
    { ...health(base), muse: { status: "accessible", confidence: 95 } },
    20,
  );
  const doubtful = rankScore(
    { ...health(base), muse: { status: "accessible", confidence: 20 } },
    20,
  );
  assert.ok(confident > doubtful);
  const terribleConfident = rankScore(
    {
      ...health({ median_fraud_score: 100, connection_type: "datacenter" }),
      muse: { status: "accessible", confidence: 100 },
    },
    1,
  );
  const strongDoubtful = rankScore(
    { ...health({ median_fraud_score: 0 }), muse: { status: "accessible", confidence: 0 } },
    50,
  );
  assert.ok(strongDoubtful > terribleConfident);
});
