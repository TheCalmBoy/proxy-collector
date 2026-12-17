import test from "node:test";
import assert from "node:assert/strict";
import { friendlyExitName, qualityScore, topQualityVariants } from "../src/index.js";

const proxy = { type: "vless", name: "US-RES-X-ABCDEF12", server: "1.1.1.1", port: 443 };
const baseHealth = {
  server: proxy.server,
  server_port: proxy.port,
  risk: "low",
  classification: { min_fraud_score: 10, connection_type: "residential" },
};

test("Muse label says accessible or blocked in plain words", () => {
  const accessible = friendlyExitName("US", 0, proxy, {
    node: { ...baseHealth, muse: { status: "accessible" } },
  });
  assert.match(accessible, /Muse ✓/);
  assert.doesNotMatch(accessible, /HTTP|2xx|3xx/);

  const blocked = friendlyExitName("US", 0, proxy, {
    node: { ...baseHealth, muse: { status: "blocked" } },
  });
  assert.match(blocked, /Muse ✗/);
});

test("Unknown or missing Muse verdict gets no label", () => {
  const unknown = friendlyExitName("US", 0, proxy, {
    node: { ...baseHealth, muse: { status: "unknown" } },
  });
  assert.doesNotMatch(unknown, /Muse/);

  const oldHealthRow = friendlyExitName("US", 0, proxy, {
    node: { ...baseHealth },
  });
  assert.doesNotMatch(oldHealthRow, /Muse/);
});

test("YT Music label is shown on its own evidence", () => {
  const name = friendlyExitName("US", 0, proxy, {
    node: {
      ...baseHealth,
      muse: { status: "unknown" },
      ytmusic: { status: "ok", region_verified: false },
    },
  });
  assert.match(name, /YT Music reachable/);
  assert.doesNotMatch(name, /Muse/);
});

test("Muse status does not change the service-neutral quality score", () => {
  const accessible = qualityScore({ ...baseHealth, muse: { status: "accessible" } }, 20);
  const blocked = qualityScore({ ...baseHealth, muse: { status: "blocked" } }, 20);
  assert.equal(accessible, blocked);
});

test("YT Music status does not change proxy ranking", () => {
  const reachable = qualityScore({ ...baseHealth, ytmusic: { status: "ok" } }, 20);
  const blocked = qualityScore({ ...baseHealth, ytmusic: { status: "blocked_region" } }, 20);
  assert.equal(reachable, blocked);
});

function bestFixture(specs) {
  const healthById = {};
  const speedByEndpoint = {};
  const variants = specs.map((spec, index) => {
    const server = `10.0.0.${index + 1}`;
    const exitProxy = { type: "vless", name: `US-RES-X-ABCDEF1${index}`, server, port: 443 };
    healthById[`node${index}`] = {
      server,
      server_port: 443,
      primary_country: spec.country ?? "US",
      classification: {
        min_fraud_score: 10,
        connection_type: "residential",
        country: spec.country ?? "US",
        ...(spec.asn === undefined ? {} : { asns: [spec.asn] }),
      },
      ...(spec.status === undefined
        ? {}
        : { muse: { status: spec.status, confidence: spec.confidence ?? null } }),
    };
    speedByEndpoint[`${server}:443`] = spec.speed;
    return { proxy: exitProxy, name: spec.name };
  });
  return { countries: [{ code: "US", variants }], healthById, speedByEndpoint };
}

test("Best excludes Muse-blocked exits even when they are fastest", () => {
  const { countries, healthById, speedByEndpoint } = bestFixture([
    { name: "blocked-fast", status: "blocked", speed: 50 },
    { name: "accessible-slow", status: "accessible", speed: 5 },
  ]);
  const top = topQualityVariants(countries, healthById, speedByEndpoint);
  assert.deepEqual(top.map((item) => item.name), ["accessible-slow"]);
});

test("Best prefers accessible exits over faster unknown exits", () => {
  const { countries, healthById, speedByEndpoint } = bestFixture([
    { name: "unknown-fast", status: "unknown", speed: 50 },
    { name: "accessible-slow", status: "accessible", speed: 5 },
  ]);
  const top = topQualityVariants(countries, healthById, speedByEndpoint);
  assert.deepEqual(top.map((item) => item.name), ["accessible-slow"]);
});

test("Best falls back to unknown exits when none are accessible", () => {
  const { countries, healthById, speedByEndpoint } = bestFixture([
    { name: "blocked-fast", status: "blocked", speed: 50 },
    { name: "unknown-slow", status: "unknown", speed: 5 },
    { name: "old-row", status: undefined, speed: 20 },
  ]);
  const top = topQualityVariants(countries, healthById, speedByEndpoint);
  assert.deepEqual(top.map((item) => item.name), ["old-row", "unknown-slow"]);
});

test("Best orders accessible exits by confidence within the tier", () => {
  const { countries, healthById, speedByEndpoint } = bestFixture([
    { name: "doubtful", status: "accessible", confidence: 20, speed: 20 },
    { name: "confident", status: "accessible", confidence: 95, speed: 20 },
    { name: "unscored", status: "accessible", speed: 20 },
  ]);
  const top = topQualityVariants(countries, healthById, speedByEndpoint);
  assert.deepEqual(top.map((item) => item.name), ["confident", "unscored", "doubtful"]);
});

test("Confidence never promotes unknown or blocked exits over accessible ones", () => {
  const { countries, healthById, speedByEndpoint } = bestFixture([
    { name: "unknown-confident", status: "unknown", confidence: 100, speed: 50 },
    { name: "blocked-confident", status: "blocked", confidence: 100, speed: 50 },
    { name: "accessible-doubtful", status: "accessible", confidence: 5, speed: 5 },
  ]);
  const top = topQualityVariants(countries, healthById, speedByEndpoint);
  assert.deepEqual(top.map((item) => item.name), ["accessible-doubtful"]);
});

test("Best is empty only when every candidate is blocked", () => {
  const { countries, healthById, speedByEndpoint } = bestFixture([
    { name: "blocked-a", status: "blocked", speed: 50 },
    { name: "blocked-b", status: "blocked", speed: 20 },
  ]);
  assert.deepEqual(topQualityVariants(countries, healthById, speedByEndpoint), []);
});

test("Best caps one ASN at three exits when alternatives exist", () => {
  const specs = [];
  for (let i = 0; i < 6; i += 1)
    specs.push({ name: `same-asn-${i}`, status: "accessible", speed: 50 - i, asn: 64500, country: ["US", "DE", "FR", "NL", "GB", "CA"][i] });
  for (let i = 0; i < 8; i += 1)
    specs.push({ name: `other-${i}`, status: "accessible", speed: 20 - i, asn: 64600 + i, country: ["JP", "AU", "CH", "SE", "ES", "IT", "NO", "DK"][i] });
  const { countries, healthById, speedByEndpoint } = bestFixture(specs);
  const names = topQualityVariants(countries, healthById, speedByEndpoint)
    .map((item) => item.name);
  assert.equal(names.length, 10);
  assert.equal(names.filter((name) => name.startsWith("same-asn")).length, 3);
  assert.ok(names.includes("other-6"));
});

test("Best caps one country at five exits when alternatives exist", () => {
  const specs = [];
  for (let i = 0; i < 8; i += 1)
    specs.push({ name: `us-${i}`, status: "accessible", speed: 50 - i, asn: 64500 + i, country: "US" });
  for (let i = 0; i < 5; i += 1)
    specs.push({ name: `de-${i}`, status: "accessible", speed: 20 - i, asn: 64700 + i, country: "DE" });
  const { countries, healthById, speedByEndpoint } = bestFixture(specs);
  const names = topQualityVariants(countries, healthById, speedByEndpoint)
    .map((item) => item.name);
  assert.equal(names.length, 10);
  assert.equal(names.filter((name) => name.startsWith("us-")).length, 5);
  assert.equal(names.filter((name) => name.startsWith("de-")).length, 5);
});

test("Best fills remaining slots past the caps when candidates run out", () => {
  const specs = [];
  for (let i = 0; i < 12; i += 1)
    specs.push({ name: `only-${i}`, status: "accessible", speed: 50 - i, asn: 64500, country: "US" });
  const { countries, healthById, speedByEndpoint } = bestFixture(specs);
  const names = topQualityVariants(countries, healthById, speedByEndpoint)
    .map((item) => item.name);
  assert.deepEqual(names, specs.slice(0, 10).map((spec) => spec.name));
});

test("Missing ASN is uncapped and diversity never crosses Muse tiers", () => {
  const specs = [];
  for (let i = 0; i < 10; i += 1)
    specs.push({ name: `no-asn-${i}`, status: "accessible", speed: 30 - i, country: ["US", "DE", "FR", "NL", "GB", "CA", "JP", "AU", "CH", "SE"][i] });
  specs.push({ name: "unknown-fast", status: "unknown", speed: 50, asn: 64999, country: "IT" });
  const { countries, healthById, speedByEndpoint } = bestFixture(specs);
  const names = topQualityVariants(countries, healthById, speedByEndpoint)
    .map((item) => item.name);
  assert.equal(names.length, 10);
  assert.ok(!names.includes("unknown-fast"));
});
