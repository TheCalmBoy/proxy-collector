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
      classification: { min_fraud_score: 10, connection_type: "residential" },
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
