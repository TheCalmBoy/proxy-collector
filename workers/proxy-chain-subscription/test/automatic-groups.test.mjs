import test from "node:test";
import assert from "node:assert/strict";
import { friendlyExitName, groupVariants, isRestrictedExit, mihomo, qualityScore, singbox, topQualityVariants } from "../src/index.js";

const proxy = { type: "vless", name: "US-RES-X-ABCDEF12", server: "1.1.1.1", port: 443 };
const baseHealth = {
  server: proxy.server,
  server_port: proxy.port,
  risk: "low",
  classification: { min_fraud_score: 10, connection_type: "residential" },
};

test("Legacy service verdict in stale health gets no label", () => {
  for (const status of ["accessible", "blocked", "unknown"]) {
    const name = friendlyExitName("US", 0, proxy, {
      node: { ...baseHealth, muse: { status } },
    });
    assert.doesNotMatch(name, /Muse/);
  }
});

test("YT Music label is shown on its own evidence", () => {
  const name = friendlyExitName("US", 0, proxy, {
    node: {
      ...baseHealth,
      ytmusic: { status: "ok", region_verified: false },
    },
  });
  assert.match(name, /YT Music reachable/);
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
        ...(spec.fraud === null ? {} : { median_fraud_score: spec.fraud ?? 10 }),
        connection_type: spec.connection ?? "residential",
        country: spec.country ?? "US",
        ...(spec.countries === undefined ? {} : { countries: spec.countries }),
        ...(spec.asn === undefined ? {} : { asns: [spec.asn] }),
      },
    };
    speedByEndpoint[`${server}:443`] = spec.speed;
    return { proxy: exitProxy, name: spec.name };
  });
  return { countries: [{ code: "US", variants }], healthById, speedByEndpoint };
}

test("Fast prefers top speed despite a dirtier IP, cleanliness still breaks ties", () => {
  const { countries, healthById, speedByEndpoint } = bestFixture([
    { name: "fast-dirty", speed: 150, fraud: 80 },
    { name: "slow-clean", speed: 10, fraud: 0 },
    { name: "fast-cleaner", speed: 150, fraud: 20 },
  ]);
  const groups = groupVariants(countries, healthById, speedByEndpoint);
  assert.deepEqual(groups.fast.map((item) => item.name),
    ["fast-cleaner", "fast-dirty", "slow-clean"]);
});

test("Clean holds every low-fraud residential exit, ranked cleanest first", () => {
  const { countries, healthById, speedByEndpoint } = bestFixture([
    { name: "fast-dirty", speed: 150, fraud: 80 },
    { name: "slow-clean", speed: 3, fraud: 0 },
    { name: "glacial-clean", speed: 1, fraud: 0 },
    { name: "unrated-fast", speed: 100, fraud: null },
    { name: "datacenter-clean", speed: 100, fraud: 0, connection: "datacenter" },
    { name: "fraud-at-cap", speed: 10, fraud: 30 },
    { name: "fraud-over-cap", speed: 10, fraud: 31 },
    { name: "unknown-kind", speed: 10, fraud: 0, connection: "" },
  ]);
  const groups = groupVariants(countries, healthById, speedByEndpoint);
  assert.deepEqual(groups.clean.map((item) => item.name),
    ["slow-clean", "fraud-at-cap"]);
});

test("Clean is unlimited and ignores the Best diversity caps", () => {
  const specs = [];
  for (let i = 0; i < 25; i += 1)
    specs.push({ name: `clean-${i}`, speed: 50 - i, fraud: 5, asn: 64500, country: "US" });
  const { countries, healthById, speedByEndpoint } = bestFixture(specs);
  const groups = groupVariants(countries, healthById, speedByEndpoint);
  assert.equal(groups.clean.length, 25);
  assert.deepEqual(groups.clean.map((item) => item.name),
    specs.map((spec) => spec.name));
  assert.equal(groups.best.length, 10);
  assert.equal(groups.fast.length, 10);
});

test("Restricted set covers sanctioned and censored countries", () => {
  const restricted = [
    "AE", "AO", "AZ", "BD", "BH", "BY", "CN", "CU", "DZ", "EG", "ET", "ID",
    "IN", "IQ", "IR", "JO", "KG", "KH", "KP", "KW", "KZ", "LB", "LK", "LY",
    "MA", "MM", "MY", "NG", "NI", "OM", "PH", "PK", "QA", "RU", "RW", "SA",
    "SD", "SG", "SY", "TH", "TJ", "TM", "TN", "TR", "UG", "UZ", "VE", "VN",
    "ZW",
  ];
  for (const code of restricted)
    assert.ok(isRestrictedExit({ primary_country: code }, null), code);
  for (const code of ["US", "DE", "HU", "BR", "KR", "MX", "KE", "UA"])
    assert.ok(!isRestrictedExit({ primary_country: code }, null), code);
  assert.ok(isRestrictedExit(
    { primary_country: "DE", classification: { countries: ["DE", "VN"] } },
    null));
});

test("Vietnam exit stays in its country group but out of automatic groups", () => {
  const { countries, healthById, speedByEndpoint } = bestFixture([
    { name: "vn-clean", speed: 50, fraud: 0, country: "VN" },
    { name: "vn-clean-2", speed: 40, fraud: 0, country: "VN" },
  ]);
  countries[0].code = "VN";
  const groups = groupVariants(countries, healthById, speedByEndpoint);
  assert.deepEqual(groups.clean, []);
  assert.deepEqual(groups.best, []);
  assert.deepEqual(groups.fast, []);
  const yaml = mihomo([], countries, healthById, speedByEndpoint);
  assert.match(yaml, /vn-clean/);
  assert.doesNotMatch(yaml, /- name: "Clean"/);
});

test("Best balances cleanliness and speed and excludes below-floor speed", () => {
  const { countries, healthById, speedByEndpoint } = bestFixture([
    { name: "pristine-slow", speed: 4, fraud: 0 },
    { name: "balanced", speed: 30, fraud: 10 },
    { name: "fast-dirty", speed: 150, fraud: 90 },
  ]);
  const groups = groupVariants(countries, healthById, speedByEndpoint);
  assert.deepEqual(groups.best.map((item) => item.name),
    ["balanced", "fast-dirty"]);
  assert.ok(groups.fast.map((item) => item.name).includes("pristine-slow"));
});

test("Restricted-country exits are excluded from Best, Fast, and Clean", () => {
  const { countries, healthById, speedByEndpoint } = bestFixture([
    { name: "cn-fast-clean", speed: 200, fraud: 0, country: "CN" },
    { name: "rainbow-ir", speed: 180, fraud: 0, country: "DE", countries: ["DE", "IR"] },
    { name: "us-a", speed: 30, fraud: 10, country: "US" },
    { name: "de-a", speed: 25, fraud: 10, country: "DE" },
  ]);
  const groups = groupVariants(countries, healthById, speedByEndpoint);
  for (const items of [groups.best, groups.fast, groups.clean]) {
    const names = items.map((item) => item.name);
    assert.ok(!names.includes("cn-fast-clean"));
    assert.ok(!names.includes("rainbow-ir"));
    assert.deepEqual([...names].sort(), ["de-a", "us-a"]);
  }
});

test("Mihomo and sing-box render Best, Fast, and Clean groups", () => {
  const specs = [
    { name: "exit-a", speed: 60, fraud: 5, country: "US", asn: 64501 },
    { name: "exit-b", speed: 40, fraud: 15, country: "DE", asn: 64502 },
    { name: "exit-c", speed: 20, fraud: 25, country: "FR", asn: 64503 },
  ];
  const { countries, healthById, speedByEndpoint } = bestFixture(specs);
  countries.push({ code: "DE", variants: [countries[0].variants[1]] });
  const yaml = mihomo([], countries, healthById, speedByEndpoint);
  for (const group of ["Best", "Fast", "Clean"])
    assert.match(yaml, new RegExp(`- name: "${group}"\\n    type: url-test`));
  const root = yaml.split("proxy-groups:")[1];
  assert.ok(root.indexOf('- "Best"') < root.indexOf('- "Fast"'));
  assert.ok(root.indexOf('- "Fast"') < root.indexOf('- "Clean"'));
  const config = JSON.parse(singbox([], countries, healthById, speedByEndpoint));
  const byTag = Object.fromEntries(config.outbounds.map((outbound) => [outbound.tag, outbound]));
  for (const group of ["Best", "Fast", "Clean"]) {
    assert.equal(byTag[group].type, "urltest");
    assert.ok(byTag[group].outbounds.length > 1);
  }
  assert.deepEqual(byTag.Proxy.outbounds.slice(0, 3), ["Best", "Fast", "Clean"]);
  assert.equal(byTag.Proxy.default, "Best");
  assert.equal(config.route.final, "Best");
});

test("Best caps one ASN at three exits when alternatives exist", () => {
  const specs = [];
  for (let i = 0; i < 6; i += 1)
    specs.push({ name: `same-asn-${i}`, speed: 50 - i, asn: 64500, country: ["US", "DE", "FR", "NL", "GB", "CA"][i] });
  for (let i = 0; i < 8; i += 1)
    specs.push({ name: `other-${i}`, speed: 20 - i, asn: 64600 + i, country: ["JP", "AU", "CH", "SE", "ES", "IT", "NO", "DK"][i] });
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
    specs.push({ name: `us-${i}`, speed: 50 - i, asn: 64500 + i, country: "US" });
  for (let i = 0; i < 5; i += 1)
    specs.push({ name: `de-${i}`, speed: 20 - i, asn: 64700 + i, country: "DE" });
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
    specs.push({ name: `only-${i}`, speed: 50 - i, asn: 64500, country: "US" });
  const { countries, healthById, speedByEndpoint } = bestFixture(specs);
  const names = topQualityVariants(countries, healthById, speedByEndpoint)
    .map((item) => item.name);
  assert.deepEqual(names, specs.slice(0, 10).map((spec) => spec.name));
});

test("Missing ASN is uncapped in Best diversity selection", () => {
  const specs = [];
  for (let i = 0; i < 10; i += 1)
    specs.push({ name: `no-asn-${i}`, speed: 30 - i, country: ["US", "DE", "FR", "NL", "GB", "CA", "JP", "AU", "CH", "SE"][i] });
  specs.push({ name: "unknown-fast", speed: 5, asn: 64999, country: "IT" });
  const { countries, healthById, speedByEndpoint } = bestFixture(specs);
  const names = topQualityVariants(countries, healthById, speedByEndpoint)
    .map((item) => item.name);
  assert.equal(names.length, 10);
  assert.ok(!names.includes("unknown-fast"));
});

test("Clean renders several hundred members in Mihomo and sing-box", () => {
  const specs = [];
  for (let i = 0; i < 500; i += 1)
    specs.push({ name: `bulk-${i}`, speed: 20, fraud: 5, asn: 64500 + (i % 20), country: "US" });
  const { countries, healthById, speedByEndpoint } = bestFixture(specs);
  const groups = groupVariants(countries, healthById, speedByEndpoint);
  assert.equal(groups.clean.length, 500);
  const yaml = mihomo([], countries, healthById, speedByEndpoint);
  const cleanBlock = yaml.split('- name: "Clean"')[1].split("rules:")[0];
  assert.equal(cleanBlock.match(/- "bulk-/g).length, 500);
  const config = JSON.parse(singbox([], countries, healthById, speedByEndpoint));
  const clean = config.outbounds.find((outbound) => outbound.tag === "Clean");
  assert.equal(clean.outbounds.length, 500);
});
