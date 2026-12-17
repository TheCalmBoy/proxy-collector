import test from "node:test";
import assert from "node:assert/strict";
import worker, { reply } from "../src/index.js";


const byteLength = (text) => new TextEncoder().encode(text).length;

const code = (i) => String.fromCharCode(65 + Math.floor(i / 26)) + String.fromCharCode(65 + (i % 26));
const CODES = Array.from({ length: 110 }, (_, i) => code(i));
const PER_COUNTRY = 60;
const TOTAL_EXITS = CODES.length * PER_COUNTRY;

const FEED = CODES.flatMap((c, ci) =>
  Array.from({ length: PER_COUNTRY }, (_, k) => `http://203.0.${ci}.${k + 1}:8080#${c}-${k + 1}`)
).join("\n");

const ENTRY_URI =
  "vless://11111111-2222-3333-4444-555555555555@9.9.9.9:443?encryption=none&type=tcp&security=none#entry";
const SECOND_ENTRY_URI = "socks://10.0.0.1:1080#second-entry";

function entry64(uri) {
  let bin = "";
  for (const b of new TextEncoder().encode(uri)) bin += String.fromCharCode(b);
  return encodeURIComponent(btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""));
}

function serveFeed() {
  globalThis.fetch = async (input) => {
    const u = String(input);
    if (u.includes("egress-health.json") || u.includes("enriched-configs.json"))
      return new Response("", { status: 404 });
    return new Response(FEED, { status: 200 });
  };
}


test("reply returns a body of any size untouched", async () => {
  const body = "x".repeat(2_000_000);
  const res = reply(body);
  assert.equal(res.headers.get("x-body-truncated"), null);
  assert.equal(res.status, 200);
  assert.equal(byteLength(await res.text()), 2_000_000);
});

test("reply keeps multibyte text whole", async () => {
  const body = "\u20ac".repeat(300_001);
  const res = reply(body);
  assert.equal(res.headers.get("x-body-truncated"), null);
  assert.equal(await res.text(), body);
});


test("a feed past the old 900 KB budget renders every exit, not a prefix", async () => {
  serveFeed();
  const started = Date.now();
  const res = await worker.fetch(
    new Request(`https://w.example/sub?format=mihomo&entry64=${entry64(ENTRY_URI)}&entry64=${entry64(SECOND_ENTRY_URI)}`), {});
  const elapsed = Date.now() - started;
  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let body = "";
  let chunks = 0;
  for (;;) {
    const part = await reader.read();
    if (part.done) break;
    chunks += 1;
    body += decoder.decode(part.value, { stream: true });
  }
  body += decoder.decode();

  assert.equal(res.status, 200);
  assert.ok(chunks > 1, `expected a streamed body, got ${chunks} chunk(s)`);
  assert.equal(res.headers.get("x-body-truncated"), null);
  assert.equal(res.headers.get("x-exits-dropped"), null);

  const chained = [...body.matchAll(/^    dialer-proxy: (".*")$/gm)].length;
  assert.equal(chained, TOTAL_EXITS * 2, `expected ${TOTAL_EXITS * 2} exit variants, saw ${chained}`);
  assert.ok(chained > 10_000, "the regression fixture must exercise a 10k+ profile");

  assert.ok(byteLength(body) > 900_000, `body was only ${byteLength(body)} bytes`);

  const proxyNames = [...body.matchAll(/^    name: (".*")$/gm)].map((m) => m[1]);
  const groupNames = [...body.matchAll(/^  - name: (".*")$/gm)].map((m) => m[1]);
  const defined = new Set([...proxyNames, ...groupNames]);
  for (const [, ref] of body.matchAll(/^      - (".*")$/gm))
    assert.ok(defined.has(ref), `group references a missing proxy: ${ref}`);

  console.log(`      (${chained} exits, ${byteLength(body)} bytes, ${elapsed}ms)`);
});


test("more entrypoints than the old 90 cap are all kept", async () => {
  serveFeed();
  const params = Array.from({ length: 200 }, (_, i) =>
    `entry64=${entry64(`socks://10.0.${Math.floor(i / 256)}.${i % 256}:1080#e${i}`)}`).join("&");
  const res = await worker.fetch(new Request(`https://w.example/sub?format=mihomo&${params}`), {});
  const body = await res.text();

  assert.equal(res.status, 200);
  assert.ok(body.includes("ET200"), "entry 200 should have been kept");
  assert.equal(body.includes("ET201"), false, "the request only carried 200 entries");
});


test("an entry longer than the old 9000-byte cap is accepted", async () => {
  serveFeed();
  const long = `vless://11111111-2222-3333-4444-555555555555@9.9.9.9:443?type=ws&path=/${"a".repeat(15_000)}#long`;
  assert.ok(byteLength(long) > 9000, "the fixture must exceed the removed cap");

  const res = await worker.fetch(new Request(`https://w.example/sub?format=mihomo&entry64=${entry64(long)}`), {});
  assert.equal(res.status, 200);
  assert.ok((await res.text()).includes("ET1"), "the long entry should be rendered");
});


test("an empty entry64 is still an error", async () => {
  serveFeed();
  const res = await worker.fetch(new Request("https://w.example/sub?format=mihomo&entry64="), {});
  assert.equal(res.status, 400);
  assert.equal((await res.json()).error, "invalid_entry64");
});
