import { mihomo } from "../src/index.js";

const proxies = [
  { type: "vless", name: "vless", server: "192.0.2.1", port: 443, uuid: "11111111-2222-3333-4444-555555555555", tls: { enabled: true, servername: "example.com" } },
  { type: "vmess", name: "vmess", server: "192.0.2.2", port: 443, uuid: "11111111-2222-3333-4444-555555555555", alterId: 0, cipher: "auto", tls: true },
  { type: "trojan", name: "trojan", server: "192.0.2.3", port: 443, password: "fixture-password", sni: "example.com" },
  { type: "ss", name: "shadowsocks", server: "192.0.2.4", port: 8388, cipher: "aes-128-gcm", password: "fixture-password" },
  { type: "socks", name: "socks", server: "192.0.2.5", port: 1080, username: "fixture", password: "fixture-password" },
  { type: "http", name: "http", server: "192.0.2.6", port: 8080 },
  { type: "hysteria2", name: "hysteria2", server: "192.0.2.7", port: 443, password: "fixture-password", sni: "example.com", obfs: "salamander", "obfs-password": "fixture-obfs" },
  { type: "tuic", name: "tuic", server: "192.0.2.8", port: 443, uuid: "11111111-2222-3333-4444-555555555555", password: "fixture-password", sni: "example.com", "udp-relay-mode": "native" },
  { type: "anytls", name: "anytls", server: "192.0.2.9", port: 443, password: "fixture-password", sni: "example.com", "client-fingerprint": "chrome" },
];
const countries = [{
  code: "US",
  variants: proxies.map((proxy, index) => ({
    proxy,
    name: `${proxy.name}-${index + 1}`,
    dialerProxy: "Entry-1",
  })),
}];
const entries = [{
  tag: "Entry-1",
  proxy: {
    type: "vless",
    name: "entry",
    server: "192.0.2.10",
    port: 443,
    uuid: "11111111-2222-3333-4444-555555555555",
    tls: true,
  },
}];
const cleanHealth = {};
const cleanSpeed = {};
for (let i = 0; i < 500; i += 1) {
  const server = `198.51.${Math.floor(i / 250)}.${(i % 250) + 1}`;
  const name = `clean-exit-${i + 1}`;
  countries[0].variants.push({
    proxy: {
      type: "vless",
      name,
      server,
      port: 443,
      uuid: "11111111-2222-3333-4444-555555555555",
      tls: { enabled: true, servername: "example.com" },
    },
    name,
    dialerProxy: "Entry-1",
  });
  cleanHealth[`clean-${i}`] = {
    server,
    server_port: 443,
    primary_country: "US",
    classification: {
      median_fraud_score: 5,
      connection_type: "residential",
      country: "US",
      countries: ["US"],
      asns: [64500 + (i % 20)],
    },
  };
  cleanSpeed[`${server}:443`] = 20;
}
process.stdout.write(mihomo(entries, countries, cleanHealth, cleanSpeed));
