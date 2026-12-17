"""Tests for the shared proxy URI parser (tools/proxy_uri.py).

Every pipeline stage reads the same share links. These tests pin the shared
parser's field extraction per scheme and its malformed-input contract, and
that verify/probe/main/country_consistency all delegate to the one
implementation instead of carrying copies that can drift again.
"""

import base64
import json
import unittest

from tools import probe_egress, verify
from tools.proxy_uri import (
    UnsupportedConfig,
    endpoint_host_port,
    parse_endpoint,
    parse_proxy_uri,
    parse_vmess,
    uri_query_params,
    uri_scheme,
)

UUID = "11111111-2222-3333-4444-555555555555"


def vmess_link(**overrides):
    payload = {
        "add": "vmess.example",
        "port": "443",
        "id": UUID,
        "aid": "0",
        "scy": "auto",
        "net": "ws",
        "host": "cdn.example",
        "path": "/ws",
        "tls": "tls",
        "sni": "cdn.example",
    }
    payload.update(overrides)
    return "vmess://" + base64.b64encode(json.dumps(payload).encode()).decode()


class SchemeFieldTests(unittest.TestCase):
    def test_vless_reality_fields(self):
        out = parse_proxy_uri(
            f"vless://{UUID}@vless.example:443?security=reality&type=tcp"
            "&sni=front.example&fp=chrome&pbk="
            + "A" * 43
            + "&sid=abcd&flow=xtls-rprx-vision#node"
        )
        self.assertEqual(out["type"], "vless")
        self.assertEqual(out["server"], "vless.example")
        self.assertEqual(out["server_port"], 443)
        self.assertEqual(out["uuid"], UUID)
        self.assertEqual(out["flow"], "xtls-rprx-vision")
        self.assertEqual(out["tls"]["server_name"], "front.example")
        self.assertEqual(out["tls"]["reality"]["short_id"], "abcd")
        self.assertEqual(out["tls"]["utls"]["fingerprint"], "chrome")

    def test_trojan_password_and_implied_tls(self):
        out = parse_proxy_uri("trojan://secret@trojan.example:8443?sni=front.example")
        self.assertEqual(out["type"], "trojan")
        self.assertEqual(out["password"], "secret")
        self.assertNotIn("uuid", out)
        self.assertTrue(out["tls"]["enabled"])
        self.assertEqual(out["tls"]["server_name"], "front.example")

    def test_vmess_payload_fields(self):
        out = parse_proxy_uri(vmess_link())
        self.assertEqual(out["type"], "vmess")
        self.assertEqual(out["server"], "vmess.example")
        self.assertEqual(out["server_port"], 443)
        self.assertEqual(out["uuid"], UUID)
        self.assertEqual(out["alter_id"], 0)
        self.assertEqual(out["transport"]["type"], "ws")
        self.assertEqual(out["transport"]["headers"]["Host"], "cdn.example")
        self.assertEqual(out["tls"]["server_name"], "cdn.example")

    def test_shadowsocks_sip002(self):
        auth = base64.urlsafe_b64encode(b"aes-256-gcm:secret").decode()
        out = parse_proxy_uri(f"ss://{auth}@ss.example:8388#node")
        self.assertEqual(out["type"], "shadowsocks")
        self.assertEqual(out["method"], "aes-256-gcm")
        self.assertEqual(out["password"], "secret")
        self.assertEqual(out["server_port"], 8388)

    def test_hysteria2_and_hy2_alias(self):
        for scheme in ("hysteria2", "hy2"):
            out = parse_proxy_uri(
                f"{scheme}://secret@hy.example:443?sni=front.example&insecure=1"
            )
            self.assertEqual(out["type"], "hysteria2")
            self.assertEqual(out["password"], "secret")
            self.assertTrue(out["tls"]["insecure"])

    def test_tuic_fields(self):
        out = parse_proxy_uri(
            f"tuic://{UUID}:secret@tuic.example:443?sni=front.example"
            "&congestion_control=bbr"
        )
        self.assertEqual(out["type"], "tuic")
        self.assertEqual(out["uuid"], UUID)
        self.assertEqual(out["password"], "secret")
        self.assertEqual(out["congestion_control"], "bbr")
        self.assertTrue(out["tls"]["enabled"])

    def test_anytls_fields(self):
        out = parse_proxy_uri("anytls://secret@any.example:443?sni=front.example")
        self.assertEqual(out["type"], "anytls")
        self.assertEqual(out["password"], "secret")
        self.assertTrue(out["tls"]["enabled"])

    def test_socks_and_http_credentials(self):
        out = parse_proxy_uri("socks5://user:p%40ss@socks.example:1080")
        self.assertEqual(out["type"], "socks")
        self.assertEqual(out["username"], "user")
        self.assertEqual(out["password"], "p@ss")
        out = parse_proxy_uri("http://user:secret@http.example:8080")
        self.assertEqual(out["type"], "http")
        self.assertNotIn("tls", out)
        out = parse_proxy_uri("https://user:secret@http.example:8443")
        self.assertTrue(out["tls"]["enabled"])

    def test_ipv6_host(self):
        out = parse_proxy_uri(f"vless://{UUID}@[2001:db8::1]:443?security=none")
        self.assertEqual(out["server"], "2001:db8::1")
        self.assertEqual(out["server_port"], 443)


class MalformedInputTests(unittest.TestCase):
    def assert_reason(self, uri, reason):
        with self.assertRaises(UnsupportedConfig) as ctx:
            parse_proxy_uri(uri)
        self.assertEqual(str(ctx.exception), reason)

    def test_empty_and_unknown_scheme(self):
        self.assert_reason("   ", "empty")
        self.assert_reason("wireguard://secret@example.com:443", "unsupported_scheme_wireguard")
        self.assert_reason("not-a-uri", "unsupported_scheme_")

    def test_missing_host_or_port(self):
        self.assert_reason(f"vless://{UUID}@example.com", "missing_host_or_port")
        self.assert_reason(f"vless://{UUID}@:443", "missing_host_or_port")

    def test_invalid_port(self):
        self.assert_reason(f"vless://{UUID}@example.com:99999", "invalid_port")
        self.assert_reason(f"vless://{UUID}@example.com:abc", "invalid_port")

    def test_invalid_ipv6_is_counted_not_raised_bare(self):
        self.assert_reason(f"vless://{UUID}@[::1:443?security=none", "unparseable_uri")

    def test_vmess_garbage_payloads(self):
        self.assert_reason("vmess://!!!not-base64!!!", "invalid_vmess_payload")
        not_a_dict = "vmess://" + base64.b64encode(b"[1, 2]").decode()
        self.assert_reason(not_a_dict, "invalid_vmess_payload")
        self.assert_reason(vmess_link(aid="banana"), "invalid_vmess_payload")
        self.assert_reason(vmess_link(port="banana"), "missing_host_or_port")
        self.assert_reason(vmess_link(add=""), "missing_host_or_port")

    def test_missing_credentials(self):
        self.assert_reason("trojan://example.com:443", "missing_uuid")
        self.assert_reason("hysteria2://example.com:443", "missing_password")
        self.assert_reason("ss://example.com:8388", "missing_ss_auth")

    def test_error_reasons_never_echo_credentials(self):
        secret = "s3cr3t-token-value"
        for uri in (
            f"wireguard://{secret}@example.com:443?token={secret}",
            f"vless://{secret}@example.com:99999?token={secret}",
            f"trojan://{secret}@[::1:443?token={secret}",
        ):
            with self.assertRaises(UnsupportedConfig) as ctx:
                parse_proxy_uri(uri)
            self.assertNotIn(secret, str(ctx.exception))


class EndpointHelperTests(unittest.TestCase):
    def test_parse_endpoint_scheme_and_host(self):
        self.assertEqual(
            parse_endpoint("trojan://secret@Example.com:443?sni=x#name"),
            ("trojan", "example.com"),
        )
        self.assertEqual(parse_endpoint(vmess_link()), ("vmess", "vmess.example"))
        self.assertEqual(parse_endpoint(""), (None, None))
        self.assertEqual(parse_endpoint("ftp://example.com:21"), (None, None))

    def test_parse_vmess_host_and_payload(self):
        host, data = parse_vmess(vmess_link())
        self.assertEqual(host, "vmess.example")
        self.assertEqual(data["id"], UUID)
        self.assertEqual(parse_vmess("vmess://!!!"), (None, None))

    def test_endpoint_host_port(self):
        self.assertEqual(
            endpoint_host_port("trojan://pw@GE.example:443?sni=x#DE-DC"),
            ("ge.example", 443),
        )
        self.assertEqual(
            endpoint_host_port("vmess://x@UPPER.Example:80#"), ("upper.example", 80)
        )
        self.assertIsNone(endpoint_host_port("notaproxy"))
        self.assertIsNone(endpoint_host_port(vmess_link()))
        self.assertIsNone(endpoint_host_port("trojan://pw@example.com:99999"))
        self.assertIsNone(
            endpoint_host_port(
                "hysteria2://pw@example.com:443", frozenset({"ss", "trojan"})
            )
        )
        self.assertEqual(
            endpoint_host_port("trojan://pw@[2001:db8::1]:443"),
            ("2001:db8::1", 443),
        )

    def test_scheme_and_query_peek(self):
        uri = "Trojan://secret@example.com:443?SNI=front.example&Type=ws#name"
        self.assertEqual(uri_scheme(uri), "trojan")
        self.assertEqual(
            uri_query_params(uri), {"sni": "front.example", "type": "ws"}
        )
        self.assertEqual(uri_scheme("vless://u@[::1:443"), "")
        self.assertEqual(uri_query_params("vless://u@[::1:443"), {})


class DelegationTests(unittest.TestCase):
    def test_stages_share_one_parser(self):
        self.assertIs(verify.parse_proxy_uri, parse_proxy_uri)
        self.assertIs(probe_egress.parse_proxy_uri, parse_proxy_uri)
        self.assertIs(verify.UnsupportedConfig, UnsupportedConfig)
        self.assertIs(probe_egress.UnsupportedConfig, UnsupportedConfig)

    def test_probe_accepts_what_verify_accepts(self):
        # Regression: the probe's stale parser copy rejected hysteria2,
        # tuic, and anytls configs that Phase 1 had already verified.
        for uri in (
            "hysteria2://secret@hy.example:443?sni=front.example",
            f"tuic://{UUID}:secret@tuic.example:443?sni=front.example",
            "anytls://secret@any.example:443?sni=front.example",
        ):
            self.assertEqual(
                probe_egress.parse_proxy_uri(uri), verify.parse_proxy_uri(uri)
            )


if __name__ == "__main__":
    unittest.main()
