#!/usr/bin/env python3

import base64
import json
import unittest

from tools.verify import parse_proxy_uri


class TrojanTlsIsImplied(unittest.TestCase):

    def test_sni_without_security_still_builds_tls(self):
        out = parse_proxy_uri("trojan://secret@1.2.3.4:443?sni=x.example.com&type=tcp&fp=chrome")
        self.assertIn("tls", out)
        self.assertIs(out["tls"]["enabled"], True)
        self.assertEqual(out["tls"]["server_name"], "x.example.com")

    def test_security_none_does_not_strip_trojan_tls(self):
        out = parse_proxy_uri("trojan://secret@1.2.3.4:443?security=none&sni=x.example.com")
        self.assertIn("tls", out)

    def test_vless_is_not_treated_as_implied(self):
        out = parse_proxy_uri(
            "vless://user-id@1.2.3.4:443?encryption=none&security=none&type=tcp"
        )
        self.assertNotIn("tls", out)


class WebSocketEarlyData(unittest.TestCase):

    def test_ed_query_is_split_out_of_the_path(self):
        out = parse_proxy_uri(
            "vless://user-id@1.2.3.4:443?encryption=none&security=tls&type=ws"
            "&path=%2Fx%3Fed%3D2560&host=h.example.com"
        )
        transport = out["transport"]
        self.assertEqual(transport["path"], "/x")
        self.assertEqual(transport["max_early_data"], 2560)
        self.assertEqual(transport["early_data_header_name"], "Sec-WebSocket-Protocol")

    def test_plain_path_is_untouched(self):
        out = parse_proxy_uri(
            "vless://user-id@1.2.3.4:443?encryption=none&security=tls&type=ws&path=%2Fplain"
        )
        self.assertEqual(out["transport"]["path"], "/plain")
        self.assertNotIn("max_early_data", out["transport"])

    def test_vmess_ws_early_data_is_split_too(self):
        payload = base64.b64encode(json.dumps({
            "add": "example.com", "port": "443", "id": "user-id", "aid": "0",
            "net": "ws", "path": "/vm?ed=2048", "host": "h.example.com", "tls": "tls",
        }).encode()).decode()
        out = parse_proxy_uri("vmess://" + payload)
        self.assertEqual(out["transport"]["path"], "/vm")
        self.assertEqual(out["transport"]["max_early_data"], 2048)


class WebSocketHostFallback(unittest.TestCase):

    def test_host_falls_back_to_sni(self):
        out = parse_proxy_uri(
            "vless://user-id@1.2.3.4:443?encryption=none&security=tls&type=ws"
            "&path=%2Fonly&sni=s.example.com"
        )
        self.assertEqual(out["transport"]["headers"]["Host"], "s.example.com")

    def test_explicit_host_still_wins(self):
        out = parse_proxy_uri(
            "vless://user-id@1.2.3.4:443?encryption=none&security=tls&type=ws"
            "&path=%2Fonly&sni=s.example.com&host=explicit.example.com"
        )
        self.assertEqual(out["transport"]["headers"]["Host"], "explicit.example.com")


class VmessRawTransport(unittest.TestCase):

    def _vmess(self, **overrides):
        payload = {"add": "example.com", "port": "443", "id": "user-id", "aid": "0",
                   "net": "raw", "type": "none", "host": "", "path": "",
                   "tls": "tls", "sni": "x.example.com"}
        payload.update(overrides)
        return "vmess://" + base64.b64encode(json.dumps(payload).encode()).decode()

    def test_net_raw_parses_as_plain_tcp(self):
        out = parse_proxy_uri(self._vmess())
        self.assertEqual(out["type"], "vmess")
        self.assertNotIn("transport", out)

    def test_net_none_parses_as_plain_tcp(self):
        out = parse_proxy_uri(self._vmess(net="none"))
        self.assertNotIn("transport", out)


if __name__ == "__main__":
    unittest.main()
