#!/usr/bin/env python3

import asyncio
import copy
import json
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))

from tools import probe_egress  # noqa: E402
from probe_egress import (  # noqa: E402
    _apply_muse_confidence,
    _auth_classify,
    _bounded_page_probe,
    _classify_dynamic,
    _embedded_locale_tokens,
    _geo_consensus,
    _ip_api_geo_lookup,
    _muse_classify,
    _muse_confidence,
    _muse_summary,
    _muse_verdict,
    _page_meta,
)


def perfect_row():
    return {
        "primary_country": "US",
        "ip_changed": False,
        "classification": {
            "country": "US",
            "countries": ["US"],
            "same_country": True,
            "type": "stable",
            "connection_type": "residential",
            "median_fraud_score": 0,
            "min_fraud_score": 0,
            "median_speed_mb_s": 40.0,
            "latency_ms_median": 50.0,
            "jitter_ms": 5.0,
            "asns": [64500],
            "asn_stable": True,
            "as_organizations": ["Example ISP"],
            "timezones": ["America/New_York"],
            "risk_median": 0.0,
            "risk_values": [],
            "proxy_fraction": 0.0,
            "proxy_samples": 2,
            "vpn_fraction": 0.0,
            "vpn_samples": 2,
            "tor_fraction": 0.0,
            "tor_samples": 2,
            "ffraud_connection_types": ["residential"],
            "ffraud_countries": ["US"],
        },
        "muse": {
            "status": "accessible",
            "reason": "reachable_supported",
            "rounds": 1,
            "http_status": 200,
            "final_host": "muse.ai",
            "final_path": "/",
            "auth": {"status": "reachable", "http_status": 200,
                     "final_host": "auth.meta.com", "reason": "reachable"},
            "ttfb_ms_median": 200.0,
            "total_ms_median": 350.0,
            "fingerprint": "0123456789abcdef",
            "body_bytes": 4096,
            "embedded_country": "US",
            "embedded_locale": "en-US",
            "confidence": None,
            "signals": {"geo": _geo_consensus(["US"], ["US"], ["US"])},
        },
    }


def scored(row):
    return _apply_muse_confidence(copy.deepcopy(row))["muse"]


class SignalAggregationTests(unittest.TestCase):
    def test_classification_aggregates_discarded_signals(self):
        result = _classify_dynamic(
            ["192.0.2.1", "192.0.2.1"],
            [20.0, 22.0],
            [5, 15],
            ["US", "US"],
            [False, False],
            [50.0, 60.0],
            {
                "asn": [64500, "64500"],
                "as_organization": ["Example ISP", "Example ISP"],
                "timezone": ["America/New_York", "America/New_York"],
                "continent": ["NA", "NA"],
                "risk": [10, 30],
                "proxy": [False, True],
                "vpn": [False, False],
                "tor": [None, False],
                "connection_type": ["residential", "residential"],
                "ffraud_country": ["US", "us"],
            },
        )
        self.assertEqual(result["asns"], [64500])
        self.assertTrue(result["asn_stable"])
        self.assertEqual(result["risk_median"], 20.0)
        self.assertEqual(result["proxy_fraction"], 0.5)
        self.assertTrue(result["proxy_flag"])
        self.assertEqual(result["vpn_fraction"], 0.0)
        self.assertEqual(result["tor_samples"], 1)
        self.assertEqual(result["ffraud_countries"], ["US"])

    def test_asn_instability_is_visible(self):
        result = _classify_dynamic(
            ["192.0.2.1", "192.0.2.2"], [20.0, 20.0], [5, 5],
            ["US", "US"], [False, False], [50.0, 50.0],
            {"asn": [64500, 64501]},
        )
        self.assertEqual(result["asns"], [64500, 64501])
        self.assertFalse(result["asn_stable"])


class FakeGeoResponse:
    def __init__(self, status, payload, headers=None):
        self.status = status
        self.headers = headers or {}
        self._body = json.dumps(payload).encode() if payload is not None else b""

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self):
        return self._body


class GeoLookupTests(unittest.TestCase):
    def test_batch_lookup_normalises_entries(self):
        calls = []

        def opener(request, timeout):
            calls.append(json.loads(request.data.decode()))
            return FakeGeoResponse(200, [{
                "query": "192.0.2.1", "status": "success",
                "countryCode": "US", "hosting": False, "proxy": False,
                "as": "AS64500 Example ISP", "asname": "EXAMPLE",
                "isp": "Example ISP", "org": "Example",
            }], {"X-Rl": "14", "X-Ttl": "60"})

        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("MUSE_GEO_LOOKUP", None)
            result = _ip_api_geo_lookup(["192.0.2.1"], opener=opener)
        self.assertEqual(result["192.0.2.1"]["country"], "US")
        self.assertEqual(result["192.0.2.1"]["asn"], 64500)
        self.assertIn("countryCode", calls[0][0]["fields"])
        self.assertIn("query", calls[0][0]["fields"])

    def test_rate_limit_retries_once_with_backoff(self):
        responses = [
            FakeGeoResponse(429, None, {"X-Ttl": "2"}),
            FakeGeoResponse(200, [{
                "query": "192.0.2.1", "status": "success", "countryCode": "DE",
            }]),
        ]
        sleeps = []
        result = _ip_api_geo_lookup(
            ["192.0.2.1"],
            opener=lambda request, timeout: responses.pop(0),
            sleep=sleeps.append,
        )
        self.assertEqual(result["192.0.2.1"]["country"], "DE")
        self.assertEqual(sleeps, [3])

    def test_total_failure_degrades_to_empty(self):
        def opener(request, timeout):
            raise OSError("down")

        self.assertEqual(
            _ip_api_geo_lookup(["192.0.2.1"], opener=opener), {}
        )

    def test_kill_switch_skips_lookup(self):
        with mock.patch.dict(os.environ, {"MUSE_GEO_LOOKUP": "off"}):
            self.assertEqual(
                _ip_api_geo_lookup(
                    ["192.0.2.1"],
                    opener=lambda *a, **k: self.fail("must not be called"),
                ),
                {},
            )

    def test_consensus_levels_and_conflict(self):
        self.assertEqual(
            _geo_consensus(["US"], ["US"], ["US"])["consensus"], "agree"
        )
        self.assertEqual(
            _geo_consensus(["US"], [], [])["consensus"], "single_source"
        )
        self.assertEqual(_geo_consensus([], [], [])["consensus"], "none")
        disagree = _geo_consensus(["US"], ["DE"], [])
        self.assertEqual(disagree["consensus"], "disagree")
        self.assertFalse(disagree["eligibility_conflict"])
        conflict = _geo_consensus(["US"], ["MY"], [])
        self.assertEqual(conflict["consensus"], "disagree")
        self.assertTrue(conflict["eligibility_conflict"])


class AuthAndPageMetaTests(unittest.TestCase):
    def classify_auth(self, **overrides):
        args = {
            "returncode": 0,
            "http_status": 200,
            "final_host": "auth.muse.ai",
            "final_path": "/",
            "body": "<html>Log in with your Meta account</html>",
            "body_limit_reached": False,
        }
        args.update(overrides)
        return _auth_classify(**args)

    def test_auth_reachable_challenged_blocked_unknown(self):
        reachable = self.classify_auth()
        self.assertEqual(reachable["status"], "reachable")
        self.assertEqual(reachable["reason"], "sign_in_page")
        for host in ("muse.ai", "auth.meta.com"):
            self.assertEqual(
                self.classify_auth(
                    final_host=host, body="Mobile number or email address"
                )["status"],
                "reachable",
            )
        self.assertEqual(
            self.classify_auth(body="<html>welcome</html>")["status"],
            "unknown",
        )
        edge = self.classify_auth(
            final_host="auth.meta.com",
            http_status=400,
            body=(
                "<html><title>Error</title>"
                "<a href='https://www.facebook.com/'>Facebook</a></html>"
            ),
        )
        self.assertEqual(edge["status"], "reachable")
        self.assertEqual(edge["reason"], "auth_edge_error_page")
        self.assertEqual(
            self.classify_auth(
                final_host="auth.meta.com", http_status=400,
                body="<html><title>Error</title></html>",
            )["status"],
            "unknown",
        )
        self.assertEqual(
            self.classify_auth(
                body="Join the waitlist for Muse"
            )["status"],
            "blocked",
        )
        self.assertEqual(
            self.classify_auth(http_status=429)["status"], "unknown"
        )
        self.assertEqual(
            self.classify_auth(body="Please complete the captcha")["status"],
            "challenged",
        )
        self.assertEqual(
            self.classify_auth(final_path="/challenge/verify")["status"],
            "challenged",
        )
        self.assertEqual(
            self.classify_auth(http_status=403)["status"], "blocked"
        )
        self.assertEqual(
            self.classify_auth(http_status=503)["status"], "unknown"
        )
        self.assertEqual(
            self.classify_auth(final_host="example.com")["status"], "unknown"
        )
        for host in ("auth.muse.ai", "login.muse.ai", "muse.ai",
                     "auth.meta.com"):
            not_found = self.classify_auth(
                final_host=host, http_status=404, body="<html>not found</html>"
            )
            self.assertEqual(not_found["status"], "reachable")
            self.assertEqual(not_found["reason"], "auth_edge_not_found")
        self.assertEqual(
            self.classify_auth(
                final_host="example.com", http_status=404,
                body="<html>not found</html>",
            )["status"],
            "unknown",
        )
        self.assertEqual(
            self.classify_auth(
                http_status=404, body="Please complete the captcha"
            )["status"],
            "challenged",
        )
        self.assertEqual(
            self.classify_auth(
                http_status=404, body="Join the waitlist for Muse"
            )["status"],
            "blocked",
        )
        required = self.classify_auth(
            final_host="muse.ai", final_path="/login", http_status=401,
            body='{"error":"Authentication required"}',
        )
        self.assertEqual(required["status"], "reachable")
        self.assertEqual(required["reason"], "auth_required")
        self.assertEqual(
            self.classify_auth(
                final_host="example.com", final_path="/login",
                http_status=401,
                body='{"error":"Authentication required"}',
            )["status"],
            "blocked",
        )
        self.assertEqual(
            self.classify_auth(
                final_host="muse.ai", final_path="/login", http_status=401,
                body='{"error":"nope"}',
            )["status"],
            "blocked",
        )

    def test_auth_edge_not_found_lifts_cap_below_sign_in_page(self):
        sign_in = perfect_row()
        sign_in["muse"]["auth"]["reason"] = "sign_in_page"
        edge = perfect_row()
        edge["muse"]["auth"].update(
            {"http_status": 404, "final_host": "auth.muse.ai",
             "reason": "auth_edge_not_found"}
        )
        sign_in_muse = scored(sign_in)
        edge_muse = scored(edge)
        self.assertGreater(edge_muse["confidence"], 75)
        self.assertNotIn("auth_unverified", edge_muse["signals"]["caps"])
        self.assertEqual(
            sign_in_muse["signals"]["components"]["reachability"]
            - edge_muse["signals"]["components"]["reachability"],
            2.0,
        )

    def test_fingerprint_and_embedded_tokens(self):
        body = b'<html lang="en-US"><script>{"countryCode":"US"}</script></html>'
        meta = _page_meta(body, {"ttfb_ms": 123.4, "total_ms": 200.0})
        self.assertEqual(meta["body_bytes"], len(body))
        self.assertEqual(len(meta["fingerprint"]), 16)
        self.assertEqual(meta["embedded_country"], "US")
        self.assertEqual(meta["embedded_locale"], "en-US")
        self.assertEqual(meta["ttfb_ms"], 123.4)
        tokens = _embedded_locale_tokens('{"locale":"de-DE"}')
        self.assertEqual(tokens["embedded_country"], "DE")
        self.assertEqual(tokens["embedded_locale"], "de-DE")

    def test_muse_classify_carries_page_meta(self):
        meta = _page_meta(b"<title>Muse</title>", {"ttfb_ms": 99.0})
        result = _muse_classify(
            returncode=0, http_status=200, final_host="muse.ai",
            final_path="/", body="<title>Muse</title>",
            body_limit_reached=False, page_meta=meta,
        )
        self.assertEqual(result["status"], "accessible")
        self.assertEqual(result["ttfb_ms"], 99.0)
        self.assertEqual(result["fingerprint"], meta["fingerprint"])

    def test_bounded_probe_parses_timing_metadata(self):
        class FakeReader:
            def __init__(self, value):
                self.value = bytearray(value)

            async def read(self, size=-1):
                if size < 0:
                    size = len(self.value)
                chunk = bytes(self.value[:size])
                del self.value[:size]
                return chunk

        class FakeWriter:
            def write(self, value):
                pass

            async def drain(self):
                return None

            def close(self):
                return None

        class FakeProcess:
            def __init__(self):
                self.returncode = 0
                self.stdin = FakeWriter()
                self.stdout = FakeReader(b"<title>Muse</title>")
                metadata = (
                    "__MUSE_META__https://muse.ai/\t200\t0.010\t0.020"
                    "\t0.030\t0.123\t0.200\t1234"
                ).encode()
                self.stderr = FakeReader(metadata)

            async def wait(self):
                return 0

            def kill(self):
                self.returncode = -9

        with mock.patch.object(
            probe_egress.asyncio,
            "create_subprocess_exec",
            new=mock.AsyncMock(return_value=FakeProcess()),
        ):
            result = asyncio.run(_bounded_page_probe(
                34567, "https://muse.ai/", "MUSE", _muse_classify, 65536
            ))
        self.assertEqual(result["status"], "accessible")
        self.assertEqual(result["ttfb_ms"], 123.0)
        self.assertEqual(result["total_ms"], 200.0)
        self.assertEqual(result["timing_ms"]["appconnect_ms"], 30.0)
        self.assertEqual(result["size_download"], 1234)


class ConfidenceTests(unittest.TestCase):
    def test_perfect_exit_scores_in_the_nineties(self):
        muse = scored(perfect_row())
        self.assertGreaterEqual(muse["confidence"], 90)
        self.assertEqual(
            set(muse["signals"]["components"]),
            {"eligibility_geo", "reputation", "reachability",
             "performance_stability"},
        )
        self.assertEqual(muse["signals"]["geo"]["consensus"], "agree")

    def test_region_unsupported_scores_near_zero(self):
        row = perfect_row()
        row["primary_country"] = "MY"
        row["classification"]["country"] = "MY"
        row["classification"]["countries"] = ["MY"]
        row["muse"]["status"] = "blocked"
        row["muse"]["reason"] = "region_unsupported"
        row["muse"]["signals"] = {"geo": _geo_consensus(["MY"], ["MY"], [])}
        muse = scored(row)
        self.assertLessEqual(muse["confidence"], 5)
        self.assertIn("region_unsupported", muse["signals"]["caps"])

    def test_challenge_blocked_and_unknown_are_capped(self):
        row = perfect_row()
        row["muse"]["status"] = "blocked"
        row["muse"]["reason"] = "challenge"
        self.assertLessEqual(scored(row)["confidence"], 20)
        row = perfect_row()
        row["muse"]["status"] = "unknown"
        row["muse"]["reason"] = "transient_http_status"
        self.assertLessEqual(scored(row)["confidence"], 40)

    def test_each_bad_signal_reduces_score(self):
        base = scored(perfect_row())["confidence"]
        variants = []

        row = perfect_row()
        row["classification"]["connection_type"] = "datacenter"
        row["classification"]["ffraud_connection_types"] = ["datacenter"]
        variants.append(row)

        row = perfect_row()
        row["classification"]["proxy_fraction"] = 1.0
        variants.append(row)

        row = perfect_row()
        row["classification"]["vpn_fraction"] = 1.0
        variants.append(row)

        row = perfect_row()
        row["classification"]["tor_fraction"] = 1.0
        variants.append(row)

        row = perfect_row()
        row["classification"]["median_fraud_score"] = 90
        variants.append(row)

        row = perfect_row()
        row["classification"]["type"] = "dynamic-country"
        variants.append(row)

        row = perfect_row()
        row["classification"]["same_country"] = False
        row["classification"]["countries"] = ["US", "CA"]
        variants.append(row)

        row = perfect_row()
        row["ip_changed"] = True
        variants.append(row)

        row = perfect_row()
        row["muse"]["signals"] = {"geo": _geo_consensus(["US"], ["DE"], [])}
        variants.append(row)

        row = perfect_row()
        row["muse"]["auth"] = {"status": "challenged", "reason": "challenge"}
        variants.append(row)

        row = perfect_row()
        row["muse"]["ttfb_ms_median"] = 2500.0
        variants.append(row)

        for index, variant in enumerate(variants):
            self.assertLess(scored(variant)["confidence"], base, index)

    def test_geo_disagreement_and_auth_challenge_cap_hard(self):
        row = perfect_row()
        row["muse"]["signals"] = {"geo": _geo_consensus(["US"], ["MY"], [])}
        muse = scored(row)
        self.assertLessEqual(muse["confidence"], 50)
        self.assertIn("geo_eligibility_conflict", muse["signals"]["caps"])

        row = perfect_row()
        row["muse"]["auth"] = {"status": "blocked", "reason": "http_403"}
        muse = scored(row)
        self.assertLessEqual(muse["confidence"], 45)
        self.assertEqual(muse["status"], "accessible")

    def test_missing_signals_never_produce_a_top_score(self):
        row = perfect_row()
        row["classification"] = {
            "country": "US", "countries": ["US"], "same_country": True,
            "type": "stable",
        }
        row["muse"]["auth"] = {}
        row["muse"]["ttfb_ms_median"] = None
        row["muse"]["signals"] = {"geo": _geo_consensus(["US"], [], [])}
        muse = scored(row)
        self.assertLess(muse["confidence"], 80)

    def test_embedded_country_default_never_caps(self):
        row = perfect_row()
        row["primary_country"] = "DE"
        row["classification"]["country"] = "DE"
        row["classification"]["countries"] = ["DE"]
        row["classification"]["ffraud_countries"] = ["DE"]
        row["muse"]["signals"] = {"geo": _geo_consensus(["DE"], ["DE"], ["DE"])}
        row["muse"]["embedded_country"] = "US"
        row["muse"]["embedded_locale"] = "en-US"
        muse = scored(row)
        self.assertGreaterEqual(muse["confidence"], 90)
        self.assertNotIn(
            "embedded_country_disagree", muse["signals"]["caps"]
        )
        self.assertEqual(
            muse["signals"]["reachability"]["embedded_country"], "US"
        )
        row["muse"]["embedded_country"] = "MY"
        muse = scored(row)
        self.assertGreaterEqual(muse["confidence"], 90)
        self.assertNotIn(
            "embedded_country_unsupported", muse["signals"]["caps"]
        )

    def test_zero_timing_samples_are_missing_not_instant(self):
        meta = _page_meta(b"<title>Muse</title>", {
            "ttfb_ms": 0.0, "total_ms": -5.0, "connect_ms": 0,
        })
        self.assertIsNone(meta["ttfb_ms"])
        self.assertIsNone(meta["total_ms"])
        self.assertIsNone(meta["timing_ms"]["connect_ms"])
        verdict = _muse_verdict([
            {"status": "accessible", "reason": "reachable",
             "ttfb_ms": 0.0, "total_ms": 0.0},
            {"status": "accessible", "reason": "reachable",
             "ttfb_ms": 200.0, "total_ms": 300.0},
        ], ["US"])
        self.assertEqual(verdict["ttfb_ms_median"], 200.0)
        self.assertEqual(verdict["total_ms_median"], 300.0)
        zero_only = _muse_verdict([
            {"status": "accessible", "reason": "reachable",
             "ttfb_ms": 0.0, "total_ms": -1.0},
        ], ["US"])
        self.assertIsNone(zero_only["ttfb_ms_median"])
        self.assertIsNone(zero_only["total_ms_median"])
        row = perfect_row()
        row["muse"]["ttfb_ms_median"] = 0.0
        zero_score = scored(row)
        row["muse"]["ttfb_ms_median"] = None
        self.assertEqual(
            zero_score["signals"]["components"]["performance_stability"],
            scored(row)["signals"]["components"]["performance_stability"],
        )

    def test_old_row_confidence_is_null(self):
        row = {
            "primary_country": "US",
            "classification": {"country": "US", "countries": ["US"]},
            "muse": {"status": "accessible", "rounds": 1,
                     "http_status": 200, "final_host": "muse.ai",
                     "final_path": "/"},
        }
        muse = _muse_summary(row)
        self.assertEqual(muse["status"], "accessible")
        self.assertIsNone(muse["confidence"])

    def test_carried_row_regating_caps_confidence(self):
        row = perfect_row()
        row = _apply_muse_confidence(row)
        self.assertGreaterEqual(row["muse"]["confidence"], 90)
        row["primary_country"] = "MY"
        row["classification"]["country"] = "MY"
        row["classification"]["countries"] = ["MY"]
        muse = _muse_summary(row)
        self.assertEqual(muse["status"], "blocked")
        self.assertEqual(muse["reason"], "region_unsupported")
        self.assertLessEqual(muse["confidence"], 5)

    def test_confidence_recompute_is_idempotent(self):
        row = _apply_muse_confidence(perfect_row())
        once = _muse_summary(row)
        twice = _muse_summary({**row, "muse": once})
        self.assertEqual(once["confidence"], twice["confidence"])
        self.assertEqual(once["signals"], twice["signals"])

    def test_direct_confidence_function_matches_apply(self):
        row = perfect_row()
        confidence, signals = _muse_confidence(row)
        self.assertEqual(confidence, scored(row)["confidence"])
        self.assertIn("components", signals)


if __name__ == "__main__":
    unittest.main()
