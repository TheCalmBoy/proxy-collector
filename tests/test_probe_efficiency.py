#!/usr/bin/env python3

import asyncio
import copy
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))

import probe_egress  # noqa: E402
from probe_egress import (  # noqa: E402
    _apply_muse_confidence,
    _geo_consensus,
    _muse_probe,
    _update_egress_history,
)


def muse_sample(status):
    return {
        "status": status,
        "reason": "reachable_supported" if status == "accessible"
        else "challenge" if status == "blocked" else "unknown",
        "http_status": 200,
        "final_host": "muse.ai",
        "final_path": "/",
        "ttfb_ms": 200.0,
        "total_ms": 350.0,
        "fingerprint": "0123456789abcdef",
        "body_bytes": 4096,
        "embedded_country": "US",
        "embedded_locale": "en-US",
    }


def auth_sample(status="reachable"):
    return {
        "status": status,
        "reason": status,
        "http_status": 200,
        "final_host": "auth.meta.com",
        "final_path": "/",
    }


def scored_row(status, auth):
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
            "status": status,
            "reason": "reachable_supported" if status == "accessible"
            else "challenge" if status == "blocked" else "unknown",
            "rounds": 1,
            "http_status": 200,
            "final_host": "muse.ai",
            "final_path": "/",
            "auth": auth,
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


class AuthProbeEfficiencyTests(unittest.TestCase):
    def run_probe(self, status, egress_ip="192.0.2.1", cache=None):
        bounded = mock.AsyncMock(return_value=muse_sample(status))
        auth = mock.AsyncMock(return_value=auth_sample())
        with mock.patch.object(probe_egress, "_bounded_page_probe", bounded), \
                mock.patch.object(probe_egress, "_auth_probe", auth):
            sample = asyncio.run(_muse_probe(34567, egress_ip, cache))
        return sample, bounded, auth

    def test_auth_not_probed_when_muse_blocked_or_unknown(self):
        for status in ("blocked", "unknown"):
            sample, _, auth = self.run_probe(status)
            auth.assert_not_awaited()
            self.assertEqual(sample["auth"]["status"], "unknown")
            self.assertEqual(
                sample["auth"]["reason"],
                "not_probed_muse_not_accessible")

    def test_auth_probed_once_when_muse_accessible(self):
        sample, _, auth = self.run_probe("accessible")
        auth.assert_awaited_once()
        self.assertEqual(sample["auth"]["status"], "reachable")

    def test_auth_cached_per_egress_ip_within_cycle(self):
        bounded = mock.AsyncMock(
            side_effect=lambda *args, **kwargs: muse_sample("accessible"))
        auth = mock.AsyncMock(return_value=auth_sample())
        cache = {}
        with mock.patch.object(probe_egress, "_bounded_page_probe", bounded), \
                mock.patch.object(probe_egress, "_auth_probe", auth):
            samples = asyncio.run(self.gather_probes(cache))
        self.assertEqual(auth.await_count, 2)
        self.assertEqual(
            [s["auth"]["status"] for s in samples], ["reachable"] * 3)
        self.assertIsNot(samples[0]["auth"], samples[1]["auth"])

    async def gather_probes(self, cache):
        return await asyncio.gather(
            _muse_probe(34567, "192.0.2.1", cache),
            _muse_probe(34568, "192.0.2.1", cache),
            _muse_probe(34569, "192.0.2.2", cache),
        )

    def test_accessible_confidence_identical_with_cached_auth(self):
        direct, _, _ = self.run_probe("accessible")
        cached, _, _ = self.run_probe("accessible", cache={})
        row_a = scored_row("accessible", direct["auth"])
        row_b = scored_row("accessible", cached["auth"])
        self.assertEqual(
            _apply_muse_confidence(copy.deepcopy(row_a))["muse"]["confidence"],
            _apply_muse_confidence(copy.deepcopy(row_b))["muse"]["confidence"])

    def test_non_accessible_confidence_never_increases(self):
        skipped = {
            "status": "unknown",
            "reason": "not_probed_muse_not_accessible",
            "http_status": None,
            "final_host": None,
            "final_path": None,
        }
        for status in ("blocked", "unknown"):
            skipped_score = _apply_muse_confidence(
                copy.deepcopy(scored_row(status, skipped)))["muse"]["confidence"]
            for auth_status in ("reachable", "unknown", "challenged", "blocked"):
                previous_score = _apply_muse_confidence(copy.deepcopy(
                    scored_row(status, auth_sample(auth_status)))
                )["muse"]["confidence"]
                self.assertLessEqual(skipped_score, previous_score)

    def test_skipped_auth_does_not_pollute_history(self):
        row = scored_row("blocked", {
            "status": "unknown",
            "reason": "not_probed_muse_not_accessible",
        })
        row["last_ip"] = "192.0.2.1"
        row["muse"]["confidence"] = 10
        doc = _update_egress_history(None, {"exit-a": row})
        auth = doc["exits"]["exit-a"]["auth"]
        self.assertEqual(sum(auth.values()), 0.0)


if __name__ == "__main__":
    unittest.main()
