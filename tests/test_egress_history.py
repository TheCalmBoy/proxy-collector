#!/usr/bin/env python3

import copy
import json
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))

from tools import probe_egress  # noqa: E402
from probe_egress import (  # noqa: E402
    _apply_muse_confidence,
    _geo_consensus,
    _history_summary,
    _load_egress_history,
    _muse_summary,
    _update_egress_history,
)

NOW = datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc)


def fresh_row(status="accessible", auth="reachable", confidence=90,
              adjustment=0.0, country="US", asn=64500, last_ip="192.0.2.1"):
    return {
        "primary_country": country,
        "last_ip": last_ip,
        "ip_changed": False,
        "classification": {
            "country": country,
            "countries": [country],
            "same_country": True,
            "type": "stable",
            "connection_type": "residential",
            "median_fraud_score": 0,
            "min_fraud_score": 0,
            "median_speed_mb_s": 40.0,
            "latency_ms_median": 50.0,
            "jitter_ms": 5.0,
            "asns": [asn] if asn else [],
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
            "ffraud_countries": [country],
        },
        "muse": {
            "status": status,
            "reason": "reachable_supported" if status == "accessible"
            else "region_unsupported" if status == "blocked" else "unknown",
            "rounds": 1,
            "http_status": 200,
            "final_host": "muse.ai",
            "final_path": "/",
            "auth": {"status": auth, "http_status": 200,
                     "final_host": "auth.meta.com", "reason": auth},
            "ttfb_ms_median": 200.0,
            "total_ms_median": 350.0,
            "fingerprint": "0123456789abcdef",
            "body_bytes": 4096,
            "embedded_country": country,
            "embedded_locale": "en-US",
            "confidence": confidence,
            "signals": {
                "geo": _geo_consensus([country], [country], [country]),
                "history": {"adjustment": adjustment},
            },
        },
    }


def entry(cycles=10, accessible=10.0, blocked=0.0, unknown=0.0,
          auth_reachable=10.0, auth_bad=0.0, ema=90.0, last_seen=None):
    return {
        "cycles": cycles,
        "verdicts": {"accessible": accessible, "blocked": blocked,
                     "unknown": unknown},
        "auth": {"reachable": auth_reachable, "challenged": auth_bad,
                 "blocked": 0.0, "unknown": 0.0},
        "confidence_ema": ema,
        "first_seen": (NOW - timedelta(days=2)).isoformat(),
        "last_seen": (last_seen or NOW).isoformat(),
        "country_churn": 0,
        "ip_churn": 0,
        "last_country": "US",
        "last_ip_hash": "0123456789abcdef",
    }


class HistoryLoadTests(unittest.TestCase):
    def test_absent_and_corrupt_history_degrade_to_empty(self):
        self.assertEqual(_load_egress_history(None)["exits"], {})
        self.assertEqual(
            _load_egress_history("/nonexistent/history.json")["asns"], {})
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "history.json"
            path.write_text("{not json")
            self.assertEqual(_load_egress_history(str(path))["exits"], {})
            path.write_text(json.dumps({"exits": "nope", "asns": []}))
            loaded = _load_egress_history(str(path))
            self.assertEqual(loaded["exits"], {})
            self.assertEqual(loaded["asns"], {})

    def test_round_trip_through_disk(self):
        doc = _update_egress_history(
            None, {"exit-a": fresh_row()}, now=NOW)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "egress-history.json"
            path.write_text(json.dumps(doc))
            loaded = _load_egress_history(str(path))
        self.assertEqual(loaded["exits"]["exit-a"]["cycles"], 1)
        self.assertEqual(loaded["asns"]["64500"]["cycles"], 1)
        self.assertNotIn("192.0.2.1", json.dumps(loaded))


class HistoryUpdateTests(unittest.TestCase):
    def test_decay_applies_by_elapsed_cycles(self):
        history = {"version": 1, "exits": {"exit-a": entry()}, "asns": {}}
        later = NOW + timedelta(hours=5)
        doc = _update_egress_history(
            history, {"exit-a": fresh_row()}, now=later)
        verdicts = doc["exits"]["exit-a"]["verdicts"]
        self.assertAlmostEqual(
            verdicts["accessible"], 10.0 * 0.97 ** 10 + 1.0, places=3)
        self.assertEqual(doc["exits"]["exit-a"]["cycles"], 11)

    def test_churn_counts_country_and_ip_changes(self):
        history = {"version": 1, "exits": {"exit-a": entry()}, "asns": {}}
        doc = _update_egress_history(
            history,
            {"exit-a": fresh_row(country="DE", last_ip="192.0.2.99")},
            now=NOW + timedelta(minutes=30))
        updated = doc["exits"]["exit-a"]
        self.assertEqual(updated["country_churn"], 1)
        self.assertEqual(updated["ip_churn"], 1)
        self.assertEqual(updated["last_country"], "DE")

    def test_prunes_entries_older_than_thirty_days(self):
        stale = entry(last_seen=NOW - timedelta(days=31))
        fresh = entry(last_seen=NOW - timedelta(days=29))
        history = {"version": 1,
                   "exits": {"old": stale, "kept": fresh},
                   "asns": {"64500": stale}}
        doc = _update_egress_history(history, {}, now=NOW)
        self.assertNotIn("old", doc["exits"])
        self.assertIn("kept", doc["exits"])
        self.assertEqual(doc["asns"], {})

    def test_size_caps_keep_most_recent(self):
        exits = {
            f"exit-{i}": entry(last_seen=NOW - timedelta(minutes=i))
            for i in range(probe_egress.HISTORY_MAX_EXITS + 5)
        }
        history = {"version": 1, "exits": exits, "asns": {}}
        doc = _update_egress_history(history, {}, now=NOW)
        self.assertEqual(
            len(doc["exits"]), probe_egress.HISTORY_MAX_EXITS)
        self.assertIn("exit-0", doc["exits"])

    def test_confidence_ema_uses_base_without_adjustment(self):
        history = {"version": 1,
                   "exits": {"exit-a": entry(ema=80.0)}, "asns": {}}
        doc = _update_egress_history(
            history,
            {"exit-a": fresh_row(confidence=95, adjustment=5.0)},
            now=NOW + timedelta(minutes=30))
        self.assertAlmostEqual(
            doc["exits"]["exit-a"]["confidence_ema"],
            0.8 * 80.0 + 0.2 * 90.0, places=2)


class HistoryAdjustmentTests(unittest.TestCase):
    def test_new_exit_is_neutral_even_with_known_asn(self):
        history = {"version": 1, "exits": {},
                   "asns": {"64500": entry(cycles=100, accessible=100.0)}}
        summary = _history_summary(history, "brand-new", 64500)
        self.assertEqual(summary["adjustment"], 0.0)
        self.assertEqual(summary["exit_cycles"], 0)
        self.assertEqual(summary["asn_cycles"], 100)

    def test_long_accessible_streak_earns_bounded_bonus(self):
        history = {"version": 1,
                   "exits": {"exit-a": entry()},
                   "asns": {"64500": entry(cycles=100, accessible=100.0,
                                           auth_reachable=100.0)}}
        summary = _history_summary(history, "exit-a", 64500)
        self.assertGreater(summary["adjustment"], 4.0)
        self.assertLessEqual(summary["adjustment"], 5.0)

    def test_long_blocked_streak_and_bad_auth_penalise_within_bounds(self):
        bad = entry(accessible=0.0, blocked=10.0, auth_reachable=0.0,
                    auth_bad=10.0, ema=10.0)
        history = {"version": 1, "exits": {"exit-a": bad},
                   "asns": {"64500": copy.deepcopy(bad)}}
        summary = _history_summary(history, "exit-a", 64500)
        self.assertLess(summary["adjustment"], -8.0)
        self.assertGreaterEqual(summary["adjustment"], -10.0)
        self.assertEqual(summary["auth_bad_fraction"], 1.0)

    def test_asn_signal_is_weaker_than_exit_signal(self):
        neutral_exit = entry(accessible=6.0, blocked=4.0, ema=60.0)
        good_asn = entry(cycles=100, accessible=100.0, auth_reachable=100.0)
        with_asn = _history_summary(
            {"version": 1, "exits": {"exit-a": copy.deepcopy(neutral_exit)},
             "asns": {"64500": good_asn}}, "exit-a", 64500)
        without_asn = _history_summary(
            {"version": 1, "exits": {"exit-a": copy.deepcopy(neutral_exit)},
             "asns": {}}, "exit-a", 64500)
        self.assertGreater(with_asn["adjustment"],
                           without_asn["adjustment"])
        self.assertLess(
            with_asn["adjustment"] - without_asn["adjustment"], 1.5)

    def test_adjustment_applies_before_caps(self):
        row = fresh_row(status="blocked", adjustment=5.0)
        muse = _apply_muse_confidence(copy.deepcopy(row))["muse"]
        self.assertLessEqual(muse["confidence"], 5)
        self.assertEqual(
            muse["signals"]["history"]["adjustment"], 5.0)

    def test_adjustment_is_clamped_and_idempotent(self):
        row = fresh_row(adjustment=500.0)
        first = _apply_muse_confidence(copy.deepcopy(row))["muse"]
        self.assertEqual(first["signals"]["history"]["adjustment"], 5.0)
        carried = copy.deepcopy(row)
        carried["muse"] = first
        second = _muse_summary(carried)
        self.assertEqual(second["confidence"], first["confidence"])
        self.assertEqual(
            second["signals"]["history"]["adjustment"], 5.0)

    def test_old_row_without_history_reads_neutral(self):
        row = fresh_row()
        del row["muse"]["signals"]["history"]
        muse = _apply_muse_confidence(copy.deepcopy(row))["muse"]
        self.assertEqual(muse["signals"]["history"]["adjustment"], 0.0)
        self.assertEqual(muse["signals"]["history"]["exit_cycles"], 0)


if __name__ == "__main__":
    unittest.main()
