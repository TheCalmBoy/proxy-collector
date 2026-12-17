#!/usr/bin/env python3
"""Egress quality statistics must describe the typical round, not the best.

Ranking used to read the minimum fraud score and maximum speed, so one
lucky round could label a dirty, slow exit as clean and fast. The
classification now publishes medians and latency percentiles alongside
the legacy best-case fields, and the dynamic-subgroup gate reads the
medians. Empty histories must stay honest: no samples means no median
fraud or latency claim, never a fabricated zero.
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from probe_egress import _classify_dynamic, _median, _percentile  # noqa: E402


class MedianTests(unittest.TestCase):
    def test_empty_history_has_no_median(self):
        self.assertIsNone(_median([]))

    def test_single_sample_is_its_own_median(self):
        self.assertEqual(_median([42.0]), 42.0)

    def test_odd_count_takes_the_middle_sample(self):
        self.assertEqual(_median([90, 10, 50]), 50)

    def test_even_count_averages_the_two_middle_samples(self):
        self.assertEqual(_median([10, 20, 30, 100]), 25.0)


class PercentileTests(unittest.TestCase):
    def test_empty_history_has_no_percentile(self):
        self.assertIsNone(_percentile([], 0.95))

    def test_single_sample_is_its_own_p95(self):
        self.assertEqual(_percentile([123.0], 0.95), 123.0)

    def test_p95_is_an_observed_sample_not_an_interpolation(self):
        samples = [float(value) for value in range(1, 21)]
        self.assertEqual(_percentile(samples, 0.95), 19.0)

    def test_p95_of_two_samples_is_the_slower_one(self):
        self.assertEqual(_percentile([80.0, 400.0], 0.95), 400.0)


class ClassificationStatsTests(unittest.TestCase):
    def classify(self, **overrides):
        args = {
            "ip_history": ["10.0.0.1"],
            "speed_history": [2.0],
            "fraud_scores": [10],
            "countries": ["DE"],
            "hosting_history": [False],
            "latency_history": [100.0],
        }
        args.update(overrides)
        return _classify_dynamic(**args)

    def test_median_fraud_is_published_beside_the_minimum(self):
        result = self.classify(fraud_scores=[5, 80, 90])
        self.assertEqual(result["min_fraud_score"], 5)
        self.assertEqual(result["median_fraud_score"], 80)

    def test_median_speed_is_published_beside_avg_and_max(self):
        result = self.classify(speed_history=[1.0, 2.0, 30.0])
        self.assertEqual(result["median_speed_mb_s"], 2.0)
        self.assertEqual(result["max_speed_mb_s"], 30.0)

    def test_latency_median_p95_and_jitter(self):
        result = self.classify(latency_history=[100.0, 200.0])
        self.assertEqual(result["latency_ms_median"], 150.0)
        self.assertEqual(result["latency_ms_p95"], 200.0)
        self.assertEqual(result["jitter_ms"], 50.0)
        self.assertEqual(result["latency_samples"], 2)

    def test_missing_latency_history_is_unknown_not_zero(self):
        result = self.classify(latency_history=None)
        self.assertIsNone(result["latency_ms_median"])
        self.assertIsNone(result["latency_ms_p95"])
        self.assertIsNone(result["jitter_ms"])
        self.assertEqual(result["latency_samples"], 0)

    def test_none_and_nonpositive_latency_samples_are_ignored(self):
        result = self.classify(latency_history=[None, 0, -5, 120.0])
        self.assertEqual(result["latency_ms_median"], 120.0)
        self.assertEqual(result["latency_samples"], 1)

    def test_empty_fraud_history_has_no_median_claim(self):
        result = self.classify(fraud_scores=[None, None])
        self.assertIsNone(result["median_fraud_score"])
        self.assertEqual(result["min_fraud_score"], 100)

    def test_dynamic_gate_reads_median_fraud_not_the_best_round(self):
        result = self.classify(
            ip_history=["10.0.0.1", "10.0.0.2"],
            speed_history=[5.0, 5.0, 5.0],
            fraud_scores=[5, 80, 90],
            countries=["DE", "DE"],
        )
        self.assertEqual(result["subgroup"], "rejected")

    def test_dynamic_gate_accepts_a_typically_clean_exit(self):
        result = self.classify(
            ip_history=["10.0.0.1", "10.0.0.2"],
            speed_history=[5.0, 5.0, 5.0],
            fraud_scores=[10, 20, 90],
            countries=["DE", "DE"],
        )
        self.assertEqual(result["subgroup"], "dynamic-country-DE")


if __name__ == "__main__":
    unittest.main()
