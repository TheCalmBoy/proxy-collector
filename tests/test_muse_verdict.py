#!/usr/bin/env python3

import os
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))

from probe_egress import (  # noqa: E402
    MUSE_SUPPORTED_COUNTRIES_DEFAULT,
    _muse_classify,
    _muse_summary,
    _muse_supported_countries,
    _muse_verdict,
)

APP_PAGE = "<html><head><title>Muse</title></head><body>app</body></html>"


def classify(**overrides):
    args = {
        "returncode": 0,
        "http_status": 200,
        "final_host": "muse.ai",
        "final_path": "/",
        "body": APP_PAGE,
        "body_limit_reached": False,
    }
    args.update(overrides)
    return _muse_classify(**args)


class MuseClassifyTests(unittest.TestCase):
    def test_app_page_on_muse_host_is_accessible(self):
        v = classify()
        self.assertEqual(v["status"], "accessible")
        self.assertEqual(v["http_status"], 200)
        self.assertEqual(v["final_host"], "muse.ai")
        self.assertEqual(v["final_path"], "/")

    def test_canonical_signature_on_subdomain_is_accessible(self):
        body = '<link rel="canonical" href="https://muse.ai/">'
        v = classify(final_host="www.muse.ai", body=body)
        self.assertEqual(v["status"], "accessible")

    def test_explicit_rejections_are_blocked(self):
        for status in (401, 403):
            self.assertEqual(classify(http_status=status)["status"], "blocked")

    def test_challenge_and_unavailable_pages_are_blocked(self):
        bodies = [
            "<title>Just a moment...</title>",
            "Please complete the captcha to continue",
            "Verify you are human",
            "Muse is not available in your country",
            "Your region is not supported",
            "Access denied",
        ]
        for body in bodies:
            self.assertEqual(classify(body=body)["status"], "blocked", body)

    def test_waitlist_wordings_are_blocked_with_waitlist_reason(self):
        bodies = [
            "You're on the waitlist. Muse isn't available in your country "
            "or region yet",
            "You\u2019re on the waitlist. Muse isn\u2019t available in your "
            "country or region yet",
            "Join the waitlist for Muse",
            "Join the waitlist",
            "You are on the waiting list for Muse in your region",
        ]
        for body in bodies:
            v = classify(body=APP_PAGE + body)
            self.assertEqual(v["status"], "blocked", body)
            self.assertEqual(v["reason"], "waitlist", body)

    def test_isnt_available_wording_is_blocked(self):
        for body in (
            "Muse isn't available in your country or region yet",
            "Muse isn\u2019t available in your region yet",
            "Muse is not available in your region",
        ):
            v = classify(body=APP_PAGE + body)
            self.assertEqual(v["status"], "blocked", body)
            self.assertEqual(v["reason"], "region_unsupported", body)

    def test_blocked_reasons_distinguish_challenge_and_http(self):
        self.assertEqual(
            classify(body="Please complete the captcha")["reason"], "challenge"
        )
        self.assertEqual(classify(http_status=401)["reason"], "http_401")
        self.assertEqual(classify(http_status=403)["reason"], "http_403")
        self.assertEqual(
            classify(final_path="/challenge/verify")["reason"], "challenge"
        )

    def test_challenge_path_is_blocked(self):
        v = classify(final_path="/challenge/verify")
        self.assertEqual(v["status"], "blocked")

    def test_blocked_signature_beats_app_signature(self):
        v = classify(body=APP_PAGE + " captcha")
        self.assertEqual(v["status"], "blocked")

    def test_rate_limit_and_server_errors_are_unknown(self):
        for status in (429, 500, 503):
            v = classify(http_status=status)
            self.assertEqual(v["status"], "unknown", status)
            self.assertNotEqual(v["status"], "accessible")

    def test_transport_failure_is_unknown(self):
        v = classify(returncode=28, http_status=0, body="")
        self.assertEqual(v["status"], "unknown")

    def test_body_cap_exit_is_the_expected_bounded_read(self):
        v = classify(returncode=63, body_limit_reached=True)
        self.assertEqual(v["status"], "accessible")
        self.assertTrue(v["body_truncated"])

    def test_unrecognised_page_is_unknown_not_accessible(self):
        v = classify(body="<html><body>ordinary html</body></html>")
        self.assertEqual(v["status"], "unknown")

    def test_app_signature_on_foreign_host_is_unknown(self):
        v = classify(final_host="example.com")
        self.assertEqual(v["status"], "unknown")

    def test_redirect_status_without_app_page_is_unknown(self):
        v = classify(http_status=302, body="")
        self.assertEqual(v["status"], "unknown")


class MuseVerdictTests(unittest.TestCase):
    def test_accessible_sample_is_accessible(self):
        v = _muse_verdict([
            {"status": "accessible", "http_status": 200,
             "final_host": "muse.ai", "final_path": "/"},
        ], ["US"])
        self.assertEqual(v["status"], "accessible")
        self.assertEqual(v["reason"], "reachable_supported")
        self.assertEqual(v["rounds"], 1)
        self.assertEqual(v["final_host"], "muse.ai")

    def test_accessible_in_unsupported_country_is_blocked(self):
        for country in ("MY", "VN", "ZA", "AR", "UA", "IN", "my"):
            v = _muse_verdict([{"status": "accessible", "http_status": 200}],
                              [country])
            self.assertEqual(v["status"], "blocked", country)
            self.assertEqual(v["reason"], "region_unsupported", country)

    def test_accessible_with_mixed_countries_is_blocked(self):
        v = _muse_verdict([{"status": "accessible"}], ["US", "MY"])
        self.assertEqual(v["status"], "blocked")
        self.assertEqual(v["reason"], "region_unsupported")

    def test_accessible_without_country_evidence_is_unknown(self):
        for countries in (None, [], [None], [""], ["XX"], ["unknown"]):
            v = _muse_verdict([{"status": "accessible", "http_status": 200}],
                              countries)
            self.assertEqual(v["status"], "unknown", countries)
            self.assertEqual(v["reason"], "country_unknown", countries)

    def test_blocked_stays_blocked_regardless_of_country(self):
        for countries in (["US"], ["MY"], [], None):
            v = _muse_verdict(
                [{"status": "blocked", "reason": "waitlist"}], countries
            )
            self.assertEqual(v["status"], "blocked", countries)
            self.assertEqual(v["reason"], "waitlist", countries)

    def test_unknown_stays_unknown_and_keeps_reason(self):
        v = _muse_verdict(
            [{"status": "unknown", "error": "transient_http_status"}], ["MY"]
        )
        self.assertEqual(v["status"], "unknown")
        self.assertEqual(v["reason"], "transient_http_status")

    def test_blocked_wins_over_accessible(self):
        v = _muse_verdict([{"status": "accessible"}, {"status": "blocked"}])
        self.assertEqual(v["status"], "blocked")
        self.assertEqual(v["rounds"], 2)

    def test_never_checked_is_unknown_not_accessible(self):
        v = _muse_verdict([{"status": "unknown"}, None])
        self.assertEqual(v["status"], "unknown")
        self.assertEqual(v["rounds"], 0)

    def test_empty_and_not_probed_histories_are_unknown(self):
        for history in ([], [{"status": "unknown", "error": "not_probed"}]):
            v = _muse_verdict(history)
            self.assertEqual(v["status"], "unknown")
            self.assertEqual(v["rounds"], 0)
            self.assertIsNone(v["http_status"])

    def test_unknown_rounds_do_not_dilute_a_real_verdict(self):
        v = _muse_verdict([
            {"status": "unknown", "http_status": 429},
            {"status": "accessible", "http_status": 200,
             "final_host": "muse.ai", "final_path": "/"},
        ], ["DE"])
        self.assertEqual(v["status"], "accessible")
        self.assertEqual(v["rounds"], 1, "only the answered rounds count")


class MuseSummaryTests(unittest.TestCase):
    def test_old_row_without_muse_field_reads_unknown(self):
        v = _muse_summary({"classification": {"type": "stable"}})
        self.assertEqual(v["status"], "unknown")
        self.assertEqual(v["rounds"], 0)

    def test_malformed_muse_field_reads_unknown(self):
        for row in (None, {}, {"muse": "accessible"},
                    {"muse": {"status": "clean"}}):
            self.assertEqual(_muse_summary(row)["status"], "unknown")

    def test_valid_summary_passes_through(self):
        row = {"muse": {"status": "blocked", "rounds": 1, "http_status": 403,
                        "final_host": "muse.ai", "final_path": "/"}}
        v = _muse_summary(row)
        self.assertEqual(v["status"], "blocked")
        self.assertEqual(v["reason"], "http_403")
        self.assertEqual(v["http_status"], 403)

    def test_carried_accessible_row_is_regated_by_country(self):
        muse = {"status": "accessible", "rounds": 1, "http_status": 200,
                "final_host": "muse.ai", "final_path": "/"}
        supported = {"muse": dict(muse), "primary_country": "us",
                     "classification": {"country": "US", "countries": ["US"]}}
        v = _muse_summary(supported)
        self.assertEqual(v["status"], "accessible")
        self.assertEqual(v["reason"], "reachable_supported")

        unsupported = {"muse": dict(muse), "primary_country": "MY",
                       "classification": {"country": "MY",
                                          "countries": ["MY"]}}
        v = _muse_summary(unsupported)
        self.assertEqual(v["status"], "blocked")
        self.assertEqual(v["reason"], "region_unsupported")

        mixed = {"muse": dict(muse), "primary_country": None,
                 "classification": {"country": None,
                                    "countries": ["US", "VN"]}}
        self.assertEqual(_muse_summary(mixed)["status"], "blocked")

        no_evidence = {"muse": dict(muse), "primary_country": None,
                       "classification": {"country": None, "countries": []}}
        v = _muse_summary(no_evidence)
        self.assertEqual(v["status"], "unknown")
        self.assertEqual(v["reason"], "country_unknown")

    def test_regating_is_idempotent(self):
        row = {"muse": {"status": "accessible", "rounds": 1,
                        "http_status": 200, "final_host": "muse.ai",
                        "final_path": "/"},
               "primary_country": "ZA",
               "classification": {"country": "ZA", "countries": ["ZA"]}}
        once = _muse_summary(row)
        twice = _muse_summary({**row, "muse": once})
        self.assertEqual(once, twice)
        self.assertEqual(twice["status"], "blocked")


class MuseSupportedCountriesTests(unittest.TestCase):
    def test_default_set_contents(self):
        for code in ("US", "GB", "DE", "FR", "CH", "JP", "SG", "AU", "AE"):
            self.assertIn(code, MUSE_SUPPORTED_COUNTRIES_DEFAULT)
        for code in ("IN", "MY", "VN", "ZA", "AR", "UA", "CN", "RU"):
            self.assertNotIn(code, MUSE_SUPPORTED_COUNTRIES_DEFAULT)
        eu = {"AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI", "FR",
              "DE", "GR", "HU", "IE", "IT", "LV", "LT", "LU", "MT", "NL",
              "PL", "PT", "RO", "SK", "SI", "ES", "SE"}
        self.assertTrue(eu.issubset(MUSE_SUPPORTED_COUNTRIES_DEFAULT))

    def test_env_override_replaces_default(self):
        with mock.patch.dict(os.environ,
                             {"MUSE_SUPPORTED_COUNTRIES": "in, my ,US"}):
            self.assertEqual(
                _muse_supported_countries(), frozenset({"IN", "MY", "US"})
            )
            v = _muse_verdict([{"status": "accessible"}], ["IN"])
            self.assertEqual(v["status"], "accessible")
            v = _muse_verdict([{"status": "accessible"}], ["DE"])
            self.assertEqual(v["status"], "blocked")

    def test_invalid_or_empty_override_falls_back_to_default(self):
        for raw in ("", "  ", "USA", "US,XX", "U1", ","):
            with mock.patch.dict(os.environ,
                                 {"MUSE_SUPPORTED_COUNTRIES": raw}):
                self.assertEqual(
                    _muse_supported_countries(),
                    MUSE_SUPPORTED_COUNTRIES_DEFAULT,
                    raw,
                )


if __name__ == "__main__":
    unittest.main()
