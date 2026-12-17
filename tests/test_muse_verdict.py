#!/usr/bin/env python3
"""The Muse access flag must be able to say "I don't know".

Probing muse.ai through an exit produces three genuinely different answers,
and collapsing any two of them is a bug that shows up as a bad node being
trusted:

  accessible - muse.ai served its app/landing page from this exit
  blocked    - an explicit rejection, challenge, or unavailable page
  unknown    - rate limit, server error, transport failure, or a page we
               do not recognise; we have no evidence either way

The dangerous collapse is unknown -> accessible, which credits a node we
never managed to check. The other dangerous collapse is accessible ->
blocked on a transient failure, which would throw away working nodes.
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))

from probe_egress import _muse_classify, _muse_summary, _muse_verdict  # noqa: E402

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
        ])
        self.assertEqual(v["status"], "accessible")
        self.assertEqual(v["rounds"], 1)
        self.assertEqual(v["final_host"], "muse.ai")

    def test_blocked_wins_over_accessible(self):
        # One round was refused. The user who meets that block has lost the
        # node, so averaging it away would hide the only thing worth knowing.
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
        ])
        self.assertEqual(v["status"], "accessible")
        self.assertEqual(v["rounds"], 1, "only the answered rounds count")


class MuseSummaryTests(unittest.TestCase):
    def test_old_row_without_muse_field_reads_unknown(self):
        # Health rows published before this signal existed must not crash
        # the union or be credited with access nobody measured.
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
        self.assertEqual(v["http_status"], 403)


if __name__ == "__main__":
    unittest.main()
