#!/usr/bin/env python3

import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

DASHBOARD = Path(__file__).resolve().parent.parent / "dashboard" / "index.html"


class DashboardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.html = DASHBOARD.read_text(encoding="utf-8")

    def test_summary_cards_and_tables_exist(self):
        for marker in (
            'id="exit-count"',
            'id="country-count"',
            'id="health-count"',
            'id="stale-count"',
            'id="protocols"',
            'id="countries"',
        ):
            self.assertIn(marker, self.html)
        self.assertNotIn("muse", self.html.lower())
        self.assertNotIn("confidence", self.html.lower())

    def test_all_interpolated_values_use_text_content(self):
        self.assertNotIn("innerHTML", self.html)
        self.assertIn("name.textContent = label", self.html)
        self.assertIn("total.textContent = number(count)", self.html)

    def test_no_new_dependencies_and_no_server_display(self):
        self.assertNotIn("<script src", self.html)
        self.assertNotIn("item.server", self.html)
        self.assertNotIn("last_ip", self.html)

    def test_inline_module_script_parses(self):
        node = shutil.which("node")
        if node is None:
            self.skipTest("node is not available")
        match = re.search(
            r'<script type="module">(.*?)</script>', self.html, re.DOTALL)
        self.assertIsNotNone(match)
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "dashboard.mjs"
            script.write_text(match.group(1), encoding="utf-8")
            result = subprocess.run(
                [node, "--check", str(script)],
                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
