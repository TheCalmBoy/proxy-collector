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

    def test_muse_section_controls_and_columns_exist(self):
        for marker in (
            'id="muse-summary"',
            'id="muse-filter"',
            'id="muse-sort"',
            'id="muse-rows"',
            'id="muse-showing"',
            "<th>Muse</th>",
            "<th>Confidence</th>",
            "<th>Auth</th>",
            "<th>Geo consensus</th>",
            "<th>Reason</th>",
        ):
            self.assertIn(marker, self.html)

    def test_all_interpolated_values_use_text_content(self):
        self.assertNotIn("innerHTML", self.html)
        self.assertIn("td.textContent = value", self.html)
        self.assertIn("body.replaceChildren()", self.html)

    def test_old_health_rows_without_muse_are_handled(self):
        self.assertIn('"missing"', self.html)
        self.assertIn("confidence === null", self.html)
        self.assertIn("no verdict", self.html)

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
