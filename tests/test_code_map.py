import importlib.util
import json
import subprocess
import sys
import unittest
from pathlib import Path


REPO = Path(__file__).resolve().parent.parent


def load_update_code_map():
    spec = importlib.util.spec_from_file_location(
        "update_code_map", REPO / "scripts" / "update_code_map.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def tracked_paths():
    result = subprocess.run(
        ["git", "ls-files", "-z"], cwd=REPO, check=True, capture_output=True
    )
    return [path.decode("utf-8") for path in result.stdout.split(b"\0") if path]


class CodeMapTests(unittest.TestCase):
    def setUp(self):
        self.mapping = json.loads((REPO / "CODE_MAP.json").read_text(encoding="utf-8"))
        self.serialized = json.dumps(self.mapping)
        self.paths = tracked_paths()

    def test_every_tracked_top_level_directory_is_listed(self):
        directories = {
            path.split("/", 1)[0]
            for path in self.paths
            if "/" in path
        }
        missing = sorted(directory for directory in directories if directory not in self.serialized)
        self.assertEqual(missing, [], f"top-level directories missing from CODE_MAP.json: {missing}")

    def test_every_tracked_tools_python_file_is_listed(self):
        missing = sorted(
            path for path in self.paths
            if path.startswith("tools/") and path.endswith(".py") and path not in self.serialized
        )
        self.assertEqual(missing, [], f"tools Python files missing from CODE_MAP.json: {missing}")

    def test_mechanical_fields_have_no_drift(self):
        result = subprocess.run(
            [sys.executable, "scripts/update_code_map.py", "--check"],
            cwd=REPO,
            capture_output=True,
            text=True,
        )
        self.assertEqual(
            result.returncode,
            0,
            "CODE_MAP.json drifted; run python3 scripts/update_code_map.py\n"
            + result.stdout
            + result.stderr,
        )

    def test_update_repairs_stale_mechanical_fields(self):
        module = load_update_code_map()
        stale = json.loads(json.dumps(self.mapping))
        stale["tests"]["count"] = 0
        stale["tests"]["files"] = []
        stale["python_source"]["main.py"]["bytes"] = 1
        stale["cf_workers"]["proxy-chain-subscription"]["limits"][
            "HEALTH_HARD_MAX_AGE_MS"
        ] = 604800000
        updated = module.update(stale)
        self.assertEqual(updated["tests"]["count"], len(updated["tests"]["files"]))
        self.assertGreater(updated["tests"]["count"], 0)
        self.assertEqual(
            updated["python_source"]["main.py"]["bytes"],
            (REPO / "main.py").stat().st_size,
        )
        self.assertEqual(
            updated["cf_workers"]["proxy-chain-subscription"]["limits"][
                "HEALTH_HARD_MAX_AGE_MS"
            ],
            48 * 60 * 60 * 1000,
        )
        drift = module.drift_paths(stale, updated)
        self.assertIn("tests.count", drift)
        self.assertIn("python_source.main.py.bytes", drift)

    def test_safe_arithmetic_rejects_code(self):
        module = load_update_code_map()
        self.assertEqual(module.safe_arithmetic("48 * 60 * 6e4"), 172800000)
        with self.assertRaises(ValueError):
            module.safe_arithmetic("__import__('os').system('true')")


if __name__ == "__main__":
    unittest.main()
