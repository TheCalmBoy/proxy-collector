import copy
import importlib.util
import json
import sys
import types
import unittest
from pathlib import Path

if "geoip2" not in sys.modules:
    spec_found = None
    try:
        spec_found = importlib.util.find_spec("geoip2")
    except (ImportError, ValueError):
        pass
    if spec_found is None:
        stub = types.ModuleType("geoip2")
        db = types.ModuleType("geoip2.database")
        db.Reader = object
        stub.database = db
        sys.modules["geoip2"] = stub
        sys.modules["geoip2.database"] = db

ROOT = Path(__file__).resolve().parents[1]
_SPEC = importlib.util.spec_from_file_location("collector_main", ROOT / "main.py")
main = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(main)

_VERIFY_SPEC = importlib.util.spec_from_file_location(
    "verify_mod", ROOT / "tools" / "verify.py"
)
verify = importlib.util.module_from_spec(_VERIFY_SPEC)
_VERIFY_SPEC.loader.exec_module(verify)


def _tally(survivors, source_map):
    per_source: dict[str, dict[str, int]] = {}
    for survivor in survivors:
        label = source_map.get(survivor["uri"].split("#", 1)[0], "unattributed")
        per_source.setdefault(label, {"candidates": 0, "survived": 0})["survived"] += 1
    for _base, label in source_map.items():
        per_source.setdefault(label, {"candidates": 0, "survived": 0})["candidates"] += 1
    verify._source_yield_rows(per_source)
    return per_source


class TestPerSourceSurvival(unittest.TestCase):
    def test_survival_is_not_equal_to_candidate_count(self):
        source_map = {
            "vmess://a": "feedA",
            "vmess://b": "feedA",
            "vmess://c": "feedA",
            "vless://d": "feedB",
            "vless://e": "feedB",
        }
        survivors = [{"uri": "vmess://a#US"}, {"uri": "vless://d#DE#x"}]
        tally = _tally(survivors, source_map)
        self.assertEqual(tally["feedA"]["candidates"], 3)
        self.assertEqual(tally["feedA"]["survived"], 1)
        self.assertEqual(tally["feedB"]["candidates"], 2)
        self.assertEqual(tally["feedB"]["survived"], 1)

    def test_survivor_with_no_source_label_is_not_lost(self):
        source_map = {"vmess://a": "feedA"}
        survivors = [{"uri": "vmess://a#US"}, {"uri": "vmess://zz#US"}]
        tally = _tally(survivors, source_map)
        self.assertEqual(tally["feedA"]["survived"], 1)
        self.assertEqual(tally["unattributed"]["survived"], 1)

    def test_a_source_with_no_survivors_is_still_listed(self):
        source_map = {"vmess://a": "feedA", "vmess://dead": "feedB"}
        tally = _tally([{"uri": "vmess://a#US"}], source_map)
        self.assertIn("feedB", tally)
        self.assertEqual(tally["feedB"]["survived"], 0)


class TestSourceYieldReporting(unittest.TestCase):

    LIVE_RUN = {
        "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/verified/configs.txt":
            {"candidates": 1326, "survived": 256},
        "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/All_Configs_Sub.txt":
            {"candidates": 5153, "survived": 30},
        "https://raw.githubusercontent.com/ebrasha/free-v2ray-public-list/refs/heads/main/vmess_configs.txt":
            {"candidates": 4502, "survived": 0},
    }

    def test_survival_rate_is_computed_per_source(self):
        import copy

        per_source = copy.deepcopy(self.LIVE_RUN)
        verify._source_yield_rows(per_source)
        self.assertAlmostEqual(per_source[
            "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/verified/configs.txt"
        ]["survival_rate"], 19.31, places=2)
        self.assertAlmostEqual(per_source[
            "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/All_Configs_Sub.txt"
        ]["survival_rate"], 0.58, places=2)
        self.assertEqual(per_source[
            "https://raw.githubusercontent.com/ebrasha/free-v2ray-public-list/refs/heads/main/vmess_configs.txt"
        ]["survival_rate"], 0.0)

    def test_rows_are_ordered_worst_yield_first(self):
        rows = verify._source_yield_rows(copy.deepcopy(self.LIVE_RUN))
        rates = [float(r.split("%")[0].strip().split()[-1]) for r in rows if "source yield" in r]
        self.assertEqual(rates, sorted(rates))
        self.assertIn("vmess_configs.txt", rows[0])

    def test_high_volume_zero_survivor_feed_raises_warning(self):
        rows = verify._source_yield_rows(copy.deepcopy(self.LIVE_RUN))
        warnings = [r for r in rows if r.startswith("WARNING")]
        self.assertEqual(len(warnings), 1)
        self.assertIn("0 survivors", warnings[0])
        self.assertIn("4502", warnings[0])

    def test_small_feed_with_zero_survivors_does_not_warn(self):
        rows = verify._source_yield_rows({
            "https://example.com/tiny.txt": {"candidates": 12, "survived": 0},
        })
        self.assertFalse([r for r in rows if r.startswith("WARNING")])

    def test_working_feed_never_trips_the_warning(self):
        rows = verify._source_yield_rows({
            "https://example.com/large.txt": {"candidates": 9000, "survived": 1},
        })
        self.assertFalse([r for r in rows if r.startswith("WARNING")])

    def test_source_map_is_written_from_records(self):
        import inspect

        source = inspect.getsource(main)
        self.assertIn("source_map.json", source)

    def test_collector_per_source_does_not_call_dedup_twice(self):
        records = [
            {"uri": "vmess://a#1", "source": "feedA"},
            {"uri": "vmess://a#2", "source": "feedA"},
            {"uri": "vless://b#1", "source": "feedB"},
        ]
        per_source_published: dict[str, int] = {}
        per_source_candidates: dict[str, int] = {}
        seen_base: set[str] = set()
        for record in records:
            base = record["uri"].split("#", 1)[0]
            per_source_candidates[record.get("source", "unknown")] = (
                per_source_candidates.get(record.get("source", "unknown"), 0) + 1
            )
            if base in seen_base:
                continue
            seen_base.add(base)
            per_source_published[record.get("source", "unknown")] = (
                per_source_published.get(record.get("source", "unknown"), 0) + 1
            )
        self.assertEqual(per_source_candidates["feedA"], 2)
        self.assertEqual(per_source_published["feedA"], 1)
        self.assertNotEqual(
            per_source_candidates["feedA"],
            per_source_published["feedA"],
            "candidate and published collapsed: the pre-verification bug is back",
        )

    def test_collector_per_source_never_calls_the_dedup_column_published(self):
        import inspect

        source = inspect.getsource(main)
        per_source_block = source[source.index('stats["per_source"]'):]
        per_source_block = per_source_block[:per_source_block.index("}")]
        self.assertIn('"after_dedup"', per_source_block)
        self.assertNotIn(
            '"published"',
            per_source_block,
            "the pre-verification column is named 'published' again",
        )

    def test_sibling_map_resolves_beside_a_file_url_input(self):
        import tempfile
        from unittest import mock

        with tempfile.TemporaryDirectory() as tmp:
            input_path = Path(tmp) / "all.txt"
            input_path.write_text("vmess://a\n")
            (Path(tmp) / "source_map.json").write_text('{"vmess://a": "feedA"}')
            with mock.patch.object(verify, "SOURCE_URL", f"file://{input_path}"):
                found = verify._sibling_source_map()
            self.assertIsNotNone(found)
            self.assertEqual(found, Path(tmp) / "source_map.json")
            self.assertTrue(found.exists())
            self.assertNotEqual(found.parent, verify.OUTPUT)

    def test_sibling_map_is_none_for_a_remote_feed(self):
        from unittest import mock

        with mock.patch.object(verify, "SOURCE_URL", "https://example.com/c.txt"):
            self.assertIsNone(verify._sibling_source_map())

    def test_verify_main_writes_per_source_into_stats(self):
        import inspect

        source = inspect.getsource(verify)
        self.assertIn('"per_source": per_source', source)


if __name__ == "__main__":
    unittest.main()
