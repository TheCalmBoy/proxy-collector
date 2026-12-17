import importlib.util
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
        database = types.ModuleType("geoip2.database")
        database.Reader = object
        stub.database = database
        sys.modules["geoip2"] = stub
        sys.modules["geoip2.database"] = database

_SPEC = importlib.util.spec_from_file_location(
    "collector_main", Path(__file__).resolve().parents[1] / "main.py"
)
main = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(main)


class TestClassify(unittest.TestCase):
    def test_failed_lookups_stay_unknown(self):
        self.assertEqual(main.classify({"status": "fail"}), "UNKNOWN")
        self.assertEqual(main.classify({}), "UNKNOWN")

    def test_pro_hosting_boolean_still_wins(self):
        self.assertEqual(main.classify({"status": "success", "hosting": True}), "DC")
        self.assertEqual(main.classify({"status": "success", "hosting": False}), "RES")

    def test_free_tier_aws_is_datacenter(self):
        result = {
            "status": "success",
            "isp": "Amazon.com, Inc.",
            "as": "AS16509 Amazon.com, Inc.",
        }
        self.assertEqual(main.classify(result), "DC")

    def test_free_tier_consumer_isp_is_residential(self):
        result = {
            "status": "success",
            "isp": "Aria S.p.A.",
            "asname": "ARIA S.p.A.",
        }
        self.assertEqual(main.classify(result), "RES")

    def test_success_with_no_metadata_is_unknown(self):
        self.assertEqual(main.classify({"status": "success"}), "UNKNOWN")

    def test_requested_fields_are_free_tier_only(self):
        for pro_only in ("hosting", "proxy"):
            self.assertNotIn(
                pro_only,
                main.DEFAULT_IP_API_FIELDS.split(","),
                f"{pro_only} is Pro-only and fails the whole free-tier batch",
            )

    def test_batch_request_echoes_the_query_field(self):
        self.assertIn(
            "query",
            main.default_ip_api_fields().split(","),
            "ip-api drops the query field unless requested",
        )

    def test_default_fields_have_no_spaces(self):
        self.assertNotIn(" ", main.default_ip_api_fields())


if __name__ == "__main__":
    unittest.main()
