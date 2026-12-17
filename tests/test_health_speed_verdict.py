from __future__ import annotations

import asyncio
import unittest
from unittest import mock

from tools import probe_egress
from tools.probe_egress import MIN_DOWNLOAD_MB_S, _speed_test


def _record() -> dict:
    return {"id": "TEST01", "port": 34567, "uri": "vless://x@example.com:443#TEST01"}


def _worker_payload(speed_mb_s: float | None, ip: str = "203.0.113.9") -> bytes:
    if speed_mb_s is None:
        return json_bytes({"ip": ip, "cloudflare": {"country": "CA"}})
    size = 5_000_000
    total = 10.0
    starttransfer = 0.5
    size = int(speed_mb_s * 1_000_000 * (total - starttransfer))
    metric = f"{size} {starttransfer} {total}".encode()
    return json_bytes({"ip": ip, "cloudflare": {"country": "CA"}}) + b"\n__SPEED_METRICS__" + metric


def json_bytes(obj: dict) -> bytes:
    import json

    return json.dumps(obj).encode()


def _run(speed_mb_s: float | None) -> dict:
    payload = _worker_payload(speed_mb_s)

    class FakeProc:
        def __init__(self):
            self.returncode = 0

        async def communicate(self, stdin=None):
            return payload, b""

    with mock.patch.object(probe_egress.asyncio, "create_subprocess_exec",
                           new=mock.AsyncMock(return_value=FakeProc())):
        with mock.patch.object(
            probe_egress, "_muse_probe",
            new=mock.AsyncMock(return_value={"status": "unknown"}),
        ), mock.patch.object(
            probe_egress, "_ytmusic_probe",
            new=mock.AsyncMock(return_value={"status": "unknown"}),
        ):
            return asyncio.run(
                _speed_test(_record(), "https://worker.example", "tok",
                            asyncio.Semaphore(1))
            )


class SpeedVerdictTests(unittest.TestCase):
    def test_slow_but_answering_config_is_not_speed_ok(self):
        no_data = _run(None)
        self.assertTrue(no_data["ok"], "egress IP was learned, so the record is kept")
        self.assertIsNone(no_data["download_mb_s"])
        self.assertFalse(
            no_data["speed_ok"],
            "unknown speed must not be published as a passing speed",
        )

    def test_speed_ok_tracks_this_stage_floor_not_the_egress_result(self):
        slow, fast = _run(0.01), _run(5.0)
        self.assertTrue(slow["ok"] and fast["ok"], "both answered, both kept")
        self.assertAlmostEqual(slow["download_mb_s"], 0.01, places=2)
        self.assertAlmostEqual(fast["download_mb_s"], 5.0, places=1)
        self.assertTrue(slow["speed_ok"] and fast["speed_ok"])

    def test_exactly_at_floor_counts_as_ok(self):
        out = _run(MIN_DOWNLOAD_MB_S)
        self.assertTrue(out["speed_ok"], "the floor is inclusive")

    def test_below_this_stage_floor_is_not_speed_ok(self):
        below = MIN_DOWNLOAD_MB_S / 2
        out = _run(below)
        self.assertFalse(
            out["speed_ok"],
            f"{below} MB/s is under this stage's floor of {MIN_DOWNLOAD_MB_S}",
        )

    def test_fast_config_is_speed_ok(self):
        out = _run(12.8)
        self.assertTrue(out["ok"])
        self.assertTrue(out["speed_ok"])
        self.assertAlmostEqual(out["download_mb_s"], 12.8, places=1)

    def test_final_pass_can_skip_a_second_muse_request(self):
        payload = _worker_payload(5.0)

        class FakeProc:
            returncode = 0

            async def communicate(self, stdin=None):
                return payload, b""

        with mock.patch.object(
            probe_egress.asyncio, "create_subprocess_exec",
            new=mock.AsyncMock(return_value=FakeProc()),
        ), mock.patch.object(
            probe_egress, "_muse_probe", new=mock.AsyncMock()
        ) as muse_probe, mock.patch.object(
            probe_egress, "_ytmusic_probe", new=mock.AsyncMock()
        ) as ytmusic_probe:
            out = asyncio.run(_speed_test(
                _record(), "https://worker.example", "tok", asyncio.Semaphore(1),
                probe_muse=False,
                probe_ytmusic=False,
            ))

        self.assertTrue(out["ok"])
        muse_probe.assert_not_awaited()
        ytmusic_probe.assert_not_awaited()


if __name__ == "__main__":
    unittest.main()
