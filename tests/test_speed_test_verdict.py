import asyncio
import os
import unittest
from pathlib import Path
from unittest import mock

from tools import verify
from tools.verify import _speed_test


class FakeProcess:

    def __init__(self, stdout: bytes, returncode: int = 0):
        self._stdout = stdout
        self.returncode = returncode

    async def communicate(self, _stdin):
        return self._stdout, b""


def _patched_process(stdout: bytes, returncode: int = 0):
    async def fake_exec(*_args, **_kwargs):
        return FakeProcess(stdout, returncode)

    return mock.patch.object(verify.asyncio, "create_subprocess_exec", fake_exec)


class SpeedTestVerdict(unittest.TestCase):
    def _record(self):
        return {"id": "abc123", "port": 30000, "server": "1.2.3.4", "server_port": 443}

    def _ok_egress(self):
        return mock.patch.object(
            verify, "_egress_ip",
            new=mock.AsyncMock(return_value={"ip": "9.9.9.9", "country": "US", "error": None}),
        )

    def test_fast_transfer_is_accepted(self):
        stdout = b"\n__SPEED_METRICS__5000000 1.0 3.5"

        async def scenario():
            with _patched_process(stdout), self._ok_egress():
                with mock.patch.object(verify, "SPEED_TEST_BYTES", 5_000_000):
                    return await _speed_test(
                        self._record(), "https://worker.example", "tok",
                        asyncio.Semaphore(1),
                    )

        result = asyncio.run(scenario())
        self.assertTrue(result["speed_ok"])
        self.assertIsNone(result["error"])
        self.assertIsNotNone(result["download_mb_s"])

    def test_slow_transfer_is_rejected_with_threshold_reason(self):
        stdout = b"\n__SPEED_METRICS__5000000 1.0 21.0"

        async def scenario():
            with _patched_process(stdout), self._ok_egress():
                return await _speed_test(
                    self._record(), "https://worker.example", "tok",
                    asyncio.Semaphore(1),
                )

        result = asyncio.run(scenario())
        self.assertFalse(result["speed_ok"])
        self.assertEqual(result["error"], "speed_below_threshold")

    def test_slow_transfer_spends_no_egress_worker_request(self):
        stdout = b"\n__SPEED_METRICS__5000000 1.0 21.0"
        egress = mock.AsyncMock(return_value={"ip": "9.9.9.9", "country": "US", "error": None})

        async def scenario():
            with _patched_process(stdout), mock.patch.object(verify, "_egress_ip", new=egress):
                return await _speed_test(
                    self._record(), "https://worker.example", "tok",
                    asyncio.Semaphore(1),
                )

        result = asyncio.run(scenario())
        self.assertEqual(result["error"], "speed_below_threshold")
        egress.assert_not_called()

    def test_threshold_and_timeout_are_the_measured_values(self):
        self.assertEqual(verify.MIN_SPEED_MB_S, 1.0)
        self.assertEqual(verify.SPEED_MAX_TIME, 30)
        self.assertEqual(verify.SPEED_TEST_BYTES, 5_000_000)

    def test_threshold_is_env_tunable_for_revert(self):
        with mock.patch.dict(os.environ, {"VERIFY_MIN_SPEED_MB_S": "0.100"}):
            import importlib
            reloaded = importlib.reload(verify)
            try:
                self.assertEqual(reloaded.MIN_SPEED_MB_S, 0.100)
            finally:
                importlib.reload(verify)

    def test_missing_metrics_are_rejected_not_raised(self):
        stdout = b"curl: (28) Operation timed out"

        async def scenario():
            with _patched_process(stdout, returncode=28), self._ok_egress():
                return await _speed_test(
                    self._record(), "https://worker.example", "tok",
                    asyncio.Semaphore(1),
                )

        result = asyncio.run(scenario())
        self.assertFalse(result["speed_ok"])
        self.assertEqual(result["error"], "no_speed_data")

    def test_worker_error_takes_precedence(self):
        stdout = b"\n__SPEED_METRICS__5000000 1.0 11.0"

        async def scenario():
            with _patched_process(stdout):
                with mock.patch.object(
                    verify, "_egress_ip",
                    new=mock.AsyncMock(return_value={"ip": None, "country": None, "error": "worker_unauthorized"}),
                ):
                    return await _speed_test(
                        self._record(), "https://worker.example", "bad",
                        asyncio.Semaphore(1),
                    )

        result = asyncio.run(scenario())
        self.assertFalse(result["speed_ok"])
        self.assertEqual(result["error"], "worker_unauthorized")

    def test_result_always_has_every_key_the_caller_reads(self):
        for stdout, rc in (
            (b"", 7),
            (b"garbage with no marker", 0),
            (b"\n__SPEED_METRICS__notanumber x y", 0),
        ):
            with self.subTest(stdout=stdout):
                async def scenario():
                    with _patched_process(stdout, rc), self._ok_egress():
                        return await _speed_test(
                            self._record(), "https://worker.example", "tok",
                            asyncio.Semaphore(1),
                        )

                result = asyncio.run(scenario())
                for key in ("ok", "speed_ok", "error", "ip", "country", "download_mb_s"):
                    self.assertIn(key, result, f"missing {key!r} for {stdout!r}")


if __name__ == "__main__":
    unittest.main()
