import asyncio
import unittest
from unittest import mock

from tools import verify


class HttpsGateStability(unittest.TestCase):
    def _record(self):
        return {"id": "abc123", "port": 30000, "server": "1.2.3.4", "server_port": 443}

    def _scripted(self, pass_rates):
        self.calls = {"pass": 0, "rounds": 0}

        async def fake_request(_port, _url, _timeout):
            idx = min(self.calls["pass"], len(pass_rates) - 1)
            rate = pass_rates[idx]
            round_index = self.calls["rounds"] % verify.PACKET_TEST_COUNT
            self.calls["rounds"] += 1
            succeed = round_index < round(rate * verify.PACKET_TEST_COUNT)
            if round_index == verify.PACKET_TEST_COUNT - 1:
                self.calls["pass"] += 1
            return succeed, 1.0

        async def fake_sleep(_):
            return None

        async def scenario():
            with mock.patch.object(verify, "_https_request", fake_request), \
                 mock.patch.object(verify.asyncio, "sleep", fake_sleep):
                return await verify._https_reliability(
                    self._record(), asyncio.Semaphore(1)
                )

        return asyncio.run(scenario())

    def test_https_stage_uses_its_own_timeout_not_the_tcp_one(self):
        self.assertGreater(verify.HTTPS_TIMEOUT, verify.TCP_TIMEOUT)
        self.assertGreaterEqual(verify.HTTPS_TIMEOUT, 5.0)

    def test_passing_config_is_not_retried(self):
        rate = self._scripted([1.0])
        self.assertEqual(rate, 1.0)
        self.assertEqual(self.calls["rounds"], verify.PACKET_TEST_COUNT)

    def test_config_just_below_gate_gets_a_second_chance(self):
        self.assertEqual(verify.PACKET_TEST_COUNT, 20)
        rate = self._scripted([0.85, 1.0])
        self.assertEqual(rate, 1.0)
        self.assertEqual(self.calls["rounds"], verify.PACKET_TEST_COUNT * 2)

    def test_dead_config_is_not_retried(self):
        rate = self._scripted([0.0, 0.0])
        self.assertEqual(rate, 0.0)
        self.assertEqual(self.calls["rounds"], 3)

    def test_retry_never_lowers_a_rate(self):
        rate = self._scripted([0.95, 0.5])
        self.assertEqual(rate, 0.95)
        self.assertEqual(self.calls["rounds"], verify.PACKET_TEST_COUNT)

    def test_retry_result_is_kept_only_when_better(self):
        rate = self._scripted([0.85, 0.5])
        self.assertEqual(rate, 0.85)


class FailureSummary(unittest.TestCase):
    def test_summary_explains_an_all_fail_run(self):
        summary = verify.https_failure_summary([0.0, 0.0, 0.05], 0.90)
        self.assertIn("all 3 below 90%", summary)
        self.assertIn("best=0.05", summary)
        self.assertIn("zeros=2", summary)

    def test_summary_reports_success_without_noise(self):
        self.assertEqual(verify.https_failure_summary([1.0, 0.5], 0.90), "some passed")

    def test_summary_handles_no_results(self):
        self.assertEqual(verify.https_failure_summary([], 0.90), "no results")


class EarlyExit(unittest.TestCase):

    def _record(self):
        return {"id": "abc123", "port": 30000, "server": "1.2.3.4", "server_port": 443}

    def _run(self, outcomes):
        self.calls = {"n": 0}

        async def fake_request(_port, _url, _timeout):
            idx = min(self.calls["n"], len(outcomes) - 1)
            self.calls["n"] += 1
            return outcomes[idx], 1.0

        async def fake_sleep(_):
            return None

        async def scenario():
            from unittest import mock

            with mock.patch.object(verify, "_https_request", fake_request), \
                 mock.patch.object(verify.asyncio, "sleep", fake_sleep):
                return await verify._https_rounds(self._record(), None)

        return asyncio.run(scenario())

    def test_dead_proxy_stops_after_roughly_the_budget(self):
        rate = self._run([False, False, False])
        self.assertEqual(rate, 0.0)
        self.assertLessEqual(
            self.calls["n"], verify.PACKET_TEST_COUNT,
            "a hopeless pass must not run all 20 rounds",
        )
        self.assertEqual(self.calls["n"], 3)

    def test_working_proxy_still_runs_every_round(self):
        rate = self._run([True] * 20)
        self.assertEqual(rate, 1.0)
        self.assertEqual(self.calls["n"], verify.PACKET_TEST_COUNT)

    def test_early_exit_does_not_change_the_reported_rate(self):
        rate = self._run([True] * 17 + [False] * 3)
        self.assertAlmostEqual(rate, 0.85, places=3)
        self.assertEqual(self.calls["n"], 20)

    def test_exactly_meeting_the_gate_is_not_cut_short(self):
        rate = self._run([True] * 18 + [False] * 2)
        self.assertAlmostEqual(rate, 0.90, places=3)


class TcpEarlyExit(unittest.TestCase):

    def _record(self):
        return {"id": "abc123", "port": 30000, "server": "1.2.3.4", "server_port": 443}

    def _run(self, outcomes):
        self.calls = {"n": 0}

        async def fake_connect(_port, _host, _p, _timeout):
            idx = min(self.calls["n"], len(outcomes) - 1)
            self.calls["n"] += 1
            return outcomes[idx], 1.0

        async def fake_sleep(_):
            return None

        async def scenario():
            from unittest import mock

            with mock.patch.object(verify, "_socks5_connect", fake_connect), \
                 mock.patch.object(verify.asyncio, "sleep", fake_sleep):
                return await verify._tcp_reliability(self._record(), None)

        return asyncio.run(scenario())

    def test_tcp_gate_needs_nineteen_of_twenty(self):
        self.assertEqual(
            int(__import__("math").ceil(verify.TCP_MIN_SUCCESS_RATE * 20)), 19
        )

    def test_dead_tcp_config_stops_at_the_failure_budget(self):
        rate = self._run([False, False])
        self.assertEqual(rate, 0.0)
        self.assertEqual(self.calls["n"], 2)

    def test_working_tcp_config_runs_all_rounds(self):
        rate = self._run([True] * 20)
        self.assertEqual(rate, 1.0)
        self.assertEqual(self.calls["n"], verify.PACKET_TEST_COUNT)

    def test_exactly_meeting_the_tcp_gate_survives(self):
        rate = self._run([True] * 19 + [False])
        self.assertAlmostEqual(rate, 0.95, places=3)
        self.assertEqual(self.calls["n"], verify.PACKET_TEST_COUNT)

    def test_tcp_early_exit_preserves_the_rate(self):
        rate = self._run([True] * 18 + [False] * 2)
        self.assertAlmostEqual(rate, 0.9, places=3)


class UdpMustRunEveryRound(unittest.TestCase):

    def test_udp_reliability_has_no_early_exit(self):
        import inspect

        source = inspect.getsource(verify._udp_reliability)
        self.assertNotIn(
            "break",
            source,
            "UDP never rejects, so an early exit would report a rate that "
            "was not measured over all rounds",
        )


if __name__ == "__main__":
    unittest.main()
