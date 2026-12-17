import asyncio
import time
import unittest

from tools.verify import _udp_ping


class TestUdpPingDoesNotBlockLoop(unittest.TestCase):
    def test_dead_port_times_out_and_others_still_run(self):
        async def scenario():
            dead = _udp_ping("203.0.113.1", 9, 1.5)

            ticks = 0

            async def ticker():
                nonlocal ticks
                while True:
                    await asyncio.sleep(0.01)
                    ticks += 1

            spin = asyncio.create_task(ticker())
            started = time.perf_counter()
            result = await dead
            elapsed = time.perf_counter() - started
            spin.cancel()
            return result, elapsed, ticks

        result, elapsed, ticks = asyncio.run(scenario())

        ok, _latency = result
        self.assertFalse(ok, "a dropped datagram must not report success")
        self.assertGreaterEqual(
            ticks, 50,
            f"event loop was starved: only {ticks} ticks in {elapsed:.2f}s",
        )

    def test_concurrent_probes_overlap(self):
        async def scenario():
            start = time.perf_counter()
            await asyncio.gather(*[
                _udp_ping("203.0.113.1", 9, 1.5) for _ in range(12)
            ])
            return time.perf_counter() - start

        elapsed = asyncio.run(scenario())
        self.assertLess(
            elapsed, 4.0,
            f"probes serialized: 12 x 1.5s took {elapsed:.2f}s",
        )


if __name__ == "__main__":
    unittest.main()
