"""Application measurements with simulated time and no network."""
import asyncio
import csv
import io
import json
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from datalab import client_observation as obs, traffic


def job(profile, **settings):
    return dict(id="c16", profile=profile, start=0, seconds=30, settings=settings,
                address="must-not-be-exported", seed="pf1-routed/c16")


class ObservedClients(unittest.TestCase):
    def client(self, profile, **settings):
        client = traffic.Client(100, 130, job(profile, **settings))
        self.file = io.StringIO()
        client.observations = obs.Observations(self.file, 100, client.job)
        return client

    def rows(self):
        self.assertNotIn("must-not-be-exported", self.file.getvalue())
        return list(csv.DictReader(io.StringIO(self.file.getvalue())))

    def test_direct_script_without_package_path_and_no_work(self):
        with tempfile.TemporaryDirectory() as folder:
            command = [sys.executable, "-E", "-B", str(Path(traffic.__file__).resolve()), "client",
                       "0", "0", folder, json.dumps(job("crowd", users=1, think=1))]
            subprocess.run(command, cwd=folder, check=True, timeout=10)
            header = Path(folder, "observation-c16.csv").read_text(encoding="ascii").strip()
            self.assertEqual(header.split(","), list(obs.FIELDS))
            self.assertEqual(Path(folder, "client-c16.csv").read_text(encoding="ascii"),
                             "second,asked,answered,bytes,median_ms,p95_ms\n")

    def test_user_draws_survive_interleaving(self):
        async def run(slow):
            client = self.client("crowd", users=2, think=0.6, size=5000)
            order, sizes, pauses = [], {}, {}

            async def pause(mean, rng):
                task = asyncio.current_task()
                pauses.setdefault(task, []).append(rng.expovariate(1 / mean))
                await asyncio.sleep(0)

            async def fetch(size, *, identity):
                user, request = identity
                order.append(identity)
                sizes[identity] = (size, pauses[asyncio.current_task()][-1])
                if user == slow:
                    await asyncio.sleep(0)

            client.pause, client.fetch = pause, fetch
            client.goes_on = lambda: len(pauses[asyncio.current_task()]) <= 4
            await client.crowd()
            return order, sizes

        order, first = asyncio.run(run(1))
        other_order, second = asyncio.run(run(2))
        self.assertNotEqual(order, other_order)
        self.assertEqual(first, second)
        self.assertEqual(len(first), 8)
        for user in (1, 2):
            rng = random.Random(f"pf1-routed/c16/crowd-v1/{user}")
            wait = rng.expovariate(1 / 0.6)
            self.assertEqual(first[user, 1], (round(rng.lognormvariate(0, 0.8) * 5000) + 100, wait))

    def test_partial_crowd_reads_survive_errors_but_do_not_inflate_client_bytes(self):
        client = self.client("crowd")

        async def request(size, connection, progress):
            progress(7)
            if size == 8:
                raise TimeoutError
            if size == 9:
                raise ConnectionResetError
            return None

        client.request = request
        with mock.patch.object(traffic, "time") as clock:
            clock.monotonic.side_effect = [100.5, 100.75, 101, 111, 111.5, 111.6]
            for size in (7, 8, 9):
                asyncio.run(client.fetch(size, identity=(1, size - 6)))
        rows = self.rows()
        self.assertEqual([row["status"] for row in rows], ["ok", "timeout", "error"])
        self.assertEqual([row["received_bytes"] for row in rows], ["7"] * 3)
        self.assertEqual([row["requested_bytes"] for row in rows], ["7", "8", "9"])
        self.assertEqual([row["latency_ms"] for row in rows], ["250.0", "", ""])
        self.assertEqual(client.log.seconds[0][:3], [1, 1, 7])
        self.assertEqual(client.log.seconds[1][:3], [1, 0, 0])
        self.assertEqual(client.log.seconds[11][:3], [1, 0, 0])

    def test_voice_deadline_and_original_sweep_are_independent(self):
        client = self.client("voice")
        replies = obs.ReplyWindow(client.log, client.observations, 1, 60)
        for key in range(1, 5):
            replies.sent(key, key, key, 100.5)
        replies.reply(1, 101.5, 60)
        replies.reply(2, 101.51, 60)
        replies.sweep(101.52)
        replies.reply(3, 101.6, 60)
        replies.reply(3, 101.7, 60)  # duplicate
        replies.sweep(102.5)
        replies.reply(4, 102.6, 60)  # outside observation
        rows = self.rows()
        self.assertEqual([(r["status"], r["answered"]) for r in rows],
                         [("ok", "1"), ("late", "1"), ("late", "0"), ("unseen", "0")])
        self.assertEqual(client.log.seconds[0][:3], [4, 2, 120])
        self.assertEqual([r["user"] for r in rows], list("1234"))
        self.assertEqual(rows[-1]["observed_s"], "2.5")
        self.assertEqual(rows[-1]["latency_ms"], "")

    def test_last_ping_drain_observes_on_time_and_late_without_rewriting_counts(self):
        client = self.client("ping")
        replies = obs.ReplyWindow(client.log, client.observations, 2, 56)
        for key in (1, 2, 3):
            replies.sent(key, 1, key, 129.8)
        with mock.patch.object(obs, "time") as clock, mock.patch.object(obs, "asyncio") as loop:
            clock.monotonic.return_value = 130.0

            async def sleep(delay):
                clock.monotonic.return_value += delay
                if clock.monotonic.return_value > 131:
                    replies.reply(1, 131.5, 84, headers=28)
                    replies.reply(2, 132, 84, headers=28)

            loop.sleep = mock.AsyncMock(side_effect=sleep)
            asyncio.run(replies.drain())
            replies.close()
            self.assertEqual(loop.sleep.await_count, 2)
            self.assertAlmostEqual(clock.monotonic(), 132.8)
        self.assertEqual(client.log.seconds[29][:3], [3, 0, 0])
        self.assertEqual([(r["status"], r["received_bytes"], r["answered"]) for r in self.rows()],
                         [("ok", "56", "0"), ("late", "56", "0"), ("unseen", "0", "0")])

    def test_bounded_misses_and_interrupted_window_do_not_claim_loss(self):
        client = self.client("voice")
        replies = obs.ReplyWindow(client.log, client.observations, 1, 60)
        with mock.patch.object(obs, "MAX_MISSED", 2), mock.patch.object(obs, "time") as clock:
            for key in range(3):
                replies.sent(key, 1, key + 1, 100)
            replies.sweep(101.1)
            self.assertEqual(len(replies.missed), 2)
            clock.monotonic.return_value = 101.5
            replies.close()
            replies.close()
        self.assertFalse(replies.missed or replies.waiting)
        self.assertEqual([r["status"] for r in self.rows()], ["cutoff"] * 3)
        self.assertEqual(client.log.seconds[0][:3], [3, 0, 0])

    def last_call(self, role, count, error=None):
        with (mock.patch.object(traffic, "socket") as sockets, mock.patch.object(traffic, "asyncio") as runtime,
              mock.patch.object(obs, "asyncio", runtime), mock.patch.object(traffic, "time") as clock,
              mock.patch.object(obs, "time", clock)):
            client = self.client(role, calls=2, size=60, every=0.2)
            links = [mock.Mock() for _ in range(count)]
            sockets.socket.return_value = links[0]
            links[0].sendto.side_effect = error
            runtime.DatagramProtocol = asyncio.DatagramProtocol
            loop = runtime.get_running_loop.return_value
            loop.create_datagram_endpoint = mock.AsyncMock(side_effect=[(link, None) for link in links])
            clock.monotonic.return_value = 129.99

            async def sleep(delay):
                clock.monotonic.return_value += delay

            runtime.sleep = mock.AsyncMock(side_effect=sleep)
            asyncio.run(getattr(client, role)())
            for link in links:
                link.close.assert_called_once()
            if role == "ping":
                loop.remove_reader.assert_called_once_with(links[0])
            self.assertEqual(client.log.seconds[29][:3], [count, 0, 0])
            return self.rows()

    def test_ping_local_send_error_is_not_unseen(self):
        row, = self.last_call("ping", 1, OSError("must-not-be-exported"))
        self.assertEqual((row["status"], row["answered"], row["received_bytes"]), ("error", "0", "0"))
        self.assertEqual(row["latency_ms"], "")
        self.assertAlmostEqual(float(row["observed_s"]), 29.99)

    def test_final_unanswered_calls_close_transports_and_reader(self):
        for role, count, end in (("voice", 2, 32), ("ping", 1, 33)):
            with self.subTest(role=role):
                rows = self.last_call(role, count)
                self.assertEqual([r["status"] for r in rows], ["unseen"] * count)
                self.assertEqual([int(r["user"]) for r in rows], list(range(1, count + 1)))
                self.assertAlmostEqual(float(rows[0]["observed_s"]), end - 0.01)
