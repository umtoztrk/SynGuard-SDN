"""Clock and return-path queue checks with no network, subprocesses or sleeps."""
import json
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace as NS
import unittest
from unittest.mock import patch

from datalab import diagnostics as obs, manifest
from datalab.client_observation import Observations


def queue(t, drops, host="h4", packets=10, depth=0, handle="1:"):
    return dict(at=t, host=host, device="s1-eth4", handle=handle, parent="root", kind="htb",
                drops=str(drops), qlen=str(depth), packets=str(packets), status="ok")


class Channels(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name) / "session"
        self.folder.mkdir()

    def test_clock_forward_and_backward_keep_relative_time(self):
        with patch.object(obs.time, "monotonic_ns", side_effect=[v*10**9 for v in [10, 10, 11, 11, 12, 12]]), \
                patch.object(obs.time, "time_ns", side_effect=[v*10**9 for v in [100, 99, 103]]):
            obs.record_clock(self.folder, range(3))
        summary = obs.clock_summary(obs.read_rows(self.folder / obs.CLOCK), 10)
        self.assertEqual(summary["net_change_ms"], 1000)
        self.assertEqual([s["change_ms"] for s in summary["steps"]], [-2000, 3000])
        self.assertEqual([s["end_s"] for s in summary["steps"]], [1, 2])
        self.assertEqual(summary["gaps"], 0)

    def test_switch_peer_is_selected_in_both_directions(self):
        peers = [NS(name="s1-eth4"), NS(name="b1-eth2")]
        clients = [NS(), NS()]
        clients[0].link = NS(intf1=clients[0], intf2=peers[0])
        clients[1].link = NS(intf1=peers[1], intf2=clients[1])
        net = {"h4": NS(defaultIntf=lambda: clients[0]), "u1": NS(defaultIntf=lambda: clients[1])}
        self.assertEqual(obs.return_interfaces(net, net), {"s1-eth4": "h4", "b1-eth2": "u1"})

    def test_no_tc_is_unknown_not_zero(self):
        for problem in (FileNotFoundError(), subprocess.TimeoutExpired("tc", 0.5)):
            folder = self.folder / type(problem).__name__
            folder.mkdir()
            with patch.object(obs.subprocess, "run", side_effect=problem):
                obs.record_queues(folder, {}, range(2))
            samples = list(obs.read_rows(folder / obs.QUEUE))
            self.assertEqual([r["status"] for r in samples], ["unavailable"] * 2)
            self.assertEqual(obs.context(obs.queue_intervals(samples, 0), "h4", 0, 1), ("unknown", None))

    def test_drop_is_a_time_match_not_a_per_request_count(self):
        samples = [queue(10, 0), queue(11, 1, depth=7), queue(12, 1)]
        samples.extend([queue(10, 0, handle="5:"), queue(11, 1, handle="5:")])
        index = obs.queue_intervals(samples, 10)
        matched, peak = obs.context(index, "h4", 0.2, 0.7)
        self.assertEqual(len(matched.split(";")), 2)
        self.assertEqual(peak, 7)
        self.assertEqual(obs.context(index, "h4", 1.1, 1.4), ("no_drop_observed", 7))
        self.assertEqual(obs.context(index, "h3", 0.2, 0.7), ("unknown", None))

    def test_resets_gaps_and_missing_stats(self):
        for right in [queue(11, 0), queue(11, 2, packets=1), queue(13, 1),
                      dict(queue(11, 2), drops=""), dict(queue(11, 2), status="invalid")]:
            idx = obs.queue_intervals([queue(10, 1), right], 10)
            self.assertEqual(obs.context(idx, "h4", 0.2, 0.7), ("unknown", None))

    def test_summary_streams_late_and_unseen_and_keeps_job_totals(self):
        job = dict(id="c8", profile="voice", host="h4")
        run = dict(begin=10, observation_version=1, elapsed_monotonic=3, plan=dict(jobs=[job], seconds=3))
        with (self.folder / "observation-c8.csv").open("w", newline="") as stream:
            out = Observations(stream, 10, job)
            out.record(1, 1, 10.1, 11.1, 10.2, "ok", 60, 60, True)
            out.record(1, 2, 10.3, 11.3, 11.4, "late", 60, 60, False)
            out.record(1, 3, 10.4, 11.4, 12.4, "unseen", 60, 0, False)
        raw = [dict(dev="s1-eth4", kind="htb", handle="1:", drops=i, qlen=5, overlimits=100)
               for i in (0, 1, 1, 1)]
        with patch.object(obs.subprocess, "run", side_effect=[NS(stdout=json.dumps([r])) for r in raw]), \
                patch.object(obs.time, "monotonic", side_effect=[10, 10, 11, 11, 12, 12, 13, 13]):
            obs.record_queues(self.folder, {"s1-eth4": "h4"}, range(4))
        summary = obs.summarize(self.folder, run, [dict(job="c8", asked=3, answered=1)])
        self.assertEqual(summary["incomplete"], ["clock"])
        self.assertEqual(summary["jobs"]["c8"]["users"]["1"]["late"], 1)
        self.assertEqual(summary["queues"]["h4"]["s1-eth4/htb/1:/root"]["drops"], 1)
        rows = list(obs.read_rows(self.folder / obs.CONTEXT))
        self.assertEqual([r["status"] for r in rows], ["late", "unseen"])
        self.assertTrue(all("s1-eth4" in r["return_queue"] for r in rows))
        self.assertEqual(len(manifest.manifest(self.folder.parent)), 4)
        other = self.folder / "second-analysis"
        other.mkdir()
        self.assertIn("c8", obs.summarize(self.folder, run, [], output=other)["incomplete"])

    def test_legacy(self):
        self.assertIsNone(obs.summarize(self.folder, {}, []))
        self.assertFalse(list(self.folder.iterdir()))
