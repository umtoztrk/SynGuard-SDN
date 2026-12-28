"""Z04–Z06. Synthetic messages, private temporary files and a local pipe only."""
from collections import Counter
import gzip
import io
import json
import os
from pathlib import Path
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

from datalab import archive, build, manifest, plan, quality, versions
from datalab.networks import NETWORKS
from telemetry import feed, frames, openflow, recording, shutdown, worker
from telemetry.archive_paths import exclusive_json, new_session
from test_versions import stage
from virtual_network import as_message, ofp


class Buffer(io.BytesIO):
    def close(self):
        self.saved = self.getvalue()
        super().close()


class Recording(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.uid = str(uuid4())
        self.enterContext(patch.dict(os.environ, SYNGUARD_ATTEMPT_ID=self.uid))
        self.raw = new_session(self.base / "raw", self.uid)

    def capture(self, produce):
        # Sequential synthetic replay uses a new writer slot. A finished producer
        # directory may never be reopened, even for tests.
        directory = self.base / "producer"
        directory.mkdir()
        self.origin = new_session(directory / "raw", self.uid)
        pipe = Buffer()
        with patch.object(feed.subprocess, "Popen", return_value=Mock(stdin=pipe, returncode=0)):
            sender = feed.Feed({"features", "record"}, self.origin, {"policy": {}}, self.fail)
            try:
                produce(sender)
            finally:
                sender.close()
        self.assertFalse(sender.thread.is_alive())
        return pipe.saved

    @staticmethod
    def event(sender, count=1):
        for i in range(count):
            sender._hand_over(frames.pack_json, frames.EVENT, {"id": i})

    def test_three_terminal_losses_are_recorded_once_without_a_following_write(self):
        def produce(sender):
            self.event(sender, 96)  # START + 96 events
            with patch.object(feed, "MOST_WAITING_BYTES", 1):
                self.event(sender, 3)

        data = self.capture(produce)
        result = worker.work(io.BytesIO(data), self.raw, True, True)
        producer = archive.read(self.origin / "producer.json")
        exclusive_json(self.raw / "producer.json", producer)
        self.assertEqual([producer[key] for key in ("attempted", "enqueued", "dropped", "last_seq")], [100, 97, 3, 100])
        self.assertEqual((result["frames"], result["persisted"], result["lost_frames"]), (97, 97, 3))
        tail = list(frames.read_file(self.raw / "recording.gz"))[-2:]
        self.assertEqual(tail, [(frames.LOST, {"first_seq": 98, "last_seq": 100, "frames": 3}), (frames.END, producer)])
        audit = quality.recording_loss(3, result, producer)
        self.assertEqual((audit["value"], audit["passed"]), (3, False))
        self.assertFalse(quality.recording_loss(0, dict(result, lost_frames=0), producer)["passed"])
        exclusive_json(self.raw / "drained.json", {"attempt_id": self.uid})
        with self.assertRaisesRegex(ValueError, "dropped=3"):
            archive.validate_raw(self.raw, self.uid)

    def test_separate_gaps_do_not_lose_or_duplicate_the_final_count(self):
        def produce(sender):
            for lost in (2, 4):
                with patch.object(feed, "MOST_WAITING_BYTES", 1):
                    self.event(sender, lost)
                self.event(sender, 3)
        data = self.capture(produce)
        result = worker.work(io.BytesIO(data), self.raw, True, True)
        self.assertEqual((result["persisted"], result["lost_frames"]), (7, 6))
        self.assertEqual([row["frames"] for kind, row in frames.read_file(self.raw / "recording.gz")
                          if kind == frames.LOST], [2, 4])

    def test_worker_crash_does_not_erase_attempts(self):
        stream = Mock()
        stream.__enter__ = Mock(return_value=stream)
        stream.__exit__ = Mock(return_value=False)
        stream.write.side_effect = BrokenPipeError
        with patch.object(feed.subprocess, "Popen", return_value=Mock(stdin=stream, returncode=1)):
            errors = []
            sender = feed.Feed({"record"}, self.raw, {}, errors.append)
            sender.thread.join(5)
            self.assertFalse(sender.thread.is_alive())
            self.event(sender, 4)
            sender.close()
        summary = archive.read(self.raw / "producer.json")
        self.assertEqual((summary["attempted"], summary["enqueued"], summary["dropped"]), (5, 1, 4))
        self.assertTrue(errors)
        with self.assertRaises(OSError):
            archive.validate_raw(self.raw, self.uid)

    def test_missing_end_after_whole_frame_is_not_clean_eof(self):
        data = self.capture(self.event)
        rows = list(frames.read(io.BytesIO(data)))
        self.assertEqual(rows[-1][0], frames.END)
        short = b"".join(frames.pack(kind, payload) for kind, payload in rows[:-1])
        with self.assertRaisesRegex(ValueError, "Missing producer END"):
            worker.work(io.BytesIO(short), self.raw, True, True)
        self.assertFalse((self.raw / "telemetry.end.json").exists())
        self.assertEqual(gzip.decompress((self.raw / "recording.gz").read_bytes()), short)

    def test_invalid_versions_and_sequence_are_rejected(self):
        data = self.capture(lambda sender: self.event(sender, 2))
        rows = list(frames.read(io.BytesIO(data)))
        start = json.loads(rows[0][1])
        end = json.loads(rows[-1][1])
        for bad in (0, 3, 42, -1, "2", 1.0, None, True):
            with self.subTest(version=bad), self.assertRaises(ValueError):
                recording.Decoder().push(frames.START, json.dumps(dict(start, recording_version=bad)))
        corrupt = [rows[0:1] + rows[2:], rows[:2] + rows[1:], rows + [rows[-1]],
                   rows[0:1] + [rows[2], rows[1], rows[3]], rows[:-1] + [(frames.END, json.dumps(dict(end, dropped=1)))]]
        for index, stream in enumerate(corrupt):
            with self.subTest(index=index), self.assertRaises(ValueError):
                decoder = recording.Decoder()
                for kind, payload in stream:
                    decoder.push(kind, payload)
                decoder.finish()

    def test_consistent_zero_loss_requires_all_three_reports(self):
        producer = dict(attempted=100, enqueued=100, dropped=0, last_seq=100)
        stats = dict(frames=100, persisted=100, lost_frames=0, write_errors=0, errors=0, stopped="")
        self.assertTrue(quality.recording_loss(0, stats, producer)["passed"])
        for key in stats:
            self.assertFalse(quality.recording_loss(0, dict(stats, **{key: 1}), producer)["passed"])
        for key in producer:
            self.assertFalse(quality.recording_loss(0, stats, dict(producer, **{key: 1}))["passed"])

    def test_shutdown_is_explicit_idempotent_and_attempt_bound(self):
        trace = []
        with patch.object(feed.subprocess, "Popen", return_value=Mock(stdin=Buffer(), returncode=0)):
            sender = feed.Feed({"record"}, self.raw, {}, self.fail)
            controller = SimpleNamespace(telemetry=sender, _finish_poll_trace=lambda: trace.append("finish"))
            shutdown.drain(controller, io.BytesIO(), self.fail)
            self.assertFalse((self.raw / "producer.json").exists())
            shutdown.drain(controller, io.BytesIO(shutdown.COMMAND), self.fail)
            before = (self.raw / "producer.json").read_bytes()
            self.event(sender)
            sender.close()
            self.assertEqual(before, (self.raw / "producer.json").read_bytes())
        self.assertEqual(trace, ["finish"])
        for valid in (True, False):
            process = Mock(stdin=Buffer())
            process.poll.return_value = None
            self.assertEqual(shutdown.request_close(process, self.raw, self.uid if valid else "foreign"), valid)
            self.assertEqual(process.stdin.saved, shutdown.COMMAND)

    def test_v2_reverse_multipart_and_partial_to_typed_tables(self):
        base = 3_330_000_000
        flow = dict(switch_id=1, connection_id=2, poll_id=9, request_kind="flow", xid=17, requested_ns=base)
        port = dict(flow, request_kind="port", xid=18, requested_ns=base + 1_000)
        missing = dict(flow, poll_id=10, xid=19, requested_ns=base + 2_000_000)
        partial = dict(port, poll_id=10, xid=20, requested_ns=base + 2_010_000)

        def port_bytes(meta, index, more):
            body = openflow.PORT.pack(index + 1, *range(10, 22), 4, 5)
            return as_message(ofp.OFPMP_PORT_STATS, body, meta["xid"], int(more))

        def produce(sender):
            sender.poll(flow)
            sender.poll(port)
            sender.poll_part(flow, 0, as_message(ofp.OFPMP_FLOW, b"", 17, 1))
            sender.poll_part(port, 0, port_bytes(port, 0, True))
            sender.poll_part(port, 1, port_bytes(port, 1, False))
            sender.poll_end(port, base + 10_000, base + 20_000, 2, "complete")
            sender.poll_part(flow, 1, as_message(ofp.OFPMP_FLOW, b"", 17))
            sender.poll_end(flow, base + 5_000, base + 30_000, 2, "complete")
            sender.poll(missing)
            sender.poll(partial)
            sender.poll_part(partial, 0, port_bytes(partial, 0, True))
            sender.poll_end(missing, None, None, 0, "timeout")
            sender.poll_end(partial, base + 2_020_000, None, 1, "partial")

        result = worker.work(io.BytesIO(self.capture(produce)), self.raw, True, True)
        self.assertEqual((result["answers"], result["errors"]), (1, 0))
        polls, parts = [], []
        start, counters, ports, _, lost = build.counters_table(self.raw / "recording.gz", polls=polls, parts=parts)
        self.assertEqual((start["recording_version"], len(ports), len(polls), len(parts), lost), (2, 2, 4, 5, 0))
        self.assertEqual(counters["poll_id"].to_pylist(), [9])
        self.assertEqual(counters["requested_ns"].to_pylist(), [base])
        self.assertEqual([p["part_index"] for p in ports], [0, 1])
        self.assertEqual([(p["connection_id"], p["xid"], p["requested_ns"], p["last_reply_ns"]) for p in ports],
                         [(2, 18, base + 1_000, base + 20_000)] * 2)
        self.assertEqual([row["last_reply_ns_reason"] for row in polls], [0, 0, 3, 5])
        self.assertEqual([row["last_reply_ns"] for row in polls[-2:]], [None, None])
        for name, table in (("ports", build.ports_table(ports)), ("polls", build.pa.Table.from_pylist(polls, build.POLL_COLUMNS)),
                            ("parts", build.pa.Table.from_pylist(parts, build.PART_COLUMNS))):
            path = self.base / (name + ".parquet")
            build.write(table, path)
            self.assertEqual(build.pq.read_table(path).to_pylist(), table.to_pylist())

    def test_reject_corrupted_or_reused_parts(self):
        meta = dict(switch_id=1, connection_id=1, poll_id=1, request_kind="flow", xid=27,
                    requested_ns=1000, frame_seq=2)
        good = as_message(ofp.OFPMP_FLOW, b"", 27)
        for index, message in ((0, as_message(ofp.OFPMP_FLOW, b"", 28)),
                               (0, as_message(ofp.OFPMP_PORT_STATS, b"", 27)),
                               (1, good), (0, good[:-1])):
            polls = recording.Polls()
            polls.begin(meta)
            with self.assertRaises(ValueError):
                polls.part(recording.pack_part(meta, index, message)[frames.HEAD.size:], 3)
        polls = recording.Polls()
        polls.begin(meta)
        with self.assertRaises(ValueError):
            polls.begin(dict(meta, poll_id=2))
        with self.assertRaises(ValueError):
            polls.finish(dict(meta, part_count=0, reply_status="complete", first_reply_ns=None, last_reply_ns=None), 3)

    def test_v1_port_time_is_unavailable_not_fabricated(self):
        buf = as_message(ofp.OFPMP_PORT_STATS, openflow.PORT.pack(1, *range(10, 22), 4, 5))
        data = frames.pack_json(frames.START, {"recording_version": 1, "policy": {}})
        data += frames.pack_answer(frames.PORTS, frames.Answer(1, 3, 4.0, 4.0, [buf]))
        path = self.base / "legacy.gz"
        path.write_bytes(gzip.compress(data))
        _, _, ports, _, _ = build.counters_table(path)
        self.assertEqual(ports[0]["connection_id"], 3)
        self.assertIsNone(ports[0]["requested"])
        self.assertIsNone(ports[0]["requested_ns"])
        self.assertEqual(ports[0]["requested_ns_reason"], 6)

    def test_real_worker_version_chain_to_rejected_build(self):
        """The real output path, with just two empty replies and no actual users.

        Recording integrity must pass, but an unrepresentative session still
        fails the existing scientific controls. Never silently bless a build.
        """
        name = "tree-calm-101"
        source = stage(self.base)
        origin = versions.metadata(source, name, {"COMMIT": "a" * 40, "IS_CHANGED": "yes"})
        origin.update(attempt_id=self.uid, session_id=name, clock_id=str(uuid4()), start_mono_ns=1, start_utc_ns=1)
        policy = NETWORKS["tree"].policy()
        exclusive_json(self.raw / "policy.json", policy)
        exclusive_json(self.raw / "provenance.json", origin)
        (self.raw / "links.csv").write_bytes(b"at,packets\n1,0\n")
        (self.raw / "controller.log").write_bytes(b"")
        (self.raw / "load.csv").write_bytes(b"at,cpu_busy,cpu_count\n1,1,4\n2,2,4\n")
        sender = feed.Feed({"record", "features", "counters"}, self.raw,
                           {"policy": policy, "mitigation": "monitor"}, self.fail)
        for kind, xid, message in (
            ("flow", 1, as_message(ofp.OFPMP_FLOW, b"", 1)),
            ("port", 2, as_message(ofp.OFPMP_PORT_STATS, openflow.PORT.pack(1, *range(10, 22), 4, 5), 2)),
        ):
            meta = dict(switch_id=1, connection_id=1, poll_id=1, request_kind=kind, xid=xid, requested_ns=1000 + xid)
            sender.poll(meta)
            sender.poll_part(meta, 0, message)
            sender.poll_end(meta, 5000 + xid, 5000 + xid, 1, "complete")
        controller = SimpleNamespace(telemetry=sender, _finish_poll_trace=lambda: None)
        shutdown.drain(controller, io.BytesIO(shutdown.COMMAND), self.fail)
        exclusive_json(self.raw / "run.json", dict(plan=plan.plan_of(name), error="", problems=[], begin=0,
                       started=0, ended=300, happened=[], parallel=1, commit="a" * 40, is_changed="yes",
                       attempt_id=self.uid, versions_recorded=versions.validate(origin), computer={}, versions={}))
        digest = manifest.seal(self.raw)
        dest = self.base / "derived" / str(uuid4())
        dest.parent.mkdir()
        self.assertFalse(build.build(self.raw, dest, digest))
        manifest.verify(self.raw, digest)
        self.assertEqual(archive.read(dest / "session.json")["versions_recorded"], versions.validate(origin))
        checks = archive.read(dest / "quality_report.json")["checks"]
        self.assertTrue(next(r["passed"] for r in checks if r["check"].startswith("nothing was lost")))
        self.assertTrue(any(r["required"] and not r["passed"] for r in checks))
        polls = build.pq.read_table(dest / "polls.parquet")
        self.assertEqual(polls["requested_ns"].to_pylist(), [1001, 1002])
        self.assertEqual(polls.schema.metadata[b"attempt_id"], self.uid.encode())
        self.assertEqual(archive.read(dest / "source.json")["raw_manifest"], digest)

    def test_real_worker_and_synthetic_controller_replay(self):
        # Existing virtual datapaths generate byte strings only. No actual switch,
        # model, network listener or test traffic is started.
        import test_telemetry
        case = test_telemetry.InTheController("scenario")
        self.addCleanup(case.doCleanups)
        def factory(controller):
            return feed.Feed({"record", "features", "counters"}, self.raw,
                             {"policy": controller.policy.content}, self.fail)
        with patch.object(test_telemetry, "TestFeed", factory), \
                patch("time.monotonic_ns", side_effect=lambda: round(time.monotonic() * 1e9)):
            network = case.scenario(True)
            network.controller._finish_poll_trace()
            sender = network.controller.telemetry
            sender.close(30)
        self.assertEqual(sender.process.returncode, 0)
        original = archive.read(self.raw / "producer.json")
        result = archive.read(self.raw / "worker.json")
        polls, parts = [], []
        start, counters, ports, _, lost = build.counters_table(self.raw / "recording.gz", polls=polls, parts=parts)
        self.assertTrue(quality.recording_loss(lost, result, original)["passed"])
        self.assertGreater(len(polls), 50)
        self.assertGreater(len({row["connection_id"] for row in polls if row["switch_id"] == 3}), 1)
        self.assertTrue(all(n <= 2 for n in Counter(row["poll_id"] for row in polls).values()))
        build.write(counters, self.base / "counters.parquet")
        rows, _ = build.features(self.base / "counters.parquet", start, ports)
        compared, differences = build.differences(rows, self.raw / "features.csv.gz")
        self.assertGreater(compared, 1000)
        self.assertEqual(differences, [])
