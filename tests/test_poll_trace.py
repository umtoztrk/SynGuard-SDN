"""V2 controller correlation using in-memory datapaths and deterministic clocks."""
from types import SimpleNamespace
from unittest.mock import patch

from limits import STATS_TIMEOUT_SECONDS
from telemetry.poll_trace import MAX_PENDING
from test_controller import ControllerTest, FakeSwitch


class Recorder:
    asks_for_more = records_polls = True

    def __init__(self):
        self.polls, self.parts, self.ends = [], [], []

    def poll(self, meta):
        self.polls.append(meta)

    def poll_part(self, meta, index, message):
        self.parts.append((meta, index, message))

    def poll_end(self, meta, first, last, count, status):
        self.ends.append((meta, first, last, count, status))


class ControllerPollTrace(ControllerTest):
    def setUp(self):
        super().setUp()
        self.controller.telemetry = self.feed = Recorder()
        clock = patch("time.monotonic_ns")
        self.ns = clock.start()
        self.addCleanup(clock.stop)
        self.tick(0)

    def tick(self, ms):
        self.at(ms / 1000)
        self.ns.return_value = (1_000_000 + ms) * 1_000_000
        return self.ns.return_value

    def request(self, switch=None):
        self.controller._request_stats(switch or self.switch)
        return self.feed.polls[-2:]

    def reply(self, meta, payload=b"raw", more=False, *, switch=None, kind=None):
        kind = kind or meta["request_kind"]
        body = [SimpleNamespace(port_no=1, rx_packets=42)] if kind == "port" else []
        msg = SimpleNamespace(datapath=switch or self.switch, flags=int(more), xid=meta["xid"], buf=payload, body=body)
        getattr(self.controller, f"_{kind}_stats_reply_handler")(SimpleNamespace(msg=msg))

    def test_request_time_is_separate_and_precedes_even_an_immediate_reply(self):
        self.controller.check_ingress = False
        submissions = []

        def send(message):
            meta = self.feed.polls[-1]
            submissions.append((message.xid, self.ns.return_value))
            self.reply(meta)
            self.tick(7)
            return True

        self.switch.send_msg = send
        flow, port = self.request()
        self.assertEqual([flow["request_kind"], port["request_kind"]], ["flow", "port"])
        self.assertEqual(flow["poll_id"], port["poll_id"])
        self.assertEqual(flow["connection_id"], port["connection_id"])
        self.assertNotEqual(flow["xid"], port["xid"])
        self.assertEqual(port["requested_ns"] - flow["requested_ns"], 7_000_000)
        self.assertEqual([(m["xid"], m["requested_ns"]) for m in (flow, port)], submissions)
        self.assertEqual(self.feed.ends, [(m, t, t, 1, "complete") for m, (_, t) in zip((flow, port), submissions)])
        self.assertFalse(self.controller.port_polls)
        self.controller._evaluate_next()  # No duplicate legacy feed.counters call.

    def test_interleaved_multipart_reverse_completion_keeps_raw_bytes(self):
        flow, port = self.request()
        f0 = self.tick(1)
        self.reply(flow, b"f0", True)
        p0 = self.tick(2)
        self.reply(port, b"p0", True)
        p1 = self.tick(3)
        self.reply(port, b"p1")
        f1 = self.tick(4)
        self.reply(flow, b"f1")
        self.reply(port, b"duplicate")
        self.reply(flow, b"duplicate")
        self.assertEqual(self.feed.parts, [(flow, 0, b"f0"), (port, 0, b"p0"), (port, 1, b"p1"), (flow, 1, b"f1")])
        self.assertEqual(self.feed.ends, [(port, p0, p1, 2, "complete"), (flow, f0, f1, 2, "complete")])
        self.assertEqual(self.controller.stats_queue.qsize(), 1)

    def test_late_port_matches_its_own_poll_and_wrong_kind_is_ignored(self):
        old_flow, old_port = self.request()
        self.reply(old_flow)
        self.controller._evaluate_next()
        self.tick(1000)
        flow, port = self.request()
        self.assertNotEqual(old_flow["poll_id"], flow["poll_id"])
        self.assertEqual(old_port["connection_id"], port["connection_id"])
        self.reply(port, kind="flow")
        self.reply(flow, kind="port")
        self.reply(port)
        self.reply(old_port)
        self.reply(flow)
        self.assertEqual([e[0] for e in self.feed.ends], [old_flow, port, old_port, flow])

    def test_timeout_partial_and_late_replies_do_not_complete_a_new_poll(self):
        flow, port = self.request()
        first = self.tick(1)
        self.reply(port, more=True)
        self.tick(STATS_TIMEOUT_SECONDS * 1000 + 2)
        next_flow, next_port = self.request()
        self.reply(flow)
        self.reply(port)
        self.assertEqual(self.feed.ends, [(flow, None, None, 0, "timeout"), (port, first, None, 1, "partial")])
        self.assertEqual(self.controller.stats_queue.qsize(), 1)  # Defense still accepts this late flow.
        self.reply(next_flow)
        self.reply(next_port)
        self.assertEqual([e[0] for e in self.feed.ends[2:]], [next_flow, next_port])

    def test_timeout_checked_at_receipt_and_between_polls(self):
        flow, port = self.request()
        self.tick(STATS_TIMEOUT_SECONDS * 1000 + 1)
        self.reply(flow)
        self.assertEqual(self.feed.ends, [(flow, None, None, 0, "timeout")])
        self.controller._request_all_stats()  # Flow evaluation still pending.
        self.assertEqual(self.feed.ends[-1], (port, None, None, 0, "timeout"))
        self.assertEqual(len(self.feed.polls), 2)

    def test_each_part_renews_the_receive_timeout(self):
        flow, _ = self.request()
        first = self.tick(STATS_TIMEOUT_SECONDS * 1000 - 1)
        self.reply(flow, more=True)
        last = self.tick(STATS_TIMEOUT_SECONDS * 1000 + 1)
        self.reply(flow)
        self.assertEqual(self.feed.ends, [(flow, first, last, 2, "complete")])

    def test_reused_xid_cannot_join_a_new_round(self):
        flow, port = self.request()
        self.reply(flow)
        self.switch.last_xid = flow["xid"] - 1
        next_flow, next_port = self.request()
        self.assertEqual(len({m["xid"] for m in self.feed.polls}), 4)
        self.reply(flow)
        self.reply(next_port)
        self.reply(port)
        self.reply(next_flow)
        self.assertEqual([e[0] for e in self.feed.ends], [flow, next_port, port, next_flow])

    def test_same_xid_on_two_switches_and_a_stuck_allocator(self):
        other = self.connect(FakeSwitch(2))
        with patch.object(self.switch, "set_xid", side_effect=lambda msg: msg.set_xid(1)):
            flow, port = self.request()
        alternate, _ = self.request(other)
        self.assertEqual(flow["xid"], alternate["xid"])
        self.assertNotEqual(flow["xid"], port["xid"])
        self.reply(alternate, b"second", switch=other)
        self.reply(flow, b"first")
        self.assertEqual(self.feed.parts, [(alternate, 0, b"second"), (flow, 0, b"first")])

    def test_flow_only_recording_adds_no_extra_requests(self):
        self.feed.asks_for_more = self.controller.check_ingress = False
        [flow] = self.request()
        self.assertEqual(flow["request_kind"], "flow")
        self.assertEqual(len(self.switch.sent), 1)

    def test_reconnect_wrap_and_late_dead_event(self):
        old = self.switch
        flow, port = self.request()
        first = self.tick(1)
        self.reply(flow, more=True)
        self.switch = self.connect(FakeSwitch(old.id))
        self.switch.last_xid = flow["xid"] - 1
        new_flow, new_port = self.request()
        self.assertGreater(new_flow["connection_id"], flow["connection_id"])
        self.assertEqual(flow["xid"], new_flow["xid"])
        self.disconnect(old)
        self.reply(flow, switch=old)
        self.reply(port, switch=old)
        self.assertEqual(self.feed.ends, [(flow, first, None, 1, "reset"), (port, None, None, 0, "reset")])
        self.reply(new_flow)
        self.disconnect(self.switch)
        self.assertEqual(self.feed.ends[-1], (new_port, None, None, 0, "reset"))
        self.assertFalse(self.controller.poll_trace.connections)

    def test_send_false_and_exception_both_terminate_exactly_once(self):
        self.switch.connected = False
        self.request()
        with patch.object(self.switch, "send_msg", side_effect=OSError("offline")), self.assertRaises(OSError):
            self.request()
        self.controller._finish_poll_trace()
        self.assertEqual(len(self.feed.polls), 3)
        self.assertEqual(self.feed.ends, [(m, None, None, 0, "send_error") for m in self.feed.polls])

    def test_shutdown_during_send_prevents_new_trace_entries(self):
        def stop(message):
            self.controller._finish_poll_trace()
            return False

        with patch.object(self.switch, "send_msg", side_effect=stop):
            self.request()
        self.controller._finish_poll_trace()
        self.request()
        [flow] = self.feed.polls
        self.assertEqual(self.feed.ends, [(flow, None, None, 0, "reset")])
        self.assertFalse(self.controller.poll_trace.connections)

    def test_pending_metadata_is_bounded_even_without_clock_progress(self):
        for _ in range(MAX_PENDING * 2):
            self.request()
        self.assertLessEqual(len(self.feed.polls) - len(self.feed.ends), MAX_PENDING)
        self.controller._finish_poll_trace()
        self.assertCountEqual(self.feed.polls, [e[0] for e in self.feed.ends])

    def test_live_margin_is_still_five_percent_from_flow_request(self):
        c = self.controller
        c.check_ingress, c.host_switches = True, {self.switch.id}
        self.switch.send_msg = lambda msg: bool(self.tick(10))
        for delay, valid in ((49, True), (50, True), (51, False)):
            with self.subTest(delay=delay):
                self.tick(0)
                flow, port = self.request()
                self.assertEqual(port["requested_ns"] - flow["requested_ns"], 10_000_000)
                self.tick(delay)
                self.reply(port)
                self.assertEqual(self.switch.id in c.port_samples, valid)
                self.assertEqual(self.feed.ends[-1][-1], "complete")
