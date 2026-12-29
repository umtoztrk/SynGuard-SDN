"""The replaced parts of OS-Ken must do the same as OS-Ken itself."""
import os
import random
import socket
import struct
import sys
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import os_ken.base.app_manager  # First, because the next module needs it and imports it in a circle
from os_ken.controller import controller
from os_ken.ofproto import ofproto_v1_3 as ofp, ofproto_v1_3_parser as parser

import fast_openflow
import switch_rules

SOME = [
    {}, {"in_port": 7}, {"eth_type": 0x86DD, "in_port": 0xFFFFFF01}, {"eth_dst": "ff:ff:ff:ff:ff:ff"},
    {"in_port": 2, "eth_type": 0x0800, "eth_src": "00:00:00:00:00:04", "eth_dst": "00:00:00:00:00:02"},
    {"in_port": 2, "eth_type": 0x0800, "eth_src": "0a:0b:0c:0d:0e:0f", "eth_dst": "00:00:00:00:00:02", "ipv4_src": "10.0.0.1", "ipv4_dst": "255.0.3.4", "ip_proto": 17},
    {"in_port": 1, "eth_type": 0x0800, "eth_dst": switch_rules.ALL_MULTICAST}, {"eth_dst": switch_rules.ALL_GROUPS},
    {"in_port": 1, "eth_type": 0x0800, "ip_proto": 6, "tcp_flags": switch_rules.SYN},
    {"in_port": 1, "eth_type": 0x0800, "ip_proto": 6, "tcp_flags": switch_rules.RST, "ipv4_src": "10.0.0.1", "ipv4_dst": "10.0.0.2"},
]


def written(match):
    buf = bytearray(b"before!!")
    size = match.serialize(buf, 8)
    assert buf[:8] == b"before!!" and len(buf) == 8 + size and size % 8 == 0
    return bytes(buf[8:])


def an_entry(match, number, instructions=b""):
    body = written(match) + instructions
    return struct.pack(ofp.OFP_FLOW_STATS_0_PACK_STR, 48 + len(body), 3, number, 500, 10, 30, 60, 1, 0x5D4 + number, number * 10, number * 1000) + body


class Matches(unittest.TestCase):
    def test_a_match_is_written_like_by_os_ken(self):
        for fields in SOME:
            with self.subTest(fields=fields):
                ours, theirs = fast_openflow.match(**fields), parser.OFPMatch(**fields)
                self.assertEqual(dict(ours.items()), dict(theirs.items()))
                self.assertEqual(written(ours), written(theirs))
                self.assertEqual(ours.length, theirs.length)

    def test_the_order_of_the_arguments_does_not_matter(self):
        fields = list(SOME[5].items())
        for seed in range(5):
            random.Random(seed).shuffle(fields)
            self.assertEqual(written(fast_openflow.match(**dict(fields))), written(parser.OFPMatch(**SOME[5])))

    def test_a_wrong_value_is_an_error(self):
        for fields in ({"eth_src": "00:00:00:00:04"}, {"ipv4_src": "10.0.0"}, {"ipv4_src": "10.0.0.300"}, {"in_port": 2 ** 32}, {"ip_proto": 256}, {"eth_src": None}):
            with self.subTest(fields=fields), self.assertRaises((ValueError, OverflowError, AttributeError)):
                written(fast_openflow.match(**fields))

    def test_a_whole_rule_is_the_same(self):
        for fields in SOME:
            rules = [parser.OFPFlowMod(FakeDatapath(), table_id=3, priority=10, match=make(**fields), cookie=5, idle_timeout=30, instructions=[
                parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, [parser.OFPActionOutput(3)])]) for make in (fast_openflow.match, parser.OFPMatch)]
            for rule in rules:
                rule.set_xid(9)
                rule.serialize()
            self.assertEqual(bytes(rules[0].buf), bytes(rules[1].buf))


class FakeDatapath:
    ofproto, ofproto_parser = ofp, parser


class Counters(unittest.TestCase):
    NAMES = "length", "table_id", "duration_sec", "duration_nsec", "priority", "idle_timeout", "hard_timeout", "flags", "cookie", "packet_count", "byte_count"

    def test_the_counters_are_read_like_by_os_ken(self):
        output = bytearray()
        parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, [parser.OFPActionOutput(3)]).serialize(output, 0)
        data = b"".join(an_entry(parser.OFPMatch(**fields), n, bytes(output) if n % 2 else b"") for n, fields in enumerate(SOME * 2))
        at, count = 0, 0
        while at < len(data):
            for buf in (data, bytearray(data)):
                ours, theirs = fast_openflow.FlowCounters.parser(buf, at), parser.OFPFlowStats.parser(bytes(data), at)
                self.assertEqual([getattr(ours, name) for name in self.NAMES], [getattr(theirs, name) for name in self.NAMES])
                self.assertEqual(ours.match, dict(theirs.match.items()))
            at += ours.length
            count += 1
        self.assertEqual(count, 2 * len(SOME))

    def test_broken_lengths_end_with_an_error(self):
        good = an_entry(parser.OFPMatch(**SOME[5]), 1)
        for broken in (good[:20], good[:-8], b"\0\0" + good[2:], b"\0\x08" + good[2:], good[:48] + b"\0\1\xff\xff" + good[52:]):
            with self.subTest(size=len(broken)), self.assertRaises((struct.error, IndexError, KeyError, AssertionError)):
                fast_openflow.FlowCounters.parser(broken, 0)

    def test_the_memory_has_a_limit(self):
        matches = fast_openflow.Matches(limit=100)
        used = [written(parser.OFPMatch(in_port=n)) for n in range(1000)]
        for data in used:
            self.assertEqual(matches.get(data), {"in_port": used.index(data)})
            self.assertIs(matches.get(used[0]), matches.get(used[0]))  # What is still needed stays
        self.assertLessEqual(len(matches.new) + len(matches.old), 200)

    def test_rules_that_are_gone_are_forgotten_after_a_while(self):
        matches, used = fast_openflow.Matches(), [written(parser.OFPMatch(in_port=n)) for n in range(1000)]
        with mock.patch.object(fast_openflow.time, "monotonic") as clock:
            clock.return_value = matches.since
            first = [matches.get(data) for data in used][0]
            for minute in range(1, 4):
                clock.return_value += fast_openflow.GENERATION_SECONDS + 1
                self.assertIs(matches.get(used[0]), first)  # Still in use
                matches.get(written(parser.OFPMatch(in_port=5000 + minute)))
        self.assertLessEqual(len(matches.new) + len(matches.old), 4)


class Connections(unittest.TestCase):
    def setUp(self):
        self.ours, self.switch = socket.socketpair()
        self.switch.settimeout(5)
        self.addCleanup(self.switch.close)
        self.addCleanup(self.ours.close)
        self.datapath = fast_openflow.Datapath(self.pair(self.ours), ("test", 0))

    @staticmethod
    def pair(connection):  # A pair of local sockets has no TCP options on every system
        class Socket(fast_openflow.BufferedSocket):
            def setsockopt(self, *_):
                pass
        return Socket(connection)

    def start(self):
        thread = threading.Thread(target=self.datapath._send_loop, daemon=True)
        thread.start()
        return thread

    def read(self, size):
        data = b""
        while len(data) < size:
            data += self.switch.recv(1 << 16)
        return data

    def test_messages_of_several_threads_keep_their_order(self):
        sender = self.start()

        def send(name):
            for n in range(500):
                self.assertTrue(self.datapath.send(struct.pack("!BI", name, n)))
        threads = [threading.Thread(target=send, args=(name,)) for name in range(4)]
        for thread in threads:
            thread.start()
        seen = {}
        for name, n in struct.iter_unpack("!BI", self.read(4 * 500 * 5)):
            self.assertEqual(n, seen.get(name, -1) + 1)
            seen[name] = n
        self.datapath.send(b"last", True)
        self.assertEqual(self.read(4), b"last")
        sender.join(5)
        self.assertFalse(sender.is_alive())
        self.assertFalse(self.datapath.send(b"too late"))

    def test_a_switch_that_reads_nothing_cannot_fill_the_memory(self):
        self.datapath.MAX_WAITING_BYTES = 1000
        for _ in range(11):
            self.datapath.send(bytes(100))
        blocked = threading.Thread(target=self.datapath.send, args=(bytes(100),), daemon=True)
        blocked.start()
        blocked.join(0.2)
        self.assertTrue(blocked.is_alive())
        self.start()
        self.read(1200)
        blocked.join(5)
        self.assertFalse(blocked.is_alive())

    def test_nobody_waits_for_a_lost_connection(self):
        sender = self.start()
        receiver = threading.Thread(target=self.datapath._recv_loop, daemon=True)
        receiver.start()
        time.sleep(0.1)
        self.switch.close()
        for thread in (receiver, sender):
            thread.join(5)
            self.assertFalse(thread.is_alive())
        self.assertFalse(self.datapath.send(b"x"))

    def test_small_pieces(self):
        self.switch.sendall(bytes(range(100)))
        reader = self.pair(self.ours)
        self.assertEqual(b"".join(reader.recv(size) for size in (8, 1, 50, 41)), bytes(range(100)))
        self.switch.close()
        self.assertEqual(reader.recv(8), b"")

    def test_os_ken_still_has_what_is_replaced(self):
        """These names are not a part of its documentation, so another version could lack them without an error."""
        self.assertTrue(callable(controller.datapath_connection_factory))
        self.assertIn(parser.OFPFlowStatsReply.cls_stats_body_cls, (parser.OFPFlowStats, fast_openflow.FlowCounters))
        for name in ("_send_loop", "_recv_loop", "send", "serve", "_close_write"):
            self.assertTrue(callable(getattr(controller.Datapath, name)))
        self.assertIs(parser.OFPMultipartReply._STATS_MSG_TYPES[ofp.OFPMP_FLOW], parser.OFPFlowStatsReply)


if __name__ == "__main__":
    unittest.main()
