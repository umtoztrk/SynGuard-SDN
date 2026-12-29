"""What does it cost to measure? The real code of the controller with invented counters, without a network and without a model.
Then the additional cost of candidates for new features, calculated by separate functions that are not part of the controller.

telemetry_cost.py        (from the folder of the repository, takes about a minute)
"""
from collections import Counter, defaultdict, deque
import json
import math
import os
from pathlib import Path
import statistics
import struct
import sys
import tempfile
import time
import tracemalloc
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT))

import os_ken.base.app_manager  # First, because of a circle of imports in OS-Ken
from os_ken.controller.handler import MAIN_DISPATCHER
from os_ken.ofproto import ofproto_v1_3 as ofp, ofproto_v1_3_parser as parser

import fast_openflow
import sdn_controller
import switch_rules

SIZES = (100, 500, 2000, 5000)


class Switch:
    """Takes messages and does nothing."""
    def __init__(self, number):
        self.id, self.ofproto, self.ofproto_parser, self.xid = number, ofp, parser, 0

    def set_xid(self, message):
        self.xid += 1
        message.set_xid(self.xid)

    def send_msg(self, _):
        return True


def milliseconds(work, times=15):
    values = []
    for _ in range(times):
        start = time.perf_counter()
        work()
        values.append((time.perf_counter() - start) * 1000)
    return statistics.median(values)


def fields(n):
    """Conversation n: a client talks to one of 20 servers, and every second rule is for the answers."""
    client, server = f"10.1.{n // 2 // 250}.{n // 2 % 250 + 1}", f"10.0.0.{n // 2 % 20 + 1}"
    macs = f"02:00:00:00:{n // 2 // 256:02x}:{n // 2 % 256:02x}", f"02:00:00:01:00:{n // 2 % 20:02x}"
    (a, b), (x, y) = ((client, server), macs) if n % 2 == 0 else ((server, client), macs[::-1])
    return {"in_port": n % 2 + 1, "eth_type": 0x0800, "eth_src": x, "eth_dst": y, "ipv4_src": a, "ipv4_dst": b, "ip_proto": 6}


def message_sizes():
    switch = Switch(1)
    rule = switch_rules.add(switch, switch_rules.FORWARD, switch_rules.FORWARD_PRIORITY, fields(0), [switch_rules.output(switch, 3)],
                            switch_rules.FORWARD_COOKIE, idle_timeout=30)
    switch.set_xid(rule)
    rule.serialize()
    match = rule.buf[ofp.OFP_FLOW_MOD_SIZE - 8:]  # The match and the instructions
    entry = ofp.OFP_FLOW_STATS_SIZE - 8 + len(match)
    print("1. Bytes on the control channel")
    print(f"   one rule in the answer about counters: {entry} bytes. 500 rules: {500 * entry / 1024:.0f} KB, 5,000 rules: {5000 * entry / 1024:.0f} KB per question and switch")
    print(f"   one port in the answer about ports: {ofp.OFP_PORT_STATS_SIZE} bytes, one table: {ofp.OFP_TABLE_STATS_SIZE}, one meter: about {ofp.OFP_METER_STATS_SIZE + ofp.OFP_METER_BAND_STATS_SIZE}")
    print(f"   one packet of 60 bytes to the controller: about {ofp.OFP_PACKET_IN_SIZE + 8 + 2 + 60} bytes")
    head = struct.pack(ofp.OFP_FLOW_STATS_0_PACK_STR, entry, 3, 10, 0, 10, 30, 0, 0, switch_rules.FORWARD_COOKIE, 1000, 60000)
    return head, match


def reading(head):
    print("\n2. Milliseconds of one processor for one question to one switch, with the real code (median of 15)")
    print("   rules   reading the answer   rates (_measure)   judging without the model (_judge): between switches   behind routers")
    with tempfile.TemporaryDirectory() as folder:
        policy = Path(folder) / "policy.json"  # Switches 1 to 4 have links to other switches only, 5 to 8 have a router at each port
        policy.write_text(json.dumps({"switches": {str(n): {port: "switch" if n < 5 else "router" for port in ("1", "2")} for n in range(1, 9)}}), encoding="utf-8")
        with mock.patch.object(sdn_controller.hub, "spawn"), mock.patch.dict(os.environ, {
                "CONTROLLER_API_KEY": "c" * 48, "EVENT_STORE": "", "NETWORK_POLICY": str(policy)}, clear=True), mock.patch("builtins.print"):
            controller = sdn_controller.DDoSDetectionController()
    controller._predict = lambda flows: [{"action": "allow", "probability": 0.0, "reason": "Model"}] * len(flows)
    result = {}
    for number, size in [(n, s) for n in (0, 4) for s in SIZES]:
        switch = Switch(number + 1 + SIZES.index(size))
        controller._state_change_handler(SimpleNamespace(datapath=switch, state=MAIN_DISPATCHER))
        matches = [fast_openflow.match(**fields(n)) for n in range(size)]
        data = bytearray()
        for match in matches:
            body = bytearray()
            match.serialize(body, 0)
            data += struct.pack(ofp.OFP_FLOW_STATS_0_PACK_STR, 48 + len(body), 3, 10, 0, 10, 30, 0, 0, switch_rules.FORWARD_COOKIE, 1000, 60000) + body
        data = bytes(data)

        def read():
            offset = 0
            while offset < len(data):
                offset += fast_openflow.FlowCounters.parser(data, offset).length
        read()  # The first time, the matches are not known yet
        clock = [1000.0]

        def answer():
            clock[0] += 1
            seconds = clock[0] - 990
            return [SimpleNamespace(cookie=switch_rules.FORWARD_COOKIE, priority=switch_rules.FORWARD_PRIORITY, match=match, duration_sec=int(seconds), duration_nsec=0,
                                    packet_count=int(seconds * (50 + n % 97)), byte_count=int(seconds * (50 + n % 97)) * (60 + n % 1400)) for n, match in enumerate(matches)]
        controller._measure(switch, answer(), clock[0])
        answers = [answer() for _ in range(15)]
        times, flows = [], None
        for number_, stats in enumerate(answers):
            start = time.perf_counter()
            flows = controller._measure(switch, stats, 1001.0 + number_)
            times.append((time.perf_counter() - start) * 1000)
        with mock.patch("builtins.print"):
            judged = milliseconds(lambda: controller._judge(switch, list(flows), clock[0]))
        if number == 0:
            result[size] = [milliseconds(read), statistics.median(times), judged, 0, flows]
        else:
            result[size][3] = judged
            print(f"   {size:>5} {result[size][0]:>17.2f} {result[size][1]:>18.2f} {result[size][2]:>51.2f} {judged:>16.2f}")
    return result


def candidates(flows):
    print(f"\n3. Additional milliseconds per question for {len(flows)} rules, and bytes of memory per rule (plain Python, median of 15)")
    keys, rates, sizes = [f.key for f in flows], [f.rate for f in flows], [f.size for f in flows]
    by_key = {f.key: f for f in flows}

    def averages(state={}):
        for key, rate in zip(keys, rates):  # Two moving averages and the mean deviation
            fast, slow, deviation = state.get(key, (rate, rate, 0.0))
            state[key] = fast + 0.5 * (rate - fast), slow + 0.1 * (rate - slow), deviation + 0.1 * (abs(rate - slow) - deviation)
        return state

    def window(state={}):
        for key, rate in zip(keys, rates):  # The last ten rates with mean, deviation, maximum and slope
            values = state.get(key)
            if values is None:
                values = state[key] = deque([rate] * 10, maxlen=10)
            values.append(rate)
            mean = sum(values) / 10
            math.sqrt(sum((v - mean) ** 2 for v in values) / 10), max(values), values[-1] - values[0]
        return state

    def cusum(state={}):
        for key, rate in zip(keys, rates):  # Sum of what is above the usual rate
            total, usual = state.get(key, (0.0, rate))
            state[key] = max(0.0, total + rate - 1.5 * usual), usual + 0.05 * (rate - usual)
        return state

    def direction():
        return [rate / (1 + by_key[(k[1], k[0], k[3], k[2], k[4])].rate) if (k[1], k[0], k[3], k[2], k[4]) in by_key else rate for k, rate in zip(keys, rates)]

    def ports():
        total = defaultdict(lambda: [0, 0.0, 0.0])
        for f in flows:
            t = total[f.port]
            t[0] += 1
            t[1] += f.rate
            t[2] += f.rate * f.size
        return total

    def targets():
        senders, packets, small = defaultdict(set), Counter(), Counter()
        for f in flows:
            senders[f.key[3]].add(f.key[2])
            packets[f.key[3]] += f.rate
            if f.size < 128:
                small[f.key[3]] += f.rate
        return senders, packets, small

    def fan_out():
        reached = defaultdict(set)
        for f in flows:
            reached[(f.port, f.key[0])].add(f.key[3])
        return reached

    def entropy():
        per_target, total = defaultdict(Counter), Counter()
        for f in flows:
            per_target[f.key[3]][f.key[2]] += f.rate
            total[f.key[3]] += f.rate
        return {t: -sum(v / total[t] * math.log2(v / total[t]) for v in c.values() if v) for t, c in per_target.items()}

    def new_flows(state={"old": set()}):
        now = set(keys)
        added, state["old"] = Counter(k[3] for k in now - state["old"]), now
        return added
    for name, work, keeps in (("moving averages of the rate (3 values)", averages, True), ("window of 10 rates: mean, deviation, maximum, slope", window, True),
                              ("cumulative sum above the usual rate", cusum, True), ("ratio of both directions", direction, False),
                              ("sums per port: rules, packets, bytes", ports, False), ("per target: senders, packets, small packets", targets, False),
                              ("per sender: number of targets", fan_out, False), ("entropy of the senders per target", entropy, False), ("new conversations per target", new_flows, False)):
        spent = milliseconds(work)
        memory = ""
        if keeps:
            state = {}
            tracemalloc.start()
            work(state)
            memory = f"{tracemalloc.get_traced_memory()[0] / len(flows):.0f} bytes"
            tracemalloc.stop()
        print(f"   {name:<54} {spent:>7.2f} ms   {memory}")


def main():
    head, _ = message_sizes()
    result = reading(head)
    candidates(result[5000][4])
    print("\n4. Seven switches, each conversation passes four of them and is judged at one")
    for rules in (500, 5000):
        read, rate, between, entry = result[rules][:4]
        once = 7 * (read + rate) + 7 * between + 7 / 4 * entry
        print(f"   {rules} rules on each switch: {once:.0f} ms per question to all = {once / 10:.1f} % of one processor with one question per second, {once / 2.5:.0f} % with four")


if __name__ == "__main__":
    main()
