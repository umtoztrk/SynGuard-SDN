"""The data set: plans that can be repeated, labels that come only from what the attackers have done, and checks that notice mistakes."""
import asyncio
import io
import json
import math
import os
from pathlib import Path
import random
import struct
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from datalab import attacks, labels, manifest, plan, quality, traffic
from datalab.networks import NETWORKS, RESERVED
from network_policy import policy_from
from telemetry import schema

PILOT = plan.pilot()


class Plans(unittest.TestCase):
    def test_the_same_name_gives_the_same_plan(self):
        for name in PILOT:
            self.assertEqual(json.dumps(plan.plan_of(name)), json.dumps(plan.plan_of(name)))
        self.assertNotEqual(plan.plan_of("tree-mixed-1")["jobs"], plan.plan_of("tree-mixed-2")["jobs"])

    def test_the_pilot_covers_what_it_should(self):
        self.assertEqual(len(PILOT), 12)
        self.assertEqual({(one["network"], one["mix"]) for one in PILOT.values()}, {(network, mix) for network in NETWORKS for mix in plan.MIXES})
        for name in ("bandwidth", "delay", "loss"):
            values = [one["conditions"][name] for one in PILOT.values()]
            self.assertEqual({values.count(value) for value in values}, {4}, name)
        self.assertEqual({one["kind"] for session in PILOT.values() for one in session["attacks"]}, set(plan.ATTACKS))
        self.assertEqual({one["tool"] for session in PILOT.values() for one in session["attacks"]}, set(plan.TOOLS))
        self.assertEqual({job["profile"] for session in PILOT.values() for job in session["jobs"]}, set(plan.PROFILES) | {"crowd", "backup"})
        self.assertTrue(any(session["failures"] for session in PILOT.values()))
        self.assertTrue(any(session["has_nat"] for session in PILOT.values()))
        for name in [name for name, session in PILOT.items() if any(one["kind"] == "syn-random" for one in session["attacks"])]:
            self.assertFalse(PILOT[name]["has_nat"], "The router would hide the random senders")

    def test_every_plan_can_be_carried_out(self):
        for network in NETWORKS:
            for mix in plan.MIXES:
                for seed in range(40):
                    with self.subTest(network=network, mix=mix, seed=seed):
                        self.check(plan.plan_of(f"{network}-{mix}-{seed}"))

    def check(self, session):
        net, seconds = NETWORKS[session["network"]], session["seconds"]
        self.assertEqual(len(session["attacks"]), {"calm": 0, "single": 1, "mixed": 4}[session["mix"]])
        self.assertFalse(set(session["servers"]) & set(session["clients"]))
        ends = plan.CALM_SECONDS
        for one in session["attacks"]:
            self.assertGreaterEqual(one["start"], ends)  # One after the other, or nobody knows whose effect it is
            ends = one["start"] + one["seconds"]
            self.assertLessEqual(ends, seconds - plan.CALM_SECONDS + 10)
            self.assertIn(one["target"], session["servers"])
            self.assertLessEqual(one["rate"], 0.61 * plan.most_packets(session["conditions"]["bandwidth"], one["size"]) + 20)
            self.assertNotIn(one.get("neighbour"), one["attackers"])
            if one["tool"] == "hping3":
                self.assertIn(one["kind"], plan.HPING_CAN)
            if session["has_nat"] and one["kind"] == "syn-random":
                self.assertNotIn("router", [net.names[name].kind for name in one["attackers"]])
        for job in session["jobs"]:
            self.assertIn(job["server"], session["servers"])
            self.assertLess(job["start"], seconds)
            if session["has_nat"] and net.names[job["host"]].kind == "router":
                self.assertFalse(job["settings"].get("from_server"), "Nobody can reach a computer behind address translation")
        for one in session["failures"]:
            self.assertEqual(net.names[one["host"]].kind, "host")

    def test_nothing_of_the_final_test_is_used(self):
        for session in PILOT.values():
            self.assertNotIn(session["network"], RESERVED["networks"])
            for name in ("bandwidth", "delay", "loss"):
                self.assertNotIn(session["conditions"][name], RESERVED[name])
        with self.assertRaises((ValueError, KeyError)):
            plan.plan_of("spine-leaf-calm-1")

    def test_the_policies_are_valid_and_complete(self):
        for name, net in NETWORKS.items():
            with self.subTest(name):
                policy = policy_from(net.policy())
                for host in net.hosts:
                    self.assertEqual(policy.port(host.switch, host.port).kind, host.kind)
                for a, port_a, b, port_b in net.links:
                    self.assertEqual({policy.port(a, port_a).kind, policy.port(b, port_b).kind}, {"switch"})
                self.assertEqual(len({host.ip for host in net.hosts}), len(net.hosts))


def flood(kind="udp-small", group="udp", attackers=("h3",), target="h2", **more):
    return {"id": "a1", "kind": kind, "tool": "raw", "group": group, "attackers": list(attackers), "target": target, "port": 9, "start": 60, "seconds": 20, "rate": 1000, "size": 60, **more}


class Labels(unittest.TestCase):
    """h3 (switch 4, port 1) attacks h2 (switch 3, port 2) from second 60 to 80. An answer every second."""
    NET = NETWORKS["tree"]

    def attack(self, steps=None, **plan_of):
        return labels.Attack(flood(**plan_of), "h3", self.NET, labels.Record(steps or [(60 + n / 10, 0.1, 100) for n in range(200)]))

    def label(self, received, attacks_, honest=(), delay=0.0, **window):
        window = {"switch": 4, "port": 1, "target": "10.0.0.2", "group": "udp", "received": received, "delay": 0.01, "interval": 1.0, "rate": 1000.0} | window
        return labels.label(window, (received - 1.01, received - 1.0), attacks_, set(honest), delay)

    def test_an_attack_and_its_edges(self):
        expected = {58.5: "benign", 59.9: "benign", 60.5: "uncertain", 61.2: "uncertain", 61.7: "attack", 70: "attack", 79.9: "attack", 80.2: "uncertain", 81.5: "uncertain", 81.7: "benign", 90: "benign"}
        self.assertEqual({when: self.label(when, [self.attack()])["label"] for when in expected}, expected)

    def test_only_the_place_of_the_attacker_and_its_target_count(self):
        for change in ({"port": 2}, {"switch": 3}, {"target": "10.0.0.1"}, {"group": "tcp"}):
            with self.subTest(change):
                self.assertEqual(self.label(70, [self.attack()], **change)["label"], "benign")

    def test_a_label_does_not_depend_on_what_the_controller_has_measured(self):
        """Neither a feature nor the rate changes it, so nobody can teach a model the thresholds of the rules."""
        for rate in (0.1, 100.0, 1e6):
            self.assertEqual(self.label(70, [self.attack()], rate=rate, syn_share=1.0, small_share=0.0)["label"], "attack")
            self.assertEqual(self.label(50, [self.attack()], rate=rate, syn_share=1.0, small_share=1.0)["label"], "benign")
        source = Path(labels.__file__).read_text(encoding="utf-8")
        for name in (*schema.S1[1:], *schema.S2, *schema.PORT, "decision", "probability", "import telemetry", "detection"):
            self.assertNotIn(f'"{name}"', source)

    def test_an_attack_that_did_not_work_is_none(self):
        record = labels.Record([(60, 0.1, 0)])
        self.assertEqual(record.sent, 0)
        attack = self.attack()
        attack.record = record
        self.assertEqual(labels.Record([]).between(0, 100), 0)

    def test_pulses(self):
        pulses = [(start + n / 10, 0.1, 500) for start in range(60, 80, 5) for n in range(5)]
        attack = self.attack(pulses, kind="pulse")
        alone = {when: self.label(when, [attack])["label"] for when in (66.0, 66.8, 68.0, 71.0)}
        self.assertEqual(alone, {66.0: "attack", 66.8: "attack", 68.0: "benign", 71.0: "attack"})
        mixed = {when: self.label(when, [attack], [((4, 1), "10.0.0.2", "udp")])["label"] for when in (65.55, 66.2, 68.0)}
        self.assertEqual(mixed, {65.55: "uncertain", 66.2: "attack", 68.0: "benign"})

    def test_the_share_of_the_attacker(self):
        self.assertEqual(self.label(70, [self.attack()])["attack_share"], 1)
        mixed = self.label(70, [self.attack()], [((4, 1), "10.0.0.2", "udp")], rate=4000.0)
        self.assertEqual((mixed["label"], round(mixed["attack_share"], 2)), ("attack", 0.25))

    def test_answers_are_no_attack(self):
        server = {"switch": 3, "port": 2, "target": "10.0.0.3"}
        self.assertEqual(self.label(70, [self.attack()], **server)["label"], "answer")
        self.assertEqual(self.label(70, [self.attack()], **server | {"group": "icmp"})["label"], "answer")
        self.assertEqual(self.label(70, [self.attack()], **server | {"group": "tcp"})["label"], "benign")
        self.assertEqual(self.label(70, [self.attack()], **server | {"target": "10.0.0.5"})["label"], "benign")
        self.assertEqual(self.label(90, [self.attack()], **server)["label"], "benign")
        syn = self.attack(kind="syn", group="tcp")
        self.assertEqual(self.label(90, [syn], **server | {"group": "tcp"})["label"], "benign")
        syn.loses_packets = True  # Then Linux repeats its answers
        self.assertEqual(self.label(120, [syn], **server | {"group": "tcp"})["label"], "answer")
        self.assertEqual(self.label(120, [syn], [((3, 2), "10.0.0.3", "tcp")], **server | {"group": "tcp"})["label"], "uncertain")
        self.assertEqual(self.label(150, [syn], **server | {"group": "tcp"})["label"], "benign")

    def test_the_system_of_the_attacker_reacts_by_itself(self):
        self.assertEqual(self.label(70, [self.attack()], group="icmp")["label"], "answer")  # Port unreachable, for answers that nobody wants
        self.assertEqual(self.label(82, [self.attack(kind="syn", group="tcp")], group="tcp")["label"], "answer")
        self.assertEqual(self.label(70, [self.attack()], group="tcp")["label"], "benign")

    def test_honest_packets_while_those_of_the_attack_are_not_measured(self):
        window = {"switch": 4, "port": 1, "target": "10.0.0.2", "group": "udp", "received": 70, "delay": 0.01, "interval": 1.0, "rate": 1000.0}
        result = labels.label(window, (68.99, 69.0), [self.attack()], {((4, 1), "10.0.0.2", "udp")}, missing=math.inf)
        self.assertEqual(result["label"], "uncertain")
        self.assertTrue(math.isnan(result["attack_share"]))
        # 1000 packets of the attack: a few that are missing change nothing, as many as in session 111 change everything
        for missing, expected in ((0, "attack"), (10, "attack"), (11, "uncertain"), (4500, "uncertain")):
            self.assertEqual(labels.label(window, (68.99, 69.0), [self.attack()], {((4, 1), "10.0.0.2", "udp")}, missing=missing)["label"], expected)

    def test_somebody_whose_address_is_forged(self):
        attack = self.attack(kind="syn-neighbour", group="tcp", neighbour="h7")
        self.assertEqual(self.label(70, [attack], group="tcp")["label"], "attack")
        victim = {"switch": 7, "port": 1, "group": "tcp"}  # Refuses what it has not asked for
        self.assertEqual(self.label(70, [attack], [((7, 1), "10.0.0.2", "tcp")], **victim)["label"], "answer")
        self.assertEqual(self.label(70, [attack], switch=3, port=2, target="10.0.0.7", group="tcp")["label"], "answer")

    def test_attackers_of_one_attack(self):
        plan_of = flood(kind="distributed", group="tcp", attackers=("h3", "h5"))
        both = [labels.Attack(plan_of, host, self.NET, labels.Record([(60 + n / 10, 0.1, 50) for n in range(200)])) for host in ("h3", "h5")]
        self.assertEqual(self.label(70, both, group="tcp")["label"], "attack")
        self.assertEqual(self.label(70, both, group="tcp", switch=6)["label"], "attack")
        self.assertEqual(self.label(70, both, group="tcp", switch=7)["label"], "benign")

    def test_behind_address_translation(self):
        net = NETWORKS["routed"]
        attack = labels.Attack(flood(kind="syn", group="tcp", attackers=("u1",)), "u1", net, labels.Record([(60, 20, 20000)]), "10.0.0.250")
        self.assertEqual(self.label(70, [attack], switch=2, port=2, target="10.0.0.250", group="tcp")["label"], "answer")
        job = {"host": "u2", "server": "h2", "profile": "web"}
        self.assertIn(((2, 2), "10.0.0.250", "tcp"), labels.honest_pairs({"jobs": [job]}, net, "10.0.0.250"))
        self.assertIn(((2, 2), "10.0.50.12", "tcp"), labels.honest_pairs({"jobs": [job]}, net))

    def test_every_profile_has_a_protocol(self):
        self.assertEqual(set(labels.GROUP_OF), set(plan.PROFILES) | {"crowd", "backup"})

    def test_how_much_was_sent(self):
        record = labels.Record([(10, 1, 100), (12, 1, 50), (13, 1, 0)])
        self.assertEqual([record.between(*when) for when in ((0, 20), (10, 10.5), (11, 12), (10.5, 12.5), (13, 14), (5, 9))], [150, 50, 0, 75, 0, 0])
        self.assertEqual((record.first, record.last, record.sent), (10, 13, 150))


class Quality(unittest.TestCase):
    def rows(self, seconds, late=()):
        now, rows = 100.0, []
        for n in range(seconds):
            interval = 2.0 if n in late else 1.0
            now += interval
            rows.append({"switch": 1, "requested": now - 0.01, "received": now, "interval": interval})
        return rows

    def test_a_computer_that_was_too_busy(self):
        good, bad = quality.answers(self.rows(100, range(2)), 100, 202, [1]), quality.answers(self.rows(100, range(3)), 100, 203, [1])
        self.assertTrue(good[0]["passed"])
        self.assertFalse(bad[0]["passed"])

    def test_one_bad_switch_is_not_hidden_by_the_others(self):
        good = [row | {"switch": switch} for switch in range(2, 8) for row in self.rows(300)]
        slow = [{"switch": 1, "requested": 100.0 + 4 * n, "received": 100.0 + 4 * n, "interval": 4.0} for n in range(1, 76)]
        self.assertFalse(quality.answers(good + slow, 100, 400, range(1, 8))[0]["passed"])
        holes = [{"switch": 1, "requested": 0, "received": 100.0 + sum(([1.0] * 22 + [15.0]) [m % 23] for m in range(n + 1)), "interval": ([1.0] * 22 + [15.0])[n % 23]} for n in range(184)]
        self.assertFalse(quality.answers(holes, 100, 396, [1])[0]["passed"])

    def test_a_switch_that_was_not_measured(self):
        self.assertFalse(quality.answers(self.rows(100), 100, 200, [1, 2])[1]["passed"])
        self.assertFalse(quality.answers(self.rows(90), 100, 200, [1])[1]["passed"])
        self.assertFalse(quality.answers([], 100, 200, [1])[0]["passed"])

    def attack(self, **change):
        return {"attack": "a1", "host": "h3", "kind": "syn", "tool": "raw", "planned_rate": 1000, "sent_rate": 990, "sent": 20000, "counted": 19800, "seen": 20100, "loss": 0.0, "is_alone": True,
                "unseen_seconds": 0, "seconds": 20, "usual_rate": 10.0, "extra": 19900, "in_windows": 19800} | change

    def test_attacks(self):
        self.assertTrue(quality.attack_rates([self.attack()])[0]["passed"])
        self.assertFalse(quality.attack_rates([self.attack(sent_rate=499)])[0]["passed"])
        for change, is_right in (({}, True), ({"counted": 1000}, False), ({"counted": 40000}, False), ({"counted": 40000, "is_alone": False}, True), ({"counted": 40000, "is_alone": False, "extra": 100}, False), ({"unseen_seconds": 2}, False), ({"seconds": 0}, False), ({"seen": 100}, False), ({"counted": 10000, "seen": 10000, "loss": 0.5}, True)):
            self.assertEqual(quality.is_accepted(quality.labels_and_counters([self.attack(**change)])), is_right, change)

    def test_a_client_that_has_never_asked_is_noticed(self):
        jobs = [{"id": "c1", "profile": "web", "start": 1}, {"id": "c2", "profile": "dns", "start": 1}, {"id": "c3", "profile": "dns", "start": 400}]
        rows = [{"job": "c1", "asked": 5}, {"job": "c2", "asked": 0}]
        self.assertEqual(quality.everybody_worked(jobs, rows, 300)[0]["value"], 1)

    def test_packets_that_nobody_has_measured(self):
        """In the first recording of the pilot, a stream that started fast had no answers for ten seconds, and all checks passed."""
        rows = [{"switch": switch, "received": float(n), "offset": float(n), "unmeasured_share": 0.0, "unmeasured_elsewhere": 0.0} for n in range(300) for switch in (1, 2)]
        blind = [row | {"unmeasured_elsewhere": 5000.0} if row["switch"] == 1 and 3 <= row["offset"] < 13 else row for row in rows]
        for windows, quiet, is_right in ((rows, lambda _: True, True), (blind, lambda _: True, False), (blind, lambda offset: offset > 20, True)):
            self.assertEqual(quality.is_accepted(quality.unmeasured(windows, quiet)), is_right)

    def test_one_busy_client_does_not_hide_the_others(self):
        def client(job, asked, answered, expected=1.0):
            return {"job": job, "host": "h1", "profile": "dns", "second": 5, "asked": asked, "answered": answered, "expected": expected}
        busy = [client("c1", 100000, 100000), client("c2", 10, 5)]
        self.assertFalse(quality.honest_answers(busy, lambda *_: True)[0]["passed"])
        self.assertTrue(quality.honest_answers([client("c1", 1000, 981, 0.99 ** 2)], lambda *_: True)[0]["passed"])
        self.assertFalse(quality.honest_answers(busy, lambda *_: False)[0]["passed"])  # Nothing was measured, so nothing is proven

    def test_values(self):
        row = {feature.name: feature.minimum for feature in schema.FEATURES} | {"switch": 1, "port": 1, "target": "10.0.0.2", "group": "tcp", "received": 1.0}
        self.assertTrue(quality.is_accepted(quality.values([row, row | {"received": 2.0}], schema.FEATURES, {"completed_share"})))
        for change in ({"rate": -1.0}, {"syn_share": 1.5}, {"excess": math.inf}, {"rate": math.nan}):
            self.assertFalse(quality.is_accepted(quality.values([row | change], schema.FEATURES, {"completed_share"})), change)
        self.assertTrue(quality.is_accepted(quality.values([row | {"completed_share": math.nan}], schema.FEATURES, {"completed_share"})))
        self.assertFalse(quality.is_accepted(quality.values([row, row], schema.FEATURES, ())))


class Packets(unittest.TestCase):
    BASE = {"address": "10.0.0.2", "next_card": "00:00:00:00:00:02", "card": "00:00:00:00:00:03", "port": 80, "own": "10.0.0.3", "rate": 1000, "seconds": 10}

    def test_every_kind_is_a_right_packet_of_its_size(self):
        rng = random.Random(1)
        for kind, group in plan.GROUPS.items():
            for size in ((54, 58, 62, 66, 74) if group == "tcp" else (46, 98, 1400)):
                with self.subTest(kind=kind, size=size):
                    frame = attacks.packet(rng, self.BASE | {"kind": kind, "group": group, "size": size}, bytes([10, 0, 0, 3]), 2)
                    self.assertEqual(len(frame), size)
                    self.assertEqual(attacks.checksum(frame[14:34]), 0)
                    self.assertEqual(struct.unpack("!H", frame[16:18])[0], size - 14)
                    if group == "tcp":
                        self.assertEqual(attacks.checksum(frame[26:34] + struct.pack("!BBH", 0, 6, size - 34) + frame[34:]), 0)
                        self.assertEqual((frame[46] >> 4) * 4, size - 34)

    def test_the_shape_of_an_attack(self):
        pulse, ramp = self.BASE | {"kind": "pulse", "on": 1, "off": 4}, self.BASE | {"kind": "ramp", "from_rate": 10}
        self.assertEqual([attacks.rate_at(pulse, second) for second in (0.5, 1.5, 4.9, 5.5)], [1000, 0, 0, 1000])
        self.assertEqual([round(attacks.rate_at(ramp, second)) for second in (0, 5, 10)], [10, 100, 1000])

    def test_it_only_works_in_the_closed_lab(self):
        attack = self.BASE | {"interface": "eth0", "kind": "syn"}
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(attacks, "run") as run, mock.patch.object(attacks.os, "nice", create=True):
            here, missing = Path(folder), Path(folder) / "missing"

            def start(mark=here, device=missing, **changes):
                # Whether this computer has a real network card called eth0 must not decide the test
                with mock.patch.object(attacks, "MARK", mark), mock.patch.object(sys, "argv", ["attacks.py", "0", json.dumps(attack | changes), ""]), \
                        mock.patch.object(attacks, "Path", side_effect=lambda path: device if path == "/sys/class/net/eth0/device" else Path(path)):
                    attacks.main()

            for reason, forbidden in (("no mark of the lab", {"mark": missing}), ("a target outside", {"address": "192.0.2.1"}),
                                      ("a sender outside", {"own": "192.0.2.1"}), ("a real network card", {"device": here})):
                with self.subTest(reason), self.assertRaises(SystemExit):
                    start(**forbidden)
            run.assert_not_called()
            start()
            run.assert_called_once()


class Integrity(unittest.TestCase):
    def test_every_change_of_a_data_set_is_noticed(self):
        with tempfile.TemporaryDirectory() as folder:
            session = Path(folder) / "tree-calm-1"
            session.mkdir()
            for name in ("session.json", "labels.csv", "session.log"):
                (session / name).write_text(name, encoding="utf-8")
            lines = [f"{value}  {name}" for name, value in manifest.manifest(folder).items()]
            self.assertEqual([line.split()[1] for line in lines], ["tree-calm-1/labels.csv", "tree-calm-1/session.json"])
            self.assertEqual(manifest.differences(folder, lines), [])
            (session / "labels.csv").write_text("labels.csV", encoding="utf-8")
            (session / "session.json").unlink()
            (session / "windows.parquet").write_bytes(b"new")
            self.assertEqual(manifest.differences(folder, lines), ["changed: tree-calm-1/labels.csv", "missing: tree-calm-1/session.json", "new: tree-calm-1/windows.parquet"])


class Clients(unittest.TestCase):
    def test_a_request_belongs_to_the_second_in_which_it_was_made(self):
        log = traffic.Log(100.0)
        log.add(100.9, 0.5, 10)
        log.add(101.1, 0.1, 20)
        log.add(101.2)
        with tempfile.TemporaryDirectory() as folder:
            log.write(Path(folder) / "c.csv")
            lines = (Path(folder) / "c.csv").read_text(encoding="ascii").splitlines()
        self.assertEqual(lines[1:], ["0,1,1,10,500.00,500.00", "1,2,1,20,100.00,100.00"])

    def test_a_transfer_is_noted_even_if_it_takes_a_moment_only(self):
        async def lab(handler, method=b"GET", size=100000):
            server = await asyncio.start_server(handler, "127.0.0.1", 0)
            client = traffic.Client(time.monotonic(), time.monotonic() + 30, {"settings": {}, "address": "127.0.0.1", "start": 0, "seconds": None, "seed": "1"})
            with mock.patch.object(traffic, "WEB", server.sockets[0].getsockname()[1]):
                await client.transfer(method, size)
            server.close()
            return [sum(row[n] for row in client.log.seconds.values()) for n in range(3)]

        async def nothing(reader, writer):
            await asyncio.sleep(1.2)
            writer.close()
        for method in (b"GET", b"POST"):
            self.assertEqual(asyncio.run(lab(traffic.serve_web, method)), [1, 1, 100000])
        asked, answered, size = asyncio.run(lab(nothing))
        self.assertGreaterEqual(asked, 1)
        self.assertEqual((answered, size), (0, 0))

    def test_every_profile_of_a_plan_exists(self):
        for name in (*plan.PROFILES, "crowd", "backup"):
            self.assertTrue(callable(getattr(traffic.Client, name)))


try:
    import pyarrow
except ImportError:  # Only the tools of the data set need it, see requirements-dataset.txt
    pyarrow = None


@unittest.skipIf(pyarrow is None, "pyarrow is not installed")
class Tables(unittest.TestCase):
    """From a recording of the virtual network to the tables."""
    def test_missing_packets_come_from_the_default_rule_and_the_answer_after(self):
        import pandas as pd
        import pyarrow.parquet as pq
        from datalab import coverage
        from limits import NOT_COUNTED

        rows = []
        for answer, packets in enumerate([0, 0, 0, 188, 188, 188, None, 188, 188, 0, NOT_COUNTED, NOT_COUNTED, NOT_COUNTED]):
            row = dict(answer=answer, switch=3, connection=int(answer >= 8), received=float(answer),
                       table=3, priority=0, packets=packets, age=float(answer + 1), requested=answer - .01, cookie=1494)
            rows.append(dict(row, table=2, packets=answer))
            if packets is not None:
                rows.append(row)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "counters.parquet"
            table = pyarrow.Table.from_pylist(rows, schema=pyarrow.schema([
                (k, pyarrow.uint64() if k == "packets" else pyarrow.float64() if isinstance(v, float)
                 else pyarrow.int64()) for k, v in rows[0].items()]))
            pq.write_table(table, path)
            self.assertEqual(coverage.missing_packets(path), {(3, 1.): 0, (3, 2.): 188, (3, 3.): 188, (3, 4.): 0})
            windows = pd.DataFrame(dict(switch=3, received=[1., 2., 2., 4.], label=labels.ATTACK,
                                        why=[labels.MIXED, labels.MIXED, "only the attacker sends here", labels.MIXED],
                                        attack_share=1., rate=1000., interval=1., unmeasured_share=[0., 0., 0., 0.1]))
            many = windows.assign(rate=18800., unmeasured_share=0.)  # The same 188 packets are 1 % now
            self.assertEqual(coverage.audit_recorded(many, path), 0)
            self.assertEqual(coverage.audit_recorded(windows, path), 2)
            self.assertEqual(windows.label.tolist(), ["attack", "uncertain", "attack", "uncertain"])
            self.assertTrue(math.isnan(windows.attack_share[1]))
            self.assertEqual(coverage.audit_recorded(windows, path), 0)

    def test_switch_coverage_breaks_on_reset_duplicate_or_short_follow_up(self):
        import pyarrow.parquet as pq
        from datalab import coverage

        rows = [dict(answer=2*t+s, switch=s, connection=1, received=float(t), requested=t-.01,
                     table=3, priority=0, packets=0, cookie=1494, age=float(t+1))
                for t in range(3) for s in (1, 2)]
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "counters.parquet"
            for change in ({"age": .1}, {"cookie": 1488}, {"requested": 1.2}, "duplicate"):
                changed = rows + [rows[-1]] if change == "duplicate" else rows[:-1] + [rows[-1] | change]
                pq.write_table(pyarrow.Table.from_pylist(changed), path)
                self.assertEqual(coverage.missing_packets(path), {(1, 1.): 0})

    def test_build_vetoes_mixed_positive_without_coverage(self):
        from datalab import build
        run = {"begin": 0, "plan": {"session": "test", "has_nat": False, "conditions": {"delay": 0},
                                   "jobs": [{"host": "h3", "server": "h2", "profile": "dns"}]}}
        answers = [dict(switch=4, requested=t - .01, received=t) for t in (69, 70)]
        window = dict(switch=4, port=1, target="10.0.0.2", group="udp", received=70, delay=.01,
                      interval=1., rate=1000., unmeasured_share=0.)
        for missing, expected in [({}, labels.UNCERTAIN), ({(4, 70): 4500}, labels.UNCERTAIN), ({(4, 70): 0}, labels.ATTACK)]:
            rows = [window.copy()]
            build.label_all(rows, answers, [Labels().attack()], run, Labels.NET, 100, missing)
            self.assertEqual(rows[0]["label"], expected)
            self.assertEqual(math.isnan(rows[0]["attack_share"]), expected == labels.UNCERTAIN)

    def test_build_keeps_all_originals_even_on_failure(self):
        from datalab import build, manifest
        from telemetry.archive_paths import new_session
        from uuid import uuid4
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "derived").mkdir()
            token = str(uuid4())
            raw = new_session(root / "raw", token)
            for name in ("controller.log", "run.json", "worker.json", "recording.gz", "features.csv.gz",
                         "links.csv", "policy.json", "client-h1.csv", "attack-a1-h3.json", "events.db"):
                (raw / name).write_bytes(name.encode())
            expected = manifest.seal(raw)
            with mock.patch.dict(os.environ, SYNGUARD_ATTEMPT_ID=token), self.assertRaises(OSError):
                build.build(raw, root / "derived" / str(uuid4()), expected)
            manifest.verify(raw, expected)

    def test_the_tables_hold_everything_that_the_features_need(self):
        from datalab import build
        from telemetry import frames, worker
        from test_telemetry import InTheController
        case = InTheController("scenario")
        self.addCleanup(case.doCleanups)
        stream = b"".join(case.scenario(True).controller.telemetry.frames)
        with tempfile.TemporaryDirectory() as folder:
            from telemetry.archive_paths import new_session
            from uuid import uuid4
            token = str(uuid4())
            folder = new_session(Path(folder) / "raw", token)
            with mock.patch.dict(os.environ, SYNGUARD_ATTEMPT_ID=token):
                result = worker.work(io.BytesIO(stream), folder, True, True)
            start, counters, ports, decisions, lost = build.counters_table(folder / "recording.gz")
            build.write(counters, folder / "counters.parquet")
            windows, answers = build.features(folder / "counters.parquet", start, ports)
            compared, different = build.differences(windows, folder / "features.csv.gz")
            self.assertEqual((different, lost, len(windows), len(answers)), ([], 0, result["rows"], result["answers"]))
            self.assertGreater(compared, 1000)
            self.assertTrue(ports and decisions)
            self.assertTrue(any(row["untracked_rate"] >= 0 for row in windows))
            # Tables of version 1.0.0 have no names for two kinds of rules, and give the same values
            kinds = pyarrow.array(["other" if kind in ("default", "limited") else kind for kind in counters["kind"].to_pylist()], build.NAMES)
            build.write(counters.set_column(counters.column_names.index("kind"), "kind", kinds), folder / "old.parquet")
            self.assertEqual(repr(build.features(folder / "old.parquet", start, ports)[0]), repr(windows))
            self.assertEqual(sum(kind == frames.COUNTERS for kind, _ in frames.read_file(folder / "recording.gz")), counters["answer"][-1].as_py() + 1)
            windows[3]["rate"] += 1e-9  # The smallest difference is noticed
            self.assertEqual(len(build.differences(windows, folder / "features.csv.gz")[1]), 1)
            self.assertTrue(build.differences(windows[:-1], folder / "features.csv.gz")[1])

    def test_counters_that_a_switch_does_not_support(self):
        """The live calculation and the one from the tables agree, and the tables can be written."""
        from limits import NOT_COUNTED
        import switch_rules
        from datalab import build
        from telemetry import frames, worker
        from test_telemetry import A, B, S, UDP, as_message, card, ofp, rule_as_bytes
        from telemetry import openflow

        def rule(packets, second, **match):
            return SimpleNamespace(table_id=switch_rules.FORWARD, priority=switch_rules.FORWARD_PRIORITY if match else 0, cookie=switch_rules.FORWARD_COOKIE if match else switch_rules.SETUP_COOKIE,
                                   packet_count=packets, byte_count=packets if packets == NOT_COUNTED else 60 * packets, duration_sec=second + 1, duration_nsec=0, match=match)
        stream = [frames.pack_json(frames.START, {"policy": {}})]
        for n in range(18):
            flows = [rule(NOT_COUNTED if n in (9, 10) and source == A else 100 * n, n, in_port=port, eth_type=0x0800, eth_src=card(source), eth_dst=card(S), ipv4_src=source, ipv4_dst=S, ip_proto=UDP)
                     for port, source in ((1, A), (2, B))]
            rules = [*flows, rule(NOT_COUNTED if n == 13 else 20 * n, n)]
            stream.append(frames.pack_answer(frames.COUNTERS, frames.Answer(1, 1, n - 0.01, float(n), [as_message(ofp.OFPMP_FLOW, b"".join(map(rule_as_bytes, rules)))])))
            ports = b"".join(openflow.PORT.pack(port, NOT_COUNTED if (n, port) == (5, 1) else 100 * n + (20 * n if port == 2 else 0), *[0] * 11, n + 1, 0) for port in (1, 2))
            stream.append(frames.pack_answer(frames.PORTS, frames.Answer(1, 1, n + 0.01, n + 0.01, [as_message(ofp.OFPMP_PORT_STATS, ports)])))
        with tempfile.TemporaryDirectory() as folder:
            from telemetry.archive_paths import new_session
            from uuid import uuid4
            token = str(uuid4())
            folder = new_session(Path(folder) / "raw", token)
            with mock.patch.dict(os.environ, SYNGUARD_ATTEMPT_ID=token):
                result = worker.work(io.BytesIO(b"".join(stream)), folder, True, True)
            self.assertEqual(result["errors"], 0)
            start, counters, ports, _, _ = build.counters_table(folder / "recording.gz")
            build.write(counters, folder / "counters.parquet")
            build.write(build.ports_table(ports), folder / "ports.parquet")
            again = pyarrow.parquet.read_table(folder / "ports.parquet").to_pylist()
            self.assertEqual(again, ports)
            windows, _ = build.features(folder / "counters.parquet", start, again)
            compared, different = build.differences(windows, folder / "features.csv.gz")
            self.assertEqual(different, [])
        self.assertFalse([row for row in windows if row["received"] in (9, 10)])  # The switch did not count its conversations
        values = {(row["received"], row["port"]): row["untracked_rate"] for row in windows}
        self.assertTrue(math.isnan(values[6, 2]) and math.isnan(values[13, 2]))
        for (second, port), value in values.items():
            self.assertTrue(math.isnan(value) or abs(value - (20 if port == 2 else 0)) < 1.5, (second, port, value))
        self.assertEqual({second for (second, port), value in values.items() if port == 2 and not math.isnan(value)}, {2, 3, 4, 5, 8, 16, 17})

    def test_a_feature_that_is_not_only_higher_or_lower(self):
        from datalab import analyse
        attacks_, honest = [54.0] * 50 + [1442.0] * 50, [float(n) for n in range(100, 1300)]
        self.assertLess(analyse.either_way(analyse.auc(attacks_, honest)), 0.6)
        self.assertGreater(analyse.binned_auc(attacks_, honest), 0.99)
        self.assertAlmostEqual(analyse.auc([1, 2, 3], [1, 2, 3]), 0.5)

    def test_the_planned_rate_is_the_mean_and_what_the_card_says(self):
        from datalab import build
        self.assertAlmostEqual(build.planned_rate({"kind": "pulse", "rate": 1000, "on": 1, "off": 4, "seconds": 10}), 200)
        self.assertAlmostEqual(build.planned_rate({"kind": "pulse", "rate": 1000, "on": 1, "off": 4, "seconds": 10.5}), 2500 / 10.5)
        # What the network card says: 100 packets per second for 10 s, among 50 honest ones
        attack = mock.Mock(record=labels.Record([(20 + n / 10, 0.1, 10) for n in range(100)]))
        links = [{"at": n / 5, "tx_packets": 10 * n + 20 * min(50, max(0, n - 100))} for n in range(200)]
        seen = build.seen_at_the_card(attack, links)
        self.assertEqual(seen["unseen_seconds"], 0)
        self.assertAlmostEqual(seen["usual_rate"], 50, delta=3)
        self.assertAlmostEqual(seen["extra"], 1000, delta=30)
        stalled = [{"at": n / 5, "tx_packets": 20 * min(20, max(0, n - 100))} for n in range(200)]  # It has stopped after four seconds
        self.assertGreaterEqual(build.seen_at_the_card(attack, stalled)["unseen_seconds"], 5)
        self.assertAlmostEqual(build.planned_rate({"kind": "ramp", "rate": 1000, "from_rate": 10, "seconds": 10}), 990 / math.log(100))


if __name__ == "__main__":
    unittest.main()
