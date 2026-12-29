"""Decision scope from the switch rule through the audit table. No live network."""
from collections import Counter
import csv
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

from test_controller import ControllerTest, MAC
from described import Floods
from network_policy import Port
from telemetry import frames
from telemetry.feed import Feed
from datalab.build import write_decisions
from datalab.analyse import found_by_the_rules


class Targets(ControllerTest):
    def test_selection_follows_the_actual_match_and_keeps_two_targets_separate(self):
        self.start(MITIGATION="monitor")
        floods = Floods(self.controller, self.switch, None)
        rows = []
        with patch.object(type(self.controller.policy), "port", return_value=Port(kind="router")), \
                patch.object(floods, "limit") as limit:
            for a, b, target in [(55, 45, MAC[2]), (29, 71, MAC[3]), (40, 35, None)]:
                flows = [SimpleNamespace(port=3, key=(MAC[4], MAC[n]), rate=r)
                         for n, r in [(2, a), (3, b), (5, 100-a-b)]]
                floods.block_syn(None, flows, 100)
                event, match = limit.call_args.args[:2]
                self.assertEqual(match.get("eth_dst"), target)
                self.assertEqual(event.ingress_port, match["in_port"])
                self.assertEqual(event.dst_mac, target)
                self.assertIsNone(event.dst_ip)
                event.states[1] = "monitor"
                kind, raw = next(frames.read(BytesIO(Feed._pack_event(event))))
                rows.append(frames.unpack(kind, raw))
        self.assertEqual(len({r["id"] for r in rows}), 3)
        with TemporaryDirectory() as folder:
            path = Path(folder) / "decisions.csv"
            write_decisions(path, rows, [], [])
            with path.open(encoding="utf-8") as stream:
                saved = list(csv.DictReader(stream))
        self.assertEqual([r["dst_mac"] for r in saved], [MAC[2], MAC[3], ""])
        self.assertEqual([r["target_scope"] for r in saved], ["destination_mac"]*2 + ["ingress_port"])
        self.assertTrue(all(r["ingress_port"] == "3" and not r["dst_ip"] for r in saved))

    def test_switch_capacity_is_not_an_individual_target(self):
        self.controller.rule_counts[1] = Counter({3: self.controller.policy.max_rules})
        self.assertFalse(self.controller._has_room(1, 3, ()))
        [event] = self.sent_events()
        self.assertEqual((event["target_scope"], event["ingress_port"], event["block"]), ("switch_capacity", 3, "none"))
        self.assertIsNone(event["dst_ip"])
        self.assertNotIn("dst_mac", event)

    def test_wrong_mac_broad_port_and_capacity_are_not_scored_as_targeted_hits(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "labels.csv").write_text(
                "attack,kind,sent,start,end,host,port,switch,sources,target_host,target\n"
                "a1,tcp,10,1,10,h4,3,1,10.0.0.4,h2,10.0.0.2\n", encoding="utf-8")
            common = dict(kind="port", ingress_port=3, switches=["1"], target_scope="destination_mac",
                          reason="switch 1, port 3")
            reports = [dict(common, at=2, id="a", dst_mac=MAC[3]),
                       dict(common, at=3, id="b", target_scope="ingress_port"),
                       dict(common, at=4, id="c", target_scope="switch_capacity", kind="overload"),
                       dict(common, at=5, id="d", dst_mac=MAC[2]),
                       dict(common, at=6, id="e", dst_mac=MAC[2], switches=["2"])]
            write_decisions(root / "decisions.csv", reports, [], [])
            hit = found_by_the_rules({"sample": dict(folder=root, clock_at_start=0)}).iloc[0]
            self.assertEqual((hit.reports, hit.seconds_until_the_first, hit.unknown_quality_updates), (1, 4, 1))
