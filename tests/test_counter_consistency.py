"""Offline quality checks, using only counter deltas and event summaries."""
import unittest

from limits import NOT_COUNTED
from telemetry.counter_consistency import flag_decisions


def example(rate=17175, ingress=13679, witness=1843, steady=(1469, 1484, 1475)):
    # Relative time. The port reply can come after the flow reply.
    decision = dict(at=3.007, id="one", kind="flood", dst_ip="10.0.0.3", switches=["1"],
                    packets_per_second=rate, block="monitor")
    common = dict(switch=1, received=3.0, delay=0.001, interval=1.0)
    windows = [dict(common, port=7, target=decision["dst_ip"], rate=rate),
               dict(common, port=6, target="10.0.0.4", rate=witness)]
    ports = [dict(at=2.0015, switch=1, port=7, rx_packets=100),
             dict(at=3.0008, switch=1, port=7, rx_packets=100 + ingress)]
    for i in range(4):
        ports.append(dict(at=i + 0.001, switch=1, port=6, rx_packets=sum(steady[:i])))
    return decision, windows, ports


class CounterConsistency(unittest.TestCase):
    def test_both_109_counter_shifts_are_flagged_without_erasing_the_alarm(self):
        for args in [(), (19813, 13687, 2148, (1489, 1463, 1490))]:
            decision, windows, ports = example(*args)
            update = dict(decision, at=4.1, block="expired")
            rows = [update, decision]
            expected = [dict(row, counter_quality="skew") for row in rows]
            flag_decisions(rows, windows, ports[::-1])
            self.assertEqual(rows, expected)

    def test_short_burst_supported_by_ingress_is_not_a_counter_jump(self):
        event, windows, ports = example(ingress=17180)
        flag_decisions([event], windows, ports)
        self.assertEqual(event["counter_quality"], "consistent")

    def test_one_port_discrepancy_or_unsteady_witness_is_inconclusive(self):
        for options in [dict(witness=1475), dict(steady=(800, 1484, 1475))]:
            event, windows, ports = example(**options)
            flag_decisions([event], windows, ports)
            self.assertEqual(event["counter_quality"], "unknown")

    def test_unknown_on_missing_reset_unsupported_or_misaligned_counters(self):
        for change in [dict(rx_packets=99), dict(rx_packets=NOT_COUNTED), dict(at=3.3), dict(switch=2)]:
            event, windows, ports = example()
            ports[1].update(change)
            flag_decisions([event], windows, ports)
            self.assertEqual(event["counter_quality"], "unknown")

    def test_ambiguous_delayed_or_unrelated_events_are_not_matched(self):
        for change in [dict(at=4), dict(switches=["1", "2"]), dict(kind="reply"), dict(dst_ip=None)]:
            event, windows, ports = example()
            event.update(change)
            flag_decisions([event], windows, ports)
            self.assertEqual(event["counter_quality"], "unknown")
        event, windows, ports = example()
        flag_decisions([event], windows + [dict(windows[0], port=8)], ports)
        self.assertEqual(event["counter_quality"], "unknown")
