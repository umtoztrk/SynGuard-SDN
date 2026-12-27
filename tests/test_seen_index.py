"""Reverse byte and packet totals used when deciding whether a flow is a reply."""
from collections import Counter
import random
import unittest

from detection import Flow, Seen
from limits import MIN_BYTES_PER_CONFIRMATION


class SeenIndex(unittest.TestCase):
    def test_duplicate_keys_and_wide_totals_at_confirmation_boundary(self):
        key = ("a", "b", "x", "y", 6)
        exact = Flow(key, "exact", 10, 54)
        wide = Flow(("a", "b", None, None, None), "wide", 13, 54)
        size = MIN_BYTES_PER_CONFIRMATION
        replies = [Flow(exact.opposite, "fast", 6, size), Flow(exact.opposite, "slow", 4, size),
                   Flow(("b", "a", "v", "u", 17), "other", 2, size),
                   Flow(wide.opposite, "all", 1, size)]
        seen = Seen(1, [wide, exact, *replies], None)
        self.assertEqual(seen.confirmations, {wide.key, exact.key})
        self.assertIs(seen.answer(exact), replies[0])
        self.assertEqual(seen.caused(wide), 13)
        self.assertIs(seen.between, seen.between)
        self.assertEqual(Seen(1, [wide, exact, *replies[:-1]], None).confirmations, {exact.key})
        self.assertEqual(Seen(1, [wide, exact, *replies[1:]], None).confirmations, set())

    def test_equivalent_to_full_index_with_mixed_or_one_sided_traffic(self):
        rng = random.Random(25)
        for allow_wide in (True, False):
            for small_share in (0, 0.1, 0.8, 1):
                flows = []
                for i in range(500):
                    macs = rng.sample("abcd", 2)
                    ips = (None, None, None) if allow_wide and i % 4 == 0 else (
                        *rng.sample("wxyz", 2), rng.choice([6, 17]))
                    flows.append(Flow((*macs, *ips), str(i), rng.random()*100,
                                      64 if rng.random() < small_share else 1400))
                flows.sort(key=lambda f: -f.rate)
                volume, packets = Counter(), Counter()
                for f in flows:
                    packets[f.key[:2]] += f.rate
                    volume[f.key] += f.rate * f.size
                    if not f.is_wide:
                        volume[(*f.key[:2], None, None, None)] += f.rate * f.size
                expected = {f.key for f in flows if f.is_small and
                            volume[f.opposite] >= MIN_BYTES_PER_CONFIRMATION * f.rate}
                seen = Seen(1, flows, None)
                self.assertEqual(seen.confirmations, expected)
                self.assertEqual(seen.between, packets)
