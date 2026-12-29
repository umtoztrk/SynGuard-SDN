"""Check flow rates against independent ingress counters.

Flow and port answers are asynchronous. A discrepancy on a single port can
be a real burst at the boundary, so corroborate it on another steady port.
"""
from bisect import bisect_right
from collections import defaultdict
from math import isfinite

from limits import NOT_COUNTED
from control_channel import SMALL_FLOOD_PKTS_PER_S

# Report 17, T2: a diagnostic threshold, not a rejection threshold. Reserve
# a quarter of that margin for timing error and variation of the witness.
EXCESS = 0.20
MARGIN = EXCESS / 4


def _ingress(rows, end, interval):
    """Return the port rate and whether its last three intervals are steady."""
    tolerance = interval * MARGIN
    stop = bisect_right(rows, (end + tolerance, float("inf")))
    recent = rows[max(0, stop - 4):stop]
    if len(recent) < 2 or abs(recent[-1][0] - end) > tolerance or abs(recent[-2][0] - (end - interval)) > tolerance:
        return None, False
    rates = []
    for (start, before), (finish, after) in zip(recent, recent[1:]):
        dt = finish - start
        if not (0 <= before <= after < NOT_COUNTED and abs(dt - interval) <= tolerance):
            rates.clear()
            continue
        rates.append((after - before) / dt)
    if not rates or rates[-1] <= 0:
        return None, False
    return rates[-1], len(rates) == 3 and max(rates) <= (1 + MARGIN) * min(rates)


def suspect_ports(samples, flows, end, interval):
    """Return ports whose total ingress contradicts a small-packet alarm.

    Four complete polls from this connection must already be available at
    decision time. Never wait for them, and do not use stale port values.
    """
    if len(samples) != 4 or interval <= 0 or abs(samples[-1][0] - end) > interval * MARGIN:
        return {}
    totals = defaultdict(float)
    for flow in flows:
        if not flow.is_history and abs(flow.measured_seconds - interval) <= interval * MARGIN:
            totals[flow.port] += flow.rate
    suspects, witnesses = {}, set()
    for port, total in totals.items():
        if not all(port in counts for _, counts in samples):
            continue
        rows = [(at, counts[port]) for at, counts in samples]
        ingress, steady = _ingress(rows, end, interval)
        if ingress is None or total <= ingress * (1 + EXCESS) + 2 / interval:
            continue
        if steady:
            witnesses.add(port)
        if ingress < SMALL_FLOOD_PKTS_PER_S * (1 - MARGIN):
            suspects[port] = ingress
    if len(witnesses) == 1:
        suspects.pop(next(iter(witnesses)), None)  # No port can be its own witness.
    return suspects if witnesses else {}


def _quality(batch, readings, decision):
    rate = decision["packets_per_second"]
    matching = [w for w in batch if w["target"] == decision["dst_ip"] and round(w["rate"]) == rate]
    if len(matching) != 1:
        return "unknown"
    window = matching[0]
    interval, end = window["interval"], window["received"]
    if not interval or not isfinite(interval) or interval <= 0 or window["delay"] > interval * MARGIN:
        return "unknown"
    # Do not associate a delayed decision with an old or unrelated sample.
    if decision["at"] - end > interval / 2:
        return "unknown"
    switch, port = window["switch"], window["port"]
    ingress, _ = _ingress(readings[switch, port], end, interval)
    if ingress is None:
        return "unknown"
    if window["rate"] <= (1 + EXCESS) * ingress:
        return "consistent"
    if window["rate"] <= (1 + EXCESS) * ingress + 2 / interval:
        return "unknown"
    totals = defaultdict(float)
    for other in batch:
        if other["port"] != port:
            totals[other["port"]] += other["rate"]
    for witness, total in totals.items():
        independent, steady = _ingress(readings[switch, witness], end, interval)
        # A packet at each edge of a low-volume window is not evidence of a jump.
        if steady and total > independent * (1 + EXCESS) + 2 / interval:
            return "skew"
    return "unknown"


def flag_decisions(decisions, windows, ports):
    """Add counter_quality to each decision dict, preserving its action and rate.

    Only the first report of a single-switch flow can be linked by time,
    target and rate. Later reports may carry a peak from a previous sample.
    Preserve an initial skew warning on updates of that ID, without claiming
    to have verified a later peak. Consistent only means no excess observed.
    """
    if not decisions:
        return
    readings, batches = defaultdict(list), defaultdict(lambda: defaultdict(list))
    for row in ports:
        readings[row["switch"], row["port"]].append((row["at"], row["rx_packets"]))
    for rows in readings.values():
        rows.sort()
    for w in windows:
        batches[str(w["switch"])][w["received"]].append(w)
    clocks = {key: sorted(values) for key, values in batches.items()}
    seen = {}
    for decision in sorted(decisions, key=lambda d: d["at"]):
        key = decision["id"]
        decision["counter_quality"] = seen.get(key, "unknown")
        if key in seen:
            continue
        seen[key] = "unknown"
        switches = decision.get("switches", ())
        if (decision["kind"] != "flood" or len(switches) != 1 or not decision.get("dst_ip")
                or not decision.get("packets_per_second")):
            continue
        switch = str(switches[0])
        times = clocks.get(switch, ())
        pos = bisect_right(times, decision["at"])
        if pos:
            decision["counter_quality"] = _quality(batches[switch][times[pos - 1]], readings, decision)
            if decision["counter_quality"] == "skew":
                seen[key] = "skew"
