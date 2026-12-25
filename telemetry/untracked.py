"""How many packets of a port are in no window, because the switch has forwarded them without a rule for their conversation. A flood from
random addresses does this: in monitor mode, the controller does not hear of most of its conversations.

Two counters know a part of the answer. The port has counted all of its packets, but it was read at another moment than the rules, whose
counters are also up to half a second old. So the difference between both is never exactly zero. The default rule of the switch has
counted only packets without a rule, together with the other rules, but it does not know the port. Used together, the default rule says how
many there were, and the ports say who has sent them. As long as every packet has a rule, the result is zero, however busy the ports are."""
from bisect import bisect_right
from collections import defaultdict, deque
from typing import NamedTuple

LARGEST_PORT = 0xFFFF     # Above are the names of OpenFlow for the switch itself
MOST_READINGS = 1000      # If a switch reports its ports, but not its rules any more


class Reading(NamedTuple):
    at: float             # When the answer was there
    packets: int          # Received by the port
    age: float            # Seconds since the port exists


class Totals(NamedTuple):
    """What the rules have counted since the first answer of the switch."""
    at: float
    ruled: dict           # Per port: in rules for conversations
    limited: dict         # Per port: in the rule that takes over when a port has too many new conversations
    default: int


class Untracked:
    def __init__(self, settings):
        self.settings, self.readings, self.totals = settings, defaultdict(dict), {}

    def add_ports(self, switch, at, ports):
        """ports: per port its received packets and its age. Only remembers them, so it does not matter whether they come before or
        after an answer that was received earlier."""
        for port, (packets, age) in ports.items():
            if port <= LARGEST_PORT:
                self.readings[switch].setdefault(port, deque(maxlen=MOST_READINGS)).append(Reading(at, packets, age))

    def add(self, measured):
        """Takes the next answer of a switch. Returns packets per second for each port. A port is missing if nobody knows."""
        switch, now = measured.switch, measured.received
        if measured.default is None:
            self.totals.pop(switch, None)  # What was forwarded meanwhile stays unknown
            return {}
        history = self.totals.setdefault(switch, deque())
        if measured.interval is None or not history:
            history.clear()
            history.append(Totals(now, {}, {}, 0))
            return {}
        last, ruled = history[-1], defaultdict(int)
        for flow in measured.flows:
            ruled[flow.port] += 0 if flow.is_history else flow.packets
        history.append(Totals(now, _sum(last.ruled, ruled), _sum(last.limited, measured.limited), last.default + measured.default))
        result = self._rates(switch, now, history)
        self._forget(switch, now, history)
        return result

    def _rates(self, switch, now, history):
        settings, found, totals = self.settings, {}, {}
        times = [one.at for one in history]
        for port, readings in self.readings.get(switch, {}).items():
            span = self._span(readings, now, history[0].at)
            if span is None:
                continue
            first, last = span
            seconds = last.at - first.at
            # The rules are late, so what the port had received at a moment is in their counters a little later
            for one in span:
                if one.at not in totals:  # Usually the same two moments for all ports
                    totals[one.at] = _at(history, times, min(now, one.at + settings.counter_lag_seconds))
            before, after = totals[first.at], totals[last.at]
            limited = max(0.0, after.limited.get(port, 0) - before.limited.get(port, 0))
            in_rules = after.ruled.get(port, 0) - before.ruled.get(port, 0)
            missing = max(0.0, last.packets - first.packets - in_rules - limited)
            found[port] = limited / seconds, missing / seconds, max(0.0, after.default - before.default) / seconds
        everything = sum(missing for _, missing, _ in found.values())
        return {port: limited + (min(missing, default * missing / everything) if everything else 0.0) for port, (limited, missing, default) in found.items()}

    def _span(self, readings, now, earliest):
        """The first and the last reading that count now: not from the future, not across a restart of the port."""
        settings, last, first = self.settings, None, None
        for one in reversed(readings):
            if one.at > now:
                continue
            if last is None:
                if now - one.at > settings.port_seconds:
                    return None
                last = first = one
            elif one.packets > first.packets or one.age > first.age or last.at - one.at > settings.untracked_seconds + 0.5 or one.at + settings.counter_lag_seconds < earliest:
                break
            else:
                first = one
        return None if last is None or last.at - first.at < 0.5 else (first, last)

    def _forget(self, switch, now, history):
        limit = now - self.settings.untracked_seconds - self.settings.port_seconds - 2
        while len(history) > 2 and history[1].at < limit:
            history.popleft()
        for port, readings in list(self.readings.get(switch, {}).items()):
            while readings and readings[0].at < limit:
                readings.popleft()
            if not readings:
                del self.readings[switch][port]


def _sum(before, more):
    return {port: before.get(port, 0) + more.get(port, 0) for port in {*before, *more}}


def _at(history, times, when):
    """The totals at a moment between two answers."""
    n = min(max(1, bisect_right(times, when)), len(history) - 1)
    a, b = history[n - 1], history[n]
    part = min(1.0, max(0.0, (when - a.at) / (b.at - a.at))) if b.at > a.at else 1.0

    def between(one, other):
        return {port: one.get(port, 0) + part * (count - one.get(port, 0)) for port, count in other.items()}
    return Totals(when, between(a.ruled, b.ruled), between(a.limited, b.limited), a.default + part * (b.default - a.default))
