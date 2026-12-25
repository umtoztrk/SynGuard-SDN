"""How many packets of a port are in no window, because the switch has forwarded them without a rule for their conversation. A flood from
random addresses does this: in monitor mode, the controller does not hear of most of its conversations.

Two counters know a part of the answer. The port has counted all of its packets, but it was read at another moment than the rules, whose
counters are also up to half a second old. So the difference between both is never exactly zero. The default rule of the switch has
counted only packets without a rule, together with the other rules, but it does not know the port. Used together, the default rule says how
many there were, and the ports say who has sent them. As long as every packet has a rule, the result is zero, however busy the ports are.

The packets of the default rule are divided among the ports. So if one port is unknown, the others are unknown as well, unless there was
nothing to divide. An unknown value is never replaced by zero or by an old one."""
from bisect import bisect_right
from collections import defaultdict, deque
from typing import NamedTuple

from limits import NOT_COUNTED

LARGEST_PORT = 0xFFFF     # Above are the names of OpenFlow for the switch itself
MOST_READINGS = 1000      # If a switch reports its ports, but not its rules any more
LEAST_SECONDS = 0.5       # Between the first and the last reading of the ports


class Reading(NamedTuple):
    at: float             # When the answer was there
    packets: int          # Received by the port, or None if the switch does not count them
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
                self.readings[switch].setdefault(port, deque(maxlen=MOST_READINGS)).append(Reading(at, None if packets == NOT_COUNTED else packets, age))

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
        settings, totals = self.settings, {}
        times = [one.at for one in history]

        def at_the_rules(reading):
            """The rules are late, so what the port had received at a moment is in their counters a little later."""
            if reading.at not in totals:  # Usually the same two moments for all ports
                totals[reading.at] = _at(history, times, min(now, reading.at + settings.counter_lag_seconds), settings.longest_interval)
            return totals[reading.at]

        spans, is_complete = {}, True
        ports = {port: [one for one in readings if one.at <= now] for port, readings in self.readings.get(switch, {}).items()}
        latest = max((readings[-1].at for readings in ports.values() if readings), default=None)
        if latest is None or now - latest > settings.port_seconds:
            return {}
        for port, readings in ports.items():
            span = self._span(readings, latest, at_the_rules)
            if span:
                spans[port] = span
            elif any(one.at > latest - settings.untracked_seconds - LEAST_SECONDS for one in readings):
                is_complete = False  # It is there, or was there a moment ago
        if not spans:
            return {}
        # A port that is known for a shorter time, for example since it has started again: then only this time is known of all of them
        begin = max(first.at for first, _ in spans.values())
        found = {}
        for port, (first, last) in spans.items():
            if first.at < begin - LEAST_SECONDS:
                first = next(one for one in ports[port] if one.at >= begin - LEAST_SECONDS)
                if at_the_rules(first) is None:
                    return {}
            before, after, seconds = at_the_rules(first), at_the_rules(last), last.at - first.at
            if seconds < LEAST_SECONDS:
                return {}
            limited = max(0.0, after.limited.get(port, 0) - before.limited.get(port, 0))
            in_rules = after.ruled.get(port, 0) - before.ruled.get(port, 0)
            missing = max(0.0, last.packets - first.packets - in_rules - limited)
            found[port] = limited / seconds, missing / seconds, max(0.0, after.default - before.default) / seconds
        everything = sum(missing for _, missing, _ in found.values())
        if not is_complete and any(default > 0 for *_, default in found.values()):
            return {}
        return {port: limited + (min(missing, default * missing / everything) if everything else 0.0) for port, (limited, missing, default) in found.items()}

    def _span(self, readings, latest, at_the_rules):
        """The first and the last reading that count now: not across a restart of the port or a counter that is not supported, and only
        moments at which the counters of the rules are known. None if the port is unknown."""
        settings, last, first = self.settings, None, None
        for one in reversed(readings):
            if last is None:
                if one.packets is None or latest - one.at > LEAST_SECONDS or at_the_rules(one) is None:
                    return None
                last = first = one
                newer = one
                continue
            if one.packets is None or one.packets > newer.packets or one.age > newer.age or last.at - one.at > settings.untracked_seconds + LEAST_SECONDS:
                break
            newer = one
            if at_the_rules(one) is not None:
                first = one
        return None if last is None or last.at - first.at < LEAST_SECONDS else (first, last)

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


def _at(history, times, when, longest):
    """The totals at a moment between two answers. None before the first answer, and inside of an interval that is so long that nobody can
    say when in it the packets were counted."""
    if when < times[0]:
        return None
    n = min(max(1, bisect_right(times, when)), len(history) - 1)
    a, b = history[n - 1], history[n]
    if b.at - a.at > longest and a.at < when < b.at:
        return None
    part = min(1.0, max(0.0, (when - a.at) / (b.at - a.at))) if b.at > a.at else 1.0

    def between(one, other):
        return {port: one.get(port, 0) + part * (count - one.get(port, 0)) for port, count in other.items()}
    return Totals(when, between(a.ruled, b.ruled), between(a.limited, b.limited), a.default + part * (b.default - a.default))
