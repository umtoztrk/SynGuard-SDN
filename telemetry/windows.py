"""One row per switch, entry port, target and kind of protocol for every answer of a switch, with the features of schema.py.

Only the past is used: an answer changes the notes that the following ones see, never the other way round. The answers of all
switches have to come in the order in which they were received."""
from collections import defaultdict, deque
import math
from typing import NamedTuple

from telemetry.counters import FINISHED, RST, SYN
from telemetry.schema import SETTINGS
from telemetry.untracked import Untracked

TCP = 6
GROUPS = {TCP: "tcp", 17: "udp", 1: "icmp"}
MANY = "*"  # The target of a rule that stands for all addresses of a network card
ENTRIES = ("host", "shared", "router")
UNKNOWN = math.nan


class Name(NamedTuple):
    switch: int
    port: int
    target: str
    group: str


class History:
    """The rate of one window over time. Seconds without packets are not reported to it. It adds them when it needs them."""
    __slots__ = ("until", "fast", "slow", "usual", "excess", "recent")

    def __init__(self, since):
        self.until, self.fast, self.slow, self.usual, self.excess = since, 0.0, 0.0, 0.0, 0.0
        self.recent = deque()  # Start, end and rate of the last measurements with packets

    def silent(self, until, settings):
        """There were no packets until then."""
        seconds = until - self.until
        if seconds <= 0:
            return
        self.fast *= math.exp(-seconds / settings.fast_seconds)
        self.slow *= math.exp(-seconds / settings.slow_seconds)
        left = math.exp(-seconds / settings.usual_seconds)
        self.excess = max(0.0, self.excess - settings.excess_factor * self.usual * settings.usual_seconds * (1 - left))
        self.usual *= left
        self.until = until

    def add(self, now, rate, settings):
        """This many packets per second since self.until."""
        seconds = now - self.until
        self.excess = max(0.0, self.excess + (rate - settings.excess_factor * self.usual) * seconds)  # First, with the usual rate of before
        for name, period in (("fast", settings.fast_seconds), ("slow", settings.slow_seconds), ("usual", settings.usual_seconds)):
            before = getattr(self, name)
            setattr(self, name, rate + (before - rate) * math.exp(-seconds / period))
        self.recent.append((self.until, now, rate))
        self.until = now
        while self.recent[0][1] <= now - settings.pulse_seconds:
            self.recent.popleft()

    def acceleration(self):
        return self.fast / self.slow if self.slow > 0 else 0.0

    def pulse_share(self, settings):
        begin, half = self.until - settings.pulse_seconds, max(rate for *_, rate in self.recent) / 2
        return min(1.0, sum(end - max(start, begin) for start, end, rate in self.recent if rate > half) / settings.pulse_seconds)


class Sum:
    """The packets of one window in one answer."""
    __slots__ = ("rate", "bytes", "small", "flows", "new", "senders", "back", "asked")

    def __init__(self):
        self.rate = self.bytes = self.small = self.back = 0.0
        self.flows = self.new = 0
        self.senders = defaultdict(float)
        self.asked = set()


class Windows:
    """port_kind: tells what the network policy says about a port of a switch."""
    def __init__(self, port_kind, settings=SETTINGS):
        self.port_kind, self.settings = port_kind, settings
        self.histories = {}   # Per window, the quietest first
        self.since = {}       # Per switch: when it was measured first
        self.last = {}        # Per switch: when it was measured last
        self.homes = {}       # Per IP address: the switch and port where it enters the network, and when it was heard last
        self.untracked = Untracked(settings)
        self.refused = {}     # Per switch and port: share of the TCP packets to it that are refused, and when that was measured

    def add(self, measured):
        """Returns the rows of this answer, as dictionaries. The first answer of a switch gives none, because it only shows how much was
        counted since an unknown time."""
        switch, now = measured.switch, measured.received
        untracked = self.untracked.add(measured)
        # The detection divides the packets of a new rule by its age. If an answer was late, many of them one after the other would add
        # up to more than there was. Here all rules of a window have the same time. And no cable carries a frame of less than 60 bytes.
        flows = [flow._replace(rate=flow.packets / max(measured.interval, 1.0) if flow.is_new else flow.rate, size=max(self.settings.least_frame_bytes, flow.size))
                 for flow in measured.flows if not flow.is_history]
        begin = self.last.get(switch, now)
        self.last[switch] = now
        since = self.since.setdefault(switch, now)
        kinds = {port: self.port_kind(switch, port) for port in {flow.port for flow in measured.flows}}
        self._note_homes(switch, flows, kinds, now)
        port_rate, port_tcp, port_targets = defaultdict(float), defaultdict(float), defaultdict(set)
        back = defaultdict(list)  # Per receiving card and address, sending address and protocol: port and rate
        for flow in flows:
            _, target_card, source, target, protocol = flow.key
            port_rate[flow.port] += flow.rate
            port_targets[flow.port].add(target)
            if protocol == TCP:
                port_tcp[flow.port] += flow.rate
            back[(target_card, target, source, protocol)].append((flow.port, flow.rate))
        self._note_refusals(measured, flows, now)
        if measured.interval is None:
            return []

        sums = {}
        for flow in flows:
            if kinds[flow.port] == "switch":
                continue  # It has entered the network somewhere else and is judged there
            card, _, source, target, protocol = flow.key
            name = Name(switch, flow.port, target or MANY, GROUPS.get(protocol, "other") if target else "any")
            window = sums.get(name)
            if window is None:
                window = sums[name] = Sum()
            window.rate += flow.rate
            window.bytes += flow.rate * flow.size
            window.small += flow.rate if flow.size < self.settings.small_packet_bytes else 0
            window.flows += 1
            window.new += flow.is_new
            window.senders[source] += flow.rate
            asked = card, source, target, protocol
            if asked not in window.asked:  # Somebody can use several target cards for the same address
                window.asked.add(asked)
                window.back += sum(rate for port, rate in back.get(asked, ()) if port != flow.port)
        rows = [self._row(name, window, measured, begin, since, kinds[name.port], port_rate, port_tcp, port_targets, untracked) for name, window in sums.items()]
        self._forget(now)
        return rows

    # Where an address enters the network. Whoever was there first keeps it, so a forger does not move the refusals of its victim.
    def _note_homes(self, switch, flows, kinds, now):
        for flow in flows:
            source = flow.key[2]
            if source is None or kinds[flow.port] == "switch":
                continue
            here, known = (switch, flow.port), self.homes.get(source)
            if known is None or known[0] == here or now - known[1] > self.settings.home_seconds:
                self.homes[source] = here, now

    # Both numbers are from the switch of the target, so they belong to the same second
    def _note_refusals(self, measured, flows, now):
        to_port = defaultdict(float)
        for flow in flows:
            home = self.homes.get(flow.key[3])
            if flow.key[4] == TCP and home and home[0][0] == measured.switch and home[0][1] != flow.port:
                to_port[home[0][1]] += flow.rate
        for (kind, port), refusals in measured.flags.items():
            if kind == RST:
                self.refused[(measured.switch, port)] = refusals / max(refusals, to_port[port]) if refusals else 0.0, now

    def _refused_share(self, name, now):
        if name.group != "tcp" or name.target not in self.homes:
            return 0.0
        share, when = self.refused.get(self.homes[name.target][0], (UNKNOWN, now))
        return share if now - when <= self.settings.refusals_seconds else UNKNOWN

    def _row(self, name, window, measured, begin, since, kind, port_rate, port_tcp, port_targets, untracked):
        settings, now = self.settings, measured.received
        history = self.histories.pop(name, None) or History(begin)
        self.histories[name] = history  # At the end, because the first ones are forgotten first
        history.silent(begin, settings)
        history.add(now, window.rate, settings)
        port, rate, is_tcp = name.port, window.rate, name.group == "tcp"
        syn, own_rst = (measured.flags.get((flag, port), UNKNOWN) for flag in (SYN, RST))
        # Nobody knows the protocol of the packets without a rule. They are counted as TCP, so the share is never too high.
        unmeasured = measured.unmeasured.get(port, 0.0)
        finished, rest = measured.flags.get((FINISHED, port), UNKNOWN), unmeasured
        return {
            "switch": name.switch, "port": port, "target": name.target, "group": name.group, "received": now,
            "rate": rate, "mean_size": max(float(settings.least_frame_bytes), window.bytes / rate), "small_share": min(1.0, window.small / rate),
            "flows": float(window.flows), "new_flows": window.new / max(measured.interval, 0.001), "senders": float(len(window.senders)),
            "answered_share": min(settings.most_answered, window.back / rate),
            "syn_share": 0.0 if not is_tcp or syn == 0 else UNKNOWN if math.isnan(unmeasured) else syn / max(syn, port_tcp[port] + unmeasured),
            "refused_share": self._refused_share(name, now),
            "acceleration": history.acceleration(), "excess": history.excess, "pulse_share": history.pulse_share(settings),
            "target_share": min(1.0, rate / port_rate[port]), "targets": float(len(port_targets[port])),
            "sender_entropy": abs(sum(part / rate * math.log2(part / rate) for part in window.senders.values())) if len(window.senders) > 1 else 0.0,
            "completed_share": min(1.0, finished / syn) if is_tcp and syn > 0 else UNKNOWN,
            "unmeasured_share": rest / (rest + port_rate[port]), "untracked_rate": untracked.get(port, UNKNOWN),
            "port_kind": kind, "interval": measured.interval, "delay": measured.delay, "history": now - since,
            "is_warm": now - since >= settings.warm_seconds,
            "unmeasured_elsewhere": sum(rate for other, rate in measured.unmeasured.items() if other != port), "back_rate": window.back, "port_tcp_rate": port_tcp[port], "syn_rate": syn, "own_rst_rate": own_rst}

    def _forget(self, now):
        limit = now - self.settings.forget_seconds
        while self.histories and (len(self.histories) > self.settings.most_windows or next(iter(self.histories.values())).until < limit):
            del self.histories[next(iter(self.histories))]
        if len(self.homes) > self.settings.most_windows:
            self.homes = dict(sorted(self.homes.items(), key=lambda item: item[1][1])[-self.settings.most_windows // 2:])

