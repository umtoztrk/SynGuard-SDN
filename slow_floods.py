"""Finds slow floods, far below the fixed limits. The controller only warns about them and never blocks because of them.

UDP: honest traffic does not show these two signs:
MANY    suddenly many more packets than usual to one target, small ones, and nobody answers them
CLOSED  the target says with ICMP that nobody listens, and the sender goes on

TCP: a program that opens a connection also ends it. The tools of attackers only open them. The class Attempts is only tried on
recordings, because the switches do not count the packets that end a connection (FIN) for the controller yet."""
from collections import defaultdict, deque
from dataclasses import dataclass, field
import math

ICMP, TCP, UDP = 1, 6, 17
EMPTY_BYTES = 80  # An attempt has no content, and at most 78 bytes with the usual options
MANY, CLOSED = "small and not answered", "refused by the target"


@dataclass(frozen=True)
class Limits:
    many: float = 1000         # Packets per second above the usual rate. A slower conversation is never blamed for TCP flags either
    small: float = 512         # Average bytes of the packets that were added. Video and backups fill their packets
    closed: float = 500        # Packets per second that a target refuses
    refusals: float = 2        # More ICMP packets than this within the time below, beyond two for each ping of the sender
    outage: float = 3          # If a server fails, its clients ask again. So many times the questions that it has answered lately are no flood
    answered_seconds: float = 10  # Noted this fast. Forgotten as slowly as what is usual, because a failure can last
    hits: int = 2              # Measurements with a sign within this time. One alone can be a counter that was late
    within: float = 10
    usual_seconds: float = 120
    forget_seconds: float = 600
    most_windows: int = 10000  # Somebody who invents targets must not fill the memory


@dataclass
class Window:
    """UDP from one port to one target, as one answer of the switch shows it."""
    rate: float = 0
    bytes: float = 0           # Per second
    answered: float = 0        # Packets per second that come back
    refusals: float = 0        # ICMP packets per second that come back
    pings: float = 0           # ICMP packets per second to the target
    strongest: object = field(default=None, compare=False)  # The flow with the most packets that nobody answers, and how many


@dataclass(slots=True)
class Notes:
    """What is known about one window."""
    last: float
    rate: float = 0            # The usual one, and the same for the next two
    bytes: float = 0
    silent: float = 0          # Packets that nobody answers
    answered: float = 0        # Lately
    signs: deque = field(default_factory=deque)
    icmp: deque = field(default_factory=deque)


class Rule:
    """The answers of a switch have to come in the order in which they were received."""
    def __init__(self, limits=Limits()):
        self.limits = limits
        self.notes = {}  # Per window, the quietest first

    def add(self, now, windows):
        """windows: per name. Returns the name, the sign and the unanswered packets per second of each flood."""
        limits, floods = self.limits, []
        for name, window in windows.items():
            if window.rate <= 0:
                continue
            notes = self.notes.pop(name, None) or Notes(now)
            self.notes[name] = notes
            unanswered = max(0, window.rate - window.answered)
            notes.icmp.append((now, window.refusals - 2 * window.pings))  # The answer to a ping can be counted one measurement later
            for times in notes.icmp, notes.signs:
                while times and times[0][0] < now - limits.within:
                    times.popleft()
            sign = self._sign(window, notes, unanswered)
            if sign is None:  # A flood must not become usual
                self._learn(window, notes, unanswered, min(max(now - notes.last, 1), 30))
            notes.last = now
            if sign:
                notes.signs.append((now, sign))
                if len(notes.signs) >= limits.hits:
                    floods.append((name, sign, unanswered))
        while self.notes:
            oldest = next(iter(self.notes))
            if len(self.notes) <= limits.most_windows and self.notes[oldest].last >= now - limits.forget_seconds:
                break
            del self.notes[oldest]
        return floods

    def _sign(self, window, notes, unanswered):
        limits, excused = self.limits, self.limits.outage * notes.answered
        more, more_unanswered = window.rate - notes.rate, unanswered - notes.silent - excused
        if more >= limits.many and more_unanswered >= max(limits.many, more / 2) and (window.bytes - notes.bytes) / more < limits.small:
            return MANY
        if sum(packets for _, packets in notes.icmp) > limits.refusals and unanswered - excused >= max(limits.closed, window.rate / 2):
            return CLOSED
        return None

    def _learn(self, window, notes, unanswered, seconds):
        slow, fast = (1 - math.exp(-seconds / period) for period in (self.limits.usual_seconds, self.limits.answered_seconds))
        notes.rate += (window.rate - notes.rate) * slow
        notes.bytes += (window.bytes - notes.bytes) * slow
        notes.silent += (unanswered - notes.silent) * slow
        more = min(window.rate, window.answered) - notes.answered
        notes.answered += more * (fast if more > 0 else slow)


def windows_of(switch, flows, counts):
    """flows: of one answer of a switch, with key, port, rate, size, is_history and is_wide. counts: tells whether the packets of a flow
    count as sent. The others can still be answers. Returns the windows by switch, port and target."""
    flows = [flow for flow in flows if flow.key[4] in (UDP, ICMP) and not flow.is_history and not flow.is_wide]
    towards = defaultdict(float)
    for flow in flows:
        towards[flow.key[2:]] += flow.rate
    result, seen = defaultdict(Window), set()
    for flow in flows:
        _, _, source, target, protocol = flow.key
        if protocol != UDP or not counts(flow):
            continue
        name = switch, flow.port, target
        window, back = result[name], towards.get((target, source, UDP), 0)
        window.rate += flow.rate
        window.bytes += flow.rate * flow.size
        if window.strongest is None or flow.rate - back > window.strongest[1]:
            window.strongest = flow, flow.rate - back
        if (name, source) not in seen:  # The same address can be at several network cards
            seen.add((name, source))
            window.answered += back
            window.refusals += towards.get((target, source, ICMP), 0)
            window.pings += towards.get((source, target, ICMP), 0)
    return result


@dataclass(frozen=True)
class AttemptLimits:
    unfinished: float = 100    # Connections per second that one port opens and does not end
    crowd: float = 1000        # Below this it can be a crowd whose connections stay open. Then there has to be another sign of a tool
    outage: float = 3          # If a server fails, nothing ends. So many times the connections that have ended lately are no flood
    ended_seconds: float = 10  # Noted this fast, and forgotten this slowly:
    usual_seconds: float = 120
    hits: int = 2              # Measurements above the limit within this time. A program can open many connections at once when it starts
    within: float = 10


class Attempts:
    """The answers of a switch have to come in the order in which they were received."""
    def __init__(self, limits=AttemptLimits()):
        self.limits = limits
        self.notes = {}  # Per switch and port: when it was measured last, connections per second that have ended lately, that usually stay open, and the signs

    def add(self, now, switch, ports, flows):
        """ports: per port the attempts (SYN), ends (FIN) and refusals (RST) per second that it sends. flows: all of this answer. Returns the
        port, the unfinished attempts per second, and the flow and the target of each flood, see parties."""
        limits, floods = self.limits, []
        for port, (opened, ended, refused) in ports.items():
            last, lately, usual, signs = self.notes.get((switch, port), (now, 0.0, 0.0, deque()))
            while signs and signs[0] < now - limits.within:
                signs.popleft()
            unfinished, is_sign = opened - ended, False
            if unfinished - usual - limits.outage * lately >= limits.unfinished:
                flow, target = parties(flows, port, unfinished)
                # Nobody says anything in these connections, or the computer of the sender does not know them and refuses the answers
                if unfinished >= limits.crowd or target is not None or refused >= unfinished / 2:
                    is_sign = True
                    signs.append(now)
                    if len(signs) >= limits.hits:
                        floods.append((port, unfinished, flow, target))
            slow, fast = (1 - math.exp(-min(max(now - last, 1), 30) / period) for period in (limits.usual_seconds, limits.ended_seconds))
            more = min(opened, ended) - lately  # Somebody who only sends FIN has not ended anything
            lately += more * (fast if more > 0 else slow)
            if not is_sign:  # A flood must not become usual
                usual += (max(0, unfinished) - usual) * slow
            self.notes[switch, port] = now, lately, usual, signs
        return floods


def parties(flows, port, unfinished):
    """Who can be behind the unfinished attempts of a port? The switch counts them for the whole port. flows: of this answer, in all
    directions. Returns the flow, or None if several could be it, and the target, or None. An honest neighbour must not be named, so nobody
    is named in doubt."""
    enough = 0.8 * unfinished  # The rules and the ports are not read at the same moment
    flows = [flow for flow in flows if flow.key[4] == TCP and not flow.is_history and not flow.is_wide]
    back = defaultdict(lambda: [0.0, 0.0])
    for flow in flows:
        total = back[flow.key[3], flow.key[2]]
        total[0] += flow.rate
        total[1] += flow.rate * flow.size

    # Two attackers behind one port are counted together, and then only an honest neighbour could be fast enough. But one side of an
    # honest conversation has something to say, also if the other one only confirms a download
    def is_empty(flow):
        packets, size = back[flow.key[2:4]]
        return flow.size < EMPTY_BYTES and size < EMPTY_BYTES * max(packets, 1e-9)
    able, to = [flow for flow in flows if flow.port == port and is_empty(flow)], defaultdict(float)
    for flow in able:
        to[flow.key[3]] += flow.rate
    targets = [target for target, rate in to.items() if rate >= enough]
    if len(targets) != 1:
        return None, None
    able = [flow for flow in able if flow.key[3] == targets[0] and flow.rate >= enough]
    return able[0] if len(able) == 1 else None, targets[0]
