"""Finds slow floods over UDP, far below the fixed limits. The controller only warns about them and never blocks because of them.

Honest traffic does not show these two signs:
MANY    suddenly many more packets than usual to one target, small ones, and nobody answers them
CLOSED  the target says with ICMP that nobody listens, and the sender goes on"""
from collections import defaultdict, deque
from dataclasses import dataclass, field
import math

ICMP, UDP = 1, 17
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
