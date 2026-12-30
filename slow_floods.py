"""Finds slow floods, far below the fixed limits. The controller only warns about them and never blocks because of them.

UDP: honest traffic does not show these two signs:
MANY    suddenly many more packets than usual to one target, small ones, and nobody answers them
CLOSED  the target says with ICMP that nobody listens, and the same sender goes on

TCP: a program that opens a connection also ends it. The tools of attackers only open them."""
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
import math

ICMP, TCP, UDP = 1, 6, 17
EMPTY_BYTES = 80  # An attempt has no content, and at most 78 bytes with the usual options. Tools can add some, see is_hidden
MANY, CLOSED = "small and not answered", "refused by the target"


@dataclass(frozen=True)
class Limits:
    many: float = 1000         # Packets per second above the usual rate. A slower conversation is never blamed for TCP flags either
    small: float = 512         # Average bytes of the packets that were added. Video and backups fill their packets
    closed: float = 500        # Packets per second from the senders that a target refuses
    refusals: float = 2        # More ICMP packets than this within the time below, beyond two for each ping of the sender
    outage: float = 3          # If a server fails, its clients ask again. So many times the questions that it has answered lately are no flood
    answered_seconds: float = 10  # Noted this fast. Forgotten as slowly as what is usual, because a failure can last
    hits: int = 2              # Measurements with a sign within this time. One alone can be a counter that was late
    within: float = 10
    usual_seconds: float = 120
    forget_seconds: float = 600
    most_windows: int = 10000  # Somebody who invents targets must not fill the memory


@dataclass(slots=True)
class Sender:
    """What one address sends to the target of a window, and what comes back. In packets per second."""
    rate: float = 0
    bytes: float = 0
    answered: float = 0
    refusals: float = 0        # ICMP that comes back
    pings: float = 0           # ICMP to the target
    flow: object = field(default=None, compare=False)  # The fastest one, if the address is at several network cards

    @property
    def silent(self):
        return max(0, self.rate - self.answered)


@dataclass
class Window:
    """UDP from one port to one target, as one answer of the switch shows it."""
    rate: float = 0
    bytes: float = 0           # Per second
    answered: float = 0        # Packets per second that come back
    senders: dict = field(default_factory=dict)  # Per address
    reached: tuple = None      # If only some packets have reached the target: how many per second, and how many answers these got


@dataclass(slots=True)
class Notes:
    """What is known about one window."""
    last: float
    rate: float = 0            # The usual one, and the same for the next two
    bytes: float = 0
    silent: float = 0          # Packets that nobody answers
    answered: float = 0        # Lately
    signs: deque = field(default_factory=deque)
    icmp: deque = field(default_factory=deque)  # When, and per address the refusals beyond those that its pings explain


class Rule:
    """The answers of a switch have to come in the order in which they were received."""
    def __init__(self, limits=Limits()):
        self.limits = limits
        self.notes = {}  # Per window, the quietest first
        self.owed = {}   # Per window with the sign MANY in the last answer of its switch: how many answers would explain it, and to whom

    def add(self, now, windows, back=lambda name, senders: 0):
        """windows: per name. back: how many packets per second have come back to the senders of a window, or None if it belongs to another
        switch. Returns for each flood its name, the sign, the unanswered packets per second that fit to it, and the sender of most of them, or None."""
        limits, floods = self.limits, []
        # Questions just before the counters are read get their answers just after that. Then there are many more answers than before. A flood
        # gets none, and what is answered all the time does not become more
        for name, (needed, senders) in list(self.owed.items()):
            late = back(name, senders)
            if late is not None:
                del self.owed[name]
                if late >= needed and name in self.notes and self.notes[name].signs:
                    self.notes[name].signs.pop()
        for name, window in windows.items():
            if window.rate <= 0:
                continue
            notes = self.notes.pop(name, None) or Notes(now)
            self.notes[name] = notes
            unanswered = max(0, window.rate - window.answered)
            icmp = {address: sender.refusals - 2 * sender.pings for address, sender in window.senders.items() if sender.refusals or sender.pings}
            if icmp:  # Two for each ping, because its answer can be counted one measurement later
                notes.icmp.append((now, icmp))
            for times in notes.icmp, notes.signs:
                while times and times[0][0] < now - limits.within:
                    times.popleft()
            sign = self._sign(window, notes, unanswered)
            if sign is None:  # A flood must not become usual
                self._learn(window, notes, unanswered, min(max(now - notes.last, 1), 30))
            notes.last = now
            if sign:
                notes.signs.append((now, sign))
                if sign == MANY:
                    self.owed[name] = sum(window.reached or (window.rate, window.answered)) / 2, frozenset(window.senders)  # Half of those without one
                if len(notes.signs) >= limits.hits:
                    floods.append((name, sign, *self._blame(window, notes, sign, unanswered)))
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
        refused = self._refused(window, notes)
        silent = sum(sender.silent for sender in refused) - excused
        return CLOSED if silent >= max(limits.closed, sum(sender.rate for sender in refused) / 2) else None

    # Those whose packets the target refuses. Somebody else may send a fast video to it at the same time.
    def _refused(self, window, notes):
        balance = Counter()
        for _, icmp in notes.icmp:
            balance.update(icmp)
        refused = {address: packets for address, packets in balance.items() if packets > 0}
        return [window.senders[address] for address in refused if address in window.senders] if sum(refused.values()) > self.limits.refusals else []

    # Only somebody whose packets fit to the sign can be named, and only if most of them come from there
    def _blame(self, window, notes, sign, unanswered):
        fits = self._refused(window, notes) if sign == CLOSED else [sender for sender in window.senders.values() if sender.bytes < self.limits.small * sender.rate]
        rate, first = sum(sender.silent for sender in fits), max(fits, key=lambda sender: sender.silent, default=None)
        if not rate:  # One address for a flood and a video, for example behind a router
            return unanswered, None
        return rate, first if first.silent >= rate / 2 else None

    def _learn(self, window, notes, unanswered, seconds):
        slow, fast = (1 - math.exp(-seconds / period) for period in (self.limits.usual_seconds, self.limits.answered_seconds))
        notes.rate += (window.rate - notes.rate) * slow
        notes.bytes += (window.bytes - notes.bytes) * slow
        notes.silent += (unanswered - notes.silent) * slow
        more = min(window.rate, window.answered) - notes.answered
        notes.answered += more * (fast if more > 0 else slow)


def back_of(switch, flows):
    """Returns the function that Rule.add needs. flows: like below."""
    def back(name, senders):
        if name[0] == switch:
            return sum(flow.rate for flow in flows if flow.key[4] == UDP and flow.key[2] == name[2] and flow.key[3] in senders and not flow.is_history)
    return back


def windows_of(switch, flows, counts):
    """flows: of one answer of a switch, with key, port, rate, size, is_history and is_wide. counts: tells whether the packets of a flow
    count as sent. The others can still be answers. Returns the windows by switch, port and target."""
    flows = [flow for flow in flows if flow.key[4] in (UDP, ICMP) and not flow.is_history and not flow.is_wide]
    towards = defaultdict(float)
    for flow in flows:
        towards[flow.key[2:]] += flow.rate
    result = defaultdict(Window)
    for flow in flows:
        _, _, source, target, protocol = flow.key
        if protocol != UDP or not counts(flow):
            continue
        name = switch, flow.port, target
        window, back = result[name], towards.get((target, source, UDP), 0)
        window.rate += flow.rate
        window.bytes += flow.rate * flow.size
        sender = window.senders.get(source)
        if sender is None:  # The same address can be at several network cards, but gets its answers once
            sender = window.senders[source] = Sender(0, 0, back, towards.get((target, source, ICMP), 0), towards.get((source, target, ICMP), 0), flow)
            window.answered += back
        sender.rate += flow.rate
        sender.bytes += flow.rate * flow.size
        if flow.rate > sender.flow.rate:
            sender.flow = flow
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

    def add(self, now, switch, ports, flows, others=None):
        """ports: per port the attempts (SYN), ends (FIN) and refusals (RST) per second that it sends. flows: all of this answer. others: per
        port its TCP packets per second without any of these three flags, if they are known. Returns the port, the unfinished attempts per
        second, and the flow and the target of each flood, see parties."""
        limits, floods = self.limits, []
        for port, (opened, ended, refused) in ports.items():
            last, lately, usual, signs = self.notes.get((switch, port), (now, 0.0, 0.0, deque()))
            while signs and signs[0] < now - limits.within:
                signs.popleft()
            unfinished, is_sign = opened - ended, False
            if unfinished - usual - limits.outage * lately >= limits.unfinished:
                flow, target = parties(flows, port, unfinished)
                # Nobody says anything in these connections, or the computer of the sender does not know them and refuses the answers
                if unfinished >= limits.crowd or target is not None or refused >= unfinished / 2 \
                        or others and port in others and is_hidden(flows, port, unfinished, opened + ended + others[port]):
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


def is_hidden(flows, port, unfinished, sent):
    """Does a tool add content to its attempts, or invent a new address for each one? Then the flows do not show empty connections. sent:
    attempts, ends and packets without a flag that the port sends per second. This can never tell who it is: the first packet of each
    conversation goes to the controller and is in no flow, so an honest neighbour can look like the sender."""
    if unfinished < 0.8 * sent:  # Behind an honest attempt that is answered comes at least one more packet
        return False
    # If a server has failed, there are only attempts as well. But these clients try again, with small packets, and then they are known
    again = sum(flow.rate for flow in flows if flow.port == port and flow.key[4] == TCP and not flow.is_wide and flow.size < EMPTY_BYTES)
    return again < unfinished / 3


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
