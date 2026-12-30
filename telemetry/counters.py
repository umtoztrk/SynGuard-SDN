"""Compares the counters of a switch with its last answer. Without OpenFlow and without a clock of its own: every time comes with
the counters, so a recording gives exactly the same results as the live system."""
from collections import defaultdict
import math
from typing import NamedTuple

from limits import NOT_COUNTED, OLD_RULE_SECONDS

# What a counter belongs to. Everything else on a switch is recorded, but not used here.
FLOW = "flow"                # One conversation: two network cards, two IP addresses and a protocol, in one direction
WIDE = "wide"                # All conversations between two network cards, if there are too many rules
SYN, RST = "syn", "rst"      # Connection attempts and refusals of a port, or of one conversation
ACCEPTED = "accepted"        # Answers to connection attempts (SYN with ACK) of a port. Only counted for the telemetry
FINISHED = "finished"        # Connections of a port that end normally (FIN)
OTHER_TCP = "other tcp"      # TCP packets of a port without SYN, RST and FIN. Older recordings do not have them
ALL_UDP = "all udp"          # All UDP packets of a port. Recorded, but not used here yet
UNMEASURED = "unmeasured"    # Packets of a port that the switch forwards without a rule for the conversation
LIMITED = "limited"          # The same outside of monitor mode, where only some of them reach the controller
DEFAULT = "default"          # Packets of all ports that no other rule wanted, see untracked.py
FLAGS = (SYN, RST, ACCEPTED, FINISHED, OTHER_TCP)
FORWARDING = (FLOW, WIDE, UNMEASURED, LIMITED, DEFAULT)  # Every packet that a switch sends on without the controller is in one of these


class Counter(NamedTuple):
    """One rule in the answer of a switch."""
    kind: str
    port: int                # Where the packets arrive
    key: tuple               # Conversation: (source card, target card, source IP, target IP, protocol)
    packets: int             # These two are NOT_COUNTED if the switch does not support the counter
    bytes: int
    age: float               # Seconds since the rule was installed, measured by the switch together with the counters


class Sample(NamedTuple):
    """One complete answer of a switch."""
    switch: int
    connection: int          # Another number after the switch has connected again
    requested: float         # When the controller asked, and when the answer was there. Seconds of one clock that never jumps
    received: float
    counters: list
    is_counting: bool = True  # False: the switch does not count packets and bytes


class Flow(NamedTuple):
    """What one conversation has done since the last answer."""
    key: tuple
    port: int
    rate: float              # Packets per second, as the detection calculates it
    size: float              # Average bytes per packet
    is_new: bool             # Its rule did not exist in the last answer
    is_history: bool         # The rate is the average of an unknown time
    is_wide: bool
    packets: int = 0


class Measured(NamedTuple):
    switch: int
    received: float
    delay: float             # Between the question and the answer
    interval: float          # Since the last answer of this switch, or None for the first one
    flows: list
    flags: dict              # Per kind and port: packets per second. A port is missing if nobody counts there
    unmeasured: dict         # Per port: packets per second, NaN if the switch does not count them
    limited: dict = {}       # Per port: packets in the rules UNMEASURED and LIMITED
    default: int = None      # Packets in the rule DEFAULT, or None if it is unknown


def counts(counters):
    """Whether an answer can be used: False if a conversation is not counted."""
    return not any(counter.kind == FLOW and NOT_COUNTED in (counter.packets, counter.bytes) for counter in counters)


def since_last(before, now, has_reconnected, passed):
    """before, now: bytes, packets and age of one rule. passed: seconds between both answers. Returns the packets, bytes and
    seconds since then, or None if there is nothing new."""
    # The age of the rule, measured by the switch together with the counters. Our own clock
    # would be wrong when replies have to wait in the queue during an attack.
    curr_bytes, curr_pkts, curr_time = now
    prev_bytes, prev_pkts, prev_time = before
    # After a reconnect the switch may have new rules with new counters. It is the same
    # rule only if its age has grown by the time that has really passed.
    is_new = has_reconnected and abs(curr_time - prev_time - passed) > 1
    if curr_pkts < prev_pkts or curr_bytes < prev_bytes or is_new:
        prev_bytes, prev_pkts, prev_time = 0, 0, 0  # The rule is new, its counters restarted
    if prev_time == 0 or curr_time < prev_time:
        # First measurement, or the rule was installed again: that restarts the age but not
        # the counters. Count a rule younger than 1 second as a full second.
        prev_time = min(0, curr_time - 1)
    delta = curr_pkts - prev_pkts, curr_bytes - prev_bytes, curr_time - prev_time
    return delta if delta[0] > 0 and delta[2] > 0.01 else None


NOTHING = (0, 0, 0)


class Meter:
    """Turns the answers of all switches into rates. Keeps only the last answer of each switch."""
    def __init__(self):
        self.last = {}  # Per switch: the connection, when it was received, per rule its bytes, packets and age, and the rules whose numbers are older

    def read(self, sample):
        """Returns what has happened since the last answer of this switch. The answers of a switch must come in their order."""
        is_first = sample.switch not in self.last
        connection, received, previous, older = self.last.get(sample.switch, (sample.connection, sample.received, {}, ()))
        passed, has_reconnected = sample.received - received, connection != sample.connection
        current, flows, unmeasured = {}, [], defaultdict(float)
        flags, complete, incomplete, kept, unknown = defaultdict(float), set(), set(), set(), set()
        limited, default = defaultdict(int), None
        is_complete = not has_reconnected  # What was counted between two connections is lost

        def compare(name, counter):
            nonlocal is_complete
            before = None if has_reconnected and name in older else previous.get(name, NOTHING)
            if NOT_COUNTED in (counter.bytes, counter.packets):  # The last known numbers stay, so that nothing is lost and nothing is new
                current[name], delta = previous.get(name), None
                kept.add(name)
            else:
                current[name] = now = counter.bytes, counter.packets, counter.age
                delta = since_last(before, now, has_reconnected, passed) if before else None  # None: now it starts to be known
            if before is None or NOT_COUNTED in (counter.bytes, counter.packets):
                unknown.add(name)
            is_restarted = counter.kind == DEFAULT and before and (counter.packets < before[1] or counter.age < before[2])
            if name in unknown or is_restarted:
                is_complete = is_complete and counter.kind not in FORWARDING
            return delta

        for counter in sample.counters:
            kind, port, key, *_, age = counter
            is_history = is_first and age >= OLD_RULE_SECONDS
            if kind in (FLOW, WIDE):
                is_new = (key, port) not in previous and not is_first
                delta = compare((key, port), counter)
                if delta:
                    packets, size, seconds = delta
                    flows.append(Flow(key, port, packets / seconds, size / packets, is_new, is_history, kind == WIDE, packets))
            elif kind in (LIMITED, DEFAULT):
                delta = compare((kind, port, key), counter)
                packets = delta[0] if delta and not is_history else 0
                if kind == LIMITED:
                    limited[port] += packets
                else:
                    default = (default or 0) + packets
            elif kind in FLAGS or kind == UNMEASURED:
                delta = compare((kind, port, key), counter)
                if is_history:
                    continue
                if (kind, port, key) in unknown:
                    if kind == UNMEASURED:
                        unmeasured[port] = math.nan
                    incomplete.add((kind, port))
                    continue
                rate = delta[0] / delta[2] if delta else 0
                if kind == UNMEASURED:
                    unmeasured[port] += rate
                    limited[port] += delta[0] if delta else 0
                    continue
                flags[(kind, port)] += rate
                if key is None:  # Otherwise it only counts one conversation, and nobody knows the rest
                    complete.add((kind, port))
        self.last[sample.switch] = sample.connection, sample.received, current, kept
        return Measured(sample.switch, sample.received, sample.received - sample.requested, None if is_first else passed, flows,
                        {name: rate for name, rate in flags.items() if name in complete - incomplete}, dict(unmeasured), dict(limited), default if is_complete else None)
