"""Labels for the windows of a session. They come only from what the attackers have written down themselves, from the plan, and from the
place of each computer in the network. Neither the detection of the controller nor the features are used, so a label can never repeat
the opinion of a model.

The unit is the window: a switch, an entry port, a target and a kind of protocol, in one answer of the switch. An attack at another port
in the same second does not change the label.

benign     nobody has attacked this target from this port, and the packets are no answer to an attack
attack     packets of an attack were certainly counted here
answer     caused by an attack, but not one: what the attacked computer answers, what somebody refuses whose address was forged, and what
           the system of the attacker sends by itself
uncertain  the start or the end of an attack or of the session, packets of an attack that may also have been counted in the answer before or after, honest
           packets while the switch counts those of the attack elsewhere, or repeated answers among honest packets"""
from bisect import bisect_right
from itertools import accumulate
import math

MIXED = "together with honest traffic"
INCOMPLETE = "mixed traffic with incomplete forwarding counters"
# The most packets that no conversation has counted, as a part of those of the attack. It says that the window holds nearly the whole attack,
# not how exact attack_share is: the counters are up to 0.6 s late, and that alone can change the share of a window by 30 percentage points
MOST_MISSING = 0.01
BENIGN, ATTACK, ANSWER, UNCERTAIN = "benign", "attack", "answer", "uncertain"
# A packet that was sent now is in the counters of a switch after this time at the latest: Open vSwitch collects them every 0.5 s, and
# the queue of a link holds a tenth of a second. The delay of the link comes on top.
COUNTED_AFTER = 0.6
ANSWERS_LAST = 3                # Seconds after the attack
SYN_ANSWERS_LAST = 65           # Linux repeats its answer to a connection attempt for about a minute, if the refusal of it gets lost
GROUP_OF = {**dict.fromkeys(("web", "download", "upload", "segments", "cache", "crowd", "backup"), "tcp"),
            **dict.fromkeys(("dns", "resolver", "voice", "stream", "syslog"), "udp"), "ping": "icmp"}


class Record:
    """When how many packets were sent. steps: start, seconds and packets, in the order of time."""
    def __init__(self, steps):
        self.steps = [step for step in steps if step[2] > 0]
        self.starts = [start for start, _, _ in self.steps]
        self.totals = [0, *accumulate(count for *_, count in self.steps)]

    @property
    def sent(self):
        return self.totals[-1]

    @property
    def first(self):
        return self.starts[0]

    @property
    def last(self):
        return self.steps[-1][0] + self.steps[-1][1]

    def _until(self, when):
        n = bisect_right(self.starts, when)
        if n == 0:
            return 0
        start, seconds, count = self.steps[n - 1]
        return self.totals[n - 1] + count * min(1, (when - start) / seconds)

    def between(self, begin, end):
        """How many packets were sent in this time. Within a step they have the same distance."""
        return max(0, self._until(end) - self._until(begin))


class Attack:
    """One attacker of one attack. Several attackers of the same attack have the same name."""
    def __init__(self, plan, host, net, record, router_address=None, loss=0.0):
        place, target = net.names[host], net.names[plan["target"]]
        self.name, self.kind, self.group, self.host = plan["id"], plan["kind"], plan["group"], host
        self.here, self.there, self.target = (place.switch, place.port), (target.switch, target.port), target.ip
        self.loses_packets = loss > 0
        self.record, self.is_syn = record, plan["group"] == "tcp" and plan["kind"] not in ("ack", "rst", "hidden")
        self.sources = {place.ip}
        self.forged_at = None  # Where the owner of a forged address is
        if plan.get("neighbour"):
            neighbour = net.names[plan["neighbour"]]
            self.sources.add(neighbour.ip)
            self.forged_at = neighbour.switch, neighbour.port
        if router_address and place.kind == "router":
            self.sources.add(router_address)

    @property
    def answers_until(self):
        return self.record.last + (SYN_ANSWERS_LAST if self.is_syn and self.loses_packets else ANSWERS_LAST)

    def is_at(self, window):
        return self.here == (window["switch"], window["port"]) and self.target == window["target"] and self.group == window["group"]

    def is_answered_by(self, window):
        here, group = (window["switch"], window["port"]), window["group"]
        if here == self.there and window["target"] in self.sources:
            return group == self.group or group == "icmp" and self.group == "udp"  # "Nobody listens at this port"
        if here == self.here and window["target"] == self.target:  # "Nobody has asked for this", from the system of the attacker
            return group == "tcp" == self.group or group == "icmp" and self.group == "udp"
        return here == self.forged_at and window["target"] == self.target and group == self.group


def honest_pairs(plan, net, router_address=None):
    """The windows in which honest packets can be: place, target and kind of protocol."""
    pairs = set()
    for job in plan["jobs"]:
        client, server, group = net.names[job["host"]], net.names[job["server"]], GROUP_OF[job["profile"]]
        address = router_address if router_address and client.kind == "router" else client.ip
        pairs.add(((client.switch, client.port), server.ip, group))
        pairs.add(((server.switch, server.port), address, group))
    return pairs


def is_covered(sent, missing):
    """sent: packets of the attack in a window with honest ones. missing: the most packets that can have passed without being counted."""
    return missing <= MOST_MISSING * sent


def label(window, before, attacks, honest, delay=0.0, missing=0.0):
    """window: a row with switch, port, target, group, received and delay. before: when the last answer of this switch was requested and
    received. delay: seconds that a packet needs from the attacker to the switch. missing: the most packets of this
    window that the switch can have forwarded without counting them for a conversation, math.inf if nobody knows. Returns the columns of schema.LABEL_COLUMNS."""
    after = COUNTED_AFTER + delay
    received, requested = window["received"], window["received"] - window["delay"]
    possible, certain = (before[0] - after, received), (before[1], requested - after)
    here = [attack for attack in attacks if attack.is_at(window)]
    is_mixed = ((window["switch"], window["port"]), window["target"], window["group"]) in honest

    def result(name, attack=None, share=0.0, why=""):
        return {"label": name, "attack": attack.name if attack else "", "attack_kind": attack.kind if attack else "", "attack_share": share, "why": why}
    active = [attack for attack in here if attack.record.between(*possible) > 0]
    if active:
        attack = max(active, key=lambda one: one.record.between(*possible))
        counted = window["rate"] * window["interval"]
        share = min(1.0, sum(one.record.between(before[1] - after / 2, received - after / 2) for one in active) / counted) if is_mixed else 1.0
        first, last = min(one.record.first for one in here if one.name == attack.name), max(one.record.last for one in here if one.name == attack.name)
        if possible[0] <= first <= possible[1] or possible[0] <= last <= possible[1]:
            return result(UNCERTAIN, attack, share, "start or end of the attack")
        if not is_mixed:
            return result(ATTACK, attack, share, "only the attacker sends here")
        if not is_covered(share * counted, missing):
            return result(UNCERTAIN, attack, math.nan, INCOMPLETE)
        if any(one.record.between(*certain) > 0 for one in active):
            return result(ATTACK, attack, share, MIXED)
        return result(UNCERTAIN, attack, share, "a pulse at the edge of the window, together with honest traffic")
    for attack in attacks:
        if attack.is_answered_by(window) and attack.record.first <= received and possible[0] <= attack.answers_until:
            if is_mixed and possible[0] > attack.record.last + ANSWERS_LAST:
                return result(UNCERTAIN, attack, 0.0, "repeated answers may be among honest packets")
            return result(ANSWER, attack, 0.0, MIXED if is_mixed else "only answers")
    return result(BENIGN, why="" if is_mixed else "no job of the plan: the first contact, or the end of a connection")
