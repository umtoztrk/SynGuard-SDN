"""Compares the counters of the switches, asks the model, and has the flows judged.

described.py decides about ports that the network policy describes, and guessing.py about all others."""
from collections import Counter, defaultdict
from dataclasses import dataclass
from functools import cached_property
from itertools import islice
import time

import requests

from control_channel import MAX_NORMAL_PKTS_PER_S, SMALL_FLOOD_PKTS_PER_S, SMALL_PACKET_BYTES, apply_limits
from described import DescribedPorts
from guessing import UnknownPorts
from limits import (
    AI_PAUSE_SECONDS, AI_URL, ANSWERED_SHARE, BLOCK_SECONDS, CHARTED_FLOWS, FLOWS_PER_REQUEST, LEAST_PASSED, LOAD_SECONDS, MAX_EXACT_COUNTERS,
    MAX_LOAD_SECONDS, MAX_REPORTED_RATE, MIN_BYTES_PER_CONFIRMATION, MIN_RATE_FOR_COUNTERS, MIN_UNCLEAR_FLAGS, NOT_COUNTED, OLD_RULE_SECONDS,
    MAX_PACKETS_PER_SECOND_AND_PORT, RULE_MARGIN_SECONDS, SLOW_ANSWER_SECONDS, SOURCE_WINDOW_SECONDS, say)
import slow_floods
import switch_rules
from switch_rules import COUNT_COOKIE, FORWARD_PRIORITY, IPV4, IPV6, SLOW_PRIORITY, UDP_COOKIE, WARNING_COOKIE, WIDE_PRIORITY
from telemetry import counters


PRIORITY_BATCH = 32
UDP_COUNTERS = "counters for all UDP packets"  # What a switch may not support


@dataclass
class Flow:
    """What one conversation did on one switch since the last measurement."""
    key: tuple  # (source MAC, destination MAC, source IP, destination IP, IP protocol). Without the last three: all together
    id: str
    rate: float  # packets per second
    size: float  # average bytes per packet
    port: int = None  # Where its packets arrive at this switch
    result: str = "ALLOW"
    is_history: bool = False  # The rate is the average of a long time, see _measure
    is_part: bool = False  # Of a flood that consists of several flows. It may be too slow to be blocked itself.
    members: list = None  # The flows that this one stands for, if they are added up
    measured_seconds: float = 0  # Only between two readings of an uninterrupted rule.
    after_silence: bool = False  # For advisories only. Never changes eligibility for deferring a block.

    @property
    def opposite(self):
        src_mac, dst_mac, src_ip, dst_ip, protocol = self.key
        return dst_mac, src_mac, dst_ip, src_ip, protocol

    @property
    def rule(self):
        """What a block of this flow matches."""
        return self.key[0], *self.key[2:]

    @property
    def is_wide(self):
        return self.key[2] is None

    @property
    def is_small(self):
        return self.size < SMALL_PACKET_BYTES

    # THE 4 MATHEMATICAL FEATURES REQUIRED BY AI
    def for_ai(self):
        return {"flow_id": self.id, "src_ip": self.key[2] or "0.0.0.0", "dst_ip": self.key[3] or "0.0.0.0", "features": {
            "Flow_Pkts_per_s": self.rate,
            "Flow_Byts_per_s": self.rate * self.size,
            "Pkt_Size_Avg": self.size,
            "Flow_IAT_Mean": 1 / self.rate}}  # Time between packets


class Seen:
    """What one switch has shown in one measurement."""
    # is_same_port: tells whether two network cards are connected to the same port
    def __init__(self, dpid, flows, is_same_port):
        self.dpid, self.flows, self.is_same_port = dpid, flows, is_same_port
        self.by_key = {flow.key: flow for flow in reversed(flows)}  # The fastest one, if somebody copies an identity
        self.receivers = defaultdict(list)  # Per pair of IP addresses and protocol: who sends there, with any network card
        # Only small packets can be confirmations. Count every reverse flow,
        # including duplicates, but keep byte totals only for keys we query.
        small = [flow for flow in flows if flow.is_small]
        volume = dict.fromkeys((flow.opposite for flow in small), 0)
        need_wide = any(flow.is_wide for flow in small)
        for flow in flows:
            self.receivers[flow.key[2:]].append(flow)
            if flow.key in volume:
                volume[flow.key] += flow.rate * flow.size
            if need_wide and not flow.is_wide:
                key = (flow.key[0], flow.key[1], None, None, None)
                if key in volume:
                    volume[key] += flow.rate * flow.size
        # The flows that only confirm what the other side sends, such as those of a download
        self.confirmations = {flow.key for flow in small if volume[flow.opposite] >= flow.rate * MIN_BYTES_PER_CONFIRMATION}
        self.answers, self.roles = {}, {}  # Filled by described.py

    @cached_property
    def between(self):
        # Only wide rules need packet totals per pair of network cards.
        totals = Counter()
        for flow in self.flows:
            totals[flow.key[:2]] += flow.rate
        return totals

    def answer(self, flow):
        return self.by_key.get(flow.opposite)

    def towards(self, flow):
        """What the sender of this flow gets from the address that it sends to, from whichever network card. What it sends
        itself does not count, whatever addresses it writes into that. A gateway with a virtual address gets the packets
        with that address, but sends its own ones with the address of its network card."""
        parts = [*self.receivers.get((flow.key[3], flow.key[2], flow.key[4]), ()), *self.receivers.get((None, None, None), ())]
        return [part for part in parts if part.port != flow.port and (part.key[1] == flow.key[0] or self.is_same_port(part.key[1], flow.key[0]))
                and (not part.is_wide or part.key[0] == flow.key[1])]  # One rule for all addresses of the other card

    # A host answers an address at one network card. So what somebody sends with this address and gets answered at its own card
    # does not explain the packets to another card.
    def caused(self, flow):
        if flow.is_wide:
            return self.between[flow.key[1], flow.key[0]]
        return sum(part.rate for part in self.towards(flow) if part.key[0] == flow.key[1] or not self.is_served(part))

    def is_served(self, flow):
        """The target answers this very network card. So it can be the right one, also if somebody else has used its address first."""
        answer = self.answer(flow)
        return bool(answer) and answer.rate >= flow.rate * ANSWERED_SHARE


class Detection(DescribedPorts, UnknownPorts):
    """The part of the controller that measures. It uses the attributes of DDoSDetectionController."""
    # Compares the counters with those of the last answer. Returns the flows that have sent packets since.
    # requested: when the switch was asked. Rules that were sent later are missing in the answer.
    def _measure(self, datapath, stats, received, requested=float("inf")):
        dpid = datapath.id
        previous = self.flow_stats.get(dpid, {})
        old_connection, old_received = self.measured.get(dpid, (datapath, received))
        quiet, quiet_at = self.burst_silence.get(dpid, ((), None))
        adjacent = old_connection is datapath and 0.9 <= received - old_received <= 1.1
        if not adjacent or quiet_at != old_received:
            quiet = ()
        silent = set()
        current, is_first = {}, dpid not in self.flow_stats
        if not is_first:
            self.intervals[dpid] = received - old_received
        # If the computer is busy, the switches are measured less often. Then two measurements in a row are further apart.
        slowest = max((seconds for switch, seconds in list(self.intervals.items()) if switch in self.datapaths), default=0)
        self.window = min(max(LOAD_SECONDS, 2.5 * slowest), MAX_LOAD_SECONDS)
        flows, active, counts = [], set(), Counter()
        flags, exact, complete, ipv6 = defaultdict(dict), defaultdict(dict), set(), []
        udp, ruled, seconds = {}, [], 0  # Packets and bytes: per port and network card, and of each rule for a conversation, and whether it is old

        def since_last(name, stat):
            # Kept for quiet flows too: otherwise the first second of an attack is averaged over the silence before
            current[name] = now = stat.byte_count, stat.packet_count, stat.duration_sec + stat.duration_nsec / 1e9
            return counters.since_last(previous.get(name, counters.NOTHING), now, old_connection is not datapath, received - old_received)

        # The rule was there all the time since the last answer, with the same counters
        def was_there(name, seconds=0):
            before, now = previous.get(name), current[name]
            return bool(before) and old_connection is datapath and before[0] <= now[0] and before[1] <= now[1] and before[2] + seconds < now[2]

        # In the first answer since the start of the controller, an old rule may have counted a flood of yesterday
        def is_history(stat):
            return is_first and stat.duration_sec >= OLD_RULE_SECONDS

        # For each flow counter coming from the switch:
        for stat in stats:
            port = stat.match.get('in_port')
            if NOT_COUNTED in (stat.packet_count, stat.byte_count):
                if getattr(stat, "cookie", 0) == UDP_COOKIE:
                    udp[port, stat.match.get('eth_dst')] = None
                if stat.priority == FORWARD_PRIORITY and dpid not in self.uncounted:
                    self.uncounted.add(dpid)
                    say(f"[!] Switch {dpid} does not count packets and bytes. Attacks on it cannot be detected.")
                continue
            if getattr(stat, "cookie", 0) == UDP_COOKIE:
                if stat.match.get('ipv4_dst'):
                    continue  # It belongs to a service
                name = "udp", port, stat.match.get('eth_dst')
                delta = since_last(name, stat) or (0, 0, 0)
                udp[name[1:]], seconds = delta[:2] if was_there(name, (received - old_received) / 2) else None, max(seconds, delta[2])
                continue
            if getattr(stat, "cookie", 0) in (COUNT_COOKIE, WARNING_COOKIE):
                what = {switch_rules.SYN: "syn", switch_rules.RST: "rst", switch_rules.FIN: "fin",
                        switch_rules.OTHER_TCP: "other"}.get(stat.match.get('tcp_flags'), "ipv6")
                pair = stat.match.get('ipv4_src'), stat.match.get('ipv4_dst')  # Only if the counter is for one conversation
                delta = since_last((what, port, *pair), stat)
                if is_history(stat):
                    continue
                if what == "ipv6":
                    ipv6 += [(port, delta[0] / delta[2], delta[1] / delta[0])] if delta else []
                    continue
                rate = delta[0] / delta[2] if delta else 0
                flags[port][what] = flags[port].get(what, 0) + rate
                if not pair[0]:
                    if what not in ("fin", "other"):  # Alone they say nothing about attempts and refusals
                        complete.add(port)
                else:
                    exact[(dpid, port, *pair)][what] = rate
                continue
            # Only consider IPv4 forwarding rules. Block rules count dropped packets.
            if stat.priority not in (FORWARD_PRIORITY, WIDE_PRIORITY) or stat.match.get('eth_type') != IPV4:
                continue
            # Every switch on the path counts the same flow separately, so the switch is part of
            # the ID. Mixing their counters produced packet rates that never existed and got
            # normal hosts blocked.
            key = tuple(stat.match.get(name) for name in ('eth_src', 'eth_dst', 'ipv4_src', 'ipv4_dst', 'ip_proto'))
            if isinstance(key[1], tuple):  # Address and mask, see ALL_MULTICAST
                key = (key[0], key[1][0], *key[2:])
            src_mac, dst_mac, src_ip, dst_ip, protocol = key
            is_wide = stat.priority == WIDE_PRIORITY
            if not is_wide and (not src_ip or not dst_ip):
                continue
            active.add(key)
            counts[port] += 1
            delta = since_last((key, port), stat)
            if delta is None:
                # No positive delta can also mean missing, reset or unusable counters.
                # Retain only a real, uninterrupted zero, never a zero-rate model input.
                if adjacent and not is_wide and protocol in (6, 17) and len(silent) < self.policy.max_rules:
                    before = previous.get((key, port))
                    if (before and before[1] == stat.packet_count and before[0] == stat.byte_count
                            and 0.9 <= current[key, port][2] - before[2] <= 1.1
                            and self.policy.port(dpid, port).kind == "host"):
                        silent.add((key, port))
                continue
            # Create flow ID (From A to B on this switch)
            name = f"{dpid}:{src_mac}-{dst_mac}:{src_ip}-{dst_ip}/{protocol}@{port}"
            before, is_old = previous.get((key, port)), was_there((key, port))
            continuous = is_old and before[1] > 0
            after_silence = ((key, port) in quiet and before and stat.byte_count > before[0]
                             and stat.packet_count > before[1] and 0.9 <= current[key, port][2] - before[2] <= 1.1)
            if protocol == slow_floods.UDP:
                ruled.append((key, port, *delta[:2], is_old and before[2] >= SLOW_ANSWER_SECONDS))
            flows.append(Flow(key, name, delta[0] / delta[2], delta[1] / delta[0], port, is_history=is_history(stat),
                              measured_seconds=delta[2] if continuous else 0, after_silence=after_silence))
            self._goes_on(dpid, port, key, received, is_first)

        # Only flows that still exist are kept, so forged addresses cannot fill the memory
        self.burst_silence[dpid] = (silent, received)
        self.flow_stats[dpid] = current
        self._count_rules(dpid, active, counts, requested)
        self.measured[dpid] = (datapath, received)
        self.udp[dpid] = udp, ruled, seconds or 1
        self._note_flags(dpid, flows, {port: rates for port, rates in flags.items() if port in complete}, exact, received)
        for port, rate, size in ipv6:
            if rate > MAX_NORMAL_PKTS_PER_S and size < SMALL_PACKET_BYTES:
                self._limit_ipv6(datapath, port, rate)
        return flows

    # The rules of a switch. With a thousand new conversations per second, those that were sent since the question count as
    # well, or the table would get more rules than allowed.
    def _count_rules(self, dpid, active, counts, requested):
        self.active[dpid], self.rule_counts[dpid] = active, counts  # From now on, _has_room adds new ones here
        young = self.young_rules.get(dpid, {})
        for flow, (sent, port) in list(young.items()):
            if sent < requested - RULE_MARGIN_SECONDS:
                young.pop(flow, None)
            elif flow not in active:
                active.add(flow)
                counts[port] += 1

    # A conversation goes on, although no packet reaches the controller
    def _goes_on(self, dpid, port, key, received, is_first):
        src_mac, _, src_ip, dst_ip, protocol = key
        self._hear(dpid, port, src_mac, received, may_learn=is_first)
        address = self.known_addresses.get(dpid, {}).get(src_mac, {}).get(src_ip)
        if address:
            address[1] = max(address[1], received)
        pair = (frozenset((src_ip, dst_ip)), protocol)
        with self.openers_lock:
            note = self.openers.pop(pair, None)
            if note:
                note[1] = max(note[1], received)
                self.openers[pair] = note  # At the end, because the first ones are forgotten first

    # The connection attempts and refusals of whole ports, and of single conversations
    def _note_flags(self, dpid, flows, flags, exact, received):
        for port, rates in flags.items():
            syn = rates.get("syn", 0)
            self.flags[(dpid, port)] = (syn, rates.get("rst", 0), received)
            self.clock = received
            if syn >= self._opened((dpid, port)):
                self.opened[(dpid, port)] = (syn, received)
        # A switch may not count all three. Then nobody can say which connections do not end.
        self.port_flags[dpid] = {port: (rates["syn"], rates["fin"], rates["rst"]) for port, rates in flags.items() if {"syn", "fin", "rst"} <= rates.keys()}
        self.other_packets[dpid] = {port: rates["other"] for port, rates in flags.items() if "other" in rates}
        totals = Counter()
        for flow in flows if exact else ():
            if flow.key[4] == 6:
                totals[(dpid, flow.port, *flow.key[2:4])] += flow.rate
        for name, rates in exact.items():
            self.exact_flags[name] = (rates.get("syn", 0), rates.get("rst", 0), received, totals[name])

    # IPv6 is not examined, but its floods must not have a free way. The confirmations of a download are small as
    # well, so only the fixed limit counts here.
    def _limit_ipv6(self, datapath, port, rate):
        name = ("ipv6", port)
        event = self._event("port", (datapath.id, *name), rate=min(round(rate), MAX_REPORTED_RATE), reason=
                            f"{round(rate)} small IPv6 packets/s from switch {datapath.id}, port {port}")
        if event.states.get(datapath.id) in (None, "failed", "missing", "expired"):
            self._block(datapath, event, {"in_port": port, "eth_type": IPV6}, SLOW_PRIORITY, name=name, is_limit=True,
                        packets_per_second=MAX_NORMAL_PKTS_PER_S)  # Not less than what is allowed without a flood
            self._report(event)

    # received: when the counters have arrived. If the computer is busy, that can be a while ago, so everything here is
    # compared with this time and not with the present one.
    def _judge(self, datapath, flows, received):
        dpid, self.clock = datapath.id, received
        # Fastest first, so that the attack itself is found before its echoes
        flows.sort(key=lambda flow: flow.rate, reverse=True)
        seen = Seen(dpid, flows, self._is_same_port)
        limits = {block.name: block for block in list(self.rules.values()) if block.dpid == dpid and block.name[:1] == ("slow",)}
        # What arrives from another switch has been judged where it has entered the network
        described, unknown = [], []
        for flow in flows:
            place = self.policy.port(dpid, flow.port)
            if place.is_entry:
                if not limits or not self._is_slowed(limits, dpid, flow):
                    described.append(flow)
            elif place.kind == "unknown" and not (limits and self._is_slowed(limits, dpid, flow)):
                unknown.append(flow)
        self._note_shared_addresses(seen)
        groups = self._groups(seen, described)
        ordered = described + groups + unknown
        rated = []

        def ratings():
            # Only the direct pass streams. All later passes see the entire
            # original batch, including every group and potential responder.
            first = self._priority_count(datapath, described)
            if first:
                rated.extend(zip(ordered[:first], self._ask_ai(ordered[:first])))
                yield from rated
            rest = ordered[first:]
            rated.extend(zip(rest, self._ask_ai(rest, fixed_only=bool(first and not self.ai_works))))
            yield from rated[first:]

        stream = ratings()
        if described:
            self._judge_described(datapath, seen, islice(stream, len(described)), islice(stream, len(groups)))
        if unknown:
            self._judge_unknown(datapath, seen, list(stream), received)
        self._note_short_bursts(datapath, seen, described, received)
        self._chart(datapath, [(flow, decision) for flow, decision in rated if not flow.is_wide and not flow.members])
        self._warn_of_slow_floods(datapath, seen, described, received)

    # After all decisions, because it must not change any of them. Nothing is blocked, limited or counted as a flood of the port.
    def _warn_of_slow_floods(self, datapath, seen, flows, received):
        # What is stopped already needs no warning, and a service of the policy may be as fast as the policy says
        sent = {id(flow) for flow in flows if flow.key[4] == slow_floods.UDP and flow.result == "ALLOW" and not self._service(flow)}
        windows = slow_floods.windows_of(datapath.id, seen.flows, lambda flow: id(flow) in sent) if sent else {}
        windows |= self._new_conversations(datapath.id, seen)
        known = slow_floods.back_of(datapath.id, seen.flows)

        def back(name, senders):
            return known(name, senders) if name[2] or name[0] != datapath.id else self.router_answers.get(name[:2], float("inf"))  # Unclear: as if all were answered
        for name, sign, rate, sender in self.slow_floods.add(received, windows, back):
            _, port, target = name
            self._warn(datapath.id, name, sender and sender.flow, target, rate,
                       f"UDP flood from switch {datapath.id}, port {port}: {round(rate)} packets/s{'' if target else ' from new addresses'}, {sign}")
        self._warn_of_unfinished_connections(datapath.id, seen, received)

    # A flood can use a new address for each packet. No rule of a conversation counts its first packet, so the port is judged as a whole, and
    # nobody knows who it was. Only behind a router, because everywhere else many addresses are noticed anyway, see _uses_forged_addresses.
    # Questions and answers are counted by the same switch at the same time. What is unclear counts as an answer.
    def _new_conversations(self, dpid, seen):
        counted, ruled, seconds = self.udp.get(dpid, ({}, (), 1))
        ruled, windows = [one for one in ruled if not self.policy.service(*one[0][2:4], slow_floods.UDP)], {}
        for port, cards in list(self.router_cards.get(dpid, {}).items()):
            total, cards = self.router_packets.get(dpid, {}).get(port, (0, 0)), set(cards)
            before = self.router_packets_before.get((dpid, port), (0, 0, 0))
            passed, came = total[0] - before[0], total[1] - before[1]
            self.router_packets_before[dpid, port] = *total, came
            self.router_answers.pop((dpid, port), None)
            asked = [count for (place, _), count in counted.items() if place == port]
            back = [count for (_, card), count in counted.items() if card in cards]
            # The other counters only take packets from these. If one of these is missing, for example because the table is full, something is not seen
            if not self._can(dpid, UDP_COUNTERS) or not cards or not {(port, None), *((None, card) for card in cards)} <= counted.keys() or None in asked or None in back:
                continue
            mine = [one for one in ruled if one[1] == port]
            known = {(key[1], key[0], key[3], key[2]) for key, *_, is_old in mine if is_old}  # The others may still get the answer to a question that had no rule
            rate, size = (max(0, sum(count[what] for count in asked) - sum(one[2 + what] for one in mine)) / seconds for what in (0, 1))
            answers = max(0, sum(count[0] for count in back) - sum(packets for key, _, packets, *_ in ruled if key[1] in cards and key[:4] in known)) / seconds
            self.router_answers[dpid, port] = answers
            # What the controller has not passed on cannot be answered. Conversations can also share a rule, which passes on everything. That is
            # what never came to the controller. But the limit of the port can have dropped it on the way, unless two readings in a row had less than
            # half of that. Then nobody knows, and nothing may be learned from it either
            shared = min(max(0, rate - came / seconds), sum(flow.rate for flow in seen.flows if flow.port == port and flow.is_wide))
            is_unclear = shared and max(came, before[2]) >= MAX_PACKETS_PER_SECOND_AND_PORT / 2
            passed = rate if self._forwards_by_itself(dpid) else 0 if is_unclear else min(rate, passed / seconds + shared)
            if passed < LEAST_PASSED:
                continue
            window = slow_floods.Window(rate, size, rate * min(1, answers / passed), reached=(passed, min(passed, answers)))
            if window.rate - window.answered < self.slow_floods.limits.many or not self._answers_go_elsewhere(dpid, port, cards):
                windows[dpid, port, None] = window
        return windows

    # The answers can also leave through another router, or go to a network card that never sends anything. The counters do not see them, but the
    # rules of the conversations tell, on all switches. Most of them decide, or a single one could hide a flood.
    def _answers_go_elsewhere(self, dpid, port, cards):
        asked = {name[0][3:1:-1] for name in self.flow_stats.get(dpid, ()) if name[1] == port and name[0][4:] == (slow_floods.UDP,)}
        here, elsewhere = set(), set()
        for names in list(self.flow_stats.values()):
            for key, *_ in names:
                if key[4:] == (slow_floods.UDP,) and key[2:4] in asked and key[0] not in cards:
                    (here if key[1] in cards else elsewhere).add(key[2:4])
        return len(elsewhere - here) > len(here)

    def _warn_of_unfinished_connections(self, dpid, seen, received):
        stopped = {flow.port for flow in seen.flows if flow.key[4] in (slow_floods.TCP, None) and flow.result != "ALLOW"}
        ports = {port: rates for port, rates in self.port_flags.get(dpid, {}).items()
                 if self.policy.port(dpid, port).is_entry and port not in stopped
                 and received - self.stopped_attempts.get((dpid, port), (-BLOCK_SECONDS,))[0] >= BLOCK_SECONDS}
        # If the controller ignores new conversations of a port, honest clients can only try again, and nothing follows
        others = {port: rate for port, rate in self.other_packets.get(dpid, {}).items()
                  if received - self.ignored.get((dpid, port), (-SOURCE_WINDOW_SECONDS,))[0] >= SOURCE_WINDOW_SECONDS}
        for port, rate, flow, target in self.slow_attempts.add(received, dpid, ports, seen.flows, others):
            if not flow or not self._service(flow):
                self._warn(dpid, (dpid, port, "attempts"), flow, target, rate,
                           f"SYN flood from switch {dpid}, port {port}: {round(rate)} connections/s are opened and do not end")

    # flow: who sends it, or None if that is not certain
    def _warn(self, dpid, name, flow, target, rate, what):
        mac, address = (flow.key[0], flow.key[2]) if flow else (None, None)
        if address and self._owner(address) not in (None, mac):
            address = None  # It belongs to somebody else, who must not be accused
        event = self._event("slow_flood", name, src_mac=mac, src_ip=address, dst_ip=target, rate=min(round(rate), MAX_REPORTED_RATE),
                            decision_ms=round((time.monotonic() - self.clock) * 1000, 1),
                            reason=f"Possible slow {what}. Only a warning, nothing is blocked.")
        if not event.states:  # One warning within the lifetime of an event
            event.states[dpid] = "none"
            self._report(event)

    def _note_short_bursts(self, datapath, seen, flows, received):
        """Two adjacent one-second bins can hide a brief rise. They cannot establish its peak or cause."""
        switch = datapath.id
        connection, previous, when = self.burst_samples.get(switch, (None, {}, 0))
        if connection is not datapath or not 0.9 <= received - when <= 1.1:
            previous = {}
        current = {}
        threshold = SMALL_FLOOD_PKTS_PER_S
        for flow in flows:
            if (not flow.is_small or flow.result != "ALLOW" or flow.is_part or flow.key[4] not in (6, 17)
                    or not (flow.after_silence or 0.9 <= flow.measured_seconds <= 1.1) or flow.rate > threshold
                    or self.policy.port(switch, flow.port).kind != "host" or seen.is_served(flow)
                    or flow.key in seen.confirmations or self._service(flow)):
                continue
            # Keep only the preceding quiet rate and the first elevated reading.
            # A steady busy flow has no quiet baseline and cannot trigger this.
            if flow.rate <= threshold / 4:
                if len(current) < self.policy.max_rules:
                    current[flow.id] = (flow.rate, None)
                continue
            if flow.after_silence:
                baseline, first = 0, None
            elif flow.id in previous:
                baseline, first = previous[flow.id]
            else:
                continue
            if first is None:
                if len(current) < self.policy.max_rules:
                    current[flow.id] = (baseline, flow.rate)
                continue
            # Compare the excess over two bins to one nominal second's budget.
            # Never feed a summed rate into the model or any mitigation rule.
            if first + flow.rate - 2 * baseline <= threshold:
                continue
            event = self._event("burst_candidate", (switch, flow.port),
                                reason=f"Possible short burst on switch {switch}, port {flow.port}: "
                                       f"{round(first)} and {round(flow.rate)} packets/s after {round(baseline)}. "
                                       "Unconfirmed, no action taken.")
            if not event.states:  # One informational observation per port per event lifetime.
                event.states[switch] = "none"
                self._report(event)
        self.burst_samples[switch] = (datapath, current, received)

    # The connection attempts and refusals per second of a port, or None if nobody has counted all of its packets, or too long ago
    def _flags(self, here, seconds=None):
        note, seconds = self.flags.get(here), seconds or self.window
        return note[:2] if note and self.clock - note[2] <= seconds else None

    # The most connection attempts per second of a port in the last seconds. The refusals of another switch are measured
    # at another moment, so they can belong to attempts that have been stopped meanwhile.
    def _opened(self, here):
        rate, when = self.opened.get(here, (0, 0))
        return rate if self.clock - when <= self.window else 0

    # Which share of a TCP flow opens connections, and which one refuses them. The counters are for the whole port, and
    # nobody can tell from them whose packets these are. So if they are many, the switch gets counters for this conversation
    # alone, and the next measurement knows. Until then the answer is 0. at_most: what it can be at most, instead of at least.
    # importance: the rate of the flow that depends on this, if that is another one.
    def _shares(self, dpid, flow, at_most=False, importance=0):
        flags = self._flags((dpid, flow.port))
        if not flags or flow.key[4] != 6:
            return 0, 0
        name = (dpid, flow.port, *flow.key[2:4])
        syn, rst, when, total = self.exact_flags.get(name, (0, 0, None, 0))
        if when is None or self.clock - when > self.window:
            if flow.rate >= MIN_RATE_FOR_COUNTERS and max(flags) >= MIN_UNCLEAR_FLAGS:
                self._count_exactly(name, max(flow.rate, importance))
            (syn, rst), total = flags if at_most else (0, 0), flow.rate
        return min(1, syn / max(total, 1)), min(1, rst / max(total, 1))

    # rate: of the flow that depends on this. Whoever is above the fixed limit always gets counters. There cannot be many of
    # them, and otherwise somebody could use up all counters first and then flood.
    def _count_exactly(self, name, rate):
        dpid, now = name[0], time.monotonic()
        datapath, asked = self.datapaths.get(dpid), self.exact_since.get(name)
        if datapath is None or asked and now - asked[0] < BLOCK_SECONDS:
            return
        if rate > MAX_NORMAL_PKTS_PER_S or sum(other[0] == dpid and now - since < BLOCK_SECONDS for other, (since,) in list(self.exact_since.items())) < MAX_EXACT_COUNTERS:
            self.exact_since[name] = (now,)
            self._send_optional(datapath, switch_rules.exact_counters(datapath, *name[1:]), "TCP flags")

    # Returns True only for the first measurement that notices something. What seems to be missing may just be late.
    # measured: when it was measured, if that is another switch. Its old counters must not be noticed twice.
    def _is_new(self, name, measured=None):
        return self._lasts(name, measured) < 0.5

    # For how long something has been noticed in each measurement
    def _lasts(self, name, measured=None):
        now = measured or self.clock
        since, last = self.noticed.get(name, (now, now))
        if now - last > self.window:
            since = now
        self.noticed[name] = (since, now)
        return now - since

    # The network card that has sent the first packet between these two IP addresses. Whoever has sent it cannot make another
    # one the first, whatever addresses it has written into the packet.
    def _opener(self, flow):
        with self.openers_lock:
            note = self.openers.get((frozenset(flow.key[2:4]), flow.key[4]))
        return note[0] if note else None

    # Sends the measured values to the dashboard. The model is asked about every flow, but a chart with
    # hundreds of flows per second would help nobody and slow the browser down.
    def _chart(self, datapath, rated):
        if rated and self.reports.qsize() < 1000:
            self.reports.put([{
                "switch": str(datapath.id), "src_ip": flow.key[2], "dst_ip": flow.key[3], "result": flow.result,
                "packets_per_second": min(round(flow.rate), MAX_REPORTED_RATE), "probability": decision["probability"],
            } for flow, decision in sorted(rated, key=lambda pair: pair[0].rate, reverse=True)[:CHARTED_FLOWS]])

    def _priority_count(self, datapath, flows):
        # At most one extra request. Skip small batches and cold histories.
        if (not self.check_ingress or self.monitor_only or len(flows) <= 4 * PRIORITY_BATCH
                or len(self.port_samples.get(datapath.id, ())) < 3):
            return 0
        for flow in flows[:PRIORITY_BATCH]:
            if (flow.is_small and flow.key[4] == 6 and SMALL_FLOOD_PKTS_PER_S < flow.rate < MAX_NORMAL_PKTS_PER_S
                    and self.policy.port(datapath.id, flow.port).kind == "host"):
                return PRIORITY_BATCH
        return 0

    # Returns one decision per flow. With one request per
    # flow, a host that talked to 500 addresses held up the detection for everyone by 14 seconds.
    def _ask_ai(self, flows, *, fixed_only=False):
        decisions = []
        for i in range(0, len(flows), FLOWS_PER_REQUEST):
            part = flows[i:i + FLOWS_PER_REQUEST]
            answer = self._predict(part) if not fixed_only and time.monotonic() >= self.ai_pause_ends else None
            self.ai_works = answer is not None
            if answer is None:  # Do not wait for the AI again for every part
                break
            decisions += answer
        # Without the AI only fixed rules are left. One of them decides like the present model, see SG-A1 in ROADMAP.md.
        for flow in flows[len(decisions):]:
            attack, reason = apply_limits(flow.rate, flow.is_small and flow.rate > SMALL_FLOOD_PKTS_PER_S)
            reason = reason.replace("Model", f"{'Above' if attack else 'Below'} {SMALL_FLOOD_PKTS_PER_S} small packets/s")
            decisions.append({"action": "drop" if attack else "allow", "probability": None,
                              "reason": f"{reason}, AI service not available"})
        return decisions

    def _predict(self, flows):
        # SEND TO API!
        try:
            # Query the Python FastAPI AI running on port 8000.
            response = self.ai_session.post(f"{AI_URL}/predict", json={"flows": [flow.for_ai() for flow in flows]},
                                            timeout=2, allow_redirects=False)
            if response.status_code == 200:
                decisions = response.json()["decisions"]
                if len(decisions) == len(flows):
                    return decisions
            self.ai_pause_ends = time.monotonic() + AI_PAUSE_SECONDS
            say("[!] Inference rejected the controller. Check CONTROLLER_API_KEY." if response.status_code == 401
                else f"[!] The AI service answered with status {response.status_code}")
        except requests.RequestException as e:
            self.ai_pause_ends = time.monotonic() + AI_PAUSE_SECONDS
            say(f"[!] API Connection Error: {type(e).__name__}. Only the fixed limits work for {AI_PAUSE_SECONDS} seconds.")
        except (ValueError, KeyError, TypeError) as e:
            say(f"[!] The answer of the AI service cannot be used: {type(e).__name__}")
        return None
