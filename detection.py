"""Compares the counters of the switches, asks the model, and decides which flows are attacks."""
from collections import Counter, defaultdict
from dataclasses import dataclass, replace
import time

import requests

from control_channel import MAX_NORMAL_PKTS_PER_S, SMALL_PACKET_BYTES, apply_limits
from limits import (
    AI_PAUSE_SECONDS, AI_URL, ANSWERED_SHARE, ARRIVING_SECONDS, BLOCK_SECONDS, BLOCK_TAKES_EFFECT_SECONDS,
    CHARTED_FLOWS, ECHO_BLOCK_SECONDS, ECHO_FACTOR, ECHO_SECONDS, FLOWS_PER_REQUEST, LOAD_SECONDS,
    MAX_BLOCKS_PER_FLOOD, MAX_ECHO_CAUSES, MAX_FLOODS_PER_PORT, MAX_REPORTED_RATE, MAX_UNANSWERED,
    MIN_BYTES_PER_CONFIRMATION, MIN_SHARE_OF_FLOOD, MIN_SYN_FLOOD, NOT_COUNTED, OLD_RULE_SECONDS, REFUSED_SHARE, REFUSING_SECONDS,
    SLOW_PACKETS_PER_SECOND, SOURCE_WINDOW_SECONDS, STATS_TIMEOUT_SECONDS, SYN_SHARE, is_group_address, say)
import switch_rules
from switch_rules import COUNT_COOKIE, FORWARD_PRIORITY, IPV4, IPV6, SLOW_PRIORITY, WIDE_PRIORITY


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
    members: list = None  # The flows that this one stands for, if they are added up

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


class Detection:
    """The part of the controller that decides. It uses the attributes of DDoSDetectionController."""
    # Compares the counters with those of the last answer. Returns the flows that have sent packets since.
    def _measure(self, datapath, stats, received):
        dpid = datapath.id
        previous = self.flow_stats.get(dpid, {})
        old_connection, old_received = self.measured.get(dpid, (datapath, received))
        current, is_first = {}, dpid not in self.flow_stats
        flows, active, counts = [], set(), Counter()
        flags, ipv6 = defaultdict(dict), []

        # Returns packets, bytes and seconds since the last measurement, or None if there is nothing new
        def since_last(name, stat):
            curr_bytes = stat.byte_count    # CURRENT Total Bytes
            curr_pkts = stat.packet_count   # CURRENT Total Packets
            # Age of the rule, measured by the switch together with the counters. Our own clock
            # would be wrong when replies have to wait in the queue during an attack.
            curr_time = stat.duration_sec + stat.duration_nsec / 1e9

            # Save current values to memory so they become "old values" in the next second. Quiet
            # flows too: otherwise the first second of an attack is averaged over the silence before.
            current[name] = (curr_bytes, curr_pkts, curr_time)

            # Retrieve the data of this flow from ONE SECOND AGO.
            prev_bytes, prev_pkts, prev_time = previous.get(name, (0, 0, 0))
            # After a reconnect the switch may have new rules with new counters. It is the same
            # rule only if its age has grown by the time that has really passed.
            is_new = old_connection is not datapath and abs(curr_time - prev_time - (received - old_received)) > 1
            if curr_pkts < prev_pkts or curr_bytes < prev_bytes or is_new:
                prev_bytes, prev_pkts, prev_time = 0, 0, 0  # The rule is new, its counters restarted
            if prev_time == 0 or curr_time < prev_time:
                # First measurement, or the rule was installed again: that restarts the age but not
                # the counters. Count a rule younger than 1 second as a full second.
                prev_time = min(0, curr_time - 1)

            # DELTA CALCULATION: How much traffic occurred in the last 1 second?
            delta_bytes = curr_bytes - prev_bytes
            delta_pkts = curr_pkts - prev_pkts
            delta_time = curr_time - prev_time
            # If no new packets or time is too short, skip calculation to save system resources.
            return (delta_pkts, delta_bytes, delta_time) if delta_pkts > 0 and delta_time > 0.01 else None

        # In the first answer since the start of the controller, an old rule may have counted a flood of yesterday
        def is_history(stat):
            return is_first and stat.duration_sec >= OLD_RULE_SECONDS

        # For each flow counter coming from the switch:
        for stat in stats:
            port = stat.match.get('in_port')
            if NOT_COUNTED in (stat.packet_count, stat.byte_count):
                if stat.priority == FORWARD_PRIORITY and dpid not in self.uncounted:
                    self.uncounted.add(dpid)
                    say(f"[!] Switch {dpid} does not count packets and bytes. Attacks on it cannot be detected.")
                continue
            if getattr(stat, "cookie", 0) == COUNT_COOKIE:
                what = {switch_rules.SYN: "syn", switch_rules.RST: "rst"}.get(stat.match.get('tcp_flags'), "ipv6")
                delta = since_last((what, port), stat)
                if is_history(stat):
                    continue
                if what == "ipv6":
                    ipv6 += [(port, delta[0] / delta[2], delta[1] / delta[0])] if delta else []
                else:
                    flags[port][what] = delta[0] / delta[2] if delta else 0
                continue
            # Only consider IPv4 forwarding rules. Block rules count dropped packets.
            if stat.priority not in (FORWARD_PRIORITY, WIDE_PRIORITY) or stat.match.get('eth_type') != IPV4:
                continue
            # Every switch on the path counts the same flow separately, so the switch is part of
            # the ID. Mixing their counters produced packet rates that never existed and got
            # normal hosts blocked.
            key = tuple(stat.match.get(name) for name in ('eth_src', 'eth_dst', 'ipv4_src', 'ipv4_dst', 'ip_proto'))
            src_mac, dst_mac, src_ip, dst_ip, protocol = key
            is_wide = stat.priority == WIDE_PRIORITY
            if not is_wide and (not src_ip or not dst_ip):
                continue
            active.add(key)
            counts[port] += 1
            delta = since_last((key, port), stat)
            if delta is None:
                continue
            # Create flow ID (From A to B on this switch)
            name = f"{dpid}:{src_mac}-{dst_mac}:{src_ip}-{dst_ip}/{protocol}@{port}"
            flows.append(Flow(key, name, delta[0] / delta[2], delta[1] / delta[0], port, is_history=is_history(stat)))
            # The conversation goes on, although no packet reaches the controller
            self._hear(dpid, port, src_mac, received)
            address = self.known_addresses.get(dpid, {}).get(src_mac, {}).get(src_ip)
            if address:
                address[1] = max(address[1], received)
            pair = frozenset(((src_mac, src_ip), (dst_mac, dst_ip)))
            with self.openers_lock:
                note = self.openers.pop(pair, None)
                if note:
                    note[1] = max(note[1], received)
                    self.openers[pair] = note  # At the end, because the first ones are forgotten first

        # Only flows that still exist are kept, so forged addresses cannot fill the memory
        self.flow_stats[dpid] = current
        self.active[dpid] = active
        self.rule_counts[dpid] = counts
        self.measured[dpid] = (datapath, received)
        for port, rates in flags.items():
            small = sum(flow.rate for flow in flows if flow.port == port and flow.is_small)
            self.flags[(dpid, port)] = (rates.get("syn", 0), rates.get("rst", 0), small, received)
        for port, rate, size in ipv6:
            if rate > MAX_NORMAL_PKTS_PER_S and size < SMALL_PACKET_BYTES:
                self._limit_ipv6(datapath, port, rate)
        return flows

    # IPv6 is not examined, but its floods must not have a free way. The confirmations of a download are small as
    # well, so only the fixed limit counts here.
    def _limit_ipv6(self, datapath, port, rate):
        name = ("ipv6", port)
        event = self._event("port", (datapath.id, *name), rate=min(round(rate), MAX_REPORTED_RATE), reason=
                            f"{round(rate)} small IPv6 packets/s from switch {datapath.id}, port {port}")
        if not event.states:
            self._block(datapath, event, {"in_port": port, "eth_type": IPV6}, SLOW_PRIORITY, name=name, meter=switch_rules.TARGET_METERS)
            self._report(event)

    def _judge(self, datapath, flows, received):
        dpid = datapath.id
        # Fastest first, so that the attack itself is found before its echoes
        flows.sort(key=lambda flow: flow.rate, reverse=True)
        # What arrives from another switch has been judged where it has entered the network. What is limited
        # already still counts as a flood, because the switch also counts the packets that the limit drops.
        slowed = {block.name for block in list(self.rules.values()) if block.dpid == dpid and block.name[:1] == ("slow",)}
        rated = [flow for flow in flows if self.policy.port(dpid, flow.port).kind != "switch"
                 and not (slowed and self._slow_name(dpid, flow.port, flow) in slowed)]
        self._note_shared_addresses(flows)
        by_key = {flow.key: flow for flow in reversed(flows)}
        towards = self._totals_towards(flows)
        confirmations = self._confirmations(flows)
        groups = self._groups(dpid, rated, confirmations, by_key, towards)
        answers = self._ask_ai(rated + list(groups))
        decisions = answers[:len(rated)]
        for flow, decision in zip(rated, decisions):
            self._overrule(dpid, flow, decision, confirmations, by_key, towards)
        attacks = {flow.id for flow, decision in zip(rated, decisions) if decision["action"] == "drop"}
        causes = self._causes(dpid, flows, rated, attacks, by_key, towards)
        for flow, decision in zip(rated, decisions):
            if flow.id in causes:
                decision["reason"] = f"Causes {round(causes[flow.id])} small answers/s"
        attacks |= causes.keys()
        attacking = {flow.key for flow in flows if flow.id in attacks}
        rates = {flow.key: flow.rate for flow in reversed(flows)}

        def report(flow, kind, decision, states=()):
            src_mac, src_ip, dst_ip, _ = flow.rule
            event = self._event(kind, flow.rule, states, src_mac=src_mac, src_ip=src_ip, dst_ip=dst_ip, rate=min(round(flow.rate), MAX_REPORTED_RATE),
                                reason=decision["reason"], probability=decision["probability"],
                                decision_ms=round((time.monotonic() - received) * 1000, 1))
            self._report(event)
            return event

        # is_part: of a flood that has been counted already
        def block(flow, kind, decision, seconds=BLOCK_SECONDS, is_part=False):
            flow.result = "DROP"
            port, place = flow.port, self.policy.port(dpid, flow.port)
            if flow.is_wide:
                self._slow_down(datapath, port, place, flow, decision["reason"])
                return
            # Many users can share the address behind a router. If the flood only opens connections, the others keep theirs.
            only_syn = place.kind == "router" and self._shares(dpid, flow)[0] >= 0.5
            sent = [self.blocks.get((dpid, (port, *flow.rule, syn))) for syn in (False, True)]
            if time.monotonic() - max((when for when in sent if when), default=-BLOCK_SECONDS) < BLOCK_TAKES_EFFECT_SECONDS:
                # The packets from before a block do not make a second incident of another kind, and need no second block
                if (kind, flow.rule) in self.known_attacks:
                    report(flow, kind, decision)
                return
            event = report(flow, kind, decision)
            is_new = not event.states
            self._block_flow(datapath, port, event, flow, seconds, only_syn)
            if kind not in ("flood", "distributed"):
                return
            if not self.monitor_only and place.kind != "router":
                self.caught[(dpid, flow.key[0])] = time.monotonic() + BLOCK_SECONDS
            if is_new and not is_part and place.is_entry and self._is_the_source(dpid, flow, by_key, towards):
                self._note_flood(datapath, port, place, flow)

        # Whoever causes the echoes comes first. Otherwise the victims would be noted as the attackers.
        impostors = self._impostors([flow for flow in flows if flow.id in attacks], flows)
        for flow, decision in sorted(zip(rated, decisions), key=lambda pair: pair[0].id not in causes and pair[0].id not in impostors):
            if flow.id not in attacks:
                continue
            is_cause = flow.id in causes or flow.id in impostors
            is_entry = self.policy.port(dpid, flow.port).is_entry
            echo_seconds = None if is_cause else self._echo(dpid, flow)
            if echo_seconds == 0:
                flow.result = "ECHO"
                report(flow, "echo", decision, {dpid: "none"})
            elif echo_seconds:
                block(flow, "echo", decision, echo_seconds)
            elif not is_cause and self._is_reply(flow, attacking, rates):
                if is_entry:  # The attack is stopped at its own port, so its answers end by themselves
                    flow.result = "ECHO"
                    report(flow, "reply", decision, {dpid: "none"})
                else:
                    block(flow, "reply", decision)
            elif is_entry and not is_cause and self._may_be_a_reaction(dpid, flow, by_key, towards):
                flow.result = "ECHO"
                report(flow, "echo", decision, {dpid: "none"})
            else:
                block(flow, "flood", decision)
                self._remember(self.attacks, flow.key, time.monotonic(), impostors.get(flow.id, flow.rate))

        for flow, rate in self._syn_floods(dpid, rated, by_key):
            self._block_syn(datapath, flow, rate, received)
        self._judge_groups(datapath, groups, answers[len(answers) - len(groups):] if groups else [], block)
        others = [flow for flow in rated if flow.result == "ALLOW" and flow.is_small and flow.key not in confirmations
                  and not flow.is_history and not self._service(flow)]
        for flow, total in self._distributed_floods(dpid, others, received, by_key, towards):
            block(flow, "distributed", {"probability": None, "reason":
                  f"Part of {round(total)} small packets/s from several sources to {flow.key[3] or flow.key[1]}"})
        self._chart(datapath, [(flow, decision) for flow, decision in zip(rated, decisions) if not flow.is_wide])

    # The rules that are stronger than the model. They mostly protect fast, but normal traffic.
    def _overrule(self, dpid, flow, decision, confirmations, by_key, towards):
        service, answer = self._service(flow), by_key.get(flow.opposite)
        if flow.is_history:
            decision["action"] = "allow"
        elif service:
            is_flood = flow.rate > service.max_packets_per_second
            decision.update(action="drop" if is_flood else "allow", reason=
                            f"{'Above' if is_flood else 'Within'} the limit of the service {service.name}")
        elif flow.is_wide and (not flow.is_small or flow.key in confirmations or not self._is_the_source(dpid, flow, by_key, towards)
                               or self.policy.port(dpid, flow.port).kind not in ("host", "shared")):
            decision["action"] = "allow"  # Can be many users together. Their sum is judged with the distributed floods.
        elif flow.key in confirmations:
            # Connection attempts can hide among them. At the ports of the policy they are stopped alone, see _syn_floods.
            is_visible = self._flags((dpid, flow.port)) and (self.policy.port(dpid, flow.port).is_entry or self._shares(dpid, flow)[0] < REFUSED_SHARE)
            if flow.rate <= MAX_NORMAL_PKTS_PER_S or is_visible:
                decision["action"] = "allow"
        elif self._is_confirmed(dpid, flow, answer):
            decision["action"] = "allow"
        elif decision["action"] == "allow" and self._nobody_answers(dpid, flow, answer):
            decision.update(action="drop", reason=f"Nobody answers these {round(flow.rate)} packets/s")

    def _service(self, flow):
        return self.policy.service(*flow.key[2:]) if self.policy.services and not flow.is_wide else None

    # The connection attempts, refusals and small packets per second of a port, or None if nobody has counted them
    def _flags(self, here, seconds=LOAD_SECONDS):
        note = self.flags.get(here)
        return note[:3] if note and time.monotonic() - note[3] <= seconds else None

    # At least this share of a TCP flow opens connections, and refuses them. The counters are for the whole port.
    # So whatever its other small packets can explain does not count against this flow.
    def _shares(self, dpid, flow, seconds=LOAD_SECONDS):
        flags = self._flags((dpid, flow.port), seconds)
        if not flags or flow.key[4] != 6:
            return 0, 0
        syn, rst, small = flags
        others = max(0, small - (flow.rate if flow.is_small else 0))
        return max(0, syn - others) / flow.rate, max(0, rst - others) / flow.rate

    # Returns True for a TCP transfer that the other side confirms. It may be as fast as the line allows. Without the
    # counters for TCP flags nobody knows whether the answers are confirmations or refusals, so the fixed limit stays.
    def _is_confirmed(self, dpid, flow, answer):
        if answer is None or flow.key[4] != 6 or flow.is_small or answer.rate < flow.rate * ANSWERED_SHARE:
            return False
        receiver = self.homes.get(flow.key[1]) or (dpid, answer.port)
        # A busy controller measures the other switch less often. Then a transfer that was fine must not be stopped.
        if self._flags(receiver, STATS_TIMEOUT_SECONDS) is None:  # Another switch may not have been measured yet
            is_elsewhere = receiver[0] != dpid or self.policy.port(*receiver).kind == "switch"
            return is_elsewhere and self._can(receiver[0], "TCP flags") and self._is_new(("flags", flow.id))
        opens, refuses = self._shares(receiver[0], replace(answer, port=receiver[1]), STATS_TIMEOUT_SECONDS)
        if answer.rate * (1 - opens - refuses) < flow.rate * ANSWERED_SHARE:
            return False
        # Who opens many connections itself also refuses the answers to them. That says nothing about this transfer.
        if answer.rate * (refuses - opens) < flow.rate * REFUSED_SHARE:
            return True
        # Many of its packets are refused, so it is a flood that hides behind a transfer. Or somebody else uses the
        # address of the sender, to have it blocked. The switch that sees this may be measured a moment later.
        return self._is_shared(flow) or self._is_new(("refused", flow.id))

    # Returns True if other network cards have sent with the IP address of this flow to the same target
    def _is_shared(self, flow):
        return time.monotonic() - self.shared.get(flow.key, -LOAD_SECONDS) < LOAD_SECONDS

    def _note_shared_addresses(self, flows):
        users = defaultdict(list)
        for flow in flows:
            users[flow.key[1:]].append(flow)
        for group in users.values():
            if len({flow.key[0] for flow in group}) > 1:
                self.shared.update(dict.fromkeys((flow.key for flow in group), time.monotonic()))

    # Returns True for a stream of large packets that nobody confirms, with the second measurement. The answers of
    # the first second may not have arrived yet.
    def _nobody_answers(self, dpid, flow, answer):
        limit = MAX_UNANSWERED.get(flow.key[4])
        if limit is None or flow.is_small or flow.rate <= limit or not self.policy.port(dpid, flow.port).is_entry or is_group_address(flow.key[1]):
            return False
        if answer is not None and answer.rate >= flow.rate * ANSWERED_SHARE:
            receiver = self.homes.get(flow.key[1])
            refuses = self._shares(receiver[0], replace(answer, port=receiver[1]))[1] if receiver else 0
            if answer.rate * (1 - refuses) >= flow.rate * ANSWERED_SHARE:
                return False
        return not self._is_new(("answer", flow.id))

    # Returns True only for the first measurement that notices something. What seems to be missing may just be late.
    def _is_new(self, name):
        now = time.monotonic()
        since, _ = self.noticed.get(name, (now, now))
        self.noticed[name] = (since, now)
        return now - since < 0.5

    # ---- who is the source of a flood ----
    # The packets that arrive at each host, per pair of IP addresses and protocol, from whichever network card
    @staticmethod
    def _totals_towards(flows):
        totals = defaultdict(float)
        for flow in flows:
            totals[flow.key[1:]] += flow.rate
            if not flow.is_wide:
                totals[flow.key[1], None, None, None] += flow.rate  # For flows that stand for many addresses
        return totals

    # Returns False if a fast flow can be a mere reaction to packets from others: its sender may be the victim.
    # A single wrong block ends after a minute, but the whole port is only limited if this is certain.
    def _is_the_source(self, dpid, flow, by_key, towards):
        caused = towards.get((flow.key[0], flow.key[3], flow.key[2], flow.key[4]), 0)
        if caused < flow.rate / 2:
            return True  # Nobody sends enough to it to cause this
        opens, refuses = self._shares(dpid, flow)
        if opens >= 0.5:
            return True
        direct = by_key.get(flow.opposite)
        direct = direct.rate if direct else 0
        if refuses >= 0.8 or direct < flow.rate / 2 or caused - direct >= flow.rate / 2:
            return False  # It refuses packets, or somebody else uses the address of the receiver
        return self._opener(flow) == (flow.key[0], flow.key[2])

    # A victim can be measured before the flood that it answers, on another switch. It gets a little time, but not often:
    # an attacker can try to look like a victim.
    def _may_be_a_reaction(self, dpid, flow, by_key, towards):
        if self._is_the_source(dpid, flow, by_key, towards):
            return False
        now, mac = time.monotonic(), flow.key[0]
        since = self.excused.setdefault((mac, frozenset(flow.key[2:4]), "reaction"), {}).setdefault(mac, now)
        used = sum(kind == "reaction" and who == mac for who, _, kind in self.excused)
        return now - since < REFUSING_SECONDS and used <= MAX_ECHO_CAUSES

    # ---- floods that change or share their addresses ----
    # Whoever is behind a port, as exactly as the port allows: the sender can choose its addresses.
    def _sender(self, dpid, flow):
        kind = self.policy.port(dpid, flow.port).kind
        return {"host": (flow.port,), "router": (flow.port, flow.key[0], flow.key[2])}.get(kind, (flow.port, flow.key[0]))

    # The attacked host. Behind a router there are many, which only have different IP addresses.
    def _target(self, flow):
        home = self.homes.get(flow.key[1])
        return flow.key[1] if home and self.policy.port(*home).kind != "router" or flow.is_wide else flow.key[3]

    # The small packets that one sender spreads over several flows to one target are rated like a single flow.
    def _groups(self, dpid, rated, confirmations, by_key, towards):
        members = defaultdict(list)
        for flow in rated:
            if flow.is_small and self.policy.port(dpid, flow.port).is_entry and flow.key not in confirmations and not flow.is_history \
                    and not self._service(flow) and self._is_the_source(dpid, flow, by_key, towards):
                members[(self._sender(dpid, flow), self._target(flow))].append(flow)
        return [group for group in map(self._combine, members.values()) if group]

    @staticmethod
    def _combine(flows):
        if len(flows) < 2:
            return None
        rate = sum(flow.rate for flow in flows)
        first = max(flows, key=lambda flow: flow.rate)
        group = Flow(first.key, f"{first.id}+{len(flows) - 1}", rate, sum(flow.rate * flow.size for flow in flows) / rate, first.port)
        group.members = flows
        return group

    def _judge_groups(self, datapath, groups, answers, block):
        for group, decision in zip(groups, answers):
            rest = [flow for flow in group.members if flow.result == "ALLOW"]
            if decision["action"] != "drop" or not rest:
                continue
            if len(rest) < len(group.members):  # Without those that are stopped already
                group = self._combine(rest)
                if group is None or self._ask_ai([group])[0]["action"] != "drop":
                    continue
            reason = f"Part of {round(group.rate)} small packets/s from one sender, spread over {len(rest)} flows"
            if len(rest) > MAX_BLOCKS_PER_FLOOD:
                self._slow_down(datapath, group.port, self.policy.port(datapath.id, group.port), group, reason)
                continue
            # The slowest can be normal traffic of the same host
            for n, flow in enumerate(flow for flow in rest if flow.rate >= MIN_SHARE_OF_FLOOD * group.rate):
                block(flow, "distributed", {"probability": decision["probability"], "reason": reason}, is_part=n > 0)

    # Several floods from one port within a minute: somebody changes the addresses, so that no block fits for long
    def _note_flood(self, datapath, port, place, flow):
        now = time.monotonic()
        key = (datapath.id, port) if place.kind == "host" else (datapath.id, port, self._target(flow))
        times = [then for then in self.floods.get(key, ()) if now - then < BLOCK_SECONDS] + [now]
        self.floods[key] = times
        if len(times) >= MAX_FLOODS_PER_PORT:
            self._slow_down(datapath, port, place, flow, f"{len(times)} floods within {BLOCK_SECONDS} seconds, with different addresses")

    # The rule that limits this flow, if there is one: everything from the port of a host, or its way to one target
    def _slow_name(self, dpid, port, flow):
        return ("slow", port) if self.policy.port(dpid, port).kind == "host" else ("slow", port, self._target(flow))

    # Limits everything from a port to a low rate. If others may use the port as well, only what goes to this target.
    def _slow_down(self, datapath, port, place, flow, reason):
        name = self._slow_name(datapath.id, port, flow)
        event = self._event("port", (datapath.id, *name), src_mac=flow.key[0] if place.kind == "host" else None,
                            dst_ip=None if place.kind == "host" else flow.key[3], rate=min(round(flow.rate), MAX_REPORTED_RATE),
                            reason=f"Switch {datapath.id}, port {port}: {reason}"[:200])
        if event.states and event.states.get(datapath.id) not in ("failed", "missing", "expired"):
            return
        match = {} if port is None else {"in_port": port}
        cards = self.cards.get((datapath.id, port), {})
        if place.kind == "host" and len(cards) == 1:
            match["eth_src"] = next(iter(cards))  # Others are still refused at this port
        elif place.kind != "host":
            match |= {"eth_type": IPV4, "eth_dst": flow.key[1]}
            if not flow.is_wide and self._target(flow) != flow.key[1]:
                match["ipv4_dst"] = flow.key[3]
        self._block(datapath, event, match, SLOW_PRIORITY, name=name, meter=switch_rules.TARGET_METERS)
        say(f"[🛡️ DEFENSE] {event.reason}: {'only reported' if self.monitor_only else f'LIMITED to {SLOW_PACKETS_PER_SECOND} packets/s'}!")
        self._report(event)

    # ---- floods of TCP connection attempts ----
    # The model finds them only if they are very fast. But a client that really works sends more than these packets.
    def _syn_floods(self, dpid, rated, by_key):
        for port in {flow.port for flow in rated}:
            place, flags = self.policy.port(dpid, port), self._flags((dpid, port))
            if not place.is_entry or not flags or flags[0] <= MIN_SYN_FLOOD:
                continue
            tcp = [flow for flow in rated if flow.port == port and flow.key[4] == 6]
            # Refusals do not count: the system of an attacker refuses every answer to its forged attempts
            others = sum(flow.rate for flow in tcp) - flags[1]
            if flags[0] <= place.new_connections and flags[0] < SYN_SHARE * others:
                continue
            if sum(flow.rate for flow in tcp if flow.result == "DROP") >= flags[0] / 2:
                continue  # Blocked already
            free = [flow for flow in tcp if flow.result == "ALLOW" and not self._service(flow)]
            free = [flow for flow in free if flow.rate >= flags[0] / 2] or free  # The counter is for the whole port

            def unexplained(flow):  # Packets that do not confirm anything
                answer = by_key.get(flow.opposite)
                rest = flow.rate - (answer.rate * answer.size / MIN_BYTES_PER_CONFIRMATION if answer else 0)
                return rest if flow.is_small else rest / 100
            if free:
                yield max(free, key=unexplained), flags[0]

    def _block_syn(self, datapath, flow, rate, received):
        place = self.policy.port(datapath.id, flow.port)
        if flow.is_wide:
            self._slow_down(datapath, flow.port, place, flow, f"{round(rate)} TCP connection attempts/s")
            return
        src_mac, src_ip, dst_ip, _ = flow.rule
        event = self._event("flood", flow.rule, src_mac=src_mac, src_ip=src_ip, dst_ip=dst_ip, rate=min(round(rate), MAX_REPORTED_RATE),
                            reason=f"{round(rate)} TCP connection attempts/s from switch {datapath.id}, port {flow.port}",
                            decision_ms=round((time.monotonic() - received) * 1000, 1))
        is_new = not event.states
        if rate >= flow.rate / 2:
            flow.result = "DROP"  # Otherwise most of it is something else, for example a download
        self._block_flow(datapath, flow.port, event, flow, BLOCK_SECONDS, only_syn=True)
        self._report(event)
        if is_new:
            self._note_flood(datapath, flow.port, place, flow)

    # The model does not know floods with content. But the target answers each of their packets with a
    # small one, and it takes these answers for the attack. This finds the flows that cause them.
    # A flow that has entered at another switch is only reported to that one. Only there it is visible whether the
    # flow is itself an answer to somebody: a server whose answers go to a host that never asked is a victim too.
    def _causes(self, dpid, flows, rated, attacks, by_key, towards):
        now = time.monotonic()
        causes = {}
        for name, rate in self._causes_of_answers(flows, attacks).items():
            flow = next(flow for flow in flows if flow.id == name)
            if self.policy.port(dpid, flow.port).kind == "switch":
                self.suspects[flow.key] = (rate, flow.rate, now)
            else:
                causes[name] = rate
        for flow in rated:
            rate, its_rate, when = self.suspects.get(flow.key, (0, 0, -LOAD_SECONDS))
            # It must still be going on. The end of an answer to a flood that has just been stopped looks different.
            if now - when < LOAD_SECONDS and flow.rate >= its_rate / 2 and flow.id not in attacks \
                    and self._is_the_source(dpid, flow, by_key, towards):
                causes[flow.id] = rate
        return causes

    def _causes_of_answers(self, flows, attacks):
        towards = defaultdict(list)  # Per receiver, pair of IP addresses and protocol: who sends to it
        for flow in flows:
            towards[flow.key[1:]].append(flow)
        causes = {}
        for answer in flows:
            if answer.id not in attacks or not answer.is_small or answer.is_wide:
                continue
            src_mac, dst_mac, src_ip, dst_ip, protocol = answer.key
            senders = [flow for flow in towards[(src_mac, dst_ip, src_ip, protocol)] if flow.id not in attacks]
            # Somebody else uses the address of the receiver. If that explains the answers, the
            # receiver itself is innocent, even if it is sending at the same time.
            strangers = [flow for flow in senders if flow.key[0] != dst_mac]
            owner = [flow for flow in senders if flow.key[0] == dst_mac and self._opener(answer) == (dst_mac, dst_ip)]
            for suspects in (strangers, owner):
                if sum(flow.rate for flow in suspects) >= answer.rate / 2:
                    causes.update({flow.id: answer.rate for flow in suspects if flow.rate >= answer.rate / 10})
                    break
        return causes

    # The attacks that use the IP address of somebody else, and how fast all of them together are. The target
    # sends its answers to the network card of the real owner.
    def _impostors(self, attacks, flows):
        users = defaultdict(list)  # Per receiver and pair of IP addresses: the attacks
        for flow in attacks:
            users[flow.key[1:4]].append(flow)
        answered = {(src_mac, dst_ip, src_ip): dst_mac for src_mac, dst_mac, src_ip, dst_ip, _ in (flow.key for flow in reversed(flows))}
        impostors = {}
        for (target, src_ip, dst_ip), senders in users.items():
            owner = answered.get((target, src_ip, dst_ip))
            others = [flow for flow in senders if flow.key[0] != owner] if owner else []
            impostors.update({flow.id: sum(other.rate for other in others) for flow in others})
        return impostors

    # The flows that only confirm what the other side sends, such as those of a download
    @staticmethod
    def _confirmations(flows):
        volume = defaultdict(float)
        for flow in flows:
            volume[flow.key] += flow.rate * flow.size
            if not flow.is_wide:
                volume[(*flow.key[:2], None, None, None)] += flow.rate * flow.size
        return {flow.key for flow in flows if flow.is_small and volume.get(flow.opposite, 0) >= flow.rate * MIN_BYTES_PER_CONFIRMATION}

    # Many hosts can flood one target together while each of them stays below every limit. All small
    # packets to one address are added up, except confirmations. The strongest senders are stopped until
    # the rest is below the limit, so that slow normal clients of the target keep their connection.
    # flows: those that count. A sender is a network card: splitting a flood over several IP addresses does not make it weaker.
    def _distributed_floods(self, dpid, flows, received, by_key, towards):
        if self.policy.knows_ports:
            yield from self._floods_from_many_ports(dpid, flows, received, by_key, towards)
            return
        targets = defaultdict(lambda: defaultdict(list))
        for flow in flows:
            targets[flow.key[1]][flow.key[0]].append(flow)  # Its network card, because it can have many IP addresses
        for senders in targets.values():
            strength = {mac: sum(flow.rate for flow in members) for mac, members in senders.items()}
            total = rest = sum(strength.values())
            for mac in sorted(strength, key=strength.get, reverse=True):
                if rest <= MAX_NORMAL_PKTS_PER_S:
                    break
                rest -= strength[mac]
                for flow in senders[mac]:
                    yield flow, total

    # The same for the whole network. Each flow is counted once, at the port where it enters. The strongest port is
    # stopped first, and not the strongest network card: a sender can invent cards, but not ports.
    def _floods_from_many_ports(self, dpid, flows, received, by_key, towards):
        here = defaultdict(lambda: defaultdict(list))
        for flow in flows:
            if self._is_the_source(dpid, flow, by_key, towards):
                here[self._target(flow)][self._sender(dpid, flow)].append(flow)
        self.loads[dpid] = (received, {target: {sender: sum(flow.rate for flow in members) for sender, members in senders.items()}
                                       for target, senders in here.items()})
        current = [(switch, targets) for switch, (when, targets) in list(self.loads.items()) if received - when <= LOAD_SECONDS]
        for target, senders in here.items():
            rates = {(switch, sender): rate for switch, targets in current for sender, rate in targets.get(target, {}).items()}
            total = rest = sum(rates.values())
            if total <= MAX_NORMAL_PKTS_PER_S:
                continue
            ports = Counter()
            for (switch, sender), rate in rates.items():
                ports[switch, sender[0]] += rate
            stopped = []
            for switch, sender in sorted(rates, key=lambda who: (ports[who[0], who[1][0]], rates[who]), reverse=True):
                if rest <= MAX_NORMAL_PKTS_PER_S:
                    break
                rest -= rates[(switch, sender)]
                if switch == dpid:  # The others are stopped when their switch is measured
                    stopped += senders[sender]
            if len(stopped) > MAX_BLOCKS_PER_FLOOD:
                by_port = defaultdict(list)
                for flow in stopped:
                    by_port[flow.port].append(flow)
                for port, members in by_port.items():
                    self._slow_down(self.datapaths.get(dpid), port, self.policy.port(dpid, port), members[0],
                                    f"part of {round(total)} small packets/s from several sources, with {len(members)} flows")
                    for flow in members:
                        flow.result = "DROP"
                continue
            for flow in stopped:
                yield flow, total

    # Sends the measured values to the dashboard. The model is asked about every flow, but a chart with
    # hundreds of flows per second would help nobody and slow the browser down.
    def _chart(self, datapath, rated):
        if rated and self.reports.qsize() < 1000:
            self.reports.put([{
                "switch": str(datapath.id), "src_ip": flow.key[2], "dst_ip": flow.key[3], "result": flow.result,
                "packets_per_second": min(round(flow.rate), MAX_REPORTED_RATE), "probability": decision["probability"],
            } for flow, decision in rated[:CHARTED_FLOWS]])

    # Returns True if the flow is an answer to an attack. It is blocked like the attack, but its sender is
    # the victim. Nobody sends more answers than there were questions, so the faster side is the attacker.
    # If both are about equally fast, it is the one that opened the conversation.
    def _is_reply(self, flow, attacks, rates):
        src_mac, dst_mac, src_ip, dst_ip, _ = flow.key
        if flow.opposite in attacks:
            other = rates[flow.opposite]
            if abs(other - flow.rate) > 0.1 * other:
                return other > flow.rate
            return self._opener(flow) == (dst_mac, dst_ip)
        _, cause, _ = self.attacks.get(frozenset((src_ip, dst_ip)), (0, None, None))
        return cause == flow.opposite

    def _opener(self, flow):
        src_mac, dst_mac, src_ip, dst_ip, _ = flow.key
        with self.openers_lock:
            note = self.openers.get(frozenset(((src_mac, src_ip), (dst_mac, dst_ip))))
        return note[0] if note else None

    # Returns for how long to block traffic that seems to be only a reaction to a flood from somebody else:
    # not at all (0) or shortly. Returns None if it is an attack of its own.
    def _echo(self, dpid, flow):
        src_mac, dst_mac, src_ip, dst_ip, _ = flow.key
        pair, now = frozenset((src_ip, dst_ip)), time.monotonic()
        # Whoever is blocked already must not get away with a shorter block
        with self.attack_lock:
            events = [self.known_attacks.get((kind, flow.rule)) for kind in ("flood", "reply", "distributed")]
        if any(event and now < event.ends and set(event.states.values()) != {"none"} for event in events):
            return None
        if self._shares(dpid, flow)[0] >= 0.5:
            return None  # Nobody answers a flood by opening connections
        # An innocent host uses its own address, not one that it has shown only just now
        known = self.known_addresses.get(dpid, {}).get(src_mac)
        if known and src_ip != next(iter(known)) and now - known.get(src_ip, (now,))[0] <= SOURCE_WINDOW_SECONDS:
            return None
        recent = {key: {mac: since for mac, since in causes.items() if now - since <= BLOCK_SECONDS} for key, causes in self.excused.items()}
        self.excused = {key: causes for key, causes in recent.items() if causes}
        for floods in (self.attacks, self.arriving_floods):
            last, cause, rate = floods.get(pair, (0, flow.key, None))
            # Traffic to or from the sender of the flood concerns only the attacker and its target.
            # Blocking it hurts nobody else, and it may be the attack itself.
            if cause[0] in (src_mac, dst_mac) or now - last >= ECHO_SECONDS or self._share_a_port(cause, flow.key):
                continue
            if rate is None:
                since = self.excused.setdefault((src_mac, pair, "arriving"), {}).setdefault(cause[0], now)
                # Counted for all addresses of the sender, because it could change them
                used = sum(len(causes) for (mac, _, kind), causes in self.excused.items() if mac == src_mac and kind == "arriving")
                if now - since < ARRIVING_SECONDS and used <= MAX_ECHO_CAUSES:
                    return 0
                continue
            if flow.rate > ECHO_FACTOR * rate:
                continue
            causes = self.excused.setdefault((src_mac, pair, "measured"), {})
            if now - causes.setdefault(cause[0], now) < ECHO_SECONDS:
                return 0 if len(causes) <= MAX_ECHO_CAUSES else ECHO_BLOCK_SECONDS
        return None

    # Returns True if two flows come from the same port on every switch that knows both. Then one host can have
    # sent both, whatever addresses it uses. An innocent host has a port of its own on its first switch.
    def _share_a_port(self, key, other):
        homes = self.homes.get(key[0]), self.homes.get(other[0])
        if None not in homes:
            return homes[0] == homes[1]
        ports = [(self.arrivals.get((dpid, *key)), self.arrivals.get((dpid, *other))) for dpid in list(self.datapaths)]
        known = [(first[1], second[1]) for first, second in ports if first and second]
        return bool(known) and all(first == second for first, second in known)

    # Returns one decision per flow. All flows of a switch go into one request. With one request per
    # flow, a host that talked to 500 addresses held up the detection for everyone by 14 seconds.
    def _ask_ai(self, flows):
        decisions = []
        for i in range(0, len(flows), FLOWS_PER_REQUEST):
            part = flows[i:i + FLOWS_PER_REQUEST]
            answer = self._predict(part) if time.monotonic() >= self.ai_pause_ends else None
            self.ai_works = answer is not None
            if answer is None:  # Do not wait for the AI again for every part
                break
            decisions += answer
        # Without the AI only the fixed limits are left. They still stop the largest floods.
        for flow in flows[len(decisions):]:
            attack, reason = apply_limits(flow.rate, False)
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
